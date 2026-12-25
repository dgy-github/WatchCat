//! Named, reversible post-edit language checkers for one agent turn.

use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use async_trait::async_trait;
use serde_json::Value;

use crate::context_trace::RuntimeProvenance;
use crate::tools::ToolContext;

/// Structured provenance entry produced by a [`LanguageChecker`].
#[derive(Debug, Clone)]
pub struct LanguageCheckRecord {
    pub text: String,
    pub provenance: Option<RuntimeProvenance>,
    pub status: String,
}

/// Outcome returned when a [`LanguageChecker`] runs before turn completion.
#[derive(Debug, Clone, Default)]
pub struct LanguageCheckReport {
    /// Optional model-facing note appended to the trailing runtime reminder.
    pub note: Option<String>,
    /// Durable provenance records persisted alongside the session trace.
    pub records: Vec<LanguageCheckRecord>,
    /// Non-empty stop reason when this checker blocks completion.
    pub failure_reason: Option<String>,
    /// Optional custom rejection message appended to trailing notes.
    pub rejection_message: Option<String>,
}

/// Unresolved failure reported synchronously on cancel/timeout/budget paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLanguageFailure {
    pub reason: String,
    pub budget_notice: String,
}

/// Pluggable post-edit language verification hook.
#[async_trait(?Send)]
pub trait LanguageChecker {
    /// Stable registration name used for duplicate checks and removal.
    fn name(&self) -> &str;

    /// Re-run verification against current workspace state before finishing.
    async fn recheck(&self, ctx: &ToolContext) -> LanguageCheckReport;

    /// Report any unresolved failure without spawning new subprocesses.
    fn pending_failure(&self, ctx: &ToolContext) -> Option<PendingLanguageFailure>;
}

struct CheckerEntry {
    name: String,
    checker: Rc<dyn LanguageChecker>,
}

/// Ordered, reversible collection of language checkers.
#[derive(Default)]
pub struct LanguageCheckRegistry {
    entries: Vec<CheckerEntry>,
    names: HashSet<String>,
}

impl LanguageCheckRegistry {
    /// Create a registry seeded with the built-in default language checkers.
    pub fn with_defaults() -> Self {
        let mut registry = Self::default();
        let _ = registry.register(Rc::new(PythonLanguageChecker));
        registry
    }

    /// Register one checker. Names must be unique, non-empty, and normalized.
    pub fn register(&mut self, checker: Rc<dyn LanguageChecker>) -> Result<(), String> {
        let raw_name = checker.name();
        let name = raw_name.trim();
        if name.is_empty() {
            return Err("language checker name cannot be empty".to_string());
        }
        if name != raw_name {
            return Err("language checker name cannot contain surrounding whitespace".into());
        }
        if !self.names.insert(name.to_string()) {
            return Err(format!("language checker '{name}' is already registered"));
        }
        self.entries.push(CheckerEntry {
            name: name.to_string(),
            checker,
        });
        Ok(())
    }

    /// Remove a checker by name and report whether it was present.
    pub fn unregister(&mut self, name: &str) -> bool {
        if !self.names.remove(name) {
            return false;
        }
        self.entries.retain(|entry| entry.name != name);
        true
    }

    /// Report whether a checker with `name` is currently registered.
    pub fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// Run all registered checkers in registration order.
    pub async fn recheck_all(&self, ctx: &ToolContext) -> Vec<LanguageCheckReport> {
        let mut reports = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            reports.push(entry.checker.recheck(ctx).await);
        }
        reports
    }

    /// Return the first unresolved failure across registered checkers.
    pub fn pending_failure(&self, ctx: &ToolContext) -> Option<PendingLanguageFailure> {
        self.entries
            .iter()
            .find_map(|entry| entry.checker.pending_failure(ctx))
    }
}

/// Built-in syntax-only checker for edited Python files (`python -I -S`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonLanguageChecker;

#[async_trait(?Send)]
impl LanguageChecker for PythonLanguageChecker {
    fn name(&self) -> &str {
        "python"
    }

    async fn recheck(&self, ctx: &ToolContext) -> LanguageCheckReport {
        let evidence = crate::tools::python_check::recheck(ctx).await;
        let note =
            (!evidence.is_empty()).then(|| format!("[Runtime syntax verification]\n{}", evidence.join("\n")));
        let mut records = Vec::new();
        for item in &evidence {
            let Ok(data) = serde_json::from_str::<Value>(item) else {
                continue;
            };
            let Some(path) = data["path"].as_str() else {
                continue;
            };
            let mut hashes = BTreeMap::new();
            if let Some(hash) = data["content_sha256"].as_str() {
                hashes.insert(path.to_owned(), hash.to_owned());
            }
            let status = if data["status"] == "compile_passed" {
                "passed"
            } else {
                "failed"
            };
            records.push(LanguageCheckRecord {
                text: item.clone(),
                provenance: Some(RuntimeProvenance {
                    workspace: data["workspace"].as_str().unwrap_or_default().into(),
                    checker: "python.compile.-I.-S".into(),
                    target_paths: vec![path.into()],
                    content_hashes: hashes,
                    scope: "python_syntax_only".into(),
                    source_ref: format!("python_check:{path}"),
                }),
                status: status.to_string(),
            });
        }
        let failure_reason = crate::tools::python_check::failure(ctx).map(str::to_string);
        let rejection_message = failure_reason.as_ref().map(|reason| {
            format!(
                "Completion rejected: {reason}. Repair edited Python files and pass syntax validation before finishing. The latest runtime syntax verification contains the current path/error evidence."
            )
        });
        LanguageCheckReport {
            note,
            records,
            failure_reason,
            rejection_message,
        }
    }

    fn pending_failure(&self, ctx: &ToolContext) -> Option<PendingLanguageFailure> {
        crate::tools::python_check::failure(ctx).map(|reason| PendingLanguageFailure {
            reason: reason.to_string(),
            budget_notice: format!(
                "Python verification also remains unresolved ({reason}); budget exhaustion prevented further correction."
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};

    struct StubChecker {
        name: &'static str,
        reason: Option<&'static str>,
    }

    #[async_trait(?Send)]
    impl LanguageChecker for StubChecker {
        fn name(&self) -> &str {
            self.name
        }

        async fn recheck(&self, _ctx: &ToolContext) -> LanguageCheckReport {
            LanguageCheckReport {
                note: Some(format!("checked {}", self.name)),
                records: Vec::new(),
                failure_reason: self.reason.map(str::to_string),
                rejection_message: self
                    .reason
                    .map(|reason| format!("rejected {}: {reason}", self.name)),
            }
        }

        fn pending_failure(&self, _ctx: &ToolContext) -> Option<PendingLanguageFailure> {
            self.reason.map(|reason| PendingLanguageFailure {
                reason: reason.to_string(),
                budget_notice: format!("{} unresolved: {reason}", self.name),
            })
        }
    }

    #[tokio::test]
    async fn registry_is_ordered_unique_and_reversible() {
        let defaults = LanguageCheckRegistry::with_defaults();
        assert!(defaults.contains("python"));

        let mut registry = LanguageCheckRegistry::default();
        assert!(registry
            .register(Rc::new(StubChecker {
                name: "",
                reason: None,
            }))
            .is_err());
        assert!(registry
            .register(Rc::new(StubChecker {
                name: " padded",
                reason: None,
            }))
            .is_err());
        registry
            .register(Rc::new(StubChecker {
                name: "first",
                reason: Some("first_failed"),
            }))
            .unwrap();
        registry
            .register(Rc::new(StubChecker {
                name: "second",
                reason: Some("second_failed"),
            }))
            .unwrap();
        assert!(registry
            .register(Rc::new(StubChecker {
                name: "first",
                reason: None,
            }))
            .is_err());

        let ws = std::env::temp_dir();
        let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws));
        let notes: Vec<String> = registry
            .recheck_all(&ctx)
            .await
            .into_iter()
            .filter_map(|report| report.note)
            .collect();
        assert_eq!(notes, vec!["checked first", "checked second"]);
        assert_eq!(
            registry.pending_failure(&ctx).map(|f| f.reason),
            Some("first_failed".into())
        );

        assert!(registry.unregister("first"));
        assert!(!registry.unregister("first"));
        assert!(!registry.contains("first"));
        assert_eq!(
            registry.pending_failure(&ctx).map(|f| f.reason),
            Some("second_failed".into())
        );
    }
}
