//! Named, reversible deliverable validators for one agent turn.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

use crate::search::walk_files;

/// Active deliverable check bound to the baseline captured at turn start.
pub trait DeliverableCheck {
    /// Stable validator name that created this check.
    fn name(&self) -> &str;

    /// Report whether the requested deliverable is satisfied in `workspace`.
    fn is_satisfied(&self, workspace: &Path) -> bool;

    /// Reminder injected into trailing runtime notes while unsatisfied.
    fn requirement_reminder(&self) -> String;

    /// Reminder injected after one or more premature finish rejections.
    fn rejection_reminder(&self, rejected_attempts: usize) -> String;
}

/// Detects whether a user query requires verifying a turn deliverable.
pub trait DeliverableValidator {
    /// Stable registration name used for duplicate checks and removal.
    fn name(&self) -> &str;

    /// Return a baseline-bound check if `query` requires this deliverable.
    fn detect(&self, query: &str, workspace: &Path) -> Option<Box<dyn DeliverableCheck>>;
}

struct ValidatorEntry {
    name: String,
    validator: Rc<dyn DeliverableValidator>,
}

/// Ordered, reversible collection of deliverable validators.
#[derive(Default)]
pub struct DeliverableValidatorRegistry {
    entries: Vec<ValidatorEntry>,
    names: HashSet<String>,
}

impl DeliverableValidatorRegistry {
    /// Create a registry seeded with the built-in default validators.
    pub fn with_defaults() -> Self {
        let mut registry = Self::default();
        let _ = registry.register(Rc::new(PdfDeliverableValidator));
        registry
    }

    /// Register one validator. Names must be unique, non-empty, and normalized.
    pub fn register(&mut self, validator: Rc<dyn DeliverableValidator>) -> Result<(), String> {
        let raw_name = validator.name();
        let name = raw_name.trim();
        if name.is_empty() {
            return Err("deliverable validator name cannot be empty".to_string());
        }
        if name != raw_name {
            return Err("deliverable validator name cannot contain surrounding whitespace".into());
        }
        if !self.names.insert(name.to_string()) {
            return Err(format!(
                "deliverable validator '{name}' is already registered"
            ));
        }
        self.entries.push(ValidatorEntry {
            name: name.to_string(),
            validator,
        });
        Ok(())
    }

    /// Remove a validator by name and report whether it was present.
    pub fn unregister(&mut self, name: &str) -> bool {
        if !self.names.remove(name) {
            return false;
        }
        self.entries.retain(|entry| entry.name != name);
        true
    }

    /// Report whether a validator with `name` is currently registered.
    pub fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// Run all registered validators in registration order.
    pub fn detect_all(&self, query: &str, workspace: &Path) -> Vec<Box<dyn DeliverableCheck>> {
        self.entries
            .iter()
            .filter_map(|entry| entry.validator.detect(query, workspace))
            .collect()
    }
}

/// Built-in validator requiring a newly created or updated valid PDF file.
#[derive(Debug, Default, Clone, Copy)]
pub struct PdfDeliverableValidator;

impl DeliverableValidator for PdfDeliverableValidator {
    fn name(&self) -> &str {
        "pdf"
    }

    fn detect(&self, query: &str, workspace: &Path) -> Option<Box<dyn DeliverableCheck>> {
        let lower = query.to_ascii_lowercase();
        let mentions_pdf = lower.contains("pdf");
        let requests_creation = [
            "生成",
            "制作",
            "整理成",
            "转换",
            "导出",
            "创建",
            "写成",
            "generate",
            "create",
            "convert",
            "export",
            "produce",
            "make",
        ]
        .iter()
        .any(|verb| lower.contains(verb));
        if !(mentions_pdf && requests_creation) {
            return None;
        }
        Some(Box::new(PdfDeliverableCheck {
            baseline: pdf_fingerprints(workspace),
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone)]
struct PdfDeliverableCheck {
    baseline: HashMap<PathBuf, Fingerprint>,
}

impl PdfDeliverableCheck {
    fn completed_path(&self, workspace: &Path) -> Option<PathBuf> {
        pdf_fingerprints(workspace)
            .into_iter()
            .find(|(path, current)| {
                self.baseline.get(path) != Some(current) && has_pdf_signature(path)
            })
            .map(|(path, _)| path)
    }
}

impl DeliverableCheck for PdfDeliverableCheck {
    fn name(&self) -> &str {
        "pdf"
    }

    fn is_satisfied(&self, workspace: &Path) -> bool {
        self.completed_path(workspace).is_some()
    }

    fn requirement_reminder(&self) -> String {
        "The user explicitly requested a generated PDF deliverable. Do not finish with research or Markdown only. Create or update a valid PDF file in this workspace during this turn, verify it, and include its path in the final answer. An unchanged PDF from an earlier turn does not satisfy this request.".to_string()
    }

    fn rejection_reminder(&self, rejected_attempts: usize) -> String {
        format!(
            "Your previous attempt to finish was rejected because no new or updated valid PDF existed. Stop further research and produce the requested PDF now (rejected attempts: {rejected_attempts})."
        )
    }
}

fn pdf_fingerprints(workspace: &Path) -> HashMap<PathBuf, Fingerprint> {
    walk_files(workspace)
        .into_iter()
        .filter(|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("pdf"))
        })
        .filter_map(|path| {
            let metadata = std::fs::metadata(&path).ok()?;
            Some((
                path,
                Fingerprint {
                    len: metadata.len(),
                    modified: metadata.modified().ok(),
                },
            ))
        })
        .collect()
}

fn has_pdf_signature(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut header = [0u8; 5];
    if file.read_exact(&mut header).is_err() || header != *b"%PDF-" {
        return false;
    }
    let Ok(len) = file.metadata().map(|metadata| metadata.len()) else {
        return false;
    };
    let tail_start = len.saturating_sub(1_024);
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return false;
    }
    let mut tail = Vec::new();
    file.read_to_end(&mut tail).is_ok() && tail.windows(5).any(|window| window == b"%%EOF")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NamedCheck(&'static str);

    impl DeliverableCheck for NamedCheck {
        fn name(&self) -> &str {
            self.name_str()
        }

        fn is_satisfied(&self, _workspace: &Path) -> bool {
            false
        }

        fn requirement_reminder(&self) -> String {
            format!("need {}", self.0)
        }

        fn rejection_reminder(&self, rejected_attempts: usize) -> String {
            format!("rejected {} ({rejected_attempts})", self.0)
        }
    }

    impl NamedCheck {
        fn name_str(&self) -> &str {
            self.0
        }
    }

    struct NamedValidator(&'static str);

    impl DeliverableValidator for NamedValidator {
        fn name(&self) -> &str {
            self.0
        }

        fn detect(&self, query: &str, _workspace: &Path) -> Option<Box<dyn DeliverableCheck>> {
            query
                .contains(self.0)
                .then(|| Box::new(NamedCheck(self.0)) as Box<dyn DeliverableCheck>)
        }
    }

    #[test]
    fn incomplete_pdf_container_is_not_a_valid_deliverable() {
        let root = std::env::temp_dir().join(format!(
            "wcx_pdf_container_{}_{}",
            std::process::id(),
            crate::session_index::new_session_id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let incomplete = root.join("incomplete.pdf");
        let complete = root.join("complete.pdf");
        std::fs::write(&incomplete, b"%PDF-1.4\nunfinished").unwrap();
        std::fs::write(&complete, b"%PDF-1.4\n/Type /Page\n%%EOF\n").unwrap();

        assert!(!has_pdf_signature(&incomplete));
        assert!(has_pdf_signature(&complete));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn registry_is_ordered_unique_and_reversible() {
        let defaults = DeliverableValidatorRegistry::with_defaults();
        assert!(defaults.contains("pdf"));

        let mut registry = DeliverableValidatorRegistry::default();
        assert!(registry.register(Rc::new(NamedValidator(""))).is_err());
        assert!(registry.register(Rc::new(NamedValidator(" padded"))).is_err());
        registry.register(Rc::new(NamedValidator("first"))).unwrap();
        registry
            .register(Rc::new(NamedValidator("second")))
            .unwrap();
        assert!(registry
            .register(Rc::new(NamedValidator("first")))
            .is_err());

        let ws = Path::new(".");
        let checks = registry.detect_all("produce first and second", ws);
        let names: Vec<&str> = checks.iter().map(|c| c.name()).collect();
        assert_eq!(names, vec!["first", "second"]);

        assert!(registry.unregister("first"));
        assert!(!registry.unregister("first"));
        assert!(!registry.contains("first"));
        let checks = registry.detect_all("produce first and second", ws);
        let names: Vec<&str> = checks.iter().map(|c| c.name()).collect();
        assert_eq!(names, vec!["second"]);
    }
}
