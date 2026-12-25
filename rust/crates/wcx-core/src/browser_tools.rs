//! Safe `Tool` wrappers over [`GuardedBrowserController`].
//!
//! - `browser_observe` (`read_only = true`): captures URL, title, DOM
//!   fingerprint, interactive element refs, and optional screenshot evidence.
//! - `browser_act` (`read_only = false`, `retry_policy = None`,
//!   `idempotent = false`, `risk_level = 2`): executes one guarded action bound
//!   to `expected_observation_id`. Blocked automatically under unattended
//!   `TriggerWake` turns by `ToolRegistry`. Sensitive pages return
//!   `[L1_HUMAN_TAKEOVER_REQUIRED]` and stage a review card in `.wcx/inbox`.
//! - `browser_downloads` (`read_only = true`): lists isolated per-task
//!   downloads with SHA-256 and executable warnings.

use std::rc::Rc;

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::browser_controller::{
    BrowserAction, BrowserController, BrowserGuardError, BrowserObservation, DownloadEntry,
    GuardedBrowserController,
};
use crate::tools::{Tool, ToolContext, ToolDuplicatePolicy, ToolRetryPolicy, ToolRuntimePolicy};

/// Object-safe host adapter implemented by [`GuardedBrowserController<C>`].
#[async_trait(?Send)]
pub trait BrowserToolService {
    async fn observe(&self) -> Result<BrowserObservation, BrowserGuardError>;
    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, BrowserGuardError>;
    async fn list_downloads(&self) -> Result<Vec<DownloadEntry>, BrowserGuardError>;
    fn detect_sensitive(&self, obs: &BrowserObservation) -> Option<String>;
    fn last_observation(&self) -> Option<BrowserObservation> {
        None
    }
}

#[async_trait(?Send)]
impl<C: BrowserController> BrowserToolService for GuardedBrowserController<C> {
    async fn observe(&self) -> Result<BrowserObservation, BrowserGuardError> {
        self.observe_guarded().await
    }

    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, BrowserGuardError> {
        self.execute_guarded(action).await
    }

    async fn list_downloads(&self) -> Result<Vec<DownloadEntry>, BrowserGuardError> {
        self.list_downloads_guarded().await
    }

    fn detect_sensitive(&self, obs: &BrowserObservation) -> Option<String> {
        self.policy()
            .detect_sensitive_page(&obs.url, &obs.title, &obs.elements)
    }

    fn last_observation(&self) -> Option<BrowserObservation> {
        GuardedBrowserController::last_observation(self)
    }
}

pub fn browser_tools() -> Vec<Box<dyn Tool>> {
    vec![
        Box::new(BrowserObserveTool),
        Box::new(BrowserActTool),
        Box::new(BrowserDownloadsTool),
    ]
}

pub struct BrowserObserveTool;
pub struct BrowserActTool;
pub struct BrowserDownloadsTool;

fn browser_service(ctx: &ToolContext) -> Result<Rc<dyn BrowserToolService>, String> {
    ctx.browser_service
        .clone()
        .ok_or_else(|| "browser controller is disabled or unavailable".to_string())
}

fn format_observation(obs: &BrowserObservation, sensitive_warning: Option<String>) -> Value {
    json!({
        "observation_id": obs.observation_id,
        "url": obs.url,
        "title": obs.title,
        "dom_fingerprint": obs.dom_fingerprint,
        "elements": obs.elements,
        "screenshot_path": obs.screenshot_path,
        "timestamp_ms": obs.timestamp_ms,
        "sensitive_warning": sensitive_warning,
    })
}

fn stage_takeover_inbox_card(
    ctx: &ToolContext,
    reason: &str,
    obs: &BrowserObservation,
) -> Option<String> {
    let now = crate::outcome::now_millis();
    let body = format!(
        "Browser Use paused for manual takeover (L1).\n\nReason: {reason}\nURL: {}\nTitle: {}\nObservation ID: {}\nScreenshot: {}",
        obs.url,
        obs.title,
        obs.observation_id,
        obs.screenshot_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(none)".to_string())
    );
    let draft_hash = crate::outcome::hash_text(&body);
    let short_hash = &draft_hash[..draft_hash.len().min(8)];
    let draft_id = format!("draft-{now}-{short_hash}");
    let inbox_dir = ctx.workspace.join(".wcx").join("inbox");
    if std::fs::create_dir_all(&inbox_dir).is_err() {
        return None;
    }
    let draft_path = inbox_dir.join(format!("{draft_id}.json"));
    let payload = json!({
        "draftId": draft_id,
        "channel": "browser",
        "title": format!("L1 浏览器人工接管：{}", obs.title.chars().take(48).collect::<String>()),
        "targetRef": obs.url,
        "body": body,
        "draftHash": draft_hash,
        "charLen": body.chars().count(),
        "createdAtMs": now,
        "status": "pending_review",
    });
    let serialized = serde_json::to_string_pretty(&payload).ok()?;
    std::fs::write(&draft_path, serialized).ok()?;
    ctx.staged_receipts
        .borrow_mut()
        .push(crate::outcome::ActionReceipt::DraftStaged {
            draft_id: draft_id.clone(),
            channel: "browser".to_string(),
            target_ref: Some(obs.url.clone()),
            draft_hash,
            char_len: body.chars().count(),
        });
    Some(draft_id)
}

#[async_trait(?Send)]
impl Tool for BrowserObserveTool {
    fn name(&self) -> &str {
        "browser_observe"
    }

    fn description(&self) -> &str {
        "Observe the active controlled browser page (URL, title, DOM fingerprint, interactive element refs, and screenshot evidence)."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    }

    fn read_only(&self) -> bool {
        true
    }

    async fn execute(&self, ctx: &ToolContext, _args: &Value) -> String {
        let svc = match browser_service(ctx) {
            Ok(s) => s,
            Err(err) => return format!("Error: {err}"),
        };
        match svc.observe().await {
            Ok(obs) => {
                let warn = svc.detect_sensitive(&obs);
                format_observation(&obs, warn).to_string()
            }
            Err(err) => format!("Error: {err}"),
        }
    }
}

#[async_trait(?Send)]
impl Tool for BrowserActTool {
    fn name(&self) -> &str {
        "browser_act"
    }

    fn description(&self) -> &str {
        "Perform one guarded browser action (navigate, click, type, select, scroll, wait_for). Mutating element actions require expected_observation_id from browser_observe. Never retries automatically on timeout; pauses on payment/OAuth/password pages for L1 human takeover."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["navigate", "click", "type", "select", "scroll", "wait_for"]
                },
                "url": { "type": "string", "description": "Target http/https URL for navigate." },
                "expected_observation_id": { "type": "string", "description": "Required observation_id from latest browser_observe for click/type/select/scroll." },
                "ref_id": { "type": "string", "description": "Interactive element ref_id (e.g. e1)." },
                "text": { "type": "string", "description": "Non-secret text to type." },
                "press_enter": { "type": "boolean", "description": "Whether to press Enter after typing." },
                "value": { "type": "string", "description": "Option value for select." },
                "delta_y": { "type": "integer", "description": "Vertical scroll offset in pixels." },
                "text_or_selector": { "type": "string", "description": "Text or CSS selector for wait_for." },
                "timeout_ms": { "type": "integer", "description": "Wait timeout in ms (default 5000)." }
            },
            "required": ["action"]
        })
    }

    fn read_only(&self) -> bool {
        false
    }

    fn runtime_policy(&self) -> ToolRuntimePolicy {
        ToolRuntimePolicy {
            max_calls_per_turn: Some(12),
            max_calls_per_task: None,
            duplicate_policy: ToolDuplicatePolicy::Allow,
            retry_policy: ToolRetryPolicy::None,
            idempotent: false,
            approval_required: false,
            risk_level: 2,
        }
    }

    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        let svc = match browser_service(ctx) {
            Ok(s) => s,
            Err(err) => return format!("Error: {err}"),
        };
        let action = match parse_browser_action(args) {
            Ok(a) => a,
            Err(err) => return format!("Error: {err}"),
        };

        match svc.execute(action).await {
            Ok(obs) => format_observation(&obs, None).to_string(),
            Err(BrowserGuardError::SensitivePagePause {
                reason,
                observation,
            }) => {
                let draft_id = stage_takeover_inbox_card(ctx, &reason, &observation);
                format!(
                    "[L1_HUMAN_TAKEOVER_REQUIRED]\n{}",
                    json!({
                        "status": "paused_for_human_takeover",
                        "reason": reason,
                        "draft_id": draft_id,
                        "observation": format_observation(&observation, Some(reason.clone())),
                    })
                )
            }
            Err(BrowserGuardError::ObservationDrift {
                expected_observation_id,
                current_observation,
                reason,
            }) => format!(
                "Error: {}",
                json!({
                    "kind": "observation_drift",
                    "expected_observation_id": expected_observation_id,
                    "reason": reason,
                    "current_observation": format_observation(&current_observation, None),
                })
            ),
            Err(BrowserGuardError::ReconciliationRequired {
                action,
                observation,
                reason,
            }) => format!(
                "Error: {}",
                json!({
                    "kind": "reconciliation_required",
                    "action": action,
                    "reason": reason,
                    "current_observation": observation.as_deref().map(|o| format_observation(o, None)),
                })
            ),
            Err(err) => format!("Error: {err}"),
        }
    }
}

#[async_trait(?Send)]
impl Tool for BrowserDownloadsTool {
    fn name(&self) -> &str {
        "browser_downloads"
    }

    fn description(&self) -> &str {
        "List files downloaded into the isolated per-task browser download directory with SHA-256 digests and executable warnings."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    }

    fn read_only(&self) -> bool {
        true
    }

    async fn execute(&self, ctx: &ToolContext, _args: &Value) -> String {
        let svc = match browser_service(ctx) {
            Ok(s) => s,
            Err(err) => return format!("Error: {err}"),
        };
        match svc.list_downloads().await {
            Ok(entries) => json!({ "downloads": entries }).to_string(),
            Err(err) => format!("Error: {err}"),
        }
    }
}

fn required_str(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("'{key}' is required"))
}

fn parse_browser_action(args: &Value) -> Result<BrowserAction, String> {
    let kind = required_str(args, "action")?;
    match kind.as_str() {
        "navigate" => Ok(BrowserAction::Navigate {
            url: required_str(args, "url")?,
        }),
        "click" => Ok(BrowserAction::ClickRef {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            ref_id: required_str(args, "ref_id")?,
        }),
        "type" => Ok(BrowserAction::TypeRef {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            ref_id: required_str(args, "ref_id")?,
            text: args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "'text' is required".to_string())?
                .to_string(),
            press_enter: args
                .get("press_enter")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }),
        "select" => Ok(BrowserAction::SelectRef {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            ref_id: required_str(args, "ref_id")?,
            value: required_str(args, "value")?,
        }),
        "scroll" => Ok(BrowserAction::Scroll {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            delta_y: args
                .get("delta_y")
                .and_then(Value::as_i64)
                .ok_or_else(|| "'delta_y' integer is required".to_string())?
                as i32,
        }),
        "wait_for" => Ok(BrowserAction::WaitFor {
            text_or_selector: required_str(args, "text_or_selector")?,
            timeout_ms: args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
        }),
        other => Err(format!("unsupported browser action '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;
    use wcx_config::BrowserConfig;
    use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};

    use crate::browser_controller::{compute_dom_fingerprint, BrowserElementRef, BrowserPolicy};
    use crate::goal_tools::{GoalAuthoritySource, GoalTurnAuthority};
    use crate::tools::ToolRegistry;

    struct FakeBrowser {
        obs: RefCell<BrowserObservation>,
        exec_calls: Rc<Cell<usize>>,
        fail_transient: Rc<Cell<bool>>,
    }

    #[async_trait(?Send)]
    impl BrowserController for FakeBrowser {
        async fn observe(&self) -> Result<BrowserObservation, String> {
            Ok(self.obs.borrow().clone())
        }

        async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, String> {
            self.exec_calls.set(self.exec_calls.get() + 1);
            if self.fail_transient.get() {
                return Err("connection timed out".into());
            }
            if let BrowserAction::Navigate { url } = action {
                let elems = self.obs.borrow().elements.clone();
                let title = if url.contains("checkout") {
                    "Checkout"
                } else {
                    "Docs"
                }
                .to_string();
                let fp = compute_dom_fingerprint(&url, &title, &elems);
                self.obs.replace(BrowserObservation {
                    observation_id: "obs-next".into(),
                    url,
                    title,
                    dom_fingerprint: fp,
                    elements: elems,
                    screenshot_path: Some(PathBuf::from("shot.png")),
                    timestamp_ms: 2_000,
                });
            }
            Ok(self.obs.borrow().clone())
        }

        async fn list_downloads(&self) -> Result<Vec<PathBuf>, String> {
            Ok(Vec::new())
        }
    }

    fn make_registry(ws: PathBuf) -> (ToolRegistry, Rc<Cell<usize>>, Rc<Cell<bool>>) {
        let elements = vec![BrowserElementRef {
            ref_id: "e1".into(),
            role: "button".into(),
            label: "Continue".into(),
            tag: "button".into(),
            editable: false,
        }];
        let url = "https://example.com/home".to_string();
        let title = "Home".to_string();
        let initial = BrowserObservation {
            observation_id: "obs-init".into(),
            dom_fingerprint: compute_dom_fingerprint(&url, &title, &elements),
            url,
            title,
            elements,
            screenshot_path: Some(PathBuf::from("init.png")),
            timestamp_ms: 1_000,
        };
        let cfg = BrowserConfig {
            enabled: true,
            allowed_domains: vec!["example.com".into()],
            ..BrowserConfig::default()
        };
        let policy = BrowserPolicy::from_config(&cfg, &ws, "tool-test");
        let exec_calls = Rc::new(Cell::new(0));
        let fail_transient = Rc::new(Cell::new(false));
        let svc = Rc::new(GuardedBrowserController::new(
            FakeBrowser {
                obs: RefCell::new(initial),
                exec_calls: exec_calls.clone(),
                fail_transient: fail_transient.clone(),
            },
            policy,
        ));
        let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_browser_service(svc);
        let mut reg = ToolRegistry::empty(ctx);
        for tool in browser_tools() {
            reg.register(tool);
        }
        (reg, exec_calls, fail_transient)
    }

    #[tokio::test]
    async fn browser_tools_happy_path_l1_pause_and_no_auto_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let (reg, _, _) = make_registry(tmp.path().to_path_buf());

        let obs_out = reg.execute_with_recovery("browser_observe", &json!({})).await;
        assert!(obs_out.contains("obs-init"), "{obs_out}");

        let ok = reg
            .execute_with_recovery(
                "browser_act",
                &json!({
                    "action": "click",
                    "expected_observation_id": "obs-init",
                    "ref_id": "e1"
                }),
            )
            .await;
        assert!(ok.contains("obs-init"), "{ok}");

        // Sensitive page pauses with L1 marker and writes .wcx/inbox review card.
        let paused = reg
            .execute_with_recovery(
                "browser_act",
                &json!({
                    "action": "navigate",
                    "url": "https://example.com/checkout"
                }),
            )
            .await;
        assert!(paused.contains("[L1_HUMAN_TAKEOVER_REQUIRED]"), "{paused}");
        assert!(paused.contains("shot.png"), "{paused}");
        let inbox = tmp.path().join(".wcx").join("inbox");
        assert!(std::fs::read_dir(inbox).unwrap().next().is_some());
    }

    #[tokio::test]
    async fn browser_act_never_auto_retries_and_is_blocked_on_trigger_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let (reg, exec_calls, fail_transient) = make_registry(tmp.path().to_path_buf());

        // Inspect ToolRegistry recovery: transient error must invoke execute() exactly ONCE.
        reg.execute("browser_observe", &json!({})).await;
        fail_transient.set(true);
        let err = reg
            .execute_with_recovery(
                "browser_act",
                &json!({
                    "action": "click",
                    "expected_observation_id": "obs-init",
                    "ref_id": "e1"
                }),
            )
            .await;
        assert!(err.contains("connection timed out"), "{err}");
        assert_eq!(exec_calls.get(), 1, "browser_act must never be auto-retried");
        assert_eq!(
            reg.runtime_policy("browser_act").unwrap().retry_policy,
            ToolRetryPolicy::None
        );

        // Unattended TriggerWake strips browser_act from schemas and blocks execution.
        reg.ctx
            .goal_turn_authority
            .replace(Some(GoalTurnAuthority {
                turn_id: 1,
                source: GoalAuthoritySource::TriggerWake {
                    goal_id: wcx_protocol::GoalId::new("g-1").unwrap(),
                    revision: 1,
                    round: 1,
                    event_digest: "ev-1".into(),
                },
            }));
        let schemas = reg.schemas_for_query("browser");
        let names: Vec<&str> = schemas
            .iter()
            .filter_map(|s| s.pointer("/function/name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"browser_observe"));
        assert!(names.contains(&"browser_downloads"));
        assert!(!names.contains(&"browser_act"));

        let blocked = reg
            .execute(
                "browser_act",
                &json!({
                    "action": "navigate",
                    "url": "https://example.com/home"
                }),
            )
            .await;
        assert!(blocked.contains("blocked during unattended background trigger wake"), "{blocked}");
    }
}
