//! Safe `Tool` wrappers over [`GuardedComputerController`].
//!
//! - `computer_observe` (`read_only = true`): captures foreground window
//!   metadata, UIA control tree refs, screen hash, and screenshot evidence.
//! - `computer_act` (`read_only = false`, `retry_policy = None`,
//!   `idempotent = false`, `approval_required = true`, `risk_level = 3`):
//!   executes one guarded desktop action bound to `expected_observation_id` +
//!   `expected_hwnd`. Stripped & blocked under unattended `TriggerWake`.
//!   Requires exact-call approval bound to the live observation state when
//!   `require_approval = true`; otherwise stages an `.wcx/inbox` review card
//!   and returns `[L1_DESKTOP_APPROVAL_REQUIRED]`.

use std::rc::Rc;

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::computer_controller::{
    find_matching_window, issue_exact_approval, ActionApprovalToken, ComputerController,
    ComputerGuardError, DesktopAction, DesktopExecutionOutcome, DesktopObservation,
    DesktopWindowSummary, GuardedComputerController, PhysicalInputMonitor,
};
use crate::tools::{
    ApprovalRequest, Tool, ToolContext, ToolDuplicatePolicy, ToolRetryPolicy, ToolRuntimePolicy,
};

/// Object-safe host adapter implemented by [`GuardedComputerController<C, M>`].
#[async_trait(?Send)]
pub trait ComputerToolService {
    async fn observe(
        &self,
        target_hwnd: Option<u64>,
    ) -> Result<DesktopObservation, ComputerGuardError>;
    async fn execute(
        &self,
        action: DesktopAction,
        approval: Option<&ActionApprovalToken>,
    ) -> Result<DesktopExecutionOutcome, ComputerGuardError>;
    fn last_observation(&self) -> Option<DesktopObservation>;
    fn require_approval(&self) -> bool;
    fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
        Ok(Vec::new())
    }
    fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
        None
    }
}

#[async_trait(?Send)]
impl<C: ComputerController, M: PhysicalInputMonitor> ComputerToolService
    for GuardedComputerController<C, M>
{
    async fn observe(
        &self,
        target_hwnd: Option<u64>,
    ) -> Result<DesktopObservation, ComputerGuardError> {
        self.observe_guarded(target_hwnd).await
    }

    async fn execute(
        &self,
        action: DesktopAction,
        approval: Option<&ActionApprovalToken>,
    ) -> Result<DesktopExecutionOutcome, ComputerGuardError> {
        self.execute_guarded(action, approval).await
    }

    fn last_observation(&self) -> Option<DesktopObservation> {
        GuardedComputerController::last_observation(self)
    }

    fn require_approval(&self) -> bool {
        self.policy().require_approval
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
        self.list_windows_guarded()
    }

    fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
        self.quick_foreground_check_guarded()
    }
}

pub fn computer_tools() -> Vec<Box<dyn Tool>> {
    vec![Box::new(ComputerObserveTool), Box::new(ComputerActTool)]
}

pub struct ComputerObserveTool;
pub struct ComputerActTool;

fn computer_service(ctx: &ToolContext) -> Result<Rc<dyn ComputerToolService>, String> {
    ctx.computer_service
        .clone()
        .ok_or_else(|| "computer controller is disabled or unavailable".to_string())
}

const MAX_VISIBLE_TEXT_CHARS: usize = 6_000;
const MAX_COMPACT_ELEMENTS: usize = 60;
const MAX_OPEN_WINDOWS_RETURNED: usize = 20;

fn is_interactive_control_type(short_type: &str) -> bool {
    matches!(
        short_type,
        "Button"
            | "Edit"
            | "ListItem"
            | "TreeItem"
            | "TabItem"
            | "MenuItem"
            | "Hyperlink"
            | "ComboBox"
            | "CheckBox"
            | "RadioButton"
    )
}

fn compact_text_tail(lines: Vec<String>, max_chars: usize) -> String {
    let mut kept = Vec::new();
    let mut used = 0usize;
    for line in lines.into_iter().rev() {
        let add = line.chars().count() + usize::from(!kept.is_empty());
        if used + add > max_chars && !kept.is_empty() {
            break;
        }
        used += add;
        kept.push(line);
    }
    kept.reverse();
    kept.join("\n")
}

fn is_priority_input_control(short_type: &str, label: &str) -> bool {
    if matches!(short_type, "Edit" | "ComboBox") {
        return true;
    }
    if short_type == "Button" {
        let lower = label.to_ascii_lowercase();
        return label.contains("发送")
            || label.contains("键入")
            || label.contains("输入")
            || label.contains("回复")
            || lower.contains("send");
    }
    false
}

fn format_desktop_observation(obs: &DesktopObservation) -> Value {
    let mut seen_lines = std::collections::HashSet::new();
    let mut text_lines = Vec::new();
    let mut priority_elements = Vec::new();
    let mut other_elements = Vec::new();

    for el in &obs.elements {
        let short_type = el
            .control_type
            .strip_prefix("ControlType.")
            .unwrap_or(el.control_type.as_str());
        let label = el.name.split_whitespace().collect::<Vec<_>>().join(" ");
        if !label.is_empty() && seen_lines.insert(label.clone()) {
            text_lines.push(label.clone());
        }
        if is_interactive_control_type(short_type) || !el.automation_id.trim().is_empty() {
            let short_label: String = label.chars().take(80).collect();
            let [l, t, r, b] = el.bounds;
            let entry = if short_label.is_empty() {
                format!("{} [{short_type}] ({l},{t},{r},{b})", el.ref_id)
            } else {
                format!(
                    "{} [{short_type}] {short_label} ({l},{t},{r},{b})",
                    el.ref_id
                )
            };
            if is_priority_input_control(short_type, &label) {
                if priority_elements.len() < MAX_COMPACT_ELEMENTS {
                    priority_elements.push((el.ref_id.clone(), entry));
                }
            } else if other_elements.len() < MAX_COMPACT_ELEMENTS {
                other_elements.push((el.ref_id.clone(), entry));
            }
        }
    }

    let mut seen_refs = std::collections::HashSet::new();
    let mut compact_elements = Vec::with_capacity(MAX_COMPACT_ELEMENTS);
    for (ref_id, entry) in priority_elements.into_iter().chain(other_elements) {
        if compact_elements.len() >= MAX_COMPACT_ELEMENTS {
            break;
        }
        if seen_refs.insert(ref_id) {
            compact_elements.push(entry);
        }
    }

    let visible_text = compact_text_tail(text_lines, MAX_VISIBLE_TEXT_CHARS);
    json!({
        "observation_id": obs.observation_id,
        "foreground_hwnd": obs.foreground_hwnd,
        "process_name": obs.process_name,
        "window_title": obs.window_title,
        "uia_tree_digest": obs.uia_tree_digest,
        "screen_hash": obs.screen_hash,
        "total_elements_captured": obs.elements.len(),
        "visible_text": visible_text,
        "elements": compact_elements,
        "screenshot_path": obs.screenshot_path,
        "timestamp_ms": obs.timestamp_ms,
    })
}

fn stage_desktop_approval_card(
    ctx: &ToolContext,
    action: &DesktopAction,
    obs: &DesktopObservation,
    reason: &str,
) -> Option<String> {
    let now = crate::outcome::now_millis();
    let body = format!(
        "Computer Use action requires explicit approval (L1).\n\nReason: {reason}\nAction: {}\nDigest: {}\nWindow: {} ({}, hwnd={})\nObservation ID: {}\nScreenshot: {}",
        action.kind_name(),
        action.action_digest(),
        obs.window_title,
        obs.process_name,
        obs.foreground_hwnd,
        obs.observation_id,
        obs.screenshot_path.display()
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
        "channel": "desktop",
        "title": format!("L1 桌面操作审批：{} ({})", action.kind_name(), obs.window_title.chars().take(40).collect::<String>()),
        "targetRef": format!("hwnd:{}", obs.foreground_hwnd),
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
            channel: "desktop".to_string(),
            target_ref: Some(format!("hwnd:{}", obs.foreground_hwnd)),
            draft_hash,
            char_len: body.chars().count(),
        });
    Some(draft_id)
}

#[async_trait(?Send)]
impl Tool for ComputerObserveTool {
    fn name(&self) -> &str {
        "computer_observe"
    }

    fn description(&self) -> &str {
        "Observe a desktop window via Windows UI Automation (HWND, process, title, UIA tree digest, screen hash, element refs, screenshot evidence) and enumerate open_windows. Pass process_name or window_title_contains to auto-locate background/minimized windows (e.g. Microsoft Teams); use computer_act with focus_window or launch_app to bring a window to the front. Do NOT call read_file on screenshot_path (.png); screenshots are automatically attached to replies."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "target_hwnd": { "type": "integer", "description": "Optional target window HWND." },
                "process_name": { "type": "string", "description": "Optional process name filter (exact or substring, e.g. 'ms-teams.exe' or 'teams')." },
                "window_title_contains": { "type": "string", "description": "Optional case-insensitive window title substring filter (e.g. 'Teams')." },
                "include_windows": { "type": "boolean", "description": "Include up to 30 visible open_windows in the response (default true)." }
            }
        })
    }

    fn read_only(&self) -> bool {
        true
    }

    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        let svc = match computer_service(ctx) {
            Ok(s) => s,
            Err(err) => return format!("Error: {err}"),
        };
        let include_windows = args
            .get("include_windows")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let open_windows = svc.list_windows().unwrap_or_default();
        let explicit_hwnd = args.get("target_hwnd").and_then(Value::as_u64);
        let process_name = args
            .get("process_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let window_title_contains = args
            .get("window_title_contains")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_filter = process_name.is_some() || window_title_contains.is_some();

        let target_hwnd = if let Some(h) = explicit_hwnd {
            Some(h)
        } else if has_filter {
            if let Some(matched) =
                find_matching_window(&open_windows, process_name, window_title_contains)
            {
                Some(matched.hwnd)
            } else {
                let capped: Vec<&DesktopWindowSummary> =
                    open_windows.iter().take(MAX_OPEN_WINDOWS_RETURNED).collect();
                return json!({
                    "matched": false,
                    "process_name": process_name,
                    "window_title_contains": window_title_contains,
                    "hint": "No visible window matched the filter. If the app is in the tray or closed and is in computer.allowed_processes, call computer_act with action='launch_app' and app_name (e.g. 'ms-teams.exe').",
                    "open_windows": capped,
                })
                .to_string();
            }
        } else {
            None
        };

        match svc.observe(target_hwnd).await {
            Ok(obs) => {
                let mut payload = format_desktop_observation(&obs);
                if let Some(obj) = payload.as_object_mut() {
                    if let Some((actual_hwnd, actual_proc, _actual_title)) =
                        svc.quick_foreground_check()
                    {
                        let is_fg = actual_hwnd == obs.foreground_hwnd;
                        obj.insert("is_foreground".to_string(), json!(is_fg));
                        if !is_fg {
                            obj.insert("actual_foreground_hwnd".to_string(), json!(actual_hwnd));
                            obj.insert(
                                "actual_foreground_process".to_string(),
                                json!(actual_proc),
                            );
                        }
                    }
                    if include_windows {
                        let capped: Vec<&DesktopWindowSummary> =
                            open_windows.iter().take(MAX_OPEN_WINDOWS_RETURNED).collect();
                        obj.insert("open_windows".to_string(), json!(capped));
                    }
                }
                payload.to_string()
            }
            Err(err) => format!("Error: {err}"),
        }
    }
}

#[async_trait(?Send)]
impl Tool for ComputerActTool {
    fn name(&self) -> &str {
        "computer_act"
    }

    fn description(&self) -> &str {
        "Perform one guarded desktop action (focus_window, launch_app, invoke_ref, set_text_ref, type_text, click_point, hotkey, scroll). Always bound to expected_observation_id and expected_hwnd for input actions. Prefer set_text_ref with press_enter=true to focus, paste Unicode/Chinese text via clipboard, and send in one step. type_text pastes Unicode/Chinese text into the focused input and optionally presses Enter. launch_app only permits apps listed in computer.allowed_processes. Do NOT call read_file on screenshot_path (.png); screenshots are automatically attached to replies. Immediately yields if the user moves the mouse or presses a key."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["focus_window", "launch_app", "invoke_ref", "set_text_ref", "type_text", "click_point", "hotkey", "scroll"]
                },
                "hwnd": { "type": "integer", "description": "Window handle for focus_window." },
                "app_name": { "type": "string", "description": "Whitelisted process name for launch_app (e.g. 'ms-teams.exe')." },
                "expected_observation_id": { "type": "string", "description": "Required observation_id from computer_observe." },
                "expected_hwnd": { "type": "integer", "description": "Required foreground_hwnd from computer_observe." },
                "ref_id": { "type": "string", "description": "UIA element ref_id (e.g. u1)." },
                "text": { "type": "string", "description": "Non-secret text for set_text_ref or type_text (supports Unicode/Chinese)." },
                "press_enter": { "type": "boolean", "description": "For set_text_ref or type_text: press Enter after pasting (default false)." },
                "x": { "type": "integer", "description": "Screen X coordinate for click_point." },
                "y": { "type": "integer", "description": "Screen Y coordinate for click_point." },
                "double": { "type": "boolean", "description": "Double-click flag for click_point." },
                "keys": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Key sequence for hotkey."
                },
                "delta_y": { "type": "integer", "description": "Scroll delta for scroll." }
            },
            "required": ["action"]
        })
    }

    fn read_only(&self) -> bool {
        false
    }

    fn runtime_policy(&self) -> ToolRuntimePolicy {
        ToolRuntimePolicy {
            max_calls_per_turn: Some(8),
            max_calls_per_task: None,
            duplicate_policy: ToolDuplicatePolicy::Allow,
            retry_policy: ToolRetryPolicy::None,
            idempotent: false,
            approval_required: true,
            risk_level: 3,
        }
    }

    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        let svc = match computer_service(ctx) {
            Ok(s) => s,
            Err(err) => return format!("Error: {err}"),
        };
        let action = match parse_desktop_action(args) {
            Ok(a) => a,
            Err(err) => return format!("Error: {err}"),
        };

        let approval_token = if svc.require_approval() && action.expected_observation_id().is_some()
        {
            let Some(obs) = svc.last_observation() else {
                return "Error: no prior desktop observation; call computer_observe first.".into();
            };
            let Some(approver) = ctx.approver.clone() else {
                let draft_id = stage_desktop_approval_card(
                    ctx,
                    &action,
                    &obs,
                    "no interactive approval handler available",
                );
                return format!(
                    "[L1_DESKTOP_APPROVAL_REQUIRED]\n{}",
                    json!({
                        "status": "awaiting_exact_approval",
                        "draft_id": draft_id,
                        "action_digest": action.action_digest(),
                        "observation": format_desktop_observation(&obs),
                    })
                );
            };
            let req = ApprovalRequest {
                command: format!("computer_act:{}", action.kind_name()),
                reason: format!(
                    "Exact-call desktop approval required on '{}' ({}, hwnd={})",
                    obs.window_title, obs.process_name, obs.foreground_hwnd
                ),
                cwd: ctx.workspace.display().to_string(),
                escalated: true,
                details: serde_json::to_string_pretty(&json!({
                    "action": action,
                    "action_digest": action.action_digest(),
                    "observation_id": obs.observation_id,
                    "hwnd": obs.foreground_hwnd,
                    "screenshot_path": obs.screenshot_path,
                }))
                .unwrap_or_default(),
            };
            let decision = approver.request(req).await;
            if !decision.approved() {
                let draft_id =
                    stage_desktop_approval_card(ctx, &action, &obs, "approval denied by user");
                return format!(
                    "[L1_DESKTOP_APPROVAL_REQUIRED]\n{}",
                    json!({
                        "status": "approval_denied",
                        "draft_id": draft_id,
                        "action_digest": action.action_digest(),
                        "observation": format_desktop_observation(&obs),
                    })
                );
            }
            Some(issue_exact_approval(&action, &obs))
        } else {
            None
        };

        match svc.execute(action, approval_token.as_ref()).await {
            Ok(outcome) => json!({
                "status": "ok",
                "observation": format_desktop_observation(&outcome.observation),
                "evidence": outcome.evidence,
            })
            .to_string(),
            Err(ComputerGuardError::HumanPreempted { idle_ms, reason }) => format!(
                "[HUMAN_PREEMPTED]\n{}",
                json!({
                    "status": "yielded_to_human",
                    "idle_ms": idle_ms,
                    "reason": reason,
                })
            ),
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

fn required_u64(args: &Value, key: &str) -> Result<u64, String> {
    args.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("'{key}' integer is required"))
}

fn required_i32(args: &Value, key: &str) -> Result<i32, String> {
    args.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("'{key}' integer is required"))
        .map(|v| v as i32)
}

fn parse_desktop_action(args: &Value) -> Result<DesktopAction, String> {
    let kind = required_str(args, "action")?;
    match kind.as_str() {
        "focus_window" => Ok(DesktopAction::FocusWindow {
            hwnd: required_u64(args, "hwnd")?,
        }),
        "launch_app" => Ok(DesktopAction::LaunchApp {
            app_name: required_str(args, "app_name")?,
        }),
        "invoke_ref" => Ok(DesktopAction::InvokeRef {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            expected_hwnd: required_u64(args, "expected_hwnd")?,
            ref_id: required_str(args, "ref_id")?,
        }),
        "set_text_ref" => Ok(DesktopAction::SetTextRef {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            expected_hwnd: required_u64(args, "expected_hwnd")?,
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
        "type_text" => Ok(DesktopAction::TypeText {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            expected_hwnd: required_u64(args, "expected_hwnd")?,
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
        "click_point" => Ok(DesktopAction::ClickPoint {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            expected_hwnd: required_u64(args, "expected_hwnd")?,
            x: required_i32(args, "x")?,
            y: required_i32(args, "y")?,
            double: args.get("double").and_then(Value::as_bool).unwrap_or(false),
        }),
        "hotkey" => {
            let keys = args
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| "'keys' array is required".to_string())?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            Ok(DesktopAction::Hotkey {
                expected_observation_id: required_str(args, "expected_observation_id")?,
                expected_hwnd: required_u64(args, "expected_hwnd")?,
                keys,
            })
        }
        "scroll" => Ok(DesktopAction::Scroll {
            expected_observation_id: required_str(args, "expected_observation_id")?,
            expected_hwnd: required_u64(args, "expected_hwnd")?,
            delta_y: required_i32(args, "delta_y")?,
        }),
        other => Err(format!("unsupported desktop action '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;
    use wcx_config::ComputerConfig;
    use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};

    use crate::computer_controller::{
        compute_uia_tree_digest, ComputerPolicy, InputActivitySnapshot, UiaElementRef,
    };
    use crate::goal_tools::{GoalAuthoritySource, GoalTurnAuthority};
    use crate::tools::{ApprovalDecision, ApprovalHandler, ToolRegistry};

    struct CannedApprover(ApprovalDecision);

    #[async_trait(?Send)]
    impl ApprovalHandler for CannedApprover {
        async fn request(&self, _req: ApprovalRequest) -> ApprovalDecision {
            self.0
        }
    }

    struct QuietMonitor;
    impl PhysicalInputMonitor for QuietMonitor {
        fn snapshot(&self) -> InputActivitySnapshot {
            InputActivitySnapshot {
                last_input_tick: 1,
                idle_ms: 60_000,
            }
        }
    }

    struct FakeDesktopSvc {
        obs: RefCell<DesktopObservation>,
        windows: RefCell<Vec<DesktopWindowSummary>>,
        last_observed_hwnd: Rc<Cell<Option<u64>>>,
        exec_calls: Rc<Cell<usize>>,
        fail_transient: Rc<Cell<bool>>,
    }

    #[async_trait(?Send)]
    impl ComputerController for FakeDesktopSvc {
        fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
            Ok(self.windows.borrow().clone())
        }

        async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
            self.last_observed_hwnd.set(target_hwnd);
            Ok(self.obs.borrow().clone())
        }

        async fn execute(&self, _action: DesktopAction) -> Result<DesktopObservation, String> {
            self.exec_calls.set(self.exec_calls.get() + 1);
            if self.fail_transient.get() {
                return Err("UIA bridge timeout".into());
            }
            let mut next = self.obs.borrow().clone();
            next.observation_id = "dobs-after".into();
            next.screen_hash = "h-after".into();
            self.obs.replace(next.clone());
            Ok(next)
        }
    }

    fn make_reg(
        ws: PathBuf,
        approver: Option<Rc<dyn ApprovalHandler>>,
    ) -> (ToolRegistry, Rc<Cell<usize>>, Rc<Cell<bool>>) {
        let (reg, exec_calls, fail_transient, _) = make_reg_with_cfg(
            ws,
            approver,
            ComputerConfig {
                enabled: true,
                require_approval: true,
                ..ComputerConfig::default()
            },
            vec![],
        );
        (reg, exec_calls, fail_transient)
    }

    fn make_reg_with_cfg(
        ws: PathBuf,
        approver: Option<Rc<dyn ApprovalHandler>>,
        cfg: ComputerConfig,
        windows: Vec<DesktopWindowSummary>,
    ) -> (
        ToolRegistry,
        Rc<Cell<usize>>,
        Rc<Cell<bool>>,
        Rc<Cell<Option<u64>>>,
    ) {
        let elements = vec![UiaElementRef {
            ref_id: "u1".into(),
            automation_id: "OkBtn".into(),
            control_type: "ControlType.Button".into(),
            name: "OK".into(),
            bounds: [0, 0, 50, 30],
        }];
        let digest = compute_uia_tree_digest(77, "notepad.exe", "Draft", &elements);
        let obs = DesktopObservation {
            observation_id: "dobs-1".into(),
            foreground_hwnd: 77,
            process_name: "notepad.exe".into(),
            window_title: "Draft".into(),
            uia_tree_digest: digest,
            screen_hash: "h-init".into(),
            elements,
            screenshot_path: PathBuf::from("dobs-1.png"),
            window_rect: [0, 0, 1280, 800],
            timestamp_ms: 1_000,
        };
        let policy = ComputerPolicy::from_config(&cfg, &ws);
        let exec_calls = Rc::new(Cell::new(0));
        let fail_transient = Rc::new(Cell::new(false));
        let last_observed_hwnd = Rc::new(Cell::new(None));
        let svc = Rc::new(GuardedComputerController::new(
            FakeDesktopSvc {
                obs: RefCell::new(obs),
                windows: RefCell::new(windows),
                last_observed_hwnd: last_observed_hwnd.clone(),
                exec_calls: exec_calls.clone(),
                fail_transient: fail_transient.clone(),
            },
            QuietMonitor,
            policy,
        ));
        let mut ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_computer_service(svc);
        if let Some(a) = approver {
            ctx = ctx.with_approver(a);
        }
        let mut reg = ToolRegistry::empty(ctx);
        for tool in computer_tools() {
            reg.register(tool);
        }
        (reg, exec_calls, fail_transient, last_observed_hwnd)
    }

    #[tokio::test]
    async fn computer_tools_enforce_exact_approval_and_inbox_card_on_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let (reg_deny, exec_deny, _) = make_reg(
            tmp.path().to_path_buf(),
            Some(Rc::new(CannedApprover(ApprovalDecision::Deny))),
        );
        let obs_out = reg_deny.execute("computer_observe", &json!({})).await;
        assert!(obs_out.contains("dobs-1"), "{obs_out}");
        let denied = reg_deny
            .execute(
                "computer_act",
                &json!({
                    "action": "invoke_ref",
                    "expected_observation_id": "dobs-1",
                    "expected_hwnd": 77,
                    "ref_id": "u1"
                }),
            )
            .await;
        assert!(denied.contains("[L1_DESKTOP_APPROVAL_REQUIRED]"), "{denied}");
        assert_eq!(exec_deny.get(), 0);
        assert!(std::fs::read_dir(tmp.path().join(".wcx").join("inbox"))
            .unwrap()
            .next()
            .is_some());

        let (reg_ok, exec_ok, _) = make_reg(
            tmp.path().to_path_buf(),
            Some(Rc::new(CannedApprover(ApprovalDecision::Once))),
        );
        reg_ok.execute("computer_observe", &json!({})).await;
        let ok = reg_ok
            .execute_with_recovery(
                "computer_act",
                &json!({
                    "action": "invoke_ref",
                    "expected_observation_id": "dobs-1",
                    "expected_hwnd": 77,
                    "ref_id": "u1"
                }),
            )
            .await;
        assert!(ok.contains("\"screen_changed\":true"), "{ok}");
        assert_eq!(exec_ok.get(), 1);
    }

    #[tokio::test]
    async fn computer_act_never_auto_retries_and_is_blocked_on_trigger_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let (reg, exec_calls, fail_transient) = make_reg(
            tmp.path().to_path_buf(),
            Some(Rc::new(CannedApprover(ApprovalDecision::Once))),
        );
        reg.execute("computer_observe", &json!({})).await;
        fail_transient.set(true);
        let err = reg
            .execute_with_recovery(
                "computer_act",
                &json!({
                    "action": "invoke_ref",
                    "expected_observation_id": "dobs-1",
                    "expected_hwnd": 77,
                    "ref_id": "u1"
                }),
            )
            .await;
        assert!(err.contains("UIA bridge timeout"), "{err}");
        assert_eq!(exec_calls.get(), 1);
        assert_eq!(
            reg.runtime_policy("computer_act").unwrap().retry_policy,
            ToolRetryPolicy::None
        );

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
        let schemas = reg.schemas_for_query("computer");
        let names: Vec<&str> = schemas
            .iter()
            .filter_map(|s| s.pointer("/function/name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"computer_observe"));
        assert!(!names.contains(&"computer_act"));
        let blocked = reg
            .execute("computer_act", &json!({ "action": "focus_window", "hwnd": 77 }))
            .await;
        assert!(
            blocked.contains("blocked during unattended background trigger wake"),
            "{blocked}"
        );
    }

    #[tokio::test]
    async fn computer_observe_resolves_filters_and_launch_app_enforces_whitelist() {
        let tmp = tempfile::tempdir().unwrap();
        let windows = vec![
            DesktopWindowSummary {
                hwnd: 198072,
                process_name: "ms-teams.exe".into(),
                window_title: "聊天 | Internal AI R&D | Microsoft Teams".into(),
                minimized: true,
            },
            DesktopWindowSummary {
                hwnd: 3802122,
                process_name: "Feishu.exe".into(),
                window_title: "飞书".into(),
                minimized: false,
            },
        ];
        let cfg = ComputerConfig {
            enabled: true,
            require_approval: false,
            allowed_processes: vec!["ms-teams.exe".into(), "explorer.exe".into()],
            ..ComputerConfig::default()
        };
        let (reg, exec_calls, _, last_hwnd) =
            make_reg_with_cfg(tmp.path().to_path_buf(), None, cfg, windows);

        let found = reg
            .execute(
                "computer_observe",
                &json!({ "window_title_contains": "teams" }),
            )
            .await;
        assert_eq!(last_hwnd.get(), Some(198072));
        assert!(found.contains("open_windows"), "{found}");
        assert!(found.contains("ms-teams.exe"), "{found}");

        let miss = reg
            .execute(
                "computer_observe",
                &json!({ "process_name": "slack.exe" }),
            )
            .await;
        assert!(miss.contains("\"matched\":false"), "{miss}");
        assert!(miss.contains("launch_app"), "{miss}");

        let blocked_launch = reg
            .execute(
                "computer_act",
                &json!({ "action": "launch_app", "app_name": "cmd.exe" }),
            )
            .await;
        assert!(blocked_launch.contains("Error:"), "{blocked_launch}");
        assert_eq!(exec_calls.get(), 0);

        let ok_launch = reg
            .execute(
                "computer_act",
                &json!({ "action": "launch_app", "app_name": "ms-teams.exe" }),
            )
            .await;
        assert!(ok_launch.contains("\"status\":\"ok\""), "{ok_launch}");
        assert_eq!(exec_calls.get(), 1);
    }

    #[test]
    fn format_desktop_observation_compacts_large_trees_and_keeps_newest_text() {
        let mut elements = Vec::new();
        for i in 1..=398 {
            let name = if i % 2 == 0 {
                format!("重复的旧消息内容 #{i} {}", "x".repeat(40))
            } else {
                "重复的固定标签".to_string()
            };
            elements.push(UiaElementRef {
                ref_id: format!("u{i}"),
                automation_id: String::new(),
                control_type: "ControlType.Text".into(),
                name,
                bounds: [0, i, 200, i + 20],
            });
        }
        elements.push(UiaElementRef {
            ref_id: "u399".into(),
            automation_id: "send-btn".into(),
            control_type: "ControlType.Button".into(),
            name: "发送消息".into(),
            bounds: [10, 20, 80, 50],
        });
        elements.push(UiaElementRef {
            ref_id: "u400".into(),
            automation_id: String::new(),
            control_type: "ControlType.Text".into(),
            name: "最新消息：已经培训完了 完结撒花".into(),
            bounds: [10, 60, 400, 90],
        });
        let obs = DesktopObservation {
            observation_id: "dobs-big".into(),
            foreground_hwnd: 198072,
            process_name: "ms-teams.exe".into(),
            window_title: "Microsoft Teams".into(),
            uia_tree_digest: "abc".into(),
            screen_hash: "def".into(),
            elements,
            screenshot_path: PathBuf::from("dobs-big.png"),
            window_rect: [0, 0, 1920, 1080],
            timestamp_ms: 1_000,
        };
        let formatted = format_desktop_observation(&obs);
        let serialized = formatted.to_string();
        assert!(serialized.len() < 12_000, "too large: {} bytes", serialized.len());
        assert_eq!(formatted["total_elements_captured"], 400);
        let vt = formatted["visible_text"].as_str().unwrap();
        assert!(vt.contains("最新消息：已经培训完了 完结撒花"), "{vt}");
        let elems = formatted["elements"].as_array().unwrap();
        assert_eq!(elems.len(), 1);
        assert!(elems[0].as_str().unwrap().contains("u399 [Button] 发送消息"));
    }

    #[tokio::test]
    async fn format_prioritizes_edit_controls_and_type_text_executes() {
        let mut elements = Vec::new();
        for i in 1..=80 {
            elements.push(UiaElementRef {
                ref_id: format!("u{i}"),
                automation_id: String::new(),
                control_type: "ControlType.Button".into(),
                name: format!("普通按钮 {i}"),
                bounds: [0, i, 60, i + 20],
            });
        }
        elements.push(UiaElementRef {
            ref_id: "u399".into(),
            automation_id: "chat-input".into(),
            control_type: "ControlType.Edit".into(),
            name: "键入消息".into(),
            bounds: [800, 1650, 2600, 1750],
        });
        let obs = DesktopObservation {
            observation_id: "dobs-edit".into(),
            foreground_hwnd: 198072,
            process_name: "ms-teams.exe".into(),
            window_title: "Teams".into(),
            uia_tree_digest: "abc".into(),
            screen_hash: "def".into(),
            elements,
            screenshot_path: PathBuf::from("dobs-edit.png"),
            window_rect: [0, 0, 1920, 1080],
            timestamp_ms: 1_000,
        };
        let formatted = format_desktop_observation(&obs);
        let elems = formatted["elements"].as_array().unwrap();
        assert_eq!(elems.len(), MAX_COMPACT_ELEMENTS);
        assert!(elems[0].as_str().unwrap().contains("u399 [Edit] 键入消息"));

        let tmp = tempfile::tempdir().unwrap();
        let (reg, exec_calls, _, _) = make_reg_with_cfg(
            tmp.path().to_path_buf(),
            None,
            ComputerConfig {
                enabled: true,
                require_approval: false,
                ..ComputerConfig::default()
            },
            vec![],
        );
        reg.execute("computer_observe", &json!({})).await;
        let out = reg
            .execute(
                "computer_act",
                &json!({
                    "action": "type_text",
                    "expected_observation_id": "dobs-1",
                    "expected_hwnd": 77,
                    "text": "老登起飞",
                    "press_enter": true
                }),
            )
            .await;
        assert!(out.contains("\"status\":\"ok\""), "{out}");
        assert_eq!(exec_calls.get(), 1);
    }

    #[tokio::test]
    async fn computer_observe_reports_is_foreground_false_for_background_window() {
        struct BgCheckDesktop {
            obs: DesktopObservation,
        }
        #[async_trait(?Send)]
        impl ComputerController for BgCheckDesktop {
            fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
                Some((999, "chrome.exe".into(), "Gmail".into()))
            }
            async fn observe(&self, _target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
            async fn execute(&self, _action: DesktopAction) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().to_path_buf();
        let obs = DesktopObservation {
            observation_id: "dobs-bg".into(),
            foreground_hwnd: 198072,
            process_name: "ms-teams.exe".into(),
            window_title: "Teams".into(),
            uia_tree_digest: "abc".into(),
            screen_hash: "def".into(),
            elements: Vec::new(),
            screenshot_path: PathBuf::from("dobs-bg.png"),
            window_rect: [0, 0, 1920, 1080],
            timestamp_ms: 1_000,
        };
        let cfg = ComputerConfig {
            enabled: true,
            require_approval: false,
            ..ComputerConfig::default()
        };
        let svc = Rc::new(GuardedComputerController::new(
            BgCheckDesktop { obs },
            QuietMonitor,
            ComputerPolicy::from_config(&cfg, &ws),
        ));
        let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_computer_service(svc);
        let mut reg = ToolRegistry::empty(ctx);
        for tool in computer_tools() {
            reg.register(tool);
        }

        let out = reg
            .execute("computer_observe", &json!({ "target_hwnd": 198072 }))
            .await;
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["is_foreground"], false);
        assert_eq!(parsed["actual_foreground_hwnd"], 999);
        assert_eq!(parsed["actual_foreground_process"], "chrome.exe");
    }
}
