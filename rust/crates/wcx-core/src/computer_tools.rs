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

use std::path::{Path, PathBuf};
use std::rc::Rc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use crate::computer_controller::{
    compact_cjk_ocr_spaces, find_installed_apps, find_matching_window, issue_exact_approval,
    ActionApprovalToken, ComputerController, ComputerGuardError, DesktopAction,
    DesktopExecutionOutcome, DesktopObservation, DesktopWindowSummary, GuardedComputerController,
    InstalledAppEntry, OcrLine, PhysicalInputMonitor,
};
use crate::tools::{
    ApprovalRequest, Tool, ToolContext, ToolDuplicatePolicy, ToolRetryPolicy, ToolRuntimePolicy,
};

const MAX_VL_SCREENSHOT_BYTES: usize = 6 * 1024 * 1024;
const MAX_APPS_RETURNED: usize = 50;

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
    async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
        Ok(Vec::new())
    }
    fn is_installed_app_allowed(&self, _entry: &InstalledAppEntry) -> bool {
        false
    }
    fn evidence_dir(&self) -> Option<PathBuf> {
        None
    }
    async fn ocr_screenshot(&self, _path: &Path) -> Result<Vec<OcrLine>, String> {
        Ok(Vec::new())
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

    async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
        self.discover_apps_guarded().await
    }

    fn is_installed_app_allowed(&self, entry: &InstalledAppEntry) -> bool {
        self.policy().is_installed_app_allowed(entry)
    }

    fn evidence_dir(&self) -> Option<PathBuf> {
        Some(self.policy().evidence_dir.clone())
    }

    async fn ocr_screenshot(&self, path: &Path) -> Result<Vec<OcrLine>, String> {
        self.ocr_screenshot_guarded(path).await
    }
}

pub fn computer_tools() -> Vec<Box<dyn Tool>> {
    vec![
        Box::new(ComputerObserveTool),
        Box::new(ComputerActTool),
        Box::new(ComputerAppsTool),
        Box::new(ComputerInspectScreenTool),
    ]
}

pub struct ComputerObserveTool;
pub struct ComputerActTool;
pub struct ComputerAppsTool;
pub struct ComputerInspectScreenTool;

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

/// Return `true` when the UIA control tree is too sparse to rely on alone
/// (e.g. canvas/self-drawn apps, WeChat PC, image messages, or web popups).
pub fn is_uia_observation_sparse(obs: &DesktopObservation) -> bool {
    if obs.elements.len() < 8 {
        return true;
    }
    let mut has_interactive = false;
    let mut total_label_chars = 0usize;
    for el in &obs.elements {
        let short_type = el
            .control_type
            .strip_prefix("ControlType.")
            .unwrap_or(el.control_type.as_str());
        if is_interactive_control_type(short_type) {
            has_interactive = true;
        }
        total_label_chars += el.name.trim().chars().count();
    }
    !has_interactive && total_label_chars < 80
}

/// Parse `(width, height)` from a PNG file header (IHDR chunk).
pub fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[0..8] != PNG_SIG || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height))
}

/// Map a VL-localized point onto DPI-exact desktop screen coordinates using `window_rect`.
/// When `normalized_1000` is true, `(img_x, img_y)` are interpreted in `[0, 1000]`.
pub fn map_image_point_to_screen(
    img_x: f64,
    img_y: f64,
    img_w: u32,
    img_h: u32,
    window_rect: [i32; 4],
    normalized_1000: bool,
) -> Option<(i32, i32)> {
    let win_w = window_rect[2].saturating_sub(window_rect[0]);
    let win_h = window_rect[3].saturating_sub(window_rect[1]);
    if win_w <= 0 || win_h <= 0 || img_w == 0 || img_h == 0 {
        return None;
    }
    if !img_x.is_finite() || !img_y.is_finite() {
        return None;
    }
    let (rx, ry) = if normalized_1000 {
        ((img_x / 1000.0).clamp(0.0, 1.0), (img_y / 1000.0).clamp(0.0, 1.0))
    } else {
        (
            (img_x / img_w as f64).clamp(0.0, 1.0),
            (img_y / img_h as f64).clamp(0.0, 1.0),
        )
    };
    let sx = window_rect[0] + (rx * win_w as f64).round() as i32;
    let sy = window_rect[1] + (ry * win_h as f64).round() as i32;
    Some((sx, sy))
}

/// Extract optional VL-reported coordinate JSON (`{"x": ..., "y": ..., "coord_space": ...}`)
/// from model text (including inside fenced code blocks).
/// Returns `(x, y, normalized_1000)`.
pub fn extract_vl_point_coords(text: &str) -> Option<(f64, f64, bool)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth = 0usize;
            let mut end = None;
            let mut j = i;
            let mut in_str = false;
            let mut escape = false;
            while j < bytes.len() {
                let b = bytes[j];
                if in_str {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = Some(j);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
            if let Some(end_idx) = end {
                let slice = &text[i..=end_idx];
                if let Ok(val) = serde_json::from_str::<Value>(slice) {
                    if let (Some(x), Some(y)) = (
                        val.get("x").and_then(Value::as_f64),
                        val.get("y").and_then(Value::as_f64),
                    ) {
                        let normalized_1000 = val
                            .get("coord_space")
                            .and_then(Value::as_str)
                            .map(|s| !s.eq_ignore_ascii_case("image_pixels"))
                            .unwrap_or(true);
                        return Some((x, y, normalized_1000));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn path_within_allowed_roots(path: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    let canon = path.canonicalize().ok()?;
    for root in roots {
        if let Ok(canon_root) = root.canonicalize() {
            if canon.starts_with(&canon_root) {
                return Some(canon);
            }
        }
    }
    None
}

/// Find the best matching OCR line for `locate_target` (case-insensitive and CJK-space-insensitive).
pub fn find_ocr_target_line<'a>(lines: &'a [OcrLine], target: &str) -> Option<&'a OcrLine> {
    let needle = compact_cjk_ocr_spaces(target).to_lowercase();
    if needle.is_empty() {
        return None;
    }
    let mut best: Option<(u32, &'a OcrLine)> = None;
    for line in lines {
        let text = compact_cjk_ocr_spaces(&line.text).to_lowercase();
        if text.is_empty() {
            continue;
        }
        let score = if text == needle {
            100
        } else if text.starts_with(&needle) {
            80
        } else if text.contains(&needle) {
            60
        } else if text.chars().count() >= 2 && needle.contains(&text) {
            40
        } else {
            0
        };
        if score > 0 && best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, line));
        }
    }
    best.map(|(_, line)| line)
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
        "window_rect": obs.window_rect,
        "uia_sparse": is_uia_observation_sparse(obs),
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
                    if is_uia_observation_sparse(&obs) {
                        let hint = if ctx.vision_provider.is_some() {
                            "UIA control tree is sparse; call computer_inspect_screen(question=..., locate_target=...) for VL vision reading or offline Windows OCR with DPI-exact coordinates."
                        } else {
                            "UIA control tree is sparse; call computer_inspect_screen(question=..., locate_target=...) to extract text and DPI-exact click coordinates via built-in offline Windows OCR (no VL key required)."
                        };
                        obj.insert("vision_hint".to_string(), json!(hint));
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

#[async_trait(?Send)]
impl Tool for ComputerAppsTool {
    fn name(&self) -> &str {
        "computer_apps"
    }

    fn description(&self) -> &str {
        "Discover installed Windows desktop applications from Start Menu shortcuts, Registry App Paths, and MSIX/UWP Get-StartApps. Supports bilingual CN/EN queries (e.g. '微信', 'Teams', '记事本', 'Excel') and reports whether each app is permitted by computer.allowed_processes for computer_act(action='launch_app')."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Optional CN/EN app name or process query (e.g. '微信', 'Microsoft Teams', 'notepad')." },
                "limit": { "type": "integer", "description": "Max apps to return (default 20, range 1..=50)." },
                "allowed_only": { "type": "boolean", "description": "If true, return only apps permitted by computer.allowed_processes (default false)." }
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
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, MAX_APPS_RETURNED as u64) as usize;
        let allowed_only = args
            .get("allowed_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let all_apps = match svc.discover_apps().await {
            Ok(apps) => apps,
            Err(err) => return format!("Error: failed to discover installed apps: {err}"),
        };
        let candidates = find_installed_apps(&all_apps, query, MAX_APPS_RETURNED);
        let mut results = Vec::new();
        for app in candidates {
            let allowed = svc.is_installed_app_allowed(app);
            if allowed_only && !allowed {
                continue;
            }
            results.push(json!({
                "display_name": app.display_name,
                "process_name": app.process_name,
                "launch_kind": app.launch_kind,
                "launch_target": app.launch_target,
                "source": app.source,
                "allowed": allowed,
            }));
            if results.len() >= limit {
                break;
            }
        }
        json!({
            "count": results.len(),
            "apps": results,
            "hint": "Call computer_act(action='launch_app', app_name=...) using an app with allowed=true.",
        })
        .to_string()
    }
}

#[async_trait(?Send)]
impl Tool for ComputerInspectScreenTool {
    fn name(&self) -> &str {
        "computer_inspect_screen"
    }

    fn description(&self) -> &str {
        "Inspect a desktop screenshot when computer_observe reports uia_sparse=true (canvas apps, WeChat PC, popups, images). mode='auto' (default) uses the configured VL model if available, otherwise falls back automatically to free built-in offline Windows WinRT OCR (no API key required). Optionally pass locate_target to return DPI-exact screen coordinates mapped_point {x, y} for computer_act(action='click_point')."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "question": { "type": "string", "description": "What to read, analyze, or verify in the screenshot." },
                "mode": { "type": "string", "enum": ["auto", "ocr", "vl"], "description": "Inspection backend: 'auto' uses VL if configured else free offline Windows OCR; 'ocr' forces local Windows OCR; 'vl' forces configured VL model." },
                "locate_target": { "type": "string", "description": "Optional UI element label/description to locate; returns mapped_point {x, y} in DPI-exact screen coordinates." },
                "screenshot_path": { "type": "string", "description": "Optional PNG screenshot path inside the evidence dir or workspace (defaults to the latest computer_observe screenshot)." },
                "refresh_observe": { "type": "boolean", "description": "If true, capture a fresh computer_observe screenshot first (default false)." },
                "target_hwnd": { "type": "integer", "description": "Optional target window HWND when refresh_observe=true." },
                "process_name": { "type": "string", "description": "Optional process filter when refresh_observe=true." },
                "window_title_contains": { "type": "string", "description": "Optional window title filter when refresh_observe=true." }
            },
            "required": ["question"]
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
        let question = match required_str(args, "question") {
            Ok(q) => q,
            Err(err) => return format!("Error: {err}"),
        };
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "auto".to_string());
        if !matches!(mode.as_str(), "auto" | "ocr" | "vl") {
            return format!("Error: unsupported mode '{mode}'; expected 'auto', 'ocr', or 'vl'.");
        }
        let use_vl = match mode.as_str() {
            "ocr" => false,
            "vl" => {
                if ctx.vision_provider.is_none() {
                    return "Error: no VL vision model is configured for mode='vl'. Use mode='auto' or 'ocr' for free offline Windows OCR, or configure vl_model (plus vl_base_url / vl_api_key) in Settings -> 连接与媒体.".to_string();
                }
                true
            }
            _ => ctx.vision_provider.is_some(),
        };

        let locate_target = args
            .get("locate_target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let refresh = args
            .get("refresh_observe")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let obs = if refresh || (args.get("screenshot_path").is_none() && svc.last_observation().is_none()) {
            let explicit_hwnd = args.get("target_hwnd").and_then(Value::as_u64);
            let proc_filter = args
                .get("process_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let title_filter = args
                .get("window_title_contains")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let target_hwnd = if let Some(h) = explicit_hwnd {
                Some(h)
            } else if proc_filter.is_some() || title_filter.is_some() {
                svc.list_windows()
                    .ok()
                    .and_then(|wins| find_matching_window(&wins, proc_filter, title_filter).map(|w| w.hwnd))
            } else {
                None
            };
            match svc.observe(target_hwnd).await {
                Ok(o) => Some(o),
                Err(err) => return format!("Error: failed to observe window before vision inspect: {err}"),
            }
        } else {
            svc.last_observation()
        };

        let raw_shot_path = match args
            .get("screenshot_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => PathBuf::from(p),
            None => match &obs {
                Some(o) if !o.screenshot_path.as_os_str().is_empty() => o.screenshot_path.clone(),
                _ => {
                    return "Error: no screenshot available; call computer_observe first or pass refresh_observe=true."
                        .to_string();
                }
            },
        };

        let mut allowed_roots = vec![ctx.workspace.clone()];
        if let Some(ev_dir) = svc.evidence_dir() {
            allowed_roots.push(ev_dir);
        }
        let Some(safe_shot_path) = path_within_allowed_roots(&raw_shot_path, &allowed_roots) else {
            return format!(
                "Error: screenshot_path '{}' is outside the computer evidence dir and workspace.",
                raw_shot_path.display()
            );
        };

        let bytes = match std::fs::read(&safe_shot_path) {
            Ok(b) => b,
            Err(err) => return format!("Error: failed to read screenshot '{}': {err}", safe_shot_path.display()),
        };
        if bytes.is_empty() {
            return "Error: screenshot is empty (window may be occluded and PrintWindow failed). Bring the window to the front first."
                .to_string();
        }
        if bytes.len() > MAX_VL_SCREENSHOT_BYTES {
            return format!(
                "Error: screenshot exceeds {} MB limit ({} bytes).",
                MAX_VL_SCREENSHOT_BYTES / (1024 * 1024),
                bytes.len()
            );
        }
        let Some((img_w, img_h)) = parse_png_dimensions(&bytes) else {
            return "Error: screenshot is not a valid PNG image.".to_string();
        };
        let window_rect = obs.as_ref().map(|o| o.window_rect).unwrap_or([0, 0, 0, 0]);

        if !use_vl {
            let lines = match svc.ocr_screenshot(&safe_shot_path).await {
                Ok(l) => l,
                Err(err) => return format!("Error: offline Windows OCR failed: {err}"),
            };
            let mut ocr_text_parts = Vec::with_capacity(lines.len());
            let mut ocr_lines = Vec::new();
            let mut used_chars = 0usize;
            for line in lines.iter().take(120) {
                let text = compact_cjk_ocr_spaces(&line.text);
                if text.is_empty() {
                    continue;
                }
                if used_chars + text.chars().count() > 6_000 && !ocr_text_parts.is_empty() {
                    break;
                }
                used_chars += text.chars().count();
                ocr_text_parts.push(text.clone());
                let cx = (line.bounds[0] as f64 + line.bounds[2] as f64) / 2.0;
                let cy = (line.bounds[1] as f64 + line.bounds[3] as f64) / 2.0;
                if let Some((sx, sy)) =
                    map_image_point_to_screen(cx, cy, img_w, img_h, window_rect, false)
                {
                    ocr_lines.push(format!("{text} @ ({sx},{sy})"));
                } else {
                    ocr_lines.push(format!(
                        "{text} [{},{},{},{}]",
                        line.bounds[0], line.bounds[1], line.bounds[2], line.bounds[3]
                    ));
                }
            }
            let mut out = json!({
                "status": "ok",
                "backend": "windows_ocr",
                "observation_id": obs.as_ref().map(|o| o.observation_id.as_str()),
                "foreground_hwnd": obs.as_ref().map(|o| o.foreground_hwnd),
                "window_rect": window_rect,
                "image_size": [img_w, img_h],
                "screenshot_path": safe_shot_path,
                "line_count": lines.len(),
                "ocr_text": ocr_text_parts.join("\n"),
                "ocr_lines": ocr_lines,
                "hint": "Use computer_act(action='click_point', x=..., y=...) with mapped_point or line coordinates.",
            });
            if let Some(target) = locate_target {
                if let Some(matched) = find_ocr_target_line(&lines, target) {
                    let cx = (matched.bounds[0] as f64 + matched.bounds[2] as f64) / 2.0;
                    let cy = (matched.bounds[1] as f64 + matched.bounds[3] as f64) / 2.0;
                    if let Some((sx, sy)) =
                        map_image_point_to_screen(cx, cy, img_w, img_h, window_rect, false)
                    {
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert(
                                "mapped_point".to_string(),
                                json!({
                                    "x": sx,
                                    "y": sy,
                                    "matched_text": compact_cjk_ocr_spaces(&matched.text),
                                    "method": "windows_ocr",
                                }),
                            );
                        }
                    }
                }
            }
            return out.to_string();
        }

        let Some(vision) = ctx.vision_provider.clone() else {
            return "Error: no VL vision model is configured for mode='vl'.".to_string();
        };

        let b64 = BASE64_STANDARD.encode(&bytes);
        let data_url = format!("data:image/png;base64,{b64}");
        let system_prompt = "You are a precise desktop UI vision inspector. Answer concisely and factually based strictly on visible pixels in the screenshot. Never fabricate hidden text.";
        let user_prompt = if let Some(target) = locate_target {
            format!(
                "{question}\n\nAlso locate this UI element: \"{target}\".\nIf visible, append a single JSON object on its own line with normalized coordinates in 0..1000 relative to the image width/height:\n{{\"x\": <0..1000>, \"y\": <0..1000>, \"coord_space\": \"normalized_1000\"}}"
            )
        } else {
            question
        };
        let messages = vec![
            json!({
                "role": "system",
                "content": system_prompt,
            }),
            json!({
                "role": "user",
                "content": [
                    { "type": "text", "text": user_prompt },
                    { "type": "image_url", "image_url": { "url": data_url } }
                ]
            }),
        ];
        let resp = vision.chat(&messages, &[], None).await;
        let analysis = resp.content.trim().to_string();
        if analysis.is_empty() {
            return "Error: vision model returned an empty response.".to_string();
        }

        let mut out = json!({
            "status": "ok",
            "backend": "vl",
            "model": vision.model(),
            "observation_id": obs.as_ref().map(|o| o.observation_id.as_str()),
            "foreground_hwnd": obs.as_ref().map(|o| o.foreground_hwnd),
            "window_rect": window_rect,
            "image_size": [img_w, img_h],
            "screenshot_path": safe_shot_path,
            "analysis": analysis,
        });
        if locate_target.is_some() {
            if let Some((lx, ly, normalized_1000)) = extract_vl_point_coords(&analysis) {
                if let Some((sx, sy)) = map_image_point_to_screen(
                    lx,
                    ly,
                    img_w,
                    img_h,
                    window_rect,
                    normalized_1000,
                ) {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert(
                            "mapped_point".to_string(),
                            json!({
                                "x": sx,
                                "y": sy,
                                "raw_x": lx,
                                "raw_y": ly,
                                "coord_space": if normalized_1000 { "normalized_1000" } else { "image_pixels" },
                            }),
                        );
                    }
                }
            }
        }
        out.to_string()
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

    struct FakeVisionProvider {
        model_name: String,
        reply: String,
        saw_image: Rc<Cell<bool>>,
    }

    #[async_trait(?Send)]
    impl crate::Provider for FakeVisionProvider {
        fn model(&self) -> &str {
            &self.model_name
        }
        async fn chat(
            &self,
            messages: &[Value],
            _tools: &[Value],
            _reasoning: Option<&str>,
        ) -> wcx_provider::ModelResponse {
            let has_img = messages.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|b| {
                            b.get("image_url")
                                .and_then(|u| u.get("url"))
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.starts_with("data:image/png;base64,"))
                        })
                    })
            });
            self.saw_image.set(has_img);
            wcx_provider::ModelResponse {
                content: self.reply.clone(),
                finish_reason: "stop".into(),
                ..Default::default()
            }
        }
    }

    fn make_minimal_png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(24);
        bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes
    }

    #[test]
    fn png_dimension_parser_and_hidpi_screen_coordinate_mapping() {
        let png = make_minimal_png(1920, 1080);
        assert_eq!(parse_png_dimensions(&png), Some((1920, 1080)));
        assert_eq!(parse_png_dimensions(b"not-a-png"), None);

        // 200% HiDPI window located at (100, 200) with physical size 2400x1600,
        // while screenshot was downscaled to 1920x1280.
        let rect = [100, 200, 2500, 1800];
        assert_eq!(
            map_image_point_to_screen(500.0, 250.0, 1920, 1280, rect, true),
            Some((1300, 600))
        );
        assert_eq!(
            map_image_point_to_screen(960.0, 320.0, 1920, 1280, rect, false),
            Some((1300, 600))
        );
        assert_eq!(
            extract_vl_point_coords("点击这里\n```json\n{\"x\": 512, \"y\": 780, \"coord_space\": \"normalized_1000\"}\n```"),
            Some((512.0, 780.0, true))
        );
    }

    #[tokio::test]
    async fn computer_apps_tool_lists_discovered_apps_with_whitelist_flags() {
        struct AppListDesktop {
            obs: DesktopObservation,
        }
        #[async_trait(?Send)]
        impl ComputerController for AppListDesktop {
            async fn observe(&self, _target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
            async fn execute(&self, _action: DesktopAction) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
            async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
                Ok(vec![
                    InstalledAppEntry {
                        display_name: "微信".into(),
                        process_name: "WeChat.exe".into(),
                        launch_target: r"C:\WeChat\WeChat.exe".into(),
                        launch_kind: "exe".into(),
                        source: "start_menu".into(),
                    },
                    InstalledAppEntry {
                        display_name: "记事本".into(),
                        process_name: "notepad.exe".into(),
                        launch_target: r"C:\Windows\notepad.exe".into(),
                        launch_kind: "exe".into(),
                        source: "app_paths".into(),
                    },
                ])
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().to_path_buf();
        let obs = DesktopObservation {
            observation_id: "dobs-apps".into(),
            foreground_hwnd: 1,
            process_name: "notepad.exe".into(),
            window_title: "Draft".into(),
            uia_tree_digest: "d".into(),
            screen_hash: "s".into(),
            elements: Vec::new(),
            screenshot_path: PathBuf::new(),
            window_rect: [0, 0, 1000, 800],
            timestamp_ms: 1,
        };
        let cfg = ComputerConfig {
            enabled: true,
            allowed_processes: vec!["notepad.exe".into()],
            require_approval: false,
            ..ComputerConfig::default()
        };
        let svc = Rc::new(GuardedComputerController::new(
            AppListDesktop { obs },
            QuietMonitor,
            ComputerPolicy::from_config(&cfg, &ws),
        ));
        let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_computer_service(svc);
        let mut reg = ToolRegistry::empty(ctx);
        for tool in computer_tools() {
            reg.register(tool);
        }

        let out = reg.execute("computer_apps", &json!({})).await;
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["count"], 2);
        let apps = parsed["apps"].as_array().unwrap();
        let wechat = apps.iter().find(|a| a["process_name"] == "WeChat.exe").unwrap();
        let notepad = apps.iter().find(|a| a["process_name"] == "notepad.exe").unwrap();
        assert_eq!(wechat["allowed"], false);
        assert_eq!(notepad["allowed"], true);
    }

    #[tokio::test]
    async fn computer_observe_flags_sparse_uia_and_inspect_screen_uses_vl_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().to_path_buf();
        let outside = tempfile::tempdir().unwrap();
        let outside_png = outside.path().join("secret.png");
        std::fs::write(&outside_png, make_minimal_png(100, 100)).unwrap();

        let ev_dir = ws.join("evidence");
        std::fs::create_dir_all(&ev_dir).unwrap();
        let shot = ev_dir.join("sparse.png");
        std::fs::write(&shot, make_minimal_png(1000, 800)).unwrap();

        struct SparseDesktop {
            obs: DesktopObservation,
        }
        #[async_trait(?Send)]
        impl ComputerController for SparseDesktop {
            async fn observe(&self, _target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
            async fn execute(&self, _action: DesktopAction) -> Result<DesktopObservation, String> {
                Ok(self.obs.clone())
            }
            async fn ocr_screenshot(&self, _path: &Path) -> Result<Vec<OcrLine>, String> {
                Ok(vec![
                    OcrLine {
                        text: "聊 天 记 录".into(),
                        bounds: [100, 100, 300, 140],
                    },
                    OcrLine {
                        text: "发 送 Send".into(),
                        bounds: [400, 380, 600, 420],
                    },
                ])
            }
        }

        let obs = DesktopObservation {
            observation_id: "dobs-sparse".into(),
            foreground_hwnd: 55,
            process_name: "WeChat.exe".into(),
            window_title: "微信".into(),
            uia_tree_digest: "d".into(),
            screen_hash: "s".into(),
            elements: Vec::new(),
            screenshot_path: shot.clone(),
            window_rect: [200, 100, 1200, 900],
            timestamp_ms: 1,
        };
        let cfg = ComputerConfig {
            enabled: true,
            evidence_dir: Some(ev_dir),
            require_approval: false,
            ..ComputerConfig::default()
        };
        let svc = Rc::new(GuardedComputerController::new(
            SparseDesktop { obs },
            QuietMonitor,
            ComputerPolicy::from_config(&cfg, &ws),
        ));

        // 1. Without VL provider: observe flags sparse and points to offline OCR;
        //    mode="auto" falls back cleanly to Windows OCR and maps click coordinates;
        //    mode="vl" still reports missing VL config explicitly.
        let ctx_no_vl = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_computer_service(svc.clone());
        let mut reg_no_vl = ToolRegistry::empty(ctx_no_vl);
        for tool in computer_tools() {
            reg_no_vl.register(tool);
        }
        let obs_no_vl: Value =
            serde_json::from_str(&reg_no_vl.execute("computer_observe", &json!({})).await).unwrap();
        assert_eq!(obs_no_vl["uia_sparse"], true);
        assert!(obs_no_vl["vision_hint"].as_str().unwrap().contains("Windows OCR"));

        let ocr_out: Value = serde_json::from_str(
            &reg_no_vl
                .execute(
                    "computer_inspect_screen",
                    &json!({
                        "question": "读取窗口内容并定位发送按钮",
                        "locate_target": "发送",
                    }),
                )
                .await,
        )
        .unwrap();
        assert_eq!(ocr_out["status"], "ok");
        assert_eq!(ocr_out["backend"], "windows_ocr");
        assert_eq!(ocr_out["line_count"], 2);
        assert!(ocr_out["ocr_text"].as_str().unwrap().contains("发送 Send"));
        assert_eq!(ocr_out["mapped_point"]["x"], 700);
        assert_eq!(ocr_out["mapped_point"]["y"], 500);
        assert_eq!(ocr_out["mapped_point"]["method"], "windows_ocr");

        let missing_err = reg_no_vl
            .execute(
                "computer_inspect_screen",
                &json!({ "question": "有什么按钮", "mode": "vl" }),
            )
            .await;
        assert!(missing_err.contains("no VL vision model"), "{missing_err}");

        // 2. With VL provider: blocks outside paths, calls VL, and maps coordinates to screen.
        let saw_image = Rc::new(Cell::new(false));
        let vp: Rc<dyn crate::Provider> = Rc::new(FakeVisionProvider {
            model_name: "qwen-vl-max".into(),
            reply: "看到发送按钮在右下角\n{\"x\": 500, \"y\": 500, \"coord_space\": \"normalized_1000\"}".into(),
            saw_image: saw_image.clone(),
        });
        let ctx_vl = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
            .with_computer_service(svc)
            .with_vision_provider(vp);
        let mut reg_vl = ToolRegistry::empty(ctx_vl);
        for tool in computer_tools() {
            reg_vl.register(tool);
        }
        let blocked = reg_vl
            .execute(
                "computer_inspect_screen",
                &json!({
                    "question": "读取",
                    "screenshot_path": outside_png.display().to_string(),
                }),
            )
            .await;
        assert!(blocked.contains("outside the computer evidence dir"), "{blocked}");

        let ok_out: Value = serde_json::from_str(
            &reg_vl
                .execute(
                    "computer_inspect_screen",
                    &json!({
                        "question": "找到发送按钮",
                        "locate_target": "发送按钮",
                    }),
                )
                .await,
        )
        .unwrap();
        assert_eq!(ok_out["status"], "ok");
        assert!(saw_image.get());
        assert_eq!(ok_out["mapped_point"]["x"], 700);
        assert_eq!(ok_out["mapped_point"]["y"], 500);
    }
}
