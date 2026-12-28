//! Controlled Computer Use (Windows UI Automation + screenshot evidence) with
//! NOCA model-external guardrails and zero-latency physical input preemption.
//!
//! Security invariants enforced outside the model:
//! 1. Physical input preemption: if the user moved the mouse or pressed a key
//!    within `physical_preempt_ms` (or `last_input_tick` advanced since observe),
//!    desktop actions immediately yield with [`ComputerGuardError::HumanPreempted`].
//! 2. Protected window blacklist: password managers, UAC, Windows Security,
//!    Credential Manager, system admin consoles, and unauthorized terminals are
//!    hard-blocked regardless of model prompt.
//! 3. Focus, UIA tree, and screen-hash binding: mutating actions verify
//!    `foreground_hwnd`, `uia_tree_digest`, and `screen_hash` right before
//!    execution via live re-observation.
//! 4. Exact-Call Approval bound to observation state: when `require_approval`
//!    is true (default), mutating actions require an [`ActionApprovalToken`]
//!    whose `action_digest`, `observation_id`, and `expected_hwnd` still match
//!    the live desktop; any drift invalidates approval as [`ComputerGuardError::ApprovalStale`].
//! 5. Dangerous hotkeys and credential text are blocked deterministically.
//! 6. Evidence-gated completion: every completed observation/action must carry
//!    a non-empty screenshot path plus before/after state diffs.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wcx_config::ComputerConfig;

use crate::personal_profile::contains_sensitive_secret;

const RECONCILE_OBSERVE_TIMEOUT_MS: u64 = 2_000;
static COMP_OBS_SEQ: AtomicU64 = AtomicU64::new(1);

// ── Public Data Contracts (Roadmap §4.4) ─────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaElementRef {
    pub ref_id: String,
    pub automation_id: String,
    pub control_type: String,
    pub name: String,
    pub bounds: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopWindowSummary {
    pub hwnd: u64,
    pub process_name: String,
    pub window_title: String,
    pub minimized: bool,
}

/// Discovered Windows desktop application (Start Menu `.lnk`, Registry `App Paths`,
/// or MSIX/UWP `Get-StartApps` entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppEntry {
    pub display_name: String,
    pub process_name: String,
    pub launch_target: String,
    /// `"exe"` | `"app_id"` | `"uri"`
    pub launch_kind: String,
    /// `"start_menu"` | `"app_paths"` | `"start_apps"` | `"running"`
    pub source: String,
}

/// One text line recognized by offline Windows WinRT OCR with image-pixel bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    /// `[left, top, right, bottom]` in captured image pixels.
    pub bounds: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopObservation {
    pub observation_id: String,
    pub foreground_hwnd: u64,
    pub process_name: String,
    pub window_title: String,
    pub uia_tree_digest: String,
    pub screen_hash: String,
    pub elements: Vec<UiaElementRef>,
    pub screenshot_path: PathBuf,
    #[serde(default)]
    pub window_rect: [i32; 4],
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DesktopAction {
    FocusWindow {
        hwnd: u64,
    },
    LaunchApp {
        app_name: String,
    },
    InvokeRef {
        expected_observation_id: String,
        expected_hwnd: u64,
        ref_id: String,
    },
    SetTextRef {
        expected_observation_id: String,
        expected_hwnd: u64,
        ref_id: String,
        text: String,
        #[serde(default)]
        press_enter: bool,
    },
    TypeText {
        expected_observation_id: String,
        expected_hwnd: u64,
        text: String,
        press_enter: bool,
    },
    ClickPoint {
        expected_observation_id: String,
        expected_hwnd: u64,
        x: i32,
        y: i32,
        double: bool,
    },
    Hotkey {
        expected_observation_id: String,
        expected_hwnd: u64,
        keys: Vec<String>,
    },
    Scroll {
        expected_observation_id: String,
        expected_hwnd: u64,
        delta_y: i32,
    },
}

impl DesktopAction {
    pub fn expected_observation_id(&self) -> Option<&str> {
        match self {
            Self::FocusWindow { .. } | Self::LaunchApp { .. } => None,
            Self::InvokeRef {
                expected_observation_id,
                ..
            }
            | Self::SetTextRef {
                expected_observation_id,
                ..
            }
            | Self::TypeText {
                expected_observation_id,
                ..
            }
            | Self::ClickPoint {
                expected_observation_id,
                ..
            }
            | Self::Hotkey {
                expected_observation_id,
                ..
            }
            | Self::Scroll {
                expected_observation_id,
                ..
            } => Some(expected_observation_id.as_str()),
        }
    }

    pub fn expected_hwnd(&self) -> Option<u64> {
        match self {
            Self::FocusWindow { hwnd } => Some(*hwnd),
            Self::LaunchApp { .. } => None,
            Self::InvokeRef { expected_hwnd, .. }
            | Self::SetTextRef { expected_hwnd, .. }
            | Self::TypeText { expected_hwnd, .. }
            | Self::ClickPoint { expected_hwnd, .. }
            | Self::Hotkey { expected_hwnd, .. }
            | Self::Scroll { expected_hwnd, .. } => Some(*expected_hwnd),
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::FocusWindow { .. } => "focus_window",
            Self::LaunchApp { .. } => "launch_app",
            Self::InvokeRef { .. } => "invoke_ref",
            Self::SetTextRef { .. } => "set_text_ref",
            Self::TypeText { .. } => "type_text",
            Self::ClickPoint { .. } => "click_point",
            Self::Hotkey { .. } => "hotkey",
            Self::Scroll { .. } => "scroll",
        }
    }

    /// Deterministic SHA-256 hex digest binding exact action parameters.
    pub fn action_digest(&self) -> String {
        let canonical = serde_json::to_string(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        hex_encode(&hasher.finalize())
    }
}

/// Exact-call human approval token bound to both action digest and desktop state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionApprovalToken {
    pub action_digest: String,
    pub observation_id: String,
    pub expected_hwnd: u64,
    pub approved_at_ms: i64,
}

pub fn issue_exact_approval(action: &DesktopAction, obs: &DesktopObservation) -> ActionApprovalToken {
    ActionApprovalToken {
        action_digest: action.action_digest(),
        observation_id: obs.observation_id.clone(),
        expected_hwnd: obs.foreground_hwnd,
        approved_at_ms: now_epoch_ms(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopActionEvidence {
    pub before_observation_id: String,
    pub after_observation_id: String,
    pub uia_changed: bool,
    pub screen_changed: bool,
    pub screenshot_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopExecutionOutcome {
    pub observation: DesktopObservation,
    pub evidence: DesktopActionEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComputerGuardError {
    HumanPreempted {
        idle_ms: u64,
        reason: String,
    },
    ProtectedWindowBlocked {
        process_name: String,
        window_title: String,
        reason: String,
    },
    DesktopDrift {
        expected_observation_id: String,
        expected_hwnd: u64,
        current_observation: Box<DesktopObservation>,
        reason: String,
    },
    UnknownElementRef {
        ref_id: String,
        observation_id: String,
    },
    ApprovalRequired {
        action_digest: String,
        observation_id: String,
        expected_hwnd: u64,
        reason: String,
    },
    ApprovalStale {
        expected_observation_id: String,
        current_observation_id: String,
        reason: String,
    },
    DangerousHotkeyBlocked {
        keys: Vec<String>,
        reason: String,
    },
    SecretRejected {
        reason: String,
    },
    MissingEvidence {
        reason: String,
    },
    ReconciliationRequired {
        action: String,
        observation: Option<Box<DesktopObservation>>,
        reason: String,
    },
    Transport(String),
}

impl fmt::Display for ComputerGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HumanPreempted { idle_ms, reason } => {
                write!(f, "human preempted desktop control (idle={idle_ms}ms): {reason}")
            }
            Self::ProtectedWindowBlocked {
                process_name,
                window_title,
                reason,
            } => write!(
                f,
                "protected window blocked (process='{process_name}', title='{window_title}'): {reason}"
            ),
            Self::DesktopDrift {
                expected_observation_id,
                expected_hwnd,
                current_observation,
                reason,
            } => write!(
                f,
                "desktop drift: expected obs='{expected_observation_id}' hwnd={expected_hwnd}, current obs='{}' hwnd={} ({reason})",
                current_observation.observation_id, current_observation.foreground_hwnd
            ),
            Self::UnknownElementRef {
                ref_id,
                observation_id,
            } => write!(
                f,
                "unknown UIA element ref '{ref_id}' in observation '{observation_id}'"
            ),
            Self::ApprovalRequired {
                observation_id,
                expected_hwnd,
                reason,
                ..
            } => write!(
                f,
                "exact-call approval required for obs='{observation_id}' hwnd={expected_hwnd}: {reason}"
            ),
            Self::ApprovalStale {
                expected_observation_id,
                current_observation_id,
                reason,
            } => write!(
                f,
                "approval stale (bound to '{expected_observation_id}', live '{current_observation_id}'): {reason}"
            ),
            Self::DangerousHotkeyBlocked { keys, reason } => {
                write!(f, "dangerous hotkey '{}' blocked: {reason}", keys.join("+"))
            }
            Self::SecretRejected { reason } => write!(f, "secret rejected: {reason}"),
            Self::MissingEvidence { reason } => write!(f, "missing desktop evidence: {reason}"),
            Self::ReconciliationRequired {
                action, reason, ..
            } => write!(
                f,
                "reconciliation required after '{action}': {reason}; call computer_observe first"
            ),
            Self::Transport(msg) => write!(f, "computer transport error: {msg}"),
        }
    }
}

impl std::error::Error for ComputerGuardError {}

// ── Policy & Deterministic Helpers ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerPolicy {
    pub evidence_dir: PathBuf,
    pub allowed_processes: Vec<String>,
    pub blocked_processes: Vec<String>,
    pub blocked_title_patterns: Vec<String>,
    pub physical_preempt_ms: u64,
    pub action_timeout_ms: u64,
    pub require_approval: bool,
}

impl ComputerPolicy {
    pub fn from_config(cfg: &ComputerConfig, global_dir: &Path) -> Self {
        let evidence_dir = cfg
            .evidence_dir
            .clone()
            .unwrap_or_else(|| global_dir.join("computer-evidence"));
        Self {
            evidence_dir,
            allowed_processes: cfg
                .allowed_processes
                .iter()
                .map(|s| normalize_proc_name(s))
                .filter(|s| !s.is_empty())
                .collect(),
            blocked_processes: cfg
                .blocked_processes
                .iter()
                .map(|s| normalize_proc_name(s))
                .filter(|s| !s.is_empty())
                .collect(),
            blocked_title_patterns: cfg
                .blocked_title_patterns
                .iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            physical_preempt_ms: cfg.physical_preempt_ms.clamp(200, 60_000),
            action_timeout_ms: cfg.action_timeout_ms.clamp(500, 120_000),
            require_approval: cfg.require_approval,
        }
    }

    pub fn check_window_allowed(&self, process_name: &str, window_title: &str) -> Result<(), String> {
        let proc_norm = normalize_proc_name(process_name);
        let title_lower = window_title.to_lowercase();

        const PASSWORD_MANAGERS: &[&str] = &[
            "1password",
            "keepass",
            "keepassxc",
            "bitwarden",
            "lastpass",
            "dashlane",
            "enpass",
            "roboform",
        ];
        if PASSWORD_MANAGERS.iter().any(|p| proc_norm == *p) {
            return Err("password manager window is protected".to_string());
        }

        const SYSTEM_SECURITY_PROCS: &[&str] = &[
            "consent",
            "credentialuibroker",
            "sechealthui",
            "secpol.msc",
            "credwiz",
            "vaultcmd",
            "systemsettings",
            "control",
            "regedit",
            "mmc",
            "taskmgr",
            "gpedit.msc",
        ];
        if SYSTEM_SECURITY_PROCS.iter().any(|p| proc_norm == *p) {
            return Err("system security or UAC window is protected".to_string());
        }

        const PROTECTED_TITLES: &[&str] = &[
            "用户帐户控制",
            "user account control",
            "windows 安全中心",
            "windows security",
            "凭据管理器",
            "credential manager",
            "密码管理器",
            "1password",
            "keepass",
            "bitwarden",
            "安全警告",
            "administrator:",
            "管理员:",
        ];
        for needle in PROTECTED_TITLES {
            if title_lower.contains(needle) {
                return Err(format!("window title matched protected rule '{needle}'"));
            }
        }

        for blocked in &self.blocked_processes {
            if proc_norm == *blocked {
                return Err(format!("process '{process_name}' is in blocked_processes"));
            }
        }
        for pattern in &self.blocked_title_patterns {
            if title_lower.contains(pattern) {
                return Err(format!(
                    "window title matched blocked_title_patterns '{pattern}'"
                ));
            }
        }

        // High-privilege shells/terminals are blocked unless explicitly allowlisted.
        const HIGH_PRIV_TERMINALS: &[&str] = &[
            "cmd",
            "powershell",
            "pwsh",
            "windowsterminal",
            "wt",
            "conhost",
        ];
        let explicitly_allowed = self.allowed_processes.iter().any(|a| *a == proc_norm);
        if HIGH_PRIV_TERMINALS.iter().any(|t| proc_norm == *t) && !explicitly_allowed {
            return Err(
                "terminal window is blocked unless explicitly added to allowed_processes"
                    .to_string(),
            );
        }

        if !self.allowed_processes.is_empty() && !explicitly_allowed {
            return Err(format!(
                "process '{process_name}' is not in computer allowed_processes"
            ));
        }

        Ok(())
    }

    /// Validate a `launch_app` target strictly against `allowed_processes` and
    /// safe-name rules (fail-closed when `allowed_processes` is empty).
    pub fn check_launch_app_allowed(&self, app_name: &str) -> Result<String, String> {
        let trimmed = app_name.trim();
        if trimmed.is_empty() {
            return Err("app_name must not be empty".to_string());
        }
        if trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.chars().any(|c| {
                matches!(
                    c,
                    '&' | '|' | ';' | '`' | '$' | '<' | '>' | '"' | '\'' | '\n' | '\r' | '\0'
                )
            })
        {
            return Err(format!("unsafe characters in app_name '{trimmed}'"));
        }
        if self.allowed_processes.is_empty() {
            return Err(
                "launch_app requires a non-empty computer.allowed_processes whitelist".to_string(),
            );
        }
        self.check_window_allowed(trimmed, "")?;
        Ok(normalize_proc_name(trimmed))
    }

    /// Validate a discovered [`InstalledAppEntry`] strictly against `allowed_processes`
    /// and safe launch-target rules. For `"exe"` shortcuts, checks the REAL target `.exe`
    /// filename rather than trusting `display_name`, blocking deceptive shortcuts.
    pub fn check_resolved_app_launch(&self, entry: &InstalledAppEntry) -> Result<String, String> {
        if self.allowed_processes.is_empty() {
            return Err(
                "launch_app requires a non-empty computer.allowed_processes whitelist".to_string(),
            );
        }
        let target = entry.launch_target.trim();
        if target.is_empty() {
            return Err("resolved app launch_target is empty".to_string());
        }
        if target.chars().any(|c| {
            matches!(
                c,
                '&' | '|' | ';' | '`' | '$' | '<' | '>' | '"' | '\'' | '\n' | '\r' | '\0'
            )
        }) {
            return Err(format!("unsafe characters in launch_target '{target}'"));
        }

        let effective_proc = match entry.launch_kind.trim().to_ascii_lowercase().as_str() {
            "exe" => {
                if target.contains("..") {
                    return Err(format!("path traversal rejected in launch_target '{target}'"));
                }
                if !target.to_ascii_lowercase().ends_with(".exe") {
                    return Err(format!(
                        "exe launch_target must end with .exe: '{target}'"
                    ));
                }
                target
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(target)
                    .to_string()
            }
            "app_id" => {
                if !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '!' | '-' | '/' | '\\'))
                {
                    return Err(format!("unsafe characters in app_id '{target}'"));
                }
                let proc_hint = entry.process_name.trim();
                if !proc_hint.is_empty() {
                    proc_hint.to_string()
                } else {
                    infer_process_name_from_app_id(target)
                        .ok_or_else(|| {
                            format!("cannot verify process identity for app_id '{target}'")
                        })?
                        .to_string()
                }
            }
            "uri" => {
                let lower = target.to_ascii_lowercase();
                if !lower.starts_with("msteams:") {
                    return Err(format!("unsupported URI launch scheme: '{target}'"));
                }
                let proc_hint = entry.process_name.trim();
                if proc_hint.is_empty() {
                    "ms-teams.exe".to_string()
                } else {
                    proc_hint.to_string()
                }
            }
            other => return Err(format!("unsupported launch_kind '{other}'")),
        };

        self.check_window_allowed(&effective_proc, &entry.display_name)?;
        Ok(normalize_proc_name(&effective_proc))
    }

    pub fn is_installed_app_allowed(&self, entry: &InstalledAppEntry) -> bool {
        self.check_resolved_app_launch(entry).is_ok()
    }

    pub fn check_hotkey_allowed(keys: &[String]) -> Result<(), String> {
        if keys.is_empty() {
            return Err("hotkey must specify at least one key".to_string());
        }
        let mut norm: Vec<String> = keys
            .iter()
            .map(|k| {
                match k.trim().to_ascii_lowercase().as_str() {
                    "control" => "ctrl",
                    "windows" | "meta" | "super" | "lwin" | "rwin" => "win",
                    "delete" => "del",
                    "escape" => "esc",
                    other => other,
                }
                .to_string()
            })
            .filter(|k| !k.is_empty())
            .collect();
        if norm.is_empty() {
            return Err("hotkey contains no valid keys".to_string());
        }
        norm.sort();
        let combo = norm.join("+");
        const BLOCKED_COMBOS: &[&str] = &[
            "alt+ctrl+del",
            "r+win",
            "win+x",
            "l+win",
            "alt+f4",
            "ctrl+esc+shift",
        ];
        if BLOCKED_COMBOS.contains(&combo.as_str()) {
            return Err(format!("system/destructive hotkey '{combo}' is forbidden"));
        }
        Ok(())
    }
}

fn normalize_proc_name(raw: &str) -> String {
    let base = raw
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// Return `true` when a UIA element carries meaningful text, identity, or
/// editable input value rather than being an empty Electron/WebView2 layout container.
pub fn is_meaningful_uia_element(
    control_type: &str,
    name: &str,
    automation_id: &str,
    bounds: [i32; 4],
) -> bool {
    let width = bounds[2].saturating_sub(bounds[0]);
    let height = bounds[3].saturating_sub(bounds[1]);
    if width <= 0 || height <= 0 {
        return false;
    }
    let has_name = !name.trim().is_empty();
    let has_aid = !automation_id.trim().is_empty();
    const SKIP_EMPTY_TYPES: &[&str] = &[
        "ControlType.Pane",
        "ControlType.Group",
        "ControlType.Custom",
        "ControlType.Document",
        "ControlType.Image",
        "ControlType.Separator",
        "ControlType.ScrollBar",
        "ControlType.Header",
        "ControlType.HeaderItem",
        "ControlType.Window",
    ];
    if !has_name && SKIP_EMPTY_TYPES.contains(&control_type.trim()) {
        return false;
    }
    if !has_name && !has_aid && control_type.trim() != "ControlType.Edit" {
        return false;
    }
    true
}

/// Find the best matching window by `process_name` (exact or substring, `.exe`-insensitive)
/// and/or `window_title_contains` (case-insensitive substring). Prefers non-minimized windows.
pub fn find_matching_window<'a>(
    windows: &'a [DesktopWindowSummary],
    process_name: Option<&str>,
    window_title_contains: Option<&str>,
) -> Option<&'a DesktopWindowSummary> {
    let proc_filter = process_name
        .map(normalize_proc_name)
        .filter(|s| !s.is_empty());
    let title_filter = window_title_contains
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    if proc_filter.is_none() && title_filter.is_none() {
        return None;
    }

    let matches = |w: &&DesktopWindowSummary| -> bool {
        if let Some(ref pf) = proc_filter {
            let wp = normalize_proc_name(&w.process_name);
            if wp != *pf && !wp.contains(pf.as_str()) {
                return false;
            }
        }
        if let Some(ref tf) = title_filter {
            if !w.window_title.to_lowercase().contains(tf.as_str()) {
                return false;
            }
        }
        true
    };

    windows
        .iter()
        .filter(matches)
        .find(|w| !w.minimized)
        .or_else(|| windows.iter().find(matches))
}

/// Expand common bilingual (Chinese/English) desktop application aliases so
/// queries like `"微信"` match `WeChat.exe` and `"记事本"` matches `notepad.exe`.
pub fn expand_app_query_aliases(query: &str) -> Vec<String> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let groups: &[&[&str]] = &[
        &["微信", "weixin", "wechat"],
        &["飞书", "feishu", "lark"],
        &["钉钉", "dingtalk"],
        &["企业微信", "企微", "wxwork", "wecom"],
        &["teams", "ms-teams", "msteams", "microsoft teams"],
        &["记事本", "notepad"],
        &["计算器", "calc", "calculator", "calculatorapp"],
        &["截图", "截图工具", "snippingtool", "screensketch"],
        &["画图", "mspaint", "paint"],
        &["浏览器", "edge", "msedge", "microsoft edge"],
        &["谷歌", "谷歌浏览器", "chrome", "google chrome"],
        &["表格", "excel", "et", "wps表格"],
        &["文档", "word", "winword", "wps", "wps文字"],
        &["演示", "ppt", "powerpoint", "powerpnt", "wpp", "wps演示"],
        &["邮件", "outlook", "olk"],
        &["vscode", "vs code", "code", "visual studio code"],
        &["资源管理器", "文件管理器", "explorer"],
    ];
    let mut out = vec![q.clone()];
    for group in groups {
        let hit = group.iter().any(|alias| {
            let a = alias.to_lowercase();
            q == a || q.contains(&a)
        });
        if hit {
            for alias in *group {
                let a = alias.to_lowercase();
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

/// Infer the actual Windows process executable name for well-known MSIX/UWP AppUserModelIDs.
pub fn infer_process_name_from_app_id(app_id: &str) -> Option<&'static str> {
    let lower = app_id.trim().to_ascii_lowercase();
    if lower.starts_with("msteams") {
        Some("ms-teams.exe")
    } else if lower.starts_with("microsoft.windowscalculator") {
        Some("CalculatorApp.exe")
    } else if lower.starts_with("microsoft.screensketch") {
        Some("SnippingTool.exe")
    } else if lower.starts_with("microsoft.windowsnotepad") {
        Some("Notepad.exe")
    } else if lower.starts_with("microsoft.outlookforwindows") {
        Some("olk.exe")
    } else if lower.starts_with("microsoft.paint") {
        Some("mspaint.exe")
    } else {
        None
    }
}

/// Search and rank discovered installed applications against an optional bilingual query.
pub fn find_installed_apps<'a>(
    apps: &'a [InstalledAppEntry],
    query: Option<&str>,
    limit: usize,
) -> Vec<&'a InstalledAppEntry> {
    let Some(raw_q) = query.map(str::trim).filter(|s| !s.is_empty()) else {
        let mut all: Vec<&InstalledAppEntry> = apps.iter().collect();
        all.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
        all.truncate(limit);
        return all;
    };

    let aliases = expand_app_query_aliases(raw_q);
    let mut scored: Vec<(u32, &InstalledAppEntry)> = apps
        .iter()
        .filter_map(|app| {
            let proc_norm = normalize_proc_name(&app.process_name);
            let disp_lower = app.display_name.trim().to_lowercase();
            let target_lower = app.launch_target.trim().to_lowercase();
            let mut best = 0u32;
            for alias in &aliases {
                let alias_norm = normalize_proc_name(alias);
                if !proc_norm.is_empty() && proc_norm == alias_norm {
                    best = best.max(100);
                } else if !disp_lower.is_empty() && disp_lower == *alias {
                    best = best.max(90);
                } else if (!proc_norm.is_empty() && proc_norm.starts_with(&alias_norm))
                    || disp_lower.starts_with(alias.as_str())
                {
                    best = best.max(70);
                } else if (!proc_norm.is_empty() && proc_norm.contains(&alias_norm))
                    || disp_lower.contains(alias.as_str())
                    || target_lower.contains(alias.as_str())
                {
                    best = best.max(40);
                }
            }
            (best > 0).then_some((best, app))
        })
        .collect();

    scored.sort_by(|(sa, a), (sb, b)| {
        sb.cmp(sa)
            .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });
    scored.into_iter().take(limit).map(|(_, app)| app).collect()
}

fn is_cjk_char(c: char) -> bool {
    matches!(
        c,
        '\u{4E00}'..='\u{9FFF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{3000}'..='\u{303F}'
            | '\u{FF00}'..='\u{FFEF}'
    )
}

/// Remove spaces inserted between adjacent CJK characters by Windows WinRT OCR
/// (e.g. `"发 送 Send 123"` → `"发送 Send 123"`) while keeping normal ASCII spacing.
pub fn compact_cjk_ocr_spaces(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            let prev_cjk = out.chars().last().is_some_and(is_cjk_char);
            let next_cjk = chars.get(j).copied().is_some_and(is_cjk_char);
            if !(prev_cjk && next_cjk) && !out.is_empty() && j < chars.len() {
                out.push(' ');
            }
            i = j;
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

pub fn compute_uia_tree_digest(
    hwnd: u64,
    process_name: &str,
    window_title: &str,
    elements: &[UiaElementRef],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(hwnd.to_le_bytes());
    hasher.update(process_name.as_bytes());
    hasher.update([0u8]);
    hasher.update(window_title.as_bytes());
    hasher.update([0u8]);
    for e in elements {
        hasher.update(e.ref_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.automation_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.control_type.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.name.as_bytes());
        for b in e.bounds {
            hasher.update(b.to_le_bytes());
        }
        hasher.update([0xffu8]);
    }
    hex_encode(&hasher.finalize())[..16].to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn next_observation_id() -> String {
    let seq = COMP_OBS_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("dobs-{}-{seq}", now_epoch_ms())
}

// ── Physical Input Monitor (Zero-Latency Preemption) ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputActivitySnapshot {
    pub last_input_tick: u64,
    pub idle_ms: u64,
}

pub trait PhysicalInputMonitor {
    fn snapshot(&self) -> InputActivitySnapshot;
}

/// Uses Win32 `GetLastInputInfo` + `GetTickCount` on Windows to detect real
/// mouse/keyboard activity instantly without installing invasive global hooks.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PhysicalInputMonitor;

impl PhysicalInputMonitor for Win32PhysicalInputMonitor {
    fn snapshot(&self) -> InputActivitySnapshot {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::SystemInformation::GetTickCount;
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
            let mut lii = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut lii) == 0 {
                return InputActivitySnapshot {
                    last_input_tick: 0,
                    idle_ms: u64::MAX,
                };
            }
            let now_tick = GetTickCount();
            let idle_ms = now_tick.wrapping_sub(lii.dwTime) as u64;
            InputActivitySnapshot {
                last_input_tick: lii.dwTime as u64,
                idle_ms,
            }
        }
        #[cfg(not(windows))]
        {
            InputActivitySnapshot {
                last_input_tick: 0,
                idle_ms: u64::MAX,
            }
        }
    }
}

// ── Controller Trait & NOCA Guarded Wrapper ──────────────────────────────────

#[async_trait(?Send)]
pub trait ComputerController {
    async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String>;
    async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String>;
    fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
        Ok(Vec::new())
    }
    /// Fast native foreground-window check (hwnd, process_name, window_title)
    /// used to skip redundant full UIA pre-flight observations on non-ref actions.
    fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
        None
    }
    /// Discover installed desktop applications (Start Menu, Registry App Paths, MSIX/UWP).
    async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
        Ok(Vec::new())
    }
    /// Run built-in offline Windows WinRT OCR on a local screenshot PNG.
    async fn ocr_screenshot(&self, _path: &Path) -> Result<Vec<OcrLine>, String> {
        Ok(Vec::new())
    }
}

pub struct GuardedComputerController<C: ComputerController, M: PhysicalInputMonitor> {
    inner: C,
    monitor: M,
    policy: ComputerPolicy,
    last_observation: RefCell<Option<DesktopObservation>>,
    last_input_tick_at_observe: Cell<Option<u64>>,
    last_synthetic_input_tick: Cell<Option<u64>>,
    pending_reconciliation: Cell<bool>,
}

impl<C: ComputerController, M: PhysicalInputMonitor> GuardedComputerController<C, M> {
    pub fn new(inner: C, monitor: M, policy: ComputerPolicy) -> Self {
        Self {
            inner,
            monitor,
            policy,
            last_observation: RefCell::new(None),
            last_input_tick_at_observe: Cell::new(None),
            last_synthetic_input_tick: Cell::new(None),
            pending_reconciliation: Cell::new(false),
        }
    }

    pub fn policy(&self) -> &ComputerPolicy {
        &self.policy
    }

    pub fn last_observation(&self) -> Option<DesktopObservation> {
        self.last_observation.borrow().clone()
    }

    pub fn needs_reconciliation(&self) -> bool {
        self.pending_reconciliation.get()
    }

    pub fn list_windows_guarded(&self) -> Result<Vec<DesktopWindowSummary>, String> {
        self.inner.list_windows()
    }

    pub fn quick_foreground_check_guarded(&self) -> Option<(u64, String, String)> {
        self.inner.quick_foreground_check()
    }

    pub async fn discover_apps_guarded(&self) -> Result<Vec<InstalledAppEntry>, String> {
        self.inner.discover_apps().await
    }

    pub async fn ocr_screenshot_guarded(&self, path: &Path) -> Result<Vec<OcrLine>, String> {
        self.inner.ocr_screenshot(path).await
    }

    fn check_human_preemption(&self) -> Result<InputActivitySnapshot, ComputerGuardError> {
        let snap = self.monitor.snapshot();
        // WatchCat's own synthetic mouse_event / SendKeys updates GetLastInputInfo().dwTime.
        // Never self-preempt on that exact synthetic tick; any newer human tick still preempts.
        if self.last_synthetic_input_tick.get() == Some(snap.last_input_tick) {
            return Ok(snap);
        }
        if snap.idle_ms < self.policy.physical_preempt_ms {
            return Err(ComputerGuardError::HumanPreempted {
                idle_ms: snap.idle_ms,
                reason: format!(
                    "physical mouse/keyboard activity detected {}ms ago (< {}ms threshold)",
                    snap.idle_ms, self.policy.physical_preempt_ms
                ),
            });
        }
        if let Some(base_tick) = self.last_input_tick_at_observe.get() {
            if snap.last_input_tick != base_tick {
                return Err(ComputerGuardError::HumanPreempted {
                    idle_ms: snap.idle_ms,
                    reason: "physical input occurred after latest desktop observation".to_string(),
                });
            }
        }
        Ok(snap)
    }

    pub async fn observe_guarded(
        &self,
        target_hwnd: Option<u64>,
    ) -> Result<DesktopObservation, ComputerGuardError> {
        let timeout_dur = Duration::from_millis(self.policy.action_timeout_ms);
        let obs = tokio::time::timeout(timeout_dur, self.inner.observe(target_hwnd))
            .await
            .map_err(|_| {
                ComputerGuardError::Transport("computer observe timed out".to_string())
            })?
            .map_err(ComputerGuardError::Transport)?;
        if obs.screenshot_path.as_os_str().is_empty() {
            return Err(ComputerGuardError::MissingEvidence {
                reason: "desktop observation did not include screenshot evidence".to_string(),
            });
        }
        let snap = self.monitor.snapshot();
        if self
            .last_synthetic_input_tick
            .get()
            .is_some_and(|syn| snap.last_input_tick != syn)
        {
            self.last_synthetic_input_tick.set(None);
        }
        self.pending_reconciliation.set(false);
        self.last_input_tick_at_observe
            .set(Some(snap.last_input_tick));
        self.last_observation.replace(Some(obs.clone()));
        Ok(obs)
    }

    pub async fn execute_guarded(
        &self,
        mut action: DesktopAction,
        approval: Option<&ActionApprovalToken>,
    ) -> Result<DesktopExecutionOutcome, ComputerGuardError> {
        // 1. Zero-latency physical input preemption check.
        self.check_human_preemption()?;

        // 2. Reconciliation gate after prior timeout.
        if self.pending_reconciliation.get() {
            return Err(ComputerGuardError::ReconciliationRequired {
                action: action.kind_name().to_string(),
                observation: self.last_observation().map(Box::new),
                reason: "previous desktop action timed out without verified post-state".to_string(),
            });
        }

        // 3. Static secret, hotkey, and app-launch guards.
        let mut rewritten_launch_proc: Option<String> = None;
        match &action {
            DesktopAction::SetTextRef { text, .. } | DesktopAction::TypeText { text, .. } => {
                if contains_sensitive_secret(text) {
                    return Err(ComputerGuardError::SecretRejected {
                        reason: "refused to type credential or secret onto desktop".to_string(),
                    });
                }
            }
            DesktopAction::Hotkey { keys, .. } => {
                ComputerPolicy::check_hotkey_allowed(keys).map_err(|reason| {
                    ComputerGuardError::DangerousHotkeyBlocked {
                        keys: keys.clone(),
                        reason,
                    }
                })?;
            }
            DesktopAction::LaunchApp { app_name } => {
                if self.policy.allowed_processes.is_empty() {
                    return Err(ComputerGuardError::ProtectedWindowBlocked {
                        process_name: app_name.clone(),
                        window_title: String::new(),
                        reason:
                            "launch_app requires a non-empty computer.allowed_processes whitelist"
                                .to_string(),
                    });
                }
                if app_name.contains('/')
                    || app_name.contains('\\')
                    || app_name.contains("..")
                    || app_name.chars().any(|c| {
                        matches!(
                            c,
                            '&' | '|' | ';' | '`' | '$' | '<' | '>' | '"' | '\'' | '\n' | '\r' | '\0'
                        )
                    })
                {
                    return Err(ComputerGuardError::ProtectedWindowBlocked {
                        process_name: app_name.clone(),
                        window_title: String::new(),
                        reason: format!("unsafe characters in app_name '{app_name}'"),
                    });
                }
                if let Err(direct_err) = self.policy.check_launch_app_allowed(app_name) {
                    let apps = self.inner.discover_apps().await.unwrap_or_default();
                    let resolved = find_installed_apps(&apps, Some(app_name), 10)
                        .into_iter()
                        .find(|entry| self.policy.check_resolved_app_launch(entry).is_ok())
                        .cloned();
                    if let Some(entry) = resolved {
                        let canonical_proc = if !entry.process_name.trim().is_empty() {
                            entry.process_name
                        } else {
                            entry
                                .launch_target
                                .rsplit(['\\', '/'])
                                .next()
                                .unwrap_or(app_name)
                                .to_string()
                        };
                        rewritten_launch_proc = Some(canonical_proc);
                    } else {
                        return Err(ComputerGuardError::ProtectedWindowBlocked {
                            process_name: app_name.clone(),
                            window_title: String::new(),
                            reason: direct_err,
                        });
                    }
                }
            }
            DesktopAction::FocusWindow { hwnd } => {
                if let Ok(windows) = self.inner.list_windows() {
                    if let Some(w) = windows.into_iter().find(|w| w.hwnd == *hwnd) {
                        self.policy
                            .check_window_allowed(&w.process_name, &w.window_title)
                            .map_err(|reason| ComputerGuardError::ProtectedWindowBlocked {
                                process_name: w.process_name,
                                window_title: w.window_title,
                                reason,
                            })?;
                    }
                }
            }
            _ => {}
        }
        if let Some(canonical_proc) = rewritten_launch_proc {
            action = DesktopAction::LaunchApp {
                app_name: canonical_proc,
            };
        }

        // 4. Observation binding, focus check, exact-call approval & live pre-flight re-observe.
        let before_obs = if let (Some(expected_id), Some(expected_hwnd)) = (
            action.expected_observation_id(),
            action.expected_hwnd(),
        ) {
            let expected_obs = self.last_observation().ok_or_else(|| {
                ComputerGuardError::Transport(
                    "no prior desktop observation available; call computer_observe first"
                        .to_string(),
                )
            })?;
            if expected_obs.observation_id != expected_id
                || expected_obs.foreground_hwnd != expected_hwnd
            {
                return Err(ComputerGuardError::DesktopDrift {
                    expected_observation_id: expected_id.to_string(),
                    expected_hwnd,
                    current_observation: Box::new(expected_obs),
                    reason: "expected_observation_id or expected_hwnd does not match latest observation"
                        .to_string(),
                });
            }

            if let DesktopAction::InvokeRef { ref_id, .. }
            | DesktopAction::SetTextRef { ref_id, .. } = &action
            {
                if !expected_obs.elements.iter().any(|e| e.ref_id == *ref_id) {
                    return Err(ComputerGuardError::UnknownElementRef {
                        ref_id: ref_id.clone(),
                        observation_id: expected_obs.observation_id.clone(),
                    });
                }
            }

            if self.policy.require_approval {
                let expected_digest = action.action_digest();
                let Some(token) = approval else {
                    return Err(ComputerGuardError::ApprovalRequired {
                        action_digest: expected_digest,
                        observation_id: expected_id.to_string(),
                        expected_hwnd,
                        reason: format!(
                            "desktop action '{}' on '{}' requires explicit exact-call approval",
                            action.kind_name(),
                            expected_obs.window_title
                        ),
                    });
                };
                if token.action_digest != expected_digest
                    || token.observation_id != expected_id
                    || token.expected_hwnd != expected_hwnd
                {
                    return Err(ComputerGuardError::ApprovalStale {
                        expected_observation_id: token.observation_id.clone(),
                        current_observation_id: expected_id.to_string(),
                        reason: "approval token does not match exact action/observation/hwnd"
                            .to_string(),
                    });
                }
            }

            // Fast native Win32 pre-flight check for non-ref actions (~0.1ms) avoids a
            // redundant full UIA + screenshot pass before every click/type/hotkey.
            let is_non_ref = matches!(
                action,
                DesktopAction::ClickPoint { .. }
                    | DesktopAction::TypeText { .. }
                    | DesktopAction::Hotkey { .. }
                    | DesktopAction::Scroll { .. }
            );
            let fast_live = is_non_ref
                .then(|| self.inner.quick_foreground_check())
                .flatten();
            if let Some((live_hwnd, live_proc, live_title)) = fast_live {
                self.check_human_preemption()?;
                self.policy
                    .check_window_allowed(&live_proc, &live_title)
                    .map_err(|reason| ComputerGuardError::ProtectedWindowBlocked {
                        process_name: live_proc.clone(),
                        window_title: live_title.clone(),
                        reason,
                    })?;
                if live_hwnd != expected_hwnd {
                    let reason = format!(
                        "foreground window switched from hwnd={expected_hwnd} to hwnd={live_hwnd}"
                    );
                    let mut drifted = expected_obs.clone();
                    drifted.observation_id = "preflight-drift".to_string();
                    drifted.foreground_hwnd = live_hwnd;
                    drifted.process_name = live_proc;
                    drifted.window_title = live_title;
                    self.last_observation.replace(Some(drifted.clone()));
                    if approval.is_some() {
                        return Err(ComputerGuardError::ApprovalStale {
                            expected_observation_id: expected_id.to_string(),
                            current_observation_id: drifted.observation_id,
                            reason,
                        });
                    }
                    return Err(ComputerGuardError::DesktopDrift {
                        expected_observation_id: expected_id.to_string(),
                        expected_hwnd,
                        current_observation: Box::new(drifted),
                        reason,
                    });
                }
            } else {
                // Re-observe live desktop right before mutating.
                let live_timeout = Duration::from_millis(self.policy.action_timeout_ms);
                let live =
                    tokio::time::timeout(live_timeout, self.inner.observe(Some(expected_hwnd)))
                        .await
                        .map_err(|_| {
                            ComputerGuardError::Transport(
                                "pre-flight desktop observation timed out".to_string(),
                            )
                        })?
                        .map_err(ComputerGuardError::Transport)?;

                // Check physical preemption again right after pre-flight observe.
                self.check_human_preemption()?;

                // Enforce protected window blacklist on live window before any input.
                self.policy
                    .check_window_allowed(&live.process_name, &live.window_title)
                    .map_err(|reason| ComputerGuardError::ProtectedWindowBlocked {
                        process_name: live.process_name.clone(),
                        window_title: live.window_title.clone(),
                        reason,
                    })?;

                let ref_drifted = match &action {
                    DesktopAction::InvokeRef { ref_id, .. }
                    | DesktopAction::SetTextRef { ref_id, .. } => {
                        if live.uia_tree_digest == expected_obs.uia_tree_digest {
                            false
                        } else {
                            let exp_el = expected_obs.elements.iter().find(|e| e.ref_id == *ref_id);
                            let live_el = live.elements.iter().find(|e| e.ref_id == *ref_id);
                            match (exp_el, live_el) {
                                (Some(e), Some(l)) => {
                                    e.control_type != l.control_type || e.name != l.name
                                }
                                _ => true,
                            }
                        }
                    }
                    _ => false,
                };
                // Do not fail on benign cursor-blink / live-clock `screen_hash` diffs alone;
                // `evidence.screen_changed` still reports visual change after execution.
                let drifted = live.foreground_hwnd != expected_hwnd || ref_drifted;
                if drifted {
                    let reason = if live.foreground_hwnd != expected_hwnd {
                        format!(
                            "foreground window switched from hwnd={expected_hwnd} to hwnd={}",
                            live.foreground_hwnd
                        )
                    } else {
                        "target UIA element changed since observation".to_string()
                    };
                    self.last_observation.replace(Some(live.clone()));
                    if approval.is_some() {
                        return Err(ComputerGuardError::ApprovalStale {
                            expected_observation_id: expected_id.to_string(),
                            current_observation_id: live.observation_id,
                            reason,
                        });
                    }
                    return Err(ComputerGuardError::DesktopDrift {
                        expected_observation_id: expected_id.to_string(),
                        expected_hwnd,
                        current_observation: Box::new(live),
                        reason,
                    });
                }
            }
            expected_obs
        } else {
            self.last_observation().unwrap_or(DesktopObservation {
                observation_id: "none".to_string(),
                foreground_hwnd: 0,
                process_name: String::new(),
                window_title: String::new(),
                uia_tree_digest: String::new(),
                screen_hash: String::new(),
                elements: Vec::new(),
                screenshot_path: PathBuf::new(),
                window_rect: [0, 0, 0, 0],
                timestamp_ms: now_epoch_ms(),
            })
        };

        // 5. Execute with timeout (NO automatic retry).
        let action_kind = action.kind_name().to_string();
        let timeout_dur = Duration::from_millis(self.policy.action_timeout_ms);
        let after = match tokio::time::timeout(timeout_dur, self.inner.execute(action)).await {
            Ok(Ok(obs)) => obs,
            Ok(Err(err)) => return Err(ComputerGuardError::Transport(err)),
            Err(_) => {
                self.pending_reconciliation.set(true);
                let reconciled = tokio::time::timeout(
                    Duration::from_millis(RECONCILE_OBSERVE_TIMEOUT_MS),
                    self.inner.observe(None),
                )
                .await
                .ok()
                .and_then(Result::ok);
                if let Some(ref obs) = reconciled {
                    self.last_observation.replace(Some(obs.clone()));
                }
                return Err(ComputerGuardError::ReconciliationRequired {
                    action: action_kind,
                    observation: reconciled.map(Box::new),
                    reason: format!(
                        "desktop action timed out after {}ms; automatic retry is forbidden",
                        self.policy.action_timeout_ms
                    ),
                });
            }
        };

        // 6. Evidence-gated completion.
        if after.screenshot_path.as_os_str().is_empty() {
            return Err(ComputerGuardError::MissingEvidence {
                reason: "post-action observation is missing screenshot evidence".to_string(),
            });
        }

        let snap_after = self.monitor.snapshot();
        self.pending_reconciliation.set(false);
        self.last_synthetic_input_tick
            .set(Some(snap_after.last_input_tick));
        self.last_input_tick_at_observe
            .set(Some(snap_after.last_input_tick));
        self.last_observation.replace(Some(after.clone()));

        let evidence = DesktopActionEvidence {
            before_observation_id: before_obs.observation_id,
            after_observation_id: after.observation_id.clone(),
            uia_changed: after.uia_tree_digest != before_obs.uia_tree_digest,
            screen_changed: after.screen_hash != before_obs.screen_hash,
            screenshot_path: after.screenshot_path.clone(),
        };

        Ok(DesktopExecutionOutcome {
            observation: after,
            evidence,
        })
    }
}

// ── Windows UI Automation Controller ─────────────────────────────────────────

#[cfg(windows)]
const UIA_PERSISTENT_WORKER_PS: &str = r#"
$ErrorActionPreference = "Stop"
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WcxDpi {
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr value);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
"@
try {
  if (-not [WcxDpi]::SetProcessDpiAwarenessContext([IntPtr](-4))) { [void][WcxDpi]::SetProcessDPIAware() }
} catch {
  try { [void][WcxDpi]::SetProcessDPIAware() } catch {}
}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WcxNative {
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out WcxRect lpRect);
  [StructLayout(LayoutKind.Sequential)] public struct WcxRect { public int Left, Top, Right, Bottom; }
}
"@
$skipTypes = @("ControlType.Pane","ControlType.Group","ControlType.Custom","ControlType.Document","ControlType.Image","ControlType.Separator","ControlType.ScrollBar","ControlType.Header","ControlType.HeaderItem","ControlType.Window")
function Write-JsonLine($obj) {
  $json = ConvertTo-Json -InputObject $obj -Compress -Depth 5
  [Console]::Out.WriteLine($json)
  [Console]::Out.Flush()
}
function Find-TargetRef($hwndPtr, $refId) {
  $el = [System.Windows.Automation.AutomationElement]::FromHandle($hwndPtr)
  $found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
  $maxScan = [Math]::Min($found.Count, 2500)
  $idx = 1
  for ($i = 0; $i -lt $maxScan -and $idx -le 400; $i++) {
    $c = $found.Item($i)
    $rect = $c.Current.BoundingRectangle
    if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { continue }
    $ct = [string]$c.Current.ControlType.ProgrammaticName
    $nm = ([string]$c.Current.Name).Trim()
    $aid = ([string]$c.Current.AutomationId).Trim()
    if ([string]::IsNullOrEmpty($nm) -and ($skipTypes -contains $ct)) { continue }
    if ([string]::IsNullOrEmpty($nm) -and [string]::IsNullOrEmpty($aid) -and $ct -ne "ControlType.Edit") { continue }
    if ("u$idx" -eq $refId) { return $c }
    $idx++
  }
  return $null
}
function Focus-Hwnd($hwndPtr) {
  $cmd = if ([WcxNative]::IsIconic($hwndPtr)) { 9 } else { 5 }
  [void][WcxNative]::ShowWindow($hwndPtr, $cmd)
  $fg = [WcxNative]::GetForegroundWindow()
  $fgPid = [uint32]0
  $tgtPid = [uint32]0
  $fgTid = [WcxNative]::GetWindowThreadProcessId($fg, [ref]$fgPid)
  $tgtTid = [WcxNative]::GetWindowThreadProcessId($hwndPtr, [ref]$tgtPid)
  if ($fgTid -ne 0 -and $tgtTid -ne 0 -and $fgTid -ne $tgtTid) {
    [void][WcxNative]::AttachThreadInput($fgTid, $tgtTid, $true)
    [void][WcxNative]::BringWindowToTop($hwndPtr)
    [void][WcxNative]::SetForegroundWindow($hwndPtr)
    [void][WcxNative]::AttachThreadInput($fgTid, $tgtTid, $false)
  } else {
    [void][WcxNative]::BringWindowToTop($hwndPtr)
    [void][WcxNative]::SetForegroundWindow($hwndPtr)
  }
}
Write-JsonLine @{ ready = $true }
while ($null -ne ($line = [Console]::In.ReadLine())) {
  if ([string]::IsNullOrWhiteSpace($line)) { continue }
  try {
    $req = $line | ConvertFrom-Json
    $op = [string]$req.op
    switch ($op) {
      "observe" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        $shot = [string]$req.shot
        $el = [System.Windows.Automation.AutomationElement]::FromHandle($hwndPtr)
        $found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        $maxScan = [Math]::Min($found.Count, 2500)
        $items = New-Object System.Collections.ArrayList
        $idx = 1
        for ($i = 0; $i -lt $maxScan -and $idx -le 400; $i++) {
          $c = $found.Item($i)
          $rect = $c.Current.BoundingRectangle
          if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { continue }
          $ct = [string]$c.Current.ControlType.ProgrammaticName
          $nm = ([string]$c.Current.Name).Trim()
          $aid = ([string]$c.Current.AutomationId).Trim()
          if ([string]::IsNullOrEmpty($nm) -and ($skipTypes -contains $ct)) { continue }
          if ([string]::IsNullOrEmpty($nm) -and [string]::IsNullOrEmpty($aid) -and $ct -ne "ControlType.Edit") { continue }
          if ($nm.Length -gt 300) { $nm = $nm.Substring(0, 300) }
          [void]$items.Add([pscustomobject]@{
            ref_id = "u$idx"
            automation_id = $aid
            control_type = $ct
            name = $nm
            bounds = @([int]$rect.Left, [int]$rect.Top, [int]$rect.Right, [int]$rect.Bottom)
          })
          $idx++
        }
        $winRect = New-Object WcxNative+WcxRect
        $hasRect = [WcxNative]::GetWindowRect($hwndPtr, [ref]$winRect)
        $capW = if ($hasRect) { $winRect.Right - $winRect.Left } else { 0 }
        $capH = if ($hasRect) { $winRect.Bottom - $winRect.Top } else { 0 }
        $capX = if ($hasRect) { $winRect.Left } else { 0 }
        $capY = if ($hasRect) { $winRect.Top } else { 0 }
        if ($capW -le 0 -or $capH -le 0) {
          $wrect = $el.Current.BoundingRectangle
          if (-not $wrect.IsEmpty -and $wrect.Width -gt 0 -and $wrect.Height -gt 0) {
            $capX = [int]$wrect.Left
            $capY = [int]$wrect.Top
            $capW = [int]$wrect.Width
            $capH = [int]$wrect.Height
          }
        }
        if ($capW -gt 0 -and $capH -gt 0) {
          $bmp = New-Object System.Drawing.Bitmap($capW, $capH)
          $g = [System.Drawing.Graphics]::FromImage($bmp)
          $hdc = $g.GetHdc()
          $pwOk = [WcxNative]::PrintWindow($hwndPtr, $hdc, 2)
          $g.ReleaseHdc($hdc)
          if (-not $pwOk -and ([WcxNative]::GetForegroundWindow() -eq $hwndPtr)) {
            $g.CopyFromScreen($capX, $capY, 0, 0, $bmp.Size)
            $pwOk = $true
          }
          $g.Dispose()
          if ($pwOk) {
            if ($bmp.Width -gt 1920) {
              $newW = 1920
              $newH = [int][Math]::Round($bmp.Height * (1920.0 / $bmp.Width))
              $scaled = New-Object System.Drawing.Bitmap($newW, $newH)
              $sg = [System.Drawing.Graphics]::FromImage($scaled)
              $sg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::Bilinear
              $sg.DrawImage($bmp, 0, 0, $newW, $newH)
              $sg.Dispose()
              $scaled.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
              $scaled.Dispose()
            } else {
              $bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
            }
          } else {
            # Do not leak unrelated foreground window pixels when occluded and PrintWindow fails.
            [System.IO.File]::WriteAllBytes($shot, [byte[]]@())
          }
          $bmp.Dispose()
        } else {
          [System.IO.File]::WriteAllBytes($shot, [byte[]]@())
        }
        Write-JsonLine @{ ok = $true; elements = @($items); window_rect = @([int]$capX, [int]$capY, [int]($capX + $capW), [int]($capY + $capH)) }
      }
      "focus_window" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        Focus-Hwnd $hwndPtr
        Start-Sleep -Milliseconds 300
        Write-JsonLine @{ ok = $true }
      }
      "discover_apps" {
        $apps = New-Object System.Collections.ArrayList
        $seen = @{}
        $skipName = "uninstall|卸载|readme|help|license|setup|update|更新|修复"
        function Add-AppEntry($name, $procName, $target, $kind, $src) {
          if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($target)) { return }
          $key = ($procName.ToLowerInvariant() + "|" + $target.ToLowerInvariant())
          if ($seen.ContainsKey($key)) { return }
          $seen[$key] = $true
          [void]$apps.Add([pscustomobject]@{
            display_name = $name.Trim()
            process_name = $procName.Trim()
            launch_target = $target.Trim()
            launch_kind = $kind
            source = $src
          })
        }
        $regPaths = @(
          "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*",
          "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*"
        )
        foreach ($rp in $regPaths) {
          try {
            Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue | ForEach-Object {
              if ($apps.Count -ge 400) { return }
              $exePath = [string]$_.'(default)'
              if ([string]::IsNullOrWhiteSpace($exePath)) { return }
              $exePath = $exePath.Trim('"').Trim()
              if (-not $exePath.ToLowerInvariant().EndsWith(".exe")) { return }
              if (-not (Test-Path -LiteralPath $exePath)) { return }
              $leaf = [System.IO.Path]::GetFileName($exePath)
              $disp = [System.IO.Path]::GetFileNameWithoutExtension($leaf)
              Add-AppEntry $disp $leaf $exePath "exe" "app_paths"
            }
          } catch {}
        }
        $wsh = $null
        try { $wsh = New-Object -ComObject WScript.Shell } catch {}
        $menuRoots = @(
          (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs"),
          (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
        )
        if ($null -ne $wsh) {
          foreach ($root in $menuRoots) {
            if ([string]::IsNullOrWhiteSpace($root) -or -not (Test-Path -LiteralPath $root)) { continue }
            try {
              Get-ChildItem -LiteralPath $root -Filter "*.lnk" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                if ($apps.Count -ge 400) { return }
                $baseName = $_.BaseName
                if ($baseName -match $skipName) { return }
                try {
                  $sc = $wsh.CreateShortcut($_.FullName)
                  $tgt = ([string]$sc.TargetPath).Trim()
                  if ([string]::IsNullOrWhiteSpace($tgt)) { return }
                  if (-not $tgt.ToLowerInvariant().EndsWith(".exe")) { return }
                  if (-not (Test-Path -LiteralPath $tgt)) { return }
                  $leaf = [System.IO.Path]::GetFileName($tgt)
                  Add-AppEntry $baseName $leaf $tgt "exe" "start_menu"
                } catch {}
              }
            } catch {}
          }
        }
        try {
          Get-StartApps -ErrorAction SilentlyContinue | ForEach-Object {
            if ($apps.Count -ge 400) { return }
            $nm = [string]$_.Name
            $aid = [string]$_.AppID
            if ([string]::IsNullOrWhiteSpace($nm) -or [string]::IsNullOrWhiteSpace($aid)) { return }
            if ($nm -match $skipName) { return }
            $pn = ""
            $aidLow = $aid.ToLowerInvariant()
            if ($aidLow.StartsWith("msteams")) { $pn = "ms-teams.exe" }
            elseif ($aidLow.StartsWith("microsoft.windowscalculator")) { $pn = "CalculatorApp.exe" }
            elseif ($aidLow.StartsWith("microsoft.screensketch")) { $pn = "SnippingTool.exe" }
            elseif ($aidLow.StartsWith("microsoft.windowsnotepad")) { $pn = "Notepad.exe" }
            elseif ($aidLow.StartsWith("microsoft.outlookforwindows")) { $pn = "olk.exe" }
            elseif ($aidLow.StartsWith("microsoft.paint")) { $pn = "mspaint.exe" }
            elseif ($aidLow.EndsWith(".exe")) { $pn = [System.IO.Path]::GetFileName($aid) }
            Add-AppEntry $nm $pn $aid "app_id" "start_apps"
          }
        } catch {}
        Write-JsonLine @{ ok = $true; apps = @($apps) }
      }
      "ocr_image" {
        $imgPath = [string]$req.path
        if ([string]::IsNullOrWhiteSpace($imgPath) -or -not (Test-Path -LiteralPath $imgPath)) {
          throw "OCR image path not found"
        }
        if ($null -eq $script:wcxOcrEngine) {
          Add-Type -AssemblyName System.Runtime.WindowsRuntime
          $script:wcxAsTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
          [void][Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
          [void][Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
          [void][Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
          $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
          if ($null -eq $eng) {
            $lang = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | Select-Object -First 1
            if ($null -ne $lang) { $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang) }
          }
          if ($null -eq $eng) { throw "No Windows OCR language pack installed" }
          $script:wcxOcrEngine = $eng
        }
        function Await-WcxWinRt($op, $resultType) {
          $task = $script:wcxAsTask.MakeGenericMethod($resultType).Invoke($null, @($op))
          $task.Wait() | Out-Null
          return $task.Result
        }
        $stream = $null
        $sbmp = $null
        try {
          $file = Await-WcxWinRt ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
          $stream = Await-WcxWinRt ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
          $decoder = Await-WcxWinRt ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
          $sbmp = Await-WcxWinRt ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
          $ocrRes = Await-WcxWinRt ($script:wcxOcrEngine.RecognizeAsync($sbmp)) ([Windows.Media.Ocr.OcrResult])
          $ocrLines = New-Object System.Collections.ArrayList
          foreach ($ln in $ocrRes.Lines) {
            if ($ocrLines.Count -ge 160) { break }
            $minX = 999999; $minY = 999999; $maxX = 0; $maxY = 0
            foreach ($w in $ln.Words) {
              $r = $w.BoundingRect
              if ($r.X -lt $minX) { $minX = [int]$r.X }
              if ($r.Y -lt $minY) { $minY = [int]$r.Y }
              if (($r.X + $r.Width) -gt $maxX) { $maxX = [int]($r.X + $r.Width) }
              if (($r.Y + $r.Height) -gt $maxY) { $maxY = [int]($r.Y + $r.Height) }
            }
            if ($maxX -gt $minX -and $maxY -gt $minY) {
              [void]$ocrLines.Add([pscustomobject]@{
                text = [string]$ln.Text
                bounds = @($minX, $minY, $maxX, $maxY)
              })
            }
          }
          Write-JsonLine @{ ok = $true; lines = @($ocrLines) }
        } finally {
          if ($null -ne $sbmp) { $sbmp.Dispose() }
          if ($null -ne $stream) { $stream.Dispose() }
        }
      }
      "launch_resolved" {
        $kind = [string]$req.launch_kind
        $target = [string]$req.target
        switch ($kind) {
          "exe" { Start-Process -FilePath $target }
          "app_id" { Start-Process -FilePath "explorer.exe" -ArgumentList ("shell:AppsFolder\" + $target) }
          "uri" { Start-Process $target }
          default { throw "unsupported launch_kind: $kind" }
        }
        Start-Sleep -Milliseconds 600
        Write-JsonLine @{ ok = $true }
      }
      "launch_app" {
        $app = [string]$req.app_name
        $base = [System.IO.Path]::GetFileNameWithoutExtension($app)
        $baseLower = $base.ToLowerInvariant()
        if ($baseLower -eq "ms-teams" -or $baseLower -eq "teams") {
          Start-Process "msteams:"
        } else {
          $proc = Get-Process -Name $base -ErrorAction SilentlyContinue | Where-Object { $_.MainModule -and $_.MainModule.FileName } | Select-Object -First 1
          if ($proc) { Start-Process $proc.MainModule.FileName } else { Start-Process $app }
        }
        Start-Sleep -Milliseconds 800
        Write-JsonLine @{ ok = $true }
      }
      "click_point" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        if ($hwndPtr -ne [IntPtr]::Zero) { [void][WcxNative]::SetForegroundWindow($hwndPtr) }
        $x = [int]$req.x
        $y = [int]$req.y
        [void][WcxNative]::SetCursorPos($x, $y)
        [WcxNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
        [WcxNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        if ($req.double -eq $true) {
          [WcxNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
          [WcxNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        }
        Start-Sleep -Milliseconds 150
        Write-JsonLine @{ ok = $true }
      }
      "scroll" {
        [WcxNative]::mouse_event(0x0800, 0, 0, [int]$req.delta_y, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 150
        Write-JsonLine @{ ok = $true }
      }
      "hotkey" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        if ($hwndPtr -ne [IntPtr]::Zero) { [void][WcxNative]::SetForegroundWindow($hwndPtr) }
        [System.Windows.Forms.SendKeys]::SendWait([string]$req.keys)
        Start-Sleep -Milliseconds 150
        Write-JsonLine @{ ok = $true }
      }
      "type_text" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        if ($hwndPtr -ne [IntPtr]::Zero) { [void][WcxNative]::SetForegroundWindow($hwndPtr) }
        Start-Sleep -Milliseconds 60
        $txt = [string]$req.text
        if (-not [string]::IsNullOrEmpty($txt)) {
          [System.Windows.Forms.Clipboard]::SetText($txt)
          Start-Sleep -Milliseconds 50
          [System.Windows.Forms.SendKeys]::SendWait("^v")
        }
        if ($req.press_enter -eq $true) {
          Start-Sleep -Milliseconds 100
          [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
        }
        Start-Sleep -Milliseconds 200
        Write-JsonLine @{ ok = $true }
      }
      "invoke_ref" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        $target = Find-TargetRef $hwndPtr ([string]$req.ref_id)
        if ($null -eq $target) { throw "UIA element ref not found" }
        $pat = $null
        if ($target.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {
          $pat.Invoke()
        } elseif ($target.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pat)) {
          $pat.Select()
        } else {
          $r = $target.Current.BoundingRectangle
          if ($r.IsEmpty -or $r.Width -le 0 -or $r.Height -le 0) { throw "UIA element has empty bounds" }
          $cx = [int]($r.Left + ($r.Width / 2))
          $cy = [int]($r.Top + ($r.Height / 2))
          [void][WcxNative]::SetCursorPos($cx, $cy)
          [WcxNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
          [WcxNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        }
        Start-Sleep -Milliseconds 150
        Write-JsonLine @{ ok = $true }
      }
      "set_text_ref" {
        $hwndPtr = [IntPtr]::new([int64]$req.hwnd)
        $target = Find-TargetRef $hwndPtr ([string]$req.ref_id)
        if ($null -eq $target) { throw "UIA element ref not found" }
        [void][WcxNative]::SetForegroundWindow($hwndPtr)
        try { $target.SetFocus() } catch {}
        $r = $target.Current.BoundingRectangle
        if (-not $r.IsEmpty -and $r.Width -gt 0 -and $r.Height -gt 0) {
          $cx = [int]($r.Left + ($r.Width / 2))
          $cy = [int]($r.Top + ($r.Height / 2))
          [void][WcxNative]::SetCursorPos($cx, $cy)
          [WcxNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
          [WcxNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        }
        Start-Sleep -Milliseconds 100
        $txt = [string]$req.text
        if (-not [string]::IsNullOrEmpty($txt)) {
          [System.Windows.Forms.Clipboard]::SetText($txt)
          Start-Sleep -Milliseconds 50
          [System.Windows.Forms.SendKeys]::SendWait("^v")
        }
        if ($req.press_enter -eq $true) {
          Start-Sleep -Milliseconds 100
          [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
        }
        Start-Sleep -Milliseconds 200
        Write-JsonLine @{ ok = $true }
      }
      default {
        Write-JsonLine @{ ok = $false; error = "unsupported UIA op: $op" }
      }
    }
  } catch {
    Write-JsonLine @{ ok = $false; error = [string]$_.Exception.Message }
  }
}
"#;

#[cfg(windows)]
struct PersistentUiaWorker {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

#[cfg(windows)]
impl Drop for PersistentUiaWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
impl PersistentUiaWorker {
    fn spawn() -> Result<Self, String> {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                UIA_PERSISTENT_WORKER_PS,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn persistent UIA worker: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "persistent UIA worker missing stdin".to_string())?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| "persistent UIA worker missing stdout".to_string())?;
        let mut stdout = BufReader::new(stdout_raw);
        let mut ready_line = String::new();
        loop {
            ready_line.clear();
            let n = stdout
                .read_line(&mut ready_line)
                .map_err(|e| format!("failed reading UIA worker ready line: {e}"))?;
            if n == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err("persistent UIA worker exited before ready".to_string());
            }
            let trimmed = ready_line.trim();
            if trimmed.starts_with('{') {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    if v.get("ready").and_then(serde_json::Value::as_bool) == Some(true) {
                        return Ok(Self {
                            child,
                            stdin,
                            stdout,
                        });
                    }
                }
            }
        }
    }

    fn send(&mut self, payload: &serde_json::Value) -> Result<serde_json::Value, String> {
        use std::io::{BufRead, Write};
        let mut line = serde_json::to_string(payload)
            .map_err(|e| format!("failed to encode UIA worker request: {e}"))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("UIA worker stdin write failed: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("UIA worker stdin flush failed: {e}"))?;
        let mut resp_line = String::new();
        loop {
            resp_line.clear();
            let n = self
                .stdout
                .read_line(&mut resp_line)
                .map_err(|e| format!("UIA worker stdout read failed: {e}"))?;
            if n == 0 {
                return Err("UIA worker exited unexpectedly (EOF)".to_string());
            }
            let trimmed = resp_line.trim();
            if trimmed.starts_with('{') {
                return serde_json::from_str::<serde_json::Value>(trimmed)
                    .map_err(|e| format!("invalid UIA worker JSON response: {e}"));
            }
        }
    }
}

#[cfg(windows)]
async fn send_uia_worker_request(
    payload: serde_json::Value,
) -> Result<serde_json::Value, String> {
    use std::sync::{Mutex, OnceLock};

    static WORKER: OnceLock<Mutex<Option<PersistentUiaWorker>>> = OnceLock::new();
    tokio::task::spawn_blocking(move || {
        let cell = WORKER.get_or_init(|| Mutex::new(None));
        let mut guard = cell
            .lock()
            .map_err(|_| "UIA worker mutex poisoned".to_string())?;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(PersistentUiaWorker::spawn()?);
            }
            let worker = guard.as_mut().expect("spawned worker");
            match worker.send(&payload) {
                Ok(val) => {
                    if val.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
                        return Ok(val);
                    }
                    let msg = val
                        .get("error")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown UIA worker error");
                    return Err(msg.to_string());
                }
                Err(io_err) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(io_err);
                    }
                }
            }
        }
        Err("UIA worker retry exhausted".to_string())
    })
    .await
    .map_err(|e| format!("UIA worker task panicked: {e}"))?
}

/// Concrete Windows UIA + screenshot adapter backed by a persistent warm
/// PowerShell worker (avoids repeated PowerShell/C# JIT cold-starts).
pub struct WindowsComputerController {
    #[cfg_attr(not(windows), allow(dead_code))]
    policy: ComputerPolicy,
}

impl WindowsComputerController {
    pub fn new(policy: ComputerPolicy) -> Self {
        Self { policy }
    }

    #[cfg(windows)]
    fn window_info_for_hwnd(
        hwnd: windows_sys::Win32::Foundation::HWND,
    ) -> Option<(u64, String, String, bool)> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowTextW, GetWindowThreadProcessId, IsIconic,
        };

        unsafe {
            if hwnd.is_null() {
                return None;
            }
            let mut title_buf = [0u16; 512];
            let title_len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
            let title = if title_len > 0 {
                OsString::from_wide(&title_buf[..title_len as usize])
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            };
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            let mut proc_name = String::new();
            if pid != 0 {
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !handle.is_null() {
                    let mut path_buf = [0u16; 1024];
                    let mut path_len = path_buf.len() as u32;
                    if QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len)
                        != 0
                        && path_len > 0
                    {
                        let full = OsString::from_wide(&path_buf[..path_len as usize])
                            .to_string_lossy()
                            .into_owned();
                        proc_name = Path::new(&full)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or(full);
                    }
                    CloseHandle(handle);
                }
            }
            let minimized = IsIconic(hwnd) != 0;
            Some((hwnd as usize as u64, proc_name, title, minimized))
        }
    }

    #[cfg(windows)]
    fn foreground_window_info(&self) -> Result<(u64, String, String), String> {
        use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

        unsafe {
            let hwnd = GetForegroundWindow();
            let Some((h, proc_name, title, _)) = Self::window_info_for_hwnd(hwnd) else {
                return Err("no foreground window found".to_string());
            };
            Ok((h, proc_name, title))
        }
    }

    #[cfg(windows)]
    async fn focus_hwnd_and_observe(&self, hwnd: u64) -> Result<DesktopObservation, String> {
        send_uia_worker_request(serde_json::json!({
            "op": "focus_window",
            "hwnd": hwnd,
        }))
        .await?;
        self.observe(Some(hwnd)).await
    }

    #[cfg(windows)]
    async fn capture_uia_and_screenshot(
        &self,
        hwnd: u64,
        process_name: String,
        window_title: String,
    ) -> Result<DesktopObservation, String> {
        let _ = std::fs::create_dir_all(&self.policy.evidence_dir);
        let obs_id = next_observation_id();
        let shot_path = self.policy.evidence_dir.join(format!("{obs_id}.png"));
        let resp = send_uia_worker_request(serde_json::json!({
            "op": "observe",
            "hwnd": hwnd,
            "shot": shot_path.display().to_string(),
        }))
        .await?;
        let elements: Vec<UiaElementRef> = match resp.get("elements") {
            Some(serde_json::Value::Array(arr)) => {
                serde_json::from_value(serde_json::Value::Array(arr.clone())).unwrap_or_default()
            }
            Some(obj @ serde_json::Value::Object(_)) => {
                serde_json::from_value::<UiaElementRef>(obj.clone())
                    .map(|e| vec![e])
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        };
        let window_rect: [i32; 4] = resp
            .get("window_rect")
            .and_then(|v| serde_json::from_value::<[i32; 4]>(v.clone()).ok())
            .unwrap_or([0, 0, 0, 0]);
        let uia_tree_digest =
            compute_uia_tree_digest(hwnd, &process_name, &window_title, &elements);
        let screen_bytes = std::fs::read(&shot_path).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&screen_bytes);
        let screen_hash = hex_encode(&hasher.finalize())[..16].to_string();

        Ok(DesktopObservation {
            observation_id: obs_id,
            foreground_hwnd: hwnd,
            process_name,
            window_title,
            uia_tree_digest,
            screen_hash,
            elements,
            screenshot_path: shot_path,
            window_rect,
            timestamp_ms: now_epoch_ms(),
        })
    }
}

#[async_trait(?Send)]
impl ComputerController for WindowsComputerController {
    fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
        #[cfg(windows)]
        {
            self.foreground_window_info().ok()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
            use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, IsWindowVisible};

            unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
                unsafe {
                    if IsWindowVisible(hwnd) == 0 {
                        return 1;
                    }
                    let windows = &mut *(lparam as *mut Vec<DesktopWindowSummary>);
                    if windows.len() >= 60 {
                        return 0;
                    }
                    if let Some((h, process_name, window_title, minimized)) =
                        WindowsComputerController::window_info_for_hwnd(hwnd)
                    {
                        if !window_title.trim().is_empty() {
                            windows.push(DesktopWindowSummary {
                                hwnd: h,
                                process_name,
                                window_title,
                                minimized,
                            });
                        }
                    }
                    1
                }
            }

            let mut windows: Vec<DesktopWindowSummary> = Vec::new();
            unsafe {
                EnumWindows(
                    Some(enum_cb),
                    (&mut windows as *mut Vec<DesktopWindowSummary>) as LPARAM,
                );
            }
            Ok(windows)
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
        #[cfg(windows)]
        {
            let (hwnd, proc_name, title) = if let Some(h) = target_hwnd.filter(|&v| v != 0) {
                use windows_sys::Win32::Foundation::HWND;
                use windows_sys::Win32::UI::WindowsAndMessaging::IsWindow;
                let win = (h as usize) as HWND;
                let valid = unsafe { IsWindow(win) != 0 };
                if !valid {
                    return Err(format!("target window hwnd={h} does not exist"));
                }
                let Some((resolved_h, proc_name, title, _)) = Self::window_info_for_hwnd(win)
                else {
                    return Err(format!("failed to read window info for hwnd={h}"));
                };
                (resolved_h, proc_name, title)
            } else {
                self.foreground_window_info()?
            };
            self.capture_uia_and_screenshot(hwnd, proc_name, title).await
        }
        #[cfg(not(windows))]
        {
            let _ = target_hwnd;
            Err("WindowsComputerController is only supported on Windows".to_string())
        }
    }

    async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
        #[cfg(windows)]
        {
            use std::sync::{Mutex, OnceLock};
            use std::time::Instant;

            const CACHE_TTL: Duration = Duration::from_secs(300);
            static APP_CACHE: OnceLock<Mutex<Option<(Instant, Vec<InstalledAppEntry>)>>> =
                OnceLock::new();
            let cell = APP_CACHE.get_or_init(|| Mutex::new(None));
            if let Ok(guard) = cell.lock() {
                if let Some((at, ref cached)) = *guard {
                    if at.elapsed() < CACHE_TTL {
                        return Ok(cached.clone());
                    }
                }
            }
            let resp = send_uia_worker_request(serde_json::json!({ "op": "discover_apps" })).await?;
            let apps: Vec<InstalledAppEntry> = match resp.get("apps") {
                Some(serde_json::Value::Array(arr)) => {
                    serde_json::from_value(serde_json::Value::Array(arr.clone()))
                        .unwrap_or_default()
                }
                Some(obj @ serde_json::Value::Object(_)) => {
                    serde_json::from_value::<InstalledAppEntry>(obj.clone())
                        .map(|e| vec![e])
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            if let Ok(mut guard) = cell.lock() {
                *guard = Some((Instant::now(), apps.clone()));
            }
            Ok(apps)
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    async fn ocr_screenshot(&self, path: &Path) -> Result<Vec<OcrLine>, String> {
        #[cfg(windows)]
        {
            let raw = path.display().to_string();
            let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string();
            let resp = send_uia_worker_request(serde_json::json!({
                "op": "ocr_image",
                "path": clean,
            }))
            .await?;
            let mut lines: Vec<OcrLine> = match resp.get("lines") {
                Some(serde_json::Value::Array(arr)) => {
                    serde_json::from_value(serde_json::Value::Array(arr.clone()))
                        .unwrap_or_default()
                }
                Some(obj @ serde_json::Value::Object(_)) => {
                    serde_json::from_value::<OcrLine>(obj.clone())
                        .map(|l| vec![l])
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            for line in &mut lines {
                line.text = compact_cjk_ocr_spaces(&line.text);
            }
            lines.retain(|l| !l.text.is_empty());
            Ok(lines)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err("Windows offline OCR is only supported on Windows".to_string())
        }
    }

    async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String> {
        #[cfg(windows)]
        {
            if let DesktopAction::FocusWindow { hwnd } = &action {
                return self.focus_hwnd_and_observe(*hwnd).await;
            }
            if let DesktopAction::LaunchApp { app_name } = &action {
                if let Ok(windows) = self.list_windows() {
                    if let Some(matched) = find_matching_window(&windows, Some(app_name), None) {
                        return self.focus_hwnd_and_observe(matched.hwnd).await;
                    }
                }
                let discovered = self.discover_apps().await.unwrap_or_default();
                let resolved = find_installed_apps(&discovered, Some(app_name), 10)
                    .into_iter()
                    .find(|entry| self.policy.check_resolved_app_launch(entry).is_ok())
                    .cloned();
                let match_proc = resolved
                    .as_ref()
                    .map(|e| e.process_name.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(app_name.as_str())
                    .to_string();
                if let Some(entry) = resolved {
                    send_uia_worker_request(serde_json::json!({
                        "op": "launch_resolved",
                        "launch_kind": entry.launch_kind,
                        "target": entry.launch_target,
                    }))
                    .await?;
                } else {
                    send_uia_worker_request(serde_json::json!({
                        "op": "launch_app",
                        "app_name": app_name,
                    }))
                    .await?;
                }
                let mut found_hwnd = None;
                for _ in 0..8 {
                    if let Ok(wins) = self.list_windows() {
                        if let Some(w) = find_matching_window(&wins, Some(&match_proc), None)
                            .or_else(|| find_matching_window(&wins, Some(app_name), None))
                        {
                            found_hwnd = Some(w.hwnd);
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                if let Some(hwnd) = found_hwnd {
                    return self.focus_hwnd_and_observe(hwnd).await;
                }
                return self.observe(None).await;
            }

            let target_hwnd = action.expected_hwnd().unwrap_or(0);
            let payload = match &action {
                DesktopAction::InvokeRef { ref_id, .. } => serde_json::json!({
                    "op": "invoke_ref",
                    "hwnd": target_hwnd,
                    "ref_id": ref_id,
                }),
                DesktopAction::SetTextRef {
                    ref_id,
                    text,
                    press_enter,
                    ..
                } => serde_json::json!({
                    "op": "set_text_ref",
                    "hwnd": target_hwnd,
                    "ref_id": ref_id,
                    "text": text,
                    "press_enter": press_enter,
                }),
                DesktopAction::TypeText {
                    text, press_enter, ..
                } => serde_json::json!({
                    "op": "type_text",
                    "hwnd": target_hwnd,
                    "text": text,
                    "press_enter": press_enter,
                }),
                DesktopAction::ClickPoint { x, y, double, .. } => serde_json::json!({
                    "op": "click_point",
                    "hwnd": target_hwnd,
                    "x": x,
                    "y": y,
                    "double": double,
                }),
                DesktopAction::Hotkey { keys, .. } => {
                    let send_keys = keys
                        .iter()
                        .map(|k| {
                            let lower = k.trim().to_ascii_lowercase();
                            match lower.as_str() {
                                "ctrl" | "control" => "^".to_string(),
                                "alt" => "%".to_string(),
                                "shift" => "+".to_string(),
                                "enter" => "{ENTER}".to_string(),
                                "tab" => "{TAB}".to_string(),
                                "esc" | "escape" => "{ESC}".to_string(),
                                _ => lower,
                            }
                        })
                        .collect::<String>();
                    serde_json::json!({
                        "op": "hotkey",
                        "hwnd": target_hwnd,
                        "keys": send_keys,
                    })
                }
                DesktopAction::Scroll { delta_y, .. } => serde_json::json!({
                    "op": "scroll",
                    "hwnd": target_hwnd,
                    "delta_y": delta_y,
                }),
                DesktopAction::FocusWindow { .. } | DesktopAction::LaunchApp { .. } => {
                    unreachable!("handled above")
                }
            };
            send_uia_worker_request(payload).await?;
            self.observe(action.expected_hwnd()).await
        }
        #[cfg(not(windows))]
        {
            let _ = action;
            Err("WindowsComputerController is only supported on Windows".to_string())
        }
    }
}

#[cfg(test)]
#[path = "computer_controller_tests.rs"]
mod tests;
