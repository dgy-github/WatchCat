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
        action: DesktopAction,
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

        // 3. Static secret & hotkey guards.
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
                self.policy.check_launch_app_allowed(app_name).map_err(|reason| {
                    ComputerGuardError::ProtectedWindowBlocked {
                        process_name: app_name.clone(),
                        window_title: String::new(),
                        reason,
                    }
                })?;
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

            // Re-observe live desktop right before mutating.
            let live_timeout = Duration::from_millis(self.policy.action_timeout_ms);
            let live = tokio::time::timeout(live_timeout, self.inner.observe(Some(expected_hwnd)))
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
                            (Some(e), Some(l)) => e.control_type != l.control_type || e.name != l.name,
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

/// Concrete Windows UIA + screenshot adapter.
/// Uses Win32 APIs directly for window metadata and a parameterized PowerShell
/// UIAutomation bridge (all inputs passed via environment variables) for
/// control invocation and screenshot evidence capture.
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
        let script = r#"
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WcxFocus {
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
"@
$hwnd = [IntPtr]::new([int64]$env:_WCX_UIA_HWND)
$cmd = if ([WcxFocus]::IsIconic($hwnd)) { 9 } else { 5 }
[void][WcxFocus]::ShowWindow($hwnd, $cmd)
$fg = [WcxFocus]::GetForegroundWindow()
$fgPid = [uint32]0
$tgtPid = [uint32]0
$fgTid = [WcxFocus]::GetWindowThreadProcessId($fg, [ref]$fgPid)
$tgtTid = [WcxFocus]::GetWindowThreadProcessId($hwnd, [ref]$tgtPid)
if ($fgTid -ne 0 -and $tgtTid -ne 0 -and $fgTid -ne $tgtTid) {
  [void][WcxFocus]::AttachThreadInput($fgTid, $tgtTid, $true)
  [void][WcxFocus]::BringWindowToTop($hwnd)
  [void][WcxFocus]::SetForegroundWindow($hwnd)
  [void][WcxFocus]::AttachThreadInput($fgTid, $tgtTid, $false)
} else {
  [void][WcxFocus]::BringWindowToTop($hwnd)
  [void][WcxFocus]::SetForegroundWindow($hwnd)
}
Start-Sleep -Milliseconds 350
"#;
        let out = tokio::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .env("_WCX_UIA_HWND", hwnd.to_string())
            .output()
            .await
            .map_err(|err| format!("failed to run focus_window bridge: {err}"))?;
        if !out.status.success() {
            return Err(format!(
                "UIA action 'focus_window' failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        self.observe(Some(hwnd)).await
    }

#[cfg(windows)]
const UIA_DPI_AWARE_PS: &str = r#"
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
"#;

#[cfg(windows)]
const UIA_FILTER_HEADER_PS: &str = r#"
$maxScan = [Math]::Min($found.Count, 2500)
$skipTypes = @("ControlType.Pane","ControlType.Group","ControlType.Custom","ControlType.Document","ControlType.Image","ControlType.Separator","ControlType.ScrollBar","ControlType.Header","ControlType.HeaderItem","ControlType.Window")
"#;

#[cfg(windows)]
const UIA_FILTER_CHECK_PS: &str = r#"
  $rect = $c.Current.BoundingRectangle
  if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { continue }
  $ct = [string]$c.Current.ControlType.ProgrammaticName
  $nm = ([string]$c.Current.Name).Trim()
  $aid = ([string]$c.Current.AutomationId).Trim()
  if ([string]::IsNullOrEmpty($nm) -and ($skipTypes -contains $ct)) { continue }
  if ([string]::IsNullOrEmpty($nm) -and [string]::IsNullOrEmpty($aid) -and $ct -ne "ControlType.Edit") { continue }
"#;

#[cfg(windows)]
const UIA_OBSERVE_SCRIPT_BODY: &str = r#"
__DPI__
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$hwnd = [IntPtr]::new([int64]$env:_WCX_UIA_HWND)
$shot = $env:_WCX_UIA_SHOT
$el = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
$cond = [System.Windows.Automation.Condition]::TrueCondition
$found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
$items = @()
$idx = 1
__HEADER__
for ($i = 0; $i -lt $maxScan -and $idx -le 400; $i++) {
  $c = $found.Item($i)
__CHECK__
  if ($nm.Length -gt 300) { $nm = $nm.Substring(0, 300) }
  $items += [pscustomobject]@{
    ref_id = "u$idx"
    automation_id = $aid
    control_type = $ct
    name = $nm
    bounds = @([int]$rect.Left, [int]$rect.Top, [int]$rect.Right, [int]$rect.Bottom)
  }
  $idx++
}
$wrect = $el.Current.BoundingRectangle
if (-not $wrect.IsEmpty -and $wrect.Width -gt 0 -and $wrect.Height -gt 0) {
  $bmp = New-Object System.Drawing.Bitmap([int]$wrect.Width, [int]$wrect.Height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen([int]$wrect.Left, [int]$wrect.Top, 0, 0, $bmp.Size)
  $bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
} else {
  [System.IO.File]::WriteAllBytes($shot, [byte[]]@())
}
$items | ConvertTo-Json -Compress -Depth 3
"#;

#[cfg(windows)]
const UIA_ACTION_SCRIPT_BODY: &str = r#"
__DPI__
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WcxInput {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
}
"@
$mode = $env:_WCX_UIA_MODE
$hwnd = [IntPtr]::new([int64]$env:_WCX_UIA_HWND)
switch ($mode) {
  "focus_window" { [void][WcxInput]::SetForegroundWindow($hwnd) }
  "click_point" {
    $x = [int]$env:_WCX_UIA_X
    $y = [int]$env:_WCX_UIA_Y
    [void][WcxInput]::SetCursorPos($x, $y)
    [WcxInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [WcxInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    if ($env:_WCX_UIA_DOUBLE -eq "true") {
      [WcxInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
      [WcxInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    }
  }
  "scroll" {
    [WcxInput]::mouse_event(0x0800, 0, 0, [int]$env:_WCX_UIA_DELTA_Y, [UIntPtr]::Zero)
  }
  "hotkey" {
    [System.Windows.Forms.SendKeys]::SendWait($env:_WCX_UIA_KEYS)
  }
  "type_text" {
    [void][WcxInput]::SetForegroundWindow($hwnd)
    Start-Sleep -Milliseconds 100
    if (-not [string]::IsNullOrEmpty($env:_WCX_UIA_TEXT)) {
      [System.Windows.Forms.Clipboard]::SetText($env:_WCX_UIA_TEXT)
      Start-Sleep -Milliseconds 80
      [System.Windows.Forms.SendKeys]::SendWait("^v")
    }
    if ($env:_WCX_UIA_ENTER -eq "true") {
      Start-Sleep -Milliseconds 120
      [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
    }
    Start-Sleep -Milliseconds 250
  }
  default {
    $el = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $idx = 1
    $target = $null
__HEADER__
    for ($i = 0; $i -lt $maxScan -and $idx -le 400; $i++) {
      $c = $found.Item($i)
__CHECK__
      if ("u$idx" -eq $env:_WCX_UIA_REF_ID) { $target = $c; break }
      $idx++
    }
    if ($null -eq $target) { throw "UIA element ref not found" }
    if ($mode -eq "invoke_ref") {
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
        [void][WcxInput]::SetCursorPos($cx, $cy)
        [WcxInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
        [WcxInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
      }
    } elseif ($mode -eq "set_text_ref") {
      [void][WcxInput]::SetForegroundWindow($hwnd)
      try { $target.SetFocus() } catch {}
      $r = $target.Current.BoundingRectangle
      if (-not $r.IsEmpty -and $r.Width -gt 0 -and $r.Height -gt 0) {
        $cx = [int]($r.Left + ($r.Width / 2))
        $cy = [int]($r.Top + ($r.Height / 2))
        [void][WcxInput]::SetCursorPos($cx, $cy)
        [WcxInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
        [WcxInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
      }
      Start-Sleep -Milliseconds 150
      if (-not [string]::IsNullOrEmpty($env:_WCX_UIA_TEXT)) {
        [System.Windows.Forms.Clipboard]::SetText($env:_WCX_UIA_TEXT)
        Start-Sleep -Milliseconds 80
        [System.Windows.Forms.SendKeys]::SendWait("^v")
      }
      if ($env:_WCX_UIA_ENTER -eq "true") {
        Start-Sleep -Milliseconds 120
        [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
      }
      Start-Sleep -Milliseconds 250
    }
  }
}
"#;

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
        let script = Self::UIA_OBSERVE_SCRIPT_BODY
            .replace("__DPI__", Self::UIA_DPI_AWARE_PS)
            .replace("__HEADER__", Self::UIA_FILTER_HEADER_PS)
            .replace("__CHECK__", Self::UIA_FILTER_CHECK_PS);
        let out = tokio::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .env("_WCX_UIA_HWND", hwnd.to_string())
            .env("_WCX_UIA_SHOT", shot_path.display().to_string())
            .output()
            .await
            .map_err(|err| format!("failed to run UIA observe bridge: {err}"))?;
        if !out.status.success() {
            return Err(format!(
                "UIA observe bridge failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let trimmed = stdout.trim();
        let elements: Vec<UiaElementRef> = if trimmed.is_empty() {
            Vec::new()
        } else if trimmed.starts_with('[') {
            serde_json::from_str(trimmed).unwrap_or_default()
        } else {
            serde_json::from_str::<UiaElementRef>(trimmed)
                .map(|e| vec![e])
                .unwrap_or_default()
        };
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
            timestamp_ms: now_epoch_ms(),
        })
    }
}

#[async_trait(?Send)]
impl ComputerController for WindowsComputerController {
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
                let script = r#"
$app = $env:_WCX_APP_NAME
$base = [System.IO.Path]::GetFileNameWithoutExtension($app)
$baseLower = $base.ToLowerInvariant()
if ($baseLower -eq "ms-teams" -or $baseLower -eq "teams") {
  Start-Process "msteams:"
} else {
  $proc = Get-Process -Name $base -ErrorAction SilentlyContinue | Where-Object { $_.MainModule -and $_.MainModule.FileName } | Select-Object -First 1
  if ($proc) {
    Start-Process $proc.MainModule.FileName
  } else {
    Start-Process $app
  }
}
Start-Sleep -Milliseconds 800
"#;
                let out = tokio::process::Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        script,
                    ])
                    .env("_WCX_APP_NAME", app_name)
                    .output()
                    .await
                    .map_err(|err| format!("failed to run launch_app bridge: {err}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "UIA action 'launch_app' failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let target_hwnd = self
                    .list_windows()
                    .ok()
                    .and_then(|wins| find_matching_window(&wins, Some(app_name), None).map(|w| w.hwnd));
                return self.observe(target_hwnd).await;
            }
            let mode = action.kind_name();
            let mut cmd = tokio::process::Command::new("powershell.exe");
            let script = Self::UIA_ACTION_SCRIPT_BODY
                .replace("__DPI__", Self::UIA_DPI_AWARE_PS)
                .replace("__HEADER__", Self::UIA_FILTER_HEADER_PS)
                .replace("__CHECK__", Self::UIA_FILTER_CHECK_PS);
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .env("_WCX_UIA_MODE", mode)
            .env("_WCX_UIA_HWND", action.expected_hwnd().unwrap_or(0).to_string());
            match &action {
                DesktopAction::InvokeRef { ref_id, .. } => {
                    cmd.env("_WCX_UIA_REF_ID", ref_id);
                }
                DesktopAction::SetTextRef {
                    ref_id,
                    text,
                    press_enter,
                    ..
                } => {
                    cmd.env("_WCX_UIA_REF_ID", ref_id)
                        .env("_WCX_UIA_TEXT", text)
                        .env("_WCX_UIA_ENTER", if *press_enter { "true" } else { "false" });
                }
                DesktopAction::TypeText {
                    text, press_enter, ..
                } => {
                    cmd.env("_WCX_UIA_TEXT", text)
                        .env("_WCX_UIA_ENTER", if *press_enter { "true" } else { "false" });
                }
                DesktopAction::ClickPoint { x, y, double, .. } => {
                    cmd.env("_WCX_UIA_X", x.to_string())
                        .env("_WCX_UIA_Y", y.to_string())
                        .env("_WCX_UIA_DOUBLE", if *double { "true" } else { "false" });
                }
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
                    cmd.env("_WCX_UIA_KEYS", send_keys);
                }
                DesktopAction::Scroll { delta_y, .. } => {
                    cmd.env("_WCX_UIA_DELTA_Y", delta_y.to_string());
                }
                DesktopAction::FocusWindow { .. } | DesktopAction::LaunchApp { .. } => {}
            }
            let out = cmd
                .output()
                .await
                .map_err(|err| format!("failed to run UIA action bridge: {err}"))?;
            if !out.status.success() {
                return Err(format!(
                    "UIA action '{mode}' failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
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
