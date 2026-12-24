//! Controlled Browser Use (CDP) with NOCA model-external guardrails.
//!
//! Security & correctness invariants enforced outside the model:
//! 1. Loopback-only CDP endpoints (`127.0.0.1`, `localhost`, `[::1]`) and
//!    isolated browser profile / per-task download directories.
//! 2. Domain policy (`http`/`https` only, `denied_domains` always overrides
//!    `allowed_domains`).
//! 3. Action-Observation Binding: every mutating element/scroll action must
//!    carry `expected_observation_id`; right before mutating, the guard
//!    re-observes live page state and rejects on URL or DOM fingerprint drift.
//! 4. Reconciliation: after a mutating action times out, automatic retries are
//!    forbidden; callers must call [`GuardedBrowserController::observe_guarded`]
//!    before any further mutation.
//! 5. Sensitive-page auto-pause: payment/checkout/bank/OAuth/password pages
//!    pause with [`BrowserGuardError::SensitivePagePause`] for L1 takeover.
//! 6. Secret rejection: credentials cannot be typed through model text.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;
use wcx_config::BrowserConfig;

use crate::personal_profile::contains_sensitive_secret;

const MAX_OBSERVED_ELEMENTS: usize = 80;
const MAX_LABEL_CHARS: usize = 120;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const RECONCILE_OBSERVE_TIMEOUT_MS: u64 = 2_000;

static OBS_SEQ: AtomicU64 = AtomicU64::new(1);
static RNG_SEQ: AtomicU64 = AtomicU64::new(1);

// ── Public Data Contracts (Roadmap §4.3) ─────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserElementRef {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub tag: String,
    pub editable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserObservation {
    pub observation_id: String,
    pub url: String,
    pub title: String,
    pub dom_fingerprint: String,
    pub elements: Vec<BrowserElementRef>,
    pub screenshot_path: Option<PathBuf>,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrowserAction {
    Navigate {
        url: String,
    },
    ClickRef {
        expected_observation_id: String,
        ref_id: String,
    },
    TypeRef {
        expected_observation_id: String,
        ref_id: String,
        text: String,
        press_enter: bool,
    },
    SelectRef {
        expected_observation_id: String,
        ref_id: String,
        value: String,
    },
    Scroll {
        expected_observation_id: String,
        delta_y: i32,
    },
    WaitFor {
        text_or_selector: String,
        timeout_ms: u64,
    },
}

impl BrowserAction {
    pub fn expected_observation_id(&self) -> Option<&str> {
        match self {
            Self::ClickRef {
                expected_observation_id,
                ..
            }
            | Self::TypeRef {
                expected_observation_id,
                ..
            }
            | Self::SelectRef {
                expected_observation_id,
                ..
            }
            | Self::Scroll {
                expected_observation_id,
                ..
            } => Some(expected_observation_id.as_str()),
            Self::Navigate { .. } | Self::WaitFor { .. } => None,
        }
    }

    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::WaitFor { .. })
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Navigate { .. } => "navigate",
            Self::ClickRef { .. } => "click",
            Self::TypeRef { .. } => "type",
            Self::SelectRef { .. } => "select",
            Self::Scroll { .. } => "scroll",
            Self::WaitFor { .. } => "wait_for",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadEntry {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub executable_warning: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserGuardError {
    DomainBlocked {
        url: String,
        reason: String,
    },
    SensitivePagePause {
        reason: String,
        observation: Box<BrowserObservation>,
    },
    ObservationDrift {
        expected_observation_id: String,
        current_observation: Box<BrowserObservation>,
        reason: String,
    },
    UnknownElementRef {
        ref_id: String,
        observation_id: String,
    },
    ElementNotEditable {
        ref_id: String,
        observation_id: String,
    },
    ReconciliationRequired {
        action: String,
        observation: Option<Box<BrowserObservation>>,
        reason: String,
    },
    SecretRejected {
        reason: String,
    },
    Transport(String),
}

impl fmt::Display for BrowserGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DomainBlocked { url, reason } => {
                write!(f, "browser navigation blocked for '{url}': {reason}")
            }
            Self::SensitivePagePause {
                reason,
                observation,
            } => write!(
                f,
                "sensitive page paused for L1 human takeover ({reason}) at '{}'",
                observation.url
            ),
            Self::ObservationDrift {
                expected_observation_id,
                current_observation,
                reason,
            } => write!(
                f,
                "observation drift: expected '{expected_observation_id}', current '{}' ({reason})",
                current_observation.observation_id
            ),
            Self::UnknownElementRef {
                ref_id,
                observation_id,
            } => write!(
                f,
                "unknown element ref '{ref_id}' in observation '{observation_id}'"
            ),
            Self::ElementNotEditable {
                ref_id,
                observation_id,
            } => write!(
                f,
                "element '{ref_id}' in observation '{observation_id}' is not editable"
            ),
            Self::ReconciliationRequired {
                action, reason, ..
            } => write!(
                f,
                "reconciliation required after '{action}': {reason}; call browser_observe before retrying"
            ),
            Self::SecretRejected { reason } => write!(f, "secret rejected: {reason}"),
            Self::Transport(msg) => write!(f, "browser transport error: {msg}"),
        }
    }
}

impl std::error::Error for BrowserGuardError {}

// ── Policy & Deterministic Helpers ───────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPolicy {
    pub profile_dir: PathBuf,
    pub downloads_root: PathBuf,
    pub task_id: String,
    pub allowed_domains: Vec<String>,
    pub denied_domains: Vec<String>,
    pub sensitive_url_patterns: Vec<String>,
    pub action_timeout_ms: u64,
}

impl BrowserPolicy {
    pub fn from_config(cfg: &BrowserConfig, global_dir: &Path, task_id: impl Into<String>) -> Self {
        let profile_dir = cfg
            .profile_dir
            .clone()
            .unwrap_or_else(|| global_dir.join("browser-profile"));
        let downloads_root = cfg
            .downloads_dir
            .clone()
            .unwrap_or_else(|| global_dir.join("downloads"));
        Self {
            profile_dir,
            downloads_root,
            task_id: sanitize_task_id(&task_id.into()),
            allowed_domains: cfg
                .allowed_domains
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            denied_domains: cfg
                .denied_domains
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            sensitive_url_patterns: cfg
                .sensitive_url_patterns
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            action_timeout_ms: cfg.action_timeout_ms.clamp(500, 120_000),
        }
    }

    pub fn task_downloads_dir(&self) -> PathBuf {
        self.downloads_root.join(&self.task_id)
    }

    pub fn evidence_dir(&self) -> PathBuf {
        self.downloads_root.join("evidence")
    }

    pub fn validate_navigation_url(&self, raw_url: &str) -> Result<Url, String> {
        let parsed = Url::parse(raw_url.trim())
            .map_err(|err| format!("invalid URL '{raw_url}': {err}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported URL scheme '{}'; only http/https are allowed",
                parsed.scheme()
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| "URL must contain a host".to_string())?
            .to_ascii_lowercase();
        for pattern in &self.denied_domains {
            if domain_matches(&host, pattern) {
                return Err(format!("domain '{host}' matches denied rule '{pattern}'"));
            }
        }
        if !self.allowed_domains.is_empty()
            && !self
                .allowed_domains
                .iter()
                .any(|pattern| domain_matches(&host, pattern))
        {
            return Err(format!(
                "domain '{host}' is not in browser allowed_domains allowlist"
            ));
        }
        Ok(parsed)
    }

    pub fn detect_sensitive_page(
        &self,
        url: &str,
        title: &str,
        elements: &[BrowserElementRef],
    ) -> Option<String> {
        let lower_url = url.to_ascii_lowercase();
        let lower_title = title.to_lowercase();

        for custom in &self.sensitive_url_patterns {
            if !custom.is_empty() && lower_url.contains(custom) {
                return Some(format!("matched custom sensitive pattern '{custom}'"));
            }
        }

        const SENSITIVE_URL_KEYWORDS: &[(&str, &str)] = &[
            ("checkout", "checkout/payment page"),
            ("payment", "payment page"),
            ("/pay", "payment endpoint"),
            ("pay.", "payment host"),
            ("cashier", "payment cashier page"),
            ("billing", "billing page"),
            ("alipay", "Alipay payment page"),
            ("wxpay", "WeChat Pay page"),
            ("stripe.com", "Stripe payment page"),
            ("paypal.com", "PayPal payment page"),
            ("bank", "banking page"),
            ("oauth", "OAuth authorization page"),
            ("/authorize", "authorization consent page"),
            ("/consent", "consent page"),
            ("change-password", "password change page"),
            ("change_password", "password change page"),
            ("reset-password", "password reset page"),
            ("security/tokens", "API token settings page"),
            ("/login", "login page"),
            ("/signin", "sign-in page"),
            ("/2fa", "two-factor verification page"),
            ("/mfa", "MFA verification page"),
        ];
        for (needle, reason) in SENSITIVE_URL_KEYWORDS {
            if lower_url.contains(needle) {
                return Some((*reason).to_string());
            }
        }

        const SENSITIVE_TITLE_KEYWORDS: &[(&str, &str)] = &[
            ("收银台", "payment cashier page"),
            ("支付", "payment page"),
            ("付款", "payment page"),
            ("结算", "checkout page"),
            ("银行", "banking page"),
            ("授权确认", "OAuth/consent page"),
            ("修改密码", "password change page"),
            ("重置密码", "password reset page"),
            ("二次验证", "2FA verification page"),
            ("登录", "login page"),
            ("checkout", "checkout page"),
            ("payment", "payment page"),
            ("authorize application", "OAuth authorization page"),
            ("change password", "password change page"),
            ("sign in", "sign-in page"),
            ("log in", "login page"),
            ("two-factor", "2FA verification page"),
        ];
        for (needle, reason) in SENSITIVE_TITLE_KEYWORDS {
            if lower_title.contains(needle) {
                return Some((*reason).to_string());
            }
        }

        for elem in elements {
            if elem.role.eq_ignore_ascii_case("password")
                || elem.label.to_lowercase().contains("password")
                || elem.label.contains("密码")
            {
                if elem.editable {
                    return Some("page contains editable password input".to_string());
                }
            }
        }

        None
    }
}

fn sanitize_task_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    h == p || h.ends_with(&format!(".{p}"))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

pub fn compute_dom_fingerprint(url: &str, title: &str, elements: &[BrowserElementRef]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hasher.update([0u8]);
    hasher.update(title.as_bytes());
    hasher.update([0u8]);
    for e in elements {
        hasher.update(e.ref_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.role.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.label.as_bytes());
        hasher.update([0u8]);
        hasher.update(e.tag.as_bytes());
        hasher.update([if e.editable { 1u8 } else { 0u8 }]);
        hasher.update([0xffu8]);
    }
    hex_encode(&hasher.finalize())[..16].to_string()
}

pub fn is_executable_download(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "msi"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "scr"
            | "com"
            | "js"
            | "hta"
            | "dll"
            | "sh"
            | "appimage"
    )
}

fn is_strictly_inside_dir(path: &Path, dir: &Path) -> bool {
    // Prefer canonical paths when both exist so symlinks cannot escape.
    if let (Ok(canon_path), Ok(canon_dir)) = (fs::canonicalize(path), fs::canonicalize(dir)) {
        return canon_path.starts_with(&canon_dir) && canon_path != canon_dir;
    }
    let has_parent_dir = path
        .components()
        .any(|c| matches!(c, Component::ParentDir));
    if has_parent_dir {
        return false;
    }
    path.starts_with(dir) && path != dir
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex_encode(&hasher.finalize()))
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

fn next_observation_id() -> String {
    let seq = OBS_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("obs-{}-{seq}", now_epoch_ms())
}

// ── Controller Trait & NOCA Model-External Guard ─────────────────────────────

#[async_trait(?Send)]
pub trait BrowserController {
    async fn observe(&self) -> Result<BrowserObservation, String>;
    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, String>;
    async fn list_downloads(&self) -> Result<Vec<PathBuf>, String>;
}

/// Deterministic wrapper enforcing NOCA "authority outside the model" rules
/// around any [`BrowserController`] implementation.
pub struct GuardedBrowserController<C: BrowserController> {
    inner: C,
    policy: BrowserPolicy,
    last_observation: RefCell<Option<BrowserObservation>>,
    pending_reconciliation: Cell<bool>,
}

impl<C: BrowserController> GuardedBrowserController<C> {
    pub fn new(inner: C, policy: BrowserPolicy) -> Self {
        Self {
            inner,
            policy,
            last_observation: RefCell::new(None),
            pending_reconciliation: Cell::new(false),
        }
    }

    pub fn policy(&self) -> &BrowserPolicy {
        &self.policy
    }

    pub fn last_observation(&self) -> Option<BrowserObservation> {
        self.last_observation.borrow().clone()
    }

    pub fn needs_reconciliation(&self) -> bool {
        self.pending_reconciliation.get()
    }

    pub async fn observe_guarded(&self) -> Result<BrowserObservation, BrowserGuardError> {
        let timeout_dur = Duration::from_millis(self.policy.action_timeout_ms);
        let obs = tokio::time::timeout(timeout_dur, self.inner.observe())
            .await
            .map_err(|_| BrowserGuardError::Transport("browser observe timed out".to_string()))?
            .map_err(BrowserGuardError::Transport)?;
        self.pending_reconciliation.set(false);
        self.last_observation.replace(Some(obs.clone()));
        Ok(obs)
    }

    pub async fn execute_guarded(
        &self,
        action: BrowserAction,
    ) -> Result<BrowserObservation, BrowserGuardError> {
        if action.is_mutating() && self.pending_reconciliation.get() {
            return Err(BrowserGuardError::ReconciliationRequired {
                action: action.kind_name().to_string(),
                observation: self.last_observation().map(Box::new),
                reason: "previous mutating action timed out without verified post-state"
                    .to_string(),
            });
        }

        match &action {
            BrowserAction::Navigate { url } => {
                self.policy
                    .validate_navigation_url(url)
                    .map_err(|reason| BrowserGuardError::DomainBlocked {
                        url: url.clone(),
                        reason,
                    })?;
            }
            BrowserAction::TypeRef { text, .. } => {
                if contains_sensitive_secret(text) {
                    return Err(BrowserGuardError::SecretRejected {
                        reason: "refused to type credential or secret through browser tool"
                            .to_string(),
                    });
                }
            }
            _ => {}
        }

        if let Some(expected_id) = action.expected_observation_id() {
            let expected_obs = self.last_observation().ok_or_else(|| {
                BrowserGuardError::Transport(
                    "no prior browser observation available; call browser_observe first"
                        .to_string(),
                )
            })?;
            if expected_obs.observation_id != expected_id {
                return Err(BrowserGuardError::ObservationDrift {
                    expected_observation_id: expected_id.to_string(),
                    current_observation: Box::new(expected_obs),
                    reason: "expected_observation_id does not match latest observation".to_string(),
                });
            }

            match &action {
                BrowserAction::ClickRef { ref_id, .. }
                | BrowserAction::TypeRef { ref_id, .. }
                | BrowserAction::SelectRef { ref_id, .. } => {
                    let elem = expected_obs
                        .elements
                        .iter()
                        .find(|e| e.ref_id == *ref_id)
                        .ok_or_else(|| BrowserGuardError::UnknownElementRef {
                            ref_id: ref_id.clone(),
                            observation_id: expected_obs.observation_id.clone(),
                        })?;
                    if matches!(action, BrowserAction::TypeRef { .. }) && !elem.editable {
                        return Err(BrowserGuardError::ElementNotEditable {
                            ref_id: ref_id.clone(),
                            observation_id: expected_obs.observation_id.clone(),
                        });
                    }
                }
                _ => {}
            }

            // Live pre-flight re-observation: reject blind clicks on async redirects
            // or DOM mutations (popups/overlays/navigation races).
            let live_timeout = Duration::from_millis(self.policy.action_timeout_ms);
            let live = tokio::time::timeout(live_timeout, self.inner.observe())
                .await
                .map_err(|_| {
                    BrowserGuardError::Transport(
                        "pre-flight observation timed out before executing action".to_string(),
                    )
                })?
                .map_err(BrowserGuardError::Transport)?;

            if live.url != expected_obs.url || live.dom_fingerprint != expected_obs.dom_fingerprint
            {
                let reason = if live.url != expected_obs.url {
                    format!(
                        "page URL changed from '{}' to '{}'",
                        expected_obs.url, live.url
                    )
                } else {
                    format!(
                        "DOM fingerprint changed from '{}' to '{}'",
                        expected_obs.dom_fingerprint, live.dom_fingerprint
                    )
                };
                self.last_observation.replace(Some(live.clone()));
                return Err(BrowserGuardError::ObservationDrift {
                    expected_observation_id: expected_id.to_string(),
                    current_observation: Box::new(live),
                    reason,
                });
            }

            if let Some(reason) =
                self.policy
                    .detect_sensitive_page(&live.url, &live.title, &live.elements)
            {
                self.last_observation.replace(Some(live.clone()));
                return Err(BrowserGuardError::SensitivePagePause {
                    reason,
                    observation: Box::new(live),
                });
            }
        }

        let action_kind = action.kind_name().to_string();
        let is_mutating = action.is_mutating();
        let timeout_dur = Duration::from_millis(self.policy.action_timeout_ms);
        let obs = match tokio::time::timeout(timeout_dur, self.inner.execute(action)).await {
            Ok(Ok(obs)) => obs,
            Ok(Err(err)) => return Err(BrowserGuardError::Transport(err)),
            Err(_) => {
                if is_mutating {
                    self.pending_reconciliation.set(true);
                    let reconciled = tokio::time::timeout(
                        Duration::from_millis(RECONCILE_OBSERVE_TIMEOUT_MS),
                        self.inner.observe(),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok);
                    if let Some(ref obs) = reconciled {
                        self.last_observation.replace(Some(obs.clone()));
                    }
                    return Err(BrowserGuardError::ReconciliationRequired {
                        action: action_kind,
                        observation: reconciled.map(Box::new),
                        reason: format!(
                            "action timed out after {}ms; automatic retry is forbidden",
                            self.policy.action_timeout_ms
                        ),
                    });
                }
                return Err(BrowserGuardError::Transport(format!(
                    "wait_for timed out after {}ms",
                    self.policy.action_timeout_ms
                )));
            }
        };

        self.pending_reconciliation.set(false);
        self.last_observation.replace(Some(obs.clone()));

        if let Some(reason) = self
            .policy
            .detect_sensitive_page(&obs.url, &obs.title, &obs.elements)
        {
            return Err(BrowserGuardError::SensitivePagePause {
                reason,
                observation: Box::new(obs),
            });
        }

        Ok(obs)
    }

    pub async fn list_downloads_guarded(&self) -> Result<Vec<DownloadEntry>, BrowserGuardError> {
        let dir = self.policy.task_downloads_dir();
        let raw_paths = self
            .inner
            .list_downloads()
            .await
            .map_err(BrowserGuardError::Transport)?;
        let mut entries = Vec::new();
        for path in raw_paths {
            if !is_strictly_inside_dir(&path, &dir) || !path.is_file() {
                continue;
            }
            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let sha256 = sha256_file(&path).map_err(BrowserGuardError::Transport)?;
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            entries.push(DownloadEntry {
                executable_warning: is_executable_download(&path),
                path,
                file_name,
                size_bytes: meta.len(),
                sha256,
            });
        }
        entries.sort_by(|a, b| a.file_name.cmp(&b.file_name));
        Ok(entries)
    }
}

// ── Pure-Rust Loopback CDP Transport ─────────────────────────────────────────

struct CdpSession {
    stream: TcpStream,
    next_id: u64,
    download_dir_configured: bool,
    pending_buf: Vec<u8>,
}

/// Pure-Rust Chrome DevTools Protocol controller over loopback HTTP + RFC 6455 WebSocket.
pub struct CdpBrowserController {
    cdp_url: String,
    policy: BrowserPolicy,
    session: AsyncMutex<Option<CdpSession>>,
}

impl CdpBrowserController {
    pub fn new(cdp_url: impl Into<String>, policy: BrowserPolicy) -> Result<Self, String> {
        let raw = cdp_url.into().trim().to_string();
        let parsed = Url::parse(&raw).map_err(|err| format!("invalid cdp_url '{raw}': {err}"))?;
        if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
            return Err(format!(
                "unsupported cdp_url scheme '{}'; expected http/https/ws/wss",
                parsed.scheme()
            ));
        }
        let host = parsed.host_str().unwrap_or("");
        if !is_loopback_host(host) {
            return Err(format!(
                "refusing non-loopback CDP host '{host}'; only 127.0.0.1/localhost/[::1] allowed"
            ));
        }
        Ok(Self {
            cdp_url: raw,
            policy,
            session: AsyncMutex::new(None),
        })
    }

    async fn ensure_session<'a>(
        &'a self,
        guard: &'a mut Option<CdpSession>,
    ) -> Result<&'a mut CdpSession, String> {
        if guard.is_none() {
            let ws_url = if self.cdp_url.starts_with("ws://") || self.cdp_url.starts_with("wss://")
            {
                self.cdp_url.clone()
            } else {
                discover_cdp_ws_url(&self.cdp_url).await?
            };
            let stream = connect_ws(&ws_url).await?;
            *guard = Some(CdpSession {
                stream,
                next_id: 1,
                download_dir_configured: false,
                pending_buf: Vec::new(),
            });
        }
        let sess = guard.as_mut().unwrap();
        if !sess.download_dir_configured {
            let dl_dir = self.policy.task_downloads_dir();
            let _ = fs::create_dir_all(&dl_dir);
            let _ = send_cdp_command(
                sess,
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": "allow",
                    "downloadPath": dl_dir.display().to_string(),
                    "eventsEnabled": false
                }),
            )
            .await;
            sess.download_dir_configured = true;
        }
        Ok(sess)
    }

    async fn observe_with_session(&self, sess: &mut CdpSession) -> Result<BrowserObservation, String> {
        let js = format!(
            r#"(() => {{
  const max = {MAX_OBSERVED_ELEMENTS};
  const maxLabel = {MAX_LABEL_CHARS};
  const sel = 'a,button,input,select,textarea,[role="button"],[role="link"],[role="textbox"]';
  const nodes = Array.from(document.querySelectorAll(sel));
  const elements = [];
  let idx = 1;
  for (const el of nodes) {{
    if (elements.length >= max) break;
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : {{ width: 1, height: 1 }};
    if (rect.width <= 0 && rect.height <= 0) continue;
    const tag = (el.tagName || '').toLowerCase();
    const inputType = (el.getAttribute && (el.getAttribute('type') || '')).toLowerCase();
    const role = inputType === 'password'
      ? 'password'
      : ((el.getAttribute && el.getAttribute('role')) || tag || 'element');
    const rawLabel = (
      (el.getAttribute && el.getAttribute('aria-label')) ||
      el.innerText ||
      el.value ||
      (el.getAttribute && el.getAttribute('placeholder')) ||
      (el.getAttribute && el.getAttribute('name')) ||
      ''
    ).replace(/\s+/g, ' ').trim();
    const label = rawLabel.slice(0, maxLabel);
    const refId = 'e' + idx++;
    if (el.setAttribute) el.setAttribute('data-wcx-ref', refId);
    const editable = (tag === 'input' && !['button','submit','reset','checkbox','radio','hidden'].includes(inputType))
      || tag === 'textarea'
      || tag === 'select'
      || !!el.isContentEditable;
    elements.push({{ ref_id: refId, role, label, tag, editable }});
  }}
  return JSON.stringify({{
    url: String(location.href || ''),
    title: String(document.title || ''),
    elements
  }});
}})()"#
        );

        let eval_res = send_cdp_command(
            sess,
            "Runtime.evaluate",
            json!({ "expression": js, "returnByValue": true }),
        )
        .await?;
        let raw_json = eval_res
            .pointer("/result/value")
            .and_then(Value::as_str)
            .ok_or_else(|| "CDP Runtime.evaluate did not return snapshot JSON".to_string())?;
        let snapshot: Value = serde_json::from_str(raw_json)
            .map_err(|err| format!("failed to parse DOM snapshot JSON: {err}"))?;
        let url = snapshot
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let title = snapshot
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let elements: Vec<BrowserElementRef> = snapshot
            .get("elements")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let dom_fingerprint = compute_dom_fingerprint(&url, &title, &elements);
        let observation_id = next_observation_id();

        let screenshot_path = match send_cdp_command(
            sess,
            "Page.captureScreenshot",
            json!({ "format": "png" }),
        )
        .await
        {
            Ok(shot) => {
                if let Some(b64) = shot.get("data").and_then(Value::as_str) {
                    if let Ok(bytes) = B64.decode(b64) {
                        let ev_dir = self.policy.evidence_dir();
                        if fs::create_dir_all(&ev_dir).is_ok() {
                            let target = ev_dir.join(format!("{observation_id}.png"));
                            if fs::write(&target, bytes).is_ok() {
                                Some(target)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Err(_) => None,
        };

        Ok(BrowserObservation {
            observation_id,
            url,
            title,
            dom_fingerprint,
            elements,
            screenshot_path,
            timestamp_ms: now_epoch_ms(),
        })
    }
}

#[async_trait(?Send)]
impl BrowserController for CdpBrowserController {
    async fn observe(&self) -> Result<BrowserObservation, String> {
        let mut guard = self.session.lock().await;
        let sess = self.ensure_session(&mut guard).await?;
        match self.observe_with_session(sess).await {
            Ok(obs) => Ok(obs),
            Err(err) => {
                *guard = None;
                Err(err)
            }
        }
    }

    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, String> {
        let mut guard = self.session.lock().await;
        let sess = self.ensure_session(&mut guard).await?;
        let res = match action {
            BrowserAction::Navigate { url } => {
                send_cdp_command(sess, "Page.navigate", json!({ "url": url })).await
            }
            BrowserAction::ClickRef { ref_id, .. } => {
                let ref_json = serde_json::to_string(&ref_id).map_err(|e| e.to_string())?;
                let expr = format!(
                    "(() => {{ const el = document.querySelector('[data-wcx-ref=' + JSON.stringify({ref_json}) + ']'); if (!el) throw new Error('ref not found'); el.click(); return true; }})()"
                );
                send_cdp_command(
                    sess,
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                )
                .await
            }
            BrowserAction::TypeRef {
                ref_id,
                text,
                press_enter,
                ..
            } => {
                let ref_json = serde_json::to_string(&ref_id).map_err(|e| e.to_string())?;
                let text_json = serde_json::to_string(&text).map_err(|e| e.to_string())?;
                let enter_js = if press_enter {
                    "el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); el.form && el.form.requestSubmit && el.form.requestSubmit();"
                } else {
                    ""
                };
                let expr = format!(
                    "(() => {{ const el = document.querySelector('[data-wcx-ref=' + JSON.stringify({ref_json}) + ']'); if (!el) throw new Error('ref not found'); el.focus(); el.value = {text_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); {enter_js} return true; }})()"
                );
                send_cdp_command(
                    sess,
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                )
                .await
            }
            BrowserAction::SelectRef { ref_id, value, .. } => {
                let ref_json = serde_json::to_string(&ref_id).map_err(|e| e.to_string())?;
                let val_json = serde_json::to_string(&value).map_err(|e| e.to_string())?;
                let expr = format!(
                    "(() => {{ const el = document.querySelector('[data-wcx-ref=' + JSON.stringify({ref_json}) + ']'); if (!el) throw new Error('ref not found'); el.value = {val_json}; el.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()"
                );
                send_cdp_command(
                    sess,
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                )
                .await
            }
            BrowserAction::Scroll { delta_y, .. } => {
                let expr = format!("(() => {{ window.scrollBy(0, {delta_y}); return true; }})()");
                send_cdp_command(
                    sess,
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                )
                .await
            }
            BrowserAction::WaitFor {
                text_or_selector,
                timeout_ms,
            } => {
                let needle_json =
                    serde_json::to_string(&text_or_selector).map_err(|e| e.to_string())?;
                let expr = format!(
                    "(() => {{ const q = {needle_json}; return Boolean((document.body && document.body.innerText && document.body.innerText.includes(q)) || document.querySelector(q)); }})()"
                );
                let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms.min(60_000));
                loop {
                    let check = send_cdp_command(
                        sess,
                        "Runtime.evaluate",
                        json!({ "expression": expr, "returnByValue": true }),
                    )
                    .await;
                    if let Ok(val) = check {
                        if val.pointer("/result/value").and_then(Value::as_bool) == Some(true) {
                            break Ok(val);
                        }
                    }
                    if std::time::Instant::now() >= deadline {
                        break Err(format!("wait_for timed out waiting for '{text_or_selector}'"));
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        };

        if let Err(err) = res {
            *guard = None;
            return Err(err);
        }
        match self.observe_with_session(sess).await {
            Ok(obs) => Ok(obs),
            Err(err) => {
                *guard = None;
                Err(err)
            }
        }
    }

    async fn list_downloads(&self) -> Result<Vec<PathBuf>, String> {
        let dir = self.policy.task_downloads_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let read_dir = fs::read_dir(&dir)
            .map_err(|err| format!("failed to read downloads dir '{}': {err}", dir.display()))?;
        let mut out = Vec::new();
        for entry in read_dir.flatten() {
            out.push(entry.path());
        }
        Ok(out)
    }
}

// ── Minimal Loopback HTTP + RFC 6455 WebSocket Client ────────────────────────

async fn discover_cdp_ws_url(base_url: &str) -> Result<String, String> {
    let parsed = Url::parse(base_url).map_err(|err| format!("invalid CDP URL: {err}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "CDP URL missing host".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(9222);
    let addr = format_socket_addr(host, port);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|err| format!("failed to connect to CDP HTTP endpoint '{addr}': {err}"))?;
    let req = format!(
        "GET /json/list HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| format!("failed to write /json/list request: {err}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|err| format!("failed to read /json/list response: {err}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from CDP /json/list".to_string())?;
    let targets: Value = serde_json::from_str(body)
        .map_err(|err| format!("invalid JSON from CDP /json/list: {err}"))?;
    let arr = targets
        .as_array()
        .ok_or_else(|| "CDP /json/list did not return an array".to_string())?;
    let ws_url = arr
        .iter()
        .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .or_else(|| arr.first())
        .and_then(|t| t.get("webSocketDebuggerUrl").and_then(Value::as_str))
        .ok_or_else(|| "no CDP target with webSocketDebuggerUrl found".to_string())?;
    let parsed_ws = Url::parse(ws_url)
        .map_err(|err| format!("invalid webSocketDebuggerUrl '{ws_url}': {err}"))?;
    let ws_host = parsed_ws.host_str().unwrap_or("");
    if !is_loopback_host(ws_host) {
        return Err(format!(
            "refusing non-loopback CDP WebSocket target '{ws_host}'"
        ));
    }
    Ok(ws_url.to_string())
}

fn format_socket_addr(host: &str, port: u16) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

fn pseudo_random_bytes<const N: usize>() -> [u8; N] {
    let mut seed = (now_epoch_ms() as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ RNG_SEQ
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(8) {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z = z ^ (z >> 31);
        let bytes = z.to_le_bytes();
        let take = chunk.len();
        chunk.copy_from_slice(&bytes[..take]);
    }
    out
}

/// Pure-Rust SHA-1 (FIPS 180-4) used strictly for RFC 6455 `Sec-WebSocket-Accept`.
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub(crate) fn compute_ws_accept(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(key.len() + GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(GUID.as_bytes());
    B64.encode(sha1_digest(&input))
}

async fn connect_ws(ws_url: &str) -> Result<TcpStream, String> {
    let parsed = Url::parse(ws_url).map_err(|err| format!("invalid WS URL: {err}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "WS URL missing host".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(9222);
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }
    let addr = format_socket_addr(host, port);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|err| format!("failed to connect CDP WebSocket '{addr}': {err}"))?;
    let key = B64.encode(pseudo_random_bytes::<16>());
    let expected_accept = compute_ws_accept(&key);
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
Host: {host}:{port}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key}\r\n\
Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| format!("WS handshake write failed: {err}"))?;

    let mut header_bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if header_bytes.len() > 16 * 1024 {
            return Err("WS handshake response headers too large".to_string());
        }
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|err| format!("WS handshake read failed: {err}"))?;
        header_bytes.push(byte[0]);
        if header_bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers = String::from_utf8_lossy(&header_bytes);
    let mut lines = headers.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.contains(" 101 ") {
        return Err(format!("WS handshake rejected: {status}"));
    }
    let mut parsed_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let accept = parsed_headers
        .get("sec-websocket-accept")
        .map(String::as_str)
        .unwrap_or("");
    if accept != expected_accept {
        return Err(format!(
            "WS Sec-WebSocket-Accept mismatch: expected '{expected_accept}', got '{accept}'"
        ));
    }
    Ok(stream)
}

async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    let mask = pseudo_random_bytes::<4>();
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream
        .write_all(&frame)
        .await
        .map_err(|err| format!("WS frame write failed: {err}"))
}

async fn read_ws_text_message(sess: &mut CdpSession) -> Result<String, String> {
    loop {
        let mut head = [0u8; 2];
        sess.stream
            .read_exact(&mut head)
            .await
            .map_err(|err| format!("WS frame header read failed: {err}"))?;
        let fin = (head[0] & 0x80) != 0;
        let opcode = head[0] & 0x0f;
        let masked = (head[1] & 0x80) != 0;
        let mut payload_len = (head[1] & 0x7f) as usize;
        if payload_len == 126 {
            let mut ext = [0u8; 2];
            sess.stream
                .read_exact(&mut ext)
                .await
                .map_err(|err| format!("WS ext16 read failed: {err}"))?;
            payload_len = u16::from_be_bytes(ext) as usize;
        } else if payload_len == 127 {
            let mut ext = [0u8; 8];
            sess.stream
                .read_exact(&mut ext)
                .await
                .map_err(|err| format!("WS ext64 read failed: {err}"))?;
            let raw_len = u64::from_be_bytes(ext);
            if raw_len > MAX_WS_FRAME_BYTES as u64 {
                return Err("WS frame exceeds size limit".to_string());
            }
            payload_len = raw_len as usize;
        }
        if payload_len > MAX_WS_FRAME_BYTES {
            return Err("WS frame exceeds size limit".to_string());
        }
        let mask = if masked {
            let mut m = [0u8; 4];
            sess.stream
                .read_exact(&mut m)
                .await
                .map_err(|err| format!("WS mask read failed: {err}"))?;
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; payload_len];
        sess.stream
            .read_exact(&mut payload)
            .await
            .map_err(|err| format!("WS payload read failed: {err}"))?;
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }

        match opcode {
            0x09 => {
                // Ping -> reply Pong
                let _ = write_ws_frame(&mut sess.stream, 0x0a, &payload).await;
            }
            0x0a => {
                // Pong -> ignore
            }
            0x08 => {
                return Err("CDP WebSocket closed by peer".to_string());
            }
            0x01 | 0x00 => {
                sess.pending_buf.extend_from_slice(&payload);
                if fin {
                    let bytes = std::mem::take(&mut sess.pending_buf);
                    return String::from_utf8(bytes)
                        .map_err(|err| format!("invalid UTF-8 in CDP message: {err}"));
                }
            }
            _ => {}
        }
    }
}

async fn send_cdp_command(
    sess: &mut CdpSession,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let id = sess.next_id;
    sess.next_id += 1;
    let payload = json!({ "id": id, "method": method, "params": params }).to_string();
    write_ws_frame(&mut sess.stream, 0x01, payload.as_bytes()).await?;
    loop {
        let raw = read_ws_text_message(sess).await?;
        let msg: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("invalid JSON from CDP WebSocket: {err}"))?;
        if msg.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if let Some(err) = msg.get("error") {
            return Err(format!("CDP {method} failed: {err}"));
        }
        return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
    }
}

#[cfg(test)]
#[path = "browser_controller_tests.rs"]
mod tests;
