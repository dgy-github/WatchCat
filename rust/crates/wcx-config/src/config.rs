//! Config struct, defaults, and validation — Rust port of the `Config` dataclass
//! in `watchcat/config.py`.

use std::collections::HashMap;
use std::path::PathBuf;

pub const DEFAULT_BASE_URL: &str = "https://api.deepseek.com/v1";
pub const DEFAULT_MODEL: &str = "deepseek-chat";
pub const DEFAULT_MODELS: &[&str] = &["deepseek-v4-pro", "deepseek-chat", "deepseek-reasoner"];
pub const VALID_PRICE_CURRENCIES: &[&str] = &["CNY", "USD"];

pub const VALID_SANDBOX_MODES: &[&str] = &["read-only", "workspace-write", "danger-full-access"];
pub const VALID_APPROVAL_POLICIES: &[&str] = &["untrusted", "on-failure", "on-request", "never"];
pub const VALID_HOOK_EVENTS: &[&str] = &["pre_tool", "post_tool", "user_prompt", "stop"];

/// Claude-Code-style permission modes (the GUI's single permission selector).
pub const VALID_PERMISSION_MODES: &[&str] = &["plan", "default", "accept-edits", "bypass"];

/// Valid modes for online compounding feedback (`[feedback] memory` / `routing`).
pub const VALID_FEEDBACK_MODES: &[&str] = &["off", "shadow", "on"];
pub const VALID_JEV_MODES: &[&str] = &["off", "shadow", "enforce"];
/// OS-level sandbox for shell commands: `"enforce"` runs them in a Windows
/// AppContainer that the OS holds to the sandbox policy.
pub const VALID_OS_SANDBOX_MODES: &[&str] = &["off", "enforce"];

/// Map a CC permission mode to the underlying knobs:
/// `(sandbox_mode, approval_policy, require_edit_approval, plan_mode)`.
/// Unknown modes fall back to the gentle `accept-edits` behavior.
pub fn permission_mode_to_knobs(mode: &str) -> (&'static str, &'static str, bool, bool) {
    match mode {
        "plan" => ("read-only", "never", false, true),
        "default" => ("workspace-write", "untrusted", true, false),
        "bypass" => ("danger-full-access", "never", false, false),
        _ => ("workspace-write", "untrusted", false, false), // accept-edits
    }
}

/// Derive a permission mode from the legacy `sandbox_mode` knob — migration for
/// configs written before `permission_mode` existed (keeps prior behavior).
pub fn derive_permission_mode(sandbox_mode: &str) -> &'static str {
    match sandbox_mode {
        "danger-full-access" => "bypass",
        "read-only" => "plan",
        _ => "accept-edits",
    }
}

/// An MCP server to connect on startup, loaded from `~/.watchcat/mcp.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
}

/// Project-level deterministic hook. Hooks are configured from `[[hooks]]` in
/// `~/.watchcat/config.toml` and executed around tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookConfig {
    pub event: String,
    /// Tool matcher: `*`, an exact tool name, or a `|`/`,` separated list.
    pub matcher: String,
    pub command: String,
    pub timeout_s: i64,
}

/// Valid presets for `[agent_mail]` remote IMAP/SMTP transport.
pub const VALID_AGENT_MAIL_PRESETS: &[&str] = &["qq", "163", "gmail", "agently_cli", "custom"];

/// Remote Agent Mail configuration (`[agent_mail]` in `~/.watchcat/config.toml`).
///
/// The authorization code / password is NEVER stored in config; only the name
/// of the environment variable (`password_env`) is persisted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgentMailConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_agent_mail_preset")]
    pub preset: String,
    #[serde(default = "default_agent_mail_imap_host")]
    pub imap_host: String,
    #[serde(default = "default_agent_mail_imap_port")]
    pub imap_port: u16,
    #[serde(default = "default_agent_mail_smtp_host")]
    pub smtp_host: String,
    #[serde(default = "default_agent_mail_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_agent_mail_password_env")]
    pub password_env: String,
    #[serde(default)]
    pub allowed_senders: Vec<String>,
    #[serde(default = "default_true")]
    pub require_spf_dkim: bool,
    #[serde(default = "default_agent_mail_poll_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_agent_mail_digest_schedule")]
    pub digest_schedule: String,
    #[serde(default = "default_agent_mail_max_attachment_mb")]
    pub max_attachment_mb: u32,
    #[serde(default)]
    pub allow_third_party_send: bool,
}

fn default_agent_mail_preset() -> String {
    "qq".to_string()
}
fn default_agent_mail_imap_host() -> String {
    "imap.qq.com".to_string()
}
fn default_agent_mail_imap_port() -> u16 {
    993
}
fn default_agent_mail_smtp_host() -> String {
    "smtp.qq.com".to_string()
}
fn default_agent_mail_smtp_port() -> u16 {
    465
}
fn default_agent_mail_password_env() -> String {
    "WCX_MAIL_PASS".to_string()
}
fn default_true() -> bool {
    true
}
fn default_agent_mail_poll_secs() -> u64 {
    30
}
fn default_agent_mail_digest_schedule() -> String {
    "workday_morning".to_string()
}
fn default_agent_mail_max_attachment_mb() -> u32 {
    10
}

impl Default for AgentMailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: default_agent_mail_preset(),
            imap_host: default_agent_mail_imap_host(),
            imap_port: default_agent_mail_imap_port(),
            smtp_host: default_agent_mail_smtp_host(),
            smtp_port: default_agent_mail_smtp_port(),
            username: String::new(),
            password_env: default_agent_mail_password_env(),
            allowed_senders: Vec::new(),
            require_spf_dkim: true,
            poll_interval_secs: default_agent_mail_poll_secs(),
            digest_schedule: default_agent_mail_digest_schedule(),
            max_attachment_mb: default_agent_mail_max_attachment_mb(),
            allow_third_party_send: false,
        }
    }
}

impl AgentMailConfig {
    /// Return default `(imap_host, imap_port, smtp_host, smtp_port)` for known presets.
    pub fn preset_endpoints(preset: &str) -> Option<(&'static str, u16, &'static str, u16)> {
        match preset.trim().to_ascii_lowercase().as_str() {
            "qq" => Some(("imap.qq.com", 993, "smtp.qq.com", 465)),
            "163" => Some(("imap.163.com", 993, "smtp.163.com", 465)),
            "gmail" => Some(("imap.gmail.com", 993, "smtp.gmail.com", 465)),
            _ => None,
        }
    }

    /// Return `true` when this mailbox uses the Tencent `agently-cli` OAuth transport.
    pub fn uses_agently_cli(&self) -> bool {
        self.preset.trim().eq_ignore_ascii_case("agently_cli")
    }
}

/// Controlled Browser Use (CDP) configuration (`[browser]` in `~/.watchcat/config.toml`).
///
/// Defaults to `enabled = false` (fail-closed) and loopback-only CDP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BrowserConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_browser_cdp_url")]
    pub cdp_url: String,
    #[serde(default)]
    pub profile_dir: Option<PathBuf>,
    #[serde(default)]
    pub downloads_dir: Option<PathBuf>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub denied_domains: Vec<String>,
    #[serde(default)]
    pub sensitive_url_patterns: Vec<String>,
    #[serde(default = "default_browser_action_timeout_ms")]
    pub action_timeout_ms: u64,
}

fn default_browser_cdp_url() -> String {
    "http://127.0.0.1:9222".to_string()
}

fn default_browser_action_timeout_ms() -> u64 {
    15_000
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cdp_url: default_browser_cdp_url(),
            profile_dir: None,
            downloads_dir: None,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
            sensitive_url_patterns: Vec::new(),
            action_timeout_ms: default_browser_action_timeout_ms(),
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

/// Controlled Computer Use (Windows UI Automation + screenshot) configuration
/// (`[computer]` in `~/.watchcat/config.toml`).
///
/// Defaults to `enabled = false` and `require_approval = true` (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComputerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub evidence_dir: Option<PathBuf>,
    #[serde(default)]
    pub allowed_processes: Vec<String>,
    #[serde(default)]
    pub blocked_processes: Vec<String>,
    #[serde(default)]
    pub blocked_title_patterns: Vec<String>,
    #[serde(default = "default_computer_physical_preempt_ms")]
    pub physical_preempt_ms: u64,
    #[serde(default = "default_computer_action_timeout_ms")]
    pub action_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub require_approval: bool,
}

fn default_computer_physical_preempt_ms() -> u64 {
    2_000
}

fn default_computer_action_timeout_ms() -> u64 {
    15_000
}

impl Default for ComputerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            evidence_dir: None,
            allowed_processes: Vec::new(),
            blocked_processes: Vec::new(),
            blocked_title_patterns: Vec::new(),
            physical_preempt_ms: default_computer_physical_preempt_ms(),
            action_timeout_ms: default_computer_action_timeout_ms(),
            require_approval: true,
        }
    }
}

/// Real-time Feishu / Lark IM channel configuration (`[feishu]` in `~/.watchcat/config.toml`).
///
/// Backed by the local `lark-cli` session (`event consume im.message.receive_v1 --as bot`).
/// Defaults to `enabled = false` (fail-closed) and requires a non-empty `allowed_open_ids`
/// whitelist before enabling.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FeishuConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_open_ids: Vec<String>,
    #[serde(default)]
    pub allow_group_mentions: bool,
    #[serde(default = "default_true")]
    pub send_screenshots: bool,
    #[serde(default)]
    pub cli_bin: String,
}

impl Default for FeishuConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_open_ids: Vec::new(),
            allow_group_mentions: false,
            send_screenshots: true,
            cli_bin: String::new(),
        }
    }
}

/// Resolved runtime configuration — mirrors the Python `Config` dataclass.
///
/// The API key is never logged or printed; use [`Config::redacted`] for
/// display-safe snapshots.
#[derive(Debug, Clone)]
pub struct Config {
    pub api_key: String,
    /// Saved direct DeepSeek credential for provider switching.
    pub deepseek_api_key: String,
    /// Saved Yunmo relay credential for provider switching.
    pub yunmo_api_key: String,
    pub base_url: String,
    /// Wire protocol for the active text provider: openai or anthropic.
    pub provider_protocol: String,
    /// Stable ID of the active custom provider route, or `legacy` for presets.
    pub active_provider_id: String,
    pub model: String,
    /// Optional cheaper/faster model for sub-agent workers (flash+pro tiering).
    /// Empty = sub-agents use `model`. Shares base_url/api_key with the main model.
    pub fast_model: String,
    pub sandbox_mode: String,
    pub approval_policy: String,
    /// CC-style permission mode (plan / default / accept-edits / bypass). The GUI's
    /// single selector; maps to sandbox_mode + approval_policy + edit/plan gating.
    pub permission_mode: String,
    pub reasoning_effort: String,
    /// Vision endpoint for image-bearing turns (empty = same vendor as main model).
    pub vl_base_url: String,
    pub vl_api_key: String,
    pub vl_model: String,
    /// Opt-in local plugin that routes attachments through the configured Alibaba vision model.
    pub alibaba_attachment_parser_enabled: bool,
    /// Alibaba Cloud Model Studio Token Plan credential (`sk-sp-*`).
    pub dashscope_token_plan_key: String,
    /// Alibaba Cloud Model Studio workspace credential (`sk-ws-*`) used by media skills.
    pub dashscope_workspace_key: String,
    /// Volcengine ARK key for Seedance video rendering (storyboard).
    pub ark_api_key: String,
    /// Web search backend: "duckduckgo" (default, keyless) or "tavily".
    pub search_provider: String,
    /// API key for the keyed search backend (Tavily). Empty = fall back to DDG.
    pub search_api_key: String,
    pub workspace: PathBuf,
    pub writable_roots: Vec<PathBuf>,
    pub network_access: bool,
    pub max_iterations: i64,
    pub max_tool_calls: i64,
    pub max_parallel_tool_calls: i64,
    pub orchestrator_workers: i64,
    pub orchestrator_high_workers: i64,
    pub orchestrator_verify_retries: i64,
    pub orchestrator_max_depth: i64,
    pub orchestrator_max_subtasks: i64,
    pub timeout_s: i64,
    /// SDK retry count for transient errors (408/409/429/5xx); default 3.
    pub max_retries: i64,
    pub context_token_budget: i64,
    pub context_window: i64,
    pub context_edit_enabled: bool,
    pub context_edit_max_chars: i64,
    pub context_edit_keep_recent_messages: i64,
    pub context_edit_max_tool_result_chars: i64,
    pub available_models: Vec<String>,
    /// Cost estimate rates: price per 1,000,000 tokens (input / output), in the
    /// user's currency. 0 = unknown (the GUI then shows only token counts).
    pub price_in: f64,
    pub price_out: f64,
    /// Currency used for local cost estimates. Kept in the provider's original
    /// currency so no unstable exchange-rate conversion is needed.
    pub price_currency: String,
    /// Online compounding feedback mode for project memory (`"off" | "shadow" | "on"`).
    pub feedback_memory: String,
    /// Online compounding feedback mode for orchestrator routing (`"off" | "shadow" | "on"`).
    pub feedback_routing: String,
    /// Pre-commit claim verification (Jev) mode (`"off" | "shadow" | "enforce"`).
    pub jev_mode: String,
    /// OS-level sandbox for shell commands (`"off" | "enforce"`, default off).
    pub os_sandbox: String,
    /// Remote Agent Mail (IMAP/SMTP) configuration (`[agent_mail]`).
    pub agent_mail: AgentMailConfig,
    /// Controlled Browser Use (CDP) configuration (`[browser]`).
    pub browser: BrowserConfig,
    /// Controlled Computer Use (Windows UIA) configuration (`[computer]`).
    pub computer: ComputerConfig,
    /// Real-time Feishu / Lark IM channel configuration (`[feishu]`).
    pub feishu: FeishuConfig,
    pub hooks: Vec<HookConfig>,
    /// MCP servers loaded from `~/.watchcat/mcp.toml`.
    pub mcp_servers: Vec<McpServerConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            api_key: String::new(),
            deepseek_api_key: String::new(),
            yunmo_api_key: String::new(),
            base_url: DEFAULT_BASE_URL.to_string(),
            provider_protocol: "openai".to_string(),
            active_provider_id: "legacy".to_string(),
            model: DEFAULT_MODEL.to_string(),
            fast_model: String::new(),
            sandbox_mode: "workspace-write".to_string(),
            approval_policy: "on-request".to_string(),
            permission_mode: "accept-edits".to_string(),
            reasoning_effort: "auto".to_string(),
            vl_base_url: String::new(),
            vl_api_key: String::new(),
            vl_model: String::new(),
            alibaba_attachment_parser_enabled: false,
            dashscope_token_plan_key: String::new(),
            dashscope_workspace_key: String::new(),
            ark_api_key: String::new(),
            search_provider: "duckduckgo".to_string(),
            search_api_key: String::new(),
            workspace: std::env::current_dir().unwrap_or_default(),
            writable_roots: vec![],
            network_access: false,
            max_iterations: 150,
            max_tool_calls: 300,
            max_parallel_tool_calls: 8,
            orchestrator_workers: 2,
            orchestrator_high_workers: 3,
            orchestrator_verify_retries: 1,
            orchestrator_max_depth: 1,
            orchestrator_max_subtasks: 6,
            timeout_s: 120,
            max_retries: 3,
            context_token_budget: 512_000,
            context_window: 1_048_576,
            context_edit_enabled: true,
            context_edit_max_chars: 120_000,
            context_edit_keep_recent_messages: 30,
            context_edit_max_tool_result_chars: 4_000,
            available_models: DEFAULT_MODELS.iter().map(|s| s.to_string()).collect(),
            price_in: 0.0,
            price_out: 0.0,
            price_currency: "CNY".to_string(),
            feedback_memory: "shadow".to_string(),
            feedback_routing: "shadow".to_string(),
            jev_mode: "off".to_string(),
            os_sandbox: "off".to_string(),
            agent_mail: AgentMailConfig::default(),
            browser: BrowserConfig::default(),
            computer: ComputerConfig::default(),
            feishu: FeishuConfig::default(),
            hooks: vec![],
            mcp_servers: vec![],
        }
    }
}

impl Config {
    /// Validate required/enum fields; returns `ConfigError` on first violation.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.api_key.is_empty() {
            return Err(ConfigError(
                "No API key found. Set DEEPSEEK_API_KEY or add api_key to \
                 ~/.watchcat/config.toml."
                    .to_string(),
            ));
        }
        if !VALID_SANDBOX_MODES.contains(&self.sandbox_mode.as_str()) {
            return Err(ConfigError(format!(
                "Invalid sandbox_mode {:?}; expected one of {:?}.",
                self.sandbox_mode, VALID_SANDBOX_MODES
            )));
        }
        if !VALID_APPROVAL_POLICIES.contains(&self.approval_policy.as_str()) {
            return Err(ConfigError(format!(
                "Invalid approval_policy {:?}; expected one of {:?}.",
                self.approval_policy, VALID_APPROVAL_POLICIES
            )));
        }
        if !VALID_PERMISSION_MODES.contains(&self.permission_mode.as_str()) {
            return Err(ConfigError(format!(
                "Invalid permission_mode {:?}; expected one of {:?}.",
                self.permission_mode, VALID_PERMISSION_MODES
            )));
        }
        if !VALID_PRICE_CURRENCIES.contains(&self.price_currency.as_str()) {
            return Err(ConfigError(format!(
                "Invalid price_currency {:?}; expected one of {:?}.",
                self.price_currency, VALID_PRICE_CURRENCIES
            )));
        }
        if !VALID_FEEDBACK_MODES.contains(&self.feedback_memory.as_str()) {
            return Err(ConfigError(format!(
                "Invalid feedback_memory {:?}; expected one of {:?}.",
                self.feedback_memory, VALID_FEEDBACK_MODES
            )));
        }
        if !VALID_FEEDBACK_MODES.contains(&self.feedback_routing.as_str()) {
            return Err(ConfigError(format!(
                "Invalid feedback_routing {:?}; expected one of {:?}.",
                self.feedback_routing, VALID_FEEDBACK_MODES
            )));
        }
        if !VALID_JEV_MODES.contains(&self.jev_mode.as_str()) {
            return Err(ConfigError(format!(
                "Invalid jev_mode {:?}; expected one of {:?}.",
                self.jev_mode, VALID_JEV_MODES
            )));
        }
        if !VALID_OS_SANDBOX_MODES.contains(&self.os_sandbox.as_str()) {
            return Err(ConfigError(format!(
                "Invalid os_sandbox {:?}; expected one of {:?}.",
                self.os_sandbox, VALID_OS_SANDBOX_MODES
            )));
        }
        if !VALID_AGENT_MAIL_PRESETS.contains(&self.agent_mail.preset.as_str()) {
            return Err(ConfigError(format!(
                "Invalid agent_mail.preset {:?}; expected one of {:?}.",
                self.agent_mail.preset, VALID_AGENT_MAIL_PRESETS
            )));
        }
        if self.agent_mail.enabled {
            let uses_agently_cli = self.agent_mail.uses_agently_cli();
            if !uses_agently_cli {
                if self.agent_mail.imap_host.trim().is_empty() || self.agent_mail.imap_port == 0 {
                    return Err(ConfigError(
                        "Invalid agent_mail IMAP endpoint: imap_host must be non-empty and imap_port > 0."
                            .to_string(),
                    ));
                }
                if self.agent_mail.smtp_host.trim().is_empty() || self.agent_mail.smtp_port == 0 {
                    return Err(ConfigError(
                        "Invalid agent_mail SMTP endpoint: smtp_host must be non-empty and smtp_port > 0."
                            .to_string(),
                    ));
                }
                if self.agent_mail.password_env.trim().is_empty() {
                    return Err(ConfigError(
                        "Invalid agent_mail.password_env: must not be empty when agent_mail.enabled = true."
                            .to_string(),
                    ));
                }
            }
            if self.agent_mail.username.trim().is_empty() {
                return Err(ConfigError(
                    "Invalid agent_mail.username: must not be empty when agent_mail.enabled = true."
                        .to_string(),
                ));
            }
            if self.agent_mail.poll_interval_secs < 5 {
                return Err(ConfigError(format!(
                    "Invalid agent_mail.poll_interval_secs {}; expected >= 5.",
                    self.agent_mail.poll_interval_secs
                )));
            }
            let has_sender = self
                .agent_mail
                .allowed_senders
                .iter()
                .any(|s| !s.trim().is_empty());
            if !has_sender {
                return Err(ConfigError(
                    "Invalid agent_mail.allowed_senders: at least one allowed sender is required when agent_mail.enabled = true."
                        .to_string(),
                ));
            }
        }
        if self.browser.enabled {
            let parsed = url::Url::parse(self.browser.cdp_url.trim()).map_err(|err| {
                ConfigError(format!(
                    "Invalid browser.cdp_url {:?}: {err}",
                    self.browser.cdp_url
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(ConfigError(format!(
                    "Invalid browser.cdp_url scheme {:?}; expected http or https.",
                    parsed.scheme()
                )));
            }
            let host = parsed.host_str().unwrap_or("");
            if !is_loopback_host(host) {
                return Err(ConfigError(format!(
                    "Invalid browser.cdp_url host {host:?}; only loopback hosts (127.0.0.1, localhost, [::1]) are allowed."
                )));
            }
            if !(500..=120_000).contains(&self.browser.action_timeout_ms) {
                return Err(ConfigError(format!(
                    "Invalid browser.action_timeout_ms {}; expected 500..=120000.",
                    self.browser.action_timeout_ms
                )));
            }
        }
        if self.computer.enabled {
            if !(200..=60_000).contains(&self.computer.physical_preempt_ms) {
                return Err(ConfigError(format!(
                    "Invalid computer.physical_preempt_ms {}; expected 200..=60000.",
                    self.computer.physical_preempt_ms
                )));
            }
            if !(500..=120_000).contains(&self.computer.action_timeout_ms) {
                return Err(ConfigError(format!(
                    "Invalid computer.action_timeout_ms {}; expected 500..=120000.",
                    self.computer.action_timeout_ms
                )));
            }
        }
        if self.feishu.enabled {
            let has_open_id = self
                .feishu
                .allowed_open_ids
                .iter()
                .any(|s| !s.trim().is_empty());
            if !has_open_id {
                return Err(ConfigError(
                    "Invalid feishu.allowed_open_ids: at least one allowed open_id is required when feishu.enabled = true."
                        .to_string(),
                ));
            }
        }
        if !(1..=128).contains(&self.max_parallel_tool_calls) {
            return Err(ConfigError(format!(
                "Invalid max_parallel_tool_calls {}; expected an integer from 1 to 128.",
                self.max_parallel_tool_calls
            )));
        }
        validate_orchestrator_budget(self)?;
        for (idx, hook) in self.hooks.iter().enumerate() {
            if !VALID_HOOK_EVENTS.contains(&hook.event.as_str()) {
                return Err(ConfigError(format!(
                    "Invalid hooks[{idx}].event {:?}; expected one of {:?}.",
                    hook.event, VALID_HOOK_EVENTS
                )));
            }
            if hook.command.trim().is_empty() {
                return Err(ConfigError(format!(
                    "Invalid hooks[{idx}].command: command must not be empty."
                )));
            }
            if hook.timeout_s <= 0 {
                return Err(ConfigError(format!(
                    "Invalid hooks[{idx}].timeout_s: expected a positive integer."
                )));
            }
        }
        Ok(())
    }

    /// Display-safe snapshot: API keys are masked to `****<last4>`.
    pub fn redacted(&self) -> HashMap<&'static str, String> {
        let mask = |key: &str| -> String {
            if key.is_empty() {
                return "(unset)".to_string();
            }
            let tail = if key.len() >= 4 {
                &key[key.len() - 4..]
            } else {
                ""
            };
            format!("****{tail}")
        };
        let mut m = HashMap::new();
        m.insert("api_key", mask(&self.api_key));
        m.insert("deepseek_api_key", mask(&self.deepseek_api_key));
        m.insert("yunmo_api_key", mask(&self.yunmo_api_key));
        m.insert("base_url", self.base_url.clone());
        m.insert("provider_protocol", self.provider_protocol.clone());
        m.insert("active_provider_id", self.active_provider_id.clone());
        m.insert("model", self.model.clone());
        m.insert("sandbox_mode", self.sandbox_mode.clone());
        m.insert("os_sandbox", self.os_sandbox.clone());
        m.insert("approval_policy", self.approval_policy.clone());
        m.insert("permission_mode", self.permission_mode.clone());
        m.insert("reasoning_effort", self.reasoning_effort.clone());
        m.insert("vl_base_url", self.vl_base_url.clone());
        m.insert("vl_api_key", mask(&self.vl_api_key));
        m.insert("vl_model", self.vl_model.clone());
        m.insert(
            "dashscope_token_plan_key",
            mask(&self.dashscope_token_plan_key),
        );
        m.insert(
            "dashscope_workspace_key",
            mask(&self.dashscope_workspace_key),
        );
        m.insert("ark_api_key", mask(&self.ark_api_key));
        m.insert("workspace", self.workspace.to_string_lossy().to_string());
        insert_redacted_runtime_budget(&mut m, self);
        m.insert("timeout_s", self.timeout_s.to_string());
        m.insert("max_retries", self.max_retries.to_string());
        m.insert(
            "context_edit_enabled",
            self.context_edit_enabled.to_string(),
        );
        m.insert(
            "context_edit_max_chars",
            self.context_edit_max_chars.to_string(),
        );
        m.insert(
            "context_edit_keep_recent_messages",
            self.context_edit_keep_recent_messages.to_string(),
        );
        m.insert(
            "context_edit_max_tool_result_chars",
            self.context_edit_max_tool_result_chars.to_string(),
        );
        m.insert(
            "agent_mail_enabled",
            self.agent_mail.enabled.to_string(),
        );
        m.insert("feishu_enabled", self.feishu.enabled.to_string());
        m.insert(
            "agent_mail_username",
            if self.agent_mail.username.is_empty() {
                "(unset)".to_string()
            } else {
                self.agent_mail.username.clone()
            },
        );
        m.insert("hooks", self.hooks.len().to_string());
        m
    }
}

fn validate_orchestrator_budget(config: &Config) -> Result<(), ConfigError> {
    for (name, value, min, max) in [
        ("orchestrator_workers", config.orchestrator_workers, 1, 4),
        (
            "orchestrator_high_workers",
            config.orchestrator_high_workers,
            1,
            6,
        ),
        (
            "orchestrator_verify_retries",
            config.orchestrator_verify_retries,
            0,
            3,
        ),
        (
            "orchestrator_max_depth",
            config.orchestrator_max_depth,
            0,
            2,
        ),
        (
            "orchestrator_max_subtasks",
            config.orchestrator_max_subtasks,
            1,
            12,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(ConfigError(format!(
                "Invalid {name} {value}; expected an integer from {min} to {max}."
            )));
        }
    }
    Ok(())
}

fn insert_redacted_runtime_budget(map: &mut HashMap<&'static str, String>, config: &Config) {
    for (name, value) in [
        ("max_iterations", config.max_iterations),
        ("max_tool_calls", config.max_tool_calls),
        ("max_parallel_tool_calls", config.max_parallel_tool_calls),
        ("orchestrator_workers", config.orchestrator_workers),
        (
            "orchestrator_high_workers",
            config.orchestrator_high_workers,
        ),
        (
            "orchestrator_verify_retries",
            config.orchestrator_verify_retries,
        ),
        ("orchestrator_max_depth", config.orchestrator_max_depth),
        (
            "orchestrator_max_subtasks",
            config.orchestrator_max_subtasks,
        ),
    ] {
        map.insert(name, value.to_string());
    }
}

/// Configuration error — mirrors `ConfigError(RuntimeError)` in Python.
#[derive(Debug, Clone)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_mode_maps_to_knobs() {
        assert_eq!(
            permission_mode_to_knobs("plan"),
            ("read-only", "never", false, true)
        );
        assert_eq!(
            permission_mode_to_knobs("default"),
            ("workspace-write", "untrusted", true, false)
        );
        assert_eq!(
            permission_mode_to_knobs("accept-edits"),
            ("workspace-write", "untrusted", false, false)
        );
        assert_eq!(
            permission_mode_to_knobs("bypass"),
            ("danger-full-access", "never", false, false)
        );
        // Unknown modes fall back to accept-edits behavior.
        assert_eq!(
            permission_mode_to_knobs("nonsense"),
            ("workspace-write", "untrusted", false, false)
        );
    }

    #[test]
    fn derive_permission_mode_migrates_legacy_sandbox() {
        assert_eq!(derive_permission_mode("danger-full-access"), "bypass");
        assert_eq!(derive_permission_mode("read-only"), "plan");
        assert_eq!(derive_permission_mode("workspace-write"), "accept-edits");
    }

    #[test]
    fn default_permission_mode_is_valid() {
        let default = Config::default();
        assert!(VALID_PERMISSION_MODES.contains(&default.permission_mode.as_str()));
        assert_eq!(default.max_parallel_tool_calls, 8);
        Config {
            api_key: "k".into(),
            ..Config::default()
        }
        .validate()
        .expect("default permission_mode validates");
    }

    #[test]
    fn parallel_tool_limit_must_be_bounded() {
        for invalid in [0, 129] {
            let cfg = Config {
                api_key: "k".into(),
                max_parallel_tool_calls: invalid,
                ..Config::default()
            };
            let err = cfg.validate().unwrap_err();
            assert!(err.to_string().contains("max_parallel_tool_calls"));
        }
    }

    #[test]
    fn orchestrator_budget_defaults_and_bounds_are_validated() {
        let defaults = Config::default();
        assert_eq!(
            (
                defaults.orchestrator_workers,
                defaults.orchestrator_high_workers,
                defaults.orchestrator_verify_retries,
                defaults.orchestrator_max_depth,
                defaults.orchestrator_max_subtasks,
            ),
            (2, 3, 1, 1, 6)
        );
        type ConfigMutator = fn(&mut Config);
        let invalid_cases: [(&str, ConfigMutator); 5] = [
            ("orchestrator_workers", |cfg: &mut Config| {
                cfg.orchestrator_workers = 5
            }),
            ("orchestrator_high_workers", |cfg: &mut Config| {
                cfg.orchestrator_high_workers = 0
            }),
            ("orchestrator_verify_retries", |cfg: &mut Config| {
                cfg.orchestrator_verify_retries = 4
            }),
            ("orchestrator_max_depth", |cfg: &mut Config| {
                cfg.orchestrator_max_depth = 3
            }),
            ("orchestrator_max_subtasks", |cfg: &mut Config| {
                cfg.orchestrator_max_subtasks = 13
            }),
        ];
        for (name, mutate) in invalid_cases {
            let mut cfg = Config {
                api_key: "k".into(),
                ..Config::default()
            };
            mutate(&mut cfg);
            assert!(cfg.validate().unwrap_err().to_string().contains(name));
        }
    }

    #[test]
    fn agently_cli_preset_validates_without_imap_smtp_or_password_env() {
        let mut cfg = Config {
            api_key: "k".into(),
            agent_mail: AgentMailConfig {
                enabled: true,
                preset: "agently_cli".into(),
                imap_host: String::new(),
                imap_port: 0,
                smtp_host: String::new(),
                smtp_port: 0,
                username: "direnjie@agent.qq.com".into(),
                password_env: String::new(),
                allowed_senders: vec!["2537676793@qq.com".into()],
                ..AgentMailConfig::default()
            },
            ..Config::default()
        };
        assert!(cfg.agent_mail.uses_agently_cli());
        cfg.validate()
            .expect("agently_cli should not require IMAP/SMTP/password_env");

        cfg.agent_mail.allowed_senders.clear();
        assert!(cfg
            .validate()
            .unwrap_err()
            .to_string()
            .contains("allowed_senders"));
    }

    #[test]
    fn feishu_defaults_fail_closed_and_requires_allowed_open_ids() {
        let mut cfg = Config {
            api_key: "k".into(),
            ..Config::default()
        };
        assert!(!cfg.feishu.enabled);
        assert!(!cfg.feishu.allow_group_mentions);
        assert!(cfg.feishu.send_screenshots);
        cfg.validate().expect("disabled feishu validates");

        cfg.feishu.enabled = true;
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("feishu.allowed_open_ids"));

        cfg.feishu.allowed_open_ids = vec!["ou_452617ab23fd3bf8dd77fc36f9ca801a".into()];
        cfg.validate()
            .expect("enabled feishu with open_id whitelist validates");
        assert_eq!(
            cfg.redacted().get("feishu_enabled").map(String::as_str),
            Some("true")
        );
    }
}
