//! wcx-config — watchcat configuration loading.
//!
//! Rust port of `watchcat/config.py`. Resolves a [`Config`] from multiple
//! sources with this priority order (highest wins):
//!
//! ```text
//! explicit overrides (CLI)
//!   > environment variables
//!     > profile bundle (WATCHCAT_PROFILE / [profiles.<name>])
//!       > ~/.watchcat/config.toml
//!         > ~/.deepseek/config.toml
//!           > ~/.codex/config.toml
//!             > built-in defaults
//! ```

pub mod config;
pub mod loader;
pub mod provider_directory;
pub mod writer;

#[cfg(test)]
pub(crate) mod test_support;

pub use config::{
    derive_permission_mode, permission_mode_to_knobs, AgentMailConfig, BrowserConfig,
    ComputerConfig, Config, ConfigError, FeishuConfig, HookConfig, McpServerConfig,
    VALID_AGENT_MAIL_PRESETS, VALID_APPROVAL_POLICIES, VALID_FEEDBACK_MODES, VALID_HOOK_EVENTS,
    VALID_JEV_MODES, VALID_OS_SANDBOX_MODES, VALID_PERMISSION_MODES, VALID_PRICE_CURRENCIES,
    VALID_SANDBOX_MODES,
};
pub use loader::{
    list_profiles, list_profiles_at, load_config, load_config_with_paths, load_mcp_servers,
    load_mcp_servers_at, ConfigPaths, Overrides,
};
pub use provider_directory::{
    valid_model_id, ProviderDirectory, ProviderRoute, ProviderRouteInput, ProviderRouteView,
};
pub use writer::{dump_watchcat_toml, write_watchcat_config, WRITABLE_KEYS};
