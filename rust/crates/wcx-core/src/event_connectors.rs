//! External Personal Agent event connectors (`FileWatch`, `MailPoll`, `CalendarPoll`).
//!
//! Connectors maintain durable incremental watermarks in `.wcx/connectors_state.json`
//! and atomically enqueue delta [`wcx_protocol::TriggerEvent`] files into
//! `.wcx/triggers/` so `wcx_app_server::plan_due_background_wakes` can admit
//! armed `EventWatch` Goals in crash-safe FIFO order.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wcx_protocol::{utc_day_string, TriggerEvent};

use crate::goal_tools::GoalAuthoritySource;
use crate::tools::{Tool, ToolContext};

const MAX_TRACKED_ENTRIES: usize = 4_096;
const MAX_EMAIL_EVENTS_PER_POLL: usize = 5;
const MAX_CALENDAR_EVENTS_PER_POLL: usize = 8;

static TRIGGER_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}
fn default_file_watch_source() -> String {
    "file_watch".to_string()
}
fn default_mail_source() -> String {
    "email".to_string()
}
fn default_calendar_source() -> String {
    "calendar".to_string()
}
fn default_max_depth() -> usize {
    4
}
fn default_file_poll_secs() -> u64 {
    15
}
fn default_remote_poll_secs() -> u64 {
    60
}

/// Pluggable HTTP/HTTPS feed reader so `wcx-core` and tests remain decoupled
/// from host TLS clients while `src-tauri` supplies `reqwest`.
pub trait FeedTransport: Send + Sync {
    fn fetch_text(&self, url: &str, auth_env: Option<&str>) -> Result<String, String>;
}

/// Offline transport used when polling local-only connectors or unit tests.
pub struct LocalOnlyFeedTransport;

impl FeedTransport for LocalOnlyFeedTransport {
    fn fetch_text(&self, url: &str, _auth_env: Option<&str>) -> Result<String, String> {
        Err(format!(
            "remote feed transport is not configured in this context for URL: {url}"
        ))
    }
}

/// Declarative external connector definition persisted in `.wcx/connectors.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum ConnectorSpec {
    FileWatch {
        id: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_file_watch_source")]
        source: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include_filter: Option<String>,
        #[serde(default = "default_max_depth")]
        max_depth: usize,
        #[serde(default = "default_file_poll_secs")]
        poll_interval_secs: u64,
    },
    MailPoll {
        id: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_mail_source")]
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_env: Option<String>,
        #[serde(default = "default_remote_poll_secs")]
        poll_interval_secs: u64,
    },
    CalendarPoll {
        id: String,
        #[serde(default = "default_true")]
        enabled: bool,
        #[serde(default = "default_calendar_source")]
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ics_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ics_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_env: Option<String>,
        #[serde(default = "default_remote_poll_secs")]
        poll_interval_secs: u64,
    },
}

impl ConnectorSpec {
    pub fn id(&self) -> &str {
        match self {
            Self::FileWatch { id, .. }
            | Self::MailPoll { id, .. }
            | Self::CalendarPoll { id, .. } => id.as_str(),
        }
    }

    pub fn enabled(&self) -> bool {
        match self {
            Self::FileWatch { enabled, .. }
            | Self::MailPoll { enabled, .. }
            | Self::CalendarPoll { enabled, .. } => *enabled,
        }
    }

    pub fn source(&self) -> &str {
        match self {
            Self::FileWatch { source, .. }
            | Self::MailPoll { source, .. }
            | Self::CalendarPoll { source, .. } => source.as_str(),
        }
    }

    pub fn poll_interval_secs(&self) -> u64 {
        match self {
            Self::FileWatch {
                poll_interval_secs, ..
            } => (*poll_interval_secs).max(5),
            Self::MailPoll {
                poll_interval_secs, ..
            } => (*poll_interval_secs).max(10),
            Self::CalendarPoll {
                poll_interval_secs, ..
            } => (*poll_interval_secs).max(15),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let id = self.id().trim();
        if id.is_empty()
            || id.len() > 64
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(
                "connector id must be 1..=64 ASCII alphanumeric, '-' or '_' characters".into(),
            );
        }
        if self.source().trim().is_empty() {
            return Err("connector source must not be empty".into());
        }
        match self {
            Self::FileWatch { path, .. } => {
                if path.trim().is_empty() {
                    return Err("file_watch path must not be empty".into());
                }
            }
            Self::MailPoll {
                mailbox_path,
                endpoint_url,
                auth_env,
                ..
            } => {
                let has_local = mailbox_path
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
                let has_remote = endpoint_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty());
                if !has_local && !has_remote {
                    return Err(
                        "mail_poll requires either mailboxPath (local Maildir/.eml) or endpointUrl"
                            .into(),
                    );
                }
                if let Some(url) = endpoint_url.as_deref().map(str::trim).filter(|u| !u.is_empty())
                {
                    validate_feed_url(url, auth_env.as_deref())?;
                }
            }
            Self::CalendarPoll {
                ics_path,
                ics_url,
                auth_env,
                ..
            } => {
                let has_local = ics_path.as_deref().is_some_and(|p| !p.trim().is_empty());
                let has_remote = ics_url.as_deref().is_some_and(|u| !u.trim().is_empty());
                if !has_local && !has_remote {
                    return Err(
                        "calendar_poll requires either icsPath (local .ics) or icsUrl".into(),
                    );
                }
                if let Some(url) = ics_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                    validate_feed_url(url, auth_env.as_deref())?;
                }
            }
        }
        Ok(())
    }
}

fn validate_feed_url(url: &str, auth_env: Option<&str>) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("invalid feed URL '{url}': {e}"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = matches!(
                parsed.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
            );
            if auth_env.is_some_and(|e| !e.trim().is_empty()) && !is_loopback {
                Err("authenticated feed URLs must use https:// (http:// is only permitted on localhost)".into())
            } else {
                Ok(())
            }
        }
        other => Err(format!(
            "unsupported feed URL scheme '{other}' (expected https:// or localhost http://)"
        )),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorConfigFile {
    #[serde(default)]
    connectors: Vec<ConnectorSpec>,
}

/// Incremental watermark state for one connector in `.wcx/connectors_state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorCursor {
    pub initialized: bool,
    pub last_polled_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_at_ms: Option<i64>,
    #[serde(default)]
    pub emitted_total: u64,
    #[serde(default)]
    pub entries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorStateFile {
    #[serde(default)]
    cursors: BTreeMap<String, ConnectorCursor>,
}

/// Combined status projection returned to GUI / CLI / Agent tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorStatusView {
    pub spec: ConnectorSpec,
    pub initialized: bool,
    pub last_polled_ms: i64,
    pub last_event_at_ms: Option<i64>,
    pub emitted_total: u64,
    pub tracked_items: usize,
    pub last_error: Option<String>,
}

/// Summary of one `poll_workspace_connectors` execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorPollReport {
    pub polled_connectors: usize,
    pub emitted_events: Vec<TriggerEvent>,
    pub errors: Vec<String>,
}

fn connectors_config_path(workspace: &Path) -> PathBuf {
    workspace.join(".wcx").join("connectors.json")
}

fn connectors_state_path(workspace: &Path) -> PathBuf {
    workspace.join(".wcx").join("connectors_state.json")
}

fn load_config_file(workspace: &Path) -> Result<ConnectorConfigFile, String> {
    let path = connectors_config_path(workspace);
    if !path.is_file() {
        return Ok(ConnectorConfigFile::default());
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read connectors.json: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("failed to parse connectors.json: {e}"))
}

fn save_config_file(workspace: &Path, cfg: &ConnectorConfigFile) -> Result<(), String> {
    let wcx_dir = workspace.join(".wcx");
    fs::create_dir_all(&wcx_dir).map_err(|e| format!("failed to create .wcx dir: {e}"))?;
    let serialized =
        serde_json::to_string_pretty(cfg).map_err(|e| format!("serialize connectors: {e}"))?;
    atomic_write_text(&connectors_config_path(workspace), &serialized)
}

fn load_state_file(workspace: &Path) -> ConnectorStateFile {
    let path = connectors_state_path(workspace);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ConnectorStateFile>(&raw).ok())
        .unwrap_or_default()
}

fn save_state_file(workspace: &Path, state: &ConnectorStateFile) -> Result<(), String> {
    let wcx_dir = workspace.join(".wcx");
    fs::create_dir_all(&wcx_dir).map_err(|e| format!("failed to create .wcx dir: {e}"))?;
    let serialized = serde_json::to_string_pretty(state)
        .map_err(|e| format!("serialize connectors_state: {e}"))?;
    atomic_write_text(&connectors_state_path(workspace), &serialized)
}

fn atomic_write_text(dest: &Path, content: &str) -> Result<(), String> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let seq = TRIGGER_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.json");
    let tmp = parent.join(format!(".tmp-{}-{seq}-{file_name}.part", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("failed to write temp file: {e}"))?;
    if fs::rename(&tmp, dest).is_err() {
        fs::write(dest, content).map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

/// Atomically enqueue a [`TriggerEvent`] into `<workspace>/.wcx/triggers/` so
/// `wcx_app_server::pop_next_workspace_trigger_file` never observes a partial file.
pub fn enqueue_workspace_trigger_event(
    workspace: &Path,
    event: &TriggerEvent,
    now_ms: i64,
) -> Result<PathBuf, String> {
    let triggers_dir = workspace.join(".wcx").join("triggers");
    fs::create_dir_all(&triggers_dir)
        .map_err(|e| format!("failed to create .wcx/triggers directory: {e}"))?;
    let seq = TRIGGER_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe_digest: String = event
        .event_digest
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(16)
        .collect();
    let final_path = triggers_dir.join(format!(
        "{:013}-{seq:04}-{}.json",
        now_ms.max(0),
        if safe_digest.is_empty() {
            "ev"
        } else {
            &safe_digest
        }
    ));
    let payload = json!({
        "source": event.source,
        "summary": event.summary,
        "eventDigest": event.event_digest,
        "dayUtc": event.day_utc,
    });
    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    atomic_write_text(&final_path, &text)?;
    Ok(final_path)
}

/// List configured connectors in `workspace` along with their cursor telemetry.
pub fn list_workspace_connectors(workspace: &Path) -> Result<Vec<ConnectorStatusView>, String> {
    let cfg = load_config_file(workspace)?;
    let state = load_state_file(workspace);
    Ok(cfg
        .connectors
        .into_iter()
        .map(|spec| {
            let cur = state.cursors.get(spec.id()).cloned().unwrap_or_default();
            ConnectorStatusView {
                spec,
                initialized: cur.initialized,
                last_polled_ms: cur.last_polled_ms,
                last_event_at_ms: cur.last_event_at_ms,
                emitted_total: cur.emitted_total,
                tracked_items: cur.entries.len(),
                last_error: cur.last_error,
            }
        })
        .collect())
}

/// Create or update a connector in `.wcx/connectors.json` and capture its initial
/// baseline watermark immediately when newly registered (preventing cold-start floods
/// while ensuring any subsequent change triggers on the next poll).
pub fn upsert_workspace_connector(
    workspace: &Path,
    spec: ConnectorSpec,
    now_ms: i64,
    transport: &dyn FeedTransport,
) -> Result<ConnectorStatusView, String> {
    spec.validate()?;
    let mut cfg = load_config_file(workspace)?;
    let mut state = load_state_file(workspace);
    let id = spec.id().to_string();
    if let Some(existing) = cfg.connectors.iter_mut().find(|c| c.id() == id) {
        *existing = spec.clone();
    } else {
        cfg.connectors.push(spec.clone());
    }
    save_config_file(workspace, &cfg)?;

    let cursor = state.cursors.entry(id.clone()).or_default();
    if !cursor.initialized && spec.enabled() {
        if let Err(err) = poll_single_connector(workspace, &spec, cursor, now_ms, transport) {
            cursor.last_error = Some(err);
        }
        let _ = save_state_file(workspace, &state);
    }

    let cur = state.cursors.get(&id).cloned().unwrap_or_default();
    Ok(ConnectorStatusView {
        spec,
        initialized: cur.initialized,
        last_polled_ms: cur.last_polled_ms,
        last_event_at_ms: cur.last_event_at_ms,
        emitted_total: cur.emitted_total,
        tracked_items: cur.entries.len(),
        last_error: cur.last_error,
    })
}

/// Remove a connector and its cursor watermark from `workspace`.
pub fn remove_workspace_connector(workspace: &Path, connector_id: &str) -> Result<bool, String> {
    let target = connector_id.trim();
    let mut cfg = load_config_file(workspace)?;
    let before = cfg.connectors.len();
    cfg.connectors.retain(|c| c.id() != target);
    if cfg.connectors.len() == before {
        return Ok(false);
    }
    save_config_file(workspace, &cfg)?;
    let mut state = load_state_file(workspace);
    if state.cursors.remove(target).is_some() {
        let _ = save_state_file(workspace, &state);
    }
    Ok(true)
}

/// Poll all due enabled connectors in `workspace`, persisting updated cursors
/// and atomically writing any delta [`TriggerEvent`]s into `.wcx/triggers/`.
pub fn poll_workspace_connectors(
    workspace: &Path,
    now_ms: i64,
    transport: &dyn FeedTransport,
    force: bool,
) -> Result<ConnectorPollReport, String> {
    if !connectors_config_path(workspace).is_file() {
        return Ok(ConnectorPollReport::default());
    }
    let cfg = load_config_file(workspace)?;
    if cfg.connectors.is_empty() {
        return Ok(ConnectorPollReport::default());
    }
    let mut state = load_state_file(workspace);
    let mut report = ConnectorPollReport::default();
    let mut state_dirty = false;

    for spec in &cfg.connectors {
        if !spec.enabled() {
            continue;
        }
        let cursor = state.cursors.entry(spec.id().to_string()).or_default();
        let interval_ms = i64::try_from(spec.poll_interval_secs().saturating_mul(1_000))
            .unwrap_or(60_000);
        if !force
            && cursor.initialized
            && now_ms.saturating_sub(cursor.last_polled_ms) < interval_ms
        {
            continue;
        }
        report.polled_connectors += 1;
        state_dirty = true;
        match poll_single_connector(workspace, spec, cursor, now_ms, transport) {
            Ok(events) => {
                cursor.last_error = None;
                for event in events {
                    if let Err(err) = enqueue_workspace_trigger_event(workspace, &event, now_ms) {
                        report.errors.push(format!("{}: {err}", spec.id()));
                    } else {
                        cursor.emitted_total = cursor.emitted_total.saturating_add(1);
                        cursor.last_event_at_ms = Some(now_ms);
                        report.emitted_events.push(event);
                    }
                }
            }
            Err(err) => {
                cursor.last_error = Some(err.clone());
                report.errors.push(format!("{}: {err}", spec.id()));
            }
        }
    }

    if state_dirty {
        save_state_file(workspace, &state)?;
    }
    Ok(report)
}

fn poll_single_connector(
    workspace: &Path,
    spec: &ConnectorSpec,
    cursor: &mut ConnectorCursor,
    now_ms: i64,
    transport: &dyn FeedTransport,
) -> Result<Vec<TriggerEvent>, String> {
    cursor.last_polled_ms = now_ms;
    match spec {
        ConnectorSpec::FileWatch {
            id,
            source,
            path,
            include_filter,
            max_depth,
            ..
        } => poll_file_watch(
            workspace,
            id,
            source,
            path,
            include_filter.as_deref(),
            (*max_depth).clamp(1, 8),
            cursor,
            now_ms,
        ),
        ConnectorSpec::MailPoll {
            id,
            source,
            mailbox_path,
            endpoint_url,
            auth_env,
            ..
        } => poll_mail_connector(
            workspace,
            id,
            source,
            mailbox_path.as_deref(),
            endpoint_url.as_deref(),
            auth_env.as_deref(),
            cursor,
            now_ms,
            transport,
        ),
        ConnectorSpec::CalendarPoll {
            id,
            source,
            ics_path,
            ics_url,
            auth_env,
            ..
        } => poll_calendar_connector(
            workspace,
            id,
            source,
            ics_path.as_deref(),
            ics_url.as_deref(),
            auth_env.as_deref(),
            cursor,
            now_ms,
            transport,
        ),
    }
}

fn resolve_workspace_path(workspace: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw.trim());
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        workspace.join(candidate)
    }
}

fn fnv1a_hex(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            h ^= u64::from(b'|');
            h = h.wrapping_mul(0x100000001b3);
        }
        for byte in part.as_bytes() {
            h ^= u64::from(*byte);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{h:016x}")
}

fn trim_tracked_entries(entries: &mut BTreeMap<String, String>) {
    while entries.len() > MAX_TRACKED_ENTRIES {
        let Some(first_key) = entries.keys().next().cloned() else {
            break;
        };
        entries.remove(&first_key);
    }
}

fn should_skip_watched_dir(name: &str) -> bool {
    matches!(
        name,
        ".wcx"
            | ".watchcat"
            | ".git"
            | "target"
            | "node_modules"
            | "__pycache__"
            | ".venv"
            | ".idea"
    )
}

fn matches_include_filter(rel_path: &str, filter: Option<&str>) -> bool {
    let Some(raw) = filter.map(str::trim).filter(|f| !f.is_empty()) else {
        return true;
    };
    let lower = rel_path.to_lowercase();
    raw.split(['|', ','])
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .any(|tok| lower.contains(&tok.to_lowercase()))
}

#[allow(clippy::too_many_arguments)]
fn poll_file_watch(
    workspace: &Path,
    connector_id: &str,
    source: &str,
    target_path: &str,
    include_filter: Option<&str>,
    max_depth: usize,
    cursor: &mut ConnectorCursor,
    now_ms: i64,
) -> Result<Vec<TriggerEvent>, String> {
    let root = resolve_workspace_path(workspace, target_path);
    if !root.exists() {
        return Err(format!("watched path does not exist: {}", root.display()));
    }
    let mut current = BTreeMap::new();
    collect_dir_snapshot(&root, &root, 0, max_depth, include_filter, &mut current);

    if !cursor.initialized {
        cursor.entries = current;
        cursor.initialized = true;
        return Ok(Vec::new());
    }

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (path, sig) in &current {
        match cursor.entries.get(path) {
            None => added.push(path.clone()),
            Some(old_sig) if old_sig != sig => modified.push(path.clone()),
            _ => {}
        }
    }
    for old_path in cursor.entries.keys() {
        if !current.contains_key(old_path) {
            removed.push(old_path.clone());
        }
    }
    cursor.entries = current;

    if added.is_empty() && modified.is_empty() && removed.is_empty() {
        return Ok(Vec::new());
    }

    let preview_list = |items: &[String]| -> String {
        let head: Vec<&str> = items.iter().take(4).map(String::as_str).collect();
        if items.len() > 4 {
            format!("{} (+{} more)", head.join(", "), items.len() - 4)
        } else {
            head.join(", ")
        }
    };

    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(format!("+{} added ({})", added.len(), preview_list(&added)));
    }
    if !modified.is_empty() {
        parts.push(format!(
            "~{} modified ({})",
            modified.len(),
            preview_list(&modified)
        ));
    }
    if !removed.is_empty() {
        parts.push(format!(
            "-{} removed ({})",
            removed.len(),
            preview_list(&removed)
        ));
    }
    let summary = format!(
        "[{source}:{connector_id}] Directory '{}' changed: {}",
        target_path.trim(),
        parts.join("; ")
    );
    let mut sig_material = String::new();
    for p in added.iter().chain(modified.iter()).chain(removed.iter()) {
        sig_material.push_str(p);
        sig_material.push(':');
        if let Some(v) = cursor.entries.get(p) {
            sig_material.push_str(v);
        } else {
            sig_material.push_str("del");
        }
        sig_material.push(';');
    }
    let digest = format!("fw-{}", fnv1a_hex(&[connector_id, &sig_material]));

    Ok(vec![TriggerEvent {
        source: source.trim().to_string(),
        event_digest: digest,
        summary,
        day_utc: utc_day_string(now_ms),
    }])
}

fn collect_dir_snapshot(
    base: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    include_filter: Option<&str>,
    out: &mut BTreeMap<String, String>,
) {
    if out.len() >= MAX_TRACKED_ENTRIES {
        return;
    }
    if base == dir && dir.is_file() {
        if let Some(sig) = file_signature(dir) {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            if matches_include_filter(&name, include_filter) {
                out.insert(name, sig);
            }
        }
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for path in sorted {
        if out.len() >= MAX_TRACKED_ENTRIES {
            break;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(".tmp-") && name.ends_with(".part") {
            continue;
        }
        if path.is_dir() {
            if depth + 1 <= max_depth && !should_skip_watched_dir(name) {
                collect_dir_snapshot(base, &path, depth + 1, max_depth, include_filter, out);
            }
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if !matches_include_filter(&rel, include_filter) {
                continue;
            }
            if let Some(sig) = file_signature(&path) {
                out.insert(rel, sig);
            }
        }
    }
}

fn file_signature(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    Some(format!("{}:{mtime_ms}", meta.len()))
}

#[derive(Debug, Clone)]
pub struct ParsedEmailItem {
    pub uid: String,
    pub from: String,
    pub subject: String,
    pub snippet: String,
}

#[allow(clippy::too_many_arguments)]
fn poll_mail_connector(
    workspace: &Path,
    connector_id: &str,
    source: &str,
    mailbox_path: Option<&str>,
    endpoint_url: Option<&str>,
    auth_env: Option<&str>,
    cursor: &mut ConnectorCursor,
    now_ms: i64,
    transport: &dyn FeedTransport,
) -> Result<Vec<TriggerEvent>, String> {
    let mut messages = Vec::new();
    if let Some(local_dir) = mailbox_path.map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = resolve_workspace_path(workspace, local_dir);
        messages.extend(read_local_mailbox(&resolved)?);
    }
    if let Some(url) = endpoint_url.map(str::trim).filter(|s| !s.is_empty()) {
        let payload = transport.fetch_text(url, auth_env)?;
        messages.extend(parse_remote_mail_feed(&payload)?);
    }

    if !cursor.initialized {
        for msg in messages {
            cursor
                .entries
                .insert(msg.uid.clone(), fnv1a_hex(&[&msg.subject, &msg.from]));
        }
        trim_tracked_entries(&mut cursor.entries);
        cursor.initialized = true;
        return Ok(Vec::new());
    }

    let mut events = Vec::new();
    let day_utc = utc_day_string(now_ms);
    for msg in messages {
        if cursor.entries.contains_key(&msg.uid) {
            continue;
        }
        cursor
            .entries
            .insert(msg.uid.clone(), fnv1a_hex(&[&msg.subject, &msg.from]));
        if events.len() < MAX_EMAIL_EVENTS_PER_POLL {
            let digest = format!("mail-{}", fnv1a_hex(&[connector_id, &msg.uid]));
            let summary = if msg.snippet.is_empty() {
                format!(
                    "[{source}:{connector_id}] New email from {} — Subject: {}",
                    msg.from, msg.subject
                )
            } else {
                format!(
                    "[{source}:{connector_id}] New email from {} — Subject: {}\nSnippet: {}",
                    msg.from, msg.subject, msg.snippet
                )
            };
            events.push(TriggerEvent {
                source: source.trim().to_string(),
                event_digest: digest,
                summary,
                day_utc: day_utc.clone(),
            });
        }
    }
    trim_tracked_entries(&mut cursor.entries);
    Ok(events)
}

fn read_local_mailbox(root: &Path) -> Result<Vec<ParsedEmailItem>, String> {
    if !root.exists() {
        return Err(format!("mailbox path does not exist: {}", root.display()));
    }
    let mut candidate_dirs = vec![root.to_path_buf()];
    for sub in ["new", "cur"] {
        let child = root.join(sub);
        if child.is_dir() {
            candidate_dirs.push(child);
        }
    }
    let mut files = Vec::new();
    for dir in candidate_dirs {
        if dir.is_file() {
            files.push(dir);
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut items = Vec::new();
    for file in files {
        let Some(raw) = fs::read_to_string(&file).ok() else {
            continue;
        };
        let fallback_id = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mail")
            .to_string();
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "json" {
            if let Ok(parsed) = parse_json_mail_items(&raw) {
                items.extend(parsed);
            }
        } else if let Some(eml) = parse_rfc5322_eml(&raw, &fallback_id) {
            items.push(eml);
        }
    }
    Ok(items)
}

/// Parse an RFC 5322 `.eml` message (supporting folded multi-line headers).
pub fn parse_rfc5322_eml(raw: &str, fallback_uid: &str) -> Option<ParsedEmailItem> {
    let normalized = raw.replace("\r\n", "\n");
    let (header_block, body_block) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => (normalized.as_str(), ""),
    };
    let mut unfolded_headers: Vec<String> = Vec::new();
    for line in header_block.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded_headers.is_empty() {
            if let Some(last) = unfolded_headers.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded_headers.push(line.to_string());
        }
    }
    let mut message_id = String::new();
    let mut from = String::new();
    let mut subject = String::new();
    for line in &unfolded_headers {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let val = val.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "message-id" => message_id = val.trim_matches(['<', '>']).to_string(),
            "from" => from = val.to_string(),
            "subject" => subject = val.to_string(),
            _ => {}
        }
    }
    if from.is_empty() && subject.is_empty() && message_id.is_empty() {
        return None;
    }
    let clean_body: String = body_block
        .lines()
        .filter(|line| {
            let t = line.trim();
            !t.starts_with("--") && !t.to_ascii_lowercase().starts_with("content-")
        })
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let snippet: String = clean_body.chars().take(240).collect();
    Some(ParsedEmailItem {
        uid: if message_id.is_empty() {
            fallback_uid.to_string()
        } else {
            message_id
        },
        from: if from.is_empty() {
            "unknown".to_string()
        } else {
            from
        },
        subject: if subject.is_empty() {
            "(no subject)".to_string()
        } else {
            subject
        },
        snippet,
    })
}

fn parse_remote_mail_feed(payload: &str) -> Result<Vec<ParsedEmailItem>, String> {
    let trimmed = payload.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_json_mail_items(trimmed)
    } else if trimmed.starts_with('<') {
        Ok(parse_atom_or_rss_mail_items(trimmed))
    } else {
        Err("unsupported mail feed format (expected JSON or Atom/RSS XML)".into())
    }
}

fn parse_json_mail_items(raw: &str) -> Result<Vec<ParsedEmailItem>, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid mail JSON: {e}"))?;
    let arr = if let Some(a) = val.as_array() {
        a.as_slice()
    } else if let Some(a) = val.get("messages").and_then(Value::as_array) {
        a.as_slice()
    } else if let Some(a) = val.get("items").and_then(Value::as_array) {
        a.as_slice()
    } else if val.is_object() {
        std::slice::from_ref(&val)
    } else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for item in arr {
        let from = item
            .get("from")
            .or_else(|| item.get("sender"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .trim()
            .to_string();
        let subject = item
            .get("subject")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("(no subject)")
            .trim()
            .to_string();
        let snippet: String = item
            .get("snippet")
            .or_else(|| item.get("summary"))
            .or_else(|| item.get("body"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(240)
            .collect();
        let uid = item
            .get("id")
            .or_else(|| item.get("messageId"))
            .or_else(|| item.get("uid"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| fnv1a_hex(&[&from, &subject, &snippet]));
        out.push(ParsedEmailItem {
            uid,
            from,
            subject,
            snippet,
        });
    }
    Ok(out)
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search_from = 0;
    let after_open = loop {
        let rel = block[search_from..].find(&open)?;
        let start_tag = search_from + rel;
        let rest = &block[start_tag + open.len()..];
        let boundary_ok = rest
            .chars()
            .next()
            .is_some_and(|c| c == '>' || c == '/' || c.is_ascii_whitespace());
        if boundary_ok {
            break rest;
        }
        search_from = start_tag + open.len();
    };
    let gt = after_open.find('>')?;
    if after_open[..gt].trim_end().ends_with('/') {
        return None;
    }
    let content_area = &after_open[gt + 1..];
    let end_pos = content_area.find(&close)?;
    let raw = content_area[..end_pos].trim();
    let stripped = raw
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw);
    Some(
        stripped
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn parse_atom_or_rss_mail_items(xml: &str) -> Vec<ParsedEmailItem> {
    let mut items = Vec::new();
    let block_tag = if xml.contains("<entry") {
        "entry"
    } else {
        "item"
    };
    let open_pat = format!("<{block_tag}");
    let close_pat = format!("</{block_tag}>");
    let mut rest = xml;
    while let Some(start) = rest.find(&open_pat) {
        let after = &rest[start..];
        let Some(end) = after.find(&close_pat) else {
            break;
        };
        let block = &after[..end + close_pat.len()];
        rest = &after[end + close_pat.len()..];

        let subject = extract_xml_tag(block, "title").unwrap_or_else(|| "(no subject)".into());
        let from = extract_xml_tag(block, "email")
            .or_else(|| extract_xml_tag(block, "name"))
            .or_else(|| extract_xml_tag(block, "author"))
            .unwrap_or_else(|| "unknown".into());
        let snippet: String = extract_xml_tag(block, "summary")
            .or_else(|| extract_xml_tag(block, "description"))
            .unwrap_or_default()
            .chars()
            .take(240)
            .collect();
        let uid = extract_xml_tag(block, "id")
            .or_else(|| extract_xml_tag(block, "guid"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fnv1a_hex(&[&from, &subject, &snippet]));
        items.push(ParsedEmailItem {
            uid,
            from,
            subject,
            snippet,
        });
    }
    items
}

#[derive(Debug, Clone)]
pub struct ParsedCalendarEvent {
    pub uid: String,
    pub summary: String,
    pub dtstart: String,
    pub dtend: String,
    pub location: String,
    pub status: String,
    pub sequence: String,
}

impl ParsedCalendarEvent {
    fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.status, self.dtstart, self.dtend, self.summary, self.location, self.sequence
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_calendar_connector(
    workspace: &Path,
    connector_id: &str,
    source: &str,
    ics_path: Option<&str>,
    ics_url: Option<&str>,
    auth_env: Option<&str>,
    cursor: &mut ConnectorCursor,
    now_ms: i64,
    transport: &dyn FeedTransport,
) -> Result<Vec<TriggerEvent>, String> {
    let mut cal_events = Vec::new();
    if let Some(local) = ics_path.map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = resolve_workspace_path(workspace, local);
        cal_events.extend(read_local_calendar_items(&resolved)?);
    }
    if let Some(url) = ics_url.map(str::trim).filter(|s| !s.is_empty()) {
        let raw = transport.fetch_text(url, auth_env)?;
        cal_events.extend(parse_calendar_payload(&raw)?);
    }

    if !cursor.initialized {
        for ev in cal_events {
            cursor.entries.insert(ev.uid.clone(), ev.fingerprint());
        }
        trim_tracked_entries(&mut cursor.entries);
        cursor.initialized = true;
        return Ok(Vec::new());
    }

    let mut triggers = Vec::new();
    let day_utc = utc_day_string(now_ms);
    for ev in cal_events {
        let new_fp = ev.fingerprint();
        let prev_fp = cursor.entries.insert(ev.uid.clone(), new_fp.clone());
        if prev_fp.as_deref() == Some(new_fp.as_str()) {
            continue;
        }
        if triggers.len() >= MAX_CALENDAR_EVENTS_PER_POLL {
            continue;
        }
        let is_cancelled = ev.status.eq_ignore_ascii_case("CANCELLED");
        if prev_fp.is_none() && is_cancelled {
            continue;
        }
        let action_desc = match (prev_fp, is_cancelled) {
            (None, false) => format!(
                "[{source}:{connector_id}] Calendar event scheduled: {} ({} -> {}{})",
                ev.summary,
                ev.dtstart,
                if ev.dtend.is_empty() { "?" } else { &ev.dtend },
                if ev.location.is_empty() {
                    String::new()
                } else {
                    format!(", location: {}", ev.location)
                }
            ),
            (Some(_), true) => format!(
                "[{source}:{connector_id}] Calendar event cancelled: {} (was {})",
                ev.summary, ev.dtstart
            ),
            (Some(_), false) => format!(
                "[{source}:{connector_id}] Calendar event updated/rescheduled: {} (now {} -> {}{})",
                ev.summary,
                ev.dtstart,
                if ev.dtend.is_empty() { "?" } else { &ev.dtend },
                if ev.location.is_empty() {
                    String::new()
                } else {
                    format!(", location: {}", ev.location)
                }
            ),
            (None, true) => unreachable!(),
        };
        let digest = format!("cal-{}", fnv1a_hex(&[connector_id, &ev.uid, &new_fp]));
        triggers.push(TriggerEvent {
            source: source.trim().to_string(),
            event_digest: digest,
            summary: action_desc,
            day_utc: day_utc.clone(),
        });
    }
    trim_tracked_entries(&mut cursor.entries);
    Ok(triggers)
}

fn read_local_calendar_items(path: &Path) -> Result<Vec<ParsedCalendarEvent>, String> {
    if !path.exists() {
        return Err(format!("calendar path does not exist: {}", path.display()));
    }
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                files.push(p);
            }
        }
        files.sort();
    }
    let mut out = Vec::new();
    for file in files {
        if let Ok(raw) = fs::read_to_string(&file) {
            out.extend(parse_calendar_payload(&raw)?);
        }
    }
    Ok(out)
}

fn parse_calendar_payload(raw: &str) -> Result<Vec<ParsedCalendarEvent>, String> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_json_calendar_events(trimmed)
    } else {
        Ok(parse_rfc5545_ics(raw))
    }
}

fn parse_json_calendar_events(raw: &str) -> Result<Vec<ParsedCalendarEvent>, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("invalid calendar JSON: {e}"))?;
    let arr = if let Some(a) = val.as_array() {
        a.as_slice()
    } else if let Some(a) = val.get("items").and_then(Value::as_array) {
        a.as_slice()
    } else if let Some(a) = val.get("events").and_then(Value::as_array) {
        a.as_slice()
    } else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        let summary = item
            .get("summary")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("(untitled event)")
            .trim()
            .to_string();
        let dtstart = item
            .get("dtstart")
            .or_else(|| item.get("start"))
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("dateTime").and_then(Value::as_str))
                    .or_else(|| v.get("date").and_then(Value::as_str))
            })
            .unwrap_or("")
            .trim()
            .to_string();
        let dtend = item
            .get("dtend")
            .or_else(|| item.get("end"))
            .and_then(|v| {
                v.as_str()
                    .or_else(|| v.get("dateTime").and_then(Value::as_str))
                    .or_else(|| v.get("date").and_then(Value::as_str))
            })
            .unwrap_or("")
            .trim()
            .to_string();
        let location = item
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("CONFIRMED")
            .trim()
            .to_ascii_uppercase();
        let sequence = item
            .get("sequence")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "0".into());
        let uid = item
            .get("id")
            .or_else(|| item.get("uid"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| fnv1a_hex(&[&summary, &dtstart]));
        out.push(ParsedCalendarEvent {
            uid,
            summary,
            dtstart,
            dtend,
            location,
            status,
            sequence,
        });
    }
    Ok(out)
}

/// Parse RFC 5545 iCalendar (`.ics`) `VEVENT` records, including line unfolding.
pub fn parse_rfc5545_ics(raw: &str) -> Vec<ParsedCalendarEvent> {
    let normalized = raw.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();
    for line in normalized.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(&line[1..]);
            }
        } else {
            lines.push(line.trim_end().to_string());
        }
    }

    let mut events = Vec::new();
    let mut in_event = false;
    let mut uid = String::new();
    let mut summary = String::new();
    let mut dtstart = String::new();
    let mut dtend = String::new();
    let mut location = String::new();
    let mut status = String::from("CONFIRMED");
    let mut sequence = String::from("0");

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            in_event = true;
            uid.clear();
            summary.clear();
            dtstart.clear();
            dtend.clear();
            location.clear();
            status = "CONFIRMED".to_string();
            sequence = "0".to_string();
            continue;
        }
        if line.eq_ignore_ascii_case("END:VEVENT") {
            if in_event && (!uid.is_empty() || !summary.is_empty()) {
                let final_uid = if uid.is_empty() {
                    fnv1a_hex(&[&summary, &dtstart])
                } else {
                    uid.clone()
                };
                events.push(ParsedCalendarEvent {
                    uid: final_uid,
                    summary: if summary.is_empty() {
                        "(untitled event)".into()
                    } else {
                        summary.clone()
                    },
                    dtstart: dtstart.clone(),
                    dtend: dtend.clone(),
                    location: location.clone(),
                    status: status.clone(),
                    sequence: sequence.clone(),
                });
            }
            in_event = false;
            continue;
        }
        if !in_event {
            continue;
        }
        let Some((prop_and_params, value)) = line.split_once(':') else {
            continue;
        };
        let prop_name = prop_and_params
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let unescaped = value
            .trim()
            .replace("\\n", " ")
            .replace("\\N", " ")
            .replace("\\,", ",")
            .replace("\\;", ";");
        match prop_name.as_str() {
            "UID" => uid = unescaped,
            "SUMMARY" => summary = unescaped,
            "DTSTART" => dtstart = unescaped,
            "DTEND" => dtend = unescaped,
            "LOCATION" => location = unescaped,
            "STATUS" => status = unescaped.to_ascii_uppercase(),
            "SEQUENCE" => sequence = unescaped,
            _ => {}
        }
    }
    events
}

/// `manage_event_connectors` — configure local directory watchers and incremental
/// mail/calendar pollers on direct human turns (hidden during unattended `TriggerWake`).
pub struct ManageConnectorsTool;

#[async_trait(?Send)]
impl Tool for ManageConnectorsTool {
    fn name(&self) -> &str {
        "manage_event_connectors"
    }
    fn description(&self) -> &str {
        "List, add/update, remove, or test local Personal Agent event connectors (file_watch directory watcher, mail_poll Maildir/.eml/feed poller, calendar_poll .ics/WebCal poller) stored in .wcx/connectors.json."
    }
    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "upsert", "remove", "poll_now"]
                },
                "kind": {
                    "type": "string",
                    "enum": ["file_watch", "mail_poll", "calendar_poll"],
                    "description": "Connector type when action is upsert."
                },
                "id": {
                    "type": "string",
                    "description": "Unique connector ID (ASCII alphanumeric, '-', '_')."
                },
                "enabled": { "type": "boolean" },
                "source": {
                    "type": "string",
                    "description": "TriggerEvent.source tag matched by EventWatch goals (e.g. file_watch, email, calendar)."
                },
                "path": {
                    "type": "string",
                    "description": "Watched directory/file path (for file_watch), mailbox directory (for mail_poll), or .ics path (for calendar_poll)."
                },
                "url": {
                    "type": "string",
                    "description": "Optional remote HTTPS JSON/Atom/ICS feed URL for mail_poll or calendar_poll."
                },
                "auth_env": {
                    "type": "string",
                    "description": "Optional environment variable name holding the Bearer token for url."
                },
                "include_filter": {
                    "type": "string",
                    "description": "Optional '|'-separated filename/extension filter for file_watch (e.g. '.pdf|.md|invoice')."
                },
                "poll_interval_secs": {
                    "type": "integer",
                    "minimum": 5
                }
            },
            "required": ["action"]
        })
    }

    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        if matches!(
            ctx.goal_turn_authority.borrow().as_ref().map(|a| &a.source),
            Some(GoalAuthoritySource::GoalRound { .. } | GoalAuthoritySource::TriggerWake { .. })
        ) {
            return "Error: manage_event_connectors requires a direct human turn.".into();
        }
        let Some(action) = args.get("action").and_then(Value::as_str) else {
            return "Error: 'action' is required.".into();
        };
        let now_ms = i64::try_from(crate::outcome::now_millis()).unwrap_or(0);
        match action {
            "list" => match list_workspace_connectors(&ctx.workspace) {
                Ok(list) => serde_json::to_string_pretty(&list)
                    .unwrap_or_else(|e| format!("Error: {e}")),
                Err(err) => format!("Error: {err}"),
            },
            "remove" => {
                let Some(id) = args.get("id").and_then(Value::as_str) else {
                    return "Error: 'id' is required for remove.".into();
                };
                match remove_workspace_connector(&ctx.workspace, id) {
                    Ok(removed) => json!({ "removed": removed, "id": id }).to_string(),
                    Err(err) => format!("Error: {err}"),
                }
            }
            "poll_now" => {
                match poll_workspace_connectors(
                    &ctx.workspace,
                    now_ms,
                    &LocalOnlyFeedTransport,
                    true,
                ) {
                    Ok(report) => serde_json::to_string_pretty(&report)
                        .unwrap_or_else(|e| format!("Error: {e}")),
                    Err(err) => format!("Error: {err}"),
                }
            }
            "upsert" => {
                let Some(kind) = args.get("kind").and_then(Value::as_str) else {
                    return "Error: 'kind' is required for upsert.".into();
                };
                let Some(id) = args.get("id").and_then(Value::as_str).map(str::trim) else {
                    return "Error: 'id' is required for upsert.".into();
                };
                let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                let path_opt = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let url_opt = args
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let auth_env = args
                    .get("auth_env")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let interval = args.get("poll_interval_secs").and_then(Value::as_u64);

                let spec = match kind {
                    "file_watch" => ConnectorSpec::FileWatch {
                        id: id.to_string(),
                        enabled,
                        source: args
                            .get("source")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(default_file_watch_source),
                        path: path_opt.unwrap_or_default(),
                        include_filter: args
                            .get("include_filter")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        max_depth: default_max_depth(),
                        poll_interval_secs: interval.unwrap_or_else(default_file_poll_secs),
                    },
                    "mail_poll" => ConnectorSpec::MailPoll {
                        id: id.to_string(),
                        enabled,
                        source: args
                            .get("source")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(default_mail_source),
                        mailbox_path: path_opt,
                        endpoint_url: url_opt,
                        auth_env,
                        poll_interval_secs: interval.unwrap_or_else(default_remote_poll_secs),
                    },
                    "calendar_poll" => ConnectorSpec::CalendarPoll {
                        id: id.to_string(),
                        enabled,
                        source: args
                            .get("source")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(default_calendar_source),
                        ics_path: path_opt,
                        ics_url: url_opt,
                        auth_env,
                        poll_interval_secs: interval.unwrap_or_else(default_remote_poll_secs),
                    },
                    other => return format!("Error: unknown connector kind '{other}'."),
                };
                match upsert_workspace_connector(
                    &ctx.workspace,
                    spec,
                    now_ms,
                    &LocalOnlyFeedTransport,
                ) {
                    Ok(view) => serde_json::to_string_pretty(&view)
                        .unwrap_or_else(|e| format!("Error: {e}")),
                    Err(err) => format!("Error: {err}"),
                }
            }
            other => format!("Error: unsupported action '{other}'."),
        }
    }
}

#[cfg(test)]
#[path = "event_connectors_tests.rs"]
mod tests;
