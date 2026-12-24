//! Versioned client/server contracts for watchcat threads and turns.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

pub const PROTOCOL_VERSION: u32 = 3;

fn default_harness_profile() -> String {
    "full".to_string()
}

macro_rules! durable_id {
    ($name:ident, $label:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ProtocolError> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(ProtocolError::InvalidId($label));
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

durable_id!(ThreadId, "threadId");
durable_id!(TurnId, "turnId");
durable_id!(ItemId, "itemId");
durable_id!(GoalId, "goalId");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GoalPhase {
    Active,
    Paused,
    Blocked,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalBlockReason {
    pub code: String,
    pub message: String,
}

/// Scheduling wake contract for a durable Personal Agent goal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum GoalWakePolicy {
    /// Traditional multi-round continuation in one active burst.
    #[default]
    Continuous,
    /// Periodic digest or check-in schedule (cron expression or named window).
    Schedule {
        cron_or_window: String,
    },
    /// External event watch (MCP resource, inbox/calendar webhook, file watcher).
    EventWatch {
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
}

/// External or scheduled signal evaluated by `TriggerGate` before admitting a
/// paid model round on an active durable Goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerEvent {
    pub source: String,
    pub event_digest: String,
    pub summary: String,
    pub day_utc: String,
}

/// Deterministic pre-triage verdict returned by [`GoalSnapshot::evaluate_trigger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "verdict",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum TriggerGateVerdict {
    Admit,
    DuplicateDigest,
    SourceMismatch {
        expected: String,
        actual: String,
    },
    FilterMismatch {
        filter: String,
    },
    DailyQuotaReached {
        limit: u32,
    },
}

/// Decomposed UTC civil timestamp used for deterministic schedule/cron matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    /// `0` = Sunday .. `6` = Saturday.
    pub weekday_sun0: u32,
}

/// Decompose epoch milliseconds into UTC civil components.
pub fn decompose_utc_millis(epoch_ms: i64) -> UtcDateTime {
    let days = epoch_ms.div_euclid(86_400_000);
    let ms_of_day = epoch_ms.rem_euclid(86_400_000);
    let hour = (ms_of_day / 3_600_000) as u32;
    let minute = ((ms_of_day % 3_600_000) / 60_000) as u32;
    let weekday_sun0 = (days + 4).rem_euclid(7) as u32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { y + 1 } else { y };
    UtcDateTime {
        year,
        month,
        day,
        hour,
        minute,
        weekday_sun0,
    }
}

/// Format epoch milliseconds into a UTC calendar day (`YYYY-MM-DD`).
pub fn utc_day_string(epoch_ms: i64) -> String {
    let dt = decompose_utc_millis(epoch_ms);
    format!("{:04}-{:02}-{:02}", dt.year, dt.month, dt.day)
}

fn parse_schedule_interval_ms(spec: &str) -> Option<(i64, String)> {
    let trimmed = spec.trim().to_ascii_lowercase();
    let body = trimmed
        .strip_prefix("every ")
        .map(str::trim)
        .unwrap_or(trimmed.as_str());
    let digits_len = body.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 || digits_len == body.len() {
        return None;
    }
    let count: i64 = body[..digits_len].parse().ok()?;
    if count <= 0 {
        return None;
    }
    let unit = body[digits_len..].trim();
    let (mult_ms, unit_tag) = match unit {
        "m" | "min" | "mins" | "minute" | "minutes" => (60_000_i64, "m"),
        "h" | "hr" | "hrs" | "hour" | "hours" => (3_600_000_i64, "h"),
        "d" | "day" | "days" => (86_400_000_i64, "d"),
        _ => return None,
    };
    let interval_ms = count.checked_mul(mult_ms)?;
    if interval_ms < 60_000 {
        return None;
    }
    Some((interval_ms, format!("{count}{unit_tag}")))
}

fn cron_field_matches(field: &str, value: u32, min: u32, max: u32, sunday_alias_7: bool) -> Result<bool, String> {
    let normalize = |raw: u32| -> Result<u32, String> {
        if sunday_alias_7 && raw == 7 {
            return Ok(0);
        }
        if raw < min || raw > max {
            return Err(format!("cron value {raw} out of bounds {min}..={max}"));
        }
        Ok(raw)
    };
    let mut any_match = false;
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty cron list element".into());
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s: u32 = rhs
                    .parse()
                    .map_err(|_| format!("invalid cron step '{rhs}'"))?;
                if s == 0 {
                    return Err("cron step cannot be 0".into());
                }
                (lhs.trim(), s)
            }
            None => (part, 1),
        };
        if range_part == "*" {
            if (value >= min && value <= max) && (value - min) % step == 0 {
                any_match = true;
            }
        } else if let Some((start_s, end_s)) = range_part.split_once('-') {
            let start_raw: u32 = start_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid cron number '{start_s}'"))?;
            let end_raw: u32 = end_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid cron number '{end_s}'"))?;
            let raw_max = if sunday_alias_7 { 7 } else { max };
            if start_raw < min || start_raw > raw_max {
                return Err(format!("cron value {start_raw} out of bounds {min}..={raw_max}"));
            }
            if end_raw < min || end_raw > raw_max {
                return Err(format!("cron value {end_raw} out of bounds {min}..={raw_max}"));
            }
            if start_raw > end_raw {
                return Err(format!("invalid cron range {start_raw}-{end_raw}"));
            }
            if sunday_alias_7 && value == 0 && (start_raw == 0 || end_raw == 7) {
                if start_raw == 0 || (7 - start_raw) % step == 0 {
                    any_match = true;
                }
            } else if value >= start_raw && value <= end_raw && (value - start_raw) % step == 0 {
                any_match = true;
            }
        } else {
            if step != 1 {
                return Err(format!("cron step requires '*' or range in '{part}'"));
            }
            let exact = normalize(range_part.parse().map_err(|_| format!("invalid cron literal '{range_part}'"))?)?;
            if value == exact {
                any_match = true;
            }
        }
    }
    Ok(any_match)
}

fn parse_and_match_cron(expr: &str, dt: UtcDateTime) -> Result<bool, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err("cron expression must have 5 fields (min hour dom month dow)".into());
    }
    let min_ok = cron_field_matches(fields[0], dt.minute, 0, 59, false)?;
    let hour_ok = cron_field_matches(fields[1], dt.hour, 0, 23, false)?;
    let dom_ok = cron_field_matches(fields[2], dt.day, 1, 31, false)?;
    let month_ok = cron_field_matches(fields[3], dt.month, 1, 12, false)?;
    let dow_ok = cron_field_matches(fields[4], dt.weekday_sun0, 0, 6, true)?;
    let day_ok = if fields[2].trim() != "*" && fields[4].trim() != "*" {
        dom_ok || dow_ok
    } else {
        dom_ok && dow_ok
    };
    Ok(min_ok && hour_ok && month_ok && day_ok)
}

/// Validate a [`GoalWakePolicy`] before persisting it on a Goal.
pub fn validate_wake_policy(policy: &GoalWakePolicy) -> Result<(), String> {
    match policy {
        GoalWakePolicy::Continuous => Ok(()),
        GoalWakePolicy::Schedule { cron_or_window } => {
            let spec = cron_or_window.trim();
            if spec.is_empty() {
                return Err("schedule cron_or_window must not be empty".into());
            }
            let lower = spec.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "hourly"
                    | "daily"
                    | "morning"
                    | "workday_morning"
                    | "noon"
                    | "midday"
                    | "afternoon"
                    | "evening"
                    | "night"
            ) || parse_schedule_interval_ms(&lower).is_some()
            {
                return Ok(());
            }
            let probe = decompose_utc_millis(0);
            parse_and_match_cron(spec, probe).map(|_| ()).map_err(|err| {
                format!(
                    "unsupported schedule '{spec}' (expected window like morning/hourly/daily, interval like 'every 30m', or 5-field cron): {err}"
                )
            })
        }
        GoalWakePolicy::EventWatch { source, .. } => {
            if source.trim().is_empty() {
                return Err("event_watch source must not be empty".into());
            }
            Ok(())
        }
    }
}

/// Evaluate whether a `Schedule` specification (`cron_or_window`) is currently due at
/// `epoch_ms`, returning a deterministic [`TriggerEvent`] whose `event_digest` prevents
/// duplicate firing within the same window, interval bucket, or cron minute.
pub fn evaluate_schedule_trigger(cron_or_window: &str, epoch_ms: i64) -> Option<TriggerEvent> {
    let spec = cron_or_window.trim();
    if spec.is_empty() {
        return None;
    }
    let dt = decompose_utc_millis(epoch_ms);
    let day_utc = format!("{:04}-{:02}-{:02}", dt.year, dt.month, dt.day);
    let lower = spec.to_ascii_lowercase();

    let digest = match lower.as_str() {
        "hourly" => Some(format!("schedule:hourly:{day_utc}T{:02}", dt.hour)),
        "daily" => Some(format!("schedule:daily:{day_utc}")),
        "morning" if (8..12).contains(&dt.hour) => Some(format!("schedule:morning:{day_utc}")),
        "workday_morning" if (1..=5).contains(&dt.weekday_sun0) && (8..12).contains(&dt.hour) => {
            Some(format!("schedule:workday_morning:{day_utc}"))
        }
        "noon" | "midday" if (12..14).contains(&dt.hour) => {
            Some(format!("schedule:noon:{day_utc}"))
        }
        "afternoon" if (14..18).contains(&dt.hour) => {
            Some(format!("schedule:afternoon:{day_utc}"))
        }
        "evening" if (18..22).contains(&dt.hour) => Some(format!("schedule:evening:{day_utc}")),
        "night" if dt.hour >= 22 || dt.hour < 6 => {
            let night_day = if dt.hour < 6 {
                utc_day_string(epoch_ms - 86_400_000)
            } else {
                day_utc.clone()
            };
            Some(format!("schedule:night:{night_day}"))
        }
        _ => {
            if let Some((interval_ms, canonical)) = parse_schedule_interval_ms(&lower) {
                let bucket = epoch_ms.div_euclid(interval_ms);
                Some(format!("schedule:interval:{canonical}:b{bucket}"))
            } else if parse_and_match_cron(spec, dt).ok()? {
                Some(format!(
                    "schedule:cron:{day_utc}T{:02}:{:02}",
                    dt.hour, dt.minute
                ))
            } else {
                None
            }
        }
    }?;

    Some(TriggerEvent {
        source: "schedule".to_string(),
        event_digest: digest,
        summary: format!(
            "Scheduled wake ({spec}) at {day_utc} {:02}:{:02} UTC",
            dt.hour, dt.minute
        ),
        day_utc,
    })
}

/// Durable goal state. Automatic scheduling authority is deliberately absent:
/// `armed` / `disarmed` belongs to the live App Server runtime and is reset on
/// every lifecycle replacement or restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalSnapshot {
    pub id: GoalId,
    pub revision: u64,
    pub objective: String,
    pub phase: GoalPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<GoalBlockReason>,
    pub max_goal_rounds: u32,
    pub rounds_started: u32,
    #[serde(default)]
    pub wake_policy: GoalWakePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rounds_per_day: Option<u32>,
    #[serde(default)]
    pub rounds_started_today: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_day_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_digest: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl GoalSnapshot {
    /// Effective rounds consumed on `day_utc`, resetting automatically across UTC midnight.
    pub fn effective_rounds_today(&self, day_utc: &str) -> u32 {
        if self.quota_day_utc.as_deref() == Some(day_utc) {
            self.rounds_started_today
        } else {
            0
        }
    }

    /// Zero-LLM pre-execution `TriggerGate` check for event/schedule wakes.
    pub fn evaluate_trigger(&self, event: &TriggerEvent) -> TriggerGateVerdict {
        let digest = event.event_digest.trim();
        if !digest.is_empty() && self.last_event_digest.as_deref() == Some(digest) {
            return TriggerGateVerdict::DuplicateDigest;
        }
        if let Some(limit) = self.max_rounds_per_day {
            if self.effective_rounds_today(&event.day_utc) >= limit {
                return TriggerGateVerdict::DailyQuotaReached { limit };
            }
        }
        if let GoalWakePolicy::EventWatch { source, filter } = &self.wake_policy {
            let expected = source.trim();
            let actual = event.source.trim();
            if expected != "*" && !expected.is_empty() && !expected.eq_ignore_ascii_case(actual) {
                return TriggerGateVerdict::SourceMismatch {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                };
            }
            if let Some(raw_filter) = filter.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
                let hay = event.summary.to_lowercase();
                let matched = raw_filter
                    .split('|')
                    .map(str::trim)
                    .filter(|term| !term.is_empty())
                    .any(|term| hay.contains(&term.to_lowercase()));
                if !matched {
                    return TriggerGateVerdict::FilterMismatch {
                        filter: raw_filter.to_string(),
                    };
                }
            }
        }
        TriggerGateVerdict::Admit
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalRef {
    pub id: GoalId,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GoalActivation {
    Armed,
    Disarmed,
}

/// Runtime projection combining durable goal state with process-local
/// continuation authority. Only `goal` is persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalView {
    pub goal: GoalSnapshot,
    pub activation: GoalActivation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadMetadata {
    pub id: ThreadId,
    pub workspace: String,
    pub title: String,
    pub archived: bool,
    #[serde(default = "default_harness_profile")]
    pub harness_profile: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ThreadItem {
    UserMessage {
        id: ItemId,
        text: String,
    },
    /// Synthetic continuation prompt admitted by the Goal round driver. It is
    /// retained for model replay and audit but excluded from visible history.
    GoalMessage {
        id: ItemId,
        text: String,
        goal_id: GoalId,
        revision: u64,
        round: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_digest: Option<String>,
    },
    AssistantMessage {
        id: ItemId,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmed_model: Option<String>,
    },
    Reasoning {
        id: ItemId,
        summary: String,
    },
    ToolCall {
        id: ItemId,
        name: String,
        arguments: Value,
    },
    ToolResult {
        id: ItemId,
        call_id: ItemId,
        output: String,
        success: bool,
    },
    Artifact {
        id: ItemId,
        kind: String,
        name: String,
        url: String,
    },
    ContextCompaction {
        id: ItemId,
        summary: String,
        dropped_items: u32,
    },
}

impl ThreadItem {
    pub fn id(&self) -> &ItemId {
        match self {
            Self::UserMessage { id, .. }
            | Self::GoalMessage { id, .. }
            | Self::AssistantMessage { id, .. }
            | Self::Reasoning { id, .. }
            | Self::ToolCall { id, .. }
            | Self::ToolResult { id, .. }
            | Self::Artifact { id, .. }
            | Self::ContextCompaction { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TurnStatus {
    Queued,
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionMode {
    #[default]
    Agent,
    Orchestrator,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnUsage {
    #[serde(default)]
    pub tokens: BTreeMap<String, i64>,
    #[serde(default)]
    pub estimated_cost: Option<f64>,
    #[serde(default)]
    pub currency: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Turn {
    pub id: TurnId,
    pub status: TurnStatus,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub items: Vec<ThreadItem>,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub error: Option<String>,
    #[serde(default)]
    pub usage: TurnUsage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Thread {
    pub metadata: ThreadMetadata,
    pub turns: Vec<Turn>,
}

impl Thread {
    /// Project a durable thread to the transcript safe for history clients.
    /// Every turn retains its user request and only its final assistant answer;
    /// tool traffic, reasoning, compaction details, and intermediate answers are removed.
    pub fn into_visible(mut self) -> Self {
        for turn in &mut self.turns {
            let mut visible = turn
                .items
                .iter()
                .filter(|item| {
                    matches!(
                        item,
                        ThreadItem::UserMessage { .. } | ThreadItem::Artifact { .. }
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            if let Some(answer) = turn
                .items
                .iter()
                .rev()
                .find(|item| matches!(item, ThreadItem::AssistantMessage { .. }))
                .cloned()
            {
                visible.push(answer);
            }
            turn.items = visible;
        }
        self
    }
}

/// Provider-facing conversation state kept separately from the user-visible
/// Thread/Turn transcript. Compaction may replace this value without deleting
/// durable user messages or final answers from the transcript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredModelContext {
    pub thread_id: ThreadId,
    pub messages: Vec<Value>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "method",
    content = "params",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ClientRequest {
    ThreadCreate {
        thread_id: Option<ThreadId>,
        workspace: String,
        title: String,
        #[serde(default = "default_harness_profile")]
        harness_profile: String,
    },
    ThreadCreateActivate {
        thread_id: ThreadId,
        workspace: String,
        title: String,
        #[serde(default = "default_harness_profile")]
        harness_profile: String,
    },
    ThreadImport {
        thread: Thread,
    },
    ThreadsImport {
        threads: Vec<Thread>,
    },
    ThreadList {
        include_archived: bool,
    },
    ThreadRead {
        thread_id: ThreadId,
    },
    ThreadReadVisible {
        thread_id: ThreadId,
    },
    ThreadModelContextRead {
        thread_id: ThreadId,
    },
    ThreadModelContextReplace {
        thread_id: ThreadId,
        messages: Vec<Value>,
    },
    ThreadArchive {
        thread_id: ThreadId,
        archived: bool,
    },
    /// Permanently remove a Thread from the store; its workspace on disk is
    /// left untouched. Refused while a turn is running.
    ThreadDelete {
        thread_id: ThreadId,
    },
    /// Delete many Threads in one store transaction. Missing ids and Threads
    /// with a running turn are skipped; answers with the number deleted.
    ThreadsDelete {
        thread_ids: Vec<ThreadId>,
    },
    ThreadRename {
        thread_id: ThreadId,
        title: String,
    },
    ThreadHarnessProfileSet {
        thread_id: ThreadId,
        harness_profile: String,
    },
    GoalRead {
        thread_id: ThreadId,
    },
    GoalCreate {
        thread_id: ThreadId,
        objective: String,
        max_goal_rounds: u32,
    },
    GoalEdit {
        thread_id: ThreadId,
        goal: GoalRef,
        objective: String,
        max_goal_rounds: u32,
    },
    GoalConfigureWake {
        thread_id: ThreadId,
        goal: GoalRef,
        wake_policy: GoalWakePolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rounds_per_day: Option<u32>,
    },
    GoalPause {
        thread_id: ThreadId,
        goal: GoalRef,
    },
    GoalResume {
        thread_id: ThreadId,
        goal: GoalRef,
    },
    GoalBlock {
        thread_id: ThreadId,
        goal: GoalRef,
        reason: GoalBlockReason,
    },
    GoalComplete {
        thread_id: ThreadId,
        goal: GoalRef,
    },
    GoalClear {
        thread_id: ThreadId,
        goal: GoalRef,
    },
    GoalRoundStart {
        thread_id: ThreadId,
        turn_id: TurnId,
        goal: GoalRef,
        round: u32,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_digest: Option<String>,
    },
    ThreadFork {
        thread_id: ThreadId,
        new_thread_id: ThreadId,
    },
    ThreadForkActivate {
        thread_id: ThreadId,
        new_thread_id: ThreadId,
    },
    ThreadActivate {
        thread_id: ThreadId,
    },
    TurnStart {
        thread_id: ThreadId,
        turn_id: TurnId,
        #[serde(default)]
        execution_mode: ExecutionMode,
    },
    TurnSubmit {
        thread_id: ThreadId,
        text: String,
        #[serde(default)]
        images: Vec<String>,
        #[serde(default)]
        execution_mode: ExecutionMode,
    },
    TurnInterrupt {
        thread_id: ThreadId,
        turn_id: TurnId,
    },
    TurnInterruptLatest {
        thread_id: ThreadId,
    },
    RuntimeStatusRead,
    RuntimeReadyRefresh,
    WorkspaceSet {
        path: String,
    },
    InteractionApprove {
        thread_id: Option<ThreadId>,
        id: u64,
        decision: String,
    },
    InteractionAnswer {
        thread_id: Option<ThreadId>,
        id: u64,
        answer: Option<String>,
    },
    SettingsRead,
    SettingsUpdate {
        updates: BTreeMap<String, String>,
    },
    RuntimeModelSet {
        model: String,
    },
    /// Rebuild the exact durable Thread after changing the process-wide
    /// permission policy. The Thread identity prevents a queued request from
    /// rebuilding whichever session happens to become active meanwhile.
    RuntimePermissionModeSet {
        thread_id: ThreadId,
        mode: String,
    },
    ModelCatalogRead,
    ModelPresetApply {
        provider_id: String,
        model_id: String,
    },
    CustomProviderList,
    CustomProviderSave {
        id: Option<String>,
        name: String,
        protocol: String,
        base_url: String,
        api_key: Option<String>,
        models: Vec<String>,
    },
    CustomProviderDelete {
        id: String,
    },
    CustomProviderModelsDiscover {
        id: String,
    },
    CustomProviderActivate {
        id: String,
        model: String,
    },
    CustomProviderChatProbe {
        id: String,
        model: String,
    },
    HarnessDiagnosticsRead,
    ExternalPluginList,
    ExternalPluginInstall {
        source: String,
        upgrade: bool,
    },
    ExternalPluginSetEnabled {
        id: String,
        enabled: bool,
    },
    /// List project-memory notes for the caller's workspace snapshot.
    /// Runtime adapters must reject the request if the process workspace has
    /// changed before the read executes.
    MemoryList {
        workspace: String,
    },
    MemoryAdd {
        note: String,
        tags: Vec<String>,
        workspace: String,
    },
    MemoryConsolidate {
        workspace: String,
    },
    /// Start a model-memory merge only if the runtime still owns the caller's
    /// workspace, preventing queued work from mutating a newly selected project.
    MemoryMergeStart {
        workspace: String,
    },
    /// Read the model-memory merge projection for a workspace snapshot.
    /// `generation` is omitted for an initial refresh and supplied by a
    /// poller to avoid observing a replacement job after its own job ended.
    MemoryMergeStatusRead {
        workspace: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
    },
    /// Cancel exactly the merge generation owned by this workspace snapshot.
    MemoryMergeCancel {
        workspace: String,
        generation: u64,
    },
    ForgeRuntimeStatusRead,
    ForgeJobStart {
        /// Runtime adapters must verify this caller snapshot before spawning,
        /// so queued work cannot write into a newly selected project.
        workspace: String,
        rounds: u8,
        repeats: u8,
        timeout_s: u64,
        budget_s: u64,
        teacher: String,
        accept_margin: u8,
    },
    /// Read a workspace snapshot; pollers provide their started generation.
    ForgeJobStatusRead {
        workspace: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
    },
    /// Cancel exactly the Forge generation owned by this workspace snapshot.
    ForgeJobCancel {
        workspace: String,
        generation: u64,
    },
    TurnComplete {
        thread_id: ThreadId,
        turn_id: TurnId,
        status: TurnStatus,
        error: Option<String>,
        #[serde(default)]
        usage: TurnUsage,
    },
    ItemAppend {
        thread_id: ThreadId,
        turn_id: TurnId,
        item: ThreadItem,
    },
    CodexPluginList,
    CodexPluginInstall {
        source: String,
        upgrade: bool,
    },
    CodexPluginSetEnabled {
        name: String,
        enabled: bool,
    },
    CodexPluginUninstall {
        name: String,
    },
    MarketplaceList,
    MarketplacePluginInstall {
        marketplace_path: String,
        plugin_name: String,
        upgrade: bool,
    },
    DshMarketplaceSearch {
        source: String,
        manifest_url: Option<String>,
        query: String,
    },
    DshMarketplacePreview {
        item: Value,
    },
    DshMarketplaceInstall {
        item: Value,
        upgrade: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ResponsePayload {
    Ack,
    Thread(Thread),
    Threads(Vec<ThreadMetadata>),
    ModelContext(Option<StoredModelContext>),
    Goal(Option<GoalView>),
    RuntimeStatus(Value),
    Workspace(String),
    Settings(Value),
    ModelCatalog(Value),
    ModelPreset(Value),
    CustomProviders(Value),
    CustomProvider(Value),
    ProviderChatProbe(Value),
    Models(Vec<String>),
    HarnessDiagnostics(Value),
    ExternalPlugins(Value),
    ExternalPlugin(Value),
    MemoryNotes(Value),
    MemoryMergeOperation(Value),
    ForgeRuntime(Value),
    ForgeJob(Value),
    Count(u64),
    Bool(bool),
    CodexPlugins(Value),
    CodexPlugin(Value),
    Marketplaces(Value),
    DshMarketplace(Value),
    DshMarketplacePreview(Value),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerResponse {
    pub protocol_version: u32,
    pub payload: ResponsePayload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Event {
    ThreadCreated {
        metadata: ThreadMetadata,
    },
    ThreadUpdated {
        metadata: ThreadMetadata,
    },
    TurnStarted {
        status: TurnStatus,
    },
    TurnCompleted {
        status: TurnStatus,
        error: Option<String>,
    },
    ItemAdded {
        item: ThreadItem,
    },
    ModelContextUpdated {
        message_count: usize,
    },
    GoalChanged {
        goal: Option<GoalView>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventEnvelope {
    pub protocol_version: u32,
    pub sequence: u64,
    pub thread_id: ThreadId,
    pub turn_id: Option<TurnId>,
    pub event: Event,
}

impl EventEnvelope {
    pub fn new(sequence: u64, thread_id: ThreadId, turn_id: Option<TurnId>, event: Event) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            sequence,
            thread_id,
            turn_id,
            event,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidId(&'static str),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(name) => write!(formatter, "{name} must not be empty"),
        }
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
