use crate::tools::{Tool, ToolContext};
use async_trait::async_trait;
use wcx_protocol::{
    validate_wake_policy, GoalBlockReason, GoalId, GoalRef, GoalView, GoalWakePolicy,
};
use serde_json::{json, Value};

const DEFAULT_MAX_GOAL_ROUNDS: u32 = 16;
const BLOCKED_AFTER_CONSECUTIVE_ROUNDS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalAuthoritySource {
    DirectHuman,
    GoalRound {
        goal_id: GoalId,
        revision: u64,
        round: u32,
    },
    /// Unattended background wake driven by `TriggerGate` (schedule or event watch).
    /// Mutating external/shell tool schemas are stripped under this authority.
    TriggerWake {
        goal_id: GoalId,
        revision: u64,
        round: u32,
        event_digest: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalTurnAuthority {
    pub turn_id: u64,
    pub source: GoalAuthoritySource,
}

/// Thread-bound host adapter. Implementations must route mutations through the
/// App Server Goal state machine instead of writing Thread Store directly.
pub trait GoalToolService {
    fn get(&self) -> Result<Option<GoalView>, String>;
    fn create(&self, objective: String, max_goal_rounds: u32) -> Result<GoalView, String>;
    fn edit(
        &self,
        goal: GoalRef,
        objective: String,
        max_goal_rounds: u32,
    ) -> Result<GoalView, String>;
    fn configure_wake(
        &self,
        _goal: GoalRef,
        _wake_policy: GoalWakePolicy,
        _max_rounds_per_day: Option<u32>,
    ) -> Result<GoalView, String> {
        Err("goal wake configuration is unsupported by this host".to_string())
    }
    fn pause(&self, goal: GoalRef) -> Result<GoalView, String>;
    fn resume(&self, goal: GoalRef) -> Result<GoalView, String>;
    fn complete(&self, goal: GoalRef) -> Result<GoalView, String>;
    fn block(&self, goal: GoalRef, reason: GoalBlockReason) -> Result<GoalView, String>;
}

pub fn goal_tools() -> Vec<Box<dyn Tool>> {
    vec![
        Box::new(GetGoalTool),
        Box::new(CreateGoalTool),
        Box::new(UpdateGoalTool),
    ]
}

struct GetGoalTool;
struct CreateGoalTool;
struct UpdateGoalTool;

fn service(ctx: &ToolContext) -> Result<&dyn GoalToolService, String> {
    ctx.goal_service
        .as_deref()
        .ok_or_else(|| "goal service is unavailable".to_string())
}

fn authority(ctx: &ToolContext) -> Result<GoalTurnAuthority, String> {
    let active = ctx
        .active_turn_id
        .get()
        .ok_or_else(|| "goal tools require an active model turn".to_string())?;
    let authority = ctx
        .goal_turn_authority
        .borrow()
        .clone()
        .ok_or_else(|| "goal tools require host-attested turn authority".to_string())?;
    if authority.turn_id != active {
        return Err("goal tool authority belongs to a stale turn".to_string());
    }
    Ok(authority)
}

fn require_direct_human(ctx: &ToolContext) -> Result<(), String> {
    match authority(ctx)?.source {
        GoalAuthoritySource::DirectHuman => Ok(()),
        GoalAuthoritySource::GoalRound { .. } | GoalAuthoritySource::TriggerWake { .. } => {
            Err("this goal operation requires a direct human turn".to_string())
        }
    }
}

fn exact_ref(args: &Value) -> Result<GoalRef, String> {
    let id = args
        .get("goal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "goal_id is required".to_string())?;
    if id.trim() != id || id.is_empty() {
        return Err("goal_id must be non-empty and trimmed".to_string());
    }
    let revision = args
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision > 0)
        .ok_or_else(|| "revision must be a positive integer".to_string())?;
    Ok(GoalRef {
        id: GoalId::new(id).map_err(|error| error.to_string())?,
        revision,
    })
}

fn parse_optional_wake_config(
    args: &Value,
    fallback_policy: Option<&GoalWakePolicy>,
) -> Result<Option<(GoalWakePolicy, Option<u32>)>, String> {
    let has_policy_fields = args
        .get("wake_mode")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
        || args
            .get("schedule")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || args
            .get("event_source")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || args
            .get("event_filter")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
    let has_wake_fields = args.get("wake_mode").is_some()
        || args.get("schedule").is_some()
        || args.get("event_source").is_some()
        || args.get("event_filter").is_some()
        || args.get("max_rounds_per_day").is_some();
    if !has_wake_fields {
        return Ok(None);
    }
    let max_per_day = match args.get("max_rounds_per_day") {
        None | Some(Value::Null) => None,
        Some(raw) => {
            let parsed = raw
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0)
                .ok_or_else(|| "max_rounds_per_day must be a positive integer".to_string())?;
            Some(parsed)
        }
    };
    if !has_policy_fields {
        if let Some(existing) = fallback_policy {
            validate_wake_policy(existing)?;
            return Ok(Some((existing.clone(), max_per_day)));
        }
    }
    let mode = args
        .get("wake_mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if args.get("schedule").and_then(Value::as_str).is_some() {
                "schedule"
            } else if args.get("event_source").and_then(Value::as_str).is_some() {
                "event_watch"
            } else {
                "continuous"
            }
        });
    let policy = match mode {
        "continuous" => GoalWakePolicy::Continuous,
        "schedule" => {
            let spec = args
                .get("schedule")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "schedule is required when wake_mode is schedule".to_string())?;
            GoalWakePolicy::Schedule {
                cron_or_window: spec.to_string(),
            }
        }
        "event_watch" => {
            let source = args
                .get("event_source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "event_source is required when wake_mode is event_watch".to_string()
                })?;
            let filter = args
                .get("event_filter")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            GoalWakePolicy::EventWatch {
                source: source.to_string(),
                filter,
            }
        }
        other => {
            return Err(format!(
                "wake_mode must be continuous, schedule, or event_watch (got '{other}')"
            ));
        }
    };
    validate_wake_policy(&policy)?;
    Ok(Some((policy, max_per_day)))
}

fn render(result: Result<Option<GoalView>, String>) -> String {
    match result {
        Ok(Some(goal)) => serde_json::to_string(&goal)
            .unwrap_or_else(|error| format!("Error: could not serialize goal result: {error}")),
        Ok(None) => "{\"goal\":null}".to_string(),
        Err(error) => format!("Error: {error}"),
    }
}

#[async_trait(?Send)]
impl Tool for GetGoalTool {
    fn name(&self) -> &str {
        "get_goal"
    }
    fn description(&self) -> &str {
        "Read the current persisted same-session goal and its process-local activation."
    }
    fn parameters(&self) -> Value {
        json!({"type":"object","properties":{}})
    }
    fn read_only(&self) -> bool {
        true
    }
    async fn execute(&self, ctx: &ToolContext, _args: &Value) -> String {
        if let Err(error) = authority(ctx) {
            return render(Err(error));
        }
        render(service(ctx).and_then(GoalToolService::get))
    }
}

#[async_trait(?Send)]
impl Tool for CreateGoalTool {
    fn name(&self) -> &str {
        "create_goal"
    }
    fn description(&self) -> &str {
        "Create a persisted same-session goal for a genuinely long-running direct human request. Automatic continuation remains disarmed until explicitly resumed."
    }
    fn parameters(&self) -> Value {
        json!({
            "type":"object",
            "properties":{
                "objective":{"type":"string"},
                "max_goal_rounds":{"type":"integer","minimum":1},
                "wake_mode":{"type":"string","enum":["continuous","schedule","event_watch"]},
                "schedule":{"type":"string","description":"Window (morning/hourly/daily), interval ('every 30m'), or 5-field cron when wake_mode is schedule."},
                "event_source":{"type":"string","description":"Event source name (e.g. email, calendar, file_watch, *) when wake_mode is event_watch."},
                "event_filter":{"type":"string","description":"Optional '|'-separated keywords when wake_mode is event_watch."},
                "max_rounds_per_day":{"type":"integer","minimum":1}
            },
            "required":["objective"]
        })
    }
    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        if let Err(error) = require_direct_human(ctx) {
            return render(Err(error));
        }
        let objective = match args.get("objective").and_then(Value::as_str) {
            Some(value) if !value.trim().is_empty() => value.to_string(),
            _ => return render(Err("objective must not be empty".into())),
        };
        let max = match args.get("max_goal_rounds") {
            None => DEFAULT_MAX_GOAL_ROUNDS,
            Some(value) => match value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value > 0)
            {
                Some(value) => value,
                None => return render(Err("max_goal_rounds must be a positive integer".into())),
            },
        };
        let wake_spec = match parse_optional_wake_config(args, None) {
            Ok(spec) => spec,
            Err(error) => return render(Err(error)),
        };
        render(
            service(ctx)
                .and_then(|goal_service| {
                    let created = goal_service.create(objective, max)?;
                    if let Some((wake_policy, max_per_day)) = wake_spec {
                        goal_service.configure_wake(
                            GoalRef {
                                id: created.goal.id,
                                revision: created.goal.revision,
                            },
                            wake_policy,
                            max_per_day,
                        )
                    } else {
                        Ok(created)
                    }
                })
                .map(Some),
        )
    }
}

#[async_trait(?Send)]
impl Tool for UpdateGoalTool {
    fn name(&self) -> &str {
        "update_goal"
    }
    fn description(&self) -> &str {
        "Update the exact current goal revision. edit/pause/resume require a direct human turn; complete/blocked also accept the exact admitted goal round."
    }
    fn parameters(&self) -> Value {
        json!({
            "type":"object",
            "properties":{
                "goal_id":{"type":"string"},
                "revision":{"type":"integer","minimum":1},
                "action":{"type":"string","enum":["edit","configure_wake","pause","resume","complete","blocked"]},
                "objective":{"type":"string"},
                "max_goal_rounds":{"type":"integer","minimum":1},
                "wake_mode":{"type":"string","enum":["continuous","schedule","event_watch"]},
                "schedule":{"type":"string"},
                "event_source":{"type":"string"},
                "event_filter":{"type":"string"},
                "max_rounds_per_day":{"type":"integer","minimum":1},
                "blocked_reason":{"type":"string"}
            },
            "required":["goal_id","revision","action"]
        })
    }
    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        render(update(ctx, args).map(Some))
    }
}

fn update(ctx: &ToolContext, args: &Value) -> Result<GoalView, String> {
    let goal_ref = exact_ref(args)?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "action is required".to_string())?;
    let goal_service = service(ctx)?;
    if matches!(action, "edit" | "configure_wake" | "pause" | "resume") {
        require_direct_human(ctx)?;
    } else if matches!(action, "complete" | "blocked") {
        match authority(ctx)?.source {
            GoalAuthoritySource::DirectHuman => {}
            GoalAuthoritySource::GoalRound {
                goal_id,
                revision,
                round,
            }
            | GoalAuthoritySource::TriggerWake {
                goal_id,
                revision,
                round,
                ..
            } => {
                let current = goal_service
                    .get()?
                    .ok_or_else(|| "current goal was not found".to_string())?;
                if goal_id != current.goal.id
                    || revision != current.goal.revision
                    || round != current.goal.rounds_started
                    || goal_ref.id != goal_id
                    || goal_ref.revision != revision
                {
                    return Err(
                        "goal round authority does not match the exact live goal revision".into(),
                    );
                }
                if action == "blocked" && round < BLOCKED_AFTER_CONSECUTIVE_ROUNDS {
                    return Err(format!("blocked requires at least {BLOCKED_AFTER_CONSECUTIVE_ROUNDS} consecutive goal rounds; current round is {round}"));
                }
            }
        }
    } else {
        return Err(
            "action must be edit, configure_wake, pause, resume, complete, or blocked".into(),
        );
    }

    match action {
        "edit" => {
            let objective = args
                .get("objective")
                .and_then(Value::as_str)
                .ok_or_else(|| "objective is required with action edit".to_string())?;
            let max = args
                .get("max_goal_rounds")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| "max_goal_rounds is required with action edit".to_string())?;
            let current_policy = goal_service.get()?.map(|view| view.goal.wake_policy);
            let wake_spec = parse_optional_wake_config(args, current_policy.as_ref())?;
            let edited = goal_service.edit(goal_ref, objective.to_string(), max)?;
            if let Some((wake_policy, max_per_day)) = wake_spec {
                goal_service.configure_wake(
                    GoalRef {
                        id: edited.goal.id,
                        revision: edited.goal.revision,
                    },
                    wake_policy,
                    max_per_day,
                )
            } else {
                Ok(edited)
            }
        }
        "configure_wake" => {
            let current_policy = goal_service.get()?.map(|view| view.goal.wake_policy);
            let Some((wake_policy, max_per_day)) =
                parse_optional_wake_config(args, current_policy.as_ref())?
            else {
                return Err(
                    "wake_mode or max_rounds_per_day is required with action configure_wake"
                        .into(),
                );
            };
            goal_service.configure_wake(goal_ref, wake_policy, max_per_day)
        }
        "pause" => goal_service.pause(goal_ref),
        "resume" => goal_service.resume(goal_ref),
        "complete" => goal_service.complete(goal_ref),
        "blocked" => {
            let message = args
                .get("blocked_reason")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| "blocked_reason is required with action blocked".to_string())?;
            goal_service.block(
                goal_ref,
                GoalBlockReason {
                    code: "model-reported".into(),
                    message: message.trim().into(),
                },
            )
        }
        _ => unreachable!(),
    }
}

/// `stage_draft` — safely stage a Personal Agent draft or actionable card into
/// `.wcx/inbox/` for L1 one-click human confirmation and `ActionReceipt` tracking.
pub struct StageDraftTool;

#[async_trait(?Send)]
impl Tool for StageDraftTool {
    fn name(&self) -> &str {
        "stage_draft"
    }
    fn description(&self) -> &str {
        "Stage a Personal Agent draft (email, message reply, calendar proposal, or note) into the local .wcx/inbox review queue without sending it externally, and record an ActionReceipt for soft-oracle tracking."
    }
    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "channel": {
                    "type": "string",
                    "enum": ["email", "message", "calendar", "document", "note"],
                    "description": "Target channel or artifact category."
                },
                "title": {
                    "type": "string",
                    "description": "Concise subject or card headline shown in the WatchCat inbox."
                },
                "body": {
                    "type": "string",
                    "description": "Complete ready-to-review draft content."
                },
                "target_ref": {
                    "type": "string",
                    "description": "Optional external recipient, thread ID, or calendar event reference."
                }
            },
            "required": ["channel", "title", "body"]
        })
    }
    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        let Some(channel) = args
            .get("channel")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return "Error: 'channel' is required.".into();
        };
        if !matches!(channel, "email" | "message" | "calendar" | "document" | "note") {
            return "Error: 'channel' must be email, message, calendar, document, or note.".into();
        }
        let Some(title) = args
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return "Error: 'title' must not be empty.".into();
        };
        let Some(body) = args
            .get("body")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return "Error: 'body' must not be empty.".into();
        };
        let target_ref = args
            .get("target_ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let now = crate::outcome::now_millis();
        let draft_hash = crate::outcome::hash_text(body);
        let short_hash = &draft_hash[..draft_hash.len().min(8)];
        let draft_id = format!("draft-{now}-{short_hash}");
        let char_len = body.chars().count();

        let inbox_dir = ctx.workspace.join(".wcx").join("inbox");
        if let Err(err) = std::fs::create_dir_all(&inbox_dir) {
            return format!("Error: could not create .wcx/inbox directory: {err}");
        }
        let draft_path = inbox_dir.join(format!("{draft_id}.json"));
        let payload = json!({
            "draftId": draft_id,
            "channel": channel,
            "title": title,
            "targetRef": target_ref,
            "body": body,
            "draftHash": draft_hash,
            "charLen": char_len,
            "createdAtMs": now,
            "status": "pending_review",
        });
        let serialized = match serde_json::to_string_pretty(&payload) {
            Ok(s) => s,
            Err(err) => return format!("Error: failed to serialize draft card: {err}"),
        };
        if let Err(err) = std::fs::write(&draft_path, serialized) {
            return format!("Error: failed to write staged draft file: {err}");
        }

        ctx.staged_receipts
            .borrow_mut()
            .push(crate::outcome::ActionReceipt::DraftStaged {
                draft_id: draft_id.clone(),
                channel: channel.to_string(),
                target_ref,
                draft_hash: draft_hash.clone(),
                char_len,
            });

        json!({
            "status": "staged",
            "draftId": draft_id,
            "channel": channel,
            "draftHash": draft_hash,
            "inboxPath": draft_path.to_string_lossy(),
        })
        .to_string()
    }
}

#[cfg(test)]
#[path = "goal_tools_tests.rs"]
mod tests;
