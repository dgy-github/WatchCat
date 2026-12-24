use super::*;
use wcx_protocol::{GoalActivation, GoalPhase, GoalSnapshot};
use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

struct RecordingGoalService {
    current: RefCell<Option<GoalView>>,
    calls: RefCell<Vec<String>>,
}

impl RecordingGoalService {
    fn new(rounds_started: u32) -> Self {
        Self {
            current: RefCell::new(Some(GoalView {
                goal: GoalSnapshot {
                    id: GoalId::new("goal-1").unwrap(),
                    revision: 4,
                    objective: "objective".into(),
                    phase: GoalPhase::Active,
                    blocked_reason: None,
                    max_goal_rounds: 8,
                    rounds_started,
                    wake_policy: Default::default(),
                    max_rounds_per_day: None,
                    rounds_started_today: 0,
                    quota_day_utc: None,
                    last_event_digest: None,
                    created_at: 1,
                    updated_at: 2,
                },
                activation: GoalActivation::Armed,
            })),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn record(&self, name: &str) -> Result<GoalView, String> {
        self.calls.borrow_mut().push(name.into());
        self.current
            .borrow()
            .clone()
            .ok_or_else(|| "missing goal".into())
    }
}

impl GoalToolService for RecordingGoalService {
    fn get(&self) -> Result<Option<GoalView>, String> {
        self.calls.borrow_mut().push("get".into());
        Ok(self.current.borrow().clone())
    }
    fn create(&self, _objective: String, _max: u32) -> Result<GoalView, String> {
        self.record("create")
    }
    fn edit(&self, _goal: GoalRef, _objective: String, _max: u32) -> Result<GoalView, String> {
        self.record("edit")
    }
    fn configure_wake(
        &self,
        _goal: GoalRef,
        wake_policy: GoalWakePolicy,
        max_rounds_per_day: Option<u32>,
    ) -> Result<GoalView, String> {
        if let Some(view) = self.current.borrow_mut().as_mut() {
            view.goal.wake_policy = wake_policy;
            view.goal.max_rounds_per_day = max_rounds_per_day;
            view.goal.revision += 1;
        }
        self.record("configure_wake")
    }
    fn pause(&self, _goal: GoalRef) -> Result<GoalView, String> {
        self.record("pause")
    }
    fn resume(&self, _goal: GoalRef) -> Result<GoalView, String> {
        self.record("resume")
    }
    fn complete(&self, _goal: GoalRef) -> Result<GoalView, String> {
        self.record("complete")
    }
    fn block(&self, _goal: GoalRef, _reason: GoalBlockReason) -> Result<GoalView, String> {
        self.record("block")
    }
}

fn context(
    service: Rc<RecordingGoalService>,
    authority: Option<GoalAuthoritySource>,
) -> ToolContext {
    let workspace = PathBuf::from(".");
    let ctx = ToolContext::new(
        workspace.clone(),
        SandboxPolicy::new(WORKSPACE_WRITE, workspace),
    )
    .with_goal_service(service);
    ctx.active_turn_id.set(Some(7));
    ctx.goal_turn_authority
        .replace(authority.map(|source| GoalTurnAuthority { turn_id: 7, source }));
    ctx
}

fn take_tool(name: &str) -> Box<dyn Tool> {
    goal_tools()
        .into_iter()
        .find(|tool| tool.name() == name)
        .unwrap()
}

#[tokio::test]
async fn missing_or_stale_authority_is_rejected_before_service_access() {
    let service = Rc::new(RecordingGoalService::new(0));
    let ctx = context(service.clone(), None);
    let output = take_tool("get_goal").execute(&ctx, &json!({})).await;
    assert!(output.contains("host-attested"));
    assert!(service.calls.borrow().is_empty());

    ctx.goal_turn_authority.replace(Some(GoalTurnAuthority {
        turn_id: 6,
        source: GoalAuthoritySource::DirectHuman,
    }));
    let output = take_tool("create_goal")
        .execute(&ctx, &json!({"objective":"work"}))
        .await;
    assert!(output.contains("stale turn"));
    assert!(service.calls.borrow().is_empty());
}

#[tokio::test]
async fn goal_round_cannot_use_direct_human_mutations() {
    let service = Rc::new(RecordingGoalService::new(2));
    let ctx = context(
        service.clone(),
        Some(GoalAuthoritySource::GoalRound {
            goal_id: GoalId::new("goal-1").unwrap(),
            revision: 4,
            round: 2,
        }),
    );
    for (action, extras) in [
        ("edit", json!({"objective":"new","max_goal_rounds":8})),
        ("pause", json!({})),
        ("resume", json!({})),
    ] {
        let mut args = json!({"goal_id":"goal-1","revision":4,"action":action});
        args.as_object_mut()
            .unwrap()
            .extend(extras.as_object().unwrap().clone());
        let output = take_tool("update_goal").execute(&ctx, &args).await;
        assert!(output.contains("direct human"), "{output}");
    }
    assert!(service.calls.borrow().is_empty());
}

#[tokio::test]
async fn exact_goal_round_can_complete_but_stale_identity_cannot() {
    let service = Rc::new(RecordingGoalService::new(3));
    let ctx = context(
        service.clone(),
        Some(GoalAuthoritySource::GoalRound {
            goal_id: GoalId::new("goal-1").unwrap(),
            revision: 4,
            round: 3,
        }),
    );
    let output = take_tool("update_goal")
        .execute(
            &ctx,
            &json!({"goal_id":"goal-1","revision":4,"action":"complete"}),
        )
        .await;
    assert!(!output.starts_with("Error:"), "{output}");
    assert_eq!(&*service.calls.borrow(), &["get", "complete"]);

    service.calls.borrow_mut().clear();
    ctx.goal_turn_authority.replace(Some(GoalTurnAuthority {
        turn_id: 7,
        source: GoalAuthoritySource::GoalRound {
            goal_id: GoalId::new("goal-1").unwrap(),
            revision: 3,
            round: 3,
        },
    }));
    let output = take_tool("update_goal")
        .execute(
            &ctx,
            &json!({"goal_id":"goal-1","revision":4,"action":"complete"}),
        )
        .await;
    assert!(output.contains("does not match"));
    assert_eq!(&*service.calls.borrow(), &["get"]);
}

#[tokio::test]
async fn model_reported_block_requires_three_admitted_rounds() {
    let service = Rc::new(RecordingGoalService::new(2));
    let ctx = context(
        service.clone(),
        Some(GoalAuthoritySource::GoalRound {
            goal_id: GoalId::new("goal-1").unwrap(),
            revision: 4,
            round: 2,
        }),
    );
    let args = json!({
        "goal_id":"goal-1", "revision":4, "action":"blocked",
        "blocked_reason":"same external dependency is unavailable"
    });
    let output = take_tool("update_goal").execute(&ctx, &args).await;
    assert!(output.contains("at least 3 consecutive"));
    assert_eq!(&*service.calls.borrow(), &["get"]);
}

#[tokio::test]
async fn stage_draft_persists_inbox_card_and_records_action_receipt() {
    let ws = crate::test_support::unique_temp_dir("wcx_stage_draft");
    let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws));
    let out = StageDraftTool
        .execute(
            &ctx,
            &json!({
                "channel": "email",
                "title": "Re: Q4 Quote Proposal",
                "body": "Hi Alice,\nHere is the updated Q4 quote for review.",
                "target_ref": "thread:abc-123"
            }),
        )
        .await;
    assert!(out.contains("\"status\":\"staged\""), "{out}");
    let receipts = ctx.staged_receipts.borrow();
    assert_eq!(receipts.len(), 1);
    match &receipts[0] {
        crate::outcome::ActionReceipt::DraftStaged {
            channel,
            target_ref,
            char_len,
            ..
        } => {
            assert_eq!(channel, "email");
            assert_eq!(target_ref.as_deref(), Some("thread:abc-123"));
            assert!(*char_len > 20);
        }
        other => panic!("expected DraftStaged receipt, got {other:?}"),
    }
    let inbox_entries: Vec<_> = std::fs::read_dir(ws.join(".wcx").join("inbox"))
        .unwrap()
        .collect();
    assert_eq!(inbox_entries.len(), 1);
}

#[test]
fn unattended_trigger_wake_strips_mutating_shell_and_patch_schemas_and_cjk_search_recalls_draft() {
    let ws = crate::test_support::unique_temp_dir("wcx_trigger_wake_schemas");
    let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws));
    let reg = crate::tools::ToolRegistry::new(ctx.clone());

    // Direct human / default view exposes shell, apply_patch, and stage_draft
    let full_names: Vec<String> = reg
        .schemas_for_query("帮我起草邮件草稿")
        .into_iter()
        .filter_map(|s| {
            s.get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert!(full_names.iter().any(|n| n == "stage_draft"));
    assert!(full_names.iter().any(|n| n == "shell"));
    assert!(full_names.iter().any(|n| n == "apply_patch"));

    // Unattended TriggerWake strips shell & apply_patch while keeping stage_draft & read_file
    ctx.goal_turn_authority.replace(Some(GoalTurnAuthority {
        turn_id: 1,
        source: GoalAuthoritySource::TriggerWake {
            goal_id: GoalId::new("goal-pa").unwrap(),
            revision: 1,
            round: 1,
            event_digest: "mail-001".into(),
        },
    }));
    let wake_names: Vec<String> = reg
        .schemas_for_query("帮我起草邮件草稿")
        .into_iter()
        .filter_map(|s| {
            s.get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert!(wake_names.iter().any(|n| n == "stage_draft"));
    assert!(wake_names.iter().any(|n| n == "read_file"));
    assert!(!wake_names.iter().any(|n| n == "shell"));
    assert!(!wake_names.iter().any(|n| n == "apply_patch"));
}

#[test]
fn trailing_notes_keep_system_and_history_prefix_byte_identical_for_kv_cache() {
    let mut s = crate::session::Session::new("sys");
    s.add_user_text("整理收件箱");
    s.add_assistant(
        "",
        Some(vec![json!({
            "id": "c1",
            "type": "function",
            "function": {"name": "read_file", "arguments": "{}"}
        })]),
        "",
    );
    s.add_tool_result("c1", "read_file", "mail content");

    let policy = crate::session::ContextEditPolicy {
        enabled: false,
        ..Default::default()
    };
    let static_notes = vec!["budget static header".to_string()];
    let iter1 = s.for_model_edited_with_trailing_notes(&static_notes, &[], &policy);
    let iter2 = s.for_model_edited_with_trailing_notes(
        &static_notes,
        &["Tool attempts have failed 4 times in this turn.".to_string()],
        &policy,
    );
    assert_eq!(iter1.messages.len(), iter2.messages.len());
    let prefix_len = iter1.messages.len() - 1;
    assert_eq!(&iter1.messages[..prefix_len], &iter2.messages[..prefix_len]);
    assert!(iter2
        .messages
        .last()
        .unwrap()
        .get("content")
        .and_then(Value::as_str)
        .unwrap()
        .contains("<runtime_reminder>"));
}

#[tokio::test]
async fn create_and_update_goal_configure_schedule_and_event_watch_on_human_turns_only() {
    let service = Rc::new(RecordingGoalService::new(0));
    let human_ctx = context(service.clone(), Some(GoalAuthoritySource::DirectHuman));
    let created_out = take_tool("create_goal")
        .execute(
            &human_ctx,
            &json!({
                "objective": "Morning inbox briefing",
                "max_goal_rounds": 14,
                "wake_mode": "schedule",
                "schedule": "every 30m",
                "max_rounds_per_day": 4
            }),
        )
        .await;
    assert!(created_out.contains("\"cronOrWindow\":\"every 30m\""), "{created_out}");
    assert!(created_out.contains("\"maxRoundsPerDay\":4"), "{created_out}");
    assert_eq!(&*service.calls.borrow(), &["create", "configure_wake"]);

    let wake_ctx = context(
        service.clone(),
        Some(GoalAuthoritySource::TriggerWake {
            goal_id: GoalId::new("goal-1").unwrap(),
            revision: 5,
            round: 1,
            event_digest: "sched-1".into(),
        }),
    );
    let rejected = take_tool("update_goal")
        .execute(
            &wake_ctx,
            &json!({
                "goal_id": "goal-1",
                "revision": 5,
                "action": "configure_wake",
                "wake_mode": "event_watch",
                "event_source": "email"
            }),
        )
        .await;
    assert!(rejected.contains("requires a direct human turn"), "{rejected}");
}
