use super::*;
use wcx_protocol::{GoalActivation, GoalPhase, GoalRef, TurnStatus};

fn expect_goal(outcome: DispatchOutcome) -> wcx_protocol::GoalView {
    let ResponsePayload::Goal(Some(goal)) = outcome.response.payload else {
        panic!("expected goal");
    };
    goal
}

fn armed_goal(
    server: &AppServer<JsonThreadStore>,
    thread_id: &ThreadId,
    max_goal_rounds: u32,
) -> wcx_protocol::GoalView {
    server
        .dispatch(ClientRequest::ThreadCreate {
            thread_id: Some(thread_id.clone()),
            workspace: "workspace".into(),
            title: "goal".into(),
            harness_profile: "full".into(),
        })
        .unwrap();
    let created = server
        .dispatch(ClientRequest::GoalCreate {
            thread_id: thread_id.clone(),
            objective: "finish the complete migration".into(),
            max_goal_rounds,
        })
        .unwrap();
    let ResponsePayload::Goal(Some(created)) = created.response.payload else {
        panic!("expected goal");
    };
    let resumed = server
        .dispatch(ClientRequest::GoalResume {
            thread_id: thread_id.clone(),
            goal: GoalRef {
                id: created.goal.id,
                revision: created.goal.revision,
            },
        })
        .unwrap();
    let ResponsePayload::Goal(Some(resumed)) = resumed.response.payload else {
        panic!("expected resumed goal");
    };
    resumed
}

fn read_goal(server: &AppServer<JsonThreadStore>, thread_id: &ThreadId) -> wcx_protocol::GoalView {
    let outcome = server
        .dispatch(ClientRequest::GoalRead {
            thread_id: thread_id.clone(),
        })
        .unwrap();
    let ResponsePayload::Goal(Some(goal)) = outcome.response.payload else {
        panic!("expected goal");
    };
    goal
}

#[test]
fn checkpoint_failure_disarms_without_admitting_a_round() {
    let server = server();
    let thread_id = ThreadId::new("checkpoint-failure").unwrap();
    armed_goal(&server, &thread_id, 3);
    let result = GoalRoundDriver::new(&server).reserve_next(
        &thread_id,
        TurnId::new("round").unwrap(),
        || Err("disk unavailable".into()),
    );
    assert!(matches!(result, Err(AppServerError::Runtime(_))));
    assert_eq!(
        read_goal(&server, &thread_id).activation,
        GoalActivation::Disarmed
    );
    let thread = server
        .dispatch(ClientRequest::ThreadRead {
            thread_id: thread_id.clone(),
        })
        .unwrap();
    let ResponsePayload::Thread(thread) = thread.response.payload else {
        panic!("expected thread");
    };
    assert!(thread.turns.is_empty());
    assert_eq!(read_goal(&server, &thread_id).goal.rounds_started, 0);
}

#[test]
fn goal_change_during_checkpoint_prevents_stale_reservation() {
    let server = server();
    let thread_id = ThreadId::new("checkpoint-race").unwrap();
    let goal = armed_goal(&server, &thread_id, 3);
    let outcome = GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, TurnId::new("round").unwrap(), || {
            server
                .dispatch(ClientRequest::GoalPause {
                    thread_id: thread_id.clone(),
                    goal: GoalRef {
                        id: goal.goal.id.clone(),
                        revision: goal.goal.revision,
                    },
                })
                .map(|_| ())
                .map_err(|error| error.to_string())
        })
        .unwrap();
    assert_eq!(outcome, GoalRoundDriveOutcome::Idle);
    assert_eq!(read_goal(&server, &thread_id).goal.phase, GoalPhase::Paused);
}

#[test]
fn ordinary_turn_claimed_during_checkpoint_wins_over_goal_round() {
    let server = server();
    let thread_id = ThreadId::new("ordinary-wins").unwrap();
    armed_goal(&server, &thread_id, 3);
    let outcome = GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, TurnId::new("goal-round").unwrap(), || {
            server
                .dispatch(ClientRequest::TurnStart {
                    thread_id: thread_id.clone(),
                    turn_id: TurnId::new("human-turn").unwrap(),
                    execution_mode: wcx_protocol::ExecutionMode::Agent,
                })
                .map(|_| ())
                .map_err(|error| error.to_string())
        })
        .unwrap();
    assert_eq!(outcome, GoalRoundDriveOutcome::CompetingTurn);
    assert_eq!(read_goal(&server, &thread_id).goal.rounds_started, 0);
}

#[test]
fn cancelled_reserved_round_pauses_and_disarms_goal() {
    let server = server();
    let thread_id = ThreadId::new("cancel-reserved").unwrap();
    let initial = armed_goal(&server, &thread_id, 3);
    let turn_id = TurnId::new("goal-round").unwrap();
    let reserved = GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, turn_id.clone(), || Ok(()))
        .unwrap();
    assert!(matches!(reserved, GoalRoundDriveOutcome::Reserved { .. }));
    GoalRoundDriver::new(&server)
        .cancel_reserved(
            &thread_id,
            turn_id,
            GoalRef {
                id: initial.goal.id,
                revision: initial.goal.revision,
            },
        )
        .unwrap();
    let goal = read_goal(&server, &thread_id);
    assert_eq!(goal.goal.phase, GoalPhase::Paused);
    assert_eq!(goal.activation, GoalActivation::Disarmed);
}

#[test]
fn exhausted_round_limit_blocks_without_reserving_another_turn() {
    let server = server();
    let thread_id = ThreadId::new("round-limit").unwrap();
    armed_goal(&server, &thread_id, 1);
    let first_turn = TurnId::new("round-1").unwrap();
    GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, first_turn.clone(), || Ok(()))
        .unwrap();
    server
        .dispatch(ClientRequest::TurnComplete {
            thread_id: thread_id.clone(),
            turn_id: first_turn,
            status: TurnStatus::Completed,
            error: None,
            usage: Default::default(),
        })
        .unwrap();
    let outcome = GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, TurnId::new("round-2").unwrap(), || Ok(()))
        .unwrap();
    let GoalRoundDriveOutcome::Blocked(goal) = outcome else {
        panic!("expected blocked round limit");
    };
    assert_eq!(goal.goal.phase, GoalPhase::Blocked);
    assert_eq!(goal.goal.blocked_reason.unwrap().code, "round-limit");
    assert_eq!(goal.activation, GoalActivation::Disarmed);
}

#[test]
fn queue_failure_finishes_turn_and_blocks_goal_without_raw_error() {
    let server = server();
    let thread_id = ThreadId::new("queue-failure").unwrap();
    let initial = armed_goal(&server, &thread_id, 3);
    let turn_id = TurnId::new("reserved").unwrap();
    GoalRoundDriver::new(&server)
        .reserve_next(&thread_id, turn_id.clone(), || Ok(()))
        .unwrap();
    GoalRoundDriver::new(&server)
        .fail_reserved(
            &thread_id,
            turn_id,
            GoalRef {
                id: initial.goal.id,
                revision: initial.goal.revision,
            },
            "queue-failed",
            "The local worker queue rejected the reserved round.",
        )
        .unwrap();
    let goal = read_goal(&server, &thread_id);
    assert_eq!(goal.goal.phase, GoalPhase::Blocked);
    assert_eq!(goal.goal.blocked_reason.unwrap().code, "queue-failed");
    let thread = server
        .dispatch(ClientRequest::ThreadRead { thread_id })
        .unwrap();
    let ResponsePayload::Thread(thread) = thread.response.payload else {
        panic!("expected thread");
    };
    assert_eq!(thread.turns[0].status, TurnStatus::Failed);
    assert_eq!(
        thread.turns[0].error.as_deref(),
        Some("automatic goal round could not start")
    );
}

#[test]
fn reserve_triggered_deduplicates_event_digest_and_tracks_daily_counter() {
    let server = server();
    let thread_id = ThreadId::new("trigger-dedup").unwrap();
    armed_goal(&server, &thread_id, 5);
    let event = wcx_protocol::TriggerEvent {
        source: "inbox".into(),
        event_digest: "mail-sha256-001".into(),
        summary: "Client requested Q4 quote draft".into(),
        day_utc: "2026-12-23".into(),
    };
    let first = GoalRoundDriver::new(&server)
        .reserve_triggered(&thread_id, TurnId::new("trig-1").unwrap(), &event, || {
            Ok(())
        })
        .unwrap();
    let TriggeredGoalDriveOutcome::Drive(GoalRoundDriveOutcome::Reserved {
        turn_id,
        goal,
        prompt,
    }) = first
    else {
        panic!("expected reserved triggered round");
    };
    assert_eq!(goal.goal.rounds_started, 1);
    assert_eq!(goal.goal.rounds_started_today, 1);
    assert_eq!(
        goal.goal.last_event_digest.as_deref(),
        Some("mail-sha256-001")
    );
    assert!(prompt.contains("stage_draft"));

    server
        .dispatch(ClientRequest::TurnComplete {
            thread_id: thread_id.clone(),
            turn_id,
            status: TurnStatus::Completed,
            error: None,
            usage: Default::default(),
        })
        .unwrap();

    let duplicate = GoalRoundDriver::new(&server)
        .reserve_triggered(&thread_id, TurnId::new("trig-dup").unwrap(), &event, || {
            Ok(())
        })
        .unwrap();
    assert_eq!(
        duplicate,
        TriggeredGoalDriveOutcome::Suppressed(wcx_protocol::TriggerGateVerdict::DuplicateDigest)
    );
    assert_eq!(read_goal(&server, &thread_id).goal.rounds_started, 1);
}

#[test]
fn schedule_and_event_watch_scheduler_loops_enforce_dedup_quota_and_fifo_trigger_dropbox() {
    let ws = std::env::temp_dir().join(format!(
        "wcx-scheduler-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let triggers_dir = ws.join(".wcx").join("triggers");
    std::fs::create_dir_all(&triggers_dir).unwrap();

    // At 2026-12-23 09:15 UTC (morning), align server clock so quota_day_utc matches "2026-12-23"
    let wed_0915_utc = 1_798_017_300_000_i64;
    let store_path = std::env::temp_dir().join(format!(
        "wcx-app-server-sched-{}-{}.json",
        std::process::id(),
        TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&store_path);
    let server = AppServer::new(
        Arc::new(JsonThreadStore::open(store_path).unwrap()),
        move || wed_0915_utc,
    );
    let sched_tid = ThreadId::new("thread-sched-morning").unwrap();
    let watch_tid = ThreadId::new("thread-watch-mail").unwrap();

    for tid in [&sched_tid, &watch_tid] {
        server
            .dispatch(ClientRequest::ThreadCreate {
                thread_id: Some(tid.clone()),
                workspace: ws.to_string_lossy().to_string(),
                title: tid.to_string(),
                harness_profile: "full".into(),
            })
            .unwrap();
    }

    // 1) Configure a Schedule goal ("morning", max_rounds_per_day = 1) and arm it
    let created_sched = expect_goal(
        server
            .dispatch(ClientRequest::GoalCreate {
                thread_id: sched_tid.clone(),
                objective: "Prepare morning inbox digest".into(),
                max_goal_rounds: 10,
            })
            .unwrap(),
    );
    let configured_sched = expect_goal(
        server
            .dispatch(ClientRequest::GoalConfigureWake {
                thread_id: sched_tid.clone(),
                goal: GoalRef {
                    id: created_sched.goal.id,
                    revision: created_sched.goal.revision,
                },
                wake_policy: wcx_protocol::GoalWakePolicy::Schedule {
                    cron_or_window: "morning".into(),
                },
                max_rounds_per_day: Some(1),
            })
            .unwrap(),
    );
    assert_eq!(
        configured_sched.activation,
        wcx_protocol::GoalActivation::Disarmed
    );
    server
        .dispatch(ClientRequest::GoalResume {
            thread_id: sched_tid.clone(),
            goal: GoalRef {
                id: configured_sched.goal.id.clone(),
                revision: configured_sched.goal.revision,
            },
        })
        .unwrap();

    // 2) Configure an EventWatch goal ("email", filter = "urgent|quote") and arm it
    let created_watch = expect_goal(
        server
            .dispatch(ClientRequest::GoalCreate {
                thread_id: watch_tid.clone(),
                objective: "Draft reply for urgent quote emails".into(),
                max_goal_rounds: 10,
            })
            .unwrap(),
    );
    let configured_watch = expect_goal(
        server
            .dispatch(ClientRequest::GoalConfigureWake {
                thread_id: watch_tid.clone(),
                goal: GoalRef {
                    id: created_watch.goal.id,
                    revision: created_watch.goal.revision,
                },
                wake_policy: wcx_protocol::GoalWakePolicy::EventWatch {
                    source: "email".into(),
                    filter: Some("urgent|quote".into()),
                },
                max_rounds_per_day: Some(2),
            })
            .unwrap(),
    );
    server
        .dispatch(ClientRequest::GoalResume {
            thread_id: watch_tid.clone(),
            goal: GoalRef {
                id: configured_watch.goal.id.clone(),
                revision: configured_watch.goal.revision,
            },
        })
        .unwrap();

    // At 2026-12-23 09:15 UTC (morning), schedule goal wakes once
    let due = crate::plan_due_background_wakes(&server, wed_0915_utc, |_| false).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].thread_id, sched_tid);

    // Reserve & complete the scheduled round
    let reserved = GoalRoundDriver::new(&server)
        .reserve_triggered(
            &due[0].thread_id,
            TurnId::new("sched-turn-1").unwrap(),
            &due[0].event,
            || Ok(()),
        )
        .unwrap();
    let TriggeredGoalDriveOutcome::Drive(GoalRoundDriveOutcome::Reserved { turn_id, .. }) =
        reserved
    else {
        panic!("expected reserved schedule round");
    };
    server
        .dispatch(ClientRequest::TurnComplete {
            thread_id: sched_tid.clone(),
            turn_id,
            status: TurnStatus::Completed,
            error: None,
            usage: Default::default(),
        })
        .unwrap();

    // Next daemon tick 5 minutes later in same morning window is suppressed (0 due wakes)
    let due_again =
        crate::plan_due_background_wakes(&server, wed_0915_utc + 5 * 60_000, |_| false).unwrap();
    assert!(due_again.is_empty());

    // Drop two JSON trigger files into .wcx/triggers/ (first non-matching newsletter, second matching quote)
    std::fs::write(
        triggers_dir.join("01-newsletter.json"),
        r#"{"source":"email","summary":"Weekly promo newsletter"}"#,
    )
    .unwrap();
    std::fs::write(
        triggers_dir.join("02-quote.json"),
        r#"{"source":"email","summary":"Urgent client Q4 quote request","eventDigest":"mail-q4-1"}"#,
    )
    .unwrap();

    // While watch_tid is busy, dropbox files remain untouched on disk
    let while_busy =
        crate::plan_due_background_wakes(&server, wed_0915_utc + 6 * 60_000, |tid| {
            tid == &watch_tid
        })
        .unwrap();
    assert!(while_busy.is_empty());
    assert!(triggers_dir.join("01-newsletter.json").exists());

    // Tick 1 when idle pops 01-newsletter.json and filters it out at zero LLM cost
    let tick_newsletter =
        crate::plan_due_background_wakes(&server, wed_0915_utc + 7 * 60_000, |_| false).unwrap();
    assert!(tick_newsletter.is_empty());
    assert!(!triggers_dir.join("01-newsletter.json").exists());
    assert!(triggers_dir.join("02-quote.json").exists());

    // Tick 2 pops 02-quote.json and admits watch_tid!
    let tick_quote =
        crate::plan_due_background_wakes(&server, wed_0915_utc + 8 * 60_000, |_| false).unwrap();
    assert_eq!(tick_quote.len(), 1);
    assert_eq!(tick_quote[0].thread_id, watch_tid);
    assert_eq!(tick_quote[0].event.event_digest, "mail-q4-1");
    assert!(!triggers_dir.join("02-quote.json").exists());

    let _ = std::fs::remove_dir_all(ws);
}
