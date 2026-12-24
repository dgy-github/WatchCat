use super::*;

#[test]
fn event_round_trip_preserves_thread_and_turn_ownership() {
    let event = EventEnvelope::new(
        7,
        ThreadId::new("thread-1").unwrap(),
        Some(TurnId::new("turn-2").unwrap()),
        Event::TurnStarted {
            status: TurnStatus::Running,
        },
    );
    let json = serde_json::to_string(&event).unwrap();
    assert_eq!(serde_json::from_str::<EventEnvelope>(&json).unwrap(), event);
    assert!(json.contains("\"threadId\":\"thread-1\""));
    assert!(json.contains("\"turnId\":\"turn-2\""));
}

#[test]
fn durable_ids_reject_empty_values() {
    assert!(ThreadId::new("  ").is_err());
    assert!(TurnId::new("").is_err());
    assert!(ItemId::new("item").is_ok());
    assert!(GoalId::new("  ").is_err());
}

#[test]
fn legacy_turn_and_submit_default_to_agent_mode() {
    let turn: Turn = serde_json::from_value(serde_json::json!({
        "id": "turn-legacy", "status": "completed", "items": [],
        "startedAt": 1, "completedAt": 2, "error": null, "usage": {}
    }))
    .unwrap();
    assert_eq!(turn.execution_mode, ExecutionMode::Agent);

    let request: ClientRequest = serde_json::from_value(serde_json::json!({
        "method": "turnSubmit",
        "params": { "threadId": "thread-legacy", "text": "hello", "images": [] }
    }))
    .unwrap();
    assert!(matches!(
        request,
        ClientRequest::TurnSubmit {
            execution_mode: ExecutionMode::Agent,
            ..
        }
    ));
}

fn completed_thread(items: Vec<ThreadItem>) -> Thread {
    Thread {
        metadata: ThreadMetadata {
            id: ThreadId::new("thread-1").unwrap(),
            workspace: "workspace".into(),
            title: "title".into(),
            archived: false,
            harness_profile: "full".into(),
            created_at: 1,
            updated_at: 2,
        },
        turns: vec![Turn {
            id: TurnId::new("turn-1").unwrap(),
            status: TurnStatus::Completed,
            execution_mode: ExecutionMode::Agent,
            items,
            started_at: 1,
            completed_at: Some(2),
            error: None,
            usage: TurnUsage::default(),
        }],
    }
}

#[test]
fn visible_projection_keeps_each_request_and_only_the_final_answer() {
    let visible = completed_thread(vec![
        ThreadItem::UserMessage {
            id: ItemId::new("u").unwrap(),
            text: "request".into(),
        },
        ThreadItem::AssistantMessage {
            id: ItemId::new("a1").unwrap(),
            text: "progress".into(),
            model: None,
            confirmed_model: None,
        },
        ThreadItem::GoalMessage {
            id: ItemId::new("goal-message").unwrap(),
            text: "hidden automatic continuation".into(),
            goal_id: GoalId::new("goal").unwrap(),
            revision: 2,
            round: 1,
            event_digest: None,
        },
        ThreadItem::ToolResult {
            id: ItemId::new("r").unwrap(),
            call_id: ItemId::new("c").unwrap(),
            output: "secret".into(),
            success: true,
        },
        ThreadItem::AssistantMessage {
            id: ItemId::new("a2").unwrap(),
            text: "done".into(),
            model: Some("requested-model".into()),
            confirmed_model: Some("confirmed-model".into()),
        },
    ])
    .into_visible();
    assert_eq!(visible.turns[0].items.len(), 2);
    assert!(
        matches!(&visible.turns[0].items[1], ThreadItem::AssistantMessage { text, model: Some(model), confirmed_model: Some(confirmed), .. } if text == "done" && model == "requested-model" && confirmed == "confirmed-model")
    );
}

#[test]
fn visible_projection_preserves_generated_artifacts() {
    let visible = completed_thread(vec![
        ThreadItem::UserMessage {
            id: ItemId::new("u").unwrap(),
            text: "生成图片".into(),
        },
        ThreadItem::Artifact {
            id: ItemId::new("artifact-1").unwrap(),
            kind: "image".into(),
            name: "生成图片 1".into(),
            url: "https://example.com/image.png".into(),
        },
        ThreadItem::AssistantMessage {
            id: ItemId::new("a").unwrap(),
            text: "完成".into(),
            model: None,
            confirmed_model: None,
        },
    ])
    .into_visible();
    assert!(visible.turns[0].items.iter().any(|item| matches!(item, ThreadItem::Artifact { kind, url, .. } if kind == "image" && url == "https://example.com/image.png")));
}

fn assert_round_trip(request: ClientRequest, expected: &[&str]) {
    let json = serde_json::to_string(&request).unwrap();
    for fragment in expected {
        assert!(json.contains(fragment), "{json}");
    }
    assert_eq!(
        serde_json::from_str::<ClientRequest>(&json).unwrap(),
        request
    );
}

#[test]
fn memory_list_request_carries_workspace_snapshot() {
    assert_round_trip(
        ClientRequest::MemoryList {
            workspace: "C:\\workspace".into(),
        },
        &[
            "\"method\":\"memoryList\"",
            "\"workspace\":\"C:\\\\workspace\"",
        ],
    );
}

#[test]
fn goal_thread_and_item_requests_use_frontend_camel_case() {
    assert_round_trip(
        ClientRequest::GoalRoundStart {
            thread_id: ThreadId::new("thread-goal").unwrap(),
            turn_id: TurnId::new("turn-goal").unwrap(),
            goal: GoalRef {
                id: GoalId::new("goal-1").unwrap(),
                revision: 4,
            },
            round: 3,
            prompt: "continue".into(),
            event_digest: None,
        },
        &[
            "\"method\":\"goalRoundStart\"",
            "\"turnId\":\"turn-goal\"",
            "\"round\":3",
        ],
    );
    assert_round_trip(
        ClientRequest::GoalEdit {
            thread_id: ThreadId::new("thread-goal").unwrap(),
            goal: GoalRef {
                id: GoalId::new("goal-1").unwrap(),
                revision: 4,
            },
            objective: "ship safely".into(),
            max_goal_rounds: 12,
        },
        &[
            "\"method\":\"goalEdit\"",
            "\"goal\":{\"id\":\"goal-1\",\"revision\":4}",
            "\"maxGoalRounds\":12",
        ],
    );
    assert_round_trip(
        ClientRequest::ThreadHarnessProfileSet {
            thread_id: ThreadId::new("thread-profile").unwrap(),
            harness_profile: "coding".into(),
        },
        &[
            "\"method\":\"threadHarnessProfileSet\"",
            "\"harnessProfile\":\"coding\"",
        ],
    );
    assert_round_trip(
        ClientRequest::ItemAppend {
            thread_id: ThreadId::new("thread-1").unwrap(),
            turn_id: TurnId::new("turn-1").unwrap(),
            item: ThreadItem::ToolResult {
                id: ItemId::new("result-1").unwrap(),
                call_id: ItemId::new("call-1").unwrap(),
                output: "ok".into(),
                success: true,
            },
        },
        &["\"threadId\"", "\"turnId\"", "\"callId\""],
    );
}

#[test]
fn plugin_and_interaction_requests_use_frontend_camel_case() {
    assert_round_trip(
        ClientRequest::MarketplacePluginInstall {
            marketplace_path: "marketplace.json".into(),
            plugin_name: "demo".into(),
            upgrade: true,
        },
        &[
            "\"method\":\"marketplacePluginInstall\"",
            "\"marketplacePath\"",
            "\"pluginName\"",
        ],
    );
    assert_round_trip(
        ClientRequest::DshMarketplaceSearch {
            source: "dshfind".into(),
            manifest_url: None,
            query: "memory".into(),
        },
        &[
            "\"method\":\"dshMarketplaceSearch\"",
            "\"manifestUrl\":null",
        ],
    );
    assert_round_trip(
        ClientRequest::InteractionAnswer {
            thread_id: Some(ThreadId::new("thread-2").unwrap()),
            id: 9,
            answer: Some("继续".into()),
        },
        &[
            "\"method\":\"interactionAnswer\"",
            "\"threadId\":\"thread-2\"",
        ],
    );
}

#[test]
fn forge_and_settings_requests_use_frontend_camel_case() {
    assert_round_trip(
        ClientRequest::ForgeJobStart {
            workspace: "C:\\workspace".into(),
            rounds: 2,
            repeats: 1,
            timeout_s: 120,
            budget_s: 600,
            teacher: "panel".into(),
            accept_margin: 1,
        },
        &[
            "\"method\":\"forgeJobStart\"",
            "\"workspace\":\"C:\\\\workspace\"",
        ],
    );
    assert_round_trip(
        ClientRequest::MemoryMergeStatusRead {
            workspace: "C:\\workspace".into(),
            generation: None,
        },
        &[
            "\"method\":\"memoryMergeStatusRead\"",
            "\"workspace\":\"C:\\\\workspace\"",
        ],
    );
    assert_round_trip(
        ClientRequest::MemoryMergeCancel {
            workspace: "C:\\workspace".into(),
            generation: 4,
        },
        &["\"method\":\"memoryMergeCancel\"", "\"generation\":4"],
    );
    assert_round_trip(
        ClientRequest::ForgeJobStatusRead {
            workspace: "C:\\workspace".into(),
            generation: Some(5),
        },
        &["\"method\":\"forgeJobStatusRead\"", "\"generation\":5"],
    );
    assert_round_trip(
        ClientRequest::ForgeJobCancel {
            workspace: "C:\\workspace".into(),
            generation: 6,
        },
        &["\"method\":\"forgeJobCancel\"", "\"generation\":6"],
    );
    assert_round_trip(
        ClientRequest::SettingsUpdate {
            updates: BTreeMap::from([("reasoning_effort".into(), "high".into())]),
        },
        &[
            "\"method\":\"settingsUpdate\"",
            "\"reasoning_effort\":\"high\"",
        ],
    );
}

#[test]
fn status_refresh_generation_is_optional_but_legacy_unit_requests_are_rejected() {
    let request: ClientRequest = serde_json::from_value(serde_json::json!({
        "method": "forgeJobStatusRead",
        "params": { "workspace": "C:\\workspace" }
    }))
    .unwrap();
    assert!(matches!(
        request,
        ClientRequest::ForgeJobStatusRead {
            workspace,
            generation: None,
        } if workspace == "C:\\workspace"
    ));
    assert!(serde_json::from_value::<ClientRequest>(serde_json::json!({
        "method": "forgeJobCancel"
    }))
    .is_err());
}

#[test]
fn permission_mode_request_serializes_thread_id_in_camel_case() {
    assert_round_trip(
        ClientRequest::RuntimePermissionModeSet {
            thread_id: ThreadId::new("thread-permissions").unwrap(),
            mode: "accept-edits".into(),
        },
        &[
            "\"method\":\"runtimePermissionModeSet\"",
            "\"threadId\":\"thread-permissions\"",
            "\"mode\":\"accept-edits\"",
        ],
    );
}

#[test]
fn legacy_thread_metadata_defaults_harness_profile_to_full() {
    let metadata: ThreadMetadata = serde_json::from_value(serde_json::json!({
        "id": "legacy-thread",
        "workspace": "workspace",
        "title": "legacy",
        "archived": false,
        "createdAt": 1,
        "updatedAt": 2
    }))
    .unwrap();
    assert_eq!(metadata.harness_profile, "full");
}

#[test]
fn schedule_evaluator_matches_windows_intervals_and_cron_with_dedup_digests() {
    // 2026-12-23 09:15:00 UTC (Wednesday -> weekday_sun0 == 3)
    let wed_0915_utc = 1_798_017_300_000_i64;
    let dt = decompose_utc_millis(wed_0915_utc);
    assert_eq!(dt.year, 2026);
    assert_eq!(dt.month, 12);
    assert_eq!(dt.day, 23);
    assert_eq!(dt.hour, 9);
    assert_eq!(dt.minute, 15);
    assert_eq!(dt.weekday_sun0, 3);

    let morning = evaluate_schedule_trigger("morning", wed_0915_utc).expect("09:15 is morning");
    assert_eq!(morning.event_digest, "schedule:morning:2026-12-23");
    // 10:45 UTC same day produces identical digest so TriggerGate fires at most once
    let morning_later =
        evaluate_schedule_trigger("morning", wed_0915_utc + 90 * 60_000).unwrap();
    assert_eq!(morning.event_digest, morning_later.event_digest);
    // Evening does not match at 09:15 UTC
    assert!(evaluate_schedule_trigger("evening", wed_0915_utc).is_none());

    // Interval bucket rolls every 30m
    let b1 = evaluate_schedule_trigger("every 30m", wed_0915_utc).unwrap();
    let b1_same = evaluate_schedule_trigger("every 30m", wed_0915_utc + 5 * 60_000).unwrap();
    let b2 = evaluate_schedule_trigger("every 30m", wed_0915_utc + 20 * 60_000).unwrap();
    assert_eq!(b1.event_digest, b1_same.event_digest);
    assert_ne!(b1.event_digest, b2.event_digest);

    // 5-field cron: 15 9 * * 1-5 matches Wednesday 09:15 UTC, not 09:16 UTC
    let cron_hit = evaluate_schedule_trigger("15 9 * * 1-5", wed_0915_utc).unwrap();
    assert_eq!(cron_hit.event_digest, "schedule:cron:2026-12-23T09:15");
    assert!(evaluate_schedule_trigger("15 9 * * 1-5", wed_0915_utc + 60_000).is_none());

    assert!(validate_wake_policy(&GoalWakePolicy::Schedule {
        cron_or_window: "every 15m".into()
    })
    .is_ok());
    assert!(validate_wake_policy(&GoalWakePolicy::Schedule {
        cron_or_window: "0m".into()
    })
    .is_err());
    assert!(validate_wake_policy(&GoalWakePolicy::Schedule {
        cron_or_window: "99 25 * * *".into()
    })
    .is_err());

    assert_round_trip(
        ClientRequest::GoalConfigureWake {
            thread_id: ThreadId::new("thread-wake").unwrap(),
            goal: GoalRef {
                id: GoalId::new("goal-1").unwrap(),
                revision: 2,
            },
            wake_policy: GoalWakePolicy::Schedule {
                cron_or_window: "every 30m".into(),
            },
            max_rounds_per_day: Some(6),
        },
        &[
            "\"method\":\"goalConfigureWake\"",
            "\"cronOrWindow\":\"every 30m\"",
            "\"maxRoundsPerDay\":6",
        ],
    );
}
