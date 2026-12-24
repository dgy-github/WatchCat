use super::*;
use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};

#[test]
fn file_watch_captures_cold_baseline_skips_wcx_dir_and_emits_delta_trigger_files() {
    let ws = crate::test_support::unique_temp_dir("wcx_conn_file_watch");
    let docs = ws.join("incoming");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("existing.pdf"), b"v1").unwrap();
    fs::write(docs.join("ignore.tmp"), b"noise").unwrap();

    // Upserting captures the initial baseline without flooding existing files.
    let status = upsert_workspace_connector(
        &ws,
        ConnectorSpec::FileWatch {
            id: "contracts-watch".into(),
            enabled: true,
            source: "file_watch".into(),
            path: "incoming".into(),
            include_filter: Some(".pdf|.md".into()),
            max_depth: 3,
            poll_interval_secs: 10,
        },
        1_000_000,
        &LocalOnlyFeedTransport,
    )
    .unwrap();
    assert!(status.initialized);
    assert_eq!(status.tracked_items, 1);
    assert!(!ws.join(".wcx").join("triggers").exists());

    // Add a matching file, modify existing.pdf, add a non-matching .tmp, and touch .wcx/inbox
    fs::create_dir_all(ws.join(".wcx").join("inbox")).unwrap();
    fs::write(ws.join(".wcx").join("inbox").join("draft-1.json"), b"{}").unwrap();
    fs::write(docs.join("existing.pdf"), b"v2-longer-payload").unwrap();
    fs::write(docs.join("msa_2027.md"), b"# MSA Review").unwrap();
    fs::write(docs.join("scratch.tmp"), b"ignored").unwrap();

    let report =
        poll_workspace_connectors(&ws, 1_020_000, &LocalOnlyFeedTransport, false).unwrap();
    assert_eq!(report.polled_connectors, 1);
    assert_eq!(report.emitted_events.len(), 1);
    let ev = &report.emitted_events[0];
    assert_eq!(ev.source, "file_watch");
    assert!(ev.summary.contains("msa_2027.md"), "{}", ev.summary);
    assert!(ev.summary.contains("existing.pdf"), "{}", ev.summary);
    assert!(!ev.summary.contains("scratch.tmp"), "{}", ev.summary);

    // Poll again with no changes -> 0 duplicate events
    let idle =
        poll_workspace_connectors(&ws, 1_040_000, &LocalOnlyFeedTransport, false).unwrap();
    assert!(idle.emitted_events.is_empty());

    let trigger_files: Vec<_> = fs::read_dir(ws.join(".wcx").join("triggers"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(trigger_files.len(), 1);
}

#[test]
fn mail_poll_parses_folded_rfc5322_eml_json_and_atom_xml_incrementally() {
    let ws = crate::test_support::unique_temp_dir("wcx_conn_mail_poll");
    let maildir_new = ws.join("maildir").join("new");
    fs::create_dir_all(&maildir_new).unwrap();
    fs::write(
        maildir_new.join("001-old.eml"),
        "Message-ID: <old-1@local.mail>\r\nFrom: archive@local.mail\r\nSubject: Old mail\r\n\r\nHistorical body",
    )
    .unwrap();

    upsert_workspace_connector(
        &ws,
        ConnectorSpec::MailPoll {
            id: "vip-inbox".into(),
            enabled: true,
            source: "email".into(),
            mailbox_path: Some("maildir".into()),
            endpoint_url: None,
            auth_env: None,
            poll_interval_secs: 30,
        },
        2_000_000,
        &LocalOnlyFeedTransport,
    )
    .unwrap();

    // Deliver 1 new folded-header .eml + 1 new JSON mail batch
    fs::write(
        maildir_new.join("002-quote.eml"),
        "Message-ID: <q4-quote@local.mail>\r\nFrom: Alice Chen <alice@client.local>\r\nSubject: Urgent: Q4 Enterprise\r\n\tRenewal Quote\r\n\r\nHi team,\r\nCould you send the updated Q4 enterprise renewal terms before Friday?",
    )
    .unwrap();
    fs::write(
        maildir_new.join("003-feed.json"),
        r#"{"messages":[{"id":"msg-201","from":"ceo@client.local","subject":"Board Deck Feedback","snippet":"Please revise slide 4 metrics."}]}"#,
    )
    .unwrap();

    let report =
        poll_workspace_connectors(&ws, 2_060_000, &LocalOnlyFeedTransport, false).unwrap();
    assert_eq!(report.emitted_events.len(), 2);
    assert!(report
        .emitted_events
        .iter()
        .any(|e| e.summary.contains("Urgent: Q4 Enterprise Renewal Quote")
            && e.summary.contains("alice@client.local")));
    assert!(report
        .emitted_events
        .iter()
        .any(|e| e.summary.contains("Board Deck Feedback")
            && e.summary.contains("ceo@client.local")));

    // Next poll sees identical state -> 0 new events
    let repeat =
        poll_workspace_connectors(&ws, 2_120_000, &LocalOnlyFeedTransport, false).unwrap();
    assert!(repeat.emitted_events.is_empty());

    // Direct Atom XML parser check
    let atom_items = parse_atom_or_rss_mail_items(
        "<feed><entry><id>atom-42</id><title>Sprint Review Notes</title><author><email>pm@team.local</email></author><summary>Action items attached.</summary></entry></feed>",
    );
    assert_eq!(atom_items.len(), 1);
    assert_eq!(atom_items[0].uid, "atom-42");
    assert_eq!(atom_items[0].subject, "Sprint Review Notes");
    assert_eq!(atom_items[0].from, "pm@team.local");
}

#[test]
fn calendar_poll_detects_new_rescheduled_and_cancelled_rfc5545_vevents() {
    let ws = crate::test_support::unique_temp_dir("wcx_conn_cal_poll");
    fs::create_dir_all(&ws).unwrap();
    let ics_file = ws.join("schedule.ics");
    fs::write(
        &ics_file,
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:evt-arch-1\r\nSUMMARY:Architecture\r\n  Sync\r\nDTSTART:20261224T090000Z\r\nDTEND:20261224T100000Z\r\nLOCATION:Room 4B\r\nSTATUS:CONFIRMED\r\nSEQUENCE:0\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();

    upsert_workspace_connector(
        &ws,
        ConnectorSpec::CalendarPoll {
            id: "work-cal".into(),
            enabled: true,
            source: "calendar".into(),
            ics_path: Some("schedule.ics".into()),
            ics_url: None,
            auth_env: None,
            poll_interval_secs: 30,
        },
        3_000_000,
        &LocalOnlyFeedTransport,
    )
    .unwrap();

    // Reschedule evt-arch-1 (SEQUENCE:1, new DTSTART) and add evt-customer-2
    fs::write(
        &ics_file,
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:evt-arch-1\r\nSUMMARY:Architecture\r\n  Sync\r\nDTSTART:20261224T140000Z\r\nDTEND:20261224T150000Z\r\nLOCATION:Online\r\nSTATUS:CONFIRMED\r\nSEQUENCE:1\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:evt-customer-2\r\nSUMMARY:Customer Demo\r\nDTSTART:20261225T060000Z\r\nDTEND:20261225T070000Z\r\nSTATUS:CONFIRMED\r\nSEQUENCE:0\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();

    let delta1 =
        poll_workspace_connectors(&ws, 3_060_000, &LocalOnlyFeedTransport, false).unwrap();
    assert_eq!(delta1.emitted_events.len(), 2);
    assert!(delta1
        .emitted_events
        .iter()
        .any(|e| e.summary.contains("updated/rescheduled: Architecture Sync")
            && e.summary.contains("20261224T140000Z")));
    assert!(delta1
        .emitted_events
        .iter()
        .any(|e| e.summary.contains("scheduled: Customer Demo")));

    // Cancel evt-customer-2
    fs::write(
        &ics_file,
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:evt-arch-1\r\nSUMMARY:Architecture\r\n  Sync\r\nDTSTART:20261224T140000Z\r\nDTEND:20261224T150000Z\r\nLOCATION:Online\r\nSTATUS:CONFIRMED\r\nSEQUENCE:1\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:evt-customer-2\r\nSUMMARY:Customer Demo\r\nDTSTART:20261225T060000Z\r\nDTEND:20261225T070000Z\r\nSTATUS:CANCELLED\r\nSEQUENCE:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();

    let delta2 =
        poll_workspace_connectors(&ws, 3_120_000, &LocalOnlyFeedTransport, false).unwrap();
    assert_eq!(delta2.emitted_events.len(), 1);
    assert!(delta2.emitted_events[0]
        .summary
        .contains("cancelled: Customer Demo"));
    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn manage_connectors_tool_blocks_unattended_trigger_wake_and_allows_human_upsert() {
    let ws = crate::test_support::unique_temp_dir("wcx_conn_tool");
    fs::create_dir_all(ws.join("watch_me")).unwrap();
    let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws));

    let out = ManageConnectorsTool
        .execute(
            &ctx,
            &json!({
                "action": "upsert",
                "kind": "file_watch",
                "id": "notes-folder",
                "path": "watch_me",
                "include_filter": ".md"
            }),
        )
        .await;
    assert!(out.contains("\"notes-folder\""), "{out}");

    ctx.goal_turn_authority
        .replace(Some(crate::goal_tools::GoalTurnAuthority {
            turn_id: 1,
            source: GoalAuthoritySource::TriggerWake {
                goal_id: wcx_protocol::GoalId::new("g-1").unwrap(),
                revision: 1,
                round: 1,
                event_digest: "ev-1".into(),
            },
        }));
    let blocked = ManageConnectorsTool
        .execute(&ctx, &json!({ "action": "remove", "id": "notes-folder" }))
        .await;
    assert!(blocked.contains("requires a direct human turn"), "{blocked}");
}
