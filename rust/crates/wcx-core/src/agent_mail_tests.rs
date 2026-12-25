use super::*;
use base64::engine::general_purpose::STANDARD as B64;

fn qq_cfg() -> AgentMailConfig {
    AgentMailConfig {
        enabled: true,
        preset: "qq".to_string(),
        imap_host: "imap.qq.com".to_string(),
        imap_port: 993,
        smtp_host: "smtp.qq.com".to_string(),
        smtp_port: 465,
        username: "watchcat-agent@qq.com".to_string(),
        password_env: "WCX_MAIL_PASS".to_string(),
        allowed_senders: vec!["owner@qq.com".to_string()],
        require_spf_dkim: true,
        poll_interval_secs: 30,
        digest_schedule: "workday_morning".to_string(),
        max_attachment_mb: 10,
        allow_third_party_send: false,
    }
}

#[test]
fn parses_qq_chinese_rfc2047_multipart_and_strips_quoted_history() {
    let subject_b64 = B64.encode("请帮我整理本周周报".as_bytes());
    let body_b64 = B64.encode(
        "整理 docs 目录下的进展。\n\n--- 原始邮件 ---\n> 以前的引用内容"
            .as_bytes(),
    );
    let raw = format!(
        "Message-ID: <msg-qq-001@qq.com>\r\n\
From: \"Owner\" <Owner@QQ.com>\r\n\
Subject: =?UTF-8?B?{subject_b64}?=\r\n\
Authentication-Results: mx.qq.com; spf=pass; dkim=pass\r\n\
Content-Type: multipart/mixed; boundary=\"bnd42\"\r\n\
\r\n\
--bnd42\r\n\
Content-Type: text/plain; charset=\"UTF-8\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
{body_b64}\r\n\
--bnd42\r\n\
Content-Type: application/pdf; name=\"report.pdf\"\r\n\
Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--bnd42--\r\n"
    );

    let parsed = parse_raw_inbound_mail(42, raw.as_bytes(), 1_798_017_300_000).unwrap();
    assert_eq!(parsed.uid, 42);
    assert_eq!(parsed.message_id, "msg-qq-001@qq.com");
    assert_eq!(parsed.subject, "请帮我整理本周周报");
    assert_eq!(parsed.text_body, "整理 docs 目录下的进展。");
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "report.pdf");
    assert!(!parsed.auto_submitted);
}

#[test]
fn admission_gate_enforces_whitelist_spf_loop_and_replay_protection() {
    let cfg = qq_cfg();
    let mut state = AgentMailState::default();

    let base = InboundMailMessage {
        uid: 10,
        message_id: "m10@qq.com".to_string(),
        in_reply_to: None,
        references: Vec::new(),
        from: "Owner <owner@qq.com>".to_string(),
        subject: "检查仓库状态".to_string(),
        text_body: "看看 git status".to_string(),
        attachments: Vec::new(),
        auth_results: Some("mx.qq.com; spf=pass".to_string()),
        auto_submitted: false,
        received_at_ms: 1_000,
    };

    // Valid mail is admitted as NewTask.
    match admit_inbound_mail(&cfg, &state, &base) {
        MailAdmissionOutcome::Admitted { sender, command } => {
            assert_eq!(sender, "owner@qq.com");
            assert!(matches!(command, MailCommandKind::NewTask { .. }));
        }
        other => panic!("expected Admitted, got {other:?}"),
    }

    // Stranger is blocked.
    let mut stranger = base.clone();
    stranger.from = "attacker@evil.example".to_string();
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &stranger),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::SenderNotAllowed,
            ..
        }
    ));

    // Spoofed From without spf=pass / dkim=pass is blocked.
    let mut spoofed = base.clone();
    spoofed.auth_results = Some("mx.qq.com; spf=fail".to_string());
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &spoofed),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::AuthFailed,
            ..
        }
    ));

    // Self-sent / auto-submitted mail is dropped.
    let mut self_mail = base.clone();
    self_mail.from = "watchcat-agent@qq.com".to_string();
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &self_mail),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::SelfOrAutoLoop,
            ..
        }
    ));
    let mut auto_mail = base.clone();
    auto_mail.auto_submitted = true;
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &auto_mail),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::SelfOrAutoLoop,
            ..
        }
    ));

    // Replay by Message-ID or UID is blocked.
    state.record_seen_message(&base.message_id);
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &base),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::DuplicateMessage,
            ..
        }
    ));
    state.last_uid = 15;
    let mut old_uid = base;
    old_uid.message_id = "m11@qq.com".to_string();
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &old_uid),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::DuplicateMessage,
            ..
        }
    ));
}

#[test]
fn classifies_draft_decisions_and_thread_replies() {
    let mut state = AgentMailState::default();
    state.bind_draft("out-draft-1@watchcat.local", "draft-123-abcd");
    state.bind_draft_workspace("draft-123-abcd", Path::new("D:/Projects/Alpha"));
    assert_eq!(
        state.workspace_for_draft("draft-123-abcd"),
        Some(PathBuf::from("D:/Projects/Alpha"))
    );
    state.bind_thread("out-thread-1@watchcat.local", "mail-thread-9");

    let approve = InboundMailMessage {
        uid: 20,
        message_id: "r1@qq.com".into(),
        in_reply_to: Some("out-draft-1@watchcat.local".into()),
        references: Vec::new(),
        from: "owner@qq.com".into(),
        subject: "Re: 回复草稿".into(),
        text_body: "同意".into(),
        attachments: Vec::new(),
        auth_results: Some("spf=pass".into()),
        auto_submitted: false,
        received_at_ms: 2_000,
    };
    assert_eq!(
        classify_mail_command(&state, &approve),
        MailCommandKind::DraftDecision {
            draft_id: "draft-123-abcd".into(),
            decision: DraftDecision::Approve,
        }
    );

    let dismiss = InboundMailMessage {
        text_body: "忽略 时机不对".into(),
        ..approve.clone()
    };
    assert_eq!(
        classify_mail_command(&state, &dismiss),
        MailCommandKind::DraftDecision {
            draft_id: "draft-123-abcd".into(),
            decision: DraftDecision::Dismiss {
                reason: Some("时机不对".into())
            },
        }
    );

    let thread_reply = InboundMailMessage {
        in_reply_to: Some("out-thread-1@watchcat.local".into()),
        text_body: "再补充一下测试结果".into(),
        ..approve
    };
    assert_eq!(
        classify_mail_command(&state, &thread_reply),
        MailCommandKind::ReplyToThread {
            thread_id: "mail-thread-9".into(),
            instruction: "再补充一下测试结果".into(),
        }
    );
}

#[test]
fn outbound_guard_blocks_third_party_and_roundtrips_rfc5322() {
    let cfg = qq_cfg();
    let blocked = OutboundMailReport {
        to: "stranger@other.example".into(),
        subject: "Hi".into(),
        body_markdown: "Hello".into(),
        in_reply_to: None,
        references: Vec::new(),
        draft_id_tag: None,
        attachments: Vec::new(),
    };
    assert!(validate_outbound_report(&cfg, &blocked).is_err());

    let allowed = OutboundMailReport {
        to: "owner@qq.com".into(),
        subject: "Q4 汇报草稿".into(),
        body_markdown: "已完成整理，请回复“同意”或“忽略”。".into(),
        in_reply_to: Some("req-1@qq.com".into()),
        references: vec!["req-1@qq.com".into()],
        draft_id_tag: Some("draft-999-cafe".into()),
        attachments: Vec::new(),
    };
    assert_eq!(validate_outbound_report(&cfg, &allowed).unwrap(), "owner@qq.com");

    let wire = format_rfc5322_outbound("watchcat-agent@qq.com", &allowed, "out-9@watchcat.local");
    let parsed = parse_raw_inbound_mail(1, wire.as_bytes(), 3_000).unwrap();
    assert!(parsed.auto_submitted);
    assert_eq!(parsed.subject, "Q4 汇报草稿 [WCX-DRAFT:draft-999-cafe]");
    assert_eq!(parsed.in_reply_to.as_deref(), Some("req-1@qq.com"));
    assert_eq!(parsed.text_body, "已完成整理，请回复“同意”或“忽略”。");
}

#[test]
fn resolve_inbox_draft_from_mail_updates_json_and_blocks_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let inbox = tmp.path().join(".wcx").join("inbox");
    fs::create_dir_all(&inbox).unwrap();
    let draft_id = "draft-100-aabbccdd";
    fs::write(
        inbox.join(format!("{draft_id}.json")),
        serde_json::json!({
            "draftId": draft_id,
            "channel": "email",
            "title": "客户报价回复",
            "body": "您好，报价单已附。",
            "draftHash": "aabbccdd",
            "charLen": 9,
            "createdAtMs": 1_000,
            "status": "pending_review"
        })
        .to_string(),
    )
    .unwrap();

    assert!(resolve_inbox_draft_from_mail(
        tmp.path(),
        "shadow",
        "../secret",
        DraftDecision::Approve
    )
    .is_err());

    let res = resolve_inbox_draft_from_mail(
        tmp.path(),
        "shadow",
        draft_id,
        DraftDecision::Approve,
    )
    .unwrap();
    assert_eq!(res.status, "accepted");
    assert_eq!(res.followup_kind, "accepted");

    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(inbox.join(format!("{draft_id}.json"))).unwrap())
            .unwrap();
    assert_eq!(saved["status"], "accepted");
    assert_eq!(saved["finalBody"], "您好，报价单已附。");
}

#[test]
fn digest_mail_report_deduplicates_within_same_schedule_window() {
    let cfg = qq_cfg();
    let mut state = AgentMailState::default();
    let pending = vec![PendingInboxSummary {
        draft_id: "draft-1-aa".into(),
        channel: "email".into(),
        title: "周报草稿".into(),
        created_at_ms: 1_798_017_300_000,
    }];
    // 2026-12-23 09:15 UTC (Wednesday morning)
    let wed_0915 = 1_798_017_300_000_i64;
    let (digest_key, report) =
        build_digest_mail_report(&cfg, &state, wed_0915, &pending, &[]).unwrap();
    assert_eq!(report.to, "owner@qq.com");
    assert_eq!(report.draft_id_tag.as_deref(), Some("draft-1-aa"));
    state.last_digest_digest = Some(digest_key);
    assert!(build_digest_mail_report(&cfg, &state, wed_0915 + 60_000, &pending, &[]).is_none());
}

#[test]
fn strip_html_tags_preserves_breaks_for_qq_reply_stripping() {
    let html = "收到<br  /><br  /><p>---原始邮件---</p><br  /><p>发件人：direnjie</p>";
    let plain = strip_html_tags(html);
    assert_eq!(strip_quoted_reply(&plain), "收到");
}

#[test]
fn admit_inbound_mail_supports_agently_cli_without_raw_spf_header_while_enforcing_whitelist() {
    let cfg = AgentMailConfig {
        enabled: true,
        preset: "agently_cli".into(),
        username: "direnjie@agent.qq.com".into(),
        allowed_senders: vec!["2537676793@qq.com".into()],
        require_spf_dkim: true,
        ..AgentMailConfig::default()
    };
    let state = AgentMailState::default();

    let allowed = InboundMailMessage {
        uid: 0,
        message_id: "msg_ok_1".into(),
        in_reply_to: None,
        references: Vec::new(),
        from: "2537676793@qq.com".into(),
        subject: "总结今日待办".into(),
        text_body: "帮我整理今天待办".into(),
        attachments: Vec::new(),
        auth_results: None,
        auto_submitted: false,
        received_at_ms: 1_798_169_437_000,
    };
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &allowed),
        MailAdmissionOutcome::Admitted { .. }
    ));

    let stranger = InboundMailMessage {
        message_id: "msg_bad_1".into(),
        from: "stranger@example.com".into(),
        ..allowed.clone()
    };
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &stranger),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::SenderNotAllowed,
            ..
        }
    ));

    let self_loop = InboundMailMessage {
        message_id: "msg_self_1".into(),
        from: "direnjie@agent.qq.com".into(),
        ..allowed.clone()
    };
    assert!(matches!(
        admit_inbound_mail(&cfg, &state, &self_loop),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::SelfOrAutoLoop,
            ..
        }
    ));

    let qq_imap = qq_cfg();
    let no_spf = InboundMailMessage {
        from: "owner@qq.com".into(),
        auth_results: None,
        ..allowed
    };
    assert!(matches!(
        admit_inbound_mail(&qq_imap, &state, &no_spf),
        MailAdmissionOutcome::Rejected {
            reason: MailRejectReason::AuthFailed,
            ..
        }
    ));
}

#[test]
fn quoted_wcx_thread_marker_routes_reply_without_in_reply_to_header() {
    let raw = "Message-ID: <reply-1@qq.com>\r\n\
From: \"Owner\" <owner@qq.com>\r\n\
Subject: Re: 任务进展\r\n\
Authentication-Results: mx.qq.com; spf=pass\r\n\
Content-Type: text/plain; charset=\"UTF-8\"\r\n\
\r\n\
继续补充第二章\r\n\
--- 原始邮件 ---\r\n\
> 已完成第一章\r\n\
> [WCX-THREAD:mail-abc123]\r\n";
    let msg = parse_raw_inbound_mail(11, raw.as_bytes(), 1_798_170_000_000).unwrap();
    assert_eq!(msg.text_body, "继续补充第二章");
    assert!(msg.references.contains(&"wcx-thread:mail-abc123".to_string()));
    assert_eq!(
        classify_mail_command(&AgentMailState::default(), &msg),
        MailCommandKind::ReplyToThread {
            thread_id: "mail-abc123".into(),
            instruction: "继续补充第二章".into(),
        }
    );
}

#[test]
fn quoted_wcx_draft_marker_routes_approval_without_subject_tag() {
    let raw = "Message-ID: <reply-2@qq.com>\r\n\
From: \"Owner\" <owner@qq.com>\r\n\
Subject: Re: 巡检草稿\r\n\
Authentication-Results: mx.qq.com; spf=pass\r\n\
Content-Type: text/plain; charset=\"UTF-8\"\r\n\
\r\n\
同意\r\n\
--- 原始邮件 ---\r\n\
> 请确认 [WCX-DRAFT:drf-99]\r\n";
    let msg = parse_raw_inbound_mail(12, raw.as_bytes(), 1_798_170_000_000).unwrap();
    assert_eq!(msg.text_body, "同意");
    assert!(msg.references.contains(&"wcx-draft:drf-99".to_string()));
    assert_eq!(
        classify_mail_command(&AgentMailState::default(), &msg),
        MailCommandKind::DraftDecision {
            draft_id: "drf-99".into(),
            decision: DraftDecision::Approve,
        }
    );
}

#[test]
fn sanitize_mail_dir_segment_blocks_traversal() {
    let safe = sanitize_mail_dir_segment("../../etc/passwd");
    assert!(!safe.contains('/'));
    assert!(!safe.contains('\\'));
    assert!(!safe.contains(".."));
    assert_eq!(sanitize_mail_dir_segment("..."), "mail");
}

#[test]
fn format_mail_attachments_context_flags_executables_and_large_links() {
    assert_eq!(format_mail_attachments_context(&[]), "");
    let items = vec![
        MailAttachmentRef {
            filename: "report.pdf".into(),
            content_type: "application/pdf".into(),
            size_bytes: 1024,
            attachment_id: Some("att_1".into()),
            download_url: None,
            local_path: Some(PathBuf::from("/ws/.wcx/mail_attachments/m1/report.pdf")),
        },
        MailAttachmentRef {
            filename: "setup.exe".into(),
            content_type: "application/octet-stream".into(),
            size_bytes: 2048,
            attachment_id: Some("att_2".into()),
            download_url: None,
            local_path: Some(PathBuf::from("/ws/.wcx/mail_attachments/m1/setup.exe")),
        },
        MailAttachmentRef {
            filename: "archive.zip".into(),
            content_type: "application/zip".into(),
            size_bytes: 50_000_000,
            attachment_id: None,
            download_url: Some("https://example.invalid/large-file".into()),
            local_path: None,
        },
    ];
    let text = format_mail_attachments_context(&items);
    assert!(text.contains("report.pdf"));
    assert!(text.contains("已暂存:"));
    assert!(text.contains("安全警告：可执行文件"));
    assert!(text.contains("超大附件链接"));
}
