use super::*;

#[test]
fn quiet_hours_handles_midnight_wrap_and_daytime_windows() {
    // 2026-12-23 09:15 UTC
    let morning_ms = 1_798_017_300_000_i64;
    // 2026-12-23 23:15 UTC
    let night_ms = morning_ms + 14 * 3_600_000;
    // 2026-12-24 03:15 UTC
    let early_ms = night_ms + 4 * 3_600_000;

    let wrap = QuietHours {
        start_hour_utc: 22,
        end_hour_utc: 7,
    };
    assert!(!wrap.is_quiet_at(morning_ms));
    assert!(wrap.is_quiet_at(night_ms));
    assert!(wrap.is_quiet_at(early_ms));

    let day = QuietHours {
        start_hour_utc: 8,
        end_hour_utc: 12,
    };
    assert!(day.is_quiet_at(morning_ms));
    assert!(!day.is_quiet_at(night_ms));
}

#[test]
fn profile_persists_resolves_aliases_and_rejects_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let mut profile = PersonalProfile {
        display_name: "Renjie".into(),
        role_summary: "Rust PA engineer".into(),
        preferred_language: "zh-CN".into(),
        reply_tone: "简洁直接，结论先行".into(),
        workspace_aliases: BTreeMap::from([("主项目".into(), PathBuf::from("D:/WatchCat"))]),
        quiet_hours: Some(QuietHours {
            start_hour_utc: 15,
            end_hour_utc: 23,
        }),
        hard_boundaries: vec!["严禁未经确认删除生产文件".into()],
        pa_category_lexicon: BTreeMap::new(),
    };
    save_personal_profile(tmp.path(), &profile).unwrap();
    let loaded = load_personal_profile(tmp.path());
    assert_eq!(loaded, profile);
    assert_eq!(
        loaded.resolve_workspace_alias("主项目"),
        Some(PathBuf::from("D:/WatchCat"))
    );
    let block = loaded.render_static_prompt_block();
    assert!(block.contains("Personal Profile"));
    assert!(block.contains("严禁未经确认删除生产文件"));

    // Secret guard blocks real credentials without false-positiving on bare policy terms.
    profile.hard_boundaries.push("不要输出 password= 到日志".into());
    save_personal_profile(tmp.path(), &profile).unwrap();
    profile.role_summary = "my token is sk-1234567890abcdef1234".into();
    assert!(save_personal_profile(tmp.path(), &profile).is_err());
    profile.role_summary = "password=mysecret123".into();
    assert!(save_personal_profile(tmp.path(), &profile).is_err());
}

#[test]
fn global_memory_enforces_explicit_priority_decay_and_three_hit_promotion() {
    let tmp = tempfile::tempdir().unwrap();
    let store = GlobalMemoryStore::open(global_memory_db_path(tmp.path())).unwrap();
    let t0 = 1_798_000_000_000_i64;

    // 1. Explicit semantic fact cannot be overwritten by VerifiedFeedback.
    assert!(store
        .upsert_semantic("reply_tone", "bullet points", ProfileSource::ExplicitInstruction, t0)
        .unwrap());
    assert!(!store
        .upsert_semantic("reply_tone", "long essays", ProfileSource::VerifiedFeedback, t0 + 1000)
        .unwrap());

    // 2. Procedural habit stays Candidate for hits 1 & 2, promotes to Active on hit 3.
    let h1 = store
        .observe_procedural_habit("mail_draft_review", "客户报价附带交付周期", true, t0)
        .unwrap();
    assert_eq!(h1.status, HabitStatus::Candidate);
    let h2 = store
        .observe_procedural_habit("mail_draft_review", "客户报价附带交付周期", true, t0 + 1_000)
        .unwrap();
    assert_eq!(h2.status, HabitStatus::Candidate);

    // Before hit 3, candidate MUST NOT appear in recall.
    let recall_before = store.recall_for_prompt("客户报价邮件", t0 + 2_000, 3, 3);
    assert!(!recall_before.text.contains("客户报价附带交付周期"));

    let h3 = store
        .observe_procedural_habit("mail_draft_review", "客户报价附带交付周期", true, t0 + 3_000)
        .unwrap();
    assert_eq!(h3.status, HabitStatus::Active);
    assert_eq!(h3.confirmed_occurrences, 3);

    // 3. Episodic decay favors recent matching event over 60-day-old duplicate.
    store
        .record_episodic("整理旧周报草稿", 7, t0 - 60 * 86_400_000)
        .unwrap();
    store.record_episodic("整理本周周报草稿", 7, t0).unwrap();

    let recall_after = store.recall_for_prompt("客户报价 周报", t0 + 4_000, 1, 3);
    assert!(recall_after.text.contains("bullet points"));
    assert!(recall_after.text.contains("客户报价附带交付周期"));
    assert!(recall_after.text.contains("整理本周周报草稿"));
    assert!(!recall_after.text.contains("整理旧周报草稿"));

    // 4. Revoked habit never recalls again.
    assert!(store.revoke_entry(&h3.entry_key, t0 + 5_000).unwrap());
    let recall_revoked = store.recall_for_prompt("客户报价邮件", t0 + 6_000, 3, 3);
    assert!(!recall_revoked.text.contains("客户报价附带交付周期"));

    // 5. Rejected implicit habit demotes after 2 rejections >= confirmations.
    store
        .observe_procedural_habit("daily_digest", "每小时发邮件提醒", false, t0)
        .unwrap();
    let demoted = store
        .observe_procedural_habit("daily_digest", "每小时发邮件提醒", false, t0 + 1_000)
        .unwrap();
    assert_eq!(demoted.status, HabitStatus::Demoted);
    // Demoted habits do not silently resurrect on subsequent ordinary acceptances.
    for step in 1..=3 {
        let stayed = store
            .observe_procedural_habit("daily_digest", "每小时发邮件提醒", true, t0 + 1_000 + step * 1_000)
            .unwrap();
        assert_eq!(stayed.status, HabitStatus::Demoted);
    }
    // Only an explicit user override restores a demoted habit.
    let restored = store
        .record_explicit_habit_override("daily_digest", "每小时发邮件提醒", t0 + 10_000)
        .unwrap();
    assert_eq!(restored.status, HabitStatus::Active);
}
