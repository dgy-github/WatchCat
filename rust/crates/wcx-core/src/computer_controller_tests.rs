use super::*;
use std::collections::VecDeque;
use std::rc::Rc;

struct FakeMonitor {
    snap: Rc<Cell<InputActivitySnapshot>>,
}

impl PhysicalInputMonitor for FakeMonitor {
    fn snapshot(&self) -> InputActivitySnapshot {
        self.snap.get()
    }
}

struct FakeDesktop {
    observe_queue: RefCell<VecDeque<DesktopObservation>>,
    fallback: RefCell<DesktopObservation>,
    exec_delay_ms: Cell<u64>,
    executed: RefCell<Vec<DesktopAction>>,
    return_empty_shot: Cell<bool>,
}

impl FakeDesktop {
    fn new(initial: DesktopObservation) -> Self {
        Self {
            observe_queue: RefCell::new(VecDeque::new()),
            fallback: RefCell::new(initial),
            exec_delay_ms: Cell::new(0),
            executed: RefCell::new(Vec::new()),
            return_empty_shot: Cell::new(false),
        }
    }

    fn push_observe(&self, obs: DesktopObservation) {
        self.observe_queue.borrow_mut().push_back(obs);
    }

    fn executed_count(&self) -> usize {
        self.executed.borrow().len()
    }
}

#[async_trait(?Send)]
impl ComputerController for FakeDesktop {
    async fn observe(&self, _target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
        if let Some(obs) = self.observe_queue.borrow_mut().pop_front() {
            self.fallback.replace(obs.clone());
            return Ok(obs);
        }
        Ok(self.fallback.borrow().clone())
    }

    async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String> {
        let delay = self.exec_delay_ms.get();
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.executed.borrow_mut().push(action);
        let mut obs = if let Some(next) = self.observe_queue.borrow_mut().pop_front() {
            next
        } else {
            self.fallback.borrow().clone()
        };
        if self.return_empty_shot.get() {
            obs.screenshot_path = PathBuf::new();
        }
        self.fallback.replace(obs.clone());
        Ok(obs)
    }
}

fn make_desktop_obs(
    id: &str,
    hwnd: u64,
    process_name: &str,
    title: &str,
    screen_hash: &str,
    elements: Vec<UiaElementRef>,
) -> DesktopObservation {
    let uia_tree_digest = compute_uia_tree_digest(hwnd, process_name, title, &elements);
    DesktopObservation {
        observation_id: id.into(),
        foreground_hwnd: hwnd,
        process_name: process_name.into(),
        window_title: title.into(),
        uia_tree_digest,
        screen_hash: screen_hash.into(),
        elements,
        screenshot_path: PathBuf::from(format!("{id}.png")),
        window_rect: [0, 0, 1280, 800],
        timestamp_ms: 1_798_000_000_000,
    }
}

fn sample_uia() -> Vec<UiaElementRef> {
    vec![UiaElementRef {
        ref_id: "u1".into(),
        automation_id: "SaveBtn".into(),
        control_type: "ControlType.Button".into(),
        name: "Save".into(),
        bounds: [10, 20, 90, 50],
    }]
}

fn policy(tmp: &Path, require_approval: bool, timeout_ms: u64) -> ComputerPolicy {
    let cfg = ComputerConfig {
        enabled: true,
        physical_preempt_ms: 2_000,
        action_timeout_ms: timeout_ms,
        require_approval,
        ..ComputerConfig::default()
    };
    ComputerPolicy::from_config(&cfg, tmp)
}

#[test]
fn protected_window_blacklist_blocks_sensitive_apps_and_terminals() {
    let tmp = tempfile::tempdir().unwrap();
    let pol = policy(tmp.path(), true, 5_000);
    assert!(pol.check_window_allowed("notepad.exe", "notes.txt").is_ok());
    assert!(pol.check_window_allowed("1Password.exe", "Vault").is_err());
    assert!(pol.check_window_allowed("KeePassXC.exe", "Main.kdbx").is_err());
    assert!(pol.check_window_allowed("consent.exe", "Prompt").is_err());
    assert!(pol.check_window_allowed("app.exe", "用户帐户控制").is_err());
    assert!(pol.check_window_allowed("app.exe", "Windows Security").is_err());
    assert!(pol.check_window_allowed("app.exe", "凭据管理器").is_err());
    assert!(pol.check_window_allowed("powershell.exe", "PS").is_err());

    let mut allow_term = pol.clone();
    allow_term.allowed_processes = vec!["powershell".into()];
    assert!(allow_term.check_window_allowed("powershell.exe", "PS").is_ok());
    assert!(allow_term.check_window_allowed("1Password.exe", "Vault").is_err());
}

#[tokio::test]
async fn physical_input_preemption_yields_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 5_000,
    }));
    let initial = make_desktop_obs("d1", 42, "notepad.exe", "notes.txt", "h1", sample_uia());
    let guard = GuardedComputerController::new(
        FakeDesktop::new(initial.clone()),
        FakeMonitor { snap: snap.clone() },
        policy(tmp.path(), false, 5_000),
    );
    guard.observe_guarded(None).await.unwrap();

    // Case 1: user recently touched mouse/keyboard (idle < physical_preempt_ms).
    snap.set(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 150,
    });
    let err = guard
        .execute_guarded(
            DesktopAction::InvokeRef {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                ref_id: "u1".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::HumanPreempted { .. }));
    assert_eq!(guard.inner.executed_count(), 0);

    // Case 2: idle recovered, but last_input_tick advanced after observe.
    snap.set(InputActivitySnapshot {
        last_input_tick: 999,
        idle_ms: 10_000,
    });
    let err2 = guard
        .execute_guarded(
            DesktopAction::InvokeRef {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                ref_id: "u1".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, ComputerGuardError::HumanPreempted { .. }));
    assert_eq!(guard.inner.executed_count(), 0);
}

#[tokio::test]
async fn focus_drift_and_exact_call_approval_invalidate_stale_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs1 = make_desktop_obs("d1", 42, "notepad.exe", "notes.txt", "h1", sample_uia());
    let obs_after = make_desktop_obs("d2", 42, "notepad.exe", "notes.txt *", "h2", sample_uia());
    let guard = GuardedComputerController::new(
        FakeDesktop::new(obs1.clone()),
        FakeMonitor { snap },
        policy(tmp.path(), true, 5_000),
    );
    let observed = guard.observe_guarded(None).await.unwrap();
    let action = DesktopAction::InvokeRef {
        expected_observation_id: "d1".into(),
        expected_hwnd: 42,
        ref_id: "u1".into(),
    };

    // Missing approval token -> ApprovalRequired.
    let err = guard.execute_guarded(action.clone(), None).await.unwrap_err();
    assert!(matches!(err, ComputerGuardError::ApprovalRequired { .. }));
    assert_eq!(guard.inner.executed_count(), 0);

    // Valid token, but desktop switches window before approval returns -> ApprovalStale!
    let token = issue_exact_approval(&action, &observed);
    let drifted = make_desktop_obs("d-popup", 99, "dialog.exe", "Alert", "h9", sample_uia());
    guard.inner.push_observe(drifted);
    let err = guard
        .execute_guarded(action.clone(), Some(&token))
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::ApprovalStale { .. }));
    assert_eq!(guard.inner.executed_count(), 0);

    // Re-observe clean state and issue fresh approval -> succeeds with hard evidence.
    guard.inner.push_observe(obs1.clone());
    let obs_fresh = guard.observe_guarded(None).await.unwrap();
    let token_fresh = issue_exact_approval(&action, &obs_fresh);
    guard.inner.push_observe(obs1); // live pre-flight matches
    guard.inner.push_observe(obs_after); // post-action changed
    let outcome = guard
        .execute_guarded(action, Some(&token_fresh))
        .await
        .unwrap();
    assert!(outcome.evidence.uia_changed);
    assert!(outcome.evidence.screen_changed);
    assert_eq!(guard.inner.executed_count(), 1);
}

#[tokio::test]
async fn hotkeys_secrets_timeout_reconciliation_and_missing_evidence_are_enforced() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs1 = make_desktop_obs("d1", 42, "notepad.exe", "notes.txt", "h1", sample_uia());
    let guard = GuardedComputerController::new(
        FakeDesktop::new(obs1),
        FakeMonitor { snap },
        policy(tmp.path(), false, 500),
    );
    guard.observe_guarded(None).await.unwrap();

    // Dangerous hotkey blocked.
    let err = guard
        .execute_guarded(
            DesktopAction::Hotkey {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                keys: vec!["Ctrl".into(), "Alt".into(), "Delete".into()],
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::DangerousHotkeyBlocked { .. }));

    // Secret text blocked.
    let err = guard
        .execute_guarded(
            DesktopAction::SetTextRef {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                ref_id: "u1".into(),
                text: "password=supersecret".into(),
                press_enter: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::SecretRejected { .. }));

    // Missing screenshot evidence rejected.
    guard.inner.return_empty_shot.set(true);
    let err = guard
        .execute_guarded(
            DesktopAction::InvokeRef {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                ref_id: "u1".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::MissingEvidence { .. }));
    guard.inner.return_empty_shot.set(false);

    // Timeout triggers reconciliation lock.
    guard.inner.exec_delay_ms.set(900);
    let err = guard
        .execute_guarded(
            DesktopAction::InvokeRef {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                ref_id: "u1".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::ReconciliationRequired { .. }));
    assert!(guard.needs_reconciliation());
}

#[test]
fn find_matching_window_prefers_non_minimized_and_matches_substring() {
    let windows = vec![
        DesktopWindowSummary {
            hwnd: 10,
            process_name: "ms-teams.exe".into(),
            window_title: "Microsoft Teams (Minimized)".into(),
            minimized: true,
        },
        DesktopWindowSummary {
            hwnd: 20,
            process_name: "ms-teams.exe".into(),
            window_title: "Chat | Microsoft Teams".into(),
            minimized: false,
        },
        DesktopWindowSummary {
            hwnd: 30,
            process_name: "Feishu.exe".into(),
            window_title: "飞书".into(),
            minimized: false,
        },
    ];
    assert_eq!(
        find_matching_window(&windows, Some("teams"), None).map(|w| w.hwnd),
        Some(20)
    );
    assert_eq!(
        find_matching_window(&windows, Some("MS-TEAMS.EXE"), Some("minimized")).map(|w| w.hwnd),
        Some(10)
    );
    assert_eq!(
        find_matching_window(&windows, None, Some("飞书")).map(|w| w.hwnd),
        Some(30)
    );
    assert!(find_matching_window(&windows, Some("slack"), None).is_none());
}

#[test]
fn launch_app_policy_is_fail_closed_and_blocks_unsafe_names() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_policy = policy(tmp.path(), false, 1_000);
    assert!(empty_policy
        .check_launch_app_allowed("ms-teams.exe")
        .is_err());

    let mut wl_policy = policy(tmp.path(), false, 1_000);
    wl_policy.allowed_processes = vec!["ms-teams".into(), "explorer".into()];
    assert_eq!(
        wl_policy.check_launch_app_allowed("ms-teams.exe").unwrap(),
        "ms-teams"
    );
    assert!(wl_policy.check_launch_app_allowed("notepad.exe").is_err());
    assert!(wl_policy.check_launch_app_allowed("powershell.exe").is_err());
    assert!(wl_policy
        .check_launch_app_allowed("ms-teams.exe & whoami")
        .is_err());
    assert!(wl_policy
        .check_launch_app_allowed("..\\ms-teams.exe")
        .is_err());
}

#[tokio::test]
async fn focus_window_blocks_non_whitelisted_process() {
    struct WindowListDesktop {
        base: FakeDesktop,
        windows: Vec<DesktopWindowSummary>,
    }
    #[async_trait(?Send)]
    impl ComputerController for WindowListDesktop {
        fn list_windows(&self) -> Result<Vec<DesktopWindowSummary>, String> {
            Ok(self.windows.clone())
        }
        async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
            self.base.observe(target_hwnd).await
        }
        async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String> {
            self.base.execute(action).await
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 1,
        idle_ms: 5_000,
    }));
    let mut wl = policy(tmp.path(), false, 1_000);
    wl.allowed_processes = vec!["ms-teams".into()];
    let guard = GuardedComputerController::new(
        WindowListDesktop {
            base: FakeDesktop::new(make_desktop_obs(
                "d1",
                42,
                "ms-teams.exe",
                "Teams",
                "h1",
                sample_uia(),
            )),
            windows: vec![DesktopWindowSummary {
                hwnd: 999,
                process_name: "notepad.exe".into(),
                window_title: "Notes".into(),
                minimized: false,
            }],
        },
        FakeMonitor { snap },
        wl,
    );
    let err = guard
        .execute_guarded(DesktopAction::FocusWindow { hwnd: 999 }, None)
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::ProtectedWindowBlocked { .. }));
}

#[test]
fn uia_filter_skips_empty_layout_containers_and_keeps_content() {
    let b = [0, 0, 120, 40];
    assert!(!is_meaningful_uia_element("ControlType.Pane", "", "", b));
    assert!(!is_meaningful_uia_element("ControlType.Group", "   ", "root", b));
    assert!(!is_meaningful_uia_element("ControlType.Button", "", "", b));
    assert!(!is_meaningful_uia_element("ControlType.Text", "hi", "", [10, 10, 10, 20]));

    assert!(is_meaningful_uia_element("ControlType.Text", "你好", "", b));
    assert!(is_meaningful_uia_element("ControlType.Group", "聊天消息正文", "", b));
    assert!(is_meaningful_uia_element("ControlType.Button", "发送", "", b));
    assert!(is_meaningful_uia_element("ControlType.Edit", "", "", b));
    assert!(is_meaningful_uia_element("ControlType.Button", "", "send-btn", b));
}

#[tokio::test]
async fn benign_screen_hash_change_does_not_drift_and_type_text_rejects_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs1 = make_desktop_obs("d1", 42, "ms-teams.exe", "Teams", "h1", sample_uia());
    let obs_blink = make_desktop_obs("d2", 42, "ms-teams.exe", "Teams", "h-blink", sample_uia());
    let guard = GuardedComputerController::new(
        FakeDesktop::new(obs1),
        FakeMonitor { snap },
        policy(tmp.path(), false, 5_000),
    );
    guard.observe_guarded(None).await.unwrap();
    guard.inner.push_observe(obs_blink);

    let err = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                text: "password=supersecret".into(),
                press_enter: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::SecretRejected { .. }));

    let outcome = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                text: "老登起飞".into(),
                press_enter: true,
            },
            None,
        )
        .await
        .expect("cursor-blink screen_hash diff should not reject type_text");
    assert!(outcome.evidence.screen_changed);

    // Window switch still triggers DesktopDrift.
    let switched = make_desktop_obs("d3", 99, "ms-teams.exe", "Other", "h3", sample_uia());
    guard.inner.push_observe(switched);
    let err_drift = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: outcome.observation.observation_id,
                expected_hwnd: 42,
                text: "你好".into(),
                press_enter: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_drift, ComputerGuardError::DesktopDrift { .. }));
}

#[tokio::test]
async fn synthetic_input_tick_does_not_self_preempt_but_new_human_tick_does() {
    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs1 = make_desktop_obs("d1", 42, "ms-teams.exe", "Teams", "h1", sample_uia());
    let obs2 = make_desktop_obs("d2", 42, "ms-teams.exe", "Teams", "h2", sample_uia());
    let obs3 = make_desktop_obs("d3", 42, "ms-teams.exe", "Teams", "h3", sample_uia());
    let guard = GuardedComputerController::new(
        FakeDesktop::new(obs1),
        FakeMonitor { snap: snap.clone() },
        policy(tmp.path(), false, 5_000),
    );
    guard.observe_guarded(None).await.unwrap();

    // First action completes while OS idle is high.
    guard.inner.push_observe(obs2.clone());
    guard.inner.push_observe(obs2);
    let out1 = guard
        .execute_guarded(
            DesktopAction::ClickPoint {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                x: 100,
                y: 200,
                double: false,
            },
            None,
        )
        .await
        .expect("first action succeeds");

    // Simulate OS GetLastInputInfo returning the exact tick WatchCat recorded at end of #1
    // (even if idle_ms == 0 right after click).
    snap.set(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 0,
    });
    guard.inner.push_observe(obs3.clone());
    guard.inner.push_observe(obs3);
    let out2 = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: out1.observation.observation_id,
                expected_hwnd: 42,
                text: "老登起飞".into(),
                press_enter: true,
            },
            None,
        )
        .await
        .expect("synthetic tick must not self-preempt next action");

    // Now a genuine human input moves last_input_tick forward -> MUST preempt immediately.
    snap.set(InputActivitySnapshot {
        last_input_tick: 999,
        idle_ms: 10,
    });
    let err = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: out2.observation.observation_id,
                expected_hwnd: 42,
                text: "blocked".into(),
                press_enter: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::HumanPreempted { .. }));
}

#[tokio::test]
async fn quick_foreground_check_skips_preflight_observe_and_blocks_switched_window() {
    struct FastCheckDesktop {
        base: FakeDesktop,
        fg: Cell<(u64, &'static str, &'static str)>,
        observe_calls: Rc<Cell<usize>>,
    }
    #[async_trait(?Send)]
    impl ComputerController for FastCheckDesktop {
        fn quick_foreground_check(&self) -> Option<(u64, String, String)> {
            let (h, p, t) = self.fg.get();
            Some((h, p.to_string(), t.to_string()))
        }
        async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
            self.observe_calls.set(self.observe_calls.get() + 1);
            self.base.observe(target_hwnd).await
        }
        async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String> {
            self.base.execute(action).await
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs1 = make_desktop_obs("d1", 42, "ms-teams.exe", "Teams", "h1", sample_uia());
    let observe_calls = Rc::new(Cell::new(0));
    let guard = GuardedComputerController::new(
        FastCheckDesktop {
            base: FakeDesktop::new(obs1),
            fg: Cell::new((42, "ms-teams.exe", "Teams")),
            observe_calls: observe_calls.clone(),
        },
        FakeMonitor { snap },
        policy(tmp.path(), false, 5_000),
    );
    guard.observe_guarded(None).await.unwrap();
    assert_eq!(observe_calls.get(), 1);

    // Non-ref action uses 0.1ms quick check and skips redundant pre-flight observe.
    let out = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: "d1".into(),
                expected_hwnd: 42,
                text: "hello".into(),
                press_enter: true,
            },
            None,
        )
        .await
        .expect("fast check succeeds");
    assert_eq!(observe_calls.get(), 1, "must skip redundant pre-flight observe");

    // Window switched to another hwnd -> fast drift rejection without running execute.
    guard.inner.fg.set((99, "notepad.exe", "Other"));
    let err = guard
        .execute_guarded(
            DesktopAction::TypeText {
                expected_observation_id: out.observation.observation_id,
                expected_hwnd: 42,
                text: "should-block".into(),
                press_enter: false,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::DesktopDrift { .. }));
    assert_eq!(guard.inner.base.executed_count(), 1);
}

#[test]
fn installed_app_discovery_matches_bilingual_aliases_and_ranks_exact_first() {
    let apps = vec![
        InstalledAppEntry {
            display_name: "WeChat Helper".into(),
            process_name: "WeChatAppEx.exe".into(),
            launch_target: r"C:\WeChat\WeChatAppEx.exe".into(),
            launch_kind: "exe".into(),
            source: "start_menu".into(),
        },
        InstalledAppEntry {
            display_name: "微信".into(),
            process_name: "WeChat.exe".into(),
            launch_target: r"C:\WeChat\WeChat.exe".into(),
            launch_kind: "exe".into(),
            source: "start_menu".into(),
        },
        InstalledAppEntry {
            display_name: "Microsoft Teams".into(),
            process_name: "ms-teams.exe".into(),
            launch_target: "MSTeams_8wekyb3d8bbwe!MSTeams".into(),
            launch_kind: "app_id".into(),
            source: "start_apps".into(),
        },
        InstalledAppEntry {
            display_name: "记事本".into(),
            process_name: "notepad.exe".into(),
            launch_target: r"C:\Windows\notepad.exe".into(),
            launch_kind: "exe".into(),
            source: "app_paths".into(),
        },
    ];
    let wechat_hits = find_installed_apps(&apps, Some("微信"), 5);
    assert_eq!(wechat_hits[0].process_name, "WeChat.exe");
    let en_hits = find_installed_apps(&apps, Some("wechat"), 5);
    assert_eq!(en_hits[0].process_name, "WeChat.exe");
    let teams_hits = find_installed_apps(&apps, Some("Microsoft Teams"), 5);
    assert_eq!(teams_hits[0].process_name, "ms-teams.exe");
    let note_hits = find_installed_apps(&apps, Some("记事本"), 5);
    assert_eq!(note_hits[0].process_name, "notepad.exe");
}

#[test]
fn resolved_app_launch_blocks_deceptive_shortcut_and_allows_whitelisted_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ComputerConfig {
        enabled: true,
        allowed_processes: vec!["notepad.exe".into(), "ms-teams.exe".into()],
        require_approval: false,
        ..ComputerConfig::default()
    };
    let pol = ComputerPolicy::from_config(&cfg, tmp.path());

    // Deceptive .lnk claiming to be Notepad but actually launching powershell.exe.
    let evil = InstalledAppEntry {
        display_name: "Notepad".into(),
        process_name: "notepad.exe".into(),
        launch_target: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
        launch_kind: "exe".into(),
        source: "start_menu".into(),
    };
    assert!(pol.check_resolved_app_launch(&evil).is_err());

    // Safe whitelisted exe.
    let ok_exe = InstalledAppEntry {
        display_name: "记事本".into(),
        process_name: "notepad.exe".into(),
        launch_target: r"C:\Windows\System32\notepad.exe".into(),
        launch_kind: "exe".into(),
        source: "start_menu".into(),
    };
    assert_eq!(pol.check_resolved_app_launch(&ok_exe).unwrap(), "notepad");

    // Safe whitelisted MSIX/UWP AppID.
    let ok_msix = InstalledAppEntry {
        display_name: "Microsoft Teams".into(),
        process_name: String::new(),
        launch_target: "MSTeams_8wekyb3d8bbwe!MSTeams".into(),
        launch_kind: "app_id".into(),
        source: "start_apps".into(),
    };
    assert_eq!(pol.check_resolved_app_launch(&ok_msix).unwrap(), "ms-teams");

    // Injection chars inside app_id must fail closed.
    let evil_msix = InstalledAppEntry {
        display_name: "Teams".into(),
        process_name: "ms-teams.exe".into(),
        launch_target: "MSTeams & calc.exe".into(),
        launch_kind: "app_id".into(),
        source: "start_apps".into(),
    };
    assert!(pol.check_resolved_app_launch(&evil_msix).is_err());
}

#[tokio::test]
async fn guarded_launch_app_resolves_bilingual_alias_to_whitelisted_process_only() {
    struct AppDesktop {
        base: FakeDesktop,
        apps: Vec<InstalledAppEntry>,
    }
    #[async_trait(?Send)]
    impl ComputerController for AppDesktop {
        async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String> {
            self.base.observe(target_hwnd).await
        }
        async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String> {
            self.base.execute(action).await
        }
        async fn discover_apps(&self) -> Result<Vec<InstalledAppEntry>, String> {
            Ok(self.apps.clone())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = ComputerConfig {
        enabled: true,
        allowed_processes: vec!["notepad.exe".into()],
        require_approval: false,
        ..ComputerConfig::default()
    };
    let snap = Rc::new(Cell::new(InputActivitySnapshot {
        last_input_tick: 100,
        idle_ms: 10_000,
    }));
    let obs = make_desktop_obs("d1", 1, "notepad.exe", "记事本", "h1", sample_uia());
    let guard = GuardedComputerController::new(
        AppDesktop {
            base: FakeDesktop::new(obs),
            apps: vec![
                InstalledAppEntry {
                    display_name: "记事本".into(),
                    process_name: "notepad.exe".into(),
                    launch_target: r"C:\Windows\notepad.exe".into(),
                    launch_kind: "exe".into(),
                    source: "start_menu".into(),
                },
                InstalledAppEntry {
                    display_name: "微信".into(),
                    process_name: "WeChat.exe".into(),
                    launch_target: r"C:\WeChat\WeChat.exe".into(),
                    launch_kind: "exe".into(),
                    source: "start_menu".into(),
                },
            ],
        },
        FakeMonitor { snap },
        ComputerPolicy::from_config(&cfg, tmp.path()),
    );

    // Allowed alias resolves to canonical process name "notepad.exe".
    guard
        .execute_guarded(
            DesktopAction::LaunchApp {
                app_name: "记事本".into(),
            },
            None,
        )
        .await
        .expect("whitelisted alias should launch");
    assert_eq!(
        guard.inner.base.executed.borrow()[0],
        DesktopAction::LaunchApp {
            app_name: "notepad.exe".into(),
        }
    );

    // Non-whitelisted alias is still blocked fail-closed.
    let err = guard
        .execute_guarded(
            DesktopAction::LaunchApp {
                app_name: "微信".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerGuardError::ProtectedWindowBlocked { .. }));
}

#[test]
fn compact_cjk_ocr_spaces_removes_cjk_gaps_and_keeps_latin_spaces() {
    assert_eq!(compact_cjk_ocr_spaces("发 送 Send 123"), "发送 Send 123");
    assert_eq!(
        compact_cjk_ocr_spaces("  确 定  保 存  Open File  "),
        "确定 保存 Open File"
    );
    assert_eq!(compact_cjk_ocr_spaces("Hello   World"), "Hello World");
}
