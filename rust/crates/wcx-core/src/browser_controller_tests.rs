use super::*;
use std::collections::VecDeque;

struct MockBrowser {
    observe_queue: RefCell<VecDeque<BrowserObservation>>,
    fallback_obs: RefCell<BrowserObservation>,
    execute_delay_ms: Cell<u64>,
    executed_actions: RefCell<Vec<BrowserAction>>,
    downloads: RefCell<Vec<PathBuf>>,
}

impl MockBrowser {
    fn new(initial: BrowserObservation) -> Self {
        Self {
            observe_queue: RefCell::new(VecDeque::new()),
            fallback_obs: RefCell::new(initial),
            execute_delay_ms: Cell::new(0),
            executed_actions: RefCell::new(Vec::new()),
            downloads: RefCell::new(Vec::new()),
        }
    }

    fn push_observe(&self, obs: BrowserObservation) {
        self.observe_queue.borrow_mut().push_back(obs);
    }

    fn executed_count(&self) -> usize {
        self.executed_actions.borrow().len()
    }
}

#[async_trait(?Send)]
impl BrowserController for MockBrowser {
    async fn observe(&self) -> Result<BrowserObservation, String> {
        if let Some(obs) = self.observe_queue.borrow_mut().pop_front() {
            self.fallback_obs.replace(obs.clone());
            return Ok(obs);
        }
        Ok(self.fallback_obs.borrow().clone())
    }

    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, String> {
        let delay = self.execute_delay_ms.get();
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.executed_actions.borrow_mut().push(action);
        if let Some(obs) = self.observe_queue.borrow_mut().pop_front() {
            self.fallback_obs.replace(obs.clone());
            return Ok(obs);
        }
        Ok(self.fallback_obs.borrow().clone())
    }

    async fn list_downloads(&self) -> Result<Vec<PathBuf>, String> {
        Ok(self.downloads.borrow().clone())
    }
}

fn make_obs(id: &str, url: &str, title: &str, elements: Vec<BrowserElementRef>) -> BrowserObservation {
    let dom_fingerprint = compute_dom_fingerprint(url, title, &elements);
    BrowserObservation {
        observation_id: id.to_string(),
        url: url.to_string(),
        title: title.to_string(),
        dom_fingerprint,
        elements,
        screenshot_path: Some(PathBuf::from(format!("{id}.png"))),
        timestamp_ms: 1_798_000_000_000,
    }
}

fn sample_elements() -> Vec<BrowserElementRef> {
    vec![
        BrowserElementRef {
            ref_id: "e1".into(),
            role: "textbox".into(),
            label: "Search query".into(),
            tag: "input".into(),
            editable: true,
        },
        BrowserElementRef {
            ref_id: "e2".into(),
            role: "button".into(),
            label: "Submit".into(),
            tag: "button".into(),
            editable: false,
        },
    ]
}

fn test_policy(global_dir: &Path, timeout_ms: u64) -> BrowserPolicy {
    let cfg = BrowserConfig {
        enabled: true,
        cdp_url: "http://127.0.0.1:9222".into(),
        profile_dir: None,
        downloads_dir: None,
        allowed_domains: vec!["example.com".into(), "docs.rs".into()],
        denied_domains: vec!["evil.example.com".into()],
        sensitive_url_patterns: vec!["internal-billing".into()],
        action_timeout_ms: timeout_ms,
    };
    BrowserPolicy::from_config(&cfg, global_dir, "task/1/../alpha")
}

#[test]
fn rfc6455_ws_accept_vector_matches_spec() {
    assert_eq!(
        compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn domain_policy_blocks_schemes_denied_and_unlisted_domains() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = test_policy(tmp.path(), 5_000);
    assert!(policy.task_id.contains("task"));
    assert!(!policy.task_id.contains(".."));
    assert!(!policy.task_id.contains('/'));

    assert!(policy.validate_navigation_url("https://sub.example.com/page").is_ok());
    assert!(policy.validate_navigation_url("https://docs.rs/tokio").is_ok());
    assert!(policy.validate_navigation_url("https://evil.example.com/x").is_err());
    assert!(policy.validate_navigation_url("https://other.org/").is_err());
    assert!(policy.validate_navigation_url("file:///etc/passwd").is_err());
    assert!(policy.validate_navigation_url("javascript:alert(1)").is_err());
    assert!(policy.validate_navigation_url("chrome://settings").is_err());
}

#[tokio::test]
async fn action_observation_binding_rejects_stale_and_drifted_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = test_policy(tmp.path(), 5_000);
    let obs1 = make_obs("obs-1", "https://example.com/home", "Home", sample_elements());
    let drifted = make_obs(
        "obs-2",
        "https://example.com/popup-redirect",
        "Promo",
        sample_elements(),
    );
    let mock = MockBrowser::new(obs1.clone());
    let guard = GuardedBrowserController::new(mock, policy);

    let got = guard.observe_guarded().await.unwrap();
    assert_eq!(got.observation_id, "obs-1");

    // Wrong observation_id is rejected before touching inner execute.
    let err = guard
        .execute_guarded(BrowserAction::ClickRef {
            expected_observation_id: "obs-old".into(),
            ref_id: "e2".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserGuardError::ObservationDrift { .. }));
    assert_eq!(guard.inner.executed_count(), 0);

    // Non-editable element rejects TypeRef.
    let err = guard
        .execute_guarded(BrowserAction::TypeRef {
            expected_observation_id: "obs-1".into(),
            ref_id: "e2".into(),
            text: "hello".into(),
            press_enter: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserGuardError::ElementNotEditable { .. }));

    // Secret text is rejected before observation checks.
    let err = guard
        .execute_guarded(BrowserAction::TypeRef {
            expected_observation_id: "obs-1".into(),
            ref_id: "e1".into(),
            text: "sk-1234567890abcdef1234".into(),
            press_enter: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserGuardError::SecretRejected { .. }));

    // Simulate async redirect right between observe and execute -> drift rejection, 0 blind clicks.
    guard.inner.push_observe(drifted);
    let err = guard
        .execute_guarded(BrowserAction::ClickRef {
            expected_observation_id: "obs-1".into(),
            ref_id: "e2".into(),
        })
        .await
        .unwrap_err();
    match err {
        BrowserGuardError::ObservationDrift {
            current_observation,
            ..
        } => {
            assert_eq!(current_observation.observation_id, "obs-2");
            assert_eq!(current_observation.url, "https://example.com/popup-redirect");
        }
        other => panic!("expected ObservationDrift, got {other:?}"),
    }
    assert_eq!(guard.inner.executed_count(), 0);

    // Matching live state executes cleanly.
    let ok = guard
        .execute_guarded(BrowserAction::ClickRef {
            expected_observation_id: "obs-2".into(),
            ref_id: "e2".into(),
        })
        .await
        .unwrap();
    assert_eq!(ok.observation_id, "obs-2");
    assert_eq!(guard.inner.executed_count(), 1);
}

#[tokio::test]
async fn sensitive_page_triggers_l1_pause_and_timeout_requires_reconciliation() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = test_policy(tmp.path(), 500);
    let safe_obs = make_obs("obs-safe", "https://example.com/cart", "Cart", sample_elements());
    let pay_obs = make_obs(
        "obs-pay",
        "https://example.com/checkout",
        "结算收银台",
        sample_elements(),
    );
    let mock = MockBrowser::new(safe_obs);
    let guard = GuardedBrowserController::new(mock, policy);
    guard.observe_guarded().await.unwrap();

    // Navigating to checkout pauses for L1 human takeover with screenshot evidence.
    guard.inner.push_observe(pay_obs.clone());
    let err = guard
        .execute_guarded(BrowserAction::Navigate {
            url: "https://example.com/checkout".into(),
        })
        .await
        .unwrap_err();
    match err {
        BrowserGuardError::SensitivePagePause { observation, .. } => {
            assert_eq!(observation.observation_id, "obs-pay");
            assert!(observation.screenshot_path.is_some());
        }
        other => panic!("expected SensitivePagePause, got {other:?}"),
    }

    // Timeout sets reconciliation lock and forbids blind retry.
    let back_safe = make_obs("obs-back", "https://example.com/search", "Search", sample_elements());
    guard.inner.push_observe(back_safe);
    guard.observe_guarded().await.unwrap();
    guard.inner.execute_delay_ms.set(900);
    let err = guard
        .execute_guarded(BrowserAction::ClickRef {
            expected_observation_id: "obs-back".into(),
            ref_id: "e2".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, BrowserGuardError::ReconciliationRequired { .. }));
    assert!(guard.needs_reconciliation());

    // Subsequent mutating action is blocked until observe_guarded() runs.
    let err2 = guard
        .execute_guarded(BrowserAction::Navigate {
            url: "https://example.com/home".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err2, BrowserGuardError::ReconciliationRequired { .. }));
    guard.inner.execute_delay_ms.set(0);
    guard.observe_guarded().await.unwrap();
    assert!(!guard.needs_reconciliation());
}

#[tokio::test]
async fn downloads_are_isolated_hashed_and_executables_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = test_policy(tmp.path(), 5_000);
    let dl_dir = policy.task_downloads_dir();
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&dl_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let report = dl_dir.join("summary.pdf");
    let installer = dl_dir.join("setup.exe");
    let escaped = outside_dir.join("secret.txt");
    fs::write(&report, b"%PDF-1.4").unwrap();
    fs::write(&installer, b"MZfake").unwrap();
    fs::write(&escaped, b"no").unwrap();

    let mock = MockBrowser::new(make_obs("o1", "https://example.com/", "Home", vec![]));
    mock.downloads
        .replace(vec![report.clone(), installer.clone(), escaped]);
    let guard = GuardedBrowserController::new(mock, policy);

    let entries = guard.list_downloads_guarded().await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].file_name, "setup.exe");
    assert!(entries[0].executable_warning);
    assert_eq!(entries[0].sha256.len(), 64);
    assert_eq!(entries[1].file_name, "summary.pdf");
    assert!(!entries[1].executable_warning);
}

async fn read_ws_client_frame(stream: &mut TcpStream) -> String {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.unwrap();
    let masked = (head[1] & 0x80) != 0;
    let mut len = (head[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.unwrap();
        len = u64::from_be_bytes(ext) as usize;
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await.unwrap();
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    String::from_utf8(payload).unwrap()
}

async fn write_ws_server_text(stream: &mut TcpStream, text: &str) {
    let bytes = text.as_bytes();
    let mut frame = Vec::with_capacity(bytes.len() + 10);
    frame.push(0x81);
    if bytes.len() <= 125 {
        frame.push(bytes.len() as u8);
    } else if bytes.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(bytes);
    stream.write_all(&frame).await.unwrap();
}

#[tokio::test]
async fn cdp_controller_roundtrips_json_list_ws_handshake_and_guarded_navigate() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cdp_url = format!("http://127.0.0.1:{port}");
    let ws_url = format!("ws://127.0.0.1:{port}/devtools/page/1");

    let server = tokio::spawn(async move {
        // 1. Serve HTTP /json/list
        let (mut http_sock, _) = listener.accept().await.unwrap();
        let mut req_buf = vec![0u8; 1024];
        let _ = http_sock.read(&mut req_buf).await.unwrap();
        let body = json!([{
            "type": "page",
            "webSocketDebuggerUrl": ws_url
        }])
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        http_sock.write_all(resp.as_bytes()).await.unwrap();
        drop(http_sock);

        // 2. Serve RFC 6455 WebSocket upgrade & CDP JSON-RPC
        let (mut ws_sock, _) = listener.accept().await.unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        loop {
            ws_sock.read_exact(&mut b).await.unwrap();
            hdr.push(b[0]);
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let hdr_text = String::from_utf8_lossy(&hdr);
        let key = hdr_text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let accept = compute_ws_accept(&key);
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        ws_sock.write_all(upgrade.as_bytes()).await.unwrap();

        let mut current_url = "https://example.com/start".to_string();
        let mut current_title = "Start".to_string();
        // Serve exactly the 6 commands: setDownloadBehavior, observe(eval+shot), navigate, observe(eval+shot).
        for _ in 0..6 {
            let Ok(raw) = tokio::time::timeout(
                Duration::from_secs(5),
                read_ws_client_frame(&mut ws_sock),
            )
            .await
            else {
                break;
            };
            let msg: Value = serde_json::from_str(&raw).unwrap();
            let id = msg["id"].as_u64().unwrap();
            let method = msg["method"].as_str().unwrap();
            let result = match method {
                "Browser.setDownloadBehavior" => json!({}),
                "Page.navigate" => {
                    current_url = msg["params"]["url"].as_str().unwrap().to_string();
                    current_title = "Docs".to_string();
                    json!({ "frameId": "1" })
                }
                "Runtime.evaluate" => {
                    let snap = json!({
                        "url": current_url,
                        "title": current_title,
                        "elements": [{
                            "ref_id": "e1",
                            "role": "button",
                            "label": "Open",
                            "tag": "button",
                            "editable": false
                        }]
                    })
                    .to_string();
                    json!({ "result": { "value": snap } })
                }
                "Page.captureScreenshot" => {
                    json!({ "data": B64.encode(b"\x89PNG\r\n\x1a\n") })
                }
                _ => json!({}),
            };
            let reply = json!({ "id": id, "result": result }).to_string();
            write_ws_server_text(&mut ws_sock, &reply).await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let policy = test_policy(tmp.path(), 5_000);
    // Reject non-loopback CDP URLs.
    assert!(CdpBrowserController::new("http://remote.example:9222", policy.clone()).is_err());

    let cdp = CdpBrowserController::new(cdp_url, policy).unwrap();
    let guard = GuardedBrowserController::new(cdp, test_policy(tmp.path(), 5_000));

    let obs1 = guard.observe_guarded().await.unwrap();
    assert_eq!(obs1.url, "https://example.com/start");
    assert_eq!(obs1.elements.len(), 1);
    assert!(obs1.screenshot_path.as_ref().is_some_and(|p| p.exists()));

    let obs2 = guard
        .execute_guarded(BrowserAction::Navigate {
            url: "https://docs.rs/tokio".into(),
        })
        .await
        .unwrap();
    assert_eq!(obs2.url, "https://docs.rs/tokio");
    assert_eq!(obs2.title, "Docs");
    assert_ne!(obs1.dom_fingerprint, obs2.dom_fingerprint);

    drop(guard);
    let _ = server.await;
}
