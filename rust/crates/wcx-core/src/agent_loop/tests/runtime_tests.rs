use super::*;

#[tokio::test]
async fn model_receives_the_windows_shell_contract() {
    let ws = tmpdir("windows_shell_contract");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut loop_ = build(&ws, Box::new(CapturingProvider { seen: seen.clone() }));

    loop_.run_turn(json!("inspect files"), None).await;

    assert!(seen.borrow().iter().any(|message| {
        message["role"] == "system"
            && message["content"]
                .as_str()
                .unwrap_or_default()
                .contains("Windows cmd.exe")
    }));
}

#[tokio::test]
async fn repeated_tool_failures_force_a_final_answer_without_more_tools() {
    let ws = tmpdir("long_failure_convergence");
    let converged_without_tools = Rc::new(Cell::new(false));
    let saw_convergence_note = Rc::new(Cell::new(false));
    let provider = LongFailureProvider {
        calls: Cell::new(0),
        converged_without_tools: converged_without_tools.clone(),
        saw_convergence_note: saw_convergence_note.clone(),
    };
    let mut loop_ = build(&ws, Box::new(provider)).with_max_iterations(50);

    let result = loop_.run_turn(json!("research carefully"), None).await;

    assert_eq!(result.stop_reason, "completed");
    assert!(converged_without_tools.get());
    assert!(saw_convergence_note.get());
    assert_eq!(result.tools_used.len(), 40);
}

#[tokio::test]
async fn long_chain_convergence_keeps_tools_until_pdf_is_delivered() {
    let ws = tmpdir("long_pdf_delivery");
    let tools_remained_available = Rc::new(Cell::new(false));
    let provider = LongPdfDeliveryProvider {
        calls: Cell::new(0),
        tools_remained_available: tools_remained_available.clone(),
    };
    let mut loop_ = build(&ws, Box::new(provider)).with_max_iterations(50);

    let result = loop_
        .run_turn(json!("调研完成后生成并验证 PDF"), None)
        .await;

    assert_eq!(result.stop_reason, "completed");
    assert!(tools_remained_available.get());
    assert!(ws.join("final.pdf").is_file());
    assert_eq!(result.tools_used.len(), 41);
}

#[tokio::test]
async fn memory_recall_is_sent_as_query_scoped_system_note() {
    let ws = tmpdir("memory_recall_note");
    let memory = Rc::new(crate::memory::MemoryStore::new(
        ws.join(".wcx").join("memory"),
    ));
    memory
        .remember("Use the GNU target for Windows release builds.", &[], 1)
        .unwrap();
    memory
        .remember("The storyboard panel renders thumbnails.", &[], 2)
        .unwrap();

    let seen = Rc::new(RefCell::new(Vec::new()));
    let policy = SandboxPolicy::new(WORKSPACE_WRITE, &ws);
    let ctx = ToolContext::new(ws.clone(), policy).with_memory(memory);
    let tools = ToolRegistry::new(ctx);
    let session = Session::new("system prompt");
    let mut loop_ = AgentLoop::new(
        Box::new(CapturingProvider { seen: seen.clone() }),
        tools,
        session,
    );

    let r = loop_
        .run_turn(json!("fix the Windows build target"), None)
        .await;

    assert_eq!(r.stop_reason, "completed");
    let messages = seen.borrow();
    assert!(!messages.iter().any(|m| {
        m["role"] == "system"
            && m["content"]
                .as_str()
                .unwrap_or("")
                .contains("[memory recall for this prompt]")
    }));
    let note = messages
        .last()
        .filter(|m| {
            m["role"] == "user"
                && m["content"]
                    .as_str()
                    .unwrap_or("")
                    .contains("<runtime_reminder>")
                && m["content"]
                    .as_str()
                    .unwrap_or("")
                    .contains("[memory recall for this prompt]")
        })
        .expect("query-scoped memory recall note is sent in trailing <runtime_reminder>");
    assert!(note["content"]
        .as_str()
        .unwrap_or("")
        .contains("GNU target"));
    // Runtime note only — never persisted into the session history.
    assert!(!loop_.session.messages.iter().any(|m| {
        m["content"]
            .as_str()
            .unwrap_or("")
            .contains("[memory recall for this prompt]")
    }));
}

#[tokio::test]
async fn registered_context_provider_is_query_scoped_and_reversible() {
    let ws = tmpdir("context_provider");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut loop_ = build(&ws, Box::new(CapturingProvider { seen: seen.clone() }));
    loop_
        .register_context_provider(Rc::new(StaticContextProvider))
        .unwrap();

    loop_.run_turn(json!("first question"), None).await;
    assert!(!seen.borrow().iter().any(|message| {
        message["role"] == "system"
            && message["content"]
                .as_str()
                .unwrap_or_default()
                .contains("[plugin context]")
    }));
    assert!(seen.borrow().last().is_some_and(|message| {
        let content = message["content"].as_str().unwrap_or_default();
        message["role"] == "user"
            && content.contains("<runtime_reminder>")
            && content.contains("[plugin context]\nquery=first question")
    }));

    assert!(loop_.unregister_context_provider("static-test-context"));
    loop_.run_turn(json!("second question"), None).await;
    assert!(!seen.borrow().iter().any(|message| {
        message["content"]
            .as_str()
            .unwrap_or_default()
            .contains("query=second question")
    }));
}

#[tokio::test]
async fn multi_turn_dynamic_notes_keep_system_and_history_prefix_byte_stable() {
    let ws = tmpdir("kv_cache_prefix_stability");
    let store = crate::memory::MemoryStore::new(ws.join(".wcx").join("memory"));
    store
        .remember("Windows builds use GNU target", &["build".into()], 1)
        .unwrap();
    store
        .remember("Linux CI runs inside ubuntu-latest", &["ci".into()], 2)
        .unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let ctx = ToolContext::new(ws.clone(), SandboxPolicy::new(WORKSPACE_WRITE, &ws))
        .with_memory(Rc::new(store));
    let mut loop_ = AgentLoop::new(
        Box::new(CapturingProvider { seen: seen.clone() }),
        ToolRegistry::new(ctx),
        Session::new("stable system prompt"),
    );
    loop_
        .register_context_provider(Rc::new(StaticContextProvider))
        .unwrap();

    loop_
        .run_turn(json!("first question about GNU target"), None)
        .await;
    let turn1 = seen.borrow().clone();
    loop_
        .run_turn(json!("second question about Linux CI"), None)
        .await;
    let turn2 = seen.borrow().clone();

    let sys1: Vec<&Value> = turn1.iter().filter(|m| m["role"] == "system").collect();
    let sys2: Vec<&Value> = turn2.iter().filter(|m| m["role"] == "system").collect();
    assert_eq!(sys1, sys2, "system prefix must remain 100% byte-identical");

    // Turn 1's user message in Turn 2's history carries no stale <runtime_reminder>.
    let hist_user1 = turn2
        .iter()
        .find(|m| {
            m["role"] == "user"
                && m["content"]
                    .as_str()
                    .unwrap_or("")
                    .contains("first question about GNU target")
        })
        .expect("turn 1 user message stays in history");
    assert!(!hist_user1["content"]
        .as_str()
        .unwrap_or("")
        .contains("<runtime_reminder>"));

    // Turn 2's dynamic recall sits exclusively in the trailing message reminder.
    let last2 = turn2.last().unwrap()["content"].as_str().unwrap_or("");
    assert!(last2.contains("<runtime_reminder>"), "{last2}");
    assert!(last2.contains("ubuntu-latest"), "{last2}");
    assert!(last2.contains("query=second question about Linux CI"), "{last2}");
}

#[tokio::test]
async fn primary_provider_can_be_replaced_without_rebuilding_runtime_state() {
    let ws = tmpdir("replace_provider");
    let calls = Rc::new(Cell::new(0));
    let mut loop_ = build(&ws, Box::new(ScriptedProvider::new(Vec::new())));
    loop_.session.add_assistant("retained", None, "");

    let previous = loop_.replace_provider(Box::new(CountingProvider {
        calls: calls.clone(),
    }));

    assert_eq!(previous.model(), "scripted");
    assert_eq!(loop_.provider_model(), "counting");
    loop_.run_turn(json!("continue"), None).await;
    assert_eq!(calls.get(), 1);
    assert!(loop_
        .session
        .messages
        .iter()
        .any(|message| message["content"] == "retained"));
}

#[tokio::test]
async fn task_budget_is_visible_to_model() {
    let ws = tmpdir("budget_note");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut loop_ = build(&ws, Box::new(CapturingProvider { seen: seen.clone() }))
        .with_task_budget(TaskBudget {
            max_model_calls: 3,
            max_tool_calls: 4,
        });
    let r = loop_.run_turn(json!("do it"), None).await;
    assert_eq!(r.stop_reason, "completed");
    let messages = seen.borrow();
    assert!(messages.iter().any(|m| {
        m["role"] == "system"
            && m["content"]
                .as_str()
                .unwrap_or("")
                .contains("Runtime task budget")
            && m["content"]
                .as_str()
                .unwrap_or("")
                .contains("tool_calls 0/4")
    }));
}

#[tokio::test]
async fn user_prompt_hook_can_block_model_call() {
    let ws = tmpdir("user_prompt_block");
    let calls = Rc::new(Cell::new(0usize));
    let mut loop_ = build_with_hooks(
        &ws,
        Box::new(CountingProvider {
            calls: calls.clone(),
        }),
        vec![HookConfig {
            event: "user_prompt".into(),
            matcher: "*".into(),
            command: "exit 1".into(),
            timeout_s: 20,
        }],
    );

    let r = loop_.run_turn(json!("blocked"), None).await;

    assert_eq!(r.stop_reason, "blocked");
    assert_eq!(calls.get(), 0);
    assert!(r.final_text.contains("blocked by user_prompt hook"));
}

#[tokio::test]
async fn user_prompt_hook_output_is_sent_as_system_note() {
    let ws = tmpdir("user_prompt_note");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut loop_ = build_with_hooks(
        &ws,
        Box::new(CapturingProvider { seen: seen.clone() }),
        vec![HookConfig {
            event: "user_prompt".into(),
            matcher: "*".into(),
            command: "echo prompt-note".into(),
            timeout_s: 20,
        }],
    );

    let r = loop_.run_turn(json!("continue"), None).await;

    assert_eq!(r.stop_reason, "completed");
    let messages = seen.borrow();
    assert!(!messages.iter().any(|m| {
        m["role"] == "system" && m["content"].as_str().unwrap_or("").contains("prompt-note")
    }));
    assert!(messages.last().is_some_and(|m| {
        let content = m["content"].as_str().unwrap_or("");
        m["role"] == "user"
            && content.contains("<runtime_reminder>")
            && content.contains("[user_prompt hook output]")
            && content.contains("prompt-note")
    }));
}

#[tokio::test]
async fn stop_hook_output_is_appended_to_final_text() {
    let ws = tmpdir("stop_hook_note");
    let mut loop_ = build_with_hooks(
        &ws,
        Box::new(ScriptedProvider::new(vec![ModelResponse {
            content: "done".into(),
            ..Default::default()
        }])),
        vec![HookConfig {
            event: "stop".into(),
            matcher: "*".into(),
            command: "echo stop-ok".into(),
            timeout_s: 20,
        }],
    );

    let r = loop_.run_turn(json!("finish"), None).await;

    assert_eq!(r.stop_reason, "completed");
    assert!(r.final_text.contains("stop-ok"));
    assert!(loop_.session.messages.iter().any(
        |m| m["role"] == "assistant" && m["content"].as_str().unwrap_or("").contains("stop-ok")
    ));
}

#[tokio::test]
async fn tool_budget_stops_and_backfills_unanswered_calls() {
    let p = ScriptedProvider::new(vec![assistant_toolcall(vec![
        tc("r1", "read_file", json!({"path": "none1.txt"})),
        tc("r2", "read_file", json!({"path": "none2.txt"})),
        tc("r3", "read_file", json!({"path": "none3.txt"})),
    ])]);
    let ws = tmpdir("tool_budget");
    let mut loop_ = build(&ws, Box::new(p)).with_task_budget(TaskBudget {
        max_model_calls: 5,
        max_tool_calls: 2,
    });
    let r = loop_.run_turn(json!("read three files"), None).await;
    assert_eq!(r.stop_reason, "task_budget");
    assert_eq!(r.tools_used.len(), 2);
    assert!(answered(&loop_.session.messages));
    assert!(loop_.session.messages.iter().any(|m| {
        m["role"] == "tool"
            && m["tool_call_id"] == "r3"
            && m["content"]
                .as_str()
                .unwrap_or("")
                .contains("task budget exhausted")
    }));
}

#[tokio::test]
async fn cancel_mid_tool_loop_backfills_tool_results() {
    let p = ScriptedProvider::new(vec![assistant_toolcall(vec![
        tc("c1", "read_file", json!({"path": "a.txt"})),
        tc("c2", "read_file", json!({"path": "b.txt"})),
    ])]);
    let ws = tmpdir("cancelmid");
    let mut loop_ = build(&ws, Box::new(p));
    let n = Cell::new(0u32);
    let check = move || {
        let v = n.get();
        n.set(v + 1);
        v >= 1
    };
    let r = loop_.run_turn(json!("read two files"), Some(&check)).await;
    assert_eq!(r.stop_reason, "cancelled");
    assert!(answered(&loop_.session.messages));
    let ids: std::collections::HashSet<&str> = loop_
        .session
        .messages
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["tool_call_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["c1", "c2"].into_iter().collect());
}

#[tokio::test]
async fn image_turn_routes_to_vision_provider() {
    let main = ScriptedProvider::new(vec![ModelResponse {
        content: "text reply".into(),
        ..Default::default()
    }]);
    let vision = ScriptedProvider::new(vec![ModelResponse {
        content: "vision reply: I see a cat".into(),
        ..Default::default()
    }]);
    let ws = tmpdir("vision");
    let mut loop_ = build(&ws, Box::new(main));
    loop_.vision_provider = Some(Box::new(vision));
    let content = json!([
        {"type": "text", "text": "what's in this image?"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
    ]);
    let r = loop_.run_turn(content, None).await;
    assert_eq!(r.stop_reason, "completed");
    assert_eq!(r.final_text, "vision reply: I see a cat");
}

#[tokio::test]
async fn read_only_calls_run_concurrently() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct SlowReadTool {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }
    #[async_trait(?Send)]
    impl Tool for SlowReadTool {
        fn name(&self) -> &str {
            "slow_read"
        }
        fn description(&self) -> &str {
            "sleeps (test)"
        }
        fn parameters(&self) -> Value {
            json!({"type": "object", "properties": {"i": {"type": "integer"}}})
        }
        fn read_only(&self) -> bool {
            true
        }
        async fn execute(&self, _ctx: &ToolContext, args: &Value) -> String {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            format!(
                "read {}",
                args.get("i").and_then(|v| v.as_i64()).unwrap_or(-1)
            )
        }
    }

    let p = ScriptedProvider::new(vec![
        assistant_toolcall(
            (0..4)
                .map(|i| tc(&format!("c{i}"), "slow_read", json!({"i": i})))
                .collect(),
        ),
        ModelResponse {
            content: "done".into(),
            ..Default::default()
        },
    ]);
    let ws = tmpdir("concurrent");
    let mut loop_ = build(&ws, Box::new(p));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    loop_.tools.register(Box::new(SlowReadTool {
        active,
        peak: peak.clone(),
    }));

    let r = loop_.run_turn(json!("read four things"), None).await;
    assert_eq!(r.stop_reason, "completed");
    assert!(peak.load(Ordering::SeqCst) >= 2);
    let ids: Vec<&str> = loop_
        .session
        .messages
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["tool_call_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["c0", "c1", "c2", "c3"]);
}

#[tokio::test]
async fn custom_scheduler_receives_read_batches_and_serial_barriers() {
    let patch = "*** Begin Patch\n*** Add File: scheduled.txt\n+ok\n*** End Patch";
    let provider = ScriptedProvider::new(vec![
        assistant_toolcall(vec![
            tc("r1", "read_file", json!({"path": "missing-1.txt"})),
            tc("r2", "read_file", json!({"path": "missing-2.txt"})),
            tc("w1", "apply_patch", json!({"patch": patch})),
        ]),
        ModelResponse {
            content: "done".into(),
            ..Default::default()
        },
    ]);
    let serial_calls = Rc::new(Cell::new(0));
    let read_batches = Rc::new(Cell::new(0));
    let scheduler = RecordingScheduler {
        serial_calls: serial_calls.clone(),
        read_batches: read_batches.clone(),
    };
    let ws = tmpdir("custom_scheduler");
    let mut loop_ = build(&ws, Box::new(provider)).with_tool_scheduler(Box::new(scheduler));

    let result = loop_.run_turn(json!("run scheduled calls"), None).await;

    assert_eq!(result.stop_reason, "completed");
    assert_eq!(read_batches.get(), 1);
    assert_eq!(serial_calls.get(), 1);
    assert_eq!(
        std::fs::read_to_string(ws.join("scheduled.txt")).unwrap(),
        "ok\n"
    );
}

#[tokio::test]
async fn write_between_reads_stays_serial_and_ordered() {
    let patch = "*** Begin Patch\n*** Add File: mid.txt\n+x\n*** End Patch";
    let p = ScriptedProvider::new(vec![
        assistant_toolcall(vec![
            tc("r1", "read_file", json!({"path": "none1.txt"})),
            tc("w1", "apply_patch", json!({"patch": patch})),
            tc("r2", "read_file", json!({"path": "none2.txt"})),
        ]),
        ModelResponse {
            content: "done".into(),
            ..Default::default()
        },
    ]);
    let ws = tmpdir("serial");
    let mut loop_ = build(&ws, Box::new(p));
    let r = loop_.run_turn(json!("read write read"), None).await;
    assert_eq!(r.stop_reason, "completed");
    assert_eq!(std::fs::read_to_string(ws.join("mid.txt")).unwrap(), "x\n");
    let ids: Vec<&str> = loop_
        .session
        .messages
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["tool_call_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["r1", "w1", "r2"]);
    assert_eq!(r.tools_used, vec!["read_file", "apply_patch", "read_file"]);
}

#[tokio::test]
async fn stop_interrupts_a_hanging_tool() {
    struct HangingTool;
    #[async_trait(?Send)]
    impl Tool for HangingTool {
        fn name(&self) -> &str {
            "hang"
        }
        fn description(&self) -> &str {
            "blocks forever (test)"
        }
        fn parameters(&self) -> Value {
            json!({"type": "object", "properties": {}})
        }
        async fn execute(&self, _ctx: &ToolContext, _args: &Value) -> String {
            std::future::pending::<()>().await;
            "unreachable".into()
        }
    }

    let p = ScriptedProvider::new(vec![assistant_toolcall(vec![tc("h1", "hang", json!({}))])]);
    let ws = tmpdir("hang");
    let mut loop_ = build(&ws, Box::new(p));
    loop_.tools.register(Box::new(HangingTool));

    let n = Cell::new(0u32);
    let check = move || {
        let v = n.get();
        n.set(v + 1);
        v >= 2
    };
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        loop_.run_turn(json!("do the hang"), Some(&check)),
    )
    .await
    .expect("must finish under 5s");
    assert_eq!(r.stop_reason, "cancelled");
    assert!(loop_
        .session
        .messages
        .iter()
        .any(|m| m["role"] == "tool" && m["tool_call_id"] == "h1"));
}

#[tokio::test]
async fn stop_interrupts_a_hanging_model_request() {
    struct HangingProvider;
    #[async_trait(?Send)]
    impl Provider for HangingProvider {
        fn model(&self) -> &str {
            "hanging"
        }

        async fn chat(&self, _m: &[Value], _t: &[Value], _r: Option<&str>) -> ModelResponse {
            std::future::pending::<ModelResponse>().await
        }
    }

    let ws = tmpdir("hanging_model");
    let mut loop_ = build(&ws, Box::new(HangingProvider));
    let checks = Cell::new(0u32);
    let cancel = || {
        checks.set(checks.get() + 1);
        checks.get() >= 3
    };

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        loop_.run_turn(json!("wait forever"), Some(&cancel)),
    )
    .await
    .expect("cancel must drop the hanging model request");

    assert_eq!(result.stop_reason, "cancelled");
    assert_eq!(result.final_text, "Stopped by user.");
}

#[tokio::test]
async fn turn_deadline_preserves_user_message_and_clears_authority() {
    struct Hanging;
    #[async_trait(?Send)]
    impl Provider for Hanging {
        fn model(&self) -> &str {
            "hanging"
        }
        async fn chat(&self, _: &[Value], _: &[Value], _: Option<&str>) -> ModelResponse {
            std::future::pending().await
        }
    }
    let ws = tmpdir("turn_deadline");
    let mut agent = build(&ws, Box::new(Hanging));
    agent.turn_timeout = Duration::from_millis(60);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        agent.run_turn(json!("keep this task"), None),
    )
    .await
    .expect("turn must terminate");
    assert_eq!(result.stop_reason, "timeout");
    assert!(agent
        .session
        .messages
        .iter()
        .any(|m| m["content"] == "keep this task"));
    assert!(agent
        .session
        .messages
        .iter()
        .any(|m| m["content"] == result.final_text));
    assert!(agent.tools.ctx.active_turn_id.get().is_none());
}

#[tokio::test]
async fn unregistering_pdf_deliverable_validator_allows_finishing_without_pdf() {
    let ws = tmpdir("unregister_pdf_validator");
    let provider = ScriptedProvider::new(vec![ModelResponse {
        content: "已整理好研究摘要。".into(),
        ..Default::default()
    }]);
    let mut loop_ = build(&ws, Box::new(provider));

    assert!(loop_.unregister_deliverable_validator("pdf"));
    assert!(!loop_.unregister_deliverable_validator("pdf"));

    let result = loop_
        .run_turn(json!("调研这些资料，整理成个 PDF 给我"), None)
        .await;

    assert_eq!(result.stop_reason, "completed");
    assert_eq!(result.iterations, 1);
    assert_eq!(result.final_text, "已整理好研究摘要。");
}

#[tokio::test]
async fn custom_deliverable_validator_gates_completion_and_injects_trailing_reminders() {
    use crate::deliverable_validator::{DeliverableCheck, DeliverableValidator};
    use std::path::Path;

    struct CsvDeliverableCheck;
    impl DeliverableCheck for CsvDeliverableCheck {
        fn name(&self) -> &str {
            "csv"
        }

        fn is_satisfied(&self, workspace: &Path) -> bool {
            workspace.join("summary.csv").is_file()
        }

        fn requirement_reminder(&self) -> String {
            "Custom CSV deliverable required: create summary.csv before finishing.".to_string()
        }

        fn rejection_reminder(&self, rejected_attempts: usize) -> String {
            format!("CSV finish rejected; create summary.csv now (rejected attempts: {rejected_attempts}).")
        }
    }

    struct CsvDeliverableValidator;
    impl DeliverableValidator for CsvDeliverableValidator {
        fn name(&self) -> &str {
            "csv"
        }

        fn detect(&self, query: &str, _workspace: &Path) -> Option<Box<dyn DeliverableCheck>> {
            query
                .contains("summary.csv")
                .then(|| Box::new(CsvDeliverableCheck) as Box<dyn DeliverableCheck>)
        }
    }

    struct RecordingScriptedProvider {
        calls: Cell<usize>,
        captured: Rc<RefCell<Vec<Vec<Value>>>>,
    }

    #[async_trait(?Send)]
    impl Provider for RecordingScriptedProvider {
        fn model(&self) -> &str {
            "recording-scripted"
        }

        async fn chat(&self, messages: &[Value], _t: &[Value], _r: Option<&str>) -> ModelResponse {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            self.captured.borrow_mut().push(messages.to_vec());
            match idx {
                0 => ModelResponse {
                    content: "初步总结完成了".into(),
                    ..Default::default()
                },
                1 => assistant_toolcall(vec![tc(
                    "csv-1",
                    "apply_patch",
                    json!({
                        "patch": "*** Begin Patch\n*** Add File: summary.csv\n+k,v\n+a,1\n*** End Patch"
                    }),
                )]),
                _ => ModelResponse {
                    content: "已生成 summary.csv".into(),
                    ..Default::default()
                },
            }
        }
    }

    let ws = tmpdir("custom_csv_deliverable");
    let captured = Rc::new(RefCell::new(Vec::new()));
    let mut loop_ = build(
        &ws,
        Box::new(RecordingScriptedProvider {
            calls: Cell::new(0),
            captured: captured.clone(),
        }),
    );
    loop_
        .register_deliverable_validator(Rc::new(CsvDeliverableValidator))
        .unwrap();

    let result = loop_
        .run_turn(json!("请生成 summary.csv 汇总表"), None)
        .await;

    assert_eq!(result.stop_reason, "completed");
    assert_eq!(result.iterations, 3);
    assert!(ws.join("summary.csv").is_file());
    assert_eq!(result.final_text, "已生成 summary.csv");

    let calls = captured.borrow();
    assert_eq!(calls.len(), 3);

    // Reminder stays in the trailing message, never polluting role=system.
    for (idx, call_messages) in calls.iter().take(2).enumerate() {
        let system_joined: String = call_messages
            .iter()
            .filter(|m| m["role"] == "system")
            .filter_map(|m| m["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !system_joined.contains("Custom CSV deliverable required"),
            "call {idx} leaked deliverable reminder into system prefix"
        );
        let tail = call_messages
            .last()
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        assert!(
            tail.contains("Custom CSV deliverable required"),
            "call {idx} missing trailing requirement reminder: {tail}"
        );
    }

    // Call 2 must carry the rejection reminder; Call 3 (after file exists) must not.
    let call2_tail = calls[1].last().and_then(|m| m["content"].as_str()).unwrap_or("");
    assert!(
        call2_tail.contains("rejected attempts: 1"),
        "call 2 missing rejection reminder: {call2_tail}"
    );
    let call3_tail = calls[2].last().and_then(|m| m["content"].as_str()).unwrap_or("");
    assert!(
        !call3_tail.contains("Custom CSV deliverable required"),
        "call 3 still carried satisfied requirement reminder: {call3_tail}"
    );
    assert!(
        !call3_tail.contains("CSV finish rejected"),
        "call 3 still carried satisfied rejection reminder: {call3_tail}"
    );
}

#[tokio::test]
async fn unregistering_python_language_checker_skips_python_completion_gate() {
    let ws = tmpdir("unregister_python_checker");
    let provider = ScriptedProvider::new(vec![
        assistant_toolcall(vec![tc(
            "py-1",
            "apply_patch",
            json!({"patch": "*** Begin Patch\n*** Add File: bad.py\n+    x = 1\n*** End Patch"}),
        )]),
        ModelResponse {
            content: "All done".into(),
            ..Default::default()
        },
    ]);
    let mut loop_ = build(&ws, Box::new(provider)).with_max_iterations(2);

    assert!(loop_.unregister_language_checker("python"));
    assert!(!loop_.unregister_language_checker("python"));

    let result = loop_.run_turn(json!("Edit the Python file"), None).await;
    assert_eq!(result.stop_reason, "completed");
    assert_eq!(result.iterations, 2);
}

struct JsonLanguageChecker;

impl JsonLanguageChecker {
    fn check_config(ctx: &ToolContext) -> Option<Result<String, String>> {
        let path = ctx.workspace.join("config.json");
        let content = std::fs::read_to_string(&path).ok()?;
        let status = serde_json::from_str::<Value>(&content)
            .map(|_| "passed".to_string())
            .map_err(|err| err.to_string());
        Some(status)
    }
}

#[async_trait(?Send)]
impl crate::language_checker::LanguageChecker for JsonLanguageChecker {
    fn name(&self) -> &str {
        "json"
    }

    async fn recheck(&self, ctx: &ToolContext) -> crate::language_checker::LanguageCheckReport {
        use crate::context_trace::RuntimeProvenance;
        use crate::language_checker::{LanguageCheckRecord, LanguageCheckReport};

        let Some(status) = Self::check_config(ctx) else {
            return LanguageCheckReport::default();
        };
        let path = ctx.workspace.join("config.json");
        let path_str = path.to_string_lossy().to_string();
        let (record_status, text, failure_reason, rejection_message) = match status {
            Ok(_) => (
                "passed".to_string(),
                json!({"path": path_str, "status": "json_valid"}).to_string(),
                None,
                None,
            ),
            Err(err) => (
                "failed".to_string(),
                json!({"path": path_str, "status": "json_syntax_failed", "error": err}).to_string(),
                Some("json_syntax_failed".to_string()),
                Some(format!(
                    "Completion rejected by json checker: {err}. Fix config.json before finishing."
                )),
            ),
        };
        let note = format!("[JSON syntax verification]\n{text}");
        LanguageCheckReport {
            note: Some(note),
            records: vec![LanguageCheckRecord {
                text,
                provenance: Some(RuntimeProvenance {
                    workspace: ctx.workspace.to_string_lossy().to_string(),
                    checker: "json.parse".into(),
                    target_paths: vec![path_str],
                    content_hashes: std::collections::BTreeMap::new(),
                    scope: "json_syntax_only".into(),
                    source_ref: "json_check:config.json".into(),
                }),
                status: record_status,
            }],
            failure_reason,
            rejection_message,
        }
    }

    fn pending_failure(
        &self,
        ctx: &ToolContext,
    ) -> Option<crate::language_checker::PendingLanguageFailure> {
        match Self::check_config(ctx) {
            Some(Err(err)) => Some(crate::language_checker::PendingLanguageFailure {
                reason: "json_syntax_failed".into(),
                budget_notice: format!("JSON verification remains unresolved: {err}."),
            }),
            _ => None,
        }
    }
}

#[tokio::test]
async fn custom_language_checker_blocks_completion_records_provenance_and_passes_after_fix() {
    struct JsonScriptProvider {
        calls: Cell<usize>,
        captured: Rc<RefCell<Vec<Vec<Value>>>>,
    }

    #[async_trait(?Send)]
    impl Provider for JsonScriptProvider {
        fn model(&self) -> &str {
            "json-scripted"
        }

        async fn chat(&self, messages: &[Value], _t: &[Value], _r: Option<&str>) -> ModelResponse {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            self.captured.borrow_mut().push(messages.to_vec());
            match idx {
                0 => assistant_toolcall(vec![tc(
                    "j-1",
                    "apply_patch",
                    json!({
                        "patch": "*** Begin Patch\n*** Add File: config.json\n+{invalid\n*** End Patch"
                    }),
                )]),
                1 => ModelResponse {
                    content: "done".into(),
                    ..Default::default()
                },
                2 => assistant_toolcall(vec![tc(
                    "j-2",
                    "apply_patch",
                    json!({
                        "patch": "*** Begin Patch\n*** Update File: config.json\n-{invalid\n+{\"ok\": true}\n*** End Patch"
                    }),
                )]),
                _ => ModelResponse {
                    content: "fixed".into(),
                    ..Default::default()
                },
            }
        }
    }

    let ws = tmpdir("custom_json_checker");
    let captured = Rc::new(RefCell::new(Vec::new()));
    let tools = ToolRegistry::new(ToolContext::new(
        ws.clone(),
        SandboxPolicy::new(WORKSPACE_WRITE, &ws),
    ));
    let session = Session::with_log("system prompt", Some(ws.join("s.jsonl")));
    let mut agent = AgentLoop::new(
        Box::new(JsonScriptProvider {
            calls: Cell::new(0),
            captured: captured.clone(),
        }),
        tools,
        session,
    )
    .with_max_iterations(5);
    agent
        .register_language_checker(Rc::new(JsonLanguageChecker))
        .unwrap();

    let result = agent.run_turn(json!("update config.json"), None).await;
    assert_eq!(result.stop_reason, "completed");
    assert_eq!(result.iterations, 4);
    assert_eq!(result.final_text, "fixed");

    let calls = captured.borrow();
    assert_eq!(calls.len(), 4);
    let call2_sys: String = calls[2]
        .iter()
        .filter(|m| m["role"] == "system")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!call2_sys.contains("Completion rejected by json checker"));
    let call2_tail = calls[2].last().and_then(|m| m["content"].as_str()).unwrap_or("");
    assert!(
        call2_tail.contains("Completion rejected by json checker"),
        "expected trailing json rejection reminder, got: {call2_tail}"
    );

    let records = agent.session.trace_store().unwrap().records();
    assert!(records.iter().any(|r| {
        r.kind == crate::context_trace::SourceKind::RuntimeVerification
            && r.runtime
                .as_ref()
                .is_some_and(|rt| rt.checker == "json.parse")
            && r.status.as_deref() == Some("failed")
    }));
    assert!(records.iter().any(|r| {
        r.kind == crate::context_trace::SourceKind::RuntimeVerification
            && r.runtime
                .as_ref()
                .is_some_and(|rt| rt.checker == "json.parse")
            && r.status.as_deref() == Some("passed")
    }));
}

#[tokio::test]
async fn custom_language_checker_overrides_budget_stop_reason_and_notice() {
    let ws = tmpdir("custom_json_checker_budget");
    let provider = ScriptedProvider::new(vec![
        assistant_toolcall(vec![tc(
            "j-1",
            "apply_patch",
            json!({
                "patch": "*** Begin Patch\n*** Add File: config.json\n+{invalid\n*** End Patch"
            }),
        )]),
        ModelResponse {
            content: "done".into(),
            ..Default::default()
        },
    ]);
    let mut agent = build(&ws, Box::new(provider)).with_max_iterations(2);
    agent
        .register_language_checker(Rc::new(JsonLanguageChecker))
        .unwrap();

    let result = agent.run_turn(json!("write config.json"), None).await;
    assert_eq!(result.stop_reason, "json_syntax_failed");
    assert!(
        result.final_text.contains("JSON verification remains unresolved"),
        "{}",
        result.final_text
    );
}
