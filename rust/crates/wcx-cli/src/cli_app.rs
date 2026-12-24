use super::*;

pub(crate) async fn run(args: Args) -> i32 {
    let cfg = match load_cli_config(&args) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("wcx: config error: {error}");
            return 1;
        }
    };
    if args.daemon {
        if let Err(error) = validate_daemon_cli_config(&cfg, &args) {
            eprintln!("wcx: {error}");
            return 1;
        }
        return crate::daemon::run_daemon(&args, &cfg).await;
    }
    if let Some(exit) = early_exit(&cfg, &args).await {
        return exit;
    }
    let (runtime, mut tools, system_prompt, base_prompt) = match build_registry(&cfg, &args) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("wcx: {error}");
            return 1;
        }
    };
    if args.dump_genome {
        print!(
            "{}",
            dump_genome_toml(&base_prompt, &tools.ctx.tool_catalog.borrow())
        );
        return 0;
    }
    let mut mcp_tool_names = match attach_mcp(&cfg, args.mcp, &mut tools).await {
        Ok(names) => names,
        Err(error) => {
            eprintln!("mcp: {error}");
            return 1;
        }
    };
    let (mut agent, mut recorder) = match open_agent(&cfg, &args, &runtime, tools, system_prompt) {
        Ok(started) => started,
        Err(error) => {
            eprintln!("wcx: {error}");
            return 1;
        }
    };
    if let Some(prompt) = &args.prompt {
        return run_prompt(&args, cfg, prompt, &mut agent, &mut recorder).await;
    }
    repl(&mut agent, &cfg, &mut recorder, &mut mcp_tool_names).await;
    0
}

fn load_cli_config(args: &Args) -> Result<Config, String> {
    let workspace = args
        .workspace
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    load_config(Overrides {
        workspace: Some(workspace),
        model: args.model.clone(),
        sandbox_mode: args.sandbox.clone(),
        approval_policy: args.approval.clone(),
        max_iterations: args.max_iterations,
        max_tool_calls: args.max_tool_calls,
        max_parallel_tool_calls: args.max_parallel_tool_calls,
        context_edit_enabled: args.disable_context_edit.then_some(false),
        context_edit_max_chars: args.context_edit_max_chars,
        context_edit_keep_recent_messages: args.context_edit_keep_recent_messages,
        context_edit_max_tool_result_chars: args.context_edit_max_tool_result_chars,
        profile: args.profile.clone(),
        ..Default::default()
    })
    .map_err(|error| error.to_string())
}

async fn early_exit(cfg: &Config, args: &Args) -> Option<i32> {
    if args.history {
        return Some(match protocol_history(20) {
            Ok(history) => {
                println!("{history}");
                0
            }
            Err(error) => {
                eprintln!("wcx: history error: {error}");
                1
            }
        });
    }
    if let Err(error) = validate_cli_config(cfg, args) {
        eprintln!("wcx: {error}");
        return Some(1);
    }
    if args.os_sandbox_setup {
        let mut paths = vec![cfg.workspace.clone()];
        paths.extend(cfg.writable_roots.iter().cloned());
        return Some(os_sandbox_setup(&paths));
    }
    if let Some(good) = args.outcome_label {
        return Some(record_outcome_label_cli(cfg, good));
    }
    if args.outcomes {
        return Some(print_outcomes_cli(cfg, args));
    }
    if let Some(action) = &args.memory_review {
        let memory = MemoryStore::new(cfg.workspace.join(".wcx").join("memory"));
        println!("{}", memory.review_command(action));
        return Some(0);
    }
    if !args.memory_merge {
        return None;
    }
    let memory = MemoryStore::new(cfg.workspace.join(".wcx").join("memory"));
    let summarizer = memory_summarizer(cfg);
    Some(
        match memory.summarize_consolidate(&summarizer, 0.85).await {
            Ok(count) => {
                println!("memory: folded {count} near-duplicate note(s) via the LLM.");
                let pending = memory.review_items().len();
                if pending > 0 {
                    println!(
                        "memory: {pending} item(s) await human review; run `wcx --memory-review`."
                    );
                }
                0
            }
            Err(error) => {
                eprintln!("memory merge failed: {error}");
                1
            }
        },
    )
}

/// Let the AppContainer query the volume roots under `paths` (cmd's `del` and
/// `dir` need it), asking for administrator rights once for all of them.
#[cfg(windows)]
fn os_sandbox_setup(paths: &[std::path::PathBuf]) -> i32 {
    use wcx_tools::appcontainer::{
        grant_volume_roots_elevated, shared, volume_root, volume_root_ready,
    };

    let container = match shared() {
        Ok(container) => container,
        Err(error) => {
            eprintln!("wcx: {error}");
            return 1;
        }
    };
    let mut missing: Vec<std::path::PathBuf> = Vec::new();
    let mut seen: Vec<std::path::PathBuf> = Vec::new();
    for path in paths {
        let root = match volume_root(path) {
            Ok(root) => root,
            Err(error) => {
                eprintln!("wcx: cannot find the drive of {}: {error}", path.display());
                return 1;
            }
        };
        if seen.contains(&root) {
            continue;
        }
        seen.push(root.clone());
        match volume_root_ready(container, &root) {
            Ok(true) => println!("os-sandbox: {} is already set up.", root.display()),
            Ok(false) => missing.push(root),
            Err(error) => {
                eprintln!(
                    "wcx: cannot read the permissions of {}: {error}",
                    root.display()
                );
                return 1;
            }
        }
    }
    if missing.is_empty() {
        println!("os-sandbox: nothing to do.");
        return 0;
    }
    let list: Vec<String> = missing.iter().map(|r| r.display().to_string()).collect();
    println!(
        "os-sandbox: granting the WatchCat sandbox SYNCHRONIZE on {} — confirm the administrator prompt.",
        list.join(", ")
    );
    if let Err(error) = grant_volume_roots_elevated(container, &missing) {
        eprintln!("wcx: os-sandbox setup failed: {error}");
        return 1;
    }
    for root in &missing {
        if !volume_root_ready(container, root).unwrap_or(false) {
            eprintln!(
                "wcx: {} still has no grant for the sandbox.",
                root.display()
            );
            return 1;
        }
    }
    println!("os-sandbox: done; cmd's del and dir now work inside the sandbox.");
    0
}

#[cfg(not(windows))]
fn os_sandbox_setup(_paths: &[std::path::PathBuf]) -> i32 {
    println!("os-sandbox: nothing to do; this setup is only needed on Windows.");
    0
}

fn record_outcome_label_cli(cfg: &Config, good: bool) -> i32 {
    let db_path = workspace_events_db_path(&cfg.workspace, None);
    let store = match ContextStore::open(db_path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("wcx: cannot open workspace events store: {error}");
            return 1;
        }
    };
    let outcomes = match load_outcomes_and_followups(&store, None) {
        Ok((outcomes, _)) => outcomes,
        Err(error) => {
            eprintln!("wcx: cannot load outcomes: {error}");
            return 1;
        }
    };
    let Some(target) = outcomes
        .into_iter()
        .rev()
        .find(|o| o.role == wcx_core::TaskRole::Primary)
    else {
        eprintln!("wcx: no previous primary task outcome found to label");
        return 1;
    };
    let mut memory = MemoryStore::new(cfg.workspace.join(".wcx").join("memory"));
    memory.set_feedback_mode(&cfg.feedback_memory);
    let ws_str = cfg.workspace.to_string_lossy().to_string();
    match wcx_core::record_followup(
        &store,
        &ws_str,
        &target,
        wcx_core::FollowupSignal::Label { good, note: None },
        Some(MemoryFeedback {
            store: &memory,
            mode: &cfg.feedback_memory,
        }),
    ) {
        Ok(_) => {
            println!(
                "Recorded outcome label ({}) for task {}.",
                if good { "good" } else { "bad" },
                target.task_id
            );
            0
        }
        Err(error) => {
            eprintln!("wcx: {error}");
            1
        }
    }
}

fn print_outcomes_cli(cfg: &Config, args: &Args) -> i32 {
    let since_str = args.since.as_deref().unwrap_or("30d");
    let since_ms = match parse_since_duration_ms(since_str) {
        Ok(dur_ms) => {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            Some(now_ms.saturating_sub(dur_ms))
        }
        Err(error) => {
            eprintln!("wcx: {error}");
            return 1;
        }
    };
    let group_by: Vec<String> = args
        .by
        .as_deref()
        .unwrap_or("category,model,policy")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let db_path = workspace_events_db_path(&cfg.workspace, None);
    let (outcomes, followups) = match ContextStore::open(db_path)
        .and_then(|store| load_outcomes_and_followups(&store, since_ms))
    {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("wcx: cannot open workspace events store: {error}");
            return 1;
        }
    };
    let report = build_outcome_report(&outcomes, &followups, since_str, &group_by);
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json_text) => {
                println!("{json_text}");
                0
            }
            Err(error) => {
                eprintln!("wcx: json serialization error: {error}");
                1
            }
        }
    } else {
        println!("{}", format_outcome_report(&report));
        0
    }
}

fn validate_cli_config(cfg: &Config, args: &Args) -> Result<(), String> {
    cfg.validate().map_err(|error| error.to_string())?;
    validate_permission_mode_arg(args)
}

fn validate_daemon_cli_config(cfg: &Config, args: &Args) -> Result<(), String> {
    let mut probe = cfg.clone();
    if probe.api_key.is_empty() {
        probe.api_key = "daemon-deferred-per-workspace".to_string();
    }
    probe.validate().map_err(|error| error.to_string())?;
    validate_permission_mode_arg(args)
}

fn validate_permission_mode_arg(args: &Args) -> Result<(), String> {
    if let Some(mode) = args.permission_mode.as_deref() {
        if !VALID_PERMISSION_MODES.contains(&mode) {
            return Err(format!(
                "invalid --permission-mode {mode:?}; expected one of {VALID_PERMISSION_MODES:?}"
            ));
        }
    }
    Ok(())
}

fn build_registry(
    cfg: &Config,
    args: &Args,
) -> Result<
    (
        ConfiguredHarnessRuntime,
        wcx_core::ToolRegistry,
        String,
        String,
    ),
    String,
> {
    let runtime_profile = runtime_profile_for_args(cfg, args);
    let mut memory_store = MemoryStore::new(cfg.workspace.join(".wcx").join("memory"));
    memory_store.set_feedback_mode(&cfg.feedback_memory);
    let memory = Rc::new(memory_store);
    let _ = memory.consolidate(0.85);
    let genome = Genome::from_env();
    if !genome.is_empty() {
        eprintln!(
            "[wcx] WCX_GENOME active: system_prompt={}, tool_desc overrides={}",
            genome.system_prompt.is_some(),
            genome.tool_desc.len()
        );
    }
    let base_prompt = genome.base_system_prompt(SYSTEM_PROMPT).to_string();
    let plan_note = if runtime_profile.permissions.plan_mode {
        PLAN_MODE_NOTE.to_string()
    } else {
        String::new()
    };
    let mut hooks = cfg.hooks.clone();
    hooks.extend(
        discover_codex_hooks(&cfg.workspace)
            .map_err(|error| format!("Codex 插件 Hooks 加载失败: {error}"))?,
    );
    let global_dir = wcx_core::default_global_watchcat_dir();
    let personal_profile = Rc::new(wcx_core::load_personal_profile(&global_dir));
    let global_memory =
        wcx_core::GlobalMemoryStore::open(wcx_core::global_memory_db_path(&global_dir))
            .ok()
            .map(Rc::new);
    let mut sources = RuntimeContextSources::new(
        load_project_instructions(&cfg.workspace, 16_000),
        discover_skills(&cfg.workspace),
        plan_note,
    )
    .with_memory(memory)
    .with_personal_profile(personal_profile)
    .with_hooks(hooks)
    .with_genome(genome);
    if let Some(gm) = global_memory {
        sources = sources.with_global_memory(gm);
    }
    let runtime = ConfiguredHarnessRuntime::new(cfg.clone(), cfg.model.clone(), runtime_profile);
    let tools = runtime
        .build_tools(
            cfg.workspace.clone(),
            sources,
            RuntimeHostBindings::default(),
        )
        .map_err(|error| format!("Harness 配置错误: {error}"))?;
    let system_prompt = tools
        .service::<ContextServiceDescriptor>("context")
        .ok_or_else(|| "Harness Context 服务未启用".to_string())?
        .assemble(base_prompt.clone());
    Ok((runtime, tools, system_prompt, base_prompt))
}

pub(crate) async fn attach_mcp(
    cfg: &Config,
    enabled: bool,
    tools: &mut wcx_core::ToolRegistry,
) -> Result<Vec<String>, String> {
    if !enabled {
        return Ok(Vec::new());
    }
    let mut servers = load_mcp_servers();
    let plugin_servers = discover_codex_mcp_servers(&cfg.workspace)
        .map_err(|error| format!("Codex 插件资源加载失败: {error}"))?;
    servers.extend(plugin_servers);
    if servers.is_empty() {
        eprintln!("mcp: --mcp set but no servers found in ~/.watchcat/mcp.toml");
    }
    let prepared = prepare_configured_mcp_tools(&servers).await;
    report_mcp_server_failures(&prepared.failures);
    if !servers.is_empty() && prepared.successful_servers == 0 {
        eprintln!(
            "mcp: all {} configured server(s) failed; continuing without MCP tools",
            servers.len()
        );
        return Ok(Vec::new());
    }
    match tools.replace_tools(&[], prepared.tools) {
        Ok(names) => {
            tools.replace_service(
                "mcp",
                Rc::new(McpServiceDescriptor {
                    enabled: true,
                    configured_servers: servers.len(),
                    active_tools: names.len(),
                }),
            );
            eprintln!(
                "mcp: {} server(s), {} tool(s) registered",
                servers.len(),
                names.len()
            );
            Ok(names)
        }
        Err(error) => {
            eprintln!("mcp: registration rejected: {error}");
            Ok(Vec::new())
        }
    }
}

fn open_agent(
    cfg: &Config,
    args: &Args,
    runtime: &ConfiguredHarnessRuntime,
    tools: wcx_core::ToolRegistry,
    system_prompt: String,
) -> Result<(AgentLoop, SessionRecorder), String> {
    let recorder = SessionRecorder::open(cfg.workspace.clone(), args.resume)
        .map_err(|error| format!("thread store error: {error}"))?;
    let log_path = recorder.log_path();
    let session = match recorder.model_context() {
        Some(messages) => Session::fork(system_prompt, messages, Some(log_path)),
        None => Session::with_log(system_prompt, Some(log_path)),
    };
    let restored_count = session.restored_count;
    let mut agent = runtime
        .profile()
        .clone()
        .apply(AgentLoop::from_runtime_services(tools, session)?);
    agent.feedback_memory_mode = cfg.feedback_memory.clone();
    agent.verification.apply_setting(&cfg.jev_mode);
    if args.resume {
        if restored_count > 0 {
            eprintln!("resumed {restored_count} message(s) from the workspace session log.");
        } else {
            eprintln!("no previous workspace session log found; starting fresh.");
        }
    }
    Ok((agent, recorder))
}

async fn run_prompt(
    args: &Args,
    cfg: Config,
    prompt: &str,
    agent: &mut AgentLoop,
    recorder: &mut SessionRecorder,
) -> i32 {
    let expanded = expand_file_mentions(prompt, &cfg.workspace);
    checkpoint_before_turn(&cfg.workspace, &expanded);
    if args.orchestrate {
        if !args.images.is_empty() {
            eprintln!("wcx: --image is ignored with --orchestrate (text-only path).");
        }
        return run_orchestrated(cfg, &expanded, recorder).await;
    }
    if let Err(error) = validate_attachments(&agent.tools, &args.images) {
        eprintln!("wcx: {error}");
        return 1;
    }
    let user_input = match build_image_user_input(&expanded, &args.images) {
        Ok(input) => input,
        Err(error) => {
            eprintln!("wcx: {error}");
            return 1;
        }
    };
    let turn_id = match recorder.start_turn(&expanded) {
        Ok(turn_id) => turn_id,
        Err(error) => {
            eprintln!("wcx: cannot start turn: {error}");
            return 1;
        }
    };
    let result = agent.run_turn(user_input, None).await;
    if let Err(error) = recorder.finish_turn(&turn_id, &result, agent) {
        eprintln!("wcx: cannot persist turn: {error}");
        return 1;
    }
    println!("{}", result.final_text);
    emit_usage_line(&result.usage);
    turn_exit_code(&result.stop_reason)
}

fn turn_exit_code(reason: &str) -> i32 {
    i32::from(reason != "completed")
}

#[cfg(test)]
mod exit_tests {
    #[test]
    fn incomplete_turns_return_failure() {
        for reason in [
            "task_budget",
            "compile_failed",
            "verification_failed",
            "cancelled",
            "error",
            "timeout",
        ] {
            assert_eq!(super::turn_exit_code(reason), 1, "{reason}");
        }
        assert_eq!(super::turn_exit_code("completed"), 0);
    }
}
