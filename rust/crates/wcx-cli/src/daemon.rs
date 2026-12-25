//! Headless Personal Agent background patrol daemon (`wcx daemon`).
//!
//! Reuses `wcx_core::poll_workspace_connectors`, `wcx_app_server::plan_due_background_wakes`,
//! `GoalRoundDriver::reserve_triggered`, and `AgentLoop::run_triggered_goal_round` so
//! `Schedule` and `EventWatch` goals continue staging `.wcx/inbox` drafts even when
//! the Tauri desktop GUI is closed.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::Serialize;
use serde_json::{json, Value};
use wcx_app_server::{
    plan_due_background_wakes, AppServer, GoalRoundDriveOutcome, GoalRoundDriver,
    TriggeredGoalDriveOutcome,
};
use wcx_config::{load_config, AgentMailConfig, Config, FeishuConfig, Overrides};
use wcx_core::{
    admit_feishu_message, admit_inbound_mail, build_digest_mail_report,
    default_global_watchcat_dir, discover_codex_hooks, discover_skills,
    evaluate_delivery_posture_for_workspace, format_mail_attachments_context,
    global_memory_db_path, list_pending_inbox_draft_summaries, load_agent_mail_state,
    load_feishu_state, load_personal_profile, load_workspace_instructions, new_session_id,
    poll_workspace_connectors, resolve_inbox_draft_from_mail, sanitize_mail_dir_segment,
    save_agent_mail_state, save_feishu_state, ActionReceipt, AgentLoop, ApprovalDecision,
    ApprovalHandler, ApprovalRequest, ConfiguredHarnessRuntime, ContextServiceDescriptor,
    DeliveryPosture, FeedTransport, FeishuAdmissionOutcome, FeishuCommandKind,
    FeishuEgressTransport, FeishuIngressTransport, FeishuOutboundReply, FeishuRejectReason,
    FeishuState, Genome, GlobalMemoryStore, GoalToolService, MailAdmissionOutcome,
    MailAttachmentRef, MailCommandKind, MailEgressTransport, MailIngressTransport,
    MailRejectReason, MemoryStore, OutboundMailReport, Provider, RuntimeContextSources,
    RuntimeHostBindings, Session, SessionGrants, TaskCategory, UserQuestionHandler,
    UserQuestionRequest,
};
use wcx_protocol::{
    ClientRequest, ExecutionMode, GoalActivation, GoalBlockReason, GoalPhase, GoalRef, GoalView,
    GoalWakePolicy, ItemId, ResponsePayload, ThreadId, ThreadItem, TurnId, TurnStatus,
    TurnUsage as ProtocolTurnUsage,
};
use wcx_thread_store::{default_thread_store_path, JsonThreadStore};

use crate::args::Args;
use crate::cli_app::attach_mcp;
use crate::feishu_transport::LarkCliTransport;
use crate::mail_transport::LiveMailTransport;
use crate::runtime_support::runtime_profile_for_args;
use crate::{PLAN_MODE_NOTE, SYSTEM_PROMPT};

pub(crate) const DEFAULT_DAEMON_INTERVAL_SECS: u64 = 15;

pub(crate) type ProviderFactoryOverride<'a> = &'a dyn Fn(&Config) -> Box<dyn Provider>;

/// Blocking `reqwest` feed reader for remote `MailPoll` / `CalendarPoll` connectors.
pub(crate) struct CliReqwestFeedTransport;

impl FeedTransport for CliReqwestFeedTransport {
    fn fetch_text(&self, url: &str, auth_env: Option<&str>) -> Result<String, String> {
        let token = match auth_env.map(str::trim).filter(|s| !s.is_empty()) {
            Some(var_name) => Some(
                std::env::var(var_name)
                    .map_err(|_| format!("environment variable {var_name} is not set"))?,
            ),
            None => None,
        };
        let url = url.to_string();
        std::thread::spawn(move || -> Result<String, String> {
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent("WatchCat-PA-Daemon/0.1")
                .build()
                .map_err(|e| format!("failed to initialize HTTP feed client: {e}"))?;
            let mut req = client.get(&url);
            if let Some(secret) = token.filter(|t| !t.trim().is_empty()) {
                req = req.bearer_auth(secret.trim());
            }
            let resp = req
                .send()
                .map_err(|e| format!("failed to fetch connector feed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("connector feed returned HTTP {}", resp.status()));
            }
            resp.text()
                .map_err(|e| format!("failed to read connector feed response: {e}"))
        })
        .join()
        .map_err(|_| "HTTP connector thread panicked".to_string())?
    }
}

struct UnattendedCliApprover;
struct UnattendedCliQuestioner;

#[async_trait(?Send)]
impl ApprovalHandler for UnattendedCliApprover {
    async fn request(&self, _req: ApprovalRequest) -> ApprovalDecision {
        ApprovalDecision::Deny
    }
}

#[async_trait(?Send)]
impl UserQuestionHandler for UnattendedCliQuestioner {
    async fn request(&self, _request: UserQuestionRequest) -> Option<String> {
        None
    }
}

struct DaemonGoalToolService {
    app_server: Arc<AppServer<JsonThreadStore>>,
    thread_id: ThreadId,
}

impl DaemonGoalToolService {
    fn dispatch(&self, request: ClientRequest) -> Result<GoalView, String> {
        let outcome = self
            .app_server
            .dispatch(request)
            .map_err(|error| error.to_string())?;
        match outcome.response.payload {
            ResponsePayload::Goal(Some(goal)) => Ok(goal),
            ResponsePayload::Goal(None) => Err("current goal was not found".into()),
            _ => Err("App Server returned an unexpected goal response".into()),
        }
    }
}

impl GoalToolService for DaemonGoalToolService {
    fn get(&self) -> Result<Option<GoalView>, String> {
        let outcome = self
            .app_server
            .dispatch(ClientRequest::GoalRead {
                thread_id: self.thread_id.clone(),
            })
            .map_err(|error| error.to_string())?;
        match outcome.response.payload {
            ResponsePayload::Goal(goal) => Ok(goal),
            _ => Err("App Server returned an unexpected goal response".into()),
        }
    }

    fn create(&self, objective: String, max_goal_rounds: u32) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalCreate {
            thread_id: self.thread_id.clone(),
            objective,
            max_goal_rounds,
        })
    }

    fn edit(
        &self,
        goal: GoalRef,
        objective: String,
        max_goal_rounds: u32,
    ) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalEdit {
            thread_id: self.thread_id.clone(),
            goal,
            objective,
            max_goal_rounds,
        })
    }

    fn configure_wake(
        &self,
        goal: GoalRef,
        wake_policy: GoalWakePolicy,
        max_rounds_per_day: Option<u32>,
    ) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalConfigureWake {
            thread_id: self.thread_id.clone(),
            goal,
            wake_policy,
            max_rounds_per_day,
        })
    }

    fn pause(&self, goal: GoalRef) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalPause {
            thread_id: self.thread_id.clone(),
            goal,
        })
    }

    fn resume(&self, goal: GoalRef) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalResume {
            thread_id: self.thread_id.clone(),
            goal,
        })
    }

    fn complete(&self, goal: GoalRef) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalComplete {
            thread_id: self.thread_id.clone(),
            goal,
        })
    }

    fn block(&self, goal: GoalRef, reason: GoalBlockReason) -> Result<GoalView, String> {
        self.dispatch(ClientRequest::GoalBlock {
            thread_id: self.thread_id.clone(),
            goal,
            reason,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DaemonWakeOutcome {
    pub thread_id: String,
    pub workspace: String,
    pub goal_id: String,
    pub round: u32,
    pub trigger_source: String,
    pub event_digest: String,
    pub stop_reason: String,
    pub staged_drafts: usize,
    pub final_text: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub recommended_posture: String,
    pub effective_posture: String,
    pub posture_shadow_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DaemonCycleReport {
    pub now_ms: i64,
    pub eligible_goals: usize,
    pub newly_armed_goals: usize,
    pub polled_workspaces: usize,
    pub polled_connectors: usize,
    pub emitted_connector_events: usize,
    pub connector_errors: Vec<String>,
    pub planned_wakes: usize,
    pub executed_wakes: Vec<DaemonWakeOutcome>,
    pub suppressed_wakes: usize,
    pub failed_wakes: usize,
    pub mail_polled: usize,
    pub mail_admitted: usize,
    pub mail_rejected_security: usize,
    pub mail_commands_executed: usize,
    pub mail_drafts_resolved: usize,
    pub mail_reports_sent: usize,
    pub mail_errors: Vec<String>,
    pub feishu_received: usize,
    pub feishu_admitted: usize,
    pub feishu_rejected_security: usize,
    pub feishu_commands_executed: usize,
    pub feishu_drafts_resolved: usize,
    pub feishu_replies_sent: usize,
    pub feishu_errors: Vec<String>,
}

pub(crate) async fn run_daemon(args: &Args, base_cfg: &Config) -> i32 {
    let store_path = default_thread_store_path();
    let store = match JsonThreadStore::open(&store_path) {
        Ok(store) => Arc::new(store),
        Err(error) => {
            eprintln!(
                "wcx: failed to open thread store {}: {error}",
                store_path.display()
            );
            return 1;
        }
    };
    let app_server = Arc::new(AppServer::new(store, daemon_now_millis));
    let workspace_filter = if args.all_workspaces {
        None
    } else {
        args.workspace.clone()
    };
    let fallback_workspace = (!base_cfg.workspace.as_os_str().is_empty())
        .then(|| base_cfg.workspace.clone())
        .or_else(|| std::env::current_dir().ok());
    let extra_workspace = match &workspace_filter {
        Some(ws) => Some(ws.clone()),
        None => fallback_workspace,
    };

    let mail_transport = base_cfg
        .agent_mail
        .enabled
        .then(|| LiveMailTransport::from_config(base_cfg.agent_mail.clone()));
    let mail_io = mail_transport
        .as_ref()
        .map(|t| (&base_cfg.agent_mail, t as &dyn MailIngressTransport, t as &dyn MailEgressTransport));

    let feishu_transport = base_cfg
        .feishu
        .enabled
        .then(|| LarkCliTransport::new(base_cfg.feishu.clone()));
    let feishu_io = feishu_transport.as_ref().map(|t| {
        (
            &base_cfg.feishu,
            t as &dyn FeishuIngressTransport,
            t as &dyn FeishuEgressTransport,
        )
    });

    if args.daemon_once {
        match run_daemon_cycle_with_channels(
            &app_server,
            args,
            workspace_filter.as_deref(),
            extra_workspace.as_deref(),
            &CliReqwestFeedTransport,
            mail_io,
            feishu_io,
            daemon_now_millis(),
            None,
        )
        .await
        {
            Ok(report) => {
                if args.json {
                    match serde_json::to_string_pretty(&report) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("wcx: failed to serialize daemon report: {error}");
                            return 1;
                        }
                    }
                } else {
                    println!("{}", format_daemon_cycle_report(&report));
                }
                i32::from(report.failed_wakes > 0)
            }
            Err(error) => {
                eprintln!("wcx: daemon cycle failed: {error}");
                1
            }
        }
    } else {
        let interval_secs = args
            .daemon_interval_secs
            .unwrap_or(DEFAULT_DAEMON_INTERVAL_SECS)
            .max(1);
        let scope_desc = match &workspace_filter {
            Some(ws) => ws.display().to_string(),
            None => "all active workspaces".to_string(),
        };
        eprintln!(
            "[wcx-daemon] started (interval={interval_secs}s, scope={scope_desc}) — Ctrl+C to stop."
        );
        let (mail_wake_tx, mut mail_wake_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let _mail_watch_guard = mail_transport
            .as_ref()
            .and_then(|t| t.spawn_watch_listener(mail_wake_tx));
        let mut has_mail_watch = _mail_watch_guard.is_some();
        if has_mail_watch {
            eprintln!("[wcx-daemon] agently-cli +watch real-time mail listener active.");
        }

        let (feishu_wake_tx, mut feishu_wake_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let _feishu_watch_guard = feishu_transport
            .as_ref()
            .and_then(|t| t.spawn_watch_listener(feishu_wake_tx));
        let mut has_feishu_watch = _feishu_watch_guard.is_some();
        if has_feishu_watch {
            eprintln!("[wcx-daemon] lark-cli Feishu real-time listener active.");
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut first_tick = true;
        loop {
            let (force_mail_poll, _force_feishu_poll) = tokio::select! {
                _ = ticker.tick() => (false, false),
                recv = mail_wake_rx.recv(), if has_mail_watch => {
                    if recv.is_some() {
                        // Coalesce burst watch events into one cycle.
                        while mail_wake_rx.try_recv().is_ok() {}
                        (true, false)
                    } else {
                        has_mail_watch = false;
                        (false, false)
                    }
                }
                recv = feishu_wake_rx.recv(), if has_feishu_watch => {
                    if recv.is_some() {
                        while feishu_wake_rx.try_recv().is_ok() {}
                        (false, true)
                    } else {
                        has_feishu_watch = false;
                        (false, false)
                    }
                }
            };
            let now_ms = daemon_now_millis();
            match run_daemon_cycle_with_channels_opts(
                &app_server,
                args,
                workspace_filter.as_deref(),
                extra_workspace.as_deref(),
                &CliReqwestFeedTransport,
                mail_io,
                feishu_io,
                now_ms,
                force_mail_poll,
                None,
            )
            .await
            {
                Ok(report) => {
                    let has_activity = first_tick
                        || report.newly_armed_goals > 0
                        || report.emitted_connector_events > 0
                        || !report.connector_errors.is_empty()
                        || report.planned_wakes > 0
                        || report.failed_wakes > 0
                        || report.mail_admitted > 0
                        || report.mail_rejected_security > 0
                        || report.mail_reports_sent > 0
                        || !report.mail_errors.is_empty()
                        || report.feishu_admitted > 0
                        || report.feishu_rejected_security > 0
                        || report.feishu_replies_sent > 0
                        || !report.feishu_errors.is_empty();
                    if has_activity {
                        eprintln!("{}", format_daemon_cycle_report(&report));
                    }
                    first_tick = false;
                }
                Err(error) => {
                    eprintln!("[wcx-daemon] cycle error: {error}");
                }
            }
        }
    }
}

/// Execute one complete headless patrol cycle:
/// 1. Discover durable `Active` `Schedule` / `EventWatch` goals from `JsonThreadStore`
///    and restore process-local `GoalActivation::Armed` authority via `GoalResume`.
/// 2. Poll due `.wcx/connectors.json` connectors across active workspaces, enqueueing
///    delta `.wcx/triggers/*.json` events.
/// 3. Plan due scheduled and event-triggered wakes via `plan_due_background_wakes`.
/// 4. Reserve and execute at most one unattended `run_triggered_goal_round` per wake.
pub(crate) async fn run_daemon_cycle(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace_filter: Option<&Path>,
    extra_connector_workspace: Option<&Path>,
    transport: &dyn FeedTransport,
    now_ms: i64,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) -> Result<DaemonCycleReport, String> {
    run_daemon_cycle_with_mail(
        app_server,
        args,
        workspace_filter,
        extra_connector_workspace,
        transport,
        None,
        now_ms,
        provider_override,
    )
    .await
}

/// Same as [`run_daemon_cycle`] with optional Agent Mail IMAP/SMTP/agently_cli remote control loop.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_daemon_cycle_with_mail(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace_filter: Option<&Path>,
    extra_connector_workspace: Option<&Path>,
    transport: &dyn FeedTransport,
    mail_io: Option<(&AgentMailConfig, &dyn MailIngressTransport, &dyn MailEgressTransport)>,
    now_ms: i64,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) -> Result<DaemonCycleReport, String> {
    run_daemon_cycle_with_channels_opts(
        app_server,
        args,
        workspace_filter,
        extra_connector_workspace,
        transport,
        mail_io,
        None,
        now_ms,
        false,
        provider_override,
    )
    .await
}

/// Same as [`run_daemon_cycle_with_mail`] with optional Feishu (`lark-cli`) real-time channel.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_daemon_cycle_with_channels(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace_filter: Option<&Path>,
    extra_connector_workspace: Option<&Path>,
    transport: &dyn FeedTransport,
    mail_io: Option<(&AgentMailConfig, &dyn MailIngressTransport, &dyn MailEgressTransport)>,
    feishu_io: Option<(
        &FeishuConfig,
        &dyn FeishuIngressTransport,
        &dyn FeishuEgressTransport,
    )>,
    now_ms: i64,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) -> Result<DaemonCycleReport, String> {
    run_daemon_cycle_with_channels_opts(
        app_server,
        args,
        workspace_filter,
        extra_connector_workspace,
        transport,
        mail_io,
        feishu_io,
        now_ms,
        false,
        provider_override,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_cycle_with_channels_opts(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace_filter: Option<&Path>,
    extra_connector_workspace: Option<&Path>,
    transport: &dyn FeedTransport,
    mail_io: Option<(&AgentMailConfig, &dyn MailIngressTransport, &dyn MailEgressTransport)>,
    feishu_io: Option<(
        &FeishuConfig,
        &dyn FeishuIngressTransport,
        &dyn FeishuEgressTransport,
    )>,
    now_ms: i64,
    force_mail_poll: bool,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) -> Result<DaemonCycleReport, String> {
    let mut report = DaemonCycleReport {
        now_ms,
        ..Default::default()
    };

    let workspaces = sync_and_arm_background_goals(
        app_server,
        workspace_filter,
        extra_connector_workspace,
        &mut report,
    )?;

    for ws in &workspaces {
        if !ws.join(".wcx").join("connectors.json").is_file() {
            continue;
        }
        report.polled_workspaces += 1;
        match poll_workspace_connectors(ws, now_ms, transport, args.daemon_once) {
            Ok(poll_report) => {
                report.polled_connectors += poll_report.polled_connectors;
                report.emitted_connector_events += poll_report.emitted_events.len();
                for err in poll_report.errors {
                    report
                        .connector_errors
                        .push(format!("{} -> {err}", ws.display()));
                }
            }
            Err(error) => {
                report
                    .connector_errors
                    .push(format!("{} -> {error}", ws.display()));
            }
        }
    }

    let excluded_threads: HashSet<ThreadId> = if let Some(filter) = workspace_filter {
        app_server
            .armed_goals()
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter_map(|(tid, ws, _)| {
                if workspace_matches(Path::new(&ws), filter) {
                    None
                } else {
                    Some(tid)
                }
            })
            .collect()
    } else {
        HashSet::new()
    };

    let mut planned = plan_due_background_wakes(app_server.as_ref(), now_ms, |tid| {
        excluded_threads.contains(tid)
    })
    .map_err(|error| error.to_string())?;
    if let Some(filter) = workspace_filter {
        planned.retain(|wake| workspace_matches(Path::new(&wake.workspace), filter));
    }
    report.planned_wakes = planned.len();

    for wake in planned {
        execute_planned_wake(app_server, args, wake, &mut report, provider_override).await;
    }

    if let Some((mail_cfg, ingress, egress)) = mail_io {
        if mail_cfg.enabled {
            let mail_workspace = workspace_filter
                .or(extra_connector_workspace)
                .or_else(|| workspaces.first().map(PathBuf::as_path))
                .map(Path::to_path_buf);
            if let Some(mail_ws) = mail_workspace {
                process_agent_mail_cycle(
                    app_server,
                    args,
                    &mail_ws,
                    mail_cfg,
                    ingress,
                    egress,
                    now_ms,
                    force_mail_poll,
                    &mut report,
                    provider_override,
                )
                .await;
            }
        }
    }

    if let Some((feishu_cfg, ingress, egress)) = feishu_io {
        if feishu_cfg.enabled {
            let feishu_workspace = workspace_filter
                .or(extra_connector_workspace)
                .or_else(|| workspaces.first().map(PathBuf::as_path))
                .map(Path::to_path_buf);
            if let Some(feishu_ws) = feishu_workspace {
                process_feishu_cycle(
                    app_server,
                    args,
                    &feishu_ws,
                    feishu_cfg,
                    ingress,
                    egress,
                    now_ms,
                    &mut report,
                    provider_override,
                )
                .await;
            }
        }
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn process_agent_mail_cycle(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    mail_ws: &Path,
    mail_cfg: &AgentMailConfig,
    ingress: &dyn MailIngressTransport,
    egress: &dyn MailEgressTransport,
    now_ms: i64,
    force_mail_poll: bool,
    report: &mut DaemonCycleReport,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) {
    let mut state = load_agent_mail_state(mail_ws);
    let interval_ms = i64::try_from(mail_cfg.poll_interval_secs.saturating_mul(1_000))
        .unwrap_or(30_000);
    let should_poll = args.daemon_once
        || force_mail_poll
        || state.last_polled_ms == 0
        || now_ms.saturating_sub(state.last_polled_ms) >= interval_ms;

    let global_dir = default_global_watchcat_dir();
    let profile = load_personal_profile(&global_dir);
    let global_memory = GlobalMemoryStore::open(global_memory_db_path(&global_dir)).ok();

    if should_poll {
        match ingress.fetch_since_uid(state.last_uid) {
            Ok(mut messages) => {
                messages.sort_by_key(|m| m.uid);
                state.last_polled_ms = now_ms;
                state.last_error = None;
                report.mail_polled = messages.len();

                let feedback_mode = load_config(Overrides {
                    workspace: Some(mail_ws.to_path_buf()),
                    ..Default::default()
                })
                .map(|c| c.feedback_memory)
                .unwrap_or_else(|_| "shadow".to_string());

                for msg in messages {
                    let admission = admit_inbound_mail(mail_cfg, &state, &msg);
                    if msg.uid > state.last_uid {
                        state.last_uid = msg.uid;
                    }
                    match admission {
                        MailAdmissionOutcome::Rejected { reason, .. } => {
                            if matches!(
                                reason,
                                MailRejectReason::SenderNotAllowed | MailRejectReason::AuthFailed
                            ) {
                                report.mail_rejected_security += 1;
                                state.total_rejected_security += 1;
                            }
                            let _ = save_agent_mail_state(mail_ws, &state);
                        }
                        MailAdmissionOutcome::Admitted { sender, command } => {
                            state.record_seen_message(&msg.message_id);
                            state.total_admitted += 1;
                            state.last_activity_ms = now_ms;
                            state.last_sender = Some(sender.clone());
                            let subj = msg.subject.trim();
                            if !subj.is_empty() {
                                state.last_subject = Some(subj.chars().take(120).collect());
                            }
                            let _ = save_agent_mail_state(mail_ws, &state);
                            report.mail_admitted += 1;

                            let mut refs = msg.references.clone();
                            if !refs.iter().any(|r| r == &msg.message_id) {
                                refs.push(msg.message_id.clone());
                            }

                            match command {
                                MailCommandKind::DraftDecision { draft_id, decision } => {
                                    let draft_ws = state
                                        .workspace_for_draft(&draft_id)
                                        .filter(|p| p.is_dir())
                                        .unwrap_or_else(|| mail_ws.to_path_buf());
                                    let draft_feedback_mode = load_config(Overrides {
                                        workspace: Some(draft_ws.clone()),
                                        ..Default::default()
                                    })
                                    .map(|c| c.feedback_memory)
                                    .unwrap_or_else(|_| feedback_mode.clone());
                                    match resolve_inbox_draft_from_mail(
                                        &draft_ws,
                                        &draft_feedback_mode,
                                        &draft_id,
                                        decision,
                                    ) {
                                        Ok(res) => {
                                            report.mail_drafts_resolved += 1;
                                            state.total_drafts_resolved += 1;
                                            if let Some(gm) = &global_memory {
                                                // Only pure accept or dismiss signals habit polarity;
                                                // manual edits are neutral refinements, not rejections.
                                                let polarity = match res.followup_kind.as_str() {
                                                    "accepted" => Some(true),
                                                    "dismissed" => Some(false),
                                                    _ => None,
                                                };
                                                if let Some(accepted) = polarity {
                                                    let _ = gm.observe_procedural_habit(
                                                        &format!("mail_draft:{}", res.channel),
                                                        &res.title,
                                                        accepted,
                                                        now_ms,
                                                    );
                                                }
                                            }
                                            let reply = OutboundMailReport {
                                                to: sender,
                                                subject: if msg.subject.trim().is_empty() {
                                                    format!("WatchCat 草稿已处理 [WCX-DRAFT:{draft_id}]")
                                                } else {
                                                    format!("Re: {}", msg.subject.trim())
                                                },
                                                body_markdown: res.summary,
                                                in_reply_to: Some(msg.message_id.clone()),
                                                references: refs,
                                                draft_id_tag: Some(res.draft_id),
                                                attachments: Vec::new(),
                                            };
                                            match egress.send_report(&reply) {
                                                Ok(_) => {
                                                    report.mail_reports_sent += 1;
                                                    state.total_reports_sent += 1;
                                                }
                                                Err(err) => report
                                                    .mail_errors
                                                    .push(format!("draft reply send failed: {err}")),
                                            }
                                        }
                                        Err(err) => {
                                            report
                                                .mail_errors
                                                .push(format!("draft resolve failed ({draft_id}): {err}"));
                                            let err_reply = OutboundMailReport {
                                                to: sender,
                                                subject: format!("WatchCat 草稿处理失败 [WCX-DRAFT:{draft_id}]"),
                                                body_markdown: format!("处理草稿 {draft_id} 失败：{err}"),
                                                in_reply_to: Some(msg.message_id.clone()),
                                                references: refs,
                                                draft_id_tag: Some(draft_id),
                                                attachments: Vec::new(),
                                            };
                                            if egress.send_report(&err_reply).is_ok() {
                                                report.mail_reports_sent += 1;
                                                state.total_reports_sent += 1;
                                            }
                                        }
                                    }
                                }
                                MailCommandKind::NewTask {
                                    objective,
                                    workspace_hint,
                                } => {
                                    let target_ws = workspace_hint
                                        .as_deref()
                                        .and_then(|hint| {
                                            profile
                                                .resolve_workspace_alias(hint)
                                                .filter(|p| p.is_dir())
                                                .or_else(|| {
                                                    let p = PathBuf::from(hint);
                                                    p.is_dir().then_some(p)
                                                })
                                        })
                                        .unwrap_or_else(|| mail_ws.to_path_buf());
                                    let staged = stage_admitted_mail_attachments(
                                        &target_ws,
                                        &msg.message_id,
                                        &msg.attachments,
                                        ingress,
                                        report,
                                    );
                                    let att_ctx = format_mail_attachments_context(&staged);
                                    let full_prompt = if att_ctx.is_empty() {
                                        objective
                                    } else {
                                        format!("{objective}\n\n{att_ctx}")
                                    };
                                    execute_mail_task(
                                        app_server,
                                        args,
                                        &target_ws,
                                        None,
                                        &full_prompt,
                                        &sender,
                                        &msg.subject,
                                        &msg.message_id,
                                        refs,
                                        egress,
                                        &mut state,
                                        global_memory.as_ref(),
                                        now_ms,
                                        report,
                                        provider_override,
                                    )
                                    .await;
                                }
                                MailCommandKind::ReplyToThread {
                                    thread_id,
                                    instruction,
                                } => {
                                    let reply_ws = ThreadId::new(thread_id.clone())
                                        .ok()
                                        .and_then(|tid| {
                                            app_server
                                                .dispatch(ClientRequest::ThreadRead {
                                                    thread_id: tid,
                                                })
                                                .ok()
                                        })
                                        .and_then(|out| match out.response.payload {
                                            ResponsePayload::Thread(t) => {
                                                let p = PathBuf::from(t.metadata.workspace);
                                                p.is_dir().then_some(p)
                                            }
                                            _ => None,
                                        })
                                        .unwrap_or_else(|| mail_ws.to_path_buf());
                                    let staged = stage_admitted_mail_attachments(
                                        &reply_ws,
                                        &msg.message_id,
                                        &msg.attachments,
                                        ingress,
                                        report,
                                    );
                                    let att_ctx = format_mail_attachments_context(&staged);
                                    let full_prompt = if att_ctx.is_empty() {
                                        instruction
                                    } else {
                                        format!("{instruction}\n\n{att_ctx}")
                                    };
                                    execute_mail_task(
                                        app_server,
                                        args,
                                        &reply_ws,
                                        Some(&thread_id),
                                        &full_prompt,
                                        &sender,
                                        &msg.subject,
                                        &msg.message_id,
                                        refs,
                                        egress,
                                        &mut state,
                                        global_memory.as_ref(),
                                        now_ms,
                                        report,
                                        provider_override,
                                    )
                                    .await;
                                }
                            }
                            let _ = save_agent_mail_state(mail_ws, &state);
                        }
                    }
                }
                let _ = save_agent_mail_state(mail_ws, &state);
            }
            Err(err) => {
                state.last_polled_ms = now_ms;
                state.last_error = Some(err.clone());
                report.mail_errors.push(format!("mail fetch failed: {err}"));
                let _ = save_agent_mail_state(mail_ws, &state);
            }
        }
    }

    // L0 scheduled digest email when due (respecting profile quiet_hours unless --daemon-once).
    let in_quiet_hours = !args.daemon_once
        && profile
            .quiet_hours
            .as_ref()
            .is_some_and(|qh| qh.is_quiet_at(now_ms));
    let pending = list_pending_inbox_draft_summaries(mail_ws);
    let wake_summaries: Vec<String> = report
        .executed_wakes
        .iter()
        .map(|w| {
            format!(
                "[{}] {}（状态：{}，姿态：{}，草稿 {} 份）",
                w.trigger_source,
                w.event_digest,
                w.stop_reason,
                w.effective_posture,
                w.staged_drafts
            )
        })
        .collect();
    if !in_quiet_hours {
        if let Some((digest_key, digest_report)) =
            build_digest_mail_report(mail_cfg, &state, now_ms, &pending, &wake_summaries)
        {
            match egress.send_report(&digest_report) {
                Ok(out_msg_id) => {
                    state.last_digest_digest = Some(digest_key);
                    if let Some(tag) = digest_report.draft_id_tag.as_deref() {
                        state.bind_draft(&out_msg_id, tag);
                    }
                    report.mail_reports_sent += 1;
                    state.total_reports_sent += 1;
                    state.last_activity_ms = now_ms;
                    let _ = save_agent_mail_state(mail_ws, &state);
                }
                Err(err) => {
                    report.mail_errors.push(format!("digest send failed: {err}"));
                }
            }
        }
    }
}

fn stage_admitted_mail_attachments(
    workspace: &Path,
    message_id: &str,
    attachments: &[MailAttachmentRef],
    ingress: &dyn MailIngressTransport,
    report: &mut DaemonCycleReport,
) -> Vec<MailAttachmentRef> {
    if attachments.is_empty() {
        return Vec::new();
    }
    let dest_dir = workspace
        .join(".wcx")
        .join("mail_attachments")
        .join(sanitize_mail_dir_segment(message_id));
    let mut staged = Vec::with_capacity(attachments.len());
    for att in attachments {
        let mut item = att.clone();
        match ingress.download_attachment(message_id, att, &dest_dir) {
            Ok(Some(path)) => item.local_path = Some(path),
            Ok(None) => {}
            Err(err) => {
                report.mail_errors.push(format!(
                    "attachment download failed ({}): {err}",
                    att.filename
                ));
            }
        }
        staged.push(item);
    }
    staged
}

#[allow(clippy::too_many_arguments)]
async fn execute_mail_task(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace: &Path,
    existing_thread: Option<&str>,
    prompt: &str,
    reply_to: &str,
    origin_subject: &str,
    in_reply_to: &str,
    references: Vec<String>,
    egress: &dyn MailEgressTransport,
    state: &mut wcx_core::AgentMailState,
    global_memory: Option<&GlobalMemoryStore>,
    now_ms: i64,
    report: &mut DaemonCycleReport,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) {
    let thread_id = existing_thread
        .and_then(|raw| ThreadId::new(raw.to_string()).ok())
        .filter(|tid| {
            app_server
                .dispatch(ClientRequest::ThreadRead {
                    thread_id: tid.clone(),
                })
                .is_ok()
        });
    let thread_id = match thread_id {
        Some(tid) => tid,
        None => {
            let Ok(tid) = ThreadId::new(format!("mail-{}", new_session_id())) else {
                report.mail_errors.push("failed to allocate mail thread id".into());
                return;
            };
            let title: String = origin_subject.trim().chars().take(60).collect();
            if let Err(err) = app_server.dispatch(ClientRequest::ThreadCreate {
                thread_id: Some(tid.clone()),
                workspace: workspace.to_string_lossy().to_string(),
                title: if title.is_empty() {
                    "Agent Mail Task".to_string()
                } else {
                    title
                },
                harness_profile: "full".to_string(),
            }) {
                report
                    .mail_errors
                    .push(format!("failed to create mail thread: {err}"));
                return;
            }
            tid
        }
    };

    let Ok(turn_id) = TurnId::new(format!("mail-turn-{}", new_session_id())) else {
        report.mail_errors.push("failed to allocate mail turn id".into());
        return;
    };
    if let Err(err) = app_server.dispatch(ClientRequest::TurnStart {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        execution_mode: ExecutionMode::Agent,
    }) {
        report
            .mail_errors
            .push(format!("failed to start mail turn: {err}"));
        return;
    }
    if let Ok(item_id) = ItemId::new(format!("user-{}", new_session_id())) {
        let _ = app_server.dispatch(ClientRequest::ItemAppend {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            item: ThreadItem::UserMessage {
                id: item_id,
                text: prompt.to_string(),
            },
        });
    }

    let harness_profile = read_thread_harness_profile(app_server.as_ref(), &thread_id);
    let seed_messages = read_goal_seed_messages(app_server.as_ref(), &thread_id, &turn_id);
    let (mut agent, cfg) = match build_daemon_agent(
        args,
        workspace,
        &thread_id,
        &harness_profile,
        seed_messages,
        app_server.clone(),
        provider_override,
    )
    .await
    {
        Ok(built) => built,
        Err(err) => {
            let _ = app_server.dispatch(ClientRequest::TurnComplete {
                thread_id: thread_id.clone(),
                turn_id,
                status: TurnStatus::Failed,
                error: Some(err.clone()),
                usage: Default::default(),
            });
            report
                .mail_errors
                .push(format!("failed to build agent for mail task: {err}"));
            return;
        }
    };

    let result = agent.run_turn(json!(prompt), None).await;
    let staged_draft_ids: Vec<String> = agent
        .tools
        .ctx
        .staged_receipts
        .borrow()
        .iter()
        .filter_map(|receipt| match receipt {
            ActionReceipt::DraftStaged { draft_id, .. } => Some(draft_id.clone()),
            _ => None,
        })
        .collect();
    let estimated_cost = agent.estimated_cost(&result);
    let turn_status = if result.stop_reason == "completed" {
        TurnStatus::Completed
    } else {
        TurnStatus::Failed
    };

    if let Ok(item_id) = ItemId::new(format!("assistant-{}", new_session_id())) {
        let _ = app_server.dispatch(ClientRequest::ItemAppend {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            item: ThreadItem::AssistantMessage {
                id: item_id,
                text: result.final_text.clone(),
                model: Some(cfg.model.clone()),
                confirmed_model: None,
            },
        });
    }
    let _ = app_server.dispatch(ClientRequest::ThreadModelContextReplace {
        thread_id: thread_id.clone(),
        messages: agent.session.full_messages(),
    });
    let _ = app_server.dispatch(ClientRequest::TurnComplete {
        thread_id: thread_id.clone(),
        turn_id,
        status: turn_status,
        error: (result.stop_reason != "completed").then(|| result.stop_reason.clone()),
        usage: ProtocolTurnUsage {
            tokens: result.usage,
            estimated_cost: estimated_cost.as_ref().map(|(_, cost)| *cost),
            currency: estimated_cost.map(|(currency, _)| currency),
        },
    });
    report.mail_commands_executed += 1;
    if let Some(gm) = global_memory {
        let ep_title = if origin_subject.trim().is_empty() {
            "Agent Mail Task"
        } else {
            origin_subject.trim()
        };
        let _ = gm.record_episodic(
            &format!("邮件任务「{ep_title}」执行状态：{}（暂存草稿 {} 份）", result.stop_reason, staged_draft_ids.len()),
            14,
            now_ms,
        );
    }

    let first_draft_id = staged_draft_ids.first().cloned();
    for did in &staged_draft_ids {
        state.bind_draft_workspace(did, workspace);
    }
    let mut body_lines = vec![result.final_text.trim().to_string()];
    if !staged_draft_ids.is_empty() {
        body_lines.push(String::new());
        body_lines.push("---".to_string());
        let draft_tag = first_draft_id
            .as_deref()
            .map(|id| format!(" [WCX-DRAFT:{id}]"))
            .unwrap_or_default();
        body_lines.push(format!(
            "已暂存 {} 份待确认草稿：{}{}。直接回复本邮件“同意”或“忽略 [原因]”即可结算。",
            staged_draft_ids.len(),
            staged_draft_ids.join(", "),
            draft_tag
        ));
    }
    let thread_marker = format!("[WCX-THREAD:{}]", thread_id.as_str());
    if !body_lines.iter().any(|line| line.contains(&thread_marker)) {
        body_lines.push(String::new());
        body_lines.push(thread_marker);
    }

    let reply_subject = if origin_subject.trim().is_empty() {
        "Re: WatchCat 任务完成".to_string()
    } else if origin_subject.trim().to_ascii_lowercase().starts_with("re:") {
        origin_subject.trim().to_string()
    } else {
        format!("Re: {}", origin_subject.trim())
    };
    let outbound = OutboundMailReport {
        to: reply_to.to_string(),
        subject: reply_subject,
        body_markdown: body_lines.join("\n"),
        in_reply_to: Some(in_reply_to.to_string()),
        references,
        draft_id_tag: first_draft_id.clone(),
        attachments: Vec::new(),
    };
    match egress.send_report(&outbound) {
        Ok(out_msg_id) => {
            report.mail_reports_sent += 1;
            state.total_reports_sent += 1;
            state.last_activity_ms = now_ms;
            state.bind_thread(&out_msg_id, thread_id.as_str());
            if let Some(did) = first_draft_id {
                state.bind_draft(&out_msg_id, &did);
            }
        }
        Err(err) => {
            report
                .mail_errors
                .push(format!("mail report send failed: {err}"));
        }
    }
}

pub(crate) fn collect_new_screenshots(
    prev_computer: Option<&Path>,
    curr_computer: Option<PathBuf>,
    prev_browser: Option<&Path>,
    curr_browser: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for (prev, curr) in [(prev_computer, curr_computer), (prev_browser, curr_browser)] {
        if let Some(path) = curr {
            let is_new = prev.is_none_or(|p| p != path.as_path());
            if is_new && path.is_file() && !out.iter().any(|existing| existing == &path) {
                out.push(path);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn process_feishu_cycle(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    feishu_ws: &Path,
    feishu_cfg: &FeishuConfig,
    ingress: &dyn FeishuIngressTransport,
    egress: &dyn FeishuEgressTransport,
    now_ms: i64,
    report: &mut DaemonCycleReport,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) {
    let messages = match ingress.drain_messages() {
        Ok(msgs) => msgs,
        Err(err) => {
            let mut state = load_feishu_state(feishu_ws);
            state.last_error = Some(err.clone());
            let _ = save_feishu_state(feishu_ws, &state);
            report.feishu_errors.push(format!("feishu drain failed: {err}"));
            return;
        }
    };
    if messages.is_empty() {
        return;
    }

    let mut state = load_feishu_state(feishu_ws);
    state.last_error = None;
    report.feishu_received = messages.len();

    let global_dir = default_global_watchcat_dir();
    let profile = load_personal_profile(&global_dir);
    let global_memory = GlobalMemoryStore::open(global_memory_db_path(&global_dir)).ok();
    let feedback_mode = load_config(Overrides {
        workspace: Some(feishu_ws.to_path_buf()),
        ..Default::default()
    })
    .map(|c| c.feedback_memory)
    .unwrap_or_else(|_| "shadow".to_string());

    for msg in messages {
        match admit_feishu_message(feishu_cfg, &state, &msg) {
            FeishuAdmissionOutcome::Rejected { reason, .. } => {
                if matches!(
                    reason,
                    FeishuRejectReason::SenderNotAllowed | FeishuRejectReason::GroupNotAllowed
                ) {
                    report.feishu_rejected_security += 1;
                    state.total_rejected_security += 1;
                }
                let _ = save_feishu_state(feishu_ws, &state);
            }
            FeishuAdmissionOutcome::Admitted {
                sender_open_id,
                command,
            } => {
                state.record_seen_message(&msg.message_id);
                state.total_admitted += 1;
                state.last_activity_ms = now_ms;
                state.last_sender = Some(sender_open_id);
                let preview: String = msg.content.trim().chars().take(120).collect();
                if !preview.is_empty() {
                    state.last_text_preview = Some(preview);
                }
                let _ = save_feishu_state(feishu_ws, &state);
                report.feishu_admitted += 1;

                match command {
                    FeishuCommandKind::DraftDecision { draft_id, decision } => {
                        let draft_ws = state
                            .workspace_for_draft(&draft_id)
                            .filter(|p| p.is_dir())
                            .unwrap_or_else(|| feishu_ws.to_path_buf());
                        let draft_feedback_mode = load_config(Overrides {
                            workspace: Some(draft_ws.clone()),
                            ..Default::default()
                        })
                        .map(|c| c.feedback_memory)
                        .unwrap_or_else(|_| feedback_mode.clone());
                        match resolve_inbox_draft_from_mail(
                            &draft_ws,
                            &draft_feedback_mode,
                            &draft_id,
                            decision,
                        ) {
                            Ok(res) => {
                                report.feishu_drafts_resolved += 1;
                                state.total_drafts_resolved += 1;
                                state.clear_chat_pending_draft(&msg.chat_id);
                                if let Some(gm) = &global_memory {
                                    let polarity = match res.followup_kind.as_str() {
                                        "accepted" => Some(true),
                                        "dismissed" => Some(false),
                                        _ => None,
                                    };
                                    if let Some(accepted) = polarity {
                                        let _ = gm.observe_procedural_habit(
                                            &format!("feishu_draft:{}", res.channel),
                                            &res.title,
                                            accepted,
                                            now_ms,
                                        );
                                    }
                                }
                                let reply = FeishuOutboundReply {
                                    chat_id: msg.chat_id.clone(),
                                    reply_to_message_id: Some(msg.message_id.clone()),
                                    body_markdown: format!(
                                        "{}\n\n[WCX-DRAFT:{}]",
                                        res.summary, res.draft_id
                                    ),
                                    image_paths: Vec::new(),
                                    draft_id_tag: Some(res.draft_id),
                                    idempotency_key: Some(format!("wcx-fs-d-{}", msg.message_id)),
                                };
                                match egress.send_reply(&reply) {
                                    Ok(_) => {
                                        report.feishu_replies_sent += 1;
                                        state.total_replies_sent += 1;
                                    }
                                    Err(err) => report
                                        .feishu_errors
                                        .push(format!("feishu draft reply failed: {err}")),
                                }
                            }
                            Err(err) => {
                                report.feishu_errors.push(format!(
                                    "feishu draft resolve failed ({draft_id}): {err}"
                                ));
                                let err_reply = FeishuOutboundReply {
                                    chat_id: msg.chat_id.clone(),
                                    reply_to_message_id: Some(msg.message_id.clone()),
                                    body_markdown: format!(
                                        "处理草稿 {draft_id} 失败：{err}\n\n[WCX-DRAFT:{draft_id}]"
                                    ),
                                    image_paths: Vec::new(),
                                    draft_id_tag: Some(draft_id),
                                    idempotency_key: Some(format!("wcx-fs-de-{}", msg.message_id)),
                                };
                                if egress.send_reply(&err_reply).is_ok() {
                                    report.feishu_replies_sent += 1;
                                    state.total_replies_sent += 1;
                                }
                            }
                        }
                    }
                    FeishuCommandKind::NewTask {
                        objective,
                        workspace_hint,
                    } => {
                        let target_ws = workspace_hint
                            .as_deref()
                            .and_then(|hint| {
                                profile
                                    .resolve_workspace_alias(hint)
                                    .filter(|p| p.is_dir())
                                    .or_else(|| {
                                        let p = PathBuf::from(hint);
                                        p.is_dir().then_some(p)
                                    })
                            })
                            .unwrap_or_else(|| feishu_ws.to_path_buf());
                        execute_feishu_task(
                            app_server,
                            args,
                            &target_ws,
                            feishu_cfg,
                            None,
                            &objective,
                            &msg.chat_id,
                            &msg.message_id,
                            egress,
                            &mut state,
                            global_memory.as_ref(),
                            now_ms,
                            report,
                            provider_override,
                        )
                        .await;
                    }
                    FeishuCommandKind::ReplyToThread {
                        thread_id,
                        instruction,
                    } => {
                        let reply_ws = ThreadId::new(thread_id.clone())
                            .ok()
                            .and_then(|tid| {
                                app_server
                                    .dispatch(ClientRequest::ThreadRead { thread_id: tid })
                                    .ok()
                            })
                            .and_then(|out| match out.response.payload {
                                ResponsePayload::Thread(t) => {
                                    let p = PathBuf::from(t.metadata.workspace);
                                    p.is_dir().then_some(p)
                                }
                                _ => None,
                            })
                            .unwrap_or_else(|| feishu_ws.to_path_buf());
                        execute_feishu_task(
                            app_server,
                            args,
                            &reply_ws,
                            feishu_cfg,
                            Some(&thread_id),
                            &instruction,
                            &msg.chat_id,
                            &msg.message_id,
                            egress,
                            &mut state,
                            global_memory.as_ref(),
                            now_ms,
                            report,
                            provider_override,
                        )
                        .await;
                    }
                }
                let _ = save_feishu_state(feishu_ws, &state);
            }
        }
    }
    let _ = save_feishu_state(feishu_ws, &state);
}

#[allow(clippy::too_many_arguments)]
async fn execute_feishu_task(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    workspace: &Path,
    feishu_cfg: &FeishuConfig,
    existing_thread: Option<&str>,
    prompt: &str,
    chat_id: &str,
    origin_message_id: &str,
    egress: &dyn FeishuEgressTransport,
    state: &mut FeishuState,
    global_memory: Option<&GlobalMemoryStore>,
    now_ms: i64,
    report: &mut DaemonCycleReport,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) {
    let thread_id = existing_thread
        .and_then(|raw| ThreadId::new(raw.to_string()).ok())
        .filter(|tid| {
            app_server
                .dispatch(ClientRequest::ThreadRead {
                    thread_id: tid.clone(),
                })
                .is_ok()
        });
    let thread_id = match thread_id {
        Some(tid) => tid,
        None => {
            let Ok(tid) = ThreadId::new(format!("feishu-{}", new_session_id())) else {
                report
                    .feishu_errors
                    .push("failed to allocate feishu thread id".into());
                return;
            };
            let title: String = prompt.trim().chars().take(60).collect();
            if let Err(err) = app_server.dispatch(ClientRequest::ThreadCreate {
                thread_id: Some(tid.clone()),
                workspace: workspace.to_string_lossy().to_string(),
                title: if title.is_empty() {
                    "Feishu Task".to_string()
                } else {
                    title
                },
                harness_profile: "full".to_string(),
            }) {
                report
                    .feishu_errors
                    .push(format!("failed to create feishu thread: {err}"));
                return;
            }
            tid
        }
    };

    let Ok(turn_id) = TurnId::new(format!("feishu-turn-{}", new_session_id())) else {
        report
            .feishu_errors
            .push("failed to allocate feishu turn id".into());
        return;
    };
    if let Err(err) = app_server.dispatch(ClientRequest::TurnStart {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        execution_mode: ExecutionMode::Agent,
    }) {
        report
            .feishu_errors
            .push(format!("failed to start feishu turn: {err}"));
        return;
    }
    if let Ok(item_id) = ItemId::new(format!("user-{}", new_session_id())) {
        let _ = app_server.dispatch(ClientRequest::ItemAppend {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            item: ThreadItem::UserMessage {
                id: item_id,
                text: prompt.to_string(),
            },
        });
    }

    let harness_profile = read_thread_harness_profile(app_server.as_ref(), &thread_id);
    let seed_messages = read_goal_seed_messages(app_server.as_ref(), &thread_id, &turn_id);
    let (mut agent, cfg) = match build_daemon_agent(
        args,
        workspace,
        &thread_id,
        &harness_profile,
        seed_messages,
        app_server.clone(),
        provider_override,
    )
    .await
    {
        Ok(built) => built,
        Err(err) => {
            let _ = app_server.dispatch(ClientRequest::TurnComplete {
                thread_id: thread_id.clone(),
                turn_id,
                status: TurnStatus::Failed,
                error: Some(err.clone()),
                usage: Default::default(),
            });
            report
                .feishu_errors
                .push(format!("failed to build agent for feishu task: {err}"));
            return;
        }
    };

    let prev_computer_shot = agent
        .tools
        .ctx
        .computer_service
        .as_ref()
        .and_then(|s| s.last_observation())
        .map(|o| o.screenshot_path);
    let prev_browser_shot = agent
        .tools
        .ctx
        .browser_service
        .as_ref()
        .and_then(|s| s.last_observation())
        .and_then(|o| o.screenshot_path);

    let result = agent.run_turn(json!(prompt), None).await;

    let image_paths = if feishu_cfg.send_screenshots {
        let curr_computer_shot = agent
            .tools
            .ctx
            .computer_service
            .as_ref()
            .and_then(|s| s.last_observation())
            .map(|o| o.screenshot_path);
        let curr_browser_shot = agent
            .tools
            .ctx
            .browser_service
            .as_ref()
            .and_then(|s| s.last_observation())
            .and_then(|o| o.screenshot_path);
        collect_new_screenshots(
            prev_computer_shot.as_deref(),
            curr_computer_shot,
            prev_browser_shot.as_deref(),
            curr_browser_shot,
        )
    } else {
        Vec::new()
    };

    let staged_draft_ids: Vec<String> = agent
        .tools
        .ctx
        .staged_receipts
        .borrow()
        .iter()
        .filter_map(|receipt| match receipt {
            ActionReceipt::DraftStaged { draft_id, .. } => Some(draft_id.clone()),
            _ => None,
        })
        .collect();
    let estimated_cost = agent.estimated_cost(&result);
    let turn_status = if result.stop_reason == "completed" {
        TurnStatus::Completed
    } else {
        TurnStatus::Failed
    };

    if let Ok(item_id) = ItemId::new(format!("assistant-{}", new_session_id())) {
        let _ = app_server.dispatch(ClientRequest::ItemAppend {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            item: ThreadItem::AssistantMessage {
                id: item_id,
                text: result.final_text.clone(),
                model: Some(cfg.model.clone()),
                confirmed_model: None,
            },
        });
    }
    let _ = app_server.dispatch(ClientRequest::ThreadModelContextReplace {
        thread_id: thread_id.clone(),
        messages: agent.session.full_messages(),
    });
    let _ = app_server.dispatch(ClientRequest::TurnComplete {
        thread_id: thread_id.clone(),
        turn_id,
        status: turn_status,
        error: (result.stop_reason != "completed").then(|| result.stop_reason.clone()),
        usage: ProtocolTurnUsage {
            tokens: result.usage,
            estimated_cost: estimated_cost.as_ref().map(|(_, cost)| *cost),
            currency: estimated_cost.map(|(currency, _)| currency),
        },
    });
    report.feishu_commands_executed += 1;

    if let Some(gm) = global_memory {
        let ep_title: String = prompt.trim().chars().take(48).collect();
        let _ = gm.record_episodic(
            &format!(
                "飞书任务「{ep_title}」执行状态：{}（暂存草稿 {} 份）",
                result.stop_reason,
                staged_draft_ids.len()
            ),
            14,
            now_ms,
        );
    }

    let first_draft_id = staged_draft_ids.first().cloned();
    for did in &staged_draft_ids {
        state.bind_draft_workspace(did, workspace);
    }
    let mut body_lines = vec![result.final_text.trim().to_string()];
    if !staged_draft_ids.is_empty() {
        body_lines.push(String::new());
        body_lines.push("---".to_string());
        let draft_tag = first_draft_id
            .as_deref()
            .map(|id| format!(" [WCX-DRAFT:{id}]"))
            .unwrap_or_default();
        body_lines.push(format!(
            "已暂存 {} 份待确认草稿：{}{}。直接回复“同意”或“忽略 [原因]”即可结算。",
            staged_draft_ids.len(),
            staged_draft_ids.join(", "),
            draft_tag
        ));
    }

    let outbound = FeishuOutboundReply {
        chat_id: chat_id.to_string(),
        reply_to_message_id: Some(origin_message_id.to_string()),
        body_markdown: body_lines.join("\n"),
        image_paths,
        draft_id_tag: first_draft_id.clone(),
        idempotency_key: Some(format!("wcx-fs-{origin_message_id}")),
    };
    state.bind_chat_thread(chat_id, thread_id.as_str());
    state.bind_message_thread(origin_message_id, thread_id.as_str());
    match egress.send_reply(&outbound) {
        Ok(out_msg_id) => {
            report.feishu_replies_sent += 1;
            state.total_replies_sent += 1;
            state.last_activity_ms = now_ms;
            state.bind_message_thread(&out_msg_id, thread_id.as_str());
            if let Some(did) = first_draft_id {
                state.bind_message_draft(&out_msg_id, &did);
                state.set_chat_pending_draft(chat_id, &did);
            }
        }
        Err(err) => {
            report
                .feishu_errors
                .push(format!("feishu reply send failed: {err}"));
            if let Some(did) = first_draft_id {
                state.set_chat_pending_draft(chat_id, &did);
            }
        }
    }
}

fn sync_and_arm_background_goals(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    workspace_filter: Option<&Path>,
    extra_connector_workspace: Option<&Path>,
    report: &mut DaemonCycleReport,
) -> Result<Vec<PathBuf>, String> {
    let threads = match app_server
        .dispatch(ClientRequest::ThreadList {
            include_archived: false,
        })
        .map_err(|error| error.to_string())?
        .response
        .payload
    {
        ResponsePayload::Threads(threads) => threads,
        _ => return Err("ThreadList returned an unexpected response".into()),
    };

    let mut seen_workspaces = HashSet::new();
    let mut ordered_workspaces = Vec::new();
    let mut push_ws = |path: PathBuf| {
        if path.as_os_str().is_empty() {
            return;
        }
        let key = normalize_workspace_key(&path);
        if seen_workspaces.insert(key) {
            ordered_workspaces.push(path);
        }
    };

    if let Some(extra) = extra_connector_workspace {
        let include_extra = match workspace_filter {
            Some(filter) => workspace_matches(extra, filter),
            None => true,
        };
        if include_extra {
            push_ws(extra.to_path_buf());
        }
    }

    for metadata in threads {
        let ws_trimmed = metadata.workspace.trim();
        let ws_path = PathBuf::from(ws_trimmed);
        if let Some(filter) = workspace_filter {
            if ws_trimmed.is_empty() || !workspace_matches(&ws_path, filter) {
                continue;
            }
        }
        let goal_view = match app_server
            .dispatch(ClientRequest::GoalRead {
                thread_id: metadata.id.clone(),
            })
            .map_err(|error| error.to_string())?
            .response
            .payload
        {
            ResponsePayload::Goal(view) => view,
            _ => continue,
        };
        let Some(view) = goal_view else {
            continue;
        };
        let is_background_policy = matches!(
            view.goal.wake_policy,
            GoalWakePolicy::Schedule { .. } | GoalWakePolicy::EventWatch { .. }
        );
        if !is_background_policy {
            continue;
        }
        if !ws_trimmed.is_empty() {
            push_ws(ws_path);
        }
        if view.goal.phase != GoalPhase::Active
            || view.goal.rounds_started >= view.goal.max_goal_rounds
        {
            continue;
        }
        report.eligible_goals += 1;
        if view.activation == GoalActivation::Disarmed {
            let goal_ref = GoalRef {
                id: view.goal.id,
                revision: view.goal.revision,
            };
            if app_server
                .dispatch(ClientRequest::GoalResume {
                    thread_id: metadata.id,
                    goal: goal_ref,
                })
                .is_ok()
            {
                report.newly_armed_goals += 1;
            }
        }
    }

    Ok(ordered_workspaces)
}

fn is_wake_action_reversible(objective: &str, tools_used: &[String], staged_drafts: usize) -> bool {
    if staged_drafts > 0 {
        return false;
    }
    let lower = objective.to_ascii_lowercase();
    let has_irreversible_cue = [
        "send ",
        "send mail",
        "send email",
        "publish",
        "deploy",
        "delete",
        "remove ",
        "transfer",
        "pay ",
        "payment",
        "发送",
        "发邮件",
        "发布",
        "删除",
        "转账",
        "付款",
        "支付",
    ]
    .iter()
    .any(|kw| lower.contains(kw) || objective.contains(kw));
    if has_irreversible_cue {
        return false;
    }
    !tools_used
        .iter()
        .any(|t| matches!(t.as_str(), "stage_draft" | "shell" | "apply_patch"))
}

async fn execute_planned_wake(
    app_server: &Arc<AppServer<JsonThreadStore>>,
    args: &Args,
    wake: wcx_app_server::PlannedGoalWake,
    report: &mut DaemonCycleReport,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) {
    let turn_id = match TurnId::new(format!("daemon-wake-{}", new_session_id())) {
        Ok(id) => id,
        Err(_) => {
            report.failed_wakes += 1;
            return;
        }
    };
    let reserved = GoalRoundDriver::new(app_server.as_ref()).reserve_triggered(
        &wake.thread_id,
        turn_id.clone(),
        &wake.event,
        || durable_checkpoint(app_server.as_ref(), &wake.thread_id),
    );
    let (goal, prompt) = match reserved {
        Ok(TriggeredGoalDriveOutcome::Drive(GoalRoundDriveOutcome::Reserved {
            goal,
            prompt,
            ..
        })) => (goal, prompt),
        Ok(TriggeredGoalDriveOutcome::Suppressed(_)) => {
            report.suppressed_wakes += 1;
            return;
        }
        Ok(TriggeredGoalDriveOutcome::Drive(
            GoalRoundDriveOutcome::Idle
            | GoalRoundDriveOutcome::CompetingTurn
            | GoalRoundDriveOutcome::Blocked(_),
        )) => {
            return;
        }
        Err(error) => {
            eprintln!(
                "[wcx-daemon] failed to reserve wake for thread {}: {error}",
                wake.thread_id
            );
            report.failed_wakes += 1;
            return;
        }
    };

    let workspace = PathBuf::from(&wake.workspace);
    let harness_profile = read_thread_harness_profile(app_server.as_ref(), &wake.thread_id);
    let seed_messages = read_goal_seed_messages(app_server.as_ref(), &wake.thread_id, &turn_id);

    let (mut agent, cfg) = match build_daemon_agent(
        args,
        &workspace,
        &wake.thread_id,
        &harness_profile,
        seed_messages,
        app_server.clone(),
        provider_override,
    )
    .await
    {
        Ok(built) => built,
        Err(error) => {
            eprintln!(
                "[wcx-daemon] failed to initialize agent for thread {}: {error}",
                wake.thread_id
            );
            fail_reserved_wake(app_server.as_ref(), &wake.thread_id, turn_id, &goal, "worker-build-failed");
            report.failed_wakes += 1;
            return;
        }
    };

    let round = goal.goal.rounds_started;
    let pre_category = match &agent.tools.ctx.personal_profile {
        Some(p) => TaskCategory::classify_with_lexicon(
            &goal.goal.objective,
            &[],
            true,
            &p.pa_category_lexicon,
        ),
        None => TaskCategory::classify(&goal.goal.objective, &[], true),
    };
    let pre_posture = evaluate_delivery_posture_for_workspace(
        &workspace,
        pre_category,
        is_wake_action_reversible(&goal.goal.objective, &[], 0),
        &cfg.feedback_memory,
        None,
    );
    let wake_prompt = if pre_posture.effective_posture == DeliveryPosture::L0Digest {
        format!(
            "{prompt}\n\n[DeliveryPosture: L0Digest — high dismissal category; produce a silent digest summary only and do not stage proactive cards.]"
        )
    } else {
        prompt
    };
    let result = agent
        .run_triggered_goal_round(
            json!(wake_prompt),
            None,
            goal.goal.id.clone(),
            goal.goal.revision,
            round,
            wake.event.event_digest.clone(),
        )
        .await;

    let staged_drafts = agent.tools.ctx.staged_receipts.borrow().len();
    let wake_category = match &agent.tools.ctx.personal_profile {
        Some(p) => TaskCategory::classify_with_lexicon(
            &goal.goal.objective,
            &result.tools_used,
            staged_drafts > 0,
            &p.pa_category_lexicon,
        ),
        None => TaskCategory::classify(
            &goal.goal.objective,
            &result.tools_used,
            staged_drafts > 0,
        ),
    };
    let reversible = is_wake_action_reversible(&goal.goal.objective, &result.tools_used, staged_drafts);
    let posture = evaluate_delivery_posture_for_workspace(
        &workspace,
        wake_category,
        reversible,
        &cfg.feedback_memory,
        None,
    );
    let round_estimated_cost = agent.estimated_cost(&result);
    let prompt_tokens = result.usage.get("prompt_tokens").copied().unwrap_or(0);
    let completion_tokens = result.usage.get("completion_tokens").copied().unwrap_or(0);

    if result.stop_reason != "completed" {
        fail_reserved_wake(app_server.as_ref(), &wake.thread_id, turn_id, &goal, "round-failed");
        report.failed_wakes += 1;
        report.executed_wakes.push(DaemonWakeOutcome {
            thread_id: wake.thread_id.to_string(),
            workspace: wake.workspace,
            goal_id: goal.goal.id.to_string(),
            round,
            trigger_source: wake.event.source,
            event_digest: wake.event.event_digest,
            stop_reason: result.stop_reason,
            staged_drafts,
            final_text: result.final_text,
            prompt_tokens,
            completion_tokens,
            recommended_posture: posture.recommended_posture.as_str().to_string(),
            effective_posture: posture.effective_posture.as_str().to_string(),
            posture_shadow_only: posture.shadow_only,
        });
        return;
    }

    if let Ok(item_id) = ItemId::new(format!("assistant-{}", new_session_id())) {
        let _ = app_server.dispatch(ClientRequest::ItemAppend {
            thread_id: wake.thread_id.clone(),
            turn_id: turn_id.clone(),
            item: ThreadItem::AssistantMessage {
                id: item_id,
                text: result.final_text.clone(),
                model: Some(cfg.model.clone()),
                confirmed_model: None,
            },
        });
    }

    if app_server
        .dispatch(ClientRequest::ThreadModelContextReplace {
            thread_id: wake.thread_id.clone(),
            messages: agent.session.full_messages(),
        })
        .is_err()
    {
        fail_reserved_wake(
            app_server.as_ref(),
            &wake.thread_id,
            turn_id,
            &goal,
            "checkpoint-failed",
        );
        report.failed_wakes += 1;
        return;
    }

    if app_server
        .dispatch(ClientRequest::TurnComplete {
            thread_id: wake.thread_id.clone(),
            turn_id,
            status: TurnStatus::Completed,
            error: None,
            usage: ProtocolTurnUsage {
                tokens: result.usage,
                estimated_cost: round_estimated_cost.as_ref().map(|(_, cost)| *cost),
                currency: round_estimated_cost.map(|(currency, _)| currency),
            },
        })
        .is_err()
    {
        let _ = app_server.disarm_goal_if_matches(&wake.thread_id, &goal_ref(&goal));
        report.failed_wakes += 1;
        return;
    }

    report.executed_wakes.push(DaemonWakeOutcome {
        thread_id: wake.thread_id.to_string(),
        workspace: wake.workspace,
        goal_id: goal.goal.id.to_string(),
        round,
        trigger_source: wake.event.source,
        event_digest: wake.event.event_digest,
        stop_reason: result.stop_reason,
        staged_drafts,
        final_text: result.final_text,
        prompt_tokens,
        completion_tokens,
        recommended_posture: posture.recommended_posture.as_str().to_string(),
        effective_posture: posture.effective_posture.as_str().to_string(),
        posture_shadow_only: posture.shadow_only,
    });
}

async fn build_daemon_agent(
    args: &Args,
    workspace: &Path,
    thread_id: &ThreadId,
    harness_profile: &str,
    seed_messages: Vec<Value>,
    app_server: Arc<AppServer<JsonThreadStore>>,
    provider_override: Option<ProviderFactoryOverride<'_>>,
) -> Result<(AgentLoop, Config), String> {
    let cfg = load_config(Overrides {
        workspace: Some(workspace.to_path_buf()),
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
    .map_err(|error| error.to_string())?;

    if provider_override.is_none() {
        cfg.validate().map_err(|error| error.to_string())?;
    }

    let runtime_profile = runtime_profile_for_args(&cfg, args);
    let mut memory_store = MemoryStore::new(cfg.workspace.join(".wcx").join("memory"));
    memory_store.set_feedback_mode(&cfg.feedback_memory);
    let memory = Rc::new(memory_store);
    let _ = memory.consolidate(0.85);
    let genome = Genome::from_env();
    let base_prompt = genome.base_system_prompt(SYSTEM_PROMPT).to_string();
    let plan_note = if runtime_profile.permissions.plan_mode {
        PLAN_MODE_NOTE.to_string()
    } else {
        String::new()
    };
    let mut hooks = cfg.hooks.clone();
    hooks.extend(
        discover_codex_hooks(&cfg.workspace)
            .map_err(|error| format!("failed to load workspace hooks: {error}"))?,
    );
    let global_dir = default_global_watchcat_dir();
    let personal_profile = Rc::new(load_personal_profile(&global_dir));
    let global_memory = GlobalMemoryStore::open(global_memory_db_path(&global_dir))
        .ok()
        .map(Rc::new);

    let mut sources = RuntimeContextSources::new(
        load_workspace_instructions(&cfg.workspace, 16_000),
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

    let mut runtime = ConfiguredHarnessRuntime::new(
        cfg.clone(),
        cfg.model.clone(),
        runtime_profile.clone(),
    );
    if !harness_profile.trim().is_empty() {
        runtime = runtime.with_harness_profile(harness_profile.to_string());
    }

    let bindings = RuntimeHostBindings {
        approver: Some(Rc::new(UnattendedCliApprover)),
        questioner: Some(Rc::new(UnattendedCliQuestioner)),
        grants: Some(Rc::new(RefCell::new(SessionGrants::default()))),
        goal_service: Some(Rc::new(DaemonGoalToolService {
            app_server,
            thread_id: thread_id.clone(),
        })),
    };

    let mut tools = runtime
        .build_tools(cfg.workspace.clone(), sources, bindings)
        .map_err(|error| format!("Harness build failed: {error}"))?;
    let _ = attach_mcp(&cfg, args.mcp, &mut tools).await?;

    let system_prompt = tools
        .service::<ContextServiceDescriptor>("context")
        .ok_or_else(|| "Harness context service is not enabled".to_string())?
        .assemble(base_prompt);

    let log_path = cfg
        .workspace
        .join(".watchcat")
        .join("sessions")
        .join(format!("{}.jsonl", sanitize_thread_stem(thread_id.as_str())));
    let session = if seed_messages.is_empty() {
        Session::with_log(system_prompt, Some(log_path))
    } else {
        Session::fork(system_prompt, seed_messages, Some(log_path))
    };

    let base_agent = match provider_override {
        Some(make_provider) => AgentLoop::new(make_provider(&cfg), tools, session),
        None => AgentLoop::from_runtime_services(tools, session)?,
    };
    let mut agent = runtime_profile.apply(base_agent);
    agent.feedback_memory_mode = cfg.feedback_memory.clone();
    agent.verification.apply_setting(&cfg.jev_mode);
    Ok((agent, cfg))
}

fn durable_checkpoint(
    app_server: &AppServer<JsonThreadStore>,
    thread_id: &ThreadId,
) -> Result<(), String> {
    let thread = app_server
        .dispatch(ClientRequest::ThreadRead {
            thread_id: thread_id.clone(),
        })
        .map_err(|_| "thread checkpoint unavailable".to_string())?;
    let ResponsePayload::Thread(thread) = thread.response.payload else {
        return Err("thread checkpoint returned an unexpected payload".into());
    };
    if thread
        .turns
        .last()
        .is_some_and(|turn| turn.status == TurnStatus::Running)
    {
        return Err("previous turn is still running".into());
    }
    app_server
        .dispatch(ClientRequest::ThreadModelContextRead {
            thread_id: thread_id.clone(),
        })
        .map(|_| ())
        .map_err(|_| "model context checkpoint unavailable".to_string())
}

fn read_thread_harness_profile(
    app_server: &AppServer<JsonThreadStore>,
    thread_id: &ThreadId,
) -> String {
    app_server
        .dispatch(ClientRequest::ThreadRead {
            thread_id: thread_id.clone(),
        })
        .ok()
        .and_then(|outcome| match outcome.response.payload {
            ResponsePayload::Thread(thread) => Some(thread.metadata.harness_profile),
            _ => None,
        })
        .filter(|profile| !profile.trim().is_empty())
        .unwrap_or_else(|| "full".to_string())
}

fn read_goal_seed_messages(
    app_server: &AppServer<JsonThreadStore>,
    thread_id: &ThreadId,
    current_turn: &TurnId,
) -> Vec<Value> {
    if let Ok(outcome) = app_server.dispatch(ClientRequest::ThreadModelContextRead {
        thread_id: thread_id.clone(),
    }) {
        if let ResponsePayload::ModelContext(Some(context)) = outcome.response.payload {
            if !context.messages.is_empty() {
                return context.messages;
            }
        }
    }
    app_server
        .dispatch(ClientRequest::ThreadRead {
            thread_id: thread_id.clone(),
        })
        .ok()
        .and_then(|outcome| match outcome.response.payload {
            ResponsePayload::Thread(thread) => Some(
                thread
                    .turns
                    .into_iter()
                    .filter(|turn| &turn.id != current_turn)
                    .flat_map(|turn| turn.items)
                    .filter_map(|item| match item {
                        ThreadItem::UserMessage { text, .. }
                        | ThreadItem::GoalMessage { text, .. } => {
                            Some(json!({"role": "user", "content": text}))
                        }
                        ThreadItem::AssistantMessage { text, .. } => {
                            Some(json!({"role": "assistant", "content": text}))
                        }
                        _ => None,
                    })
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

fn fail_reserved_wake(
    app_server: &AppServer<JsonThreadStore>,
    thread_id: &ThreadId,
    turn_id: TurnId,
    goal: &GoalView,
    code: &str,
) {
    let _ = GoalRoundDriver::new(app_server).fail_reserved(
        thread_id,
        turn_id,
        goal_ref(goal),
        code,
        "The headless background patrol worker stopped before the round could be committed.",
    );
}

fn goal_ref(goal: &GoalView) -> GoalRef {
    GoalRef {
        id: goal.goal.id.clone(),
        revision: goal.goal.revision,
    }
}

fn sanitize_thread_stem(id: &str) -> String {
    id.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn normalize_workspace_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if cfg!(windows) {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn workspace_matches(candidate: &Path, filter: &Path) -> bool {
    normalize_workspace_key(candidate) == normalize_workspace_key(filter)
}

fn daemon_now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

pub(crate) fn format_daemon_cycle_report(report: &DaemonCycleReport) -> String {
    let mut lines = vec![format!(
        "[wcx-daemon] eligible_goals={} newly_armed={} connectors_polled={}/{} events_emitted={} wakes_planned={} wakes_executed={} suppressed={} failed={} mail(polled={},admitted={},blocked={},exec={},drafts={},sent={}) feishu(recv={},admitted={},blocked={},exec={},drafts={},sent={})",
        report.eligible_goals,
        report.newly_armed_goals,
        report.polled_connectors,
        report.polled_workspaces,
        report.emitted_connector_events,
        report.planned_wakes,
        report.executed_wakes.len(),
        report.suppressed_wakes,
        report.failed_wakes,
        report.mail_polled,
        report.mail_admitted,
        report.mail_rejected_security,
        report.mail_commands_executed,
        report.mail_drafts_resolved,
        report.mail_reports_sent,
        report.feishu_received,
        report.feishu_admitted,
        report.feishu_rejected_security,
        report.feishu_commands_executed,
        report.feishu_drafts_resolved,
        report.feishu_replies_sent,
    )];
    for err in &report.connector_errors {
        lines.push(format!("  connector_error: {err}"));
    }
    for err in &report.mail_errors {
        lines.push(format!("  mail_error: {err}"));
    }
    for err in &report.feishu_errors {
        lines.push(format!("  feishu_error: {err}"));
    }
    for wake in &report.executed_wakes {
        lines.push(format!(
            "  wake thread={} goal={} round={} source={} digest={} status={} posture={}({}) staged_drafts={} tokens={}+{}",
            wake.thread_id,
            wake.goal_id,
            wake.round,
            wake.trigger_source,
            wake.event_digest,
            wake.stop_reason,
            wake.effective_posture,
            if wake.posture_shadow_only { "shadow" } else { "live" },
            wake.staged_drafts,
            wake.prompt_tokens,
            wake.completion_tokens,
        ));
    }
    lines.join("\n")
}
