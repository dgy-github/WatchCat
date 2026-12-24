use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use wcx_protocol::{
    evaluate_schedule_trigger, utc_day_string, GoalActivation, GoalPhase, GoalRef, GoalView,
    GoalWakePolicy, ThreadId, TriggerEvent, TriggerGateVerdict,
};
use wcx_thread_store::ThreadStore;

use crate::{AppServer, AppServerError};

/// One due background wake ready to be dispatched to an unattended worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedGoalWake {
    pub thread_id: ThreadId,
    pub workspace: String,
    pub goal: GoalRef,
    pub event: TriggerEvent,
}

/// Result of routing an external [`TriggerEvent`] across armed `EventWatch` Goals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggerBroadcastOutcome {
    pub admitted: Vec<PlannedGoalWake>,
    pub suppressed: Vec<(ThreadId, TriggerGateVerdict)>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TriggerInboxEnvelope {
    source: String,
    summary: String,
    #[serde(default)]
    event_digest: Option<String>,
    #[serde(default)]
    day_utc: Option<String>,
}

/// Deterministic 64-bit FNV-1a digest for external trigger payloads that omit an explicit ID.
pub fn compute_trigger_digest(source: &str, summary: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in source
        .trim()
        .to_ascii_lowercase()
        .as_bytes()
        .iter()
        .chain(b"\n")
        .chain(summary.trim().as_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("trig-{hash:016x}")
}

/// Pop and archive at most one oldest `.wcx/triggers/*.json` file from `workspace`
/// into `.wcx/triggers/processed/` so queued events are consumed in crash-safe FIFO order.
pub fn pop_next_workspace_trigger_file(workspace: &Path, now_ms: i64) -> Option<TriggerEvent> {
    let triggers_dir = workspace.join(".wcx").join("triggers");
    let entries = fs::read_dir(&triggers_dir).ok()?;
    let mut json_files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("json")
        })
        .collect();
    if json_files.is_empty() {
        return None;
    }
    json_files.sort();
    for path in json_files {
        let raw = fs::read_to_string(&path).ok();
        archive_trigger_file(&triggers_dir, &path, now_ms);
        let Some(raw) = raw else {
            continue;
        };
        let Ok(envelope) = serde_json::from_str::<TriggerInboxEnvelope>(&raw) else {
            continue;
        };
        let source = envelope.source.trim().to_string();
        let summary = envelope.summary.trim().to_string();
        if source.is_empty() || summary.is_empty() {
            continue;
        }
        let event_digest = envelope
            .event_digest
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| compute_trigger_digest(&source, &summary));
        let day_utc = envelope
            .day_utc
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| utc_day_string(now_ms));
        return Some(TriggerEvent {
            source,
            event_digest,
            summary,
            day_utc,
        });
    }
    None
}

fn archive_trigger_file(triggers_dir: &Path, file_path: &Path, now_ms: i64) {
    let processed_dir = triggers_dir.join("processed");
    if fs::create_dir_all(&processed_dir).is_ok() {
        let stem_name = file_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("event.json");
        let dest = processed_dir.join(format!("{now_ms}-{stem_name}"));
        if fs::rename(file_path, &dest).is_ok() {
            return;
        }
        if fs::copy(file_path, &dest).is_ok() {
            let _ = fs::remove_file(file_path);
            return;
        }
    }
    let _ = fs::remove_file(file_path);
}

fn is_eligible_background_goal(view: &GoalView) -> bool {
    view.goal.phase == GoalPhase::Active
        && view.activation == GoalActivation::Armed
        && view.goal.rounds_started < view.goal.max_goal_rounds
}

fn normalize_workspace_key(path: &str) -> String {
    let resolved = fs::canonicalize(path)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string());
    let trimmed = resolved.trim_end_matches(['/', '\\']);
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Evaluate all currently armed `Schedule` and `EventWatch` Goals across `server`
/// at `now_ms`, skipping any thread reported busy by `is_thread_busy`.
///
/// For `EventWatch` Goals, `.wcx/triggers/*.json` in a workspace is popped only
/// when all armed `EventWatch` Goals in that workspace are idle, preserving FIFO
/// delivery without dropping events while a previous patrol turn is running.
pub fn plan_due_background_wakes<S: ThreadStore>(
    server: &AppServer<S>,
    now_ms: i64,
    is_thread_busy: impl Fn(&ThreadId) -> bool,
) -> Result<Vec<PlannedGoalWake>, AppServerError> {
    let armed = server.armed_goals()?;
    if armed.is_empty() {
        return Ok(Vec::new());
    }

    let mut planned = Vec::new();
    let mut scheduled_threads = HashSet::new();
    let mut event_watch_by_workspace: BTreeMap<String, (String, Vec<(ThreadId, GoalView)>)> =
        BTreeMap::new();
    let mut busy_event_workspaces = HashSet::new();

    for (thread_id, workspace, view) in armed {
        if !is_eligible_background_goal(&view) {
            continue;
        }
        match &view.goal.wake_policy {
            GoalWakePolicy::Continuous => {}
            GoalWakePolicy::Schedule { cron_or_window } => {
                if is_thread_busy(&thread_id) {
                    continue;
                }
                let Some(event) = evaluate_schedule_trigger(cron_or_window, now_ms) else {
                    continue;
                };
                if view.goal.evaluate_trigger(&event) == TriggerGateVerdict::Admit {
                    scheduled_threads.insert(thread_id.clone());
                    planned.push(PlannedGoalWake {
                        thread_id,
                        workspace,
                        goal: GoalRef {
                            id: view.goal.id,
                            revision: view.goal.revision,
                        },
                        event,
                    });
                }
            }
            GoalWakePolicy::EventWatch { .. } => {
                let ws_key = normalize_workspace_key(&workspace);
                if is_thread_busy(&thread_id) {
                    busy_event_workspaces.insert(ws_key.clone());
                }
                event_watch_by_workspace
                    .entry(ws_key)
                    .or_insert_with(|| (workspace, Vec::new()))
                    .1
                    .push((thread_id, view));
            }
        }
    }

    for (ws_key, (workspace, watchers)) in event_watch_by_workspace {
        if busy_event_workspaces.contains(&ws_key) || workspace.trim().is_empty() {
            continue;
        }
        let Some(event) = pop_next_workspace_trigger_file(Path::new(&workspace), now_ms) else {
            continue;
        };
        for (thread_id, view) in watchers {
            if scheduled_threads.contains(&thread_id) {
                continue;
            }
            if view.goal.evaluate_trigger(&event) == TriggerGateVerdict::Admit {
                planned.push(PlannedGoalWake {
                    thread_id,
                    workspace: workspace.clone(),
                    goal: GoalRef {
                        id: view.goal.id,
                        revision: view.goal.revision,
                    },
                    event: event.clone(),
                });
            }
        }
    }

    Ok(planned)
}

/// Route an explicitly pushed [`TriggerEvent`] across armed `EventWatch` Goals
/// (optionally scoped to `target_thread`), returning admitted wakes and
/// zero-LLM `TriggerGate` suppressions.
pub fn route_external_trigger<S: ThreadStore>(
    server: &AppServer<S>,
    event: &TriggerEvent,
    target_thread: Option<&ThreadId>,
) -> Result<TriggerBroadcastOutcome, AppServerError> {
    let mut outcome = TriggerBroadcastOutcome::default();
    for (thread_id, workspace, view) in server.armed_goals()? {
        if let Some(target) = target_thread {
            if &thread_id != target {
                continue;
            }
        } else if !matches!(view.goal.wake_policy, GoalWakePolicy::EventWatch { .. }) {
            continue;
        }
        if !is_eligible_background_goal(&view) {
            continue;
        }
        let verdict = view.goal.evaluate_trigger(event);
        if verdict == TriggerGateVerdict::Admit {
            outcome.admitted.push(PlannedGoalWake {
                thread_id,
                workspace,
                goal: GoalRef {
                    id: view.goal.id,
                    revision: view.goal.revision,
                },
                event: event.clone(),
            });
        } else {
            outcome.suppressed.push((thread_id, verdict));
        }
    }
    Ok(outcome)
}
