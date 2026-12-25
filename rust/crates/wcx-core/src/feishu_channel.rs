//! Feishu / Lark real-time IM channel protocol, security gate, and state store.
//!
//! Backed by the local `lark-cli` session (`event consume im.message.receive_v1 --as bot`).
//! Keeps WatchCat strictly Local-First with zero public inbound ports.
//!
//! Security invariants enforced deterministically outside the model:
//! 1. Bot / self-loop drop (`sender_type == "bot"` or empty `sender_id`).
//! 2. Exact `allowed_open_ids` whitelist drop (strangers never reach the LLM).
//! 3. Group chat gate (`allow_group_mentions = false` default; even when true,
//!    requires at least one mention in `mentions`).
//! 4. Persistent `message_id` replay deduplication.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wcx_config::FeishuConfig;

use crate::agent_mail::{
    extract_bracket_tag, is_explicit_draft_decision_text, parse_draft_decision, DraftDecision,
};

const MAX_SEEN_MESSAGE_IDS: usize = 512;
const MAX_CORRELATION_MAP_ENTRIES: usize = 256;

/// Parsed inbound Feishu IM message from `lark-cli event consume im.message.receive_v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeishuInboundMessage {
    pub message_id: String,
    pub chat_id: String,
    pub chat_type: String,
    pub sender_id: String,
    pub sender_type: String,
    pub message_type: String,
    pub content: String,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    pub received_at_ms: i64,
}

/// Outbound Feishu reply sent via `lark-cli im +messages-reply` / `+messages-send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeishuOutboundReply {
    pub chat_id: String,
    #[serde(default)]
    pub reply_to_message_id: Option<String>,
    pub body_markdown: String,
    #[serde(default)]
    pub image_paths: Vec<PathBuf>,
    #[serde(default)]
    pub draft_id_tag: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Structured command derived from an admitted inbound Feishu message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FeishuCommandKind {
    /// New top-level task (or explicit `/new` / `新对话` reset).
    NewTask {
        objective: String,
        #[serde(default)]
        workspace_hint: Option<String>,
    },
    /// Continuation of an existing Feishu-backed thread.
    ReplyToThread {
        thread_id: String,
        instruction: String,
    },
    /// Approval / dismissal / revision for a staged `.wcx/inbox` draft.
    DraftDecision {
        draft_id: String,
        decision: DraftDecision,
    },
}

/// Deterministic security/dedup rejection reasons for inbound Feishu messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeishuRejectReason {
    BotOrSelfMessage,
    SenderNotAllowed,
    GroupNotAllowed,
    DuplicateMessage,
    UnsupportedOrEmptyMessage,
}

/// Result of passing an inbound Feishu message through [`admit_feishu_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeishuAdmissionOutcome {
    Admitted {
        sender_open_id: String,
        command: FeishuCommandKind,
    },
    Rejected {
        reason: FeishuRejectReason,
        detail: String,
    },
}

/// Durable cursor & correlation state persisted in `.wcx/feishu_state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeishuState {
    #[serde(default)]
    pub seen_message_ids: VecDeque<String>,
    #[serde(default)]
    pub message_to_thread: BTreeMap<String, String>,
    #[serde(default)]
    pub chat_to_thread: BTreeMap<String, String>,
    #[serde(default)]
    pub message_to_draft: BTreeMap<String, String>,
    #[serde(default)]
    pub chat_to_pending_draft: BTreeMap<String, String>,
    #[serde(default)]
    pub draft_to_workspace: BTreeMap<String, String>,
    #[serde(default)]
    pub total_admitted: u64,
    #[serde(default)]
    pub total_rejected_security: u64,
    #[serde(default)]
    pub total_replies_sent: u64,
    #[serde(default)]
    pub total_drafts_resolved: u64,
    #[serde(default)]
    pub last_activity_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_text_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

fn trim_btree_map(map: &mut BTreeMap<String, String>, max_len: usize) {
    while map.len() > max_len {
        if let Some(first_key) = map.keys().next().cloned() {
            map.remove(&first_key);
        } else {
            break;
        }
    }
}

impl FeishuState {
    pub fn record_seen_message(&mut self, message_id: &str) {
        let key = message_id.trim();
        if key.is_empty() || self.has_seen_message(key) {
            return;
        }
        self.seen_message_ids.push_back(key.to_string());
        while self.seen_message_ids.len() > MAX_SEEN_MESSAGE_IDS {
            self.seen_message_ids.pop_front();
        }
    }

    pub fn has_seen_message(&self, message_id: &str) -> bool {
        let key = message_id.trim();
        if key.is_empty() {
            return false;
        }
        self.seen_message_ids.iter().any(|id| id == key)
    }

    pub fn bind_message_thread(&mut self, message_id: &str, thread_id: &str) {
        let key = message_id.trim();
        let val = thread_id.trim();
        if key.is_empty() || val.is_empty() {
            return;
        }
        self.message_to_thread
            .insert(key.to_string(), val.to_string());
        trim_btree_map(&mut self.message_to_thread, MAX_CORRELATION_MAP_ENTRIES);
    }

    pub fn bind_chat_thread(&mut self, chat_id: &str, thread_id: &str) {
        let key = chat_id.trim();
        let val = thread_id.trim();
        if key.is_empty() || val.is_empty() {
            return;
        }
        self.chat_to_thread.insert(key.to_string(), val.to_string());
        trim_btree_map(&mut self.chat_to_thread, MAX_CORRELATION_MAP_ENTRIES);
    }

    pub fn bind_message_draft(&mut self, message_id: &str, draft_id: &str) {
        let key = message_id.trim();
        let val = draft_id.trim();
        if key.is_empty() || val.is_empty() {
            return;
        }
        self.message_to_draft
            .insert(key.to_string(), val.to_string());
        trim_btree_map(&mut self.message_to_draft, MAX_CORRELATION_MAP_ENTRIES);
    }

    pub fn set_chat_pending_draft(&mut self, chat_id: &str, draft_id: &str) {
        let key = chat_id.trim();
        let val = draft_id.trim();
        if key.is_empty() || val.is_empty() {
            return;
        }
        self.chat_to_pending_draft
            .insert(key.to_string(), val.to_string());
        trim_btree_map(&mut self.chat_to_pending_draft, MAX_CORRELATION_MAP_ENTRIES);
    }

    pub fn clear_chat_pending_draft(&mut self, chat_id: &str) {
        self.chat_to_pending_draft.remove(chat_id.trim());
    }

    pub fn bind_draft_workspace(&mut self, draft_id: &str, workspace: &Path) {
        let key = draft_id.trim();
        let ws = workspace.to_string_lossy();
        if key.is_empty() || ws.trim().is_empty() {
            return;
        }
        self.draft_to_workspace
            .insert(key.to_string(), ws.to_string());
        trim_btree_map(&mut self.draft_to_workspace, MAX_CORRELATION_MAP_ENTRIES);
    }

    pub fn workspace_for_draft(&self, draft_id: &str) -> Option<PathBuf> {
        self.draft_to_workspace
            .get(draft_id.trim())
            .map(PathBuf::from)
    }
}

pub fn feishu_state_path(workspace: &Path) -> PathBuf {
    workspace.join(".wcx").join("feishu_state.json")
}

pub fn load_feishu_state(workspace: &Path) -> FeishuState {
    let path = feishu_state_path(workspace);
    let Ok(raw) = fs::read_to_string(path) else {
        return FeishuState::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_feishu_state(workspace: &Path, state: &FeishuState) -> Result<(), String> {
    let path = feishu_state_path(workspace);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(state)
        .map_err(|e| format!("failed to serialize feishu state: {e}"))?;
    fs::write(&path, body).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Ingress transport draining queued real-time Feishu messages.
pub trait FeishuIngressTransport {
    fn drain_messages(&self) -> Result<Vec<FeishuInboundMessage>, String>;
}

/// Egress transport sending replies (and optional image evidence) via Feishu.
pub trait FeishuEgressTransport {
    fn send_reply(&self, reply: &FeishuOutboundReply) -> Result<String, String>;
}

fn strip_leading_mentions(text: &str, mentions: &[String]) -> String {
    let mut current = text.trim();
    loop {
        let mut stripped = false;
        if let Some(rest) = current.strip_prefix("@_user_") {
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits > 0 {
                current = rest[digits..].trim_start();
                stripped = true;
            }
        }
        if !stripped {
            for m in mentions {
                let name = m.trim().trim_start_matches('@');
                if name.is_empty() {
                    continue;
                }
                let tag = format!("@{name}");
                if let Some(rest) = current.strip_prefix(&tag) {
                    current = rest.trim_start();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    current.trim().to_string()
}

fn extract_clean_content(msg: &FeishuInboundMessage) -> String {
    let raw = msg.content.trim();
    if raw.is_empty() {
        return String::new();
    }
    let extracted = if msg.message_type.eq_ignore_ascii_case("interactive") {
        // Card payloads arrive as raw JSON strings; extract readable text fields when possible.
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            let title = val
                .pointer("/header/title/content")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            let text = val
                .get("text")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            match (title.is_empty(), text.is_empty()) {
                (false, false) => format!("{title}\n{text}"),
                (false, true) => title.to_string(),
                (true, false) => text.to_string(),
                (true, true) => String::new(),
            }
        } else {
            String::new()
        }
    } else {
        raw.to_string()
    };
    strip_leading_mentions(&extracted, &msg.mentions)
}

fn strip_reset_prefix(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    for prefix in ["/new", "/reset", "新对话", "新任务"] {
        if trimmed == prefix {
            return Some("");
        }
        if prefix.is_ascii() {
            if trimmed.len() > prefix.len()
                && trimmed.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            {
                let rest = &trimmed[prefix.len()..];
                if rest.starts_with([' ', '\t', '\n', '\r', ':', '：']) {
                    return Some(
                        rest.trim_start_matches([' ', '\t', '\n', '\r', ':', '：'])
                            .trim(),
                    );
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix(prefix) {
            if rest.starts_with([' ', '\t', '\n', '\r', ':', '：']) {
                return Some(
                    rest.trim_start_matches([' ', '\t', '\n', '\r', ':', '：'])
                        .trim(),
                );
            }
        }
    }
    None
}

fn lookup_by_reply_or_root<'a>(
    map: &'a BTreeMap<String, String>,
    reply_to: Option<&str>,
    root_id: Option<&str>,
) -> Option<&'a String> {
    if let Some(id) = reply_to.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(val) = map.get(id) {
            return Some(val);
        }
    }
    if let Some(id) = root_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(val) = map.get(id) {
            return Some(val);
        }
    }
    None
}

/// Validate and classify an inbound Feishu message deterministically before
/// any content is permitted to reach `AgentLoop`.
pub fn admit_feishu_message(
    cfg: &FeishuConfig,
    state: &FeishuState,
    msg: &FeishuInboundMessage,
) -> FeishuAdmissionOutcome {
    let sender = msg.sender_id.trim();

    // 1. Anti-loop: drop bot/self or anonymous sender messages.
    if msg.sender_type.eq_ignore_ascii_case("bot") || sender.is_empty() {
        return FeishuAdmissionOutcome::Rejected {
            reason: FeishuRejectReason::BotOrSelfMessage,
            detail: "ignored bot or empty sender message".to_string(),
        };
    }

    // 2. Strict open_id whitelist (preserve exact case of ou_... IDs).
    let sender_allowed = cfg
        .allowed_open_ids
        .iter()
        .map(|s| s.trim())
        .any(|allowed| !allowed.is_empty() && allowed == sender);
    if !sender_allowed {
        return FeishuAdmissionOutcome::Rejected {
            reason: FeishuRejectReason::SenderNotAllowed,
            detail: "sender open_id is not in feishu.allowed_open_ids".to_string(),
        };
    }

    // 3. Group chat gate: only allow P2P by default; group requires opt-in + mention.
    let is_p2p = msg.chat_type.eq_ignore_ascii_case("p2p");
    if !is_p2p && !(cfg.allow_group_mentions && !msg.mentions.is_empty()) {
        return FeishuAdmissionOutcome::Rejected {
            reason: FeishuRejectReason::GroupNotAllowed,
            detail: "group messages are disabled or did not mention the bot".to_string(),
        };
    }

    // 4. Replay deduplication on message_id.
    let msg_id = msg.message_id.trim();
    if msg_id.is_empty() || state.has_seen_message(msg_id) {
        return FeishuAdmissionOutcome::Rejected {
            reason: FeishuRejectReason::DuplicateMessage,
            detail: "message_id is empty or was already processed".to_string(),
        };
    }

    // 5. Extract and normalize message text.
    let clean = extract_clean_content(msg);
    if clean.is_empty() {
        return FeishuAdmissionOutcome::Rejected {
            reason: FeishuRejectReason::UnsupportedOrEmptyMessage,
            detail: "message content is empty or unsupported".to_string(),
        };
    }

    // 6. Classify command.
    // 6a. Explicit [WCX-DRAFT:id] tag or reply_to/root_id mapped to a draft.
    let explicit_draft = extract_bracket_tag(&clean, "WCX-DRAFT:")
        .or_else(|| {
            lookup_by_reply_or_root(
                &state.message_to_draft,
                msg.reply_to.as_deref(),
                msg.root_id.as_deref(),
            )
            .cloned()
        });
    if let Some(draft_id) = explicit_draft {
        return FeishuAdmissionOutcome::Admitted {
            sender_open_id: sender.to_string(),
            command: FeishuCommandKind::DraftDecision {
                draft_id,
                decision: parse_draft_decision(&clean),
            },
        };
    }

    // 6b. P2P implicit draft decision when a draft is pending and text is an explicit decision phrase.
    if is_p2p {
        if let Some(draft_id) = state.chat_to_pending_draft.get(msg.chat_id.trim()) {
            if is_explicit_draft_decision_text(&clean) {
                return FeishuAdmissionOutcome::Admitted {
                    sender_open_id: sender.to_string(),
                    command: FeishuCommandKind::DraftDecision {
                        draft_id: draft_id.clone(),
                        decision: parse_draft_decision(&clean),
                    },
                };
            }
        }
    }

    // 6c. Explicit /new /reset 新对话 新任务 prefix always starts a new thread.
    if let Some(rest) = strip_reset_prefix(&clean) {
        if rest.is_empty() {
            return FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::UnsupportedOrEmptyMessage,
                detail: "reset prefix without task text".to_string(),
            };
        }
        let workspace_hint = extract_bracket_tag(rest, "ws:");
        return FeishuAdmissionOutcome::Admitted {
            sender_open_id: sender.to_string(),
            command: FeishuCommandKind::NewTask {
                objective: rest.to_string(),
                workspace_hint,
            },
        };
    }

    // 6d. Explicit [WCX-THREAD:id] tag or reply_to/root_id mapped to a thread.
    let explicit_thread = extract_bracket_tag(&clean, "WCX-THREAD:")
        .or_else(|| {
            lookup_by_reply_or_root(
                &state.message_to_thread,
                msg.reply_to.as_deref(),
                msg.root_id.as_deref(),
            )
            .cloned()
        });
    if let Some(thread_id) = explicit_thread {
        return FeishuAdmissionOutcome::Admitted {
            sender_open_id: sender.to_string(),
            command: FeishuCommandKind::ReplyToThread {
                thread_id,
                instruction: clean,
            },
        };
    }

    // 6e. P2P multi-turn continuation (unless explicitly switching workspace via [ws: ...]).
    let workspace_hint = extract_bracket_tag(&clean, "ws:");
    if is_p2p && workspace_hint.is_none() {
        if let Some(thread_id) = state.chat_to_thread.get(msg.chat_id.trim()) {
            return FeishuAdmissionOutcome::Admitted {
                sender_open_id: sender.to_string(),
                command: FeishuCommandKind::ReplyToThread {
                    thread_id: thread_id.clone(),
                    instruction: clean,
                },
            };
        }
    }

    // 6f. Default: new task.
    FeishuAdmissionOutcome::Admitted {
        sender_open_id: sender.to_string(),
        command: FeishuCommandKind::NewTask {
            objective: clean,
            workspace_hint,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> FeishuConfig {
        FeishuConfig {
            enabled: true,
            allowed_open_ids: vec!["ou_owner_1".into()],
            allow_group_mentions: false,
            send_screenshots: true,
            cli_bin: String::new(),
        }
    }

    fn base_msg(id: &str, text: &str) -> FeishuInboundMessage {
        FeishuInboundMessage {
            message_id: id.into(),
            chat_id: "oc_p2p_1".into(),
            chat_type: "p2p".into(),
            sender_id: "ou_owner_1".into(),
            sender_type: "user".into(),
            message_type: "text".into(),
            content: text.into(),
            root_id: None,
            reply_to: None,
            thread_id: None,
            mentions: Vec::new(),
            received_at_ms: 1_798_000_000_000,
        }
    }

    #[test]
    fn rejects_bot_stranger_group_and_duplicate_messages() {
        let cfg = test_cfg();
        let mut state = FeishuState::default();

        let mut bot_msg = base_msg("om_1", "hello");
        bot_msg.sender_type = "bot".into();
        assert_eq!(
            admit_feishu_message(&cfg, &state, &bot_msg),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::BotOrSelfMessage,
                detail: "ignored bot or empty sender message".into(),
            }
        );

        let mut stranger = base_msg("om_2", "hello");
        stranger.sender_id = "ou_evil".into();
        assert!(matches!(
            admit_feishu_message(&cfg, &state, &stranger),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::SenderNotAllowed,
                ..
            }
        ));

        let mut group_msg = base_msg("om_3", "hello");
        group_msg.chat_type = "group".into();
        assert!(matches!(
            admit_feishu_message(&cfg, &state, &group_msg),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::GroupNotAllowed,
                ..
            }
        ));

        // Even with allow_group_mentions = true, unmentioned group message is dropped.
        let mut group_cfg = cfg.clone();
        group_cfg.allow_group_mentions = true;
        assert!(matches!(
            admit_feishu_message(&group_cfg, &state, &group_msg),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::GroupNotAllowed,
                ..
            }
        ));
        group_msg.mentions = vec!["WatchCat".into()];
        group_msg.content = "@WatchCat 查看状态".into();
        assert!(matches!(
            admit_feishu_message(&group_cfg, &state, &group_msg),
            FeishuAdmissionOutcome::Admitted {
                command: FeishuCommandKind::NewTask { ref objective, .. },
                ..
            } if objective == "查看状态"
        ));

        // Deduplication.
        state.record_seen_message("om_4");
        let dup = base_msg("om_4", "hello again");
        assert!(matches!(
            admit_feishu_message(&cfg, &state, &dup),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::DuplicateMessage,
                ..
            }
        ));
    }

    #[test]
    fn p2p_continues_thread_and_resets_on_new_prefix() {
        let cfg = test_cfg();
        let mut state = FeishuState::default();
        state.bind_chat_thread("oc_p2p_1", "feishu-t1");

        let follow = base_msg("om_10", "继续看看日志");
        assert_eq!(
            admit_feishu_message(&cfg, &state, &follow),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::ReplyToThread {
                    thread_id: "feishu-t1".into(),
                    instruction: "继续看看日志".into(),
                },
            }
        );

        let reset = base_msg("om_11", "/new [ws: watchcat] 检查桌面");
        assert_eq!(
            admit_feishu_message(&cfg, &state, &reset),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::NewTask {
                    objective: "[ws: watchcat] 检查桌面".into(),
                    workspace_hint: Some("watchcat".into()),
                },
            }
        );

        let reset_zh = base_msg("om_12", "新对话：帮我看下屏幕");
        assert_eq!(
            admit_feishu_message(&cfg, &state, &reset_zh),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::NewTask {
                    objective: "帮我看下屏幕".into(),
                    workspace_hint: None,
                },
            }
        );

        // Bare /new rejected as empty.
        let bare = base_msg("om_13", "/new");
        assert!(matches!(
            admit_feishu_message(&cfg, &state, &bare),
            FeishuAdmissionOutcome::Rejected {
                reason: FeishuRejectReason::UnsupportedOrEmptyMessage,
                ..
            }
        ));
    }

    #[test]
    fn resolves_explicit_and_p2p_implicit_draft_decisions() {
        let cfg = test_cfg();
        let mut state = FeishuState::default();
        state.bind_chat_thread("oc_p2p_1", "feishu-t1");
        state.bind_message_draft("om_bot_draft", "draft-100");
        state.set_chat_pending_draft("oc_p2p_1", "draft-100");

        // Reply directly to bot draft message.
        let mut explicit = base_msg("om_20", "忽略：不需要了");
        explicit.reply_to = Some("om_bot_draft".into());
        assert_eq!(
            admit_feishu_message(&cfg, &state, &explicit),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::DraftDecision {
                    draft_id: "draft-100".into(),
                    decision: DraftDecision::Dismiss {
                        reason: Some("不需要了".into()),
                    },
                },
            }
        );

        // P2P short approval without reply_to hits pending draft.
        let implicit_ok = base_msg("om_21", "同意");
        assert_eq!(
            admit_feishu_message(&cfg, &state, &implicit_ok),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::DraftDecision {
                    draft_id: "draft-100".into(),
                    decision: DraftDecision::Approve,
                },
            }
        );

        // Unrelated follow-up question in P2P still continues the thread instead of revising draft.
        let question = base_msg("om_22", "顺便告诉我现在几点了");
        assert_eq!(
            admit_feishu_message(&cfg, &state, &question),
            FeishuAdmissionOutcome::Admitted {
                sender_open_id: "ou_owner_1".into(),
                command: FeishuCommandKind::ReplyToThread {
                    thread_id: "feishu-t1".into(),
                    instruction: "顺便告诉我现在几点了".into(),
                },
            }
        );
    }

    #[test]
    fn state_persists_and_reloads_round_trip() {
        let dir = crate::test_support::unique_temp_dir("wcx_feishu_state");
        let mut state = FeishuState::default();
        state.record_seen_message("om_x");
        state.bind_chat_thread("oc_1", "feishu-t9");
        state.bind_message_thread("om_bot_1", "feishu-t9");
        state.bind_draft_workspace("draft-1", &dir);
        state.total_admitted = 3;
        save_feishu_state(&dir, &state).unwrap();

        let loaded = load_feishu_state(&dir);
        assert!(loaded.has_seen_message("om_x"));
        assert_eq!(loaded.chat_to_thread.get("oc_1").map(String::as_str), Some("feishu-t9"));
        assert_eq!(loaded.workspace_for_draft("draft-1"), Some(dir.clone()));
        assert_eq!(loaded.total_admitted, 3);
        let _ = fs::remove_dir_all(dir);
    }
}
