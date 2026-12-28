//! Live Feishu / Lark transport backed by the local `@larksuite/cli` (`lark-cli`).
//!
//! Subprocess contract (per `lark-event` and `lark-shared` skills):
//! - `event consume im.message.receive_v1 --as bot` treats stdin EOF on
//!   unbounded runs as an immediate graceful shutdown signal (`reason: signal`).
//!   We MUST spawn it with `Stdio::piped()` and keep `ChildStdin` alive inside
//!   [`FeishuWatchGuard`] until drop. NEVER pass `Stdio::null()` and NEVER
//!   force-kill (`kill -9`) before trying graceful stdin EOF shutdown.
//! - Outbound `im +messages-reply` / `+messages-send` success is checked
//!   strictly via JSON `ok == true` (NEVER `code == 0`).
//! - Local `--image` paths MUST be cwd-relative filenames with no `..` and no
//!   absolute path; we set `.current_dir(parent)` and pass only `file_name()`.
//! - Text/markdown bodies are piped via stdin (`--markdown -` / `--text -`) so
//!   Windows `cmd.exe` never splits `&` or mangles newlines/quotes.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use wcx_config::FeishuConfig;
use wcx_core::{
    FeishuEgressTransport, FeishuInboundMessage, FeishuIngressTransport, FeishuOutboundReply,
};

const MAX_IDEMPOTENCY_KEY_CHARS: usize = 50;

pub(crate) fn resolve_lark_cli_bin(cfg: &FeishuConfig) -> String {
    if let Some(env_bin) = std::env::var("WATCHCAT_LARK_CLI_BIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return env_bin;
    }
    if !cfg.cli_bin.trim().is_empty() {
        return cfg.cli_bin.trim().to_string();
    }
    if cfg!(windows) {
        "lark-cli.cmd".to_string()
    } else {
        "lark-cli".to_string()
    }
}

/// Lifecycle guard keeping `lark-cli event consume im.message.receive_v1 --as bot`
/// alive via an open stdin pipe and shutting it down gracefully on drop.
pub(crate) struct FeishuWatchGuard {
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
}

impl Drop for FeishuWatchGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Closing stdin signals graceful exit to unbounded `lark-cli event consume`.
        if let Ok(mut stdin_guard) = self.stdin.lock() {
            stdin_guard.take();
        }
        if let Ok(mut child_guard) = self.child.lock() {
            if let Some(mut proc) = child_guard.take() {
                let mut exited = false;
                for _ in 0..15 {
                    match proc.try_wait() {
                        Ok(Some(_)) => {
                            exited = true;
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                        Err(_) => break,
                    }
                }
                if !exited {
                    let _ = proc.kill();
                    let _ = proc.wait();
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LarkCliTransport {
    cli_bin: String,
    queued_messages: Arc<Mutex<Vec<FeishuInboundMessage>>>,
}

impl LarkCliTransport {
    pub(crate) fn new(cfg: FeishuConfig) -> Self {
        Self {
            cli_bin: resolve_lark_cli_bin(&cfg),
            queued_messages: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn spawn_watch_listener(
        &self,
        wake_tx: tokio::sync::mpsc::UnboundedSender<()>,
    ) -> Option<FeishuWatchGuard> {
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let stdin_slot: Arc<Mutex<Option<ChildStdin>>> = Arc::new(Mutex::new(None));

        let stop_bg = stop.clone();
        let child_bg = child_slot.clone();
        let stdin_bg = stdin_slot.clone();
        let cli_bin = self.cli_bin.clone();
        let queued = self.queued_messages.clone();

        std::thread::spawn(move || {
            let mut backoff_secs = 3u64;
            while !stop_bg.load(Ordering::SeqCst) {
                let spawned = Command::new(&cli_bin)
                    .args(["event", "consume", "im.message.receive_v1", "--as", "bot"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn();
                let mut child = match spawned {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!(
                            "[wcx-daemon][feishu] lark-cli spawn failed: {err} (retry in {backoff_secs}s)"
                        );
                        sleep_with_stop(&stop_bg, backoff_secs);
                        backoff_secs = crate::mail_transport::next_watch_backoff_secs(
                            backoff_secs,
                            Duration::ZERO,
                            Duration::from_secs(15),
                            60,
                        );
                        continue;
                    }
                };
                let started_at = Instant::now();
                let child_stdin = child.stdin.take();
                let child_stdout = child.stdout.take();
                let child_stderr = child.stderr.take();
                if let Ok(mut guard) = stdin_bg.lock() {
                    *guard = child_stdin;
                }
                if let Ok(mut guard) = child_bg.lock() {
                    *guard = Some(child);
                }

                let stderr_handle = child_stderr.map(|stderr| {
                    std::thread::spawn(move || {
                        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if trimmed.contains("[event] ready")
                                || trimmed.contains("[source]")
                                || trimmed.contains("[event] exited")
                                || trimmed.contains("\"ok\":false")
                                || trimmed.contains("error")
                                || trimmed.contains("Error")
                                || trimmed.contains("WARN")
                            {
                                eprintln!("[wcx-daemon][feishu] {trimmed}");
                            }
                        }
                    })
                });

                if let Some(stdout) = child_stdout {
                    for line in BufReader::new(stdout).lines() {
                        if stop_bg.load(Ordering::SeqCst) {
                            break;
                        }
                        let Ok(line) = line else {
                            break;
                        };
                        let now_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                            .try_into()
                            .unwrap_or(i64::MAX);
                        match parse_lark_im_receive_line(&line, now_ms) {
                            Ok(Some(msg)) => {
                                if let Ok(mut q) = queued.lock() {
                                    q.push(msg);
                                }
                                let _ = wake_tx.send(());
                            }
                            Ok(None) => {}
                            Err(err) => {
                                eprintln!("[wcx-daemon][feishu] event parse error: {err}");
                            }
                        }
                    }
                }

                if let Ok(mut stdin_guard) = stdin_bg.lock() {
                    stdin_guard.take();
                }
                if let Ok(mut child_guard) = child_bg.lock() {
                    if let Some(mut proc) = child_guard.take() {
                        let _ = proc.wait();
                    }
                }
                if let Some(handle) = stderr_handle {
                    let _ = handle.join();
                }
                if !stop_bg.load(Ordering::SeqCst) {
                    let uptime = started_at.elapsed();
                    backoff_secs = crate::mail_transport::next_watch_backoff_secs(
                        backoff_secs,
                        uptime,
                        Duration::from_secs(15),
                        60,
                    );
                    eprintln!(
                        "[wcx-daemon][feishu] lark-cli exited (uptime={}s), reconnecting in {}s",
                        uptime.as_secs(),
                        backoff_secs
                    );
                    sleep_with_stop(&stop_bg, backoff_secs);
                }
            }
        });

        Some(FeishuWatchGuard {
            stop,
            child: child_slot,
            stdin: stdin_slot,
        })
    }
}

fn sleep_with_stop(stop: &AtomicBool, secs: u64) {
    let steps = secs.saturating_mul(4);
    for _ in 0..steps {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Parse one flattened NDJSON event emitted by `lark-cli event consume im.message.receive_v1`.
pub(crate) fn parse_lark_im_receive_line(
    line: &str,
    now_ms: i64,
) -> Result<Option<FeishuInboundMessage>, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|err| format!("failed to parse lark-cli event JSON: {err}"))?;
    let Some(message_id) = val
        .get("message_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let chat_id = val
        .get("chat_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let chat_type = val
        .get("chat_type")
        .and_then(Value::as_str)
        .unwrap_or("p2p")
        .trim()
        .to_string();
    let sender_id = val
        .get("sender_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let sender_type = val
        .get("sender_type")
        .and_then(Value::as_str)
        .unwrap_or("user")
        .trim()
        .to_string();
    let message_type = val
        .get("message_type")
        .and_then(Value::as_str)
        .unwrap_or("text")
        .trim()
        .to_string();
    let content = val
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let root_id = val
        .get("root_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let reply_to = val
        .get("reply_to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let thread_id = val
        .get("thread_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mentions = val
        .get("mentions")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_str()
                        .or_else(|| item.get("name").and_then(Value::as_str))
                        .or_else(|| item.get("key").and_then(Value::as_str))
                        .or_else(|| item.get("id").and_then(Value::as_str))
                        .or_else(|| item.get("open_id").and_then(Value::as_str))
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let received_at_ms = val
        .get("create_time")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .unwrap_or(now_ms);

    Ok(Some(FeishuInboundMessage {
        message_id: message_id.to_string(),
        chat_id,
        chat_type,
        sender_id,
        sender_type,
        message_type,
        content,
        root_id,
        reply_to,
        thread_id,
        mentions,
        received_at_ms,
    }))
}

pub(crate) fn looks_like_feishu_markdown(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.lines().any(|line| {
        let l = line.trim();
        l.starts_with("```")
            || l.starts_with("# ")
            || l.starts_with("## ")
            || l.starts_with("### ")
            || l.starts_with("- ")
            || l.starts_with("* ")
            || l.starts_with("> ")
            || l.contains("**")
            || l.contains('`')
    })
}

fn truncate_idempotency_key(raw: &str) -> String {
    raw.trim()
        .chars()
        .take(MAX_IDEMPOTENCY_KEY_CHARS)
        .collect()
}

pub(crate) fn build_feishu_text_args(
    reply: &FeishuOutboundReply,
    use_markdown: bool,
) -> Vec<String> {
    let mut args = vec!["im".to_string()];
    if let Some(om_id) = reply
        .reply_to_message_id
        .as_deref()
        .map(str::trim)
        .filter(|id| id.starts_with("om_"))
    {
        args.push("+messages-reply".to_string());
        args.push("--message-id".to_string());
        args.push(om_id.to_string());
    } else {
        args.push("+messages-send".to_string());
        args.push("--chat-id".to_string());
        args.push(reply.chat_id.trim().to_string());
    }
    args.push("--as".to_string());
    args.push("bot".to_string());
    args.push(if use_markdown { "--markdown" } else { "--text" }.to_string());
    args.push("-".to_string());
    if let Some(key) = reply
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--idempotency-key".to_string());
        args.push(truncate_idempotency_key(key));
    }
    args
}

pub(crate) fn build_feishu_image_args(
    reply: &FeishuOutboundReply,
    filename: &str,
    image_index: usize,
) -> Vec<String> {
    let mut args = vec!["im".to_string()];
    if let Some(om_id) = reply
        .reply_to_message_id
        .as_deref()
        .map(str::trim)
        .filter(|id| id.starts_with("om_"))
    {
        args.push("+messages-reply".to_string());
        args.push("--message-id".to_string());
        args.push(om_id.to_string());
    } else {
        args.push("+messages-send".to_string());
        args.push("--chat-id".to_string());
        args.push(reply.chat_id.trim().to_string());
    }
    args.push("--as".to_string());
    args.push("bot".to_string());
    args.push("--image".to_string());
    args.push(filename.to_string());
    if let Some(key) = reply
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let suffix = format!("-img{image_index}");
        let base_cap = MAX_IDEMPOTENCY_KEY_CHARS.saturating_sub(suffix.len());
        let base: String = key.chars().take(base_cap).collect();
        args.push("--idempotency-key".to_string());
        args.push(format!("{base}{suffix}"));
    }
    args
}

/// Strictly check `ok == true` per `lark-shared` JSON output contract (NEVER `code == 0`).
pub(crate) fn parse_lark_send_response(raw: &str) -> Result<String, String> {
    let value: Value = serde_json::from_str(raw.trim())
        .map_err(|err| format!("failed to parse lark-cli send JSON: {err}"))?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = value
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("unknown lark-cli error");
        let hint = value
            .pointer("/error/hint")
            .and_then(Value::as_str)
            .unwrap_or("");
        return if hint.is_empty() {
            Err(format!("lark-cli send failed: {msg}"))
        } else {
            Err(format!("lark-cli send failed: {msg} ({hint})"))
        };
    }
    let msg_id = value
        .pointer("/data/message_id")
        .or_else(|| value.pointer("/data/data/message_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("feishu-sent");
    Ok(msg_id.to_string())
}

fn run_lark_send_with_stdin(
    cli_bin: &str,
    args: &[String],
    stdin_body: &str,
    cwd: Option<&Path>,
) -> Result<String, String> {
    let mut cmd = Command::new(cli_bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{cli_bin}': {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_body.as_bytes())
            .map_err(|e| format!("failed to write lark-cli stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for lark-cli: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        for raw in [&stderr, &stdout] {
            if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
                if val.get("ok").and_then(Value::as_bool) == Some(false) {
                    return parse_lark_send_response(raw);
                }
            }
        }
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "lark-cli exited with {}: {detail}",
            output.status
        ));
    }
    parse_lark_send_response(&stdout)
}

fn send_feishu_reply_blocking(cli_bin: &str, reply: &FeishuOutboundReply) -> Result<String, String> {
    let body = reply.body_markdown.trim();
    if body.is_empty() && reply.image_paths.is_empty() {
        return Err("feishu outbound reply is empty".to_string());
    }

    let mut out_msg_id = String::new();
    if !body.is_empty() {
        let prefer_md = looks_like_feishu_markdown(body);
        let primary_args = build_feishu_text_args(reply, prefer_md);
        match run_lark_send_with_stdin(cli_bin, &primary_args, body, None) {
            Ok(id) => out_msg_id = id,
            Err(first_err) if prefer_md => {
                eprintln!("[wcx-daemon][feishu] markdown reply failed ({first_err}); retrying as plain text");
                let fallback_args = build_feishu_text_args(reply, false);
                out_msg_id = run_lark_send_with_stdin(cli_bin, &fallback_args, body, None)?;
            }
            Err(err) => return Err(err),
        }
    }

    for (idx, path) in reply.image_paths.iter().enumerate() {
        if !path.is_file() {
            continue;
        }
        let Some(parent) = path.parent() else {
            continue;
        };
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name.is_empty()
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains("..")
        {
            eprintln!(
                "[wcx-daemon][feishu] skipped unsafe image filename: {}",
                path.display()
            );
            continue;
        }
        let img_args = build_feishu_image_args(reply, file_name, idx);
        match run_lark_send_with_stdin(cli_bin, &img_args, "", Some(parent)) {
            Ok(img_id) => {
                if out_msg_id.is_empty() {
                    out_msg_id = img_id;
                }
            }
            Err(err) => {
                eprintln!(
                    "[wcx-daemon][feishu] image send failed ({}): {err}",
                    path.display()
                );
                if out_msg_id.is_empty() {
                    return Err(err);
                }
            }
        }
    }

    Ok(if out_msg_id.is_empty() {
        "feishu-sent".to_string()
    } else {
        out_msg_id
    })
}

impl FeishuIngressTransport for LarkCliTransport {
    fn drain_messages(&self) -> Result<Vec<FeishuInboundMessage>, String> {
        let mut guard = self
            .queued_messages
            .lock()
            .map_err(|_| "feishu message queue mutex poisoned".to_string())?;
        Ok(std::mem::take(&mut *guard))
    }
}

impl FeishuEgressTransport for LarkCliTransport {
    fn send_reply(&self, reply: &FeishuOutboundReply) -> Result<String, String> {
        let cli_bin = self.cli_bin.clone();
        let reply = reply.clone();
        std::thread::spawn(move || send_feishu_reply_blocking(&cli_bin, &reply))
            .join()
            .map_err(|_| "feishu send worker thread panicked".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_im_message_receive_event() {
        let raw = r#"{
            "message_id": "om_abc123",
            "chat_id": "oc_chat1",
            "chat_type": "group",
            "sender_id": "ou_owner1",
            "sender_type": "user",
            "message_type": "text",
            "content": "@WatchCat 截个屏看看",
            "create_time": "1798182758618",
            "root_id": "om_root1",
            "reply_to": "om_parent1",
            "thread_id": "omt_1",
            "mentions": [{"name": "WatchCat", "open_id": "ou_bot"}]
        }"#;
        let msg = parse_lark_im_receive_line(raw, 100).unwrap().unwrap();
        assert_eq!(msg.message_id, "om_abc123");
        assert_eq!(msg.chat_id, "oc_chat1");
        assert_eq!(msg.chat_type, "group");
        assert_eq!(msg.sender_id, "ou_owner1");
        assert_eq!(msg.sender_type, "user");
        assert_eq!(msg.received_at_ms, 1_798_182_758_618);
        assert_eq!(msg.root_id.as_deref(), Some("om_root1"));
        assert_eq!(msg.reply_to.as_deref(), Some("om_parent1"));
        assert_eq!(msg.mentions, vec!["WatchCat"]);
    }

    #[test]
    fn send_response_checks_ok_true_not_code_zero() {
        let ok_json = r#"{"ok":true,"identity":"bot","data":{"message_id":"om_out_9"}}"#;
        assert_eq!(parse_lark_send_response(ok_json).unwrap(), "om_out_9");

        // Old OpenAPI shape without ok:true must fail.
        let legacy_json = r#"{"code":0,"msg":"ok"}"#;
        assert!(parse_lark_send_response(legacy_json).is_err());

        let err_json = r#"{"ok":false,"error":{"message":"missing scope","hint":"re-auth"}}"#;
        let err = parse_lark_send_response(err_json).unwrap_err();
        assert!(err.contains("missing scope") && err.contains("re-auth"));
    }

    #[test]
    fn builds_reply_and_image_args_with_cwd_relative_filename() {
        let reply = FeishuOutboundReply {
            chat_id: "oc_1".into(),
            reply_to_message_id: Some("om_in_1".into()),
            body_markdown: "**ok**".into(),
            image_paths: Vec::new(),
            draft_id_tag: None,
            idempotency_key: Some("k".repeat(60)),
        };
        assert!(looks_like_feishu_markdown(&reply.body_markdown));
        assert!(!looks_like_feishu_markdown("好的，已收到"));

        let text_args = build_feishu_text_args(&reply, true);
        assert!(text_args.starts_with(&[
            "im".to_string(),
            "+messages-reply".to_string(),
            "--message-id".to_string(),
            "om_in_1".to_string(),
            "--as".to_string(),
            "bot".to_string(),
            "--markdown".to_string(),
            "-".to_string(),
        ]));
        let key_idx = text_args.iter().position(|s| s == "--idempotency-key").unwrap();
        assert_eq!(text_args[key_idx + 1].len(), MAX_IDEMPOTENCY_KEY_CHARS);

        let img_args = build_feishu_image_args(&reply, "dobs-1.png", 0);
        assert!(img_args.contains(&"--image".to_string()));
        assert!(img_args.contains(&"dobs-1.png".to_string()));
        let img_key_idx = img_args.iter().position(|s| s == "--idempotency-key").unwrap();
        assert!(img_args[img_key_idx + 1].len() <= MAX_IDEMPOTENCY_KEY_CHARS);
        assert!(img_args[img_key_idx + 1].ends_with("-img0"));
    }
}
