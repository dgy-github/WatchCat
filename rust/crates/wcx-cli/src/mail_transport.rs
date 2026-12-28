//! Pure-Rust TLS IMAP (port 993) and SMTP (port 465) transport for Agent Mail.
//!
//! Reuses `rustls 0.23` (`ring`), `webpki-roots`, and `base64` already locked in
//! `rust/Cargo.lock` — zero extra heavyweight mail dependencies required.
//!
//! All blocking TLS socket I/O runs inside a dedicated `std::thread::spawn` so
//! it is always safe to call from `tokio`'s `current_thread` runtime.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde_json::Value;
use wcx_config::AgentMailConfig;
use wcx_core::{
    extract_email_address, extract_quoted_correlation_refs, format_rfc5322_outbound,
    parse_raw_inbound_mail, strip_html_tags, strip_quoted_reply, validate_outbound_report,
    InboundMailMessage, MailAttachmentRef, MailEgressTransport, MailIngressTransport,
    OutboundMailReport,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FETCH_PER_CYCLE: usize = 10;
const AGENTLY_WATCH_RECONCILE_INTERVAL: Duration = Duration::from_secs(300);
const AGENTLY_WATCH_HEALTHY_UPTIME: Duration = Duration::from_secs(15);
const AGENTLY_WATCH_MAX_BACKOFF_SECS: u64 = 60;

/// Compute the next reconnect backoff delay after a watch listener exits or fails to spawn.
/// Resets to 3s only after the session stayed up for at least `healthy_threshold`.
pub(crate) fn next_watch_backoff_secs(
    current_backoff_secs: u64,
    session_uptime: Duration,
    healthy_threshold: Duration,
    max_backoff_secs: u64,
) -> u64 {
    if session_uptime >= healthy_threshold {
        3
    } else {
        current_backoff_secs
            .saturating_mul(2)
            .clamp(3, max_backoff_secs)
    }
}

/// Decide whether `agently-cli message +list` should run on this cycle.
/// Defers polling while `+watch` is backing off (to avoid piling onto OAuth lock
/// contention during sleep/network recovery) and while `+watch` is healthy until
/// the safety-net reconcile interval elapses.
pub(crate) fn should_run_agently_list_poll(
    watch_running: bool,
    watch_in_backoff: bool,
    last_reconcile_elapsed: Option<Duration>,
    reconcile_interval: Duration,
) -> bool {
    if watch_in_backoff {
        return false;
    }
    if watch_running {
        return last_reconcile_elapsed.is_none_or(|elapsed| elapsed >= reconcile_interval);
    }
    true
}

/// Detect transient `agently-cli` token storage lock contention errors.
pub(crate) fn is_agently_token_lock_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("token storage lock")
        || (lower.contains("waiting for token") && lower.contains("lock"))
}

fn kill_child_tree(proc: &mut Child) {
    #[cfg(windows)]
    {
        let pid = proc.id().to_string();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid, "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = proc.kill();
    let _ = proc.wait();
}

/// Live TLS IMAP/SMTP transport supporting QQ Mail, 163, Gmail, and custom endpoints.
#[derive(Debug, Clone)]
pub(crate) struct RustlsImapSmtpTransport {
    cfg: AgentMailConfig,
}

impl RustlsImapSmtpTransport {
    pub(crate) fn new(cfg: AgentMailConfig) -> Self {
        Self { cfg }
    }
}

fn read_password_from_env(env_name: &str) -> Result<String, String> {
    let key = env_name.trim();
    if key.is_empty() {
        return Err("agent_mail.password_env is empty".to_string());
    }
    let val = std::env::var(key)
        .map_err(|_| format!("mail authorization env var '{key}' is not set"))?;
    if val.trim().is_empty() {
        return Err(format!("mail authorization env var '{key}' is empty"));
    }
    Ok(val.trim().to_string())
}

struct TlsLineConn {
    stream: StreamOwned<ClientConnection, TcpStream>,
    buf: Vec<u8>,
}

impl TlsLineConn {
    fn connect(host: &str, port: u16) -> Result<Self, String> {
        let addr = format!("{host}:{port}")
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
            .next()
            .ok_or_else(|| format!("no socket address found for {host}:{port}"))?;
        let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
            .map_err(|e| format!("failed to connect to {host}:{port}: {e}"))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

        let root_store =
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed to configure TLS versions: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| format!("invalid TLS server name '{host}': {e}"))?;
        let tls = ClientConnection::new(Arc::new(client_cfg), server_name)
            .map_err(|e| format!("failed to initialize TLS session: {e}"))?;
        Ok(Self {
            stream: StreamOwned::new(tls, tcp),
            buf: Vec::with_capacity(4096),
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .map_err(|e| format!("TLS write failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("TLS flush failed: {e}"))
    }

    fn read_more(&mut self) -> Result<usize, String> {
        let mut chunk = [0u8; 4096];
        let n = self
            .stream
            .read(&mut chunk)
            .map_err(|e| format!("TLS read failed: {e}"))?;
        if n > 0 {
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(n)
    }

    fn read_line_raw(&mut self) -> Result<String, String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line_bytes).to_string());
            }
            if self.read_more()? == 0 {
                return Err("unexpected EOF from mail server".to_string());
            }
        }
    }

    fn read_exact_bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() < len {
            if self.read_more()? == 0 {
                return Err("unexpected EOF while reading mail body literal".to_string());
            }
        }
        Ok(self.buf.drain(..len).collect())
    }
}

// ── IMAP helpers ──────────────────────────────────────────────────────────────

pub(crate) fn imap_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

pub(crate) fn parse_imap_uid_search_line(line: &str) -> Vec<u64> {
    let trimmed = line.trim();
    let Some(rest) = trimmed.strip_prefix("* SEARCH") else {
        return Vec::new();
    };
    rest.split_whitespace()
        .filter_map(|tok| tok.parse::<u64>().ok())
        .collect()
}

pub(crate) fn parse_imap_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let open = trimmed.rfind('{')?;
    let close = trimmed.rfind('}')?;
    if open + 1 < close && close == trimmed.len() - 1 {
        trimmed[open + 1..close].parse::<usize>().ok()
    } else {
        None
    }
}

fn imap_send_simple(conn: &mut TlsLineConn, tag: &str, cmd: &str) -> Result<Vec<String>, String> {
    conn.write_all(format!("{tag} {cmd}\r\n").as_bytes())?;
    let mut untagged = Vec::new();
    loop {
        let line = conn.read_line_raw()?;
        if line.starts_with(tag) {
            let status = line[tag.len()..].trim();
            if status.to_ascii_uppercase().starts_with("OK") {
                return Ok(untagged);
            }
            return Err(format!("IMAP command '{tag}' rejected: {status}"));
        }
        untagged.push(line);
    }
}

fn imap_fetch_since_uid_blocking(
    cfg: &AgentMailConfig,
    last_uid: u64,
) -> Result<Vec<InboundMailMessage>, String> {
    let password = read_password_from_env(&cfg.password_env)?;
    let mut conn = TlsLineConn::connect(&cfg.imap_host, cfg.imap_port)?;

    // Consume server greeting.
    let greeting = conn.read_line_raw()?;
    if !greeting.to_ascii_uppercase().contains("OK") {
        return Err(format!("unexpected IMAP greeting: {}", greeting.trim()));
    }

    let login_cmd = format!(
        "LOGIN {} {}",
        imap_quote(&cfg.username),
        imap_quote(&password)
    );
    imap_send_simple(&mut conn, "A1", &login_cmd)?;
    imap_send_simple(&mut conn, "A2", "SELECT INBOX")?;

    let min_uid = last_uid.saturating_add(1);
    let search_lines = imap_send_simple(&mut conn, "A3", &format!("UID SEARCH UID {min_uid}:*"))?;
    let mut uids: Vec<u64> = search_lines
        .iter()
        .flat_map(|line| parse_imap_uid_search_line(line))
        .filter(|uid| *uid > last_uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    if uids.len() > MAX_FETCH_PER_CYCLE {
        let start = uids.len() - MAX_FETCH_PER_CYCLE;
        uids = uids[start..].to_vec();
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX);

    let mut messages = Vec::new();
    for (idx, uid) in uids.into_iter().enumerate() {
        let tag = format!("F{}", idx + 1);
        conn.write_all(format!("{tag} UID FETCH {uid} (BODY.PEEK[])\r\n").as_bytes())?;
        let mut raw_body: Option<Vec<u8>> = None;
        loop {
            let line = conn.read_line_raw()?;
            if line.starts_with(&tag) {
                let status = line[tag.len()..].trim();
                if !status.to_ascii_uppercase().starts_with("OK") {
                    return Err(format!("IMAP FETCH uid {uid} failed: {status}"));
                }
                break;
            }
            if let Some(lit_len) = parse_imap_literal_len(&line) {
                let bytes = conn.read_exact_bytes(lit_len)?;
                raw_body = Some(bytes);
            }
        }
        if let Some(bytes) = raw_body {
            if let Ok(parsed) = parse_raw_inbound_mail(uid, &bytes, now_ms) {
                messages.push(parsed);
            }
        }
    }

    let _ = conn.write_all(b"Z1 LOGOUT\r\n");
    Ok(messages)
}

// ── SMTP helpers ──────────────────────────────────────────────────────────────

pub(crate) fn smtp_dot_stuff(rfc5322: &str) -> String {
    let normalized = rfc5322.replace("\r\n", "\n").replace('\r', "\n");
    let body = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let mut out = String::with_capacity(body.len() + 32);
    for line in body.split('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

fn smtp_read_reply(conn: &mut TlsLineConn) -> Result<(u16, String), String> {
    let mut full = Vec::new();
    loop {
        let line = conn.read_line_raw()?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        full.push(trimmed.to_string());
        if trimmed.len() >= 4 && trimmed.as_bytes()[3] == b' ' {
            let code = trimmed[..3]
                .parse::<u16>()
                .map_err(|_| format!("invalid SMTP status line: {trimmed}"))?;
            return Ok((code, full.join("\n")));
        }
        if trimmed.len() == 3 {
            let code = trimmed
                .parse::<u16>()
                .map_err(|_| format!("invalid SMTP status line: {trimmed}"))?;
            return Ok((code, full.join("\n")));
        }
    }
}

fn smtp_expect(conn: &mut TlsLineConn, expected: &[u16], ctx: &str) -> Result<String, String> {
    let (code, text) = smtp_read_reply(conn)?;
    if expected.contains(&code) {
        Ok(text)
    } else {
        Err(format!("SMTP {ctx} rejected (code {code}): {text}"))
    }
}

fn smtp_send_report_blocking(
    cfg: &AgentMailConfig,
    report: &OutboundMailReport,
) -> Result<String, String> {
    let recipient = validate_outbound_report(cfg, report)?;
    let password = read_password_from_env(&cfg.password_env)?;
    let sender = extract_email_address(&cfg.username);
    if sender.is_empty() || !sender.contains('@') {
        return Err("agent_mail.username must be a valid email address".to_string());
    }

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let msg_id = format!("wcx-{now_nanos}@watchcat.local");
    let wire = format_rfc5322_outbound(&sender, report, &msg_id);
    let stuffed = smtp_dot_stuff(&wire);

    let mut conn = TlsLineConn::connect(&cfg.smtp_host, cfg.smtp_port)?;
    smtp_expect(&mut conn, &[220], "greeting")?;

    conn.write_all(b"EHLO watchcat.local\r\n")?;
    smtp_expect(&mut conn, &[250], "EHLO")?;

    conn.write_all(b"AUTH LOGIN\r\n")?;
    smtp_expect(&mut conn, &[334], "AUTH LOGIN")?;
    conn.write_all(format!("{}\r\n", BASE64_STANDARD.encode(sender.as_bytes())).as_bytes())?;
    smtp_expect(&mut conn, &[334], "AUTH user")?;
    conn.write_all(format!("{}\r\n", BASE64_STANDARD.encode(password.as_bytes())).as_bytes())?;
    smtp_expect(&mut conn, &[235], "AUTH pass")?;

    conn.write_all(format!("MAIL FROM:<{sender}>\r\n").as_bytes())?;
    smtp_expect(&mut conn, &[250], "MAIL FROM")?;

    conn.write_all(format!("RCPT TO:<{recipient}>\r\n").as_bytes())?;
    smtp_expect(&mut conn, &[250, 251], "RCPT TO")?;

    conn.write_all(b"DATA\r\n")?;
    smtp_expect(&mut conn, &[354], "DATA")?;

    conn.write_all(stuffed.as_bytes())?;
    conn.write_all(b".\r\n")?;
    smtp_expect(&mut conn, &[250], "DATA commit")?;

    let _ = conn.write_all(b"QUIT\r\n");
    Ok(msg_id)
}

impl MailIngressTransport for RustlsImapSmtpTransport {
    fn fetch_since_uid(&self, last_uid: u64) -> Result<Vec<InboundMailMessage>, String> {
        let cfg = self.cfg.clone();
        std::thread::spawn(move || imap_fetch_since_uid_blocking(&cfg, last_uid))
            .join()
            .map_err(|_| "IMAP worker thread panicked".to_string())?
    }
}

impl MailEgressTransport for RustlsImapSmtpTransport {
    fn send_report(&self, report: &OutboundMailReport) -> Result<String, String> {
        let cfg = self.cfg.clone();
        let report = report.clone();
        std::thread::spawn(move || smtp_send_report_blocking(&cfg, &report))
            .join()
            .map_err(|_| "SMTP worker thread panicked".to_string())?
    }
}

// ── Tencent Agently CLI OAuth transport (`preset = "agently_cli"`) ────────────

/// Item decoded from `agently-cli message +list --dir inbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentlyListItem {
    pub(crate) message_id: String,
    pub(crate) from_email: String,
    pub(crate) subject: String,
    pub(crate) created_at_ms: Option<i64>,
    pub(crate) dir_name: String,
    pub(crate) has_attachments: bool,
}

/// Transport backed by the local `@tencent-qqmail/agently-cli` OAuth session.
///
/// Reuses WatchCat's exact `MailIngressTransport` / `MailEgressTransport` traits
/// so `allowed_senders`, anti-loop, dedup, `[WCX-DRAFT:id]` approval, and
/// `allow_third_party_send` stay enforced outside the model.
#[derive(Debug, Clone)]
pub(crate) struct AgentlyCliTransport {
    cfg: AgentMailConfig,
    cli_bin: String,
    fetched_ids: Arc<Mutex<HashSet<String>>>,
    queued_watch_messages: Arc<Mutex<Vec<InboundMailMessage>>>,
    cli_mutex: Arc<Mutex<()>>,
    watch_running: Arc<AtomicBool>,
    watch_in_backoff: Arc<AtomicBool>,
    last_reconcile_at: Arc<Mutex<Option<Instant>>>,
}

/// Lifecycle guard that stops the background `agently-cli +watch` process on drop.
pub(crate) struct AgentlyWatchGuard {
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    watch_running: Arc<AtomicBool>,
    watch_in_backoff: Arc<AtomicBool>,
}

impl Drop for AgentlyWatchGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.watch_running.store(false, Ordering::SeqCst);
        self.watch_in_backoff.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut proc) = guard.take() {
                kill_child_tree(&mut proc);
            }
        }
    }
}

impl AgentlyCliTransport {
    pub(crate) fn new(cfg: AgentMailConfig) -> Self {
        let cli_bin = std::env::var("WATCHCAT_AGENTLY_CLI_BIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if cfg!(windows) {
                    "agently-cli.cmd".to_string()
                } else {
                    "agently-cli".to_string()
                }
            });
        Self {
            cfg,
            cli_bin,
            fetched_ids: Arc::new(Mutex::new(HashSet::new())),
            queued_watch_messages: Arc::new(Mutex::new(Vec::new())),
            cli_mutex: Arc::new(Mutex::new(())),
            watch_running: Arc::new(AtomicBool::new(false)),
            watch_in_backoff: Arc::new(AtomicBool::new(false)),
            last_reconcile_at: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn spawn_watch_listener(
        &self,
        wake_tx: tokio::sync::mpsc::UnboundedSender<()>,
    ) -> Option<AgentlyWatchGuard> {
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let stop_bg = stop.clone();
        let child_bg = child_slot.clone();
        let cli_bin = self.cli_bin.clone();
        let fetched_ids = self.fetched_ids.clone();
        let queued = self.queued_watch_messages.clone();
        let watch_running = self.watch_running.clone();
        let watch_in_backoff = self.watch_in_backoff.clone();
        let watch_running_bg = watch_running.clone();
        let watch_in_backoff_bg = watch_in_backoff.clone();

        std::thread::spawn(move || {
            let mut backoff_secs = 3u64;
            while !stop_bg.load(Ordering::SeqCst) {
                let spawned = Command::new(&cli_bin)
                    .args(["message", "+watch", "--msg-format", "full"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn();
                let mut child = match spawned {
                    Ok(child) => child,
                    Err(err) => {
                        watch_running_bg.store(false, Ordering::SeqCst);
                        watch_in_backoff_bg.store(true, Ordering::SeqCst);
                        eprintln!(
                            "[wcx-daemon][agent-mail] agently-cli +watch spawn failed: {err} (retry in {backoff_secs}s)"
                        );
                        sleep_with_stop(&stop_bg, backoff_secs);
                        backoff_secs = next_watch_backoff_secs(
                            backoff_secs,
                            Duration::ZERO,
                            AGENTLY_WATCH_HEALTHY_UPTIME,
                            AGENTLY_WATCH_MAX_BACKOFF_SECS,
                        );
                        continue;
                    }
                };
                let started_at = Instant::now();
                watch_in_backoff_bg.store(false, Ordering::SeqCst);
                watch_running_bg.store(true, Ordering::SeqCst);
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                if let Ok(mut guard) = child_bg.lock() {
                    *guard = Some(child);
                }
                let stderr_handle = stderr.map(|err_pipe| {
                    std::thread::spawn(move || {
                        for line in BufReader::new(err_pipe).lines().map_while(Result::ok) {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                eprintln!("[wcx-daemon][agent-mail] {trimmed}");
                            }
                        }
                    })
                });
                if let Some(stdout) = stdout {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines() {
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
                        match parse_agently_watch_line(&line, now_ms) {
                            Ok(Some(msg)) => {
                                if let Ok(mut seen) = fetched_ids.lock() {
                                    seen.insert(msg.message_id.clone());
                                }
                                if let Ok(mut q) = queued.lock() {
                                    q.push(msg);
                                }
                                let _ = wake_tx.send(());
                            }
                            Ok(None) => {}
                            Err(err) => {
                                eprintln!("[wcx-daemon][agent-mail] agently-cli +watch event error: {err}");
                            }
                        }
                    }
                }
                if let Ok(mut guard) = child_bg.lock() {
                    if let Some(mut proc) = guard.take() {
                        kill_child_tree(&mut proc);
                    }
                }
                if let Some(handle) = stderr_handle {
                    let _ = handle.join();
                }
                watch_running_bg.store(false, Ordering::SeqCst);
                let uptime = started_at.elapsed();
                backoff_secs = next_watch_backoff_secs(
                    backoff_secs,
                    uptime,
                    AGENTLY_WATCH_HEALTHY_UPTIME,
                    AGENTLY_WATCH_MAX_BACKOFF_SECS,
                );
                if !stop_bg.load(Ordering::SeqCst) {
                    watch_in_backoff_bg.store(true, Ordering::SeqCst);
                    eprintln!(
                        "[wcx-daemon][agent-mail] +watch exited (uptime={}s), reconnecting in {}s",
                        uptime.as_secs(),
                        backoff_secs
                    );
                    sleep_with_stop(&stop_bg, backoff_secs);
                }
            }
            watch_running_bg.store(false, Ordering::SeqCst);
            watch_in_backoff_bg.store(false, Ordering::SeqCst);
        });

        Some(AgentlyWatchGuard {
            stop,
            child: child_slot,
            watch_running,
            watch_in_backoff,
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

/// Unified live mail transport selecting `agently-cli` or pure-Rust TLS IMAP/SMTP.
#[derive(Debug, Clone)]
pub(crate) enum LiveMailTransport {
    ImapSmtp(RustlsImapSmtpTransport),
    AgentlyCli(AgentlyCliTransport),
}

impl LiveMailTransport {
    pub(crate) fn from_config(cfg: AgentMailConfig) -> Self {
        if cfg.uses_agently_cli() {
            Self::AgentlyCli(AgentlyCliTransport::new(cfg))
        } else {
            Self::ImapSmtp(RustlsImapSmtpTransport::new(cfg))
        }
    }

    pub(crate) fn spawn_watch_listener(
        &self,
        wake_tx: tokio::sync::mpsc::UnboundedSender<()>,
    ) -> Option<AgentlyWatchGuard> {
        match self {
            Self::ImapSmtp(_) => None,
            Self::AgentlyCli(inner) => inner.spawn_watch_listener(wake_tx),
        }
    }
}

impl MailIngressTransport for LiveMailTransport {
    fn fetch_since_uid(&self, last_uid: u64) -> Result<Vec<InboundMailMessage>, String> {
        match self {
            Self::ImapSmtp(inner) => inner.fetch_since_uid(last_uid),
            Self::AgentlyCli(inner) => inner.fetch_since_uid(last_uid),
        }
    }

    fn download_attachment(
        &self,
        message_id: &str,
        attachment: &MailAttachmentRef,
        dest_dir: &Path,
    ) -> Result<Option<PathBuf>, String> {
        match self {
            Self::ImapSmtp(inner) => inner.download_attachment(message_id, attachment, dest_dir),
            Self::AgentlyCli(inner) => inner.download_attachment(message_id, attachment, dest_dir),
        }
    }
}

impl MailEgressTransport for LiveMailTransport {
    fn send_report(&self, report: &OutboundMailReport) -> Result<String, String> {
        match self {
            Self::ImapSmtp(inner) => inner.send_report(report),
            Self::AgentlyCli(inner) => inner.send_report(report),
        }
    }
}

/// Parse an RFC 3339 / ISO 8601 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM]`)
/// into Unix epoch milliseconds without extra date crates.
pub(crate) fn parse_iso8601_utc_millis(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    let month: u32 = trimmed.get(5..7)?.parse().ok()?;
    let day: u32 = trimmed.get(8..10)?.parse().ok()?;
    let hour: i64 = trimmed.get(11..13)?.parse().ok()?;
    let minute: i64 = trimmed.get(14..16)?.parse().ok()?;
    let second: i64 = trimmed.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = &trimmed[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let frac = &after_dot[..digits_len];
        let mut scale = 100i64;
        for b in frac.bytes().take(3) {
            millis += i64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 6 {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = if rest.as_bytes().get(3) == Some(&b':') {
            rest.get(4..6)?.parse().ok()?
        } else {
            rest.get(3..5)?.parse().ok()?
        };
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    // Howard Hinnant's civil-from/to-days algorithm (UTC Unix epoch 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    Some(total_secs * 1_000 + millis)
}

fn check_agently_envelope(raw: &str, op: &str) -> Result<Value, String> {
    let value: Value = serde_json::from_str(raw.trim())
        .map_err(|err| format!("failed to parse agently-cli {op} JSON: {err}"))?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = value
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("unknown agently-cli error");
        return Err(format!("agently-cli {op} failed: {msg}"));
    }
    Ok(value)
}

pub(crate) fn parse_agently_list_json(raw: &str) -> Result<Vec<AgentlyListItem>, String> {
    let envelope = check_agently_envelope(raw, "message +list")?;
    let items = envelope
        .pointer("/data/data")
        .and_then(Value::as_array)
        .ok_or_else(|| "agently-cli message +list missing data.data array".to_string())?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(message_id) = item
            .get("message_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let from_email = item
            .pointer("/from/email")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let subject = item
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let created_at_ms = item
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_iso8601_utc_millis);
        let dir_name = item
            .pointer("/dir/dir_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let has_attachments = item
            .get("has_attachments")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        out.push(AgentlyListItem {
            message_id: message_id.to_string(),
            from_email,
            subject,
            created_at_ms,
            dir_name,
            has_attachments,
        });
    }
    Ok(out)
}

fn parse_agently_message_object(
    data: &Value,
    now_ms: i64,
) -> Result<InboundMailMessage, String> {
    let message_id = data
        .get("message_id")
        .and_then(Value::as_str)
        .or_else(|| data.get("rfc_message_id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "agently-cli message missing message_id".to_string())?
        .to_string();
    let from = data
        .pointer("/from/email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let subject = data
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let raw_body = data.get("body").and_then(Value::as_str).unwrap_or("");
    let body_format = data
        .get("body_format")
        .and_then(Value::as_str)
        .unwrap_or("plain");
    let full_plain = if body_format.eq_ignore_ascii_case("html") {
        strip_html_tags(raw_body)
    } else {
        raw_body.to_string()
    };
    let references = extract_quoted_correlation_refs(&full_plain);
    let text_body = strip_quoted_reply(&full_plain);
    let attachments = data
        .get("attachments")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|att| {
                    let filename = att
                        .get("filename")
                        .or_else(|| att.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("attachment.bin")
                        .to_string();
                    let content_type = att
                        .get("content_type")
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    let size_bytes = att
                        .get("size_bytes")
                        .or_else(|| att.get("size"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let attachment_id = att
                        .get("attachment_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let download_url = att
                        .get("download_url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    MailAttachmentRef {
                        filename,
                        content_type,
                        size_bytes,
                        attachment_id,
                        download_url,
                        local_path: None,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let received_at_ms = data
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_iso8601_utc_millis)
        .unwrap_or(now_ms);

    Ok(InboundMailMessage {
        // agently-cli uses opaque string `msg_*` IDs; keep uid=0 so
        // `admit_inbound_mail` deduplicates strictly by `seen_message_ids`.
        uid: 0,
        message_id,
        in_reply_to: None,
        references,
        from,
        subject,
        text_body,
        attachments,
        auth_results: None,
        auto_submitted: false,
        received_at_ms,
    })
}

pub(crate) fn parse_agently_read_json(
    raw: &str,
    now_ms: i64,
) -> Result<InboundMailMessage, String> {
    let envelope = check_agently_envelope(raw, "message +read")?;
    let data = envelope
        .get("data")
        .ok_or_else(|| "agently-cli message +read missing data object".to_string())?;
    parse_agently_message_object(data, now_ms)
}

/// Parse one NDJSON line emitted by `agently-cli message +watch --msg-format full`.
pub(crate) fn parse_agently_watch_line(
    line: &str,
    now_ms: i64,
) -> Result<Option<InboundMailMessage>, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|err| format!("failed to parse agently-cli +watch line: {err}"))?;
    if let Some(fetch_err) = value.get("fetch_error").and_then(Value::as_object) {
        let msg = fetch_err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown fetch error");
        return Err(msg.to_string());
    }
    let Some(msg_obj) = value.get("message") else {
        return Ok(None);
    };
    let dir_name = msg_obj
        .pointer("/dir/dir_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !dir_name.is_empty() && !dir_name.eq_ignore_ascii_case("inbox") {
        return Ok(None);
    }
    parse_agently_message_object(msg_obj, now_ms).map(Some)
}

/// Return `true` only when `body` contains Markdown structure accepted by
/// `agently-cli message +send --body-format markdown`.
pub(crate) fn looks_like_agently_markdown(body: &str) -> bool {
    let lines: Vec<&str> = body.lines().map(str::trim).collect();
    let non_empty_count = lines.iter().filter(|l| !l.is_empty()).count();
    let has_heading_with_body = non_empty_count >= 2
        && lines.iter().any(|l| {
            let hashes = l.bytes().take_while(|b| *b == b'#').count();
            (1..=6).contains(&hashes) && l.as_bytes().get(hashes) == Some(&b' ')
        });
    if has_heading_with_body {
        return true;
    }

    let is_list_item = |line: &str| -> bool {
        if line.starts_with("- ") || line.starts_with("* ") || line.starts_with("+ ") {
            return true;
        }
        let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
        digits > 0 && line.as_bytes().get(digits) == Some(&b'.') && line.as_bytes().get(digits + 1) == Some(&b' ')
    };
    if lines.windows(2).any(|w| is_list_item(w[0]) && is_list_item(w[1])) {
        return true;
    }

    let mut fence_start: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("```") {
            if let Some(start) = fence_start.take() {
                if lines[(start + 1)..idx].iter().any(|inner| !inner.is_empty()) {
                    return true;
                }
            } else {
                fence_start = Some(idx);
            }
        }
    }

    if lines.iter().any(|l| l.starts_with("> ")) {
        return true;
    }
    if lines.iter().any(|l| l.contains('|') && l.contains("---")) {
        return true;
    }
    false
}

pub(crate) fn build_agently_egress_args(
    report: &OutboundMailReport,
    recipient: &str,
    body_file_rel: &str,
    attachment_rels: &[String],
) -> (Vec<String>, bool) {
    let reply_target = report
        .draft_id_tag
        .as_deref()
        .is_none()
        .then(|| report.in_reply_to.as_deref())
        .flatten()
        .map(str::trim)
        .filter(|id| id.starts_with("msg_"));
    let body_format = if reply_target.is_none() && body_file_rel.ends_with(".md") {
        "markdown"
    } else {
        "plain"
    };
    let mut args = if let Some(msg_id) = reply_target {
        vec![
            "message".to_string(),
            "+reply".to_string(),
            "--id".to_string(),
            msg_id.to_string(),
            "--body-file".to_string(),
            body_file_rel.to_string(),
            "--body-format".to_string(),
            body_format.to_string(),
            "--confirmed".to_string(),
        ]
    } else {
        let subject = match report
            .draft_id_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tag) => {
                let marker = format!("[WCX-DRAFT:{tag}]");
                if report.subject.contains(&marker) {
                    report.subject.clone()
                } else {
                    format!("{marker} {}", report.subject)
                }
            }
            None => report.subject.clone(),
        };
        vec![
            "message".to_string(),
            "+send".to_string(),
            "--to".to_string(),
            recipient.to_string(),
            "--subject".to_string(),
            subject,
            "--body-file".to_string(),
            body_file_rel.to_string(),
            "--body-format".to_string(),
            body_format.to_string(),
            "--confirmed".to_string(),
        ]
    };
    for rel in attachment_rels {
        args.push("--attachment".to_string());
        args.push(rel.clone());
    }
    (args, reply_target.is_some())
}

fn sanitize_attachment_name(raw: &str, idx: usize) -> String {
    let base = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    let trimmed = base.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        format!("attachment_{idx}.bin")
    } else {
        format!("{idx}_{trimmed}")
    }
}

fn run_agently_cli(
    cli_bin: &str,
    cwd: Option<&std::path::Path>,
    args: &[String],
) -> Result<String, String> {
    let mut cmd = Command::new(cli_bin);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to invoke '{cli_bin}': {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        if let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) {
            if let Some(msg) = val.pointer("/error/message").and_then(Value::as_str) {
                return Err(format!("agently-cli failed: {msg}"));
            }
        }
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "agently-cli exited with {}: {detail}",
            output.status
        ));
    }
    Ok(stdout)
}

fn run_agently_cli_with_retry(
    cli_bin: &str,
    cwd: Option<&Path>,
    args: &[String],
    cli_mutex: &Arc<Mutex<()>>,
) -> Result<String, String> {
    let mut attempt = 0u32;
    loop {
        let result = {
            let _guard = cli_mutex.lock().unwrap_or_else(|e| e.into_inner());
            run_agently_cli(cli_bin, cwd, args)
        };
        match result {
            Err(err) if is_agently_token_lock_error(&err) && attempt < 2 => {
                let delay_secs = 2u64 << attempt;
                eprintln!(
                    "[wcx-daemon][agent-mail] agently-cli token storage lock busy, retrying in {delay_secs}s (attempt {}/2)",
                    attempt + 1
                );
                std::thread::sleep(Duration::from_secs(delay_secs));
                attempt += 1;
            }
            other => return other,
        }
    }
}

fn agently_fetch_blocking(
    cfg: &AgentMailConfig,
    cli_bin: &str,
    fetched_ids: &Arc<Mutex<HashSet<String>>>,
    cli_mutex: &Arc<Mutex<()>>,
) -> Result<Vec<InboundMailMessage>, String> {
    let list_args = vec![
        "message".to_string(),
        "+list".to_string(),
        "--dir".to_string(),
        "inbox".to_string(),
        "--limit".to_string(),
        MAX_FETCH_PER_CYCLE.to_string(),
    ];
    let list_raw = run_agently_cli_with_retry(cli_bin, None, &list_args, cli_mutex)?;
    let items = parse_agently_list_json(&list_raw)?;
    let own_addr = extract_email_address(&cfg.username);
    let allowed: Vec<String> = cfg
        .allowed_senders
        .iter()
        .map(|s| extract_email_address(s))
        .filter(|s| !s.is_empty())
        .collect();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX);

    let mut messages = Vec::new();
    for item in items {
        if !item.dir_name.is_empty() && !item.dir_name.eq_ignore_ascii_case("inbox") {
            continue;
        }
        if fetched_ids
            .lock()
            .map(|set| set.contains(&item.message_id))
            .unwrap_or(false)
        {
            continue;
        }
        let sender = extract_email_address(&item.from_email);
        let is_self = !own_addr.is_empty() && sender == own_addr;
        let is_unlisted = !allowed.is_empty() && (sender.is_empty() || !allowed.contains(&sender));
        if is_self || is_unlisted {
            // Avoid burning `+read` quota or pulling untrusted HTML from non-allowed senders;
            // still emit a header-only shell so `admit_inbound_mail` records the rejection metric.
            if let Ok(mut set) = fetched_ids.lock() {
                set.insert(item.message_id.clone());
            }
            messages.push(InboundMailMessage {
                uid: 0,
                message_id: item.message_id,
                in_reply_to: None,
                references: Vec::new(),
                from: item.from_email,
                subject: item.subject,
                text_body: String::new(),
                attachments: Vec::new(),
                auth_results: None,
                auto_submitted: is_self,
                received_at_ms: item.created_at_ms.unwrap_or(now_ms),
            });
            continue;
        }
        let read_args = vec![
            "message".to_string(),
            "+read".to_string(),
            "--id".to_string(),
            item.message_id.clone(),
        ];
        let read_raw = run_agently_cli_with_retry(cli_bin, None, &read_args, cli_mutex)?;
        let parsed = parse_agently_read_json(&read_raw, now_ms)?;
        if let Ok(mut set) = fetched_ids.lock() {
            set.insert(item.message_id);
        }
        messages.push(parsed);
    }
    messages.sort_by_key(|m| m.received_at_ms);
    Ok(messages)
}

fn agently_send_blocking(
    cfg: &AgentMailConfig,
    cli_bin: &str,
    report: &OutboundMailReport,
    cli_mutex: &Arc<Mutex<()>>,
) -> Result<String, String> {
    let recipient = validate_outbound_report(cfg, report)?;
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!(
        "wcx_agently_send_{}_{}",
        std::process::id(),
        now_nanos
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("failed to create temp dir for agently-cli send: {err}"))?;

    let result = (|| -> Result<String, String> {
        let mut attachment_rels = Vec::new();
        let max_bytes = u64::from(cfg.max_attachment_mb.max(1)) * 1024 * 1024;
        for (idx, src) in report.attachments.iter().enumerate() {
            if !src.is_file() {
                continue;
            }
            let meta = fs::metadata(src)
                .map_err(|err| format!("failed to stat attachment '{}': {err}", src.display()))?;
            if meta.len() > max_bytes {
                return Err(format!(
                    "attachment '{}' exceeds max_attachment_mb ({} MB)",
                    src.display(),
                    cfg.max_attachment_mb
                ));
            }
            let raw_name = src
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment.bin");
            let safe_name = sanitize_attachment_name(raw_name, idx + 1);
            fs::copy(src, tmp_dir.join(&safe_name))
                .map_err(|err| format!("failed to stage attachment '{safe_name}': {err}"))?;
            attachment_rels.push(format!("./{safe_name}"));
        }

        let is_reply_probe = report.draft_id_tag.is_none()
            && report
                .in_reply_to
                .as_deref()
                .map(str::trim)
                .is_some_and(|id| id.starts_with("msg_"));
        let use_markdown = !is_reply_probe && looks_like_agently_markdown(&report.body_markdown);
        let body_filename = if use_markdown {
            "body.md"
        } else {
            "body.txt"
        };
        let body_rel = format!("./{body_filename}");
        fs::write(tmp_dir.join(body_filename), report.body_markdown.as_bytes())
            .map_err(|err| format!("failed to write temp mail body: {err}"))?;

        let (args, _) = build_agently_egress_args(report, &recipient, &body_rel, &attachment_rels);
        let raw = match run_agently_cli_with_retry(cli_bin, Some(&tmp_dir), &args, cli_mutex) {
            Ok(out) => out,
            Err(err)
                if use_markdown
                    && (err.to_ascii_lowercase().contains("markdown")
                        || err.contains("--body-format plain")) =>
            {
                fs::write(tmp_dir.join("body.txt"), report.body_markdown.as_bytes())
                    .map_err(|write_err| format!("failed to write fallback plain body: {write_err}"))?;
                let (plain_args, _) =
                    build_agently_egress_args(report, &recipient, "./body.txt", &attachment_rels);
                run_agently_cli_with_retry(cli_bin, Some(&tmp_dir), &plain_args, cli_mutex)?
            }
            Err(err) => return Err(err),
        };
        let envelope = check_agently_envelope(&raw, "egress")?;
        Ok(envelope
            .pointer("/data/message_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("agently-queued-{now_nanos}")))
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

pub(crate) fn build_agently_download_args(message_id: &str, attachment_id: &str) -> Vec<String> {
    vec![
        "attachment".to_string(),
        "+download".to_string(),
        "--msg".to_string(),
        message_id.to_string(),
        "--att".to_string(),
        attachment_id.to_string(),
        "--output".to_string(),
        ".".to_string(),
    ]
}

pub(crate) fn parse_agently_download_json(raw: &str, dest_dir: &Path) -> Result<PathBuf, String> {
    let envelope = check_agently_envelope(raw, "attachment +download")?;
    let saved_raw = envelope
        .pointer("/data/saved_to")
        .or_else(|| envelope.get("saved_to"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "agently-cli attachment +download missing saved_to".to_string())?;
    let saved_path = Path::new(saved_raw);
    if saved_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "rejected attachment path traversal outside staging dir: {saved_raw}"
        ));
    }
    if (saved_path.is_absolute() || saved_path.has_root()) && !saved_path.starts_with(dest_dir) {
        return Err(format!(
            "rejected absolute attachment path outside staging dir: {saved_raw}"
        ));
    }
    let resolved = if saved_path.is_absolute() || saved_path.has_root() {
        saved_path.to_path_buf()
    } else {
        dest_dir.join(saved_path)
    };
    if let (Ok(canon_dest), Ok(canon_file)) = (dest_dir.canonicalize(), resolved.canonicalize()) {
        if !canon_file.starts_with(&canon_dest) {
            return Err(format!(
                "rejected attachment path escaping staging dir: {saved_raw}"
            ));
        }
        return Ok(canon_file);
    }
    Ok(resolved)
}

fn agently_download_blocking(
    cfg: &AgentMailConfig,
    cli_bin: &str,
    message_id: &str,
    attachment: &MailAttachmentRef,
    dest_dir: &Path,
    cli_mutex: &Arc<Mutex<()>>,
) -> Result<Option<PathBuf>, String> {
    let Some(att_id) = attachment
        .attachment_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let max_bytes = u64::from(cfg.max_attachment_mb.max(1)) * 1024 * 1024;
    if (attachment.size_bytes as u64) > max_bytes {
        return Err(format!(
            "inbound attachment '{}' ({} bytes) exceeds max_attachment_mb ({} MB)",
            attachment.filename, attachment.size_bytes, cfg.max_attachment_mb
        ));
    }
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("failed to create mail attachment dir: {err}"))?;
    let args = build_agently_download_args(message_id, att_id);
    let raw = run_agently_cli_with_retry(cli_bin, Some(dest_dir), &args, cli_mutex)?;
    parse_agently_download_json(&raw, dest_dir).map(Some)
}

impl MailIngressTransport for AgentlyCliTransport {
    fn fetch_since_uid(&self, _last_uid: u64) -> Result<Vec<InboundMailMessage>, String> {
        if let Ok(mut queued) = self.queued_watch_messages.lock() {
            if !queued.is_empty() {
                let mut drained: Vec<InboundMailMessage> = queued.drain(..).collect();
                drained.sort_by_key(|m| m.received_at_ms);
                return Ok(drained);
            }
        }
        let watch_running = self.watch_running.load(Ordering::SeqCst);
        let watch_in_backoff = self.watch_in_backoff.load(Ordering::SeqCst);
        let last_reconcile_elapsed = self
            .last_reconcile_at
            .lock()
            .ok()
            .and_then(|slot| slot.map(|t| t.elapsed()));
        if !should_run_agently_list_poll(
            watch_running,
            watch_in_backoff,
            last_reconcile_elapsed,
            AGENTLY_WATCH_RECONCILE_INTERVAL,
        ) {
            return Ok(Vec::new());
        }
        let cfg = self.cfg.clone();
        let cli_bin = self.cli_bin.clone();
        let fetched = self.fetched_ids.clone();
        let cli_mutex = self.cli_mutex.clone();
        let result = std::thread::spawn(move || {
            agently_fetch_blocking(&cfg, &cli_bin, &fetched, &cli_mutex)
        })
        .join()
        .map_err(|_| "agently-cli ingress worker thread panicked".to_string())?;
        if result.is_ok() {
            if let Ok(mut slot) = self.last_reconcile_at.lock() {
                *slot = Some(Instant::now());
            }
        }
        result
    }

    fn download_attachment(
        &self,
        message_id: &str,
        attachment: &MailAttachmentRef,
        dest_dir: &Path,
    ) -> Result<Option<PathBuf>, String> {
        let cfg = self.cfg.clone();
        let cli_bin = self.cli_bin.clone();
        let msg_id = message_id.to_string();
        let att = attachment.clone();
        let dest = dest_dir.to_path_buf();
        let cli_mutex = self.cli_mutex.clone();
        std::thread::spawn(move || {
            agently_download_blocking(&cfg, &cli_bin, &msg_id, &att, &dest, &cli_mutex)
        })
        .join()
        .map_err(|_| "agently-cli attachment worker thread panicked".to_string())?
    }
}

impl MailEgressTransport for AgentlyCliTransport {
    fn send_report(&self, report: &OutboundMailReport) -> Result<String, String> {
        let cfg = self.cfg.clone();
        let cli_bin = self.cli_bin.clone();
        let report = report.clone();
        let cli_mutex = self.cli_mutex.clone();
        std::thread::spawn(move || agently_send_blocking(&cfg, &cli_bin, &report, &cli_mutex))
            .join()
            .map_err(|_| "agently-cli egress worker thread panicked".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imap_helpers_parse_search_and_literals() {
        assert_eq!(
            parse_imap_uid_search_line("* SEARCH 12 15 42\r\n"),
            vec![12, 15, 42]
        );
        assert_eq!(parse_imap_uid_search_line("* SEARCH\r\n"), Vec::<u64>::new());
        assert_eq!(
            parse_imap_literal_len("* 1 FETCH (UID 42 BODY[] {1234}\r\n"),
            Some(1234)
        );
        assert_eq!(imap_quote(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn smtp_dot_stuff_escapes_leading_dots_and_uses_crlf() {
        let input = "Subject: Test\n\n.leading\nnormal\n..two";
        let out = smtp_dot_stuff(input);
        assert!(out.contains("\r\n\r\n..leading\r\nnormal\r\n...two\r\n"));
    }

    #[test]
    fn iso8601_utc_parser_handles_standard_and_fractional_timestamps() {
        let ts = parse_iso8601_utc_millis("2026-12-25T03:30:37Z").unwrap();
        let ts_frac = parse_iso8601_utc_millis("2026-12-25T03:30:37.250Z").unwrap();
        assert_eq!(ts_frac - ts, 250);
        let ts_offset = parse_iso8601_utc_millis("2026-12-25T11:30:37+08:00").unwrap();
        assert_eq!(ts_offset, ts);
        assert_eq!(parse_iso8601_utc_millis("not-a-timestamp"), None);
    }

    #[test]
    fn agently_list_and_read_json_parse_live_qq_reply_shape() {
        let list_json = r#"{
            "ok": true,
            "data": {
                "data": [{
                    "created_at": "2026-12-25T03:30:37Z",
                    "dir": {"dir_id": 1, "dir_name": "inbox"},
                    "from": {"email": "2537676793@qq.com", "name": "Owner"},
                    "has_attachments": false,
                    "is_read": false,
                    "message_id": "msg_live_1",
                    "subject": "测试邮件"
                }]
            }
        }"#;
        let items = parse_agently_list_json(list_json).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].message_id, "msg_live_1");
        assert_eq!(items[0].from_email, "2537676793@qq.com");
        assert_eq!(items[0].dir_name, "inbox");

        let read_json = r#"{
            "ok": true,
            "data": {
                "message_id": "msg_live_1",
                "from": {"email": "2537676793@qq.com", "name": "Owner"},
                "subject": "测试邮件",
                "body_format": "HTML",
                "body": "收到<br  /><br  /><p>---原始邮件---</p><p>发件人：direnjie</p>",
                "created_at": "2026-12-25T03:30:37Z",
                "attachments": []
            }
        }"#;
        let msg = parse_agently_read_json(read_json, 0).unwrap();
        assert_eq!(msg.uid, 0);
        assert_eq!(msg.message_id, "msg_live_1");
        assert_eq!(msg.from, "2537676793@qq.com");
        assert_eq!(msg.text_body, "收到");
    }

    #[test]
    fn agently_egress_args_use_reply_for_msg_id_and_send_for_draft_or_new_mail() {
        let reply_report = OutboundMailReport {
            to: "2537676793@qq.com".into(),
            subject: "Re: 测试".into(),
            body_markdown: "收到，开始处理。".into(),
            in_reply_to: Some("msg_abc123".into()),
            references: Vec::new(),
            draft_id_tag: None,
            attachments: Vec::new(),
        };
        let (args, is_reply) =
            build_agently_egress_args(&reply_report, "2537676793@qq.com", "./body.txt", &[]);
        assert!(is_reply);
        assert_eq!(
            args.iter().take(4).map(String::as_str).collect::<Vec<_>>(),
            vec!["message", "+reply", "--id", "msg_abc123"]
        );
        assert!(args.contains(&"--confirmed".to_string()));

        let draft_report = OutboundMailReport {
            to: "2537676793@qq.com".into(),
            subject: "巡检草稿".into(),
            body_markdown: "请确认".into(),
            in_reply_to: Some("msg_abc123".into()),
            references: Vec::new(),
            draft_id_tag: Some("drf_42".into()),
            attachments: Vec::new(),
        };
        let (args, is_reply) = build_agently_egress_args(
            &draft_report,
            "2537676793@qq.com",
            "./body.md",
            &["./1_report.pdf".into()],
        );
        assert!(!is_reply);
        assert_eq!(
            args.iter().take(2).map(String::as_str).collect::<Vec<_>>(),
            vec!["message", "+send"]
        );
        assert!(args.contains(&"[WCX-DRAFT:drf_42] 巡检草稿".to_string()));
        assert!(args.contains(&"./1_report.pdf".to_string()));
        assert!(args.contains(&"markdown".to_string()));

        let (plain_args, _) =
            build_agently_egress_args(&draft_report, "2537676793@qq.com", "./body.txt", &[]);
        assert!(plain_args.contains(&"plain".to_string()));
        assert!(!plain_args.contains(&"markdown".to_string()));
    }

    #[test]
    fn agently_markdown_detector_distinguishes_plain_confirmations_from_structured_markdown() {
        assert!(!looks_like_agently_markdown(
            "已通过邮件采纳草稿「周报」（draft-1）"
        ));
        assert!(!looks_like_agently_markdown("# 只有标题没有正文"));
        assert!(looks_like_agently_markdown("# 标题\n\n正文内容"));
        assert!(looks_like_agently_markdown("- 第一项\n- 第二项"));
        assert!(looks_like_agently_markdown("1. 第一项\n2. 第二项"));
        assert!(looks_like_agently_markdown("```\nlet x = 1;\n```"));
        assert!(!looks_like_agently_markdown("```\n\n```"));
        assert!(looks_like_agently_markdown("> 引用说明"));
        assert!(looks_like_agently_markdown("| a | b |\n| --- | --- |"));
    }

    #[test]
    fn live_mail_transport_selects_agently_cli_for_preset() {
        let cli_cfg = AgentMailConfig {
            preset: "agently_cli".into(),
            ..AgentMailConfig::default()
        };
        assert!(matches!(
            LiveMailTransport::from_config(cli_cfg),
            LiveMailTransport::AgentlyCli(_)
        ));
        let qq_cfg = AgentMailConfig {
            preset: "qq".into(),
            ..AgentMailConfig::default()
        };
        assert!(matches!(
            LiveMailTransport::from_config(qq_cfg),
            LiveMailTransport::ImapSmtp(_)
        ));
    }

    #[test]
    fn agently_read_extracts_quoted_thread_and_draft_refs_into_references() {
        let read_json = r#"{
            "ok": true,
            "data": {
                "message_id": "msg_reply_42",
                "from": {"email": "2537676793@qq.com", "name": "Owner"},
                "subject": "Re: 任务进展",
                "body_format": "HTML",
                "body": "继续排查<br><p>---原始邮件---</p><p>[WCX-THREAD:mail-42]</p>",
                "created_at": "2026-12-25T03:45:00Z",
                "attachments": []
            }
        }"#;
        let msg = parse_agently_read_json(read_json, 0).unwrap();
        assert_eq!(msg.text_body, "继续排查");
        assert_eq!(msg.references, vec!["wcx-thread:mail-42".to_string()]);
        assert_eq!(
            wcx_core::classify_mail_command(&wcx_core::AgentMailState::default(), &msg),
            wcx_core::MailCommandKind::ReplyToThread {
                thread_id: "mail-42".into(),
                instruction: "继续排查".into(),
            }
        );
    }

    #[test]
    fn agently_read_parses_normal_and_large_attachments() {
        let read_json = r#"{
            "ok": true,
            "data": {
                "message_id": "msg_att_1",
                "from": {"email": "2537676793@qq.com"},
                "subject": "资料附件",
                "body_format": "PLAIN",
                "body": "请查收",
                "created_at": "2026-12-25T04:00:00Z",
                "attachments": [
                    {
                        "attachment_id": "att_123",
                        "filename": "report.pdf",
                        "content_type": "application/pdf",
                        "size": 4096
                    },
                    {
                        "filename": "big.zip",
                        "content_type": "application/zip",
                        "download_url": "https://example.invalid/big.zip",
                        "size": 99999999
                    }
                ]
            }
        }"#;
        let msg = parse_agently_read_json(read_json, 0).unwrap();
        assert_eq!(msg.attachments.len(), 2);
        assert_eq!(msg.attachments[0].attachment_id.as_deref(), Some("att_123"));
        assert_eq!(msg.attachments[0].size_bytes, 4096);
        assert!(msg.attachments[0].local_path.is_none());
        assert!(msg.attachments[1].attachment_id.is_none());
        assert_eq!(
            msg.attachments[1].download_url.as_deref(),
            Some("https://example.invalid/big.zip")
        );
    }

    #[test]
    fn agently_download_parser_resolves_path_and_rejects_escape() {
        let dest = Path::new("/tmp/wcx_stage_dest");
        let ok_json = r#"{"ok": true, "data": {"saved_to": "./report.pdf"}}"#;
        let resolved = parse_agently_download_json(ok_json, dest).unwrap();
        assert_eq!(resolved, dest.join("./report.pdf"));

        let traversal = r#"{"ok": true, "data": {"saved_to": "../../escape.exe"}}"#;
        assert!(parse_agently_download_json(traversal, dest).is_err());

        let abs_escape = r#"{"ok": true, "data": {"saved_to": "/etc/passwd"}}"#;
        assert!(parse_agently_download_json(abs_escape, dest).is_err());

        #[cfg(windows)]
        {
            let win_drive_escape =
                r#"{"ok": true, "data": {"saved_to": "C:\\Windows\\System32\\cmd.exe"}}"#;
            assert!(parse_agently_download_json(win_drive_escape, dest).is_err());
        }
    }

    #[test]
    fn agently_watch_line_parses_full_message_skips_non_inbox_and_reports_fetch_error() {
        assert!(parse_agently_watch_line("   ", 0).unwrap().is_none());

        let sent_line = r#"{"message":{"message_id":"msg_sent_1","dir":{"dir_name":"sent"},"from":{"email":"direnjie@agent.qq.com"},"subject":"out","body":"hi","body_format":"PLAIN"}}"#;
        assert!(parse_agently_watch_line(sent_line, 0).unwrap().is_none());

        let err_line = r#"{"fetch_error":{"type":"transient","message":"rate limited"}}"#;
        assert!(parse_agently_watch_line(err_line, 0)
            .unwrap_err()
            .contains("rate limited"));

        let inbox_line = r#"{"message":{"message_id":"msg_watch_9","dir":{"dir_name":"inbox"},"from":{"email":"2537676793@qq.com"},"subject":"Re: 巡检","body":"继续分析<br><p>---原始邮件---</p><p>[WCX-THREAD:mail-9]</p>","body_format":"HTML","created_at":"2026-12-25T05:00:00Z","attachments":[]}}"#;
        let msg = parse_agently_watch_line(inbox_line, 0).unwrap().unwrap();
        assert_eq!(msg.message_id, "msg_watch_9");
        assert_eq!(msg.text_body, "继续分析");
        assert_eq!(msg.references, vec!["wcx-thread:mail-9".to_string()]);
    }

    #[test]
    fn agently_transport_drains_queued_watch_messages_before_polling() {
        let cfg = AgentMailConfig {
            enabled: true,
            preset: "agently_cli".into(),
            username: "direnjie@agent.qq.com".into(),
            allowed_senders: vec!["2537676793@qq.com".into()],
            ..AgentMailConfig::default()
        };
        let transport = AgentlyCliTransport::new(cfg);
        {
            let mut q = transport.queued_watch_messages.lock().unwrap();
            q.push(InboundMailMessage {
                uid: 0,
                message_id: "msg_later".into(),
                in_reply_to: None,
                references: Vec::new(),
                from: "2537676793@qq.com".into(),
                subject: "second".into(),
                text_body: "2".into(),
                attachments: Vec::new(),
                auth_results: None,
                auto_submitted: false,
                received_at_ms: 200,
            });
            q.push(InboundMailMessage {
                uid: 0,
                message_id: "msg_earlier".into(),
                in_reply_to: None,
                references: Vec::new(),
                from: "2537676793@qq.com".into(),
                subject: "first".into(),
                text_body: "1".into(),
                attachments: Vec::new(),
                auth_results: None,
                auto_submitted: false,
                received_at_ms: 100,
            });
        }
        let drained = transport.fetch_since_uid(0).unwrap();
        let ids: Vec<&str> = drained.iter().map(|m| m.message_id.as_str()).collect();
        assert_eq!(ids, vec!["msg_earlier", "msg_later"]);
        assert!(transport.queued_watch_messages.lock().unwrap().is_empty());
    }

    #[test]
    fn watch_backoff_grows_on_short_failure_and_resets_after_healthy_uptime() {
        let threshold = Duration::from_secs(15);
        assert_eq!(next_watch_backoff_secs(3, Duration::from_secs(2), threshold, 60), 6);
        assert_eq!(next_watch_backoff_secs(6, Duration::from_secs(14), threshold, 60), 12);
        assert_eq!(next_watch_backoff_secs(48, Duration::ZERO, threshold, 60), 60);
        assert_eq!(next_watch_backoff_secs(60, Duration::from_secs(15), threshold, 60), 3);
        assert_eq!(next_watch_backoff_secs(30, Duration::from_secs(120), threshold, 60), 3);
    }

    #[test]
    fn agently_list_poll_defers_while_watch_healthy_or_backing_off() {
        let interval = Duration::from_secs(300);
        assert!(!should_run_agently_list_poll(false, true, None, interval));
        assert!(!should_run_agently_list_poll(true, true, Some(Duration::from_secs(999)), interval));
        assert!(should_run_agently_list_poll(true, false, None, interval));
        assert!(!should_run_agently_list_poll(true, false, Some(Duration::from_secs(60)), interval));
        assert!(should_run_agently_list_poll(true, false, Some(Duration::from_secs(300)), interval));
        assert!(should_run_agently_list_poll(false, false, Some(Duration::from_secs(1)), interval));
    }

    #[test]
    fn agently_token_lock_error_detector_matches_workspace_lock_timeout() {
        assert!(is_agently_token_lock_error(
            r#"agently-cli failed: timed out waiting for token storage lock for workspace "antigravity""#
        ));
        assert!(is_agently_token_lock_error(
            "Error: Waiting for token refresh lock timed out"
        ));
        assert!(!is_agently_token_lock_error("network timeout reaching mail server"));
    }
}
