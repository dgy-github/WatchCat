//! Pure-Rust TLS IMAP (port 993) and SMTP (port 465) transport for Agent Mail.
//!
//! Reuses `rustls 0.23` (`ring`), `webpki-roots`, and `base64` already locked in
//! `rust/Cargo.lock` — zero extra heavyweight mail dependencies required.
//!
//! All blocking TLS socket I/O runs inside a dedicated `std::thread::spawn` so
//! it is always safe to call from `tokio`'s `current_thread` runtime.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use wcx_config::AgentMailConfig;
use wcx_core::{
    extract_email_address, format_rfc5322_outbound, parse_raw_inbound_mail,
    validate_outbound_report, InboundMailMessage, MailEgressTransport, MailIngressTransport,
    OutboundMailReport,
};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FETCH_PER_CYCLE: usize = 10;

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
}
