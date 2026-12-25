#!/usr/bin/env python3
"""Zero-dependency live smoke test for WatchCat's 3 real-machine integrations.

Links covered:
  1. Browser Use (CDP)     - isolated headless Chrome on an ephemeral loopback port (never touches existing browsers)
  2. Computer Use (UIA)    - strictly read-only Win32 GetLastInputInfo/foreground + exact PowerShell UIA bridge
  3. Agent Mail (QQ Mail)  - TLS handshake on imap.qq.com:993 & smtp.qq.com:465; optional read-only auth check
                             if WATCHCAT_MAIL_USER + WATCHCAT_MAIL_PASSWORD (or ~/.watchcat/config.toml) are set

Secrets are NEVER printed or written to disk. No email is ever sent.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None

ISOLATED_CDP_HOST = "127.0.0.1"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((ISOLATED_CDP_HOST, 0))
        return int(s.getsockname()[1])

# Exact DOM snapshot JS structure mirrored from wcx-core/src/browser_controller.rs
CDP_SNAPSHOT_JS = r"""(() => {
  const max = 80;
  const maxLabel = 80;
  const sel = 'a,button,input,select,textarea,[role="button"],[role="link"],[role="textbox"]';
  const nodes = Array.from(document.querySelectorAll(sel));
  const elements = [];
  let idx = 1;
  for (const el of nodes) {
    if (elements.length >= max) break;
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 1, height: 1 };
    if (rect.width <= 0 && rect.height <= 0) continue;
    const tag = (el.tagName || '').toLowerCase();
    const inputType = (el.getAttribute && (el.getAttribute('type') || '')).toLowerCase();
    const role = inputType === 'password'
      ? 'password'
      : ((el.getAttribute && el.getAttribute('role')) || tag || 'element');
    const rawLabel = (
      (el.getAttribute && el.getAttribute('aria-label')) ||
      el.innerText ||
      el.value ||
      (el.getAttribute && el.getAttribute('placeholder')) ||
      (el.getAttribute && el.getAttribute('name')) ||
      ''
    ).replace(/\s+/g, ' ').trim();
    const label = rawLabel.slice(0, maxLabel);
    const refId = 'e' + idx++;
    if (el.setAttribute) el.setAttribute('data-wcx-ref', refId);
    const editable = (tag === 'input' && !['button','submit','reset','checkbox','radio','hidden'].includes(inputType))
      || tag === 'textarea'
      || tag === 'select'
      || !!el.isContentEditable;
    elements.push({ ref_id: refId, role, label, tag, editable });
  }
  return JSON.stringify({
    url: String(location.href || ''),
    title: String(document.title || ''),
    elements
  });
})()"""

# Exact PowerShell UIA + Screenshot bridge mirrored from wcx-core/src/computer_controller.rs
UIA_BRIDGE_PS1 = r"""
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$hwnd = [IntPtr]::new([int64]$env:_WCX_UIA_HWND)
$shot = $env:_WCX_UIA_SHOT
$el = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
$cond = [System.Windows.Automation.Condition]::TrueCondition
$found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
$items = @()
$idx = 1
for ($i = 0; $i -lt [Math]::Min($found.Count, 80); $i++) {
  $c = $found.Item($i)
  $rect = $c.Current.BoundingRectangle
  if ($rect.IsEmpty) { continue }
  $items += [pscustomobject]@{
    ref_id = "u$idx"
    automation_id = [string]$c.Current.AutomationId
    control_type = [string]$c.Current.ControlType.ProgrammaticName
    name = [string]$c.Current.Name
    bounds = @([int]$rect.Left, [int]$rect.Top, [int]$rect.Right, [int]$rect.Bottom)
  }
  $idx++
}
$wrect = $el.Current.BoundingRectangle
if (-not $wrect.IsEmpty -and $wrect.Width -gt 0 -and $wrect.Height -gt 0) {
  $bmp = New-Object System.Drawing.Bitmap([int]$wrect.Width, [int]$wrect.Height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen([int]$wrect.Left, [int]$wrect.Top, 0, 0, $bmp.Size)
  $bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
} else {
  [System.IO.File]::WriteAllBytes($shot, [byte[]]@())
}
$items | ConvertTo-Json -Compress -Depth 3
"""


def find_browser() -> str | None:
    candidates = [
        Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("LocalAppData", "")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def dom_fingerprint(url: str, title: str, elements: list[dict]) -> str:
    h = hashlib.sha256()
    h.update(url.encode("utf-8"))
    h.update(b"\0")
    h.update(title.encode("utf-8"))
    h.update(b"\0")
    for el in elements:
        h.update(
            f"{el.get('ref_id','')}|{el.get('role','')}|{el.get('tag','')}|{el.get('label','')}\n".encode(
                "utf-8"
            )
        )
    return h.hexdigest()[:16]


class LoopbackWebSocket:
    """Minimal RFC 6455 loopback client supporting 7/16/64-bit frames."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback CDP WebSocket host: {host}")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF during WebSocket handshake")
            self.buf.extend(chunk)
        header_end = self.buf.index(b"\r\n\r\n")
        header = bytes(self.buf[:header_end]).decode("latin1")
        del self.buf[: header_end + 4]
        if "101" not in header.splitlines()[0]:
            raise ConnectionError(f"WebSocket upgrade rejected: {header.splitlines()[0]}")
        accept_match = re.search(r"(?i)^sec-websocket-accept:\s*(\S+)\s*$", header, re.M)
        if not accept_match or accept_match.group(1) != expected_accept:
            raise ConnectionError("Invalid Sec-WebSocket-Accept header")
        self._next_id = 1

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("Unexpected EOF reading WebSocket frame")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def recv_text(self) -> str:
        message = bytearray()
        while True:
            b0, b1 = self._read_exact(2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise ConnectionError("WebSocket closed by peer")
            if opcode == 0x9:  # ping -> pong
                self.sock.sendall(b"\x8A\x80\x00\x00\x00\x00")
                continue
            if opcode == 0xA:  # pong
                continue
            message.extend(payload)
            if fin:
                return message.decode("utf-8")

    def call(self, method: str, params: dict | None = None) -> dict:
        call_id = self._next_id
        self._next_id += 1
        self.send_text(json.dumps({"id": call_id, "method": method, "params": params or {}}))
        while True:
            raw = self.recv_text()
            msg = json.loads(raw)
            if msg.get("id") == call_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result", {})

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def smoke_cdp() -> dict:
    t0 = time.perf_counter()
    browser = find_browser()
    if not browser:
        return {"status": "fail", "error": "No Chrome or Edge executable found"}

    html = (
        "<!doctype html><html><head><meta charset='utf-8'><title>wcx-smoke</title></head>"
        "<body><input aria-label='Search box' placeholder='query'>"
        "<button onclick=\"document.title='clicked';this.textContent='Clicked!'\">Run</button>"
        "<a href='#ok'>Link</a></body></html>"
    )
    data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)

    cdp_port = pick_free_loopback_port()
    tmp_profile = tempfile.TemporaryDirectory(prefix="wcx_cdp_smoke_")
    proc = None
    ws = None
    try:
        proc = subprocess.Popen(
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                f"--user-data-dir={tmp_profile.name}",
                f"--remote-debugging-address={ISOLATED_CDP_HOST}",
                f"--remote-debugging-port={cdp_port}",
                data_url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        page = None
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://{ISOLATED_CDP_HOST}:{cdp_port}/json/list", timeout=2
                ) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                    page = next(
                        (
                            t
                            for t in targets
                            if t.get("type") == "page"
                            and str(t.get("url", "")).startswith("data:text/html")
                            and t.get("webSocketDebuggerUrl")
                        ),
                        None,
                    )
                    if page:
                        break
            except Exception:
                time.sleep(0.25)

        if not page:
            return {"status": "fail", "error": f"Isolated smoke page target on :{cdp_port} timed out"}

        ws = LoopbackWebSocket(page["webSocketDebuggerUrl"], timeout=15.0)
        # Wait briefly for data URL DOM readiness
        before = None
        for _ in range(20):
            res = ws.call("Runtime.evaluate", {"expression": CDP_SNAPSHOT_JS, "returnByValue": True})
            val = res.get("result", {}).get("value")
            if val:
                snap = json.loads(val)
                if snap.get("title") == "wcx-smoke" and snap.get("elements"):
                    before = snap
                    break
            time.sleep(0.15)
        if not before:
            return {"status": "fail", "error": "Isolated wcx-smoke DOM snapshot not ready"}

        fp_before = dom_fingerprint(before["url"], before["title"], before["elements"])
        shot = ws.call("Page.captureScreenshot", {"format": "png"})
        png_bytes = base64.b64decode(shot.get("data", ""))
        png_valid = png_bytes.startswith(b"\x89PNG\r\n\x1a\n") and len(png_bytes) > 100
        if not png_valid:
            return {"status": "fail", "error": f"Invalid screenshot PNG ({len(png_bytes)} bytes)"}

        btn = next((e for e in before["elements"] if e.get("tag") == "button"), None)
        if not btn:
            return {"status": "fail", "error": "Smoke button element not found in snapshot"}

        ref_json = json.dumps(btn["ref_id"])
        click_js = (
            "(() => { const el = document.querySelector('[data-wcx-ref=' + "
            f"JSON.stringify({ref_json}) + ']'); if (!el) throw new Error('ref not found'); "
            "el.click(); return true; })()"
        )
        ws.call("Runtime.evaluate", {"expression": click_js, "returnByValue": True})
        after_res = ws.call("Runtime.evaluate", {"expression": CDP_SNAPSHOT_JS, "returnByValue": True})
        after = json.loads(after_res["result"]["value"])
        fp_after = dom_fingerprint(after["url"], after["title"], after["elements"])
        delta_ok = (after["title"] == "clicked") and (fp_after != fp_before)

        return {
            "status": "pass" if delta_ok else "fail",
            "browser": Path(browser).name,
            "cdp_port": cdp_port,
            "elements_before": len(before["elements"]),
            "title_before": before["title"],
            "title_after": after["title"],
            "fp_before": fp_before,
            "fp_after": fp_after,
            "fingerprint_changed": fp_after != fp_before,
            "screenshot_png_bytes": len(png_bytes),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000),
        }
    except Exception as exc:
        return {
            "status": "fail",
            "error": str(exc),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000),
        }
    finally:
        if ws is not None:
            ws.close()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        tmp_profile.cleanup()


def _win32_idle_and_foreground() -> dict:
    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GetTickCount.restype = wintypes.DWORD
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    lii = LASTINPUTINFO()
    lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
    if not user32.GetLastInputInfo(ctypes.byref(lii)):
        raise RuntimeError("GetLastInputInfo failed")
    now_tick = kernel32.GetTickCount()
    idle_ms = (now_tick - lii.dwTime) & 0xFFFFFFFF

    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        raise RuntimeError("GetForegroundWindow returned NULL")
    title_buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(hwnd, title_buf, 512)
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))

    proc_name = ""
    if pid.value:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if handle:
            try:
                path_buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if kernel32.QueryFullProcessImageNameW(handle, 0, path_buf, ctypes.byref(size)):
                    proc_name = Path(path_buf.value).name
            finally:
                kernel32.CloseHandle(handle)

    return {
        "idle_ms": int(idle_ms),
        "hwnd": int(hwnd),
        "pid": int(pid.value),
        "process_name": proc_name,
        "window_title": title_buf.value[:120],
    }


def smoke_uia() -> dict:
    t0 = time.perf_counter()
    if os.name != "nt":
        return {"status": "skip", "reason": "Windows-only"}
    try:
        info = _win32_idle_and_foreground()
    except Exception as exc:
        return {"status": "fail", "error": f"Win32 probe failed: {exc}"}

    with tempfile.TemporaryDirectory(prefix="wcx_uia_smoke_") as tmp_dir:
        shot_path = Path(tmp_dir) / "obs.png"
        env = os.environ.copy()
        env["_WCX_UIA_HWND"] = str(info["hwnd"])
        env["_WCX_UIA_SHOT"] = str(shot_path)
        try:
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    UIA_BRIDGE_PS1,
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return {
                "status": "fail",
                "win32": info,
                "error": "PowerShell UIA bridge timed out after 30s",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000),
            }

        if proc.returncode != 0:
            return {
                "status": "fail",
                "win32": info,
                "error": f"UIA bridge exited {proc.returncode}: {proc.stderr.strip()[:400]}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000),
            }

        raw_out = proc.stdout.strip()
        if not raw_out:
            elements = []
        else:
            parsed = json.loads(raw_out)
            elements = parsed if isinstance(parsed, list) else [parsed]

        shot_bytes = shot_path.read_bytes() if shot_path.exists() else b""
        png_valid = shot_bytes.startswith(b"\x89PNG\r\n\x1a\n") and len(shot_bytes) > 0
        elapsed_ms = round((time.perf_counter() - t0) * 1000)

        return {
            "status": "pass" if png_valid else "warn",
            "win32": info,
            "uia_elements_count": len(elements),
            "sample_controls": [
                {"control_type": e.get("control_type"), "has_name": bool(e.get("name"))}
                for e in elements[:5]
            ],
            "screenshot_png_bytes": len(shot_bytes),
            "screenshot_png_valid": png_valid,
            "elapsed_ms": elapsed_ms,
        }


def _read_config_mail_defaults() -> tuple[str, str, str, int, str, int]:
    imap_host, imap_port = "imap.qq.com", 993
    smtp_host, smtp_port = "smtp.qq.com", 465
    username = os.environ.get("WATCHCAT_MAIL_USER", "").strip()
    password_env = "WATCHCAT_MAIL_PASSWORD"

    cfg_path = Path.home() / ".watchcat" / "config.toml"
    if cfg_path.is_file() and tomllib is not None:
        try:
            data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
            mail = data.get("agent_mail", {}) or {}
            imap_host = str(mail.get("imap_host") or imap_host)
            imap_port = int(mail.get("imap_port") or imap_port)
            smtp_host = str(mail.get("smtp_host") or smtp_host)
            smtp_port = int(mail.get("smtp_port") or smtp_port)
            if not username:
                username = str(mail.get("username") or "").strip()
            if mail.get("password_env"):
                password_env = str(mail["password_env"]).strip()
        except Exception:
            pass
    return username, password_env, imap_host, imap_port, smtp_host, smtp_port


def _tls_connect(host: str, port: int, timeout: float = 12.0) -> tuple[ssl.SSLSocket, str]:
    ctx = ssl.create_default_context()
    raw = socket.create_connection((host, port), timeout=timeout)
    conn = ctx.wrap_socket(raw, server_hostname=host)
    conn.settimeout(timeout)
    tls_ver = conn.version() or "unknown"
    return conn, tls_ver


def _imap_readline(conn: ssl.SSLSocket, buf: bytearray) -> str:
    while b"\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("Unexpected EOF from IMAP server")
        buf.extend(chunk)
    pos = buf.index(b"\n")
    line = bytes(buf[: pos + 1]).decode("utf-8", errors="replace")
    del buf[: pos + 1]
    return line


def _imap_quote(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _imap_cmd(conn: ssl.SSLSocket, buf: bytearray, tag: str, cmd: str) -> tuple[bool, list[str], str]:
    conn.sendall(f"{tag} {cmd}\r\n".encode("utf-8"))
    untagged: list[str] = []
    while True:
        line = _imap_readline(conn, buf)
        if line.startswith(tag + " "):
            status = line[len(tag) + 1 :].strip()
            return status.upper().startswith("OK"), untagged, status
        untagged.append(line.strip())


def _smtp_read(conn: ssl.SSLSocket, buf: bytearray) -> tuple[int, str]:
    lines: list[str] = []
    while True:
        while b"\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                raise ConnectionError("Unexpected EOF from SMTP server")
            buf.extend(chunk)
        pos = buf.index(b"\n")
        line = bytes(buf[: pos + 1]).decode("utf-8", errors="replace").rstrip("\r\n")
        del buf[: pos + 1]
        lines.append(line)
        if len(line) == 3 or (len(line) >= 4 and line[3] == " "):
            return int(line[:3]), "\n".join(lines)


def smoke_mail() -> dict:
    t0 = time.perf_counter()
    username, password_env, imap_host, imap_port, smtp_host, smtp_port = _read_config_mail_defaults()
    password = os.environ.get(password_env, "").strip()

    result: dict = {
        "imap": {"host": imap_host, "port": imap_port},
        "smtp": {"host": smtp_host, "port": smtp_port},
        "password_env": password_env,
        "username_configured": bool(username),
        "password_configured": bool(password),
    }

    # Step A: TLS handshake + protocol banner check (no credentials required)
    imap_tls_ok = False
    smtp_tls_ok = False
    try:
        conn, ver = _tls_connect(imap_host, imap_port)
        try:
            buf = bytearray()
            greeting = _imap_readline(conn, buf).strip()
            imap_tls_ok = "OK" in greeting.upper()
            result["imap"]["tls_version"] = ver
            result["imap"]["greeting"] = greeting[:120]
            result["imap"]["tls_ok"] = imap_tls_ok
            if username and password and imap_tls_ok:
                ok, _, status = _imap_cmd(
                    conn, buf, "A1", f"LOGIN {_imap_quote(username)} {_imap_quote(password)}"
                )
                result["imap"]["auth_ok"] = ok
                result["imap"]["auth_status"] = "ok" if ok else f"rejected: {status[:120]}"
                if ok:
                    sel_ok, _, _ = _imap_cmd(conn, buf, "A2", "SELECT INBOX")
                    if sel_ok:
                        srch_ok, srch_lines, _ = _imap_cmd(conn, buf, "A3", "UID SEARCH ALL")
                        if srch_ok:
                            uids = [
                                int(tok)
                                for line in srch_lines
                                if line.startswith("* SEARCH")
                                for tok in line.split()[2:]
                                if tok.isdigit()
                            ]
                            result["imap"]["inbox_message_count"] = len(uids)
                            if uids:
                                latest = max(uids)
                                result["imap"]["latest_uid"] = latest
                                f_ok, f_lines, _ = _imap_cmd(
                                    conn,
                                    buf,
                                    "A4",
                                    f"UID FETCH {latest} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
                                )
                                result["imap"]["latest_header_peek_ok"] = f_ok
                                result["imap"]["latest_header_lines"] = len(f_lines)
                try:
                    conn.sendall(b"Z1 LOGOUT\r\n")
                except OSError:
                    pass
            else:
                result["imap"]["auth_status"] = "skipped_missing_env"
                try:
                    conn.sendall(b"Z1 LOGOUT\r\n")
                except OSError:
                    pass
        finally:
            conn.close()
    except Exception as exc:
        result["imap"]["tls_ok"] = False
        result["imap"]["error"] = str(exc)

    try:
        conn, ver = _tls_connect(smtp_host, smtp_port)
        try:
            buf = bytearray()
            code, banner = _smtp_read(conn, buf)
            smtp_tls_ok = code == 220
            result["smtp"]["tls_version"] = ver
            result["smtp"]["banner_code"] = code
            result["smtp"]["banner"] = banner.splitlines()[0][:120]
            result["smtp"]["tls_ok"] = smtp_tls_ok
            if smtp_tls_ok:
                conn.sendall(b"EHLO watchcat.local\r\n")
                ehlo_code, ehlo_text = _smtp_read(conn, buf)
                result["smtp"]["ehlo_code"] = ehlo_code
                result["smtp"]["supports_auth_login"] = "LOGIN" in ehlo_text.upper()
                if username and password and ehlo_code == 250:
                    conn.sendall(b"AUTH LOGIN\r\n")
                    c1, _ = _smtp_read(conn, buf)
                    if c1 == 334:
                        conn.sendall(base64.b64encode(username.encode("utf-8")) + b"\r\n")
                        c2, _ = _smtp_read(conn, buf)
                        if c2 == 334:
                            conn.sendall(base64.b64encode(password.encode("utf-8")) + b"\r\n")
                            c3, msg3 = _smtp_read(conn, buf)
                            result["smtp"]["auth_ok"] = c3 == 235
                            result["smtp"]["auth_status"] = (
                                "ok" if c3 == 235 else f"rejected (code {c3}): {msg3[:100]}"
                            )
                        else:
                            result["smtp"]["auth_ok"] = False
                            result["smtp"]["auth_status"] = f"unexpected step2 code {c2}"
                    else:
                        result["smtp"]["auth_ok"] = False
                        result["smtp"]["auth_status"] = f"unexpected step1 code {c1}"
                else:
                    result["smtp"]["auth_status"] = "skipped_missing_env"
                try:
                    conn.sendall(b"QUIT\r\n")
                except OSError:
                    pass
        finally:
            conn.close()
    except Exception as exc:
        result["smtp"]["tls_ok"] = False
        result["smtp"]["error"] = str(exc)

    auth_attempted = bool(username and password)
    if not (imap_tls_ok and smtp_tls_ok):
        result["status"] = "fail"
    elif auth_attempted and not (result["imap"].get("auth_ok") and result["smtp"].get("auth_ok")):
        result["status"] = "fail"
    else:
        result["status"] = "pass" if auth_attempted else "pass_tls_only"
    result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000)
    return result


def smoke_agently() -> dict:
    """Strictly read-only smoke check for the local agently-cli OAuth session."""
    t0 = time.perf_counter()
    override = os.environ.get("WATCHCAT_AGENTLY_CLI_BIN", "").strip()
    candidates = [override] if override else (
        ["agently-cli.cmd", "agently-cli"] if os.name == "nt" else ["agently-cli"]
    )
    cli_bin = next((shutil.which(name) for name in candidates if name and shutil.which(name)), None)
    if not cli_bin:
        return {"status": "skip", "reason": "agently-cli not installed"}

    def run_json(cmd_args: list[str]) -> tuple[int, dict | None, str]:
        proc = subprocess.run(
            [cli_bin, *cmd_args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        raw = proc.stdout.strip()
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = None
        return proc.returncode, parsed, (proc.stderr.strip() or raw)[:300]

    try:
        rc_me, me, err_me = run_json(["+me"])
        if rc_me != 0 or not isinstance(me, dict) or me.get("ok") is not True:
            return {
                "status": "fail",
                "error": f"agently-cli +me failed (exit {rc_me}): {err_me}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000),
            }
        me_data = me.get("data", {}) or {}
        aliases = me_data.get("aliases", []) or []
        primary = next((a for a in aliases if a.get("is_primary")), aliases[0] if aliases else {})

        rc_list, lst, err_list = run_json(["message", "+list", "--dir", "inbox", "--limit", "3"])
        if rc_list != 0 or not isinstance(lst, dict) or lst.get("ok") is not True:
            return {
                "status": "fail",
                "error": f"agently-cli message +list failed (exit {rc_list}): {err_list}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000),
            }
        items = (lst.get("data", {}) or {}).get("data", []) or []
        latest = items[0] if items else {}

        return {
            "status": "pass",
            "cli_bin": Path(cli_bin).name,
            "primary_email": primary.get("email"),
            "scopes": me_data.get("scopes", []),
            "daily_send_quota": (me_data.get("rate_limits", {}) or {}).get("daily_send_quota"),
            "inbox_sample_count": len(items),
            "latest_message_id": latest.get("message_id"),
            "latest_created_at": latest.get("created_at"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000),
        }
    except Exception as exc:
        return {
            "status": "fail",
            "error": str(exc),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="WatchCat live smoke test (CDP / UIA / Agent Mail / Agently CLI)")
    parser.add_argument(
        "--only",
        choices=["all", "cdp", "uia", "mail", "agently"],
        default="all",
        help="Run a single integration smoke check or all four",
    )
    args = parser.parse_args()

    report: dict = {}
    if args.only in ("all", "cdp"):
        report["cdp"] = smoke_cdp()
    if args.only in ("all", "uia"):
        report["uia"] = smoke_uia()
    if args.only in ("all", "mail"):
        report["mail"] = smoke_mail()
    if args.only in ("all", "agently"):
        report["agently"] = smoke_agently()

    print(json.dumps(report, ensure_ascii=False, indent=2))
    failed = any(v.get("status") == "fail" for v in report.values())
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
