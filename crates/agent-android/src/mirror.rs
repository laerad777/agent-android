//! `serve-mirror`: pure-Rust, loopback-only live screen mirror with a privacy curtain and a
//! one-click human take-over.
//!
//! Safety model (`AGENTS.md` §1–§3):
//!
//! * **Loopback only** – the bind address must be `127.0.0.1`, `::1` or `localhost`; anything else
//!   is refused. There is no opt-out.
//! * **Per-session random token** (32 bytes, hex) required on every request via
//!   `Authorization: Bearer` or `?token=`, compared in constant time.
//! * **Strict `Host` + `Origin` validation** against the bound loopback address and port, which
//!   defeats DNS rebinding and cross-site WebSocket hijacking.
//! * **Privacy curtain** – whenever `FLAG_SECURE`, the keyguard / an auth prompt, a human
//!   pause, or a sensitive (financial / wallet / auth) foreground app is detected (or the device
//!   state cannot be determined), `/api/frame` and `/ws` send a `{"type":"curtain",...}` JSON
//!   message **instead of** pixels. Status is checked both before and after the capture so a screen
//!   that turns sensitive mid-capture is discarded.
//! * **Take over, never resume** – `POST /api/takeover` pauses AI control. `resume` is
//!   `OPERATOR_ONLY` and is never exposed over HTTP or WebSocket (`/api/resume` → `403`).
//! * **Backpressure** – at most [`MAX_IN_FLIGHT_FRAMES`] unacked frames / [`MAX_IN_FLIGHT_BYTES`]
//!   in flight per WebSocket; intermediate frames are dropped instead of buffered.
//! * Screenshots are never written to disk.

// Wired into the CLI by Wave B; until then only unit tests exercise this module.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_android_core::approval::{ApprovalBroker, ApprovalDecisionKind, PasskeyAssertion};
use agent_android_core::{AndroidClient, DEFAULT_BLOCKED_PACKAGE_PREFIXES};
use agent_android_protocol::{
    INPUT_FAST_ACTION_CANCEL, INPUT_FAST_ACTION_UP, INPUT_FAST_KIND_RELEASE_ALL, InputFastEvent,
};
use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Serialize;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};

/// Maximum unacknowledged frames per WebSocket client.
pub const MAX_IN_FLIGHT_FRAMES: usize = 2;
/// Maximum unacknowledged bytes per WebSocket client (2 MiB).
pub const MAX_IN_FLIGHT_BYTES: usize = 2 * 1024 * 1024;
/// A frame that is never acked is forgotten after this long so a dead client cannot wedge the stream.
pub const DEFAULT_ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard cap on the HTTP request head.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Hard cap on a request body (the API has no meaningful bodies).
const MAX_BODY_BYTES: usize = 8 * 1024;
/// Max payload accepted from a WebSocket client (only tiny control/ack messages are expected).
const MAX_CLIENT_WS_PAYLOAD: usize = 4 * 1024;
/// Bounded WebSocket client->session event queue capacity.
const WS_EVENT_CHANNEL_CAPACITY: usize = 64;
/// Single total HTTP request deadline (headers + body combined) defending against Slowloris.
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const MAX_WS_CLIENTS: usize = 2;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const PAUSE_REASON: &str = "live-mirror one-click takeover";

// ---------------------------------------------------------------------------------------------
// Privacy curtain
// ---------------------------------------------------------------------------------------------

/// Result of evaluating whether the mirror may show pixels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PrivacyCurtainState {
    pub active: bool,
    pub reason: Option<String>,
    pub foreground_package: Option<String>,
    pub flag_secure: bool,
    pub keyguard_locked: bool,
    pub paused: bool,
}

impl PrivacyCurtainState {
    /// The JSON message sent in place of a frame while the curtain is engaged.
    pub fn to_frame_json(&self) -> Value {
        json!({
            "type": "curtain",
            "active": self.active,
            "reason": self.reason,
            "foreground_package": self.foreground_package,
            "flag_secure": self.flag_secure,
            "keyguard_locked": self.keyguard_locked,
            "paused": self.paused,
        })
    }

    fn engaged(reason: &str) -> Self {
        Self {
            active: true,
            reason: Some(reason.to_string()),
            ..Self::default()
        }
    }
}

/// Default sensitive package prefixes (empty by default; opt-in via `AGENT_ANDROID_BLOCKED_PACKAGES`).
pub fn default_blocked_prefixes() -> Vec<String> {
    DEFAULT_BLOCKED_PACKAGE_PREFIXES
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .chain(
            agent_android_core::blocked_packages_from_env()
                .into_iter()
                .map(|p| p.trim().to_ascii_lowercase()),
        )
        .filter(|p| !p.is_empty())
        .collect()
}

fn package_is_sensitive(pkg: &str, prefixes: &[String]) -> bool {
    let lowered = pkg.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return false;
    }
    prefixes.iter().any(|p| {
        let p = p.trim().to_ascii_lowercase();
        !p.is_empty() && (lowered == p || lowered.starts_with(&p))
    })
}

fn json_bool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// Pure curtain decision from an `agent-android status` JSON object.
///
/// Fails closed: a non-object status engages the curtain. Engages on `flag_secure` /
/// `capture_blocked`, `keyguard_locked` (or the status alias `locked`, `auth_required`,
/// `biometric_prompt`), `paused`, or when the foreground / any visible package matches a
/// sensitive prefix.
pub fn evaluate_privacy_curtain(
    status: &Value,
    blocked_prefixes: &[String],
) -> PrivacyCurtainState {
    if !status.is_object() {
        return PrivacyCurtainState::engaged("status_unavailable");
    }
    let foreground = status
        .get("foreground_package")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let flag_secure = json_bool(status, "flag_secure") || json_bool(status, "capture_blocked");
    let keyguard_locked = json_bool(status, "keyguard_locked")
        || json_bool(status, "locked")
        || json_bool(status, "auth_required")
        || json_bool(status, "biometric_prompt");
    let paused = json_bool(status, "paused");
    let estop_active = status
        .get("estop")
        .and_then(|e| e.get("active"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let foreground_sensitive = foreground
        .as_deref()
        .is_some_and(|p| package_is_sensitive(p, blocked_prefixes));
    let visible_sensitive = status
        .get("visible_packages")
        .and_then(Value::as_array)
        .is_some_and(|pkgs| {
            pkgs.iter()
                .filter_map(Value::as_str)
                .any(|p| package_is_sensitive(p, blocked_prefixes))
        });

    let reason = if estop_active {
        Some("estop_active")
    } else if flag_secure {
        Some("flag_secure")
    } else if keyguard_locked {
        Some("keyguard_locked")
    } else if paused {
        Some("paused")
    } else if foreground_sensitive {
        Some("sensitive_app")
    } else if visible_sensitive {
        Some("sensitive_app_visible")
    } else {
        None
    };
    PrivacyCurtainState {
        active: reason.is_some(),
        reason: reason.map(str::to_string),
        foreground_package: foreground,
        flag_secure,
        keyguard_locked,
        paused,
    }
}

// ---------------------------------------------------------------------------------------------
// Backpressure
// ---------------------------------------------------------------------------------------------

/// Tracks unacknowledged frames so a slow viewer never causes unbounded buffering: when the
/// in-flight window is full the *intermediate* frame is dropped (latest frame wins).
#[derive(Debug, Clone)]
pub struct MirrorBackpressure {
    max_frames: usize,
    max_bytes: usize,
    ack_timeout: Duration,
    in_flight: VecDeque<(usize, Instant)>,
    in_flight_bytes: usize,
    sent: u64,
    dropped: u64,
}

impl Default for MirrorBackpressure {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorBackpressure {
    pub fn new() -> Self {
        Self::with_limits(
            MAX_IN_FLIGHT_FRAMES,
            MAX_IN_FLIGHT_BYTES,
            DEFAULT_ACK_TIMEOUT,
        )
    }

    pub fn with_limits(max_frames: usize, max_bytes: usize, ack_timeout: Duration) -> Self {
        Self {
            max_frames: max_frames.max(1),
            max_bytes,
            ack_timeout,
            in_flight: VecDeque::new(),
            in_flight_bytes: 0,
            sent: 0,
            dropped: 0,
        }
    }

    fn expire_stale(&mut self) {
        let now = Instant::now();
        while let Some(&(size, at)) = self.in_flight.front() {
            if now.duration_since(at) < self.ack_timeout {
                break;
            }
            self.in_flight.pop_front();
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(size);
        }
    }

    /// True when another frame may be captured/sent (frame-count window only).
    pub fn has_capacity(&mut self) -> bool {
        self.expire_stale();
        self.in_flight.len() < self.max_frames
    }

    /// Record a dropped (never sent) frame.
    pub fn record_drop(&mut self) {
        self.dropped += 1;
    }

    /// Reserve a send slot for a `size`-byte frame. Returns `false` (and counts a drop) when the
    /// frame window or byte budget would be exceeded; the caller must then drop the frame.
    pub fn try_reserve(&mut self, size: usize) -> bool {
        self.expire_stale();
        if self.in_flight.len() >= self.max_frames
            || self.in_flight_bytes.saturating_add(size) > self.max_bytes
        {
            self.dropped += 1;
            return false;
        }
        self.in_flight.push_back((size, Instant::now()));
        // Saturating: the budget check above already admits `size == max_bytes` at the
        // ceiling, where a plain `+=` would overflow in debug builds.
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(size);
        self.sent += 1;
        true
    }

    /// Acknowledge the oldest in-flight frame. Returns `false` if nothing was in flight.
    pub fn ack(&mut self) -> bool {
        match self.in_flight.pop_front() {
            Some((size, _)) => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(size);
                true
            }
            None => false,
        }
    }

    #[cfg(test)]
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    #[cfg(test)]
    pub fn in_flight_bytes(&self) -> usize {
        self.in_flight_bytes
    }

    #[cfg(test)]
    pub fn sent(&self) -> u64 {
        self.sent
    }

    #[cfg(test)]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

// ---------------------------------------------------------------------------------------------
// WebSocket (RFC 6455)
// ---------------------------------------------------------------------------------------------

pub const WS_OP_TEXT: u8 = 0x1;
pub const WS_OP_BINARY: u8 = 0x2;
pub const WS_OP_CLOSE: u8 = 0x8;
pub const WS_OP_PING: u8 = 0x9;
pub const WS_OP_PONG: u8 = 0xA;

/// `Sec-WebSocket-Accept` value for a client `Sec-WebSocket-Key`.
pub fn ws_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    B64.encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsError {
    /// Malformed frame (RSV bits, bad opcode, fragmented/oversized control frame, missing mask).
    Protocol,
    /// Payload larger than the configured maximum.
    TooLarge,
}

fn ws_header(opcode: u8, len: usize, mask_bit: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out
}

/// Encode an unfragmented, unmasked server→client frame.
pub fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = ws_header(opcode, payload.len(), 0);
    out.extend_from_slice(payload);
    out
}

/// Encode a masked client→server frame (used by tests and clients).
#[cfg(test)]
pub fn encode_ws_frame_masked(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = ws_header(opcode, payload.len(), 0x80);
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    out
}

/// Decode one frame from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, else the frame and the bytes consumed.
/// `require_mask` must be `true` when decoding client frames (RFC 6455 §5.1).
pub fn decode_ws_frame(
    buf: &[u8],
    max_payload: usize,
    require_mask: bool,
) -> Result<Option<(WsFrame, usize)>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if b0 & 0x70 != 0 {
        return Err(WsError::Protocol);
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0F;
    if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(WsError::Protocol);
    }
    let masked = b1 & 0x80 != 0;
    if require_mask && !masked {
        return Err(WsError::Protocol);
    }
    let len7 = usize::from(b1 & 0x7F);
    let mut pos = 2usize;
    // Length parsing uses checked arithmetic: `pos + len` must never wrap (a crafted
    // 64-bit length near `usize::MAX` would otherwise overflow/panic in debug builds).
    let len = match len7 {
        126 => {
            let Some((ext, next)) = buf.get(pos..pos.saturating_add(2)).map(|s| (s, pos + 2)) else {
                return Ok(None);
            };
            pos = next;
            usize::from(u16::from_be_bytes([ext[0], ext[1]]))
        }
        127 => {
            let Some(ext) = buf.get(pos..pos.saturating_add(8)) else {
                return Ok(None);
            };
            let mut raw = [0u8; 8];
            raw.copy_from_slice(ext);
            pos += 8;
            let v = u64::from_be_bytes(raw);
            if v >> 63 != 0 {
                return Err(WsError::Protocol);
            }
            usize::try_from(v).map_err(|_| WsError::TooLarge)?
        }
        n => n,
    };
    if opcode >= 0x8 && (!fin || len > 125) {
        return Err(WsError::Protocol);
    }
    if len > max_payload {
        return Err(WsError::TooLarge);
    }
    let mask = if masked {
        let Some(m) = buf
            .get(pos..pos.saturating_add(4))
            .map(|s| [s[0], s[1], s[2], s[3]])
        else {
            return Ok(None);
        };
        pos += 4;
        Some(m)
    } else {
        None
    };
    let Some(payload) = buf.get(pos..pos.checked_add(len).ok_or(WsError::TooLarge)?) else {
        return Ok(None);
    };
    let mut payload = payload.to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        pos + len,
    )))
}

fn close_frame(code: u16) -> Vec<u8> {
    encode_ws_frame(WS_OP_CLOSE, &code.to_be_bytes())
}

// ---------------------------------------------------------------------------------------------
// Host / Origin / token validation
// ---------------------------------------------------------------------------------------------

/// Validate a bind host and return its loopback IP. Non-loopback hosts are always refused.
pub fn validate_loopback_bind(host: &str) -> Result<IpAddr> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    match h.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => Ok(ip),
        Ok(ip) => bail!(
            "refusing to bind live mirror to non-loopback address {ip}; only 127.0.0.1 / ::1 are allowed"
        ),
        Err(_) => bail!(
            "refusing to bind live mirror to '{host}'; only the literal loopback addresses 127.0.0.1, ::1 or localhost are allowed"
        ),
    }
}

/// Split `host[:port]` / `[v6]:port`, returning a lower-cased host (brackets kept) and port.
fn split_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains(['/', '@', ' ', '\\']) {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = format!("[{}]", &rest[..end]);
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_ascii_lowercase(), Some(p.parse().ok()?))),
        Some(_) => None,
        None => Some((raw.to_ascii_lowercase(), None)),
    }
}

fn is_loopback_hostname(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `Host` header must be a loopback name on exactly the bound port.
pub fn host_header_allowed(host: &str, local_port: u16) -> bool {
    match split_host_port(host) {
        Some((h, port)) => is_loopback_hostname(&h) && port.unwrap_or(80) == local_port,
        None => false,
    }
}

/// `Origin` header (if any) must be `http://<loopback>:<bound port>`.
pub fn origin_header_allowed(origin: &str, local_port: u16) -> bool {
    let Some(rest) = origin.trim().strip_prefix("http://") else {
        return false;
    };
    host_header_allowed(rest, local_port)
}

/// Constant-time byte-string equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 32 random bytes as 64 lowercase hex chars.
pub fn generate_session_token() -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

// ---------------------------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn query_param(&self, key: &str) -> Option<&str> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == key).then_some(v)
        })
    }

    fn bearer_or_query_token(&self) -> Option<String> {
        if let Some(h) = self.header("authorization") {
            // Compare on bytes / strip the scheme without byte-indexing the `&str`
            // (a multi-byte char at byte 7 of a malformed header would panic the slice).
            let h = h.trim();
            if let Some(token) = h
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("bearer "))
                .and_then(|_| h.get(7..))
            {
                return Some(token.trim().to_string());
            }
        }
        self.query_param("token").map(str::to_string)
    }
}

struct Response {
    status: u16,
    content_type: &'static str,
    extra: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Response {
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            extra: Vec::new(),
            body: serde_json::to_vec(&value).unwrap_or_default(),
        }
    }

    fn error(status: u16, code: &str, message: &str) -> Self {
        Self::json(
            status,
            json!({"ok": false, "error": code, "message": message}),
        )
    }

    fn to_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            101 => "Switching Protocols",
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            426 => "Upgrade Required",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "OK",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn find_subsequence(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parse a request head (without the terminating blank line).
fn parse_head(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Some(Request {
        method,
        path,
        query,
        headers,
        body: Vec::new(),
    })
}

async fn read_request(stream: &mut TcpStream) -> Result<Request, Response> {
    read_request_with_deadline(stream, HTTP_REQUEST_DEADLINE).await
}

async fn read_request_with_deadline(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> Result<Request, Response> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Response::error(
                413,
                "HEAD_TOO_LARGE",
                "request head too large",
            ));
        }
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(Response::error(400, "BAD_REQUEST", "incomplete request")),
            Err(_) => return Err(Response::error(408, "REQUEST_TIMEOUT", "request timed out")),
        };
        if n == 0 {
            return Err(Response::error(400, "BAD_REQUEST", "connection closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| Response::error(400, "BAD_REQUEST", "non-UTF-8 request head"))?;
    let mut req =
        parse_head(head).ok_or_else(|| Response::error(400, "BAD_REQUEST", "malformed request"))?;
    let content_length = match req.header("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| Response::error(400, "BAD_REQUEST", "bad content-length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES || req.header("transfer-encoding").is_some() {
        return Err(Response::error(
            413,
            "BODY_TOO_LARGE",
            "request body not accepted",
        ));
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_length {
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            Ok(_) => return Err(Response::error(400, "BAD_REQUEST", "incomplete body")),
            Err(_) => return Err(Response::error(408, "REQUEST_TIMEOUT", "request timed out")),
        };
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    req.body = body;
    Ok(req)
}

// ---------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------

/// Live mirror configuration.
#[derive(Debug, Clone)]
pub struct MirrorConfig {
    /// Loopback bind host (`127.0.0.1`, `::1`, `localhost`). Anything else is refused.
    pub host: String,
    /// TCP port (`0` = ephemeral).
    pub port: u16,
    /// Optional fixed token (≥ 32 alphanumerics); a random 32-byte hex token is generated when `None`.
    pub token: Option<String>,
    /// Sensitive package prefixes that engage the privacy curtain.
    pub blocked_prefixes: Vec<String>,
    /// Target frames per second (clamped to 0.2..=10).
    pub fps: f64,
    /// Longest edge of streamed JPEG frames.
    pub max_dim: u32,
    /// JPEG quality 10..=100.
    pub jpeg_quality: u8,
    /// Max concurrent connections.
    pub max_connections: usize,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 0,
            token: None,
            blocked_prefixes: default_blocked_prefixes(),
            fps: 2.0,
            max_dim: 960,
            jpeg_quality: 60,
            max_connections: 16,
        }
    }
}

struct Shared {
    client: Arc<AndroidClient>,
    approval_broker: Arc<ApprovalBroker>,
    token: String,
    port: u16,
    cfg: MirrorConfig,
    /// Serializes device captures across HTTP polls and WebSocket sessions.
    capture_lock: tokio::sync::Mutex<()>,
    ws_slots: Semaphore,
    shutdown: watch::Receiver<bool>,
    /// Optional encoded-video source for `/ws/video` (`None` = JPEG snapshot transport only).
    video_bridge: Option<Arc<dyn VideoStreamBridge>>,
    viewers: ViewerCounters,
}

/// Handle to a running mirror server.
pub struct MirrorHandle {
    addr: SocketAddr,
    token: String,
    shutdown_tx: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl MirrorHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg(test)]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Viewer URL including the session token.
    pub fn url(&self) -> String {
        format!("http://{}/?token={}", self.addr, self.token)
    }

    /// Stop accepting connections and close WebSocket sessions.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join.await;
    }
}

/// Bind and start the mirror server in the background.
#[allow(dead_code)]
pub async fn start_mirror(client: Arc<AndroidClient>, cfg: MirrorConfig) -> Result<MirrorHandle> {
    start_mirror_with_video(client, cfg, None).await
}

/// Like [`start_mirror`] but with an encoded-video [`VideoStreamBridge`] (H.264/H.265/AV1/JPEG
/// packets) served on `/ws/video`. Viewers automatically fall back to the JPEG snapshot
/// transport (`/ws`) when the bridge is absent or WebCodecs is unavailable in the browser.
pub async fn start_mirror_with_video(
    client: Arc<AndroidClient>,
    cfg: MirrorConfig,
    video_bridge: Option<Arc<dyn VideoStreamBridge>>,
) -> Result<MirrorHandle> {
    let ip = validate_loopback_bind(&cfg.host)?;
    let token = match cfg.token.clone() {
        Some(t) if t.len() >= 32 && t.chars().all(|c| c.is_ascii_alphanumeric()) => t,
        Some(_) => bail!("mirror token must be at least 32 alphanumeric characters"),
        None => generate_session_token()?,
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, cfg.port)).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        bail!("bound a non-loopback address; aborting");
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let max_conn = cfg.max_connections.max(1);
    let approval_broker = client.approval_broker().clone();
    let shared = Arc::new(Shared {
        client,
        approval_broker,
        token: token.clone(),
        port: addr.port(),
        cfg,
        capture_lock: tokio::sync::Mutex::new(()),
        ws_slots: Semaphore::new(MAX_WS_CLIENTS),
        shutdown: shutdown_rx.clone(),
        video_bridge,
        viewers: ViewerCounters::default(),
    });
    let conn_slots = Arc::new(Semaphore::new(max_conn));
    let mut stop = shutdown_rx;
    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = conn_slots.clone().try_acquire_owned() else {
                        let mut stream = stream;
                        let _ = stream
                            .write_all(&Response::error(503, "BUSY", "too many connections").to_bytes())
                            .await;
                        continue;
                    };
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_connection(stream, shared).await;
                    });
                }
            }
        }
    });
    Ok(MirrorHandle {
        addr,
        token,
        shutdown_tx,
        join,
    })
}

/// Start the mirror, hand the handle to `on_ready` (to print the URL), and serve until Ctrl-C.
#[allow(dead_code)]
pub async fn serve_mirror(
    client: Arc<AndroidClient>,
    cfg: MirrorConfig,
    on_ready: impl FnOnce(&MirrorHandle),
) -> Result<()> {
    serve_mirror_with_video(client, cfg, None, on_ready).await
}

/// Like [`serve_mirror`] but attaches an encoded-video [`VideoStreamBridge`] (e.g.
/// [`MpaVideoBridge`]) so `/ws/video` streams 60fps+ WebCodecs packets with automatic JPEG fallback.
pub async fn serve_mirror_with_video(
    client: Arc<AndroidClient>,
    cfg: MirrorConfig,
    video_bridge: Option<Arc<dyn VideoStreamBridge>>,
    on_ready: impl FnOnce(&MirrorHandle),
) -> Result<()> {
    let handle = start_mirror_with_video(client, cfg, video_bridge).await?;
    on_ready(&handle);
    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown().await;
    Ok(())
}

/// Host/Origin gate (before any token check, so the refusal never leaks to other origins).
fn check_host_origin(req: &Request, shared: &Shared) -> Result<(), Response> {
    match req.header("host") {
        Some(h) if host_header_allowed(h, shared.port) => {}
        _ => {
            return Err(Response::error(
                403,
                "BAD_HOST",
                "Host header must be the loopback mirror address",
            ));
        }
    }
    if let Some(origin) = req.header("origin") {
        if !origin_header_allowed(origin, shared.port) {
            return Err(Response::error(
                403,
                "BAD_ORIGIN",
                "cross-origin requests are not allowed",
            ));
        }
    }
    Ok(())
}

fn authorize(req: &Request, shared: &Shared) -> Result<(), Response> {
    check_host_origin(req, shared)?;
    let ok = req
        .bearer_or_query_token()
        .is_some_and(|t| ct_eq(t.as_bytes(), shared.token.as_bytes()));
    if !ok {
        let mut r = Response::error(401, "UNAUTHORIZED", "missing or invalid session token");
        r.extra.push(("WWW-Authenticate", "Bearer".to_string()));
        return Err(r);
    }
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, shared: Arc<Shared>) {
    let req = match read_request(&mut stream).await {
        Ok(r) => r,
        Err(resp) => {
            let _ = stream.write_all(&resp.to_bytes()).await;
            return;
        }
    };

    // `resume`, `estop/clear`, and `quarantine/clear` are operator-only: never reachable over
    // HTTP/WS, regardless of token or method.
    if matches!(
        req.path.as_str(),
        "/api/resume"
            | "/resume"
            | "/ws/resume"
            | "/api/estop/clear"
            | "/estop/clear"
            | "/api/quarantine/clear"
            | "/quarantine/clear"
    ) {
        let resp = match check_host_origin(&req, &shared) {
            Err(r) => r,
            Ok(()) => Response::error(
                403,
                "OPERATOR_ONLY",
                "resume, estop clear, and quarantine clear are operator-only: run the CLI command directly in a local terminal",
            ),
        };
        let _ = stream.write_all(&resp.to_bytes()).await;
        return;
    }

    if let Err(resp) = authorize(&req, &shared) {
        let _ = stream.write_all(&resp.to_bytes()).await;
        return;
    }

    if req.path == "/ws" {
        handle_ws_upgrade(stream, req, shared, false).await;
        return;
    }
    if req.path == "/ws/video" {
        handle_ws_upgrade(stream, req, shared, true).await;
        return;
    }

    let resp = route(&req, &shared).await;
    let _ = stream.write_all(&resp.to_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn route(req: &Request, shared: &Shared) -> Response {
    let method = req.method.as_str();
    match (req.path.as_str(), method) {
        ("/" | "/index.html", "GET") => {
            let p = shared.port;
            Response {
                status: 200,
                content_type: "text/html; charset=utf-8",
                extra: vec![(
                    "Content-Security-Policy",
                    format!(
                        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob:; connect-src 'self' ws://127.0.0.1:{p} ws://localhost:{p} ws://[::1]:{p}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                    ),
                )],
                body: VIEWER_HTML.as_bytes().to_vec(),
            }
        }
        ("/api/status", "GET") => {
            let (curtain, _) = gate_status(shared).await;
            let mut body = json!({
                "ok": true,
                "curtain": curtain.to_frame_json(),
                "paused": shared.client.policy().is_paused(),
                "read_only": !shared.client.policy().allow_control,
            });
            if let (Some(dst), Some(src)) =
                (body.as_object_mut(), video_status_json(shared).as_object())
            {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            Response::json(200, body)
        }
        ("/api/frame", "GET") => match capture_gated_frame(shared).await {
            FrameOutcome::Frame { bytes, mime } => Response {
                status: 200,
                content_type: mime,
                extra: Vec::new(),
                body: bytes,
            },
            FrameOutcome::Curtain(c) => Response::json(200, c.to_frame_json()),
            FrameOutcome::Error(msg) => {
                Response::json(200, json!({"type": "error", "ok": false, "message": msg}))
            }
        },
        ("/api/takeover", "POST") => {
            let res = shared.client.pause(Some(PAUSE_REASON.to_string()));
            Response::json(
                200,
                json!({
                    "ok": true,
                    "outcome": "done",
                    "paused": true,
                    "result": res,
                    "resume": "operator-only: run `agent-android resume` in a local terminal",
                }),
            )
        }
        ("/api/say", "POST") => {
            let Ok(payload) = serde_json::from_slice::<Value>(&req.body) else {
                return Response::error(
                    400,
                    "INVALID_PARAMS",
                    "expected JSON body {\"text\": \"...\"}",
                );
            };
            let Some(text) = payload.get("text").and_then(Value::as_str) else {
                return Response::error(400, "INVALID_PARAMS", "`text` string is required");
            };
            match shared.client.steering_push(text, "serve-mirror") {
                Ok(res) => Response::json(
                    200,
                    json!({
                        "ok": true,
                        "outcome": "done",
                        "result": res,
                    }),
                ),
                Err(err) => Response::error(400, err.code(), &err.to_string()),
            }
        }
        ("/api/estop", "POST") => {
            let reason = serde_json::from_slice::<Value>(&req.body)
                .ok()
                .and_then(|v| {
                    v.get("reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                })
                .unwrap_or_else(|| "live-mirror estop".to_string());
            match shared
                .client
                .estop_trigger(Some(reason), "serve-mirror", None)
                .await
            {
                Ok(res) => Response::json(
                    200,
                    json!({
                        "ok": true,
                        "outcome": "done",
                        "paused": true,
                        "estop_active": true,
                        "result": res,
                        "clear": "operator-only: run `agent-android estop --clear` in a local terminal",
                    }),
                ),
                Err(err) => Response::error(500, err.code(), &err.to_string()),
            }
        }
        ("/api/approvals", "GET") => {
            let pending = shared.approval_broker.list_pending_for_operator();
            Response::json(
                200,
                json!({
                    "ok": true,
                    "pending": pending,
                }),
            )
        }
        ("/api/approvals/decide", "POST") => {
            let Ok(payload) = serde_json::from_slice::<Value>(&req.body) else {
                return Response::error(
                    400,
                    "INVALID_PARAMS",
                    "expected JSON body {\"id\": \"...\", \"approved\": true|false, \"decided_by\": \"human_operator\"}",
                );
            };
            let Some(id) = payload
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Response::error(400, "INVALID_PARAMS", "`id` string is required");
            };
            let Some(approved) = payload.get("approved").and_then(Value::as_bool) else {
                return Response::error(400, "INVALID_PARAMS", "`approved` boolean is required");
            };
            let decided_by = payload
                .get("decided_by")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("human_operator");
            let passkey_assertion: Option<PasskeyAssertion> = match payload.get("passkey_assertion")
            {
                Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
                    Ok(a) => Some(a),
                    Err(err) => {
                        return Response::error(
                            400,
                            "INVALID_PARAMS",
                            &format!("invalid `passkey_assertion`: {err}"),
                        );
                    }
                },
                _ => None,
            };
            let explicit_package = payload
                .get("package")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let explicit_epoch = payload.get("control_epoch").and_then(Value::as_u64);
            let decision = if approved {
                ApprovalDecisionKind::AllowOnce
            } else {
                ApprovalDecisionKind::Deny
            };
            match shared.approval_broker.decide_as_operator(
                id,
                decision,
                decided_by,
                passkey_assertion.as_ref(),
            ) {
                Ok(card) => {
                    let mut body = json!({
                        "ok": true,
                        "outcome": "done",
                        "card": card,
                    });
                    if decision == ApprovalDecisionKind::AllowOnce {
                        let (resolved_pkg, status_epoch) = if explicit_package.is_some()
                            && explicit_epoch.is_some()
                        {
                            (explicit_package, explicit_epoch.unwrap_or(0))
                        } else if let Ok(st) = shared.client.status(None, None).await {
                            let fg = st
                                .get("foreground_package")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            let ep = shared.client.current_control_epoch().unwrap_or(0);
                            (explicit_package.or(fg), explicit_epoch.unwrap_or(ep))
                        } else {
                            (explicit_package, explicit_epoch.unwrap_or(0))
                        };
                        if let Some(pkg) = resolved_pkg {
                            if let Ok(receipt) = shared.approval_broker.issue_receipt_for_card(
                                id,
                                &pkg,
                                status_epoch,
                            ) {
                                if let Ok(val) = serde_json::to_value(receipt) {
                                    body["receipt"] = val;
                                }
                            }
                        }
                    }
                    Response::json(200, body)
                }
                Err(err) => {
                    let code = err.code();
                    if code == "AGENT_SELF_APPROVAL_BLOCKED" || code == "OPERATOR_ONLY" {
                        Response::error(403, "OPERATOR_ONLY", &err.to_string())
                    } else if code == "APPROVAL_NOT_FOUND" {
                        Response::error(404, code, &err.to_string())
                    } else {
                        Response::error(400, code, &err.to_string())
                    }
                }
            }
        }
        (
            "/api/takeover"
            | "/api/say"
            | "/api/estop"
            | "/api/approvals"
            | "/api/approvals/decide"
            | "/api/frame"
            | "/api/status"
            | "/"
            | "/index.html",
            _,
        ) => Response::error(405, "METHOD_NOT_ALLOWED", "method not allowed"),
        _ => Response::error(404, "NOT_FOUND", "not found"),
    }
}

// ---------------------------------------------------------------------------------------------
// Frame capture behind the curtain
// ---------------------------------------------------------------------------------------------

enum FrameOutcome {
    Frame { bytes: Vec<u8>, mime: &'static str },
    Curtain(PrivacyCurtainState),
    Error(String),
}

/// Fetch device status and evaluate the curtain (also honoring the client's own policy prefixes,
/// `flag_secure`, `visible_packages`, local pause, and E-STOP).
async fn gate_status(shared: &Shared) -> (PrivacyCurtainState, Value) {
    match shared.client.status(None, None).await {
        Ok(status) => {
            let mut curtain = evaluate_privacy_curtain(&status, &shared.cfg.blocked_prefixes);
            if !curtain.active {
                let policy = shared.client.policy();
                if policy.is_paused() {
                    curtain.active = true;
                    curtain.paused = true;
                    curtain.reason = Some("paused".to_string());
                } else if shared
                    .client
                    .estop_status()
                    .ok()
                    .and_then(|v| v.get("active").and_then(Value::as_bool))
                    .unwrap_or(false)
                {
                    curtain.active = true;
                    curtain.reason = Some("estop_active".to_string());
                } else if json_bool(&status, "flag_secure") || json_bool(&status, "capture_blocked")
                {
                    curtain.active = true;
                    curtain.flag_secure = true;
                    curtain.reason = Some("flag_secure".to_string());
                } else if curtain
                    .foreground_package
                    .as_deref()
                    .is_some_and(|p| policy.is_sensitive_package(p))
                {
                    curtain.active = true;
                    curtain.reason = Some("sensitive_app".to_string());
                } else if status
                    .get("visible_packages")
                    .and_then(Value::as_array)
                    .is_some_and(|pkgs| {
                        pkgs.iter()
                            .filter_map(Value::as_str)
                            .any(|p| policy.is_sensitive_package(p))
                    })
                {
                    curtain.active = true;
                    curtain.reason = Some("sensitive_app_visible".to_string());
                }
            }
            (curtain, status)
        }
        Err(_) => (
            PrivacyCurtainState::engaged("status_unavailable"),
            Value::Null,
        ),
    }
}

async fn capture_gated_frame(shared: &Shared) -> FrameOutcome {
    let _guard = shared.capture_lock.lock().await;

    let (before, _) = gate_status(shared).await;
    if before.active {
        return FrameOutcome::Curtain(before);
    }

    let client = &shared.client;
    let cap = match client
        .backend()
        .capture_screen(
            client.configured_serial(),
            true,
            None,
            Some(Duration::from_secs(8)),
        )
        .await
    {
        Ok(c) => c,
        Err(e) => return FrameOutcome::Error(format!("capture failed: {e}")),
    };
    if cap.flag_secure || cap.capture_blocked || cap.png_bytes.is_empty() {
        let mut c = PrivacyCurtainState::engaged("flag_secure");
        c.flag_secure = true;
        c.foreground_package = cap.foreground_package;
        return FrameOutcome::Curtain(c);
    }
    if cap
        .foreground_package
        .as_deref()
        .is_some_and(|p| package_is_sensitive(p, &shared.cfg.blocked_prefixes))
    {
        let mut c = PrivacyCurtainState::engaged("sensitive_app");
        c.foreground_package = cap.foreground_package;
        return FrameOutcome::Curtain(c);
    }

    // Re-check after the capture: a screen that turned sensitive mid-capture is discarded.
    let (after, _) = gate_status(shared).await;
    if after.active {
        return FrameOutcome::Curtain(after);
    }

    let png = cap.png_bytes;
    let max_dim = shared.cfg.max_dim;
    let quality = shared.cfg.jpeg_quality;
    let encoded = tokio::task::spawn_blocking(move || {
        agent_android_vision::encode_inline_image_sized(
            &png,
            Some("jpeg"),
            Some(max_dim),
            Some(quality),
        )
    })
    .await;
    match encoded {
        Ok(Ok((block, _, _))) => match B64.decode(block.data.as_bytes()) {
            Ok(bytes) => FrameOutcome::Frame {
                bytes,
                mime: "image/jpeg",
            },
            Err(_) => FrameOutcome::Error("frame encoding failed".into()),
        },
        _ => FrameOutcome::Error("frame encoding failed".into()),
    }
}

// ---------------------------------------------------------------------------------------------
// WebSocket session
// ---------------------------------------------------------------------------------------------

async fn handle_ws_upgrade(mut stream: TcpStream, req: Request, shared: Arc<Shared>, video: bool) {
    let upgrade_ok = req.method == "GET"
        && req
            .header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && req.header("connection").is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        && req.header("sec-websocket-version") == Some("13");
    let key = req.header("sec-websocket-key").map(str::trim);
    let key_ok = key.is_some_and(|k| {
        B64.decode(k.as_bytes())
            .map(|raw| raw.len() == 16)
            .unwrap_or(false)
    });
    if !upgrade_ok || !key_ok {
        let mut r = Response::error(426, "UPGRADE_REQUIRED", "valid WebSocket upgrade required");
        r.extra.push(("Sec-WebSocket-Version", "13".to_string()));
        let _ = stream.write_all(&r.to_bytes()).await;
        return;
    }
    let bridge = if video {
        match shared.video_bridge.clone() {
            Some(b) => Some(b),
            None => {
                // No encoded source: tell the viewer to use the JPEG snapshot transport.
                let _ = stream
                    .write_all(
                        &Response::error(
                            503,
                            "VIDEO_UNAVAILABLE",
                            "no encoded video bridge attached; use the /ws JPEG snapshot stream",
                        )
                        .to_bytes(),
                    )
                    .await;
                return;
            }
        }
    } else {
        None
    };
    let Ok(slot) = shared.ws_slots.try_acquire() else {
        let _ = stream
            .write_all(&Response::error(503, "BUSY", "too many mirror viewers").to_bytes())
            .await;
        return;
    };
    let accept = ws_accept_key(key.unwrap_or_default());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nCache-Control: no-store\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    match bridge {
        Some(b) => video_session(stream, &shared, b).await,
        None => ws_session(stream, &shared).await,
    }
    drop(slot);
}

enum WsEvent {
    Pong(Vec<u8>),
    Text(String),
    Closed(Option<u16>),
}

async fn ws_reader(
    mut rd: tokio::io::ReadHalf<TcpStream>,
    bp: Arc<Mutex<MirrorBackpressure>>,
    tx: mpsc::Sender<WsEvent>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        loop {
            match decode_ws_frame(&buf, MAX_CLIENT_WS_PAYLOAD, true) {
                Ok(Some((frame, used))) => {
                    buf.drain(..used);
                    match frame.opcode {
                        WS_OP_TEXT => {
                            let text = String::from_utf8_lossy(&frame.payload).into_owned();
                            if text.trim() == "ack" {
                                if let Ok(mut g) = bp.lock() {
                                    g.ack();
                                }
                            } else if tx.send(WsEvent::Text(text)).await.is_err() {
                                return;
                            }
                        }
                        WS_OP_PING => {
                            if tx.send(WsEvent::Pong(frame.payload)).await.is_err() {
                                return;
                            }
                        }
                        WS_OP_CLOSE => {
                            let _ = tx.send(WsEvent::Closed(None)).await;
                            return;
                        }
                        WS_OP_PONG => {}
                        // Binary / fragmented messages are not part of the protocol.
                        _ => {
                            let _ = tx.send(WsEvent::Closed(Some(1003))).await;
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(WsError::TooLarge) => {
                    let _ = tx.send(WsEvent::Closed(Some(1009))).await;
                    return;
                }
                Err(WsError::Protocol) => {
                    let _ = tx.send(WsEvent::Closed(Some(1002))).await;
                    return;
                }
            }
        }
        match rd.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                let _ = tx.send(WsEvent::Closed(None)).await;
                return;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

async fn ws_send(wr: &mut tokio::io::WriteHalf<TcpStream>, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(10), wr.write_all(bytes)).await,
        Ok(Ok(()))
    )
}

async fn ws_send_json(wr: &mut tokio::io::WriteHalf<TcpStream>, value: &Value) -> bool {
    ws_send(
        wr,
        &encode_ws_frame(WS_OP_TEXT, value.to_string().as_bytes()),
    )
    .await
}

async fn handle_ws_text_message(shared: &Shared, raw: &str) -> Value {
    if raw.to_ascii_lowercase().contains("resume") {
        return json!({
            "type": "error",
            "error": "OPERATOR_ONLY",
            "message": "resume is operator-only: run `agent-android resume` in a local terminal"
        });
    }
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return json!({
            "type": "error",
            "error": "UNSUPPORTED",
            "message": "unsupported message"
        });
    };
    if val.get("type").and_then(Value::as_str) != Some("input_fast") {
        return json!({
            "type": "error",
            "error": "UNSUPPORTED",
            "message": "unsupported message"
        });
    }
    if !shared.client.policy().allow_control {
        return json!({
            "type": "error",
            "error": "CONTROL_DISABLED",
            "message": "mirror pointer input requires --allow-control"
        });
    }
    let kind = val
        .get("kind")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .min(255) as u8;
    // Lifting a finger is always let through; the curtain would leave the screen pressed.
    let lifts = kind == INPUT_FAST_KIND_RELEASE_ALL
        || matches!(
            val.get("action").and_then(Value::as_u64),
            Some(a) if a == u64::from(INPUT_FAST_ACTION_UP) || a == u64::from(INPUT_FAST_ACTION_CANCEL)
        );
    if !lifts {
        let (curtain, _) = gate_status(shared).await;
        if curtain.active {
            return json!({
                "type": "error",
                "error": "PRIVACY_CURTAIN_ACTIVE",
                "message": "mirror pointer input refused while privacy curtain is active",
                "reason": curtain.reason,
            });
        }
    }
    let release_all = kind == INPUT_FAST_KIND_RELEASE_ALL;
    let action = val.get("action").and_then(Value::as_u64);
    let Some(action_u64) = action.or(release_all.then_some(u64::from(INPUT_FAST_ACTION_CANCEL)))
    else {
        return json!({
            "type": "error",
            "error": "INVALID_PARAMS",
            "message": "input_fast requires integer `action` in 0..=3"
        });
    };
    if action_u64 > 3 {
        return json!({
            "type": "error",
            "error": "INVALID_PARAMS",
            "message": "input_fast `action` must be in 0..=3"
        });
    }
    let Some(x) = val
        .get("x")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .or(release_all.then_some(0.0))
    else {
        return json!({
            "type": "error",
            "error": "INVALID_PARAMS",
            "message": "input_fast requires finite `x` and `y`"
        });
    };
    let Some(y) = val
        .get("y")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .or(release_all.then_some(0.0))
    else {
        return json!({
            "type": "error",
            "error": "INVALID_PARAMS",
            "message": "input_fast requires finite `x` and `y`"
        });
    };
    let display_id = val.get("display_id").and_then(Value::as_i64).unwrap_or(0) as i32;
    let pointer_id = val.get("pointer_id").and_then(Value::as_i64).unwrap_or(0) as i32;
    let pressure = val
        .get("pressure")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .unwrap_or(1.0) as f32;
    let meta = val.get("meta").and_then(Value::as_i64).unwrap_or(0) as i32;
    let flags = val.get("flags").and_then(Value::as_u64).unwrap_or(0) as u32;
    let ev = InputFastEvent {
        kind,
        display_id,
        pointer_id,
        action: action_u64 as u8,
        x: x as f32,
        y: y as f32,
        pressure,
        meta,
        flags,
    };
    let session_key = val
        .get("session_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let control_epoch = val.get("control_epoch").and_then(Value::as_u64);
    let confirm_risky = val
        .get("confirm_risky")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match shared
        .client
        .send_input_fast(&[ev], None, session_key, control_epoch, confirm_risky)
        .await
    {
        Ok(res) => json!({
            "type": "input_ack",
            "ok": true,
            "action": action_u64,
            "transport": res.get("transport").cloned().unwrap_or(Value::Null),
        }),
        Err(err) => json!({
            "type": "error",
            "error": err.code(),
            "message": err.to_string(),
        }),
    }
}

async fn ws_session(stream: TcpStream, shared: &Arc<Shared>) {
    let (rd, mut wr) = tokio::io::split(stream);
    let bp = Arc::new(Mutex::new(MirrorBackpressure::new()));
    let (tx, mut rx) = mpsc::channel::<WsEvent>(WS_EVENT_CHANNEL_CAPACITY);
    let reader = tokio::spawn(ws_reader(rd, bp.clone(), tx));
    let mut shutdown = shared.shutdown.clone();
    let _viewer = JpegViewerGuard::new(shared);

    let fps = if shared.cfg.fps.is_finite() {
        shared.cfg.fps.clamp(0.2, 10.0)
    } else {
        2.0
    };
    let mut ticker = tokio::time::interval(Duration::from_secs_f64(1.0 / fps));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let hello = json!({
        "type": "hello",
        "fps": fps,
        "read_only": !shared.client.policy().allow_control,
        "max_in_flight_frames": MAX_IN_FLIGHT_FRAMES,
    });
    let mut alive = ws_send_json(&mut wr, &hello).await;

    let mut last_curtain: Option<PrivacyCurtainState> = None;
    let mut last_curtain_sent = Instant::now();
    while alive {
        tokio::select! {
            _ = shutdown.changed() => {
                let _ = ws_send(&mut wr, &close_frame(1001)).await;
                break;
            }
            ev = rx.recv() => match ev {
                Some(WsEvent::Pong(p)) => {
                    alive = ws_send(&mut wr, &encode_ws_frame(WS_OP_PONG, &p)).await;
                }
                Some(WsEvent::Text(t)) => {
                    let msg = handle_ws_text_message(shared, &t).await;
                    alive = ws_send_json(&mut wr, &msg).await;
                }
                Some(WsEvent::Closed(code)) => {
                    let _ = ws_send(&mut wr, &close_frame(code.unwrap_or(1000))).await;
                    break;
                }
                None => break,
            },
            _ = ticker.tick() => {
                let has_room = bp
                    .lock()
                    .map(|mut g| {
                        let ok = g.has_capacity();
                        if !ok {
                            g.record_drop();
                        }
                        ok
                    })
                    .unwrap_or(false);
                if !has_room {
                    continue;
                }
                match capture_gated_frame(shared).await {
                    FrameOutcome::Frame { bytes, .. } => {
                        last_curtain = None;
                        let reserved = bp
                            .lock()
                            .map(|mut g| g.try_reserve(bytes.len()))
                            .unwrap_or(false);
                        if reserved {
                            alive = ws_send(&mut wr, &encode_ws_frame(WS_OP_BINARY, &bytes)).await;
                            if alive {
                                shared.viewers.jpeg_fps.record();
                            }
                        }
                    }
                    FrameOutcome::Curtain(c) => {
                        let changed = last_curtain.as_ref() != Some(&c);
                        if changed || last_curtain_sent.elapsed() >= Duration::from_secs(2) {
                            alive = ws_send_json(&mut wr, &c.to_frame_json()).await;
                            last_curtain_sent = Instant::now();
                        }
                        last_curtain = Some(c);
                    }
                    FrameOutcome::Error(msg) => {
                        let m = json!({"type":"error","error":"CAPTURE_FAILED","message":msg});
                        alive = ws_send_json(&mut wr, &m).await;
                    }
                }
            }
        }
    }
    reader.abort();
}

// ---------------------------------------------------------------------------------------------
// Binary video stream (`/ws/video`): envelope + bridge hook for 60 fps+ WebCodecs playback
// ---------------------------------------------------------------------------------------------

/// Envelope magic (`"AAVF"`, big-endian `0x41415646`).
pub const VIDEO_MAGIC: [u8; 4] = *b"AAVF";
/// Fixed envelope header: magic(4) codec(1) flags(1) reserved(2) pts_us(8) payload_len(4).
pub const VIDEO_ENVELOPE_HEADER_LEN: usize = 20;
/// Largest accepted encoded payload per packet (4 MiB).
pub const MAX_VIDEO_PAYLOAD: usize = 4 * 1024 * 1024;
/// Packet carries codec configuration (H.264/H.265 Annex-B SPS/PPS/VPS, AV1 sequence header).
pub const VIDEO_FLAG_CONFIG: u8 = 0b001;
/// Packet is a self-contained key (IDR) frame.
pub const VIDEO_FLAG_KEYFRAME: u8 = 0b010;
/// Packet is a delta (P/B) frame.
#[allow(dead_code)]
pub const VIDEO_FLAG_DELTA: u8 = 0b100;
/// How often a video session re-checks the privacy curtain.
const VIDEO_GATE_INTERVAL: Duration = Duration::from_millis(100);
/// Packets are dropped if the curtain verdict is older than this (fail closed).
const VIDEO_GATE_MAX_AGE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum VideoCodec {
    Jpeg = 0,
    H264 = 1,
    H265 = 2,
    Av1 = 3,
}

impl VideoCodec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::H264 => "h264",
            Self::H265 => "h265",
            Self::Av1 => "av1",
        }
    }

    #[allow(dead_code)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Jpeg),
            1 => Some(Self::H264),
            2 => Some(Self::H265),
            3 => Some(Self::Av1),
            _ => None,
        }
    }

    /// Conservative WebCodecs codec string used until the config packet refines it.
    pub const fn default_codec_string(self) -> Option<&'static str> {
        match self {
            Self::Jpeg => None,
            Self::H264 => Some("avc1.42E01E"),
            Self::H265 => Some("hvc1.1.6.L93.B0"),
            Self::Av1 => Some("av01.0.04M.08"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum VideoEnvelopeError {
    TooShort,
    BadMagic,
    BadCodec(u8),
    /// Exactly one of config / keyframe / delta must be set.
    BadFlags(u8),
    LengthMismatch,
    TooLarge,
}

/// One encoded unit travelling through the bridge and over `/ws/video`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoPacket {
    pub codec: VideoCodec,
    pub flags: u8,
    pub pts_us: u64,
    pub payload: Vec<u8>,
}

impl VideoPacket {
    #[allow(dead_code)]
    pub fn config(codec: VideoCodec, pts_us: u64, payload: Vec<u8>) -> Self {
        Self {
            codec,
            flags: VIDEO_FLAG_CONFIG,
            pts_us,
            payload,
        }
    }

    #[allow(dead_code)]
    pub fn keyframe(codec: VideoCodec, pts_us: u64, payload: Vec<u8>) -> Self {
        Self {
            codec,
            flags: VIDEO_FLAG_KEYFRAME,
            pts_us,
            payload,
        }
    }

    #[allow(dead_code)]
    pub fn delta(codec: VideoCodec, pts_us: u64, payload: Vec<u8>) -> Self {
        Self {
            codec,
            flags: VIDEO_FLAG_DELTA,
            pts_us,
            payload,
        }
    }

    pub const fn is_config(&self) -> bool {
        self.flags & VIDEO_FLAG_CONFIG != 0
    }

    pub const fn is_keyframe(&self) -> bool {
        self.flags & VIDEO_FLAG_KEYFRAME != 0
    }

    #[allow(dead_code)]
    fn flags_valid(flags: u8) -> bool {
        flags & !(VIDEO_FLAG_CONFIG | VIDEO_FLAG_KEYFRAME | VIDEO_FLAG_DELTA) == 0
            && flags.count_ones() == 1
    }

    /// Serialize to the binary envelope (big-endian integers).
    pub fn encode_envelope(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VIDEO_ENVELOPE_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&VIDEO_MAGIC);
        out.push(self.codec as u8);
        out.push(self.flags);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.pts_us.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    #[allow(dead_code)]
    pub fn decode_envelope(buf: &[u8]) -> Result<Self, VideoEnvelopeError> {
        if buf.len() < VIDEO_ENVELOPE_HEADER_LEN {
            return Err(VideoEnvelopeError::TooShort);
        }
        if buf[..4] != VIDEO_MAGIC {
            return Err(VideoEnvelopeError::BadMagic);
        }
        let codec = VideoCodec::from_u8(buf[4]).ok_or(VideoEnvelopeError::BadCodec(buf[4]))?;
        let flags = buf[5];
        if !Self::flags_valid(flags) {
            return Err(VideoEnvelopeError::BadFlags(flags));
        }
        // Header length is checked above, so the fixed-width reads cannot fail; use
        // `get(..)` + an explicit error instead of a silent zero fallback.
        let pts_bytes: [u8; 8] = buf
            .get(8..16)
            .and_then(|s| <&[u8] as TryInto<[u8; 8]>>::try_into(s).ok())
            .ok_or(VideoEnvelopeError::TooShort)?;
        let pts_us = u64::from_be_bytes(pts_bytes);
        let len_bytes: [u8; 4] = buf
            .get(16..20)
            .and_then(|s| <&[u8] as TryInto<[u8; 4]>>::try_into(s).ok())
            .ok_or(VideoEnvelopeError::TooShort)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > MAX_VIDEO_PAYLOAD {
            return Err(VideoEnvelopeError::TooLarge);
        }
        // `len` is a `u32` widened to `usize`; on 64-bit this cannot overflow, but spell
        // the length invariant as a subtraction so no addition depends on the target width.
        if buf.len() - VIDEO_ENVELOPE_HEADER_LEN != len {
            return Err(VideoEnvelopeError::LengthMismatch);
        }
        Ok(Self {
            codec,
            flags,
            pts_us,
            payload: buf[VIDEO_ENVELOPE_HEADER_LEN..].to_vec(),
        })
    }
}

/// What a new `/ws/video` viewer receives from a bridge.
pub struct VideoSubscription {
    /// Latest codec configuration, if one was already published.
    pub config: Option<Arc<VideoPacket>>,
    pub rx: broadcast::Receiver<Arc<VideoPacket>>,
}

/// Plug-in point for an encoded video source (Axis 1's `MpaPipeHub` /
/// `ScrcpyStreamClient::subscribe_nalus()` adapt to this by publishing into a
/// [`ChannelVideoBridge`] or implementing the trait directly).
///
/// All hooks must be non-blocking. The mirror enforces the privacy curtain on top of the
/// bridge: packets are only forwarded while the curtain is verifiably clear, and a viewer
/// always resumes on a key frame.
pub trait VideoStreamBridge: std::fmt::Debug + Send + Sync + 'static {
    fn codec(&self) -> VideoCodec;
    /// Optional exact WebCodecs codec string (e.g. `avc1.640028`); otherwise derived in the browser.
    fn codec_string(&self) -> Option<String> {
        None
    }
    fn subscribe(&self) -> VideoSubscription;
    /// Demand-driven hook: `true` on the 0 -> 1 viewer transition, `false` on 1 -> 0, so the
    /// encoder / scrcpy / MPA pipe only runs while someone watches.
    fn set_demand(&self, _active: bool) {}
    /// Ask the encoder for an immediate IDR (new viewer, lag recovery, curtain cleared).
    fn request_keyframe(&self) {}
}

/// Broadcast-channel backed [`VideoStreamBridge`]: producers call [`Self::publish`], the
/// mirror and any observers read [`Self::demand_watch`] / [`Self::keyframe_request_watch`].
#[derive(Debug)]
#[allow(dead_code)]
pub struct ChannelVideoBridge {
    codec: VideoCodec,
    codec_string: Mutex<Option<String>>,
    tx: broadcast::Sender<Arc<VideoPacket>>,
    config: Mutex<Option<Arc<VideoPacket>>>,
    demand: watch::Sender<bool>,
    keyframe_requests: watch::Sender<u64>,
}

#[allow(dead_code)]
impl ChannelVideoBridge {
    pub fn new(codec: VideoCodec, capacity: usize) -> Arc<Self> {
        let (tx, _) = broadcast::channel(capacity.clamp(4, 1024));
        Arc::new(Self {
            codec,
            codec_string: Mutex::new(None),
            tx,
            config: Mutex::new(None),
            demand: watch::channel(false).0,
            keyframe_requests: watch::channel(0).0,
        })
    }

    pub fn set_codec_string(&self, s: impl Into<String>) {
        if let Ok(mut g) = self.codec_string.lock() {
            *g = Some(s.into());
        }
    }

    /// Publish one encoded packet. Oversized or wrong-codec packets are rejected.
    pub fn publish(&self, packet: VideoPacket) -> bool {
        if packet.codec != self.codec
            || packet.payload.len() > MAX_VIDEO_PAYLOAD
            || !VideoPacket::flags_valid(packet.flags)
        {
            return false;
        }
        let packet = Arc::new(packet);
        if packet.is_config() {
            if let Ok(mut g) = self.config.lock() {
                *g = Some(packet.clone());
            }
        }
        let _ = self.tx.send(packet);
        true
    }

    /// `true` while at least one viewer is connected.
    pub fn demand_watch(&self) -> watch::Receiver<bool> {
        self.demand.subscribe()
    }

    /// Monotonic counter bumped on every `request_keyframe`.
    pub fn keyframe_request_watch(&self) -> watch::Receiver<u64> {
        self.keyframe_requests.subscribe()
    }
}

impl VideoStreamBridge for ChannelVideoBridge {
    fn codec(&self) -> VideoCodec {
        self.codec
    }

    fn codec_string(&self) -> Option<String> {
        self.codec_string.lock().ok().and_then(|g| g.clone())
    }

    fn subscribe(&self) -> VideoSubscription {
        let config = self.config.lock().ok().and_then(|g| g.clone());
        VideoSubscription {
            config,
            rx: self.tx.subscribe(),
        }
    }

    fn set_demand(&self, active: bool) {
        self.demand.send_replace(active);
    }

    fn request_keyframe(&self) {
        self.keyframe_requests.send_modify(|n| *n += 1);
    }
}

/// Bridges an Axis 1 VOXL-MPA [`agent_android_protocol::mpa_pipe::MpaChannel`] directly into the
/// Live Mirror's `/ws/video` [`VideoStreamBridge`] with demand-driven `subscribe`/`unsubscribe`
/// and IDR keyframe forwarding.
#[derive(Debug)]
#[allow(dead_code)]
pub struct MpaVideoBridge {
    channel: Arc<agent_android_protocol::mpa_pipe::MpaChannel>,
    inner: Arc<ChannelVideoBridge>,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[allow(dead_code)]
impl MpaVideoBridge {
    /// Wrap `channel` for the given `codec` (zero-copy fan-out from MPA into `/ws/video`).
    pub fn new(
        channel: Arc<agent_android_protocol::mpa_pipe::MpaChannel>,
        codec: VideoCodec,
    ) -> Arc<Self> {
        Arc::new(Self {
            channel,
            inner: ChannelVideoBridge::new(codec, 64),
            pump: Mutex::new(None),
        })
    }

    pub fn set_codec_string(&self, s: impl Into<String>) {
        self.inner.set_codec_string(s);
    }

    fn unit_to_packet(
        codec: VideoCodec,
        unit: &agent_android_protocol::mpa_pipe::EncodedVideoUnit,
    ) -> Option<VideoPacket> {
        let mapped = match unit.codec {
            agent_android_protocol::mpa_pipe::MpaCodec::H264 => VideoCodec::H264,
            agent_android_protocol::mpa_pipe::MpaCodec::H265 => VideoCodec::H265,
            agent_android_protocol::mpa_pipe::MpaCodec::Av1 => VideoCodec::Av1,
            _ => return None,
        };
        if mapped != codec {
            return None;
        }
        let payload = unit.data.to_vec();
        if unit.is_config {
            Some(VideoPacket::config(mapped, unit.pts_us, payload))
        } else if unit.is_keyframe {
            Some(VideoPacket::keyframe(mapped, unit.pts_us, payload))
        } else {
            Some(VideoPacket::delta(mapped, unit.pts_us, payload))
        }
    }
}

impl VideoStreamBridge for MpaVideoBridge {
    fn codec(&self) -> VideoCodec {
        self.inner.codec()
    }

    fn codec_string(&self) -> Option<String> {
        self.inner.codec_string()
    }

    fn subscribe(&self) -> VideoSubscription {
        self.inner.subscribe()
    }

    fn set_demand(&self, active: bool) {
        self.inner.set_demand(active);
        let Ok(mut guard) = self.pump.lock() else {
            return;
        };
        if active {
            if guard.is_none() {
                let sub = self.channel.subscribe();
                let inner = self.inner.clone();
                let codec = self.inner.codec();
                *guard = Some(tokio::spawn(async move {
                    while let Some(unit) = sub.recv().await {
                        if let Some(pkt) = MpaVideoBridge::unit_to_packet(codec, &unit) {
                            let _ = inner.publish(pkt);
                        }
                    }
                }));
            }
        } else if let Some(handle) = guard.take() {
            handle.abort();
        }
    }

    fn request_keyframe(&self) {
        self.inner.request_keyframe();
        self.channel.request_idr();
    }
}

impl Drop for MpaVideoBridge {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pump.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

/// Rolling delivered-frames-per-second meter (non-config packets / JPEG frames).
#[derive(Debug, Default)]
struct FpsMeter {
    stamps: Mutex<VecDeque<Instant>>,
}

impl FpsMeter {
    const WINDOW: Duration = Duration::from_secs(2);

    fn record(&self) {
        if let Ok(mut g) = self.stamps.lock() {
            let now = Instant::now();
            g.push_back(now);
            while g
                .front()
                .is_some_and(|t| now.duration_since(*t) > Self::WINDOW)
                || g.len() > 1024
            {
                g.pop_front();
            }
        }
    }

    fn fps(&self) -> f64 {
        let Ok(mut g) = self.stamps.lock() else {
            return 0.0;
        };
        let now = Instant::now();
        while g
            .front()
            .is_some_and(|t| now.duration_since(*t) > Self::WINDOW)
        {
            g.pop_front();
        }
        let n = g.len();
        if n < 2 {
            return 0.0;
        }
        // `n >= 2` above guarantees both ends exist; stay total regardless.
        let (Some(front), Some(back)) = (g.front(), g.back()) else {
            return 0.0;
        };
        let span = back.duration_since(*front).as_secs_f64();
        if span <= 0.0 {
            0.0
        } else {
            ((n - 1) as f64 / span * 10.0).round() / 10.0
        }
    }
}

/// Live-viewer bookkeeping: `0 -> 1` activates the bridge, `1 -> 0` idles it.
#[derive(Debug, Default)]
struct ViewerCounters {
    video: Mutex<usize>,
    jpeg: Mutex<usize>,
    video_fps: FpsMeter,
    jpeg_fps: FpsMeter,
}

struct VideoViewerGuard {
    shared: Arc<Shared>,
}

impl VideoViewerGuard {
    fn new(shared: &Arc<Shared>) -> Self {
        if let Ok(mut n) = shared.viewers.video.lock() {
            *n += 1;
            if *n == 1 {
                if let Some(b) = &shared.video_bridge {
                    b.set_demand(true);
                }
            }
        }
        Self {
            shared: shared.clone(),
        }
    }
}

impl Drop for VideoViewerGuard {
    fn drop(&mut self) {
        if let Ok(mut n) = self.shared.viewers.video.lock() {
            *n = n.saturating_sub(1);
            if *n == 0 {
                if let Some(b) = &self.shared.video_bridge {
                    b.set_demand(false);
                }
            }
        }
    }
}

struct JpegViewerGuard {
    shared: Arc<Shared>,
}

impl JpegViewerGuard {
    fn new(shared: &Arc<Shared>) -> Self {
        if let Ok(mut n) = shared.viewers.jpeg.lock() {
            *n += 1;
        }
        Self {
            shared: shared.clone(),
        }
    }
}

impl Drop for JpegViewerGuard {
    fn drop(&mut self) {
        if let Ok(mut n) = self.shared.viewers.jpeg.lock() {
            *n = n.saturating_sub(1);
        }
    }
}

/// Transport / codec / viewer stats exposed on `/api/status`.
fn video_status_json(shared: &Shared) -> Value {
    let video_subs = shared.viewers.video.lock().map(|g| *g).unwrap_or(0);
    let jpeg_subs = shared.viewers.jpeg.lock().map(|g| *g).unwrap_or(0);
    let (codec, mode, fps) = match &shared.video_bridge {
        Some(b) => (
            b.codec().as_str(),
            "webcodecs_nal",
            shared.viewers.video_fps.fps(),
        ),
        None => ("jpeg", "jpeg_snapshot", shared.viewers.jpeg_fps.fps()),
    };
    json!({
        "video_codec": codec,
        "video_codec_string": shared.video_bridge.as_ref().and_then(|b| b.codec_string()),
        "video_fps": fps,
        "video_subscribers": video_subs,
        "jpeg_subscribers": jpeg_subs,
        "transport_mode": mode,
    })
}

async fn handle_video_text_message(bridge: &dyn VideoStreamBridge, raw: &str) -> Value {
    if raw.to_ascii_lowercase().contains("resume") {
        return json!({
            "type": "error",
            "error": "OPERATOR_ONLY",
            "message": "resume is operator-only: run `agent-android resume` in a local terminal"
        });
    }
    match serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
    {
        Some("request_keyframe") => {
            bridge.request_keyframe();
            json!({"type": "keyframe_requested", "ok": true})
        }
        _ => json!({"type": "error", "error": "UNSUPPORTED", "message": "unsupported message"}),
    }
}

/// `/ws/video` session: forwards bridge packets as binary envelopes, strictly behind the
/// privacy curtain (fail-closed until the first clear verdict; key-frame resync after any
/// curtain, lag, or drop).
async fn video_session(
    stream: TcpStream,
    shared: &Arc<Shared>,
    bridge: Arc<dyn VideoStreamBridge>,
) {
    let (rd, mut wr) = tokio::io::split(stream);
    let bp = Arc::new(Mutex::new(MirrorBackpressure::new()));
    let (tx, mut rx) = mpsc::channel::<WsEvent>(WS_EVENT_CHANNEL_CAPACITY);
    let reader = tokio::spawn(ws_reader(rd, bp, tx));
    let mut shutdown = shared.shutdown.clone();
    let _viewer = VideoViewerGuard::new(shared);

    let VideoSubscription {
        config,
        rx: mut pkt_rx,
    } = bridge.subscribe();
    let mut config = config;
    let (initial_curtain, _) = gate_status(shared).await;
    let mut curtain_active = initial_curtain.active;
    let mut gate_checked = Instant::now();
    let mut need_keyframe = true;
    let mut config_sent = false;
    let mut last_curtain: Option<PrivacyCurtainState> = if initial_curtain.active {
        Some(initial_curtain)
    } else {
        None
    };

    let hello = json!({
        "type": "hello",
        "transport": "webcodecs",
        "codec": bridge.codec().as_str(),
        "codec_string": bridge.codec_string().or_else(|| bridge.codec().default_codec_string().map(str::to_owned)),
        "read_only": !shared.client.policy().allow_control,
        "envelope": {"magic": "AAVF", "header_len": VIDEO_ENVELOPE_HEADER_LEN},
    });
    let mut alive = ws_send_json(&mut wr, &hello).await;
    if let Some(ref c) = last_curtain {
        alive = alive && ws_send_json(&mut wr, &c.to_frame_json()).await;
    } else {
        bridge.request_keyframe();
    }

    let mut gate_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + VIDEO_GATE_INTERVAL,
        VIDEO_GATE_INTERVAL,
    );
    gate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while alive {
        tokio::select! {
            _ = shutdown.changed() => {
                let _ = ws_send(&mut wr, &close_frame(1001)).await;
                break;
            }
            ev = rx.recv() => match ev {
                Some(WsEvent::Pong(p)) => {
                    alive = ws_send(&mut wr, &encode_ws_frame(WS_OP_PONG, &p)).await;
                }
                Some(WsEvent::Text(t)) => {
                    let msg = handle_video_text_message(bridge.as_ref(), &t).await;
                    alive = ws_send_json(&mut wr, &msg).await;
                }
                Some(WsEvent::Closed(code)) => {
                    let _ = ws_send(&mut wr, &close_frame(code.unwrap_or(1000))).await;
                    break;
                }
                None => break,
            },
            _ = gate_tick.tick() => {
                let (c, _) = gate_status(shared).await;
                gate_checked = Instant::now();
                if c.active {
                    if last_curtain.as_ref() != Some(&c) || !curtain_active {
                        alive = ws_send_json(&mut wr, &c.to_frame_json()).await;
                    }
                    need_keyframe = true;
                    config_sent = false;
                    last_curtain = Some(c);
                } else {
                    if curtain_active {
                        // Curtain just cleared: resync on a fresh key frame.
                        need_keyframe = true;
                        config_sent = false;
                        bridge.request_keyframe();
                    }
                    last_curtain = None;
                }
                curtain_active = last_curtain.is_some();
            }
            pkt = pkt_rx.recv() => match pkt {
                Ok(p) => {
                    if curtain_active
                        || shared.client.policy().is_paused()
                        || gate_checked.elapsed() > VIDEO_GATE_MAX_AGE
                    {
                        need_keyframe = true;
                        config_sent = false;
                        if p.is_config() { config = Some(p); }
                        continue;
                    }
                    if p.is_config() {
                        config = Some(p.clone());
                        config_sent = false;
                        if !need_keyframe {
                            alive = ws_send(&mut wr, &encode_ws_frame(WS_OP_BINARY, &p.encode_envelope())).await;
                            config_sent = true;
                        }
                        continue;
                    }
                    if need_keyframe {
                        if !p.is_keyframe() { continue; }
                        need_keyframe = false;
                    }
                    if !config_sent {
                        if let Some(cfg) = &config {
                            alive = alive && ws_send(&mut wr, &encode_ws_frame(WS_OP_BINARY, &cfg.encode_envelope())).await;
                        }
                        config_sent = true;
                    }
                    if alive {
                        alive = ws_send(&mut wr, &encode_ws_frame(WS_OP_BINARY, &p.encode_envelope())).await;
                        shared.viewers.video_fps.record();
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    need_keyframe = true;
                    bridge.request_keyframe();
                }
                Err(broadcast::error::RecvError::Closed) => {
                    let _ = ws_send(&mut wr, &close_frame(1001)).await;
                    break;
                }
            },
        }
    }
    reader.abort();
}

// ---------------------------------------------------------------------------------------------
// Viewer
// ---------------------------------------------------------------------------------------------

/// Self-contained dark-mode viewer (no external resources).
pub const VIEWER_HTML: &str = r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>agent-android live mirror</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0b0d10;color:#d7dce2;font:14px/1.4 system-ui,sans-serif;display:flex;flex-direction:column;height:100vh}
header{display:flex;align-items:center;flex-wrap:wrap;gap:10px;padding:8px 14px;background:#12161b;border-bottom:1px solid #222a33}
header h1{font-size:14px;margin:0;font-weight:600;flex:1;min-width:160px}
#pill{padding:2px 10px;border-radius:999px;background:#1d2630;font-size:12px}
#pill.live{background:#12351f;color:#7ee2a0}
#pill.curtain{background:#3a2a12;color:#ffc46b}
#pill.paused{background:#3a1218;color:#ff8a98}
#stream-badge{padding:2px 10px;border-radius:999px;background:#18202a;border:1px solid #2b3644;color:#cbd5e1;font-size:11px;font-variant-numeric:tabular-nums;white-space:nowrap}
#stream-badge.webcodecs{background:#122a3a;border-color:#1e4d6b;color:#7dd3fc}
#stream-badge.jpeg{background:#1d2430;border-color:#2e3847;color:#cbd5e1}
.steer{display:flex;align-items:center;gap:6px}
.steer input{background:#0b0d10;color:#e2e8f0;border:1px solid #2d3748;border-radius:6px;padding:6px 10px;font-size:12px;width:210px}
button{background:#c0392b;color:#fff;border:0;border-radius:6px;padding:7px 14px;font-weight:600;cursor:pointer}
button.secondary{background:#2563eb}
button.estop{background:#991b1b;border:1px solid #ef4444}
button:disabled{background:#3a3f45;color:#8a9199;border-color:transparent;cursor:default}
main{flex:1;position:relative;display:flex;align-items:center;justify-content:center;overflow:hidden}
#video-canvas{max-width:100%;max-height:100%;object-fit:contain;background:#000;display:none}
#screen{max-width:100%;max-height:100%;object-fit:contain;background:#000;display:none}
#curtain{position:absolute;inset:0;background:#0b0d10;display:none;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:24px}
#curtain .big{font-size:20px;font-weight:700;margin-bottom:8px}
#curtain .small{color:#8a9199;max-width:460px}
#approvals{position:absolute;top:12px;right:12px;width:320px;max-width:calc(100% - 24px);display:none;flex-direction:column;gap:8px;z-index:10}
.approval-card{background:#151b23;border:1px solid #303a46;border-radius:8px;padding:10px 12px;box-shadow:0 8px 24px rgba(0,0,0,.45)}
.approval-card .ap-title{font-weight:600;font-size:13px;margin-bottom:4px;color:#f3f4f6}
.approval-card .ap-meta{font-size:11px;color:#9ca3af;margin-bottom:8px;word-break:break-all}
.approval-card .ap-actions{display:flex;gap:8px}
.approval-card .ap-actions button{flex:1;padding:5px 10px;font-size:12px}
button.approve{background:#16a34a}
button.deny{background:#dc2626}
footer{padding:6px 14px;background:#12161b;border-top:1px solid #222a33;color:#8a9199;font-size:12px;display:flex;gap:16px}
#msg{flex:1}
</style></head>
<body>
<header>
<h1>agent-android live mirror</h1>
<span id="pill">connecting</span>
<span id="stream-badge" class="jpeg" title="Transport / Codec / FPS / Decode Latency">jpeg · JPEG · 0.0 fps · -- ms</span>
<form class="steer" id="steer-form">
<input id="steer-input" type="text" maxlength="512" placeholder="Steer agent (e.g. wait for OTP)..." aria-label="Steer Agent">
<button id="steer-send" class="secondary" type="submit">Steer Agent</button>
</form>
<button id="takeover" type="button">Take Over</button>
<button id="estop" class="estop" type="button">Emergency Stop</button>
</header>
<main>
<canvas id="video-canvas" aria-label="device screen video"></canvas>
<img id="screen" alt="device screen">
<div id="curtain"><div class="big">Privacy curtain engaged</div><div class="small" id="curtain-reason"></div></div>
<aside id="approvals" aria-label="Pending Approvals"></aside>
</main>
<footer><span id="msg">Read-only view. Taking over or Emergency Stop pauses AI control; only you can resume or clear from a local terminal (agent-android resume / estop --clear).</span><span id="stats"></span></footer>
<script>
(function(){
"use strict";
var AAVF_MAGIC=0x41415646,AAVF_HEADER_LEN=20,FLAG_CONFIG=1,FLAG_KEYFRAME=2,FLAG_DELTA=4;
var CODEC_LABELS={0:"JPEG",1:"H.264",2:"H.265",3:"AV1"};
var CODEC_NAME_LABELS={jpeg:"JPEG",h264:"H.264",h265:"H.265",av1:"AV1"};
var DEFAULT_CODEC_STRINGS={1:"avc1.42E01E",2:"hvc1.1.6.L93.B0",3:"av01.0.04M.08"};
var params=new URLSearchParams(location.search);
var token=params.get("token")||"";
try{history.replaceState(null,"",location.pathname);}catch(e){}
var pill=document.getElementById("pill"),badge=document.getElementById("stream-badge"),
canvas=document.getElementById("video-canvas"),ctx=canvas.getContext("2d"),
img=document.getElementById("screen"),
curtain=document.getElementById("curtain"),reason=document.getElementById("curtain-reason"),
msg=document.getElementById("msg"),stats=document.getElementById("stats"),btn=document.getElementById("takeover"),
estopBtn=document.getElementById("estop"),steerForm=document.getElementById("steer-form"),
steerInput=document.getElementById("steer-input"),approvalsEl=document.getElementById("approvals");
var frames=0,lastUrl=null,ws=null,videoWs=null,pollTimer=null,paused=false;
var transportMode="jpeg",activeCodecLabel="JPEG",lastLatencyMs=null,frameStamps=[];
var decoder=null,decoderConfigured=false,needKeyframe=true,lastConfigPayload=null,pendingKeyframe=null;
var jpegFallbackActive=false,decodeStarts=new Map();
function updateBadge(){
  var now=performance.now();
  while(frameStamps.length&&now-frameStamps[0]>2000){frameStamps.shift();}
  var fps=0;
  if(frameStamps.length>=2){
    var span=frameStamps[frameStamps.length-1]-frameStamps[0];
    if(span>0){fps=(frameStamps.length-1)*1000/span;}
  }
  var lat=lastLatencyMs===null?"-- ms":lastLatencyMs.toFixed(1)+" ms";
  badge.className=transportMode;
  badge.textContent=transportMode+" · "+activeCodecLabel+" · "+fps.toFixed(1)+" fps · "+lat;
}
function recordFrameMetric(latencyMs){
  var now=performance.now();
  frameStamps.push(now);
  while(frameStamps.length>240||(frameStamps.length&&now-frameStamps[0]>2000)){frameStamps.shift();}
  if(typeof latencyMs==="number"&&isFinite(latencyMs)&&latencyMs>=0){lastLatencyMs=latencyMs;}
  frames++;
  stats.textContent=frames+" frames";
  updateBadge();
}
function clearCanvas(){
  canvas.style.display="none";
  if(ctx&&canvas.width>0&&canvas.height>0){ctx.clearRect(0,0,canvas.width,canvas.height);}
}
function closeDecoder(){
  decoderConfigured=false;
  needKeyframe=true;
  pendingKeyframe=null;
  decodeStarts.clear();
  if(decoder){
    var d=decoder;decoder=null;
    try{if(d.state!=="closed"){d.close();}}catch(e){}
  }
}
function closeVideoWs(){
  if(videoWs){
    var v=videoWs;videoWs=null;
    v.onopen=null;v.onmessage=null;v.onerror=null;v.onclose=null;
    try{v.close();}catch(e){}
  }
}
function parseAavfEnvelope(buf){
  if(!buf||buf.byteLength<AAVF_HEADER_LEN){return null;}
  var dv=new DataView(buf);
  if(dv.getUint32(0,false)!==AAVF_MAGIC){return null;}
  var codec=dv.getUint8(4);
  var flags=dv.getUint8(5);
  var ptsUs=typeof dv.getBigUint64==="function"
    ?Number(dv.getBigUint64(8,false))
    :(dv.getUint32(8,false)*4294967296+dv.getUint32(12,false));
  var payloadLen=dv.getUint32(16,false);
  if(AAVF_HEADER_LEN+payloadLen!==buf.byteLength){return null;}
  return {
    magic:"AAVF",
    codec:codec,
    flags:flags,
    pts_us:ptsUs,
    payload_len:payloadLen,
    payload:new Uint8Array(buf,AAVF_HEADER_LEN,payloadLen)
  };
}
function hex2(b){return (b<16?"0":"")+b.toString(16).toUpperCase();}
function deriveAvcCodecString(bytes){
  if(!bytes||bytes.length<8){return null;}
  for(var i=0;i<bytes.length-6;i++){
    var start=0;
    if(bytes[i]===0&&bytes[i+1]===0&&bytes[i+2]===0&&bytes[i+3]===1){start=i+4;}
    else if(bytes[i]===0&&bytes[i+1]===0&&bytes[i+2]===1){start=i+3;}
    if(start>0&&start+3<bytes.length&&(bytes[start]&0x1F)===7){
      return "avc1."+hex2(bytes[start+1])+hex2(bytes[start+2])+hex2(bytes[start+3]);
    }
  }
  return null;
}
function concatBytes(a,b){
  var out=new Uint8Array(a.length+b.length);
  out.set(a,0);out.set(b,a.length);
  return out;
}
function decideApproval(id,approved){
  fetch("/api/approvals/decide",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({id:id,approved:approved,decided_by:"human_operator"})}).then(function(r){return r.json();}).then(function(o){
    if(o&&o.ok){msg.textContent="Approval "+(approved?"approved":"denied")+": "+id;refreshApprovals();}
    else{msg.textContent="Approval decision failed: "+((o&&o.message)||"unknown error");}
  }).catch(function(){msg.textContent="Approval decision request failed.";});
}
function renderApprovals(list){
  approvalsEl.textContent="";
  if(!list||!list.length){approvalsEl.style.display="none";return;}
  approvalsEl.style.display="flex";
  list.forEach(function(card){
    var box=document.createElement("div");box.className="approval-card";
    var t=document.createElement("div");t.className="ap-title";t.textContent=card.summary||"Pending approval";
    var m=document.createElement("div");m.className="ap-meta";m.textContent=(card.binding&&card.binding.tool?card.binding.tool+" · ":"")+(card.card_id||"");
    var act=document.createElement("div");act.className="ap-actions";
    var okB=document.createElement("button");okB.type="button";okB.className="approve";okB.textContent="Approve";
    okB.addEventListener("click",function(){okB.disabled=true;noB.disabled=true;decideApproval(card.card_id,true);});
    var noB=document.createElement("button");noB.type="button";noB.className="deny";noB.textContent="Deny";
    noB.addEventListener("click",function(){okB.disabled=true;noB.disabled=true;decideApproval(card.card_id,false);});
    act.appendChild(okB);act.appendChild(noB);box.appendChild(t);box.appendChild(m);box.appendChild(act);
    approvalsEl.appendChild(box);
  });
}
function refreshApprovals(){
  fetch("/api/approvals",{headers:{Authorization:"Bearer "+token},cache:"no-store"}).then(function(r){return r.json();}).then(function(o){
    if(o&&o.ok){renderApprovals(o.pending||[]);}
  }).catch(function(){});
}
function setPill(t,c){pill.textContent=t;pill.className=c||"";}
function showCurtain(c){
  if(lastUrl){URL.revokeObjectURL(lastUrl);lastUrl=null;}
  img.removeAttribute("src");img.style.display="none";
  closeDecoder();clearCanvas();
  curtain.style.display="flex";
  var r=(c&&c.reason)?String(c.reason).replace(/_/g," "):"protected screen";
  reason.textContent="Hidden: "+r+". Pixels are never mirrored for sensitive screens.";
  paused=!!(c&&c.paused);
  setPill(paused?"paused (you)":"curtain",paused?"paused":"curtain");
  if(videoWs){fallbackToJpeg("curtain engaged");}
}
function showFrame(blob){
  var t0=performance.now();
  var u=URL.createObjectURL(blob),old=lastUrl;lastUrl=u;
  img.onload=function(){
    if(old)URL.revokeObjectURL(old);
    recordFrameMetric(performance.now()-t0);
    if(ws&&ws.readyState===1)ws.send("ack");
  };
  img.onerror=function(){if(ws&&ws.readyState===1)ws.send("ack");};
  clearCanvas();
  transportMode="jpeg";activeCodecLabel="JPEG";
  img.src=u;img.style.display="block";curtain.style.display="none";
  setPill("live","live");
}
function handleJson(o){
  if(o.type==="curtain"&&o.active){showCurtain(o);}
  else if(o.type==="error"){msg.textContent=(o.error||"error")+": "+(o.message||"");}
}
function startPolling(){
  if(pollTimer)return;
  transportMode="jpeg";activeCodecLabel="JPEG";updateBadge();
  setPill("polling","");
  pollTimer=setInterval(function(){
    fetch("/api/frame",{headers:{Authorization:"Bearer "+token},cache:"no-store"}).then(function(r){
      var ct=r.headers.get("content-type")||"";
      if(ct.indexOf("image/")===0){return r.blob().then(showFrame);}
      return r.json().then(handleJson);
    }).catch(function(){setPill("offline","paused");});
  },1000);
}
function connectJpegWs(){
  if(ws||pollTimer)return;
  var proto=location.protocol==="https:"?"wss:":"ws:";
  try{ws=new WebSocket(proto+"//"+location.host+"/ws?token="+encodeURIComponent(token));}catch(e){startPolling();return;}
  ws.binaryType="blob";
  ws.onmessage=function(ev){
    if(typeof ev.data==="string"){try{handleJson(JSON.parse(ev.data));}catch(e){}}
    else{showFrame(ev.data);}
  };
  ws.onclose=function(){ws=null;startPolling();};
  ws.onerror=function(){};
}
function fallbackToJpeg(){
  closeVideoWs();
  closeDecoder();
  clearCanvas();
  transportMode="jpeg";
  activeCodecLabel="JPEG";
  lastLatencyMs=null;
  frameStamps=[];
  updateBadge();
  if(!jpegFallbackActive){
    jpegFallbackActive=true;
    connectJpegWs();
  }
}
function decodeVideoPacket(pkt){
  if(!decoder||decoder.state!=="configured"){return;}
  var isKey=!!(pkt.flags&FLAG_KEYFRAME);
  var isDelta=!!(pkt.flags&FLAG_DELTA);
  if(!isKey&&!isDelta){return;}
  if(needKeyframe){
    if(!isKey){return;}
    needKeyframe=false;
  }
  var data=pkt.payload;
  if(isKey&&lastConfigPayload&&(pkt.codec===1||pkt.codec===2)){
    data=concatBytes(lastConfigPayload,pkt.payload);
  }
  if(decodeStarts.size>128){
    var oldest=decodeStarts.keys().next();
    if(!oldest.done){decodeStarts.delete(oldest.value);}
  }
  decodeStarts.set(pkt.pts_us,performance.now());
  try{
    decoder.decode(new EncodedVideoChunk({
      type:isKey?"key":"delta",
      timestamp:pkt.pts_us,
      data:data
    }));
  }catch(e){
    fallbackToJpeg();
  }
}
function configureWebCodecs(codecStr){
  if(!("VideoDecoder" in window)||typeof VideoDecoder!=="function"||typeof EncodedVideoChunk!=="function"){
    fallbackToJpeg();return;
  }
  var cfg={codec:codecStr,optimizeForLatency:true};
  VideoDecoder.isConfigSupported(cfg).then(function(res){
    if(!videoWs||!res||!res.supported){fallbackToJpeg();return;}
    closeDecoder();
    decoder=new VideoDecoder({
      output:function(frame){
        try{
          var w=frame.displayWidth||frame.codedWidth||0;
          var h=frame.displayHeight||frame.codedHeight||0;
          if(w>0&&h>0&&ctx){
            if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h;}
            ctx.drawImage(frame,0,0,w,h);
            img.style.display="none";
            curtain.style.display="none";
            canvas.style.display="block";
            var t0=decodeStarts.get(frame.timestamp);
            if(t0!==undefined){decodeStarts.delete(frame.timestamp);}
            transportMode="webcodecs";
            recordFrameMetric(t0!==undefined?Math.max(0,performance.now()-t0):lastLatencyMs);
            setPill("live","live");
          }
        }finally{
          frame.close();
        }
      },
      error:function(){fallbackToJpeg();}
    });
    decoder.configure(cfg);
    decoderConfigured=true;
    needKeyframe=true;
    transportMode="webcodecs";
    updateBadge();
    if(pendingKeyframe){
      var kp=pendingKeyframe;pendingKeyframe=null;
      decodeVideoPacket(kp);
    }
  }).catch(function(){fallbackToJpeg();});
}
function handleVideoBinary(buf){
  var pkt=parseAavfEnvelope(buf);
  if(!pkt){return;}
  if(CODEC_LABELS[pkt.codec]){activeCodecLabel=CODEC_LABELS[pkt.codec];}
  if(pkt.codec===0){
    showFrame(new Blob([pkt.payload],{type:"image/jpeg"}));
    return;
  }
  if(pkt.flags&FLAG_CONFIG){
    lastConfigPayload=new Uint8Array(pkt.payload);
    if(pkt.codec===1&&!decoderConfigured){
      var refined=deriveAvcCodecString(lastConfigPayload);
      if(refined){configureWebCodecs(refined);}
    }
    return;
  }
  if(!decoderConfigured){
    if(pkt.flags&FLAG_KEYFRAME){pendingKeyframe=pkt;}
    return;
  }
  decodeVideoPacket(pkt);
}
function connectVideoWs(){
  var proto=location.protocol==="https:"?"wss:":"ws:";
  try{videoWs=new WebSocket(proto+"//"+location.host+"/ws/video?token="+encodeURIComponent(token));}catch(e){fallbackToJpeg();return;}
  videoWs.binaryType="arraybuffer";
  videoWs.onmessage=function(ev){
    if(typeof ev.data==="string"){
      var o=null;
      try{o=JSON.parse(ev.data);}catch(e){return;}
      if(o.type==="hello"){
        if(o.codec&&CODEC_NAME_LABELS[o.codec]){activeCodecLabel=CODEC_NAME_LABELS[o.codec];}
        if(o.codec==="jpeg"){fallbackToJpeg();return;}
        var cStr=o.codec_string||(o.codec==="h265"?DEFAULT_CODEC_STRINGS[2]:o.codec==="av1"?DEFAULT_CODEC_STRINGS[3]:DEFAULT_CODEC_STRINGS[1]);
        configureWebCodecs(cStr);
      }else{
        handleJson(o);
      }
    }else if(ev.data instanceof ArrayBuffer){
      handleVideoBinary(ev.data);
    }
  };
  videoWs.onerror=function(){fallbackToJpeg();};
  videoWs.onclose=function(){if(videoWs){fallbackToJpeg();}};
}
function connect(){
  updateBadge();
  if("VideoDecoder" in window&&typeof VideoDecoder==="function"&&typeof EncodedVideoChunk==="function"){
    connectVideoWs();
  }else{
    fallbackToJpeg();
  }
}
btn.addEventListener("click",function(){
  btn.disabled=true;
  fetch("/api/takeover",{method:"POST",headers:{Authorization:"Bearer "+token}}).then(function(r){return r.json();}).then(function(o){
    if(o&&o.ok){paused=true;setPill("paused (you)","paused");msg.textContent="AI control paused. Resume only from your local terminal: agent-android resume";}
    else{btn.disabled=false;msg.textContent="Take over failed: "+((o&&o.message)||"unknown error");}
  }).catch(function(){btn.disabled=false;msg.textContent="Take over request failed.";});
});
estopBtn.addEventListener("click",function(){
  estopBtn.disabled=true;
  fetch("/api/estop",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({reason:"live-mirror estop"})}).then(function(r){return r.json();}).then(function(o){
    if(o&&o.ok){paused=true;setPill("paused (you)","paused");msg.textContent="EMERGENCY STOP triggered. Clear only from your local terminal: agent-android estop --clear";}
    else{estopBtn.disabled=false;msg.textContent="Emergency Stop failed: "+((o&&o.message)||"unknown error");}
  }).catch(function(){estopBtn.disabled=false;msg.textContent="Emergency Stop request failed.";});
});
steerForm.addEventListener("submit",function(ev){
  ev.preventDefault();
  var text=(steerInput.value||"").trim();
  if(!text)return;
  fetch("/api/say",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({text:text})}).then(function(r){return r.json();}).then(function(o){
    if(o&&o.ok){steerInput.value="";msg.textContent="Steering guidance queued for next agent step.";}
    else{msg.textContent="Steer failed: "+((o&&o.message)||"unknown error");}
  }).catch(function(){msg.textContent="Steer request failed.";});
});
connect();
refreshApprovals();
setInterval(refreshApprovals,2000);
})();
</script>
</body></html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use agent_android_core::MockAndroidBackend;

    fn prefixes() -> Vec<String> {
        default_blocked_prefixes()
    }

    fn clean_status() -> Value {
        json!({
            "ok": true,
            "foreground_package": "com.android.settings",
            "flag_secure": false,
            "locked": false,
            "paused": false,
            "visible_packages": ["com.android.settings"],
        })
    }

    // ----- privacy curtain -----

    #[test]
    fn curtain_inactive_for_clean_status() {
        let c = evaluate_privacy_curtain(&clean_status(), &prefixes());
        assert!(!c.active);
        assert_eq!(c.reason, None);
        assert_eq!(
            c.foreground_package.as_deref(),
            Some("com.android.settings")
        );
    }

    #[test]
    fn curtain_engages_on_flag_secure_keyguard_paused_and_financial_package() {
        let mut s = clean_status();
        s["flag_secure"] = json!(true);
        let c = evaluate_privacy_curtain(&s, &prefixes());
        assert!(c.active && c.flag_secure);
        assert_eq!(c.reason.as_deref(), Some("flag_secure"));

        let mut s = clean_status();
        s["keyguard_locked"] = json!(true);
        let c = evaluate_privacy_curtain(&s, &prefixes());
        assert!(c.active && c.keyguard_locked);
        assert_eq!(c.reason.as_deref(), Some("keyguard_locked"));

        // Real `status` payloads use `locked` for the keyguard.
        let mut s = clean_status();
        s["locked"] = json!(true);
        assert!(evaluate_privacy_curtain(&s, &prefixes()).keyguard_locked);
        for k in ["auth_required", "biometric_prompt", "capture_blocked"] {
            let mut s = clean_status();
            s[k] = json!(true);
            assert!(evaluate_privacy_curtain(&s, &prefixes()).active, "{k}");
        }

        let mut s = clean_status();
        s["paused"] = json!(true);
        let c = evaluate_privacy_curtain(&s, &prefixes());
        assert!(c.active && c.paused);
        assert_eq!(c.reason.as_deref(), Some("paused"));

        // Default prefixes are empty (no hardcoded app blocklist), so user apps stream freely.
        let mut s = clean_status();
        s["foreground_package"] = json!("viva.republica.toss");
        assert!(!evaluate_privacy_curtain(&s, &prefixes()).active);

        // When the user explicitly configures opt-in blocked_prefixes, curtain engages.
        let opt_in = vec![
            "viva.republica.toss".to_string(),
            "com.kakaobank.".to_string(),
            "com.kakaopay.".to_string(),
        ];
        let c = evaluate_privacy_curtain(&s, &opt_in);
        assert!(c.active);
        assert_eq!(c.reason.as_deref(), Some("sensitive_app"));
        assert_eq!(c.foreground_package.as_deref(), Some("viva.republica.toss"));

        // Case-insensitive prefix match, and an opt-in blocked app visible in split-screen.
        let mut s = clean_status();
        s["foreground_package"] = json!("COM.KAKAOBANK.android");
        assert!(evaluate_privacy_curtain(&s, &opt_in).active);
        let mut s = clean_status();
        s["visible_packages"] = json!(["com.android.settings", "com.kakaopay.app"]);
        let c = evaluate_privacy_curtain(&s, &opt_in);
        assert!(
            c.active,
            "user-blocked app visible in split-screen must engage curtain"
        );
    }

    #[test]
    fn curtain_fails_closed_without_status() {
        for bad in [Value::Null, json!("x"), json!([1])] {
            let c = evaluate_privacy_curtain(&bad, &prefixes());
            assert!(c.active);
            assert_eq!(c.reason.as_deref(), Some("status_unavailable"));
        }
        let frame = evaluate_privacy_curtain(&Value::Null, &prefixes()).to_frame_json();
        assert_eq!(frame["type"], "curtain");
    }

    // ----- bind / host / origin / token helpers -----

    #[test]
    fn bind_validation_is_loopback_only() {
        assert!(validate_loopback_bind("127.0.0.1").unwrap().is_loopback());
        assert!(validate_loopback_bind("::1").unwrap().is_loopback());
        assert!(validate_loopback_bind("[::1]").unwrap().is_loopback());
        assert!(validate_loopback_bind("localhost").unwrap().is_loopback());
        assert!(validate_loopback_bind("127.0.0.2").is_ok());
        for bad in [
            "0.0.0.0",
            "::",
            "192.168.0.10",
            "10.0.0.1",
            "example.com",
            "",
            "8.8.8.8",
        ] {
            assert!(validate_loopback_bind(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_and_origin_checks() {
        assert!(host_header_allowed("127.0.0.1:8080", 8080));
        assert!(host_header_allowed("localhost:8080", 8080));
        assert!(host_header_allowed("[::1]:8080", 8080));
        assert!(!host_header_allowed("127.0.0.1:9", 8080));
        assert!(!host_header_allowed("evil.example:8080", 8080));
        assert!(!host_header_allowed("127.0.0.1.evil.example:8080", 8080));
        assert!(!host_header_allowed("", 8080));
        assert!(!host_header_allowed("127.0.0.1@evil.example:8080", 8080));
        assert!(origin_header_allowed("http://127.0.0.1:8080", 8080));
        assert!(origin_header_allowed("http://localhost:8080", 8080));
        assert!(!origin_header_allowed("https://127.0.0.1:8080", 8080));
        assert!(!origin_header_allowed("https://evil.example", 8080));
        assert!(!origin_header_allowed("null", 8080));
        assert!(!origin_header_allowed("http://evil.example:8080", 8080));
        assert!(!origin_header_allowed("http://127.0.0.1:81", 8080));
    }

    #[test]
    fn token_helpers() {
        let a = generate_session_token().unwrap();
        let b = generate_session_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(ct_eq(a.as_bytes(), a.as_bytes()));
        assert!(!ct_eq(a.as_bytes(), b.as_bytes()));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    // ----- WebSocket codec -----

    #[test]
    fn websocket_accept_key_matches_rfc6455_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn websocket_frame_roundtrip_and_rfc_vectors() {
        // RFC 6455 §5.7: unmasked "Hello" and masked "Hello".
        assert_eq!(
            encode_ws_frame(WS_OP_TEXT, b"Hello"),
            [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]
        );
        let masked = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert_eq!(
            encode_ws_frame_masked(WS_OP_TEXT, b"Hello", [0x37, 0xfa, 0x21, 0x3d]),
            masked
        );
        let (f, used) = decode_ws_frame(&masked, 1024, true).unwrap().unwrap();
        assert_eq!(f.opcode, WS_OP_TEXT);
        assert!(f.fin);
        assert_eq!(f.payload, b"Hello");
        assert_eq!(used, masked.len());

        for len in [0usize, 1, 125, 126, 300, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let enc = encode_ws_frame(WS_OP_BINARY, &payload);
            let (f, used) = decode_ws_frame(&enc, 1 << 20, false).unwrap().unwrap();
            assert_eq!(used, enc.len());
            assert_eq!(f.payload, payload);
            let encm = encode_ws_frame_masked(WS_OP_BINARY, &payload, [1, 2, 3, 4]);
            let (f, _) = decode_ws_frame(&encm, 1 << 20, true).unwrap().unwrap();
            assert_eq!(f.payload, payload);
            // Truncated input needs more bytes.
            assert_eq!(
                decode_ws_frame(&enc[..enc.len() - 1], 1 << 20, false).unwrap(),
                None
            );
        }
    }

    #[test]
    fn websocket_decoder_rejects_bad_frames() {
        // Unmasked client frame.
        assert_eq!(
            decode_ws_frame(&encode_ws_frame(WS_OP_TEXT, b"x"), 64, true),
            Err(WsError::Protocol)
        );
        // RSV1 set.
        assert_eq!(
            decode_ws_frame(&[0xC1, 0x00], 64, false),
            Err(WsError::Protocol)
        );
        // Reserved opcode.
        assert_eq!(
            decode_ws_frame(&[0x83, 0x00], 64, false),
            Err(WsError::Protocol)
        );
        // Fragmented control frame.
        assert_eq!(
            decode_ws_frame(&[0x09, 0x00], 64, false),
            Err(WsError::Protocol)
        );
        // Oversized control frame.
        let mut big = vec![0x89, 126, 0, 200];
        big.extend(vec![0u8; 200]);
        assert_eq!(decode_ws_frame(&big, 1024, false), Err(WsError::Protocol));
        // Payload over the limit.
        let enc = encode_ws_frame_masked(WS_OP_TEXT, &[0u8; 100], [9, 9, 9, 9]);
        assert_eq!(decode_ws_frame(&enc, 50, true), Err(WsError::TooLarge));
        // 64-bit length with the top bit set.
        let mut huge = vec![0x82, 127];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(decode_ws_frame(&huge, 50, false), Err(WsError::Protocol));
    }

    // ----- backpressure -----

    #[test]
    fn backpressure_drops_instead_of_buffering() {
        let mut bp = MirrorBackpressure::new();
        assert!(bp.try_reserve(1000));
        assert!(bp.try_reserve(1000));
        assert_eq!(bp.in_flight(), 2);
        assert!(!bp.has_capacity());
        assert!(!bp.try_reserve(10), "third unacked frame must be dropped");
        assert_eq!((bp.sent(), bp.dropped()), (2, 1));
        assert!(bp.ack());
        assert_eq!(bp.in_flight(), 1);
        assert!(bp.try_reserve(10));
        assert!(bp.ack() && bp.ack());
        assert!(!bp.ack());
        assert_eq!(bp.in_flight_bytes(), 0);
    }

    #[test]
    fn backpressure_enforces_byte_budget_and_expires_stale_frames() {
        let mut bp = MirrorBackpressure::new();
        assert!(!bp.try_reserve(MAX_IN_FLIGHT_BYTES + 1));
        assert!(bp.try_reserve(MAX_IN_FLIGHT_BYTES - 10));
        assert!(!bp.try_reserve(11), "would exceed 2 MiB budget");
        assert!(bp.try_reserve(10));

        let mut stale =
            MirrorBackpressure::with_limits(2, MAX_IN_FLIGHT_BYTES, Duration::from_millis(30));
        assert!(stale.try_reserve(1) && stale.try_reserve(1));
        assert!(!stale.try_reserve(1));
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            stale.try_reserve(1),
            "unacked frames expire so a dead viewer cannot wedge the stream"
        );
    }

    // ----- HTTP integration -----

    struct Harness {
        handle: MirrorHandle,
        client: Arc<AndroidClient>,
        backend: MockAndroidBackend,
        _dir: tempfile::TempDir,
    }

    async fn harness_with(cfg: MirrorConfig) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let backend = MockAndroidBackend::new();
        let client = Arc::new(AndroidClient::with_backend(
            Arc::new(backend.clone()),
            None,
            false,
            false,
            false,
            None,
            dir.path().to_path_buf(),
        ));
        let handle = start_mirror(client.clone(), cfg).await.unwrap();
        Harness {
            handle,
            client,
            backend,
            _dir: dir,
        }
    }

    async fn harness() -> Harness {
        harness_with(MirrorConfig::default()).await
    }

    async fn harness_with_control(allow_control: bool) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let backend = MockAndroidBackend::new();
        let client = Arc::new(AndroidClient::with_backend(
            Arc::new(backend.clone()),
            None,
            allow_control,
            false,
            false,
            None,
            dir.path().to_path_buf(),
        ));
        let handle = start_mirror(client.clone(), MirrorConfig::default())
            .await
            .unwrap();
        Harness {
            handle,
            client,
            backend,
            _dir: dir,
        }
    }

    struct Http {
        status: u16,
        head: String,
        body: Vec<u8>,
    }

    impl Http {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
        fn json(&self) -> Value {
            serde_json::from_slice(&self.body).unwrap_or(Value::Null)
        }
    }

    async fn raw_request(
        h: &Harness,
        method: &str,
        target: &str,
        extra: &[(&str, String)],
    ) -> Http {
        let port = h.handle.local_addr().port();
        let mut req = format!("{method} {target} HTTP/1.1\r\n");
        if !extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
        }
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        let mut s = TcpStream::connect(h.handle.local_addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
        let split = find_subsequence(&out, b"\r\n\r\n").expect("response head");
        let head = String::from_utf8_lossy(&out[..split]).into_owned();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        Http {
            status,
            head,
            body: out[split + 4..].to_vec(),
        }
    }

    async fn raw_request_with_body(
        h: &Harness,
        method: &str,
        target: &str,
        extra: &[(&str, String)],
        body: &str,
    ) -> Http {
        let port = h.handle.local_addr().port();
        let mut req = format!("{method} {target} HTTP/1.1\r\n");
        if !extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
        }
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let mut s = TcpStream::connect(h.handle.local_addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
        let split = find_subsequence(&out, b"\r\n\r\n").expect("response head");
        let head = String::from_utf8_lossy(&out[..split]).into_owned();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        Http {
            status,
            head,
            body: out[split + 4..].to_vec(),
        }
    }

    fn bearer(h: &Harness) -> (&'static str, String) {
        ("Authorization", format!("Bearer {}", h.handle.token()))
    }

    #[tokio::test]
    async fn refuses_non_loopback_bind() {
        for host in ["0.0.0.0", "::", "192.168.1.50", "example.com"] {
            let client = Arc::new(AndroidClient::mock(false, false, false, None, None));
            let cfg = MirrorConfig {
                host: host.to_string(),
                ..MirrorConfig::default()
            };
            let err = start_mirror(client, cfg).await.err().expect("must refuse");
            assert!(err.to_string().contains("refusing"), "{host}: {err}");
        }
        let client = Arc::new(AndroidClient::mock(false, false, false, None, None));
        let bad_token = MirrorConfig {
            token: Some("short".into()),
            ..MirrorConfig::default()
        };
        assert!(start_mirror(client, bad_token).await.is_err());
    }

    #[tokio::test]
    async fn binds_ephemeral_loopback_ports_v4_and_v6() {
        let h = harness().await;
        assert!(h.handle.local_addr().ip().is_loopback());
        assert_ne!(h.handle.local_addr().port(), 0);
        assert_eq!(h.handle.token().len(), 64);
        assert!(h.handle.url().starts_with("http://127.0.0.1:"));
        h.handle.shutdown().await;

        let client = Arc::new(AndroidClient::mock(false, false, false, None, None));
        let cfg = MirrorConfig {
            host: "::1".into(),
            ..MirrorConfig::default()
        };
        // IPv6 loopback may be unavailable in some sandboxes; only assert when it binds.
        if let Ok(h6) = start_mirror(client, cfg).await {
            assert!(h6.local_addr().ip().is_loopback());
            assert!(h6.url().starts_with("http://[::1]:"));
            h6.shutdown().await;
        }
    }

    #[tokio::test]
    async fn rejects_missing_wrong_token_and_cross_origin() {
        let h = harness().await;
        let port = h.handle.local_addr().port();

        let r = raw_request(&h, "GET", "/api/status", &[]).await;
        assert_eq!(r.status, 401);
        assert_eq!(r.json()["error"], "UNAUTHORIZED");

        let r = raw_request(&h, "GET", "/api/status?token=deadbeef", &[]).await;
        assert_eq!(r.status, 401);
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[("Authorization", "Bearer nope".into())],
        )
        .await;
        assert_eq!(r.status, 401);

        // Correct token via header and via query string.
        let r = raw_request(&h, "GET", "/api/status", &[bearer(&h)]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["ok"], true);
        let r = raw_request(
            &h,
            "GET",
            &format!("/api/status?token={}", h.handle.token()),
            &[],
        )
        .await;
        assert_eq!(r.status, 200);

        // Valid token never rescues a cross-origin request (CSWSH / CSRF defense).
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[bearer(&h), ("Origin", "https://evil.example".into())],
        )
        .await;
        assert_eq!(r.status, 403);
        assert_eq!(r.json()["error"], "BAD_ORIGIN");
        let r = raw_request(
            &h,
            "POST",
            "/api/takeover",
            &[bearer(&h), ("Origin", "https://evil.example".into())],
        )
        .await;
        assert_eq!(r.status, 403);
        assert!(
            !h.client.policy().is_paused(),
            "cross-origin takeover must not pause"
        );
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[bearer(&h), ("Origin", "null".into())],
        )
        .await;
        assert_eq!(r.status, 403);
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[bearer(&h), ("Origin", format!("http://127.0.0.1:{port}"))],
        )
        .await;
        assert_eq!(r.status, 200);

        // DNS-rebinding: attacker hostname resolving to 127.0.0.1.
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[bearer(&h), ("Host", format!("rebind.evil.example:{port}"))],
        )
        .await;
        assert_eq!(r.status, 403);
        assert_eq!(r.json()["error"], "BAD_HOST");
        let r = raw_request(
            &h,
            "GET",
            "/api/status",
            &[bearer(&h), ("Host", "127.0.0.1:1".into())],
        )
        .await;
        assert_eq!(r.status, 403);

        assert_eq!(
            raw_request(&h, "GET", "/nope", &[bearer(&h)]).await.status,
            404
        );
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn frame_endpoint_streams_jpeg_until_curtain_engages() {
        let h = harness().await;
        let r = raw_request(&h, "GET", "/api/frame", &[bearer(&h)]).await;
        assert_eq!(r.status, 200);
        assert!(r.head.contains("image/jpeg"), "{}", r.head);
        assert_eq!(&r.body[..2], &[0xFF, 0xD8], "JPEG SOI");

        // FLAG_SECURE: curtain JSON, never pixels.
        h.backend.state.lock().unwrap().flag_secure = true;
        let r = raw_request(&h, "GET", "/api/frame", &[bearer(&h)]).await;
        assert!(r.head.contains("application/json"));
        let v = r.json();
        assert_eq!(v["type"], "curtain");
        assert_eq!(v["reason"], "flag_secure");
        assert!(find_subsequence(&r.body, &[0xFF, 0xD8]).is_none());
        assert!(find_subsequence(&r.body, b"\x89PNG").is_none());
        h.backend.state.lock().unwrap().flag_secure = false;

        // Default policy has no hardcoded app blocklist, so user apps stream unless opted in.
        h.backend.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
        let r = raw_request(&h, "GET", "/api/frame", &[bearer(&h)]).await;
        assert_eq!(r.status, 200);
        assert_eq!(&r.body[..2], &[0xFF, 0xD8]);
        h.backend.state.lock().unwrap().foreground_package = "com.android.settings".into();

        // Keyguard.
        h.backend.state.lock().unwrap().locked = true;
        let v = raw_request(&h, "GET", "/api/frame", &[bearer(&h)])
            .await
            .json();
        assert_eq!(v["type"], "curtain");
        assert_eq!(v["keyguard_locked"], true);
        h.backend.state.lock().unwrap().locked = false;

        let r = raw_request(&h, "GET", "/api/frame", &[bearer(&h)]).await;
        assert_eq!(&r.body[..2], &[0xFF, 0xD8]);
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn takeover_pauses_and_resume_is_operator_only() {
        let h = harness().await;
        assert!(!h.client.policy().is_paused());

        // Method guard.
        let r = raw_request(&h, "GET", "/api/takeover", &[bearer(&h)]).await;
        assert_eq!(r.status, 405);
        assert!(!h.client.policy().is_paused());

        let r = raw_request(&h, "POST", "/api/takeover", &[bearer(&h)]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["paused"], true);
        assert!(h.client.policy().is_paused());
        assert_eq!(
            h.client.policy().pause_reason().as_deref(),
            Some("live-mirror one-click takeover")
        );

        // Resume is never available over HTTP, even with a valid token, for any method.
        for method in ["POST", "GET", "PUT", "DELETE"] {
            let r = raw_request(&h, method, "/api/resume", &[bearer(&h)]).await;
            assert_eq!(r.status, 403, "{method}");
            assert_eq!(r.json()["error"], "OPERATOR_ONLY");
            assert!(h.client.policy().is_paused(), "{method} must not resume");
        }
        // Not even without a token.
        let r = raw_request(&h, "POST", "/api/resume", &[]).await;
        assert_eq!(r.status, 403);
        assert_eq!(r.json()["error"], "OPERATOR_ONLY");
        assert!(h.client.policy().is_paused());

        // While paused the curtain is engaged.
        let v = raw_request(&h, "GET", "/api/frame", &[bearer(&h)])
            .await
            .json();
        assert_eq!(v["type"], "curtain");
        assert_eq!(v["paused"], true);
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn viewer_is_self_contained_and_hardened() {
        let h = harness().await;
        let r = raw_request(&h, "GET", &format!("/?token={}", h.handle.token()), &[]).await;
        assert_eq!(r.status, 200);
        let html = r.text();
        assert!(html.contains("Take Over") && html.contains("/api/takeover"));
        assert!(html.contains("Steer Agent") && html.contains("/api/say"));
        assert!(html.contains("Emergency Stop") && html.contains("/api/estop"));
        assert!(html.contains("WebSocket") && html.contains("/api/frame"));
        assert!(html.contains("Privacy curtain"));
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "no external URLs"
        );
        assert!(!html.contains("<script src") && !html.contains("<link"));
        assert!(!html.contains("/api/resume"));
        assert!(!html.contains("/api/estop/clear"));
        assert!(!html.contains("/api/quarantine/clear"));
        assert!(r.head.contains("Content-Security-Policy"));
        assert!(r.head.contains("default-src 'none'"));
        assert!(r.head.contains("no-store"));
        // Viewer needs the token too.
        assert_eq!(raw_request(&h, "GET", "/", &[]).await.status, 401);
        h.handle.shutdown().await;
    }

    // ----- WebSocket integration -----

    async fn ws_connect(
        h: &Harness,
        extra: &[(&str, String)],
        with_token: bool,
    ) -> Result<(TcpStream, Vec<u8>), (u16, String)> {
        let port = h.handle.local_addr().port();
        let target = if with_token {
            format!("/ws?token={}", h.handle.token())
        } else {
            "/ws".to_string()
        };
        let mut req = format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        );
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut s = TcpStream::connect(h.handle.local_addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let split = loop {
            if let Some(p) = find_subsequence(&buf, b"\r\n\r\n") {
                break p;
            }
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed before response head");
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..split]).into_owned();
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        if status != 101 {
            return Err((status, head));
        }
        assert!(
            head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            "{head}"
        );
        Ok((s, buf[split + 4..].to_vec()))
    }

    async fn next_ws_frame(
        s: &mut TcpStream,
        buf: &mut Vec<u8>,
        wait: Duration,
    ) -> Option<WsFrame> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some((f, used)) = decode_ws_frame(buf, 8 << 20, false).unwrap() {
                buf.drain(..used);
                return Some(f);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout(left, s.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return None,
            }
        }
    }

    fn ack_frame() -> Vec<u8> {
        encode_ws_frame_masked(WS_OP_TEXT, b"ack", [5, 6, 7, 8])
    }

    #[tokio::test]
    async fn websocket_rejects_missing_token_and_foreign_origin() {
        let h = harness().await;
        let err = ws_connect(&h, &[], false).await.err().unwrap();
        assert_eq!(err.0, 401);
        let err = ws_connect(&h, &[("Origin", "https://evil.example".into())], true)
            .await
            .err()
            .unwrap();
        assert_eq!(err.0, 403);
        let origin = format!("http://127.0.0.1:{}", h.handle.local_addr().port());
        let ok = ws_connect(&h, &[("Origin", origin)], true).await;
        assert!(ok.is_ok(), "same-origin viewer may connect");
        drop(ok);
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_streams_frames_with_backpressure_and_curtain() {
        let cfg = MirrorConfig {
            fps: 10.0,
            ..MirrorConfig::default()
        };
        let h = harness_with(cfg).await;
        let (mut s, mut buf) = ws_connect(&h, &[], true).await.ok().unwrap();

        // hello
        let hello = next_ws_frame(&mut s, &mut buf, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(hello.opcode, WS_OP_TEXT);
        assert_eq!(
            serde_json::from_slice::<Value>(&hello.payload).unwrap()["type"],
            "hello"
        );

        // Without acks only MAX_IN_FLIGHT_FRAMES binary frames may arrive (frame production can
        // be slow in debug builds, so wait for the window to fill, then require silence).
        let mut binaries = 0;
        let fill_deadline = Instant::now() + Duration::from_secs(30);
        while binaries < MAX_IN_FLIGHT_FRAMES {
            let left = fill_deadline.saturating_duration_since(Instant::now());
            let f = next_ws_frame(&mut s, &mut buf, left)
                .await
                .expect("frames must arrive");
            if f.opcode == WS_OP_BINARY {
                assert_eq!(&f.payload[..2], &[0xFF, 0xD8]);
                binaries += 1;
            }
        }
        let quiet = Instant::now() + Duration::from_millis(1500);
        while let Some(f) = next_ws_frame(
            &mut s,
            &mut buf,
            quiet.saturating_duration_since(Instant::now()),
        )
        .await
        {
            assert_ne!(
                f.opcode, WS_OP_BINARY,
                "slow viewer must not get buffered frames"
            );
        }

        // Acking resumes the stream.
        s.write_all(&ack_frame()).await.unwrap();
        let f = next_ws_frame(&mut s, &mut buf, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(f.opcode, WS_OP_BINARY);

        // Engage the curtain: a curtain JSON message arrives and no pixels follow.
        h.backend.state.lock().unwrap().flag_secure = true;
        s.write_all(&ack_frame()).await.unwrap();
        s.write_all(&ack_frame()).await.unwrap();
        let mut saw_curtain = false;
        let until = Instant::now() + Duration::from_secs(5);
        while !saw_curtain {
            let left = until.saturating_duration_since(Instant::now());
            let Some(f) = next_ws_frame(&mut s, &mut buf, left).await else {
                break;
            };
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "curtain" {
                    assert_eq!(v["reason"], "flag_secure");
                    saw_curtain = true;
                }
            }
        }
        assert!(saw_curtain, "curtain frame expected");
        s.write_all(&ack_frame()).await.unwrap();
        let until = Instant::now() + Duration::from_millis(800);
        while let Some(f) = next_ws_frame(
            &mut s,
            &mut buf,
            until.saturating_duration_since(Instant::now()),
        )
        .await
        {
            assert_ne!(f.opcode, WS_OP_BINARY, "pixels leaked while FLAG_SECURE");
        }
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_never_resumes_and_rejects_unmasked_frames() {
        let h = harness().await;
        h.client.pause(Some("test".into()));
        let (mut s, mut buf) = ws_connect(&h, &[], true).await.ok().unwrap();
        let _hello = next_ws_frame(&mut s, &mut buf, Duration::from_secs(5))
            .await
            .unwrap();

        s.write_all(&encode_ws_frame_masked(
            WS_OP_TEXT,
            b"{\"cmd\":\"resume\"}",
            [3, 1, 4, 1],
        ))
        .await
        .unwrap();
        let mut refused = false;
        let until = Instant::now() + Duration::from_secs(5);
        while !refused {
            let left = until.saturating_duration_since(Instant::now());
            let Some(f) = next_ws_frame(&mut s, &mut buf, left).await else {
                break;
            };
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["error"] == "OPERATOR_ONLY" {
                    refused = true;
                }
            }
        }
        assert!(refused);
        assert!(h.client.policy().is_paused(), "WS must never resume");

        // Unmasked client frame => protocol error close (1002).
        s.write_all(&encode_ws_frame(WS_OP_TEXT, b"ack"))
            .await
            .unwrap();
        let mut closed = false;
        let until = Instant::now() + Duration::from_secs(5);
        while !closed {
            let left = until.saturating_duration_since(Instant::now());
            let Some(f) = next_ws_frame(&mut s, &mut buf, left).await else {
                break;
            };
            if f.opcode == WS_OP_CLOSE {
                assert_eq!(f.payload, 1002u16.to_be_bytes());
                closed = true;
            }
        }
        assert!(closed);
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_input_fast_gated_by_control_and_privacy_curtain() {
        // 1. Read-only mirror refuses input_fast with CONTROL_DISABLED.
        let h_ro = harness().await;
        let (mut s_ro, mut buf_ro) = ws_connect(&h_ro, &[], true).await.ok().unwrap();
        let _hello = next_ws_frame(&mut s_ro, &mut buf_ro, Duration::from_secs(5))
            .await
            .unwrap();
        s_ro.write_all(&encode_ws_frame_masked(
            WS_OP_TEXT,
            br#"{"type":"input_fast","kind":1,"action":0,"x":120,"y":340}"#,
            [1, 2, 3, 4],
        ))
        .await
        .unwrap();
        let mut saw_ro_err = false;
        let until = Instant::now() + Duration::from_secs(5);
        while let Some(f) = next_ws_frame(
            &mut s_ro,
            &mut buf_ro,
            until.saturating_duration_since(Instant::now()),
        )
        .await
        {
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "error" && v["error"] == "CONTROL_DISABLED" {
                    saw_ro_err = true;
                    break;
                }
            }
        }
        assert!(saw_ro_err, "read-only WS must refuse input_fast");
        h_ro.handle.shutdown().await;

        // 2. Control-enabled mirror dispatches input_fast when clean, and refuses when curtain active.
        let tmp = tempfile::tempdir().unwrap();
        let backend = agent_android_core::MockAndroidBackend::new();
        let client = Arc::new(AndroidClient::with_backend(
            Arc::new(backend.clone()),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        ));
        let cfg = MirrorConfig {
            fps: 5.0,
            ..MirrorConfig::default()
        };
        let handle = start_mirror(client.clone(), cfg).await.unwrap();
        let h_ctl = Harness {
            handle,
            backend,
            client,
            _dir: tmp,
        };
        let (mut s_ctl, mut buf_ctl) = ws_connect(&h_ctl, &[], true).await.ok().unwrap();
        let _hello = next_ws_frame(&mut s_ctl, &mut buf_ctl, Duration::from_secs(5))
            .await
            .unwrap();

        s_ctl
            .write_all(&encode_ws_frame_masked(
                WS_OP_TEXT,
                br#"{"type":"input_fast","kind":1,"action":0,"x":150,"y":250}"#,
                [4, 3, 2, 1],
            ))
            .await
            .unwrap();
        let mut saw_ack = false;
        let until = Instant::now() + Duration::from_secs(5);
        while let Some(f) = next_ws_frame(
            &mut s_ctl,
            &mut buf_ctl,
            until.saturating_duration_since(Instant::now()),
        )
        .await
        {
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "input_ack" && v["ok"] == true {
                    saw_ack = true;
                    break;
                }
            }
        }
        assert!(
            saw_ack,
            "control mirror should ack input_fast when curtain inactive"
        );

        // Engage FLAG_SECURE -> curtain active -> input_fast refused!
        h_ctl.backend.state.lock().unwrap().flag_secure = true;
        s_ctl
            .write_all(&encode_ws_frame_masked(
                WS_OP_TEXT,
                br#"{"type":"input_fast","kind":1,"action":1,"x":150,"y":250}"#,
                [9, 8, 7, 6],
            ))
            .await
            .unwrap();
        let mut saw_curtain_err = false;
        let until = Instant::now() + Duration::from_secs(5);
        while let Some(f) = next_ws_frame(
            &mut s_ctl,
            &mut buf_ctl,
            until.saturating_duration_since(Instant::now()),
        )
        .await
        {
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "error" && v["error"] == "PRIVACY_CURTAIN_ACTIVE" {
                    saw_curtain_err = true;
                    break;
                }
            }
        }
        assert!(saw_curtain_err, "privacy curtain must refuse input_fast");
        h_ctl.handle.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_releases_reach_the_device_behind_the_privacy_curtain() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = agent_android_core::MockAndroidBackend::new();
        let client = Arc::new(AndroidClient::with_backend(
            Arc::new(backend.clone()),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        ));
        let handle = start_mirror(client.clone(), MirrorConfig::default()).await.unwrap();
        let h = Harness {
            handle,
            backend,
            client,
            _dir: tmp,
        };
        let (mut stream, mut buf) = ws_connect(&h, &[], true).await.ok().unwrap();
        h.backend.state.lock().unwrap().flag_secure = true;
        for message in [
            &br#"{"type":"input_fast","kind":1,"action":2,"x":150,"y":250}"#[..],
            br#"{"type":"input_fast","kind":1,"action":3,"x":150,"y":250}"#,
            br#"{"type":"input_fast","kind":2,"pointer_id":66,"action":2,"x":0,"y":0}"#,
            br#"{"type":"input_fast","kind":3}"#,
        ] {
            stream
                .write_all(&encode_ws_frame_masked(WS_OP_TEXT, message, [4, 3, 2, 1]))
                .await
                .unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                let frame = next_ws_frame(
                    &mut stream,
                    &mut buf,
                    until.saturating_duration_since(Instant::now()),
                )
                .await
                .expect("a reply to the release");
                if frame.opcode != WS_OP_TEXT {
                    continue;
                }
                let reply: Value = serde_json::from_slice(&frame.payload).unwrap();
                assert_ne!(reply["type"], "error", "{reply}");
                if reply["type"] == "input_ack" {
                    break;
                }
            }
        }
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn api_say_estop_operator_only_403_and_ws_session_epoch_forwarding() {
        let h = harness().await;

        // 1. Unauthenticated /api/say and /api/estop rejected with 401.
        let r_unauth_say = raw_request(&h, "POST", "/api/say", &[]).await;
        assert_eq!(r_unauth_say.status, 401);
        let r_unauth_estop = raw_request(&h, "POST", "/api/estop", &[]).await;
        assert_eq!(r_unauth_estop.status, 401);

        // 2. Operator-only clear endpoints ALWAYS return 403 OPERATOR_ONLY (even with Bearer token).
        for path in ["/api/resume", "/api/estop/clear", "/api/quarantine/clear"] {
            for method in ["GET", "POST"] {
                let r = raw_request(&h, method, path, &[bearer(&h)]).await;
                assert_eq!(r.status, 403, "{method} {path}");
                assert_eq!(r.json()["error"], "OPERATOR_ONLY", "{method} {path}");
            }
        }

        // 3. Authenticated POST /api/say queues steering guidance.
        let port = h.handle.local_addr().port();
        let body = r#"{"text":"Tap Continue after OTP"}"#;
        let req_say = format!(
            "POST /api/say HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            h.handle.token(),
            body.len()
        );
        let mut s = TcpStream::connect(h.handle.local_addr()).await.unwrap();
        s.write_all(req_say.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        s.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(resp_str.contains("Tap Continue after OTP"), "{resp_str}");
        let peek = h.client.steering_peek().unwrap();
        assert_eq!(peek["count"], 1);
        assert_eq!(peek["messages"][0]["source"], "serve-mirror");

        // 4. Authenticated POST /api/estop triggers emergency stop & engages curtain.
        let r_estop = raw_request(&h, "POST", "/api/estop", &[bearer(&h)]).await;
        assert_eq!(r_estop.status, 200);
        let j_estop = r_estop.json();
        assert_eq!(j_estop["ok"], true);
        assert_eq!(j_estop["estop_active"], true);
        assert!(h.client.policy().is_paused());
        assert_eq!(h.client.estop_status().unwrap()["active"], true);

        let frame_curtain = raw_request(&h, "GET", "/api/frame", &[bearer(&h)])
            .await
            .json();
        assert_eq!(frame_curtain["type"], "curtain");
        assert_eq!(frame_curtain["active"], true);
        h.handle.shutdown().await;

        // 5. WebSocket input_fast forwards session_key and control_epoch (stale epoch -> EPOCH_MISMATCH).
        let h_ctl = harness_with_control(true).await;
        let (mut s_ctl, mut buf_ctl) = ws_connect(&h_ctl, &[], true).await.unwrap();
        let _ = next_ws_frame(&mut s_ctl, &mut buf_ctl, Duration::from_secs(2))
            .await
            .unwrap();
        s_ctl
            .write_all(&encode_ws_frame_masked(
                WS_OP_TEXT,
                br#"{"type":"input_fast","kind":1,"action":0,"x":100,"y":200,"session_key":"mirror-sess-1","control_epoch":999999}"#,
                [7, 6, 5, 4],
            ))
            .await
            .unwrap();
        let mut saw_epoch_mismatch = false;
        let until = Instant::now() + Duration::from_secs(5);
        while let Some(f) = next_ws_frame(
            &mut s_ctl,
            &mut buf_ctl,
            until.saturating_duration_since(Instant::now()),
        )
        .await
        {
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "error" && v["error"] == "EPOCH_MISMATCH" {
                    saw_epoch_mismatch = true;
                    break;
                }
            }
        }
        assert!(
            saw_epoch_mismatch,
            "expected WS input_fast to forward session_key & control_epoch and reject stale epoch with EPOCH_MISMATCH"
        );
        h_ctl.handle.shutdown().await;
    }

    #[tokio::test]
    async fn api_approvals_list_decide_auth_and_cross_origin() {
        let h = harness().await;
        let rt_dir = h._dir.path().to_path_buf();
        let broker = ApprovalBroker::default().with_disk_path(rt_dir.join("approvals.json"));
        let card1 = broker.request_approval(
            "sess-1",
            "mock-001",
            "lease-1",
            "android_act",
            &json!({"action": "tap"}),
            "Approve sensitive tap",
            Some(60),
            false,
        );
        let card2 = broker.request_approval(
            "sess-1",
            "mock-001",
            "lease-1",
            "android_act",
            &json!({"action": "type"}),
            "Approve sensitive type",
            Some(60),
            false,
        );

        broker.remember_screen(&card1.card_id, &[
            "받는 분 김민수".into(), "50,000원".into(), "계좌 110-123-456789".into(),
            "인증번호".into(), "735192".into(),
        ]);

        // 1. Unauthenticated -> 401
        let unauth_list = raw_request(&h, "GET", "/api/approvals", &[]).await;
        assert_eq!(unauth_list.status, 401);
        let unauth_decide = raw_request(&h, "POST", "/api/approvals/decide", &[]).await;
        assert_eq!(unauth_decide.status, 401);

        // 2. Cross-origin -> 403 BAD_ORIGIN
        let x_origin_list = raw_request(
            &h,
            "GET",
            "/api/approvals",
            &[bearer(&h), ("Origin", "https://evil.example".to_string())],
        )
        .await;
        assert_eq!(x_origin_list.status, 403);
        assert_eq!(x_origin_list.json()["error"], "BAD_ORIGIN");

        let x_origin_decide = raw_request(
            &h,
            "POST",
            "/api/approvals/decide",
            &[bearer(&h), ("Origin", "https://evil.example".to_string())],
        )
        .await;
        assert_eq!(x_origin_decide.status, 403);
        assert_eq!(x_origin_decide.json()["error"], "BAD_ORIGIN");

        // 3. Authenticated GET /api/approvals returns both pending cards
        let list_resp = raw_request(&h, "GET", "/api/approvals", &[bearer(&h)]).await;
        assert_eq!(list_resp.status, 200);
        let list_json = list_resp.json();
        assert_eq!(list_json["ok"], true);
        let pending = list_json["pending"].as_array().unwrap();
        assert_eq!(pending.len(), 2);
        let transfer = pending.iter().find(|c| c["card_id"] == card1.card_id).unwrap();
        let summary = transfer["summary"].as_str().unwrap();
        assert!(summary.contains("받는 분 김민수") && summary.contains("50,000원") && summary.contains("6789"));
        assert!(!summary.contains("735192") && !summary.contains("110-123-456789"));

        // 4. POST /api/approvals/decide (approve & deny, or 403 OPERATOR_ONLY under agent lineage)
        let approve_body = json!({
            "id": card1.card_id,
            "approved": true,
            "decided_by": "human_operator"
        })
        .to_string();
        let approve_resp = raw_request_with_body(
            &h,
            "POST",
            "/api/approvals/decide",
            &[bearer(&h), ("Content-Type", "application/json".to_string())],
            &approve_body,
        )
        .await;

        let deny_body = json!({
            "id": card2.card_id,
            "approved": false,
            "decided_by": "human_operator"
        })
        .to_string();
        let deny_resp = raw_request_with_body(
            &h,
            "POST",
            "/api/approvals/decide",
            &[bearer(&h), ("Content-Type", "application/json".to_string())],
            &deny_body,
        )
        .await;

        match agent_android_core::verify_current_process_not_agent_descendant() {
            Ok(_) => {
                assert_eq!(approve_resp.status, 200);
                let aj = approve_resp.json();
                assert_eq!(aj["ok"], true);
                assert_eq!(aj["card"]["status"], "decided");
                assert_eq!(aj["card"]["decision"], "allow_once");

                assert_eq!(deny_resp.status, 200);
                let dj = deny_resp.json();
                assert_eq!(dj["ok"], true);
                assert_eq!(dj["card"]["status"], "decided");
                assert_eq!(dj["card"]["decision"], "deny");

                // Self-approval via active_agent_pids.json must fail closed with 403 OPERATOR_ONLY.
                let card3 = broker.request_approval(
                    "sess-1",
                    "mock-001",
                    "lease-1",
                    "android_act",
                    &json!({"action": "back"}),
                    "Approve self-approval check",
                    Some(60),
                    false,
                );
                let me = std::process::id();
                agent_android_core::register_active_agent_pids_in_dir(&rt_dir, me).unwrap();
                let self_body = json!({
                    "id": card3.card_id,
                    "approved": true,
                    "decided_by": "human_operator"
                })
                .to_string();
                let self_resp = raw_request_with_body(
                    &h,
                    "POST",
                    "/api/approvals/decide",
                    &[bearer(&h), ("Content-Type", "application/json".to_string())],
                    &self_body,
                )
                .await;
                assert_eq!(self_resp.status, 403);
                assert_eq!(self_resp.json()["error"], "OPERATOR_ONLY");
                let _ = agent_android_core::unregister_active_agent_pids_in_dir(&rt_dir, &[me]);
            }
            Err(_) => {
                assert_eq!(approve_resp.status, 403);
                assert_eq!(approve_resp.json()["error"], "OPERATOR_ONLY");
                assert_eq!(deny_resp.status, 403);
                assert_eq!(deny_resp.json()["error"], "OPERATOR_ONLY");
            }
        }

        // 5. Viewer HTML includes interactive Approval Cards UI & WebCodecs pipeline
        let viewer = raw_request(&h, "GET", "/", &[bearer(&h)]).await;
        assert_eq!(viewer.status, 200);
        let html = viewer.text();
        assert!(html.contains("/api/approvals"));
        assert!(html.contains("/api/approvals/decide"));
        assert!(html.contains("VideoDecoder"));
        assert!(html.contains("EncodedVideoChunk"));
        assert!(html.contains("frame.close()"));
        assert!(html.contains("/ws/video"));

        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn aavf_envelope_channel_bridge_and_ws_video_webcodecs_e2e() {
        // 1. AAVF binary envelope roundtrip + validation
        let pkt = VideoPacket::keyframe(VideoCodec::H264, 123_456, vec![0, 0, 0, 1, 0x65, 0x88]);
        let raw = pkt.encode_envelope();
        assert_eq!(&raw[..4], b"AAVF");
        let decoded = VideoPacket::decode_envelope(&raw).unwrap();
        assert_eq!(decoded, pkt);
        assert!(VideoPacket::decode_envelope(&raw[..10]).is_err());
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(VideoPacket::decode_envelope(&bad_magic).is_err());
        let mut bad_codec = raw.clone();
        bad_codec[4] = 99;
        assert!(VideoPacket::decode_envelope(&bad_codec).is_err());

        // 2. ChannelVideoBridge caches codec config for late subscribers & tracks live subscribers
        let bridge = ChannelVideoBridge::new(VideoCodec::H264, 16);
        bridge.set_codec_string("avc1.640028");
        let cfg_pkt = VideoPacket::config(
            VideoCodec::H264,
            0,
            vec![0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28],
        );
        assert!(bridge.publish(cfg_pkt.clone()));

        let tmp = tempfile::tempdir().unwrap();
        let backend = agent_android_core::MockAndroidBackend::new();
        let client = Arc::new(AndroidClient::with_backend(
            Arc::new(backend.clone()),
            None,
            false,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        ));
        let handle = start_mirror_with_video(
            client.clone(),
            MirrorConfig::default(),
            Some(bridge.clone()),
        )
        .await
        .unwrap();
        let h = Harness {
            handle,
            backend,
            client,
            _dir: tmp,
        };

        // 3. /api/status reports codec, transport_mode, and 0 subscribers initially
        let st0 = raw_request(&h, "GET", "/api/status", &[bearer(&h)])
            .await
            .json();
        assert_eq!(st0["video_codec"], "h264");
        assert_eq!(st0["video_codec_string"], "avc1.640028");
        assert_eq!(st0["video_subscribers"], 0);
        assert_eq!(st0["transport_mode"], "webcodecs_nal");

        // 4. /ws/video rejects unauthenticated & foreign-origin upgrades
        async fn connect_ws_video(
            h: &Harness,
            with_token: bool,
            origin: Option<&str>,
        ) -> Result<(TcpStream, Vec<u8>), u16> {
            let port = h.handle.local_addr().port();
            let target = if with_token {
                format!("/ws/video?token={}", h.handle.token())
            } else {
                "/ws/video".to_string()
            };
            let mut req = format!(
                "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            );
            if let Some(o) = origin {
                req.push_str(&format!("Origin: {o}\r\n"));
            }
            req.push_str("\r\n");
            let mut s = TcpStream::connect(h.handle.local_addr()).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let split = loop {
                if let Some(p) = find_subsequence(&buf, b"\r\n\r\n") {
                    break p;
                }
                let n = s.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..split]).into_owned();
            let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
            if status != 101 {
                Err(status)
            } else {
                Ok((s, buf[split + 4..].to_vec()))
            }
        }

        assert_eq!(connect_ws_video(&h, false, None).await.err(), Some(401));
        assert_eq!(
            connect_ws_video(&h, true, Some("https://evil.example"))
                .await
                .err(),
            Some(403)
        );

        // 5. Authenticated /ws/video receives hello, tracks subscriber count, and replays cached config before first keyframe
        let (mut s, mut buf) = connect_ws_video(&h, true, None).await.unwrap();
        let hello = next_ws_frame(&mut s, &mut buf, Duration::from_secs(5))
            .await
            .expect("expected hello frame");
        assert_eq!(hello.opcode, WS_OP_TEXT);
        let hello_json: Value = serde_json::from_slice(&hello.payload).unwrap();
        assert_eq!(hello_json["type"], "hello");
        assert_eq!(hello_json["transport"], "webcodecs");

        let st1 = raw_request(&h, "GET", "/api/status", &[bearer(&h)])
            .await
            .json();
        assert_eq!(st1["video_subscribers"], 1);

        // Publishing the first keyframe causes the server to replay the cached config packet ahead of the keyframe.
        assert!(bridge.publish(pkt.clone()));
        let mut saw_cfg = false;
        let mut saw_kf = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !(saw_cfg && saw_kf) {
            let left = deadline.saturating_duration_since(Instant::now());
            let f = next_ws_frame(&mut s, &mut buf, left)
                .await
                .expect("expected config + keyframe");
            if f.opcode == WS_OP_BINARY {
                let p = VideoPacket::decode_envelope(&f.payload).unwrap();
                if (p.flags & VIDEO_FLAG_CONFIG) != 0 {
                    assert_eq!(p.payload, cfg_pkt.payload);
                    saw_cfg = true;
                } else if (p.flags & VIDEO_FLAG_KEYFRAME) != 0 {
                    assert_eq!(p.pts_us, 123_456);
                    saw_kf = true;
                }
            }
        }

        // 6. Privacy curtain engages on FLAG_SECURE and suppresses video packets afterwards
        h.backend.state.lock().unwrap().flag_secure = true;
        let mut saw_curtain = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !saw_curtain {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(f) = next_ws_frame(&mut s, &mut buf, left).await else {
                break;
            };
            if f.opcode == WS_OP_TEXT {
                let v: Value = serde_json::from_slice(&f.payload).unwrap();
                if v["type"] == "curtain" && v["reason"] == "flag_secure" {
                    saw_curtain = true;
                }
            }
        }
        assert!(saw_curtain, "expected curtain notification on /ws/video");

        let secret_delta =
            VideoPacket::delta(VideoCodec::H264, 200_000, vec![0, 0, 0, 1, 0x41, 0x99]);
        assert!(bridge.publish(secret_delta));
        let quiet = Instant::now() + Duration::from_millis(400);
        while let Some(f) = next_ws_frame(
            &mut s,
            &mut buf,
            quiet.saturating_duration_since(Instant::now()),
        )
        .await
        {
            if f.opcode == WS_OP_BINARY {
                let p = VideoPacket::decode_envelope(&f.payload).unwrap();
                assert_ne!(p.pts_us, 200_000, "video leaked during FLAG_SECURE curtain");
            }
        }

        drop(s);
        tokio::time::sleep(Duration::from_millis(60)).await;
        h.handle.shutdown().await;
    }

    #[tokio::test]
    async fn mpa_video_bridge_connects_voxl_mpa_hub_to_live_mirror_demand_driven() {
        use agent_android_protocol::mpa_pipe::{EncodedVideoUnit, MpaCodec, MpaPipeHub};

        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let bridge = MpaVideoBridge::new(ch.clone(), VideoCodec::H264);
        bridge.set_codec_string("avc1.42001e");

        assert_eq!(ch.subscriber_count(), 0);
        let mut sub = bridge.subscribe();
        bridge.set_demand(true);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ch.subscriber_count(), 1);

        bridge.request_keyframe();
        assert!(ch.needs_idr());

        let sps = vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e];
        let idr = vec![0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00];
        let _ = ch.publish(EncodedVideoUnit::classify(
            MpaCodec::H264,
            0,
            sps.clone(),
            false,
            false,
        ));
        let _ = ch.publish(EncodedVideoUnit::classify(
            MpaCodec::H264,
            33_333,
            idr.clone(),
            false,
            false,
        ));

        let p1 = tokio::time::timeout(Duration::from_secs(2), sub.rx.recv())
            .await
            .unwrap()
            .unwrap();
        let p2 = tokio::time::timeout(Duration::from_secs(2), sub.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(p1.is_config());
        assert_eq!(p1.payload, sps);
        assert!(p2.is_keyframe());
        assert_eq!(p2.pts_us, 33_333);

        bridge.set_demand(false);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ch.subscriber_count(), 0);
    }

    #[tokio::test]
    async fn mpa_video_bridge_drop_aborts_pump_task() {
        use agent_android_protocol::mpa_pipe::MpaPipeHub;

        let hub = MpaPipeHub::new();
        let ch = hub.channel("video_drop_test");
        let bridge = MpaVideoBridge::new(ch.clone(), VideoCodec::H264);
        bridge.set_demand(true);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ch.subscriber_count(), 1);
        drop(bridge);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(ch.subscriber_count(), 0);
    }

    #[tokio::test]
    async fn read_request_enforces_single_total_deadline_against_slowloris() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            for chunk in [
                b"GET / ".as_slice(),
                b"HTTP/1.1\r\n",
                b"Host: 127.0.0.1\r\n",
            ] {
                let _ = s.write_all(chunk).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let (mut srv_stream, _) = listener.accept().await.unwrap();
        let err = read_request_with_deadline(&mut srv_stream, Duration::from_millis(120))
            .await
            .unwrap_err();
        assert_eq!(err.status, 408);
        client_task.abort();
    }

    #[tokio::test]
    async fn mirror_approvals_decide_validates_passkey_and_mints_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let broker = client.approval_broker().clone();
        let card = broker.request_approval(
            "sess-mirror",
            "mock-device",
            "lease-1",
            "act",
            &json!({ "action": "tap", "label": "Confirm" }),
            "Tap Confirm button",
            Some(60_000),
            false,
        );
        let h = start_mirror(client, MirrorConfig::default()).await.unwrap();

        // Direct HTTP POST with real body for malformed passkey_assertion -> 400 INVALID_PARAMS
        let mut s = TcpStream::connect(h.local_addr()).await.unwrap();
        let body =
            json!({ "id": card.card_id, "approved": true, "passkey_assertion": "not-an-object" })
                .to_string();
        let req = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            h.local_addr(),
            h.token(),
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(resp_s.starts_with("HTTP/1.1 400"), "{resp_s}");

        // Approve with package -> returns 200 with receipt (or 403 OPERATOR_ONLY if run under agent lineage)
        let mut s2 = TcpStream::connect(h.local_addr()).await.unwrap();
        let body2 = json!({
            "id": card.card_id,
            "approved": true,
            "package": "com.android.settings",
            "control_epoch": 0
        })
        .to_string();
        let req2 = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body2}",
            h.local_addr(),
            h.token(),
            body2.len()
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_s = String::from_utf8_lossy(&resp2);
        if resp2_s.starts_with("HTTP/1.1 200") {
            let (_, json_body) = resp2_s.split_once("\r\n\r\n").unwrap();
            let v: Value = serde_json::from_str(json_body).unwrap();
            assert_eq!(v["ok"], true);
            assert!(
                v["receipt"]["receipt_id"].as_str().is_some(),
                "expected minted receipt: {v}"
            );
            assert_eq!(v["receipt"]["package"], "com.android.settings");
        } else {
            assert!(resp2_s.starts_with("HTTP/1.1 403"), "{resp2_s}");
        }

        h.shutdown().await;
    }

    // ----- hardening: synthetic boundary / fuzz-shaped cases -----

    #[test]
    fn ws_decode_empty_and_truncated_inputs_need_more_bytes() {
        for buf in [&b""[..], &b"\x81"[..]] {
            assert_eq!(decode_ws_frame(buf, 1024, false), Ok(None));
        }
        // Extended-length and mask bytes cut short also wait for more input.
        assert_eq!(decode_ws_frame(&[0x82, 126, 0], 1024, false), Ok(None));
        assert_eq!(decode_ws_frame(&[0x82, 127, 0, 0, 0], 1024, false), Ok(None));
        assert_eq!(decode_ws_frame(&[0x82, 0x81, 1, 2], 1024, false), Ok(None));
    }

    #[test]
    fn ws_decode_rejects_oversized_and_reserved_lengths() {
        // 64-bit length with MSB set is a protocol error, not an overflow.
        let mut f = vec![0x82, 127];
        f.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(decode_ws_frame(&f, usize::MAX, false), Err(WsError::Protocol));
        // 64-bit length one past the payload budget (no overflow in `pos + len`).
        // 63-bit length far past the payload budget is TooLarge (never wraps).
        let mut g = vec![0x82, 127];
        g.extend_from_slice(&((1u64 << 63) - 1).to_be_bytes());
        assert_eq!(decode_ws_frame(&g, 1024, false), Err(WsError::TooLarge));
        // Zero budget rejects any non-empty payload.
        let enc = encode_ws_frame(WS_OP_BINARY, b"x");
        assert_eq!(decode_ws_frame(&enc, 0, false), Err(WsError::TooLarge));
        assert_eq!(
            decode_ws_frame(&encode_ws_frame(WS_OP_BINARY, b""), 0, false).unwrap(),
            Some((
                WsFrame { fin: true, opcode: WS_OP_BINARY, payload: Vec::new() },
                2
            ))
        );
    }

    #[test]
    fn ws_frame_roundtrip_boundary_lengths() {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let enc = encode_ws_frame(WS_OP_BINARY, &payload);
            let (f, used) = decode_ws_frame(&enc, 1 << 20, false).unwrap().unwrap();
            assert_eq!(f.payload, payload, "len={len}");
            assert_eq!(used, enc.len(), "len={len}");
            // Every proper prefix needs more bytes (except the empty frame).
            if len > 0 {
                assert_eq!(decode_ws_frame(&enc[..enc.len() - 1], 1 << 20, false), Ok(None));
            }
        }
        // Trailing bytes belong to the next frame; `used` must not over-consume.
        let mut two = encode_ws_frame(WS_OP_TEXT, b"hi");
        two.extend_from_slice(&encode_ws_frame(WS_OP_TEXT, b"yo"));
        let (f, used) = decode_ws_frame(&two, 1024, false).unwrap().unwrap();
        assert_eq!(f.payload, b"hi");
        assert_eq!(used, 4);
    }

    #[test]
    fn bearer_token_parsing_is_unicode_safe() {
        let req_with = |auth: &str, query: &str| Request {
            method: "GET".into(),
            path: "/".into(),
            query: query.to_string(),
            headers: vec![("authorization".into(), auth.to_string())],
            body: Vec::new(),
        };
        // Multi-byte char straddling byte 7: must not panic, falls back to query.
        assert_eq!(req_with("Bearéé token", "token=qq").bearer_or_query_token().as_deref(), Some("qq"));
        // Bare "Bearer " trims to "Bearer" (no scheme space left) -> falls back to query.
        assert_eq!(req_with("Bearer ", "token=q").bearer_or_query_token().as_deref(), Some("q"));
        assert_eq!(req_with("bearer abc", "").bearer_or_query_token().as_deref(), Some("abc"));
        assert_eq!(req_with("BEARER  spaced ", "").bearer_or_query_token().as_deref(), Some("spaced"));
        assert_eq!(req_with("Basic abc", "token=q").bearer_or_query_token().as_deref(), Some("q"));
        assert_eq!(req_with("Bearer", "token=q").bearer_or_query_token().as_deref(), Some("q"));
        // Korean (3-byte) header value: byte 7 lands mid-char.
        assert_eq!(req_with("Bearer한글", "").bearer_or_query_token(), None);
    }

    #[test]
    fn ct_eq_and_token_edges() {
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"\x00\xff", b"\x00\xff"));
        assert!(!ct_eq(b"\x00\xff", b"\x00\xfe"));
        for _ in 0..16 {
            let t = generate_session_token().unwrap();
            assert_eq!(t.len(), 64);
            assert!(t.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn video_envelope_roundtrip_and_rejects_truncated_variants() {
        for payload_len in [0usize, 1, 257] {
            let p = VideoPacket::keyframe(
                VideoCodec::H264,
                0x0102_0304_0506_0708,
                (0..payload_len).map(|i| (i % 251) as u8).collect(),
            );
            let raw = p.encode_envelope();
            assert_eq!(VideoPacket::decode_envelope(&raw).unwrap(), p, "len={payload_len}");
        }
        let raw = VideoPacket::config(VideoCodec::Av1, 9, b"cfg".to_vec()).encode_envelope();
        assert!(VideoPacket::decode_envelope(&raw[..raw.len() - 1]).is_err());
        assert!(VideoPacket::decode_envelope(&[]).is_err());
        assert!(VideoPacket::decode_envelope(&raw[..VIDEO_ENVELOPE_HEADER_LEN - 1]).is_err());
        let mut two_flag = raw.clone();
        two_flag[5] = VIDEO_FLAG_CONFIG | VIDEO_FLAG_KEYFRAME;
        assert_eq!(VideoPacket::decode_envelope(&two_flag), Err(VideoEnvelopeError::BadFlags(two_flag[5])));
        let mut no_flag = raw.clone();
        no_flag[5] = 0;
        assert!(VideoPacket::decode_envelope(&no_flag).is_err());
        let mut big = raw.clone();
        big[16..20].copy_from_slice(&((MAX_VIDEO_PAYLOAD + 1) as u32).to_be_bytes());
        assert_eq!(VideoPacket::decode_envelope(&big), Err(VideoEnvelopeError::TooLarge));
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(VideoPacket::decode_envelope(&trailing), Err(VideoEnvelopeError::LengthMismatch));
    }

    #[test]
    fn host_port_and_origin_edges() {
        assert!(!host_header_allowed("", 8080));
        assert!(!host_header_allowed("127.0.0.1:99999", 8080));
        assert!(!host_header_allowed("127.0.0.1:abc", 8080));
        assert!(!host_header_allowed("127.0.0.1:", 8080));
        assert!(!host_header_allowed("[::1", 8080));
        assert!(!host_header_allowed("[::1]x", 8080));
        assert!(!host_header_allowed("[::1]:", 8080));
        assert!(host_header_allowed("LOCALHOST:8080", 8080));
        assert!(host_header_allowed("127.0.0.1", 80));
        assert!(!origin_header_allowed("http://127.0.0.1:8080/path", 8080));
        assert!(!origin_header_allowed("http://user@127.0.0.1:8080", 8080));
        assert!(validate_loopback_bind("   ").is_err());
        assert!(validate_loopback_bind(" 127.0.0.1 ").is_ok());
        assert!(validate_loopback_bind("[::1]").is_ok());
        // Bracket trimming is liberal (`[[::1]]` bare-parses as `::1`); it still only
        // ever yields a loopback IP, so acceptance here is fail-safe.
        assert!(validate_loopback_bind("[[::1]]").is_ok());
    }

    #[test]
    fn backpressure_boundary_and_overflow_edges() {
        let mut bp = MirrorBackpressure::with_limits(0, 0, Duration::ZERO);
        // max_frames clamps to 1; zero byte budget still rejects a 1-byte frame.
        assert!(!bp.try_reserve(1));
        assert!(bp.try_reserve(0));
        assert!(bp.ack());
        assert!(!bp.try_reserve(usize::MAX));
        // Saturating byte accounting: a second reserve at the ceiling cannot wrap.
        let mut bp2 =
            MirrorBackpressure::with_limits(2, usize::MAX, Duration::from_secs(60));
        assert!(bp2.try_reserve(usize::MAX));
        assert!(bp2.try_reserve(1), "saturated budget must not wrap to a small value");
        assert!(!bp2.try_reserve(0), "frame window of 2 is full");
        assert!(bp2.ack() && bp2.ack());
        assert_eq!(bp2.in_flight_bytes(), 0);
    }

    #[test]
    fn fps_meter_empty_and_single_stamp() {
        let m = FpsMeter::default();
        assert_eq!(m.fps(), 0.0);
        m.record();
        assert_eq!(m.fps(), 0.0);
        m.record();
        assert!(m.fps() >= 0.0);
    }

    #[test]
    fn curtain_evaluates_unicode_and_malformed_status() {
        for bad in [json![null], json![42], json![""], json![{"flag_secure": "yes"}], json![{"locked": 1}]] {
            let c = evaluate_privacy_curtain(&bad, &[]);
            // Non-object fails closed; wrong-typed bools are not truthy.
            if bad.is_object() { assert!(!c.active, "{bad}"); } else { assert!(c.active, "{bad}"); }
        }
        let s = json!({"foreground_package": "com.example.앱", "visible_packages": ["com.example.앱"]});
        let c = evaluate_privacy_curtain(&s, &["com.example.앱".to_string()]);
        assert!(c.active);
        assert_eq!(c.foreground_package.as_deref(), Some("com.example.앱"));
        let empty_prefix = evaluate_privacy_curtain(&clean_status(), &["".to_string(), "  ".to_string()]);
        assert!(!empty_prefix.active, "empty prefixes must never match everything");
    }
}
