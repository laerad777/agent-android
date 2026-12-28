//! Embedded clean-room MIT `agent-android-helper.dex` `app_process` bridge.
//!
//! Runs under Android `shell` (UID 2000) in `/data/local/tmp/agent-android-helper.dex`
//! with **zero APK installation**, providing:
//! 1. Fast multi-window `UiAutomation` AX dumps (`waitForIdle=0`, TalkBack-safe, API 34+
//!    `clearCache()`, Compose `testTag`, 2.5s bounded connect detecting `UIAUTOMATION_CONFLICT`).
//! 2. Shell-context `IClipboard` + Samsung One UI `semclipboard` get/set for IME-safe Korean typing.
//! 3. `AccessibilityNodeInfo.ACTION_SET_TEXT` + read-back verification.
//! 4. `InputManager.injectInputEvent` (`inject_key`) for Android 8–16 modifier combos (`ctrl+a`).
//! 5. (rev 7) Flutter / Compose / WebView AX semantics ([`HelperNodeSemantics`]), the pipelined
//!    binary `fast_mode` hot path ([`HelperFastClient`]) on the authenticated control socket, and
//!    IME-safe `ime_paste` (helper-side clipboard snapshot -> paste -> restore in `finally`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, WriteHalf};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::adb::{AdbClient, complete_png, validate_remote_push_path};
use crate::audio::parse_secret_hex;
use crate::ax::parse_helper_ax_dump;
use crate::error::{ProtocolError, ProtocolResult};
use crate::process::{DEFAULT_PIPE_TAIL_BYTES, PipeTail, format_pipe_tails, spawn_pipe_drain};
use crate::stream::BoxedAdbStream;
use crate::types::{AxNode, HelperAxDump};

/// Helper protocol revision of the embedded DEX (`ping` reports it as `helper_rev`).
pub const HELPER_DEX_REV: u32 = 8;
/// First helper revision that speaks `fast_mode`, `ime_paste` and the v7 AX fields.
pub const HELPER_V7_MIN_REV: u32 = 7;
/// SHA-256 of `assets/agent-android-helper.dex` (rebuilt via `scripts/build_helper_dex.sh`).
pub const EMBEDDED_HELPER_DEX_SHA256: &str =
    "75df1fab5ea5439f2fc0da0c03ac5ceb4ceb8016dfe7b32f006a755457f6d07b";

/// Compiled clean-room MIT `agent-android-helper.dex` embedded directly in the binary.
pub const EMBEDDED_HELPER_DEX: &[u8] = include_bytes!("../assets/agent-android-helper.dex");
pub const HELPER_DEX_ENV: &str = "AGENT_ANDROID_HELPER_DEX";
pub const HELPER_REMOTE_DEX: &str = "/data/local/tmp/agent-android-helper.dex";
pub const HELPER_REMOTE_DEX_ENV: &str = "AGENT_ANDROID_REMOTE_DEX";
pub const HELPER_MAIN_CLASS: &str = "dev.agentandroid.helper.AgentHelper";
pub const HELPER_NICE_NAME: &str = "agent-android-helper";

/// SHA-256 hex digest of the embedded `agent-android-helper.dex`.
pub fn embedded_helper_dex_sha256() -> String {
    let mut h = Sha256::new();
    h.update(EMBEDDED_HELPER_DEX);
    format!("{:x}", h.finalize())
}

/// Materialize the helper DEX to a local path (honoring `AGENT_ANDROID_HELPER_DEX` override).
pub fn materialize_helper_dex(runtime_dir: &std::path::Path) -> ProtocolResult<PathBuf> {
    if let Ok(raw) = std::env::var(HELPER_DEX_ENV) {
        let p = PathBuf::from(raw.trim());
        if p.is_file() {
            return Ok(p);
        }
    }
    std::fs::create_dir_all(runtime_dir)?;
    let target = runtime_dir.join("agent-android-helper.dex");
    let expected = embedded_helper_dex_sha256();
    let needs_write = match std::fs::read(&target) {
        Ok(existing) => {
            let mut h = Sha256::new();
            h.update(&existing);
            format!("{:x}", h.finalize()) != expected
        }
        Err(_) => true,
    };
    if needs_write {
        let tmp = target.with_extension("dex.tmp");
        std::fs::write(&tmp, EMBEDDED_HELPER_DEX)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &target)?;
    }
    Ok(target)
}

fn extract_json_line(raw: &str) -> ProtocolResult<Value> {
    for line in raw.lines().rev() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if val.is_object() {
                    return Ok(val);
                }
            }
        }
    }
    Err(ProtocolError::coded(
        "HELPER_BAD_RESPONSE",
        format!(
            "No JSON object found in helper output: {:?}",
            raw.trim().chars().take(200).collect::<String>()
        ),
    ))
}

/// Resolve the remote DEX path on Android, honoring `AGENT_ANDROID_REMOTE_DEX` when valid.
pub fn resolve_remote_helper_dex() -> String {
    if let Ok(raw) = std::env::var(HELPER_REMOTE_DEX_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !trimmed.chars().any(char::is_whitespace)
            && validate_remote_push_path(trimmed).is_ok()
        {
            return trimmed.to_string();
        }
    }
    HELPER_REMOTE_DEX.to_string()
}

/// Build the `app_process` socket launch command with `--nice-name=agent-android-helper` placed
/// after `/` so AOSP `app_main` forwards it as nice-name rather than a VM option.
pub fn build_helper_socket_shell_cmd(remote_dex: &str, socket_name: &str) -> String {
    format!(
        "CLASSPATH={remote_dex} app_process / --nice-name={HELPER_NICE_NAME} {HELPER_MAIN_CLASS} --socket {socket_name} --require-auth --watchdog"
    )
}

/// Build the `app_process` `--once` invocation command with `--nice-name=agent-android-helper`.
pub fn build_helper_once_shell_cmd(remote_dex: &str, cmd: &str, payload: &str) -> String {
    if payload.is_empty() {
        format!(
            "CLASSPATH={remote_dex} app_process / --nice-name={HELPER_NICE_NAME} {HELPER_MAIN_CLASS} --once {cmd}"
        )
    } else {
        let b64 = B64.encode(payload.as_bytes());
        format!(
            "CLASSPATH={remote_dex} app_process / --nice-name={HELPER_NICE_NAME} {HELPER_MAIN_CLASS} --once {cmd} {b64}"
        )
    }
}

/// Parse `READY <socketName> [token]` printed by `AgentHelper --socket`.
pub fn parse_helper_ready_line(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("READY")?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.split_whitespace();
    let socket = parts.next()?.to_string();
    let token = parts.next().map(str::to_string);
    Some((socket, token))
}

struct HelperConn {
    socket_name: String,
    local_port: Option<u16>,
    child: Option<Child>,
    /// Kept open while `child` runs with `--watchdog` so Android 7+ `shell,v2` does not send
    /// `kIdCloseStdin` and self-terminate the persistent helper immediately after spawn.
    child_stdin: Option<tokio::process::ChildStdin>,
    shell_writer: Option<WriteHalf<BoxedAdbStream>>,
    stream: BufReader<BoxedAdbStream>,
    drain_tasks: Vec<JoinHandle<()>>,
}

impl Drop for HelperConn {
    fn drop(&mut self) {
        self.child_stdin = None;
        for task in self.drain_tasks.drain(..) {
            task.abort();
        }
    }
}

/// Returns `true` for helper commands that MUST NEVER fall back to `--once`: those that depend
/// on long-lived in-memory helper state (virtual displays, video/audio/input_fast streams, UHID
/// devices, `release_all`, target UID), which `--once` tears down in its `finally`, and those
/// that carry text, which `--once` would put on the `adb` command line.
pub(crate) fn helper_cmd_requires_persistent_socket(cmd: &str) -> bool {
    matches!(
        cmd,
        "vdisplay_create"
            | "vdisplay_capture"
            | "vdisplay_handoff"
            | "vdisplay_destroy"
            | "vdisplay_list"
            | "vdisplay_park"
            | "video_stream_start"
            | "video_stream_stop"
            | "video_request_sync"
            | "audio_stream_start"
            | "audio_stream_stop"
            | "input_fast_start"
            | "input_fast_stop"
            | "uhid_create"
            | "uhid_input"
            | "uhid_destroy"
            | "release_all"
            | "set_target_uid"
            | "set_text"
            | "set_text_ex"
            | "set_text_at"
            | "set_clipboard"
            | "ime_paste"
    )
}

/// Returns `true` only for strictly read-only, idempotent helper commands that are safe to
/// retry via `--once` after a transport failure. All mutating or unknown commands return `false`.
pub(crate) fn helper_cmd_is_read_only(cmd: &str) -> bool {
    matches!(
        cmd,
        "ping" | "dump" | "display_info" | "window_state" | "get_clipboard"
    )
}

fn format_dump_ax_payload(force_clear: bool, display_id: Option<u32>) -> String {
    let fc = if force_clear { 1 } else { 0 };
    match display_id {
        Some(d) => format!("{d} {fc}"),
        None => format!("-1 {fc}"),
    }
}

fn parse_helper_toasts(resp: &Value) -> Vec<String> {
    let Some(items) = resp.get("toasts").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = match item {
            Value::String(s) => s.trim(),
            Value::Object(map) => map.get("text").and_then(Value::as_str).unwrap_or("").trim(),
            _ => "",
        };
        if !text.is_empty() {
            out.push(text.to_string());
        }
    }
    out
}

/// Startup phase telemetry & two-tier `ServerWatchdog` status captured during
/// `HelperDexClient` push/spawn/auth/ping and parsed from the helper's `ping` response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStartupTimings {
    pub push_ms: u64,
    pub spawn_ms: u64,
    pub auth_ms: u64,
    pub ping_ms: u64,
    pub helper_init_ms: u64,
    pub helper_uiautomation_ms: u64,
    pub helper_socket_ms: u64,
    pub watchdog_active: bool,
    pub watchdog_beats: u64,
}

/// Parse `timings` (`init_ms`, `uiautomation_ms`, `socket_ms`) and watchdog fields
/// (`watchdog_active`, `watchdog_beats`) from a helper `ping` JSON reply into `timings`.
pub fn apply_helper_ping_timings(resp: &Value, timings: &mut HelperStartupTimings) {
    if let Some(t) = resp.get("timings").and_then(Value::as_object) {
        if let Some(v) = t.get("init_ms").and_then(Value::as_u64) {
            timings.helper_init_ms = v;
        }
        if let Some(v) = t.get("uiautomation_ms").and_then(Value::as_u64) {
            timings.helper_uiautomation_ms = v;
        }
        if let Some(v) = t.get("socket_ms").and_then(Value::as_u64) {
            timings.helper_socket_ms = v;
        }
    }
    if let Some(active) = resp.get("watchdog_active").and_then(Value::as_bool) {
        timings.watchdog_active = active;
    }
    if let Some(beats) = resp.get("watchdog_beats").and_then(Value::as_u64) {
        timings.watchdog_beats = beats;
    }
}

/// Manages `agent-android-helper.dex` in persistent socket mode with `--once` fallback.
#[derive(Clone)]
pub struct HelperDexClient {
    adb: AdbClient,
    serial: String,
    runtime_dir: PathBuf,
    pushed: Arc<Mutex<bool>>,
    conn: Arc<Mutex<Option<HelperConn>>>,
    timings: Arc<StdMutex<HelperStartupTimings>>,
    last_socket: Arc<StdMutex<Option<String>>>,
    last_secret: Arc<StdMutex<Option<[u8; 32]>>>,
    last_auth_token: Arc<StdMutex<Option<String>>>,
    dropped_sessions: Arc<AtomicU64>,
}

fn decode_helper_secret(token: &str) -> Option<[u8; 32]> {
    let trimmed = token.trim();
    if let Some(bytes) = parse_secret_hex(trimmed) {
        return Some(bytes);
    }
    let raw = trimmed.as_bytes();
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Some(out);
    }
    None
}

impl HelperDexClient {
    pub fn new(adb: AdbClient, serial: impl Into<String>, runtime_dir: PathBuf) -> Self {
        Self {
            adb,
            serial: serial.into(),
            runtime_dir,
            pushed: Arc::new(Mutex::new(false)),
            conn: Arc::new(Mutex::new(None)),
            timings: Arc::new(StdMutex::new(HelperStartupTimings::default())),
            last_socket: Arc::new(StdMutex::new(None)),
            last_secret: Arc::new(StdMutex::new(None)),
            last_auth_token: Arc::new(StdMutex::new(None)),
            dropped_sessions: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Snapshot of startup phase latencies & helper watchdog state.
    pub fn startup_timings(&self) -> HelperStartupTimings {
        *self.timings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Active control socket name (e.g. `agent_android_helper_<id>`) once connected.
    pub fn active_socket_name(&self) -> Option<String> {
        self.last_socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// How many sessions were discarded because a request on them failed. When this moves during
    /// a request, the session now open (if any) belongs to somebody else.
    pub fn dropped_sessions(&self) -> u64 {
        self.dropped_sessions.load(Ordering::SeqCst)
    }

    /// Active 32-byte binary channel handshake secret (never logged/serialized).
    pub fn active_secret_bytes(&self) -> Option<[u8; 32]> {
        *self.last_secret.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Access the underlying [`AdbClient`].
    pub fn adb(&self) -> &AdbClient {
        &self.adb
    }

    /// Target serial associated with this client.
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// Connect directly to an already-forwarded or mock loopback helper TCP socket (zero ADB).
    pub async fn connect_socket(addr: SocketAddr, timeout: Duration) -> ProtocolResult<Self> {
        Self::connect_socket_with_token(addr, None, timeout).await
    }

    /// Connect to a helper TCP socket and authenticate with `auth <token>\n` if provided.
    pub async fn connect_socket_with_token(
        addr: SocketAddr,
        auth_token: Option<&str>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let t0 = Instant::now();
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "HELPER_CONNECT_TIMEOUT",
                    format!("Timed out connecting to helper socket {addr}."),
                )
            })??;
        let _ = stream.set_nodelay(true);
        let client = Self::connect_stream_with_token(
            BoxedAdbStream::new(stream),
            &format!("direct:{addr}"),
            auth_token,
            timeout,
        )
        .await?;
        if let Ok(mut t) = client.timings.lock() {
            t.spawn_ms = t0.elapsed().as_millis() as u64;
        }
        Ok(client)
    }

    /// Attach to an already-open [`BoxedAdbStream`] (for example opened via
    /// [`crate::DirectAdbConnection::open_service`]) and authenticate with `auth <token>\n` if given.
    pub async fn connect_stream_with_token(
        stream: BoxedAdbStream,
        socket_label: &str,
        auth_token: Option<&str>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let t0 = Instant::now();
        let mut reader = BufReader::new(stream);
        let mut timings = HelperStartupTimings {
            spawn_ms: t0.elapsed().as_millis() as u64,
            ..HelperStartupTimings::default()
        };
        let mut secret_bytes = None;
        let stored_token = auth_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(ref tok) = stored_token {
            let auth_t0 = Instant::now();
            Self::authenticate_stream(&mut reader, tok, timeout).await?;
            timings.auth_ms = auth_t0.elapsed().as_millis() as u64;
            secret_bytes = decode_helper_secret(tok);
        }
        let conn = HelperConn {
            socket_name: socket_label.to_string(),
            local_port: None,
            child: None,
            child_stdin: None,
            shell_writer: None,
            stream: reader,
            drain_tasks: Vec::new(),
        };
        Ok(Self {
            adb: AdbClient::new(None),
            serial: String::new(),
            runtime_dir: PathBuf::new(),
            pushed: Arc::new(Mutex::new(true)),
            conn: Arc::new(Mutex::new(Some(conn))),
            timings: Arc::new(StdMutex::new(timings)),
            last_socket: Arc::new(StdMutex::new(Some(socket_label.to_string()))),
            last_secret: Arc::new(StdMutex::new(secret_bytes)),
            last_auth_token: Arc::new(StdMutex::new(stored_token)),
            dropped_sessions: Arc::new(AtomicU64::new(0)),
        })
    }

    async fn authenticate_stream(
        reader: &mut BufReader<BoxedAdbStream>,
        token: &str,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        let auth_cmd = format!("auth {token}\n");
        tokio::time::timeout(timeout, async {
            reader.get_mut().write_all(auth_cmd.as_bytes()).await?;
            reader.get_mut().flush().await?;
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(ProtocolError::coded(
                    "HELPER_AUTH_FAILED",
                    "Helper closed socket during auth handshake.",
                ));
            }
            let val: Value = serde_json::from_str(&line)?;
            if val.get("ok").and_then(Value::as_bool) != Some(true) {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("Helper rejected auth token.");
                return Err(ProtocolError::coded("HELPER_AUTH_FAILED", msg));
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "HELPER_AUTH_TIMEOUT",
                "Timed out during helper auth handshake.",
            )
        })?
    }

    pub async fn ensure_pushed(&self) -> ProtocolResult<()> {
        let mut pushed = self.pushed.lock().await;
        if *pushed {
            return Ok(());
        }
        let t0 = Instant::now();
        let local_dex = materialize_helper_dex(&self.runtime_dir)?;
        let remote_dex = resolve_remote_helper_dex();
        self.adb
            .push_file_readonly(
                &self.serial,
                &local_dex,
                &remote_dex,
                Duration::from_secs(15),
            )
            .await?;
        *pushed = true;
        if let Ok(mut t) = self.timings.lock() {
            t.push_ms = t0.elapsed().as_millis() as u64;
        }
        Ok(())
    }

    async fn start_conn(&self, timeout: Duration) -> ProtocolResult<HelperConn> {
        self.ensure_pushed().await?;
        let spawn_t0 = Instant::now();
        let remote_dex = resolve_remote_helper_dex();
        let short = Uuid::new_v4().simple().to_string();
        let socket_name = format!("agent_android_helper_{}", &short[..12]);
        let shell_cmd = build_helper_socket_shell_cmd(&remote_dex, &socket_name);

        let stdout_tail = PipeTail::new(DEFAULT_PIPE_TAIL_BYTES);
        let mut drain_tasks = Vec::new();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Option<String>>();

        let direct_first = self.adb.uses_direct_transport(&self.serial);
        let mut child: Option<Child> = None;
        let mut child_stdin: Option<tokio::process::ChildStdin> = None;
        let mut shell_writer: Option<WriteHalf<BoxedAdbStream>> = None;
        let mut stderr_tail: Option<PipeTail> = None;

        if direct_first {
            let shell_stream = self
                .adb
                .open_service_stream(&self.serial, &format!("shell:{shell_cmd}"), timeout)
                .await?;
            let (shell_read, shell_write) = tokio::io::split(shell_stream);
            shell_writer = Some(shell_write);
            drain_tasks.push(spawn_ready_drain(shell_read, stdout_tail.clone(), ready_tx));
        } else {
            match self.adb.adb_command() {
                Ok(mut cmd) => {
                    cmd.args(AdbClient::cli_target_args(&self.serial))
                        .args(["shell", &shell_cmd])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .kill_on_drop(true);
                    let mut spawned = cmd.spawn()?;
                    child_stdin = spawned.stdin.take();
                    if let Some(stdout) = spawned.stdout.take() {
                        drain_tasks.push(spawn_ready_drain(stdout, stdout_tail.clone(), ready_tx));
                    }
                    if let Some(stderr) = spawned.stderr.take() {
                        let (tail, h) = spawn_pipe_drain(stderr, DEFAULT_PIPE_TAIL_BYTES);
                        drain_tasks.push(h);
                        stderr_tail = Some(tail);
                    }
                    child = Some(spawned);
                }
                Err(err)
                    if err.code() == "ADB_NOT_FOUND"
                        && AdbClient::is_direct_tcp_target(&self.serial) =>
                {
                    let shell_stream = self
                        .adb
                        .open_service_stream(&self.serial, &format!("shell:{shell_cmd}"), timeout)
                        .await?;
                    let (shell_read, shell_write) = tokio::io::split(shell_stream);
                    shell_writer = Some(shell_write);
                    drain_tasks.push(spawn_ready_drain(shell_read, stdout_tail.clone(), ready_tx));
                }
                Err(err) => return Err(err),
            }
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let auth_token: Option<String> = match tokio::time::timeout_at(deadline, ready_rx).await {
            Ok(Ok(tok)) => tok,
            waited => {
                // The pipe closes a little before an exiting child can be reaped, so after EOF
                // wait for the exit instead of looking once.
                let exited = match child.as_mut() {
                    Some(c) if matches!(waited, Ok(Err(_))) => {
                        tokio::time::timeout_at(deadline, c.wait()).await.is_ok()
                    }
                    Some(c) => c.try_wait().ok().flatten().is_some(),
                    None => false,
                };
                if let Some(mut c) = child.take() {
                    let _ = c.kill().await;
                }
                drop(shell_writer.take());
                for t in drain_tasks {
                    t.abort();
                }
                let tails = format_pipe_tails(Some(&stdout_tail), stderr_tail.as_ref());
                return Err(ProtocolError::coded(
                    if exited {
                        "HELPER_START_FAILED"
                    } else {
                        "HELPER_START_TIMEOUT"
                    },
                    format!(
                        "{}{tails}",
                        if exited {
                            "Helper app_process exited before READY."
                        } else {
                            "Timed out waiting for agent-android-helper READY."
                        }
                    ),
                ));
            }
        };

        // Prefer direct service tunnel (`--direct-adb` `open_service` or TCP-5037 `localabstract:`),
        // falling back to ephemeral `forward_tcp` only when not in direct mode.
        let abstract_spec = format!("localabstract:{socket_name}");
        let (stream, local_port) = match self
            .adb
            .open_service_stream(&self.serial, &abstract_spec, Duration::from_secs(2))
            .await
        {
            Ok(s) => (s, None),
            Err(err) if self.adb.uses_direct_transport(&self.serial) => {
                drop(shell_writer.take());
                if let Some(mut c) = child.take() {
                    let _ = c.kill().await;
                }
                for t in drain_tasks {
                    t.abort();
                }
                return Err(err);
            }
            Err(_) => {
                let port = match self.adb.forward_tcp(&self.serial, &abstract_spec).await {
                    Ok(p) => p,
                    Err(e) => {
                        drop(shell_writer.take());
                        if let Some(mut c) = child.take() {
                            let _ = c.kill().await;
                        }
                        for t in drain_tasks {
                            t.abort();
                        }
                        return Err(e);
                    }
                };
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    TcpStream::connect(("127.0.0.1", port)),
                )
                .await
                {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        let _ = self.adb.remove_forward(&self.serial, port).await;
                        (BoxedAdbStream::new(s), None)
                    }
                    other => {
                        drop(shell_writer.take());
                        if let Some(mut c) = child.take() {
                            let _ = c.kill().await;
                        }
                        let _ = self.adb.remove_forward(&self.serial, port).await;
                        for t in drain_tasks {
                            t.abort();
                        }
                        let tails = format_pipe_tails(Some(&stdout_tail), stderr_tail.as_ref());
                        return Err(ProtocolError::coded(
                            "HELPER_START_TIMEOUT",
                            format!(
                                "Failed connecting to forwarded helper socket: {other:?}{tails}"
                            ),
                        ));
                    }
                }
            }
        };

        let spawn_elapsed = spawn_t0.elapsed().as_millis() as u64;
        let mut reader = BufReader::new(stream);
        let mut auth_elapsed = 0u64;
        let mut secret_bytes = None;
        if let Some(ref tok) = auth_token {
            let auth_t0 = Instant::now();
            if let Err(err) =
                Self::authenticate_stream(&mut reader, tok, Duration::from_secs(2)).await
            {
                drop(shell_writer.take());
                if let Some(mut c) = child.take() {
                    let _ = c.kill().await;
                }
                if let Some(p) = local_port {
                    let _ = self.adb.remove_forward(&self.serial, p).await;
                }
                for t in drain_tasks {
                    t.abort();
                }
                return Err(err);
            }
            auth_elapsed = auth_t0.elapsed().as_millis() as u64;
            secret_bytes = decode_helper_secret(tok);
        }

        let ping_t0 = Instant::now();
        let ping_res = tokio::time::timeout(Duration::from_millis(1500), async {
            reader.get_mut().write_all(b"ping\n").await?;
            reader.get_mut().flush().await?;
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Ok::<Option<Value>, std::io::Error>(None);
            }
            Ok(serde_json::from_str::<Value>(&line).ok())
        })
        .await;
        let ping_elapsed = ping_t0.elapsed().as_millis() as u64;

        let ping_val = match ping_res {
            Ok(Ok(Some(val))) if val.get("ok").and_then(Value::as_bool) == Some(true) => val,
            _ => {
                drop(shell_writer.take());
                if let Some(mut c) = child.take() {
                    let _ = c.kill().await;
                }
                if let Some(p) = local_port {
                    let _ = self.adb.remove_forward(&self.serial, p).await;
                }
                for t in drain_tasks {
                    t.abort();
                }
                let tails = format_pipe_tails(Some(&stdout_tail), stderr_tail.as_ref());
                return Err(ProtocolError::coded(
                    "HELPER_START_TIMEOUT",
                    format!("Helper ping handshake failed.{tails}"),
                ));
            }
        };

        if let Ok(mut t) = self.timings.lock() {
            t.spawn_ms = spawn_elapsed;
            t.auth_ms = auth_elapsed;
            t.ping_ms = ping_elapsed;
            apply_helper_ping_timings(&ping_val, &mut t);
        }
        if let Ok(mut sock) = self.last_socket.lock() {
            *sock = Some(socket_name.clone());
        }
        if let Ok(mut sec) = self.last_secret.lock() {
            *sec = secret_bytes;
        }
        if let Ok(mut tok_slot) = self.last_auth_token.lock() {
            *tok_slot = auth_token.clone();
        }

        Ok(HelperConn {
            socket_name,
            local_port,
            child,
            child_stdin,
            shell_writer,
            stream: reader,
            drain_tasks,
        })
    }

    async fn run_once(&self, cmd: &str, payload: &str, timeout: Duration) -> ProtocolResult<Value> {
        self.ensure_pushed().await?;
        let remote_dex = resolve_remote_helper_dex();
        let shell_cmd = build_helper_once_shell_cmd(&remote_dex, cmd, payload);
        let out = self.adb.shell(&self.serial, &[&shell_cmd], timeout).await?;
        extract_json_line(&out)
    }

    /// Send a command over the persistent socket (starting lazily), falling back to `--once`
    /// ONLY when safe (never for stateful socket-only commands, and never after a mutating write
    /// has already been sent over the wire).
    pub async fn request(
        &self,
        cmd: &str,
        payload: &str,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            match self.start_conn(timeout.min(Duration::from_secs(5))).await {
                Ok(c) => *guard = Some(c),
                Err(start_err) => {
                    drop(guard);
                    if self.serial.is_empty() || helper_cmd_requires_persistent_socket(cmd) {
                        return Err(start_err);
                    }
                    return self.run_once(cmd, payload, timeout).await;
                }
            }
        }
        let wire = if payload.is_empty() {
            format!("{cmd}\n")
        } else {
            format!("{cmd} {}\n", B64.encode(payload.as_bytes()))
        };

        let send_t0 = Instant::now();
        let mut write_started = false;
        let send_res: ProtocolResult<Value> = async {
            let Some(conn) = guard.as_mut() else {
                return Err(ProtocolError::coded(
                    "HELPER_NOT_STARTED",
                    "Helper connection was not initialized.",
                ));
            };
            let _ = &conn.socket_name;
            write_started = true;
            let line = tokio::time::timeout(timeout, async {
                conn.stream.get_mut().write_all(wire.as_bytes()).await?;
                conn.stream.get_mut().flush().await?;
                let mut line = String::new();
                let n = conn.stream.read_line(&mut line).await?;
                if n == 0 {
                    return Err(ProtocolError::coded("HELPER_EOF", "Helper socket EOF."));
                }
                Ok::<String, ProtocolError>(line)
            })
            .await
            .map_err(|_| {
                ProtocolError::coded("HELPER_TIMEOUT", format!("Helper `{cmd}` timed out."))
            })??;
            let val: Value = serde_json::from_str(&line)?;
            if !val.is_object() {
                return Err(ProtocolError::coded(
                    "HELPER_BAD_RESPONSE",
                    "Helper returned non-object JSON.",
                ));
            }
            Ok(val)
        }
        .await;

        match send_res {
            Ok(val) => {
                if cmd == "ping" {
                    if let Ok(mut t) = self.timings.lock() {
                        t.ping_ms = send_t0.elapsed().as_millis() as u64;
                        apply_helper_ping_timings(&val, &mut t);
                    }
                }
                Ok(val)
            }
            Err(err) => {
                // Drop `self.conn` mutex BEFORE awaiting teardown so concurrent `release_all` /
                // `close` callers are never blocked behind a hung socket shutdown.
                let old = guard.take();
                self.dropped_sessions.fetch_add(1, Ordering::SeqCst);
                drop(guard);
                if let Some(old) = old {
                    self.teardown_conn(old).await;
                }
                if self.serial.is_empty()
                    || helper_cmd_requires_persistent_socket(cmd)
                    || (write_started && !helper_cmd_is_read_only(cmd))
                {
                    return Err(err);
                }
                self.run_once(cmd, payload, timeout).await
            }
        }
    }

    /// Dump AX nodes across all displays using event-driven cache invalidation (`force_clear = false`).
    pub async fn dump_ax(
        &self,
        interactive_only: bool,
        include_empty: bool,
        timeout: Duration,
    ) -> ProtocolResult<Vec<AxNode>> {
        let (nodes, _toasts) = self
            .dump_ax_with_options(false, None, interactive_only, include_empty, timeout)
            .await?;
        Ok(nodes)
    }

    /// Dump AX nodes with explicit `force_clear` and optional `display_id` filter,
    /// returning enriched `HelperAxDump` (`nodes`, `ime_bounds`, `truncated`) and recent Toasts.
    pub async fn dump_ax_full(
        &self,
        force_clear: bool,
        display_id: Option<u32>,
        interactive_only: bool,
        include_empty: bool,
        timeout: Duration,
    ) -> ProtocolResult<(HelperAxDump, Vec<String>)> {
        let payload = format_dump_ax_payload(force_clear, display_id);
        let resp = self.request("dump", &payload, timeout).await?;
        let toasts = parse_helper_toasts(&resp);
        let dump = parse_helper_ax_dump(&resp, interactive_only, include_empty)?;
        Ok((dump, toasts))
    }

    /// Dump AX nodes with explicit `force_clear` and optional `display_id` filter,
    /// returning both parsed `AxNode`s and recent captured Toast strings (3.5s TTL).
    pub async fn dump_ax_with_options(
        &self,
        force_clear: bool,
        display_id: Option<u32>,
        interactive_only: bool,
        include_empty: bool,
        timeout: Duration,
    ) -> ProtocolResult<(Vec<AxNode>, Vec<String>)> {
        let (dump, toasts) = self
            .dump_ax_full(
                force_clear,
                display_id,
                interactive_only,
                include_empty,
                timeout,
            )
            .await?;
        Ok((dump.nodes, toasts))
    }

    /// Dump AX nodes (optionally scoped to `display_id`) alongside recent captured Toast strings
    /// (3.5s TTL), defaulting to event-driven cache invalidation (`force_clear = false`).
    pub async fn dump_ax_with_toasts(
        &self,
        display_id: Option<u32>,
        interactive_only: bool,
        include_empty: bool,
        timeout: Duration,
    ) -> ProtocolResult<(Vec<AxNode>, Vec<String>)> {
        self.dump_ax_with_options(false, display_id, interactive_only, include_empty, timeout)
            .await
    }

    /// Inject a native touch tap at `(x, y)` on optional `display_id` via `InputManager`.
    pub async fn inject_tap(
        &self,
        x: i32,
        y: i32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.inject_tap_with_hold(x, y, 40, display_id, timeout)
            .await
    }

    /// Inject a native touch tap or long-press (`hold_ms`) at `(x, y)` on optional `display_id`.
    pub async fn inject_tap_with_hold(
        &self,
        x: i32,
        y: i32,
        hold_ms: u32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let disp = display_id.unwrap_or(0);
        let payload = format!("{x} {y} {hold_ms} {disp}");
        let resp = self.request("inject_tap", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("INJECT_TAP_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("inject_tap failed"),
            ));
        }
        Ok(resp)
    }

    /// Inject a cubic-eased smooth drag / non-fling scroll via `InputManager` (zero scrcpy needed).
    #[allow(clippy::too_many_arguments)]
    pub async fn inject_drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        steps: usize,
        duration_ms: u32,
        hold_before_up_ms: u32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.inject_drag_with_hold_before_move(
            x1,
            y1,
            x2,
            y2,
            steps,
            duration_ms,
            hold_before_up_ms,
            0,
            display_id,
            timeout,
        )
        .await
    }

    /// Inject a cubic-eased smooth drag with an optional initial `hold_before_move_ms`
    /// (long-press-and-drag) via `InputManager`.
    #[allow(clippy::too_many_arguments)]
    pub async fn inject_drag_with_hold_before_move(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        steps: usize,
        duration_ms: u32,
        hold_before_up_ms: u32,
        hold_before_move_ms: u32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let disp = display_id.unwrap_or(0);
        let payload = if hold_before_move_ms > 0 {
            format!(
                "{x1} {y1} {x2} {y2} {steps} {duration_ms} {hold_before_up_ms} {disp} {hold_before_move_ms}"
            )
        } else {
            format!("{x1} {y1} {x2} {y2} {steps} {duration_ms} {hold_before_up_ms} {disp}")
        };
        let resp = self.request("inject_drag", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("INJECT_DRAG_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("inject_drag failed"),
            ));
        }
        Ok(resp)
    }

    /// Inject a native 2-finger multi-touch pinch/zoom/rotate gesture via `InputManager`.
    #[allow(clippy::too_many_arguments)]
    pub async fn inject_pinch(
        &self,
        cx: i32,
        cy: i32,
        start_radius: f64,
        end_radius: f64,
        rotate_deg: f64,
        steps: usize,
        duration_ms: u32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let disp = display_id.unwrap_or(0);
        let payload = format!(
            "{cx} {cy} {start_radius:.1} {end_radius:.1} {rotate_deg:.1} {steps} {duration_ms} {disp}"
        );
        let resp = self.request("inject_pinch", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("INJECT_PINCH_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("inject_pinch failed"),
            ));
        }
        Ok(resp)
    }

    /// Create an isolated, non-secure headless `VirtualDisplay` (Android 10+ / API 29+; API 34+ focus-isolated).
    pub async fn vdisplay_create(
        &self,
        width: u32,
        height: u32,
        dpi: u32,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = format!("{width} {height} {dpi}");
        let resp = self.request("vdisplay_create", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_create failed"),
            ));
        }
        Ok(resp)
    }

    /// Capture a PNG frame from a managed headless `VirtualDisplay`.
    pub async fn vdisplay_capture(
        &self,
        display_id: u32,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let resp = self
            .request("vdisplay_capture", &display_id.to_string(), timeout)
            .await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_capture failed"),
            ));
        }
        if let Some(b64) = resp.get("png_base64").and_then(Value::as_str) {
            if let Ok(png) = B64.decode(b64) {
                complete_png(&png)?;
            }
        }
        Ok(resp)
    }

    /// Hand off tasks from a virtual display onto display 0 for the human user.
    pub async fn vdisplay_handoff(
        &self,
        display_id: u32,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let resp = self
            .request("vdisplay_handoff", &display_id.to_string(), timeout)
            .await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_handoff failed"),
            ));
        }
        Ok(resp)
    }

    /// Cleanly remove all tasks on `display_id` and release the virtual display.
    pub async fn vdisplay_destroy(
        &self,
        display_id: u32,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let resp = self
            .request("vdisplay_destroy", &display_id.to_string(), timeout)
            .await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_destroy failed"),
            ));
        }
        Ok(resp)
    }

    /// List active managed headless virtual displays.
    pub async fn vdisplay_list(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("vdisplay_list", "", timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_list failed"),
            ));
        }
        Ok(resp)
    }

    /// Hide/park (`park=true`) or un-park (`park=false`) tasks on a virtual display non-destructively.
    pub async fn vdisplay_park(
        &self,
        display_id: u32,
        park: bool,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = format!("{display_id} {}", u8::from(park));
        let resp = self.request("vdisplay_park", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("VDISPLAY_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("vdisplay_park failed"),
            ));
        }
        Ok(resp)
    }

    /// Query live geometry/density/rotation/state for `display_id` via `IDisplayManager`.
    pub async fn display_info(&self, display_id: u32, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self
            .request("display_info", &display_id.to_string(), timeout)
            .await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("DISPLAY_NOT_FOUND"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("display_info failed"),
            ));
        }
        Ok(resp)
    }

    /// Query filtered authoritative `WindowManagerService` (and optionally `ActivityManagerService`)
    /// state over in-process Binder IPC (`window_state`, Helper DEX rev 8+), preserving all
    /// `FLAG_SECURE` / `mSecure=true` / `mCurrentFocus=` / `ResumedActivity` markers without
    /// spawning `adb shell dumpsys`.
    pub async fn window_state(
        &self,
        include_activities: bool,
        timeout: Duration,
    ) -> ProtocolResult<(String, String)> {
        let payload = if include_activities { "activities" } else { "" };
        let resp = self.request("window_state", payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("WINDOW_STATE_UNAVAILABLE"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("window_state failed"),
            ));
        }
        let windows = resp
            .get("windows")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let activities = resp
            .get("activities")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if windows.trim().is_empty() {
            return Err(ProtocolError::coded(
                "WINDOW_STATE_EMPTY",
                "Helper window_state returned empty window state; failing closed to dumpsys.",
            ));
        }
        Ok((windows, activities))
    }

    pub async fn get_clipboard(&self, timeout: Duration) -> ProtocolResult<String> {
        let resp = self.request("get_clipboard", "", timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("CLIPBOARD_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("get_clipboard failed"),
            ));
        }
        Ok(resp
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    pub async fn set_clipboard(&self, text: &str, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("set_clipboard", text, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("CLIPBOARD_ERROR"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("set_clipboard failed"),
            ));
        }
        Ok(resp)
    }

    pub async fn set_text(&self, text: &str, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("set_text", text, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("SET_TEXT_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("ACTION_SET_TEXT failed"),
            ));
        }
        Ok(resp)
    }

    /// Set or splice text on the editable AX node at `(x, y)` on `display_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_text_at(
        &self,
        x: i32,
        y: i32,
        text: &str,
        display_id: Option<u32>,
        clear: bool,
        max_text_length: Option<usize>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.set_text_ex(
            text,
            Some((x, y)),
            display_id,
            clear,
            max_text_length,
            timeout,
        )
        .await
    }

    /// Set or splice text on a node at `coords` or the focused input on `display_id`.
    pub async fn set_text_ex(
        &self,
        text: &str,
        coords: Option<(i32, i32)>,
        display_id: Option<u32>,
        clear: bool,
        max_text_length: Option<usize>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut body = serde_json::json!({
            "text": text,
            "clear": clear,
        });
        if let Some((x, y)) = coords {
            body["x"] = serde_json::json!(x);
            body["y"] = serde_json::json!(y);
        }
        if let Some(d) = display_id {
            body["display_id"] = serde_json::json!(d);
        }
        if let Some(max_len) = max_text_length {
            body["max_text_length"] = serde_json::json!(max_len);
        }
        let cmd = if coords.is_some() {
            "set_text_at"
        } else {
            "set_text_ex"
        };
        let resp = self.request(cmd, &body.to_string(), timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("SET_TEXT_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("set_text_at failed"),
            ));
        }
        Ok(resp)
    }

    /// Trigger `AccessibilityNodeInfo.ACTION_IME_ENTER` on the focused node (API 30+).
    pub async fn ime_enter(
        &self,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = display_id.map(i64::from).unwrap_or(-1).to_string();
        let resp = self.request("ime_enter", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("IME_ENTER_UNSUPPORTED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("ime_enter failed"),
            ));
        }
        Ok(resp)
    }

    /// Set a SeekBar / Slider value via `AccessibilityNodeInfo.ACTION_SET_PROGRESS`.
    /// Passing `None` for `coords` targets the focused range node.
    pub async fn set_progress(
        &self,
        coords: Option<(i32, i32)>,
        value: f32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let (x, y) = coords.unwrap_or((-1, -1));
        let disp = display_id.unwrap_or(0);
        let payload = format!("{x} {y} {value} {disp}");
        let resp = self.request("set_progress", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("NO_PROGRESS_NODE"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("set_progress failed"),
            ));
        }
        Ok(resp)
    }

    /// Set the target UID for `injectInputEventToTarget` on API 31+ (`None` clears it).
    pub async fn set_target_uid(
        &self,
        uid: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = uid.map(i64::from).unwrap_or(-1).to_string();
        let resp = self.request("set_target_uid", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("COMMAND_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("set_target_uid failed"),
            ));
        }
        Ok(resp)
    }

    pub async fn inject_key(
        &self,
        keycode: i32,
        metastate: i32,
        hold_ms: u32,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.inject_key_on_display(keycode, metastate, hold_ms, None, timeout)
            .await
    }

    /// Inject a hardware keycode (with optional modifier metastate) on optional `display_id`.
    pub async fn inject_key_on_display(
        &self,
        keycode: i32,
        metastate: i32,
        hold_ms: u32,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = match display_id {
            Some(d) => format!("{keycode} {metastate} {hold_ms} {d}"),
            None => format!("{keycode} {metastate} {hold_ms}"),
        };
        let resp = self.request("inject_key", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("INJECT_KEY_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("inject_key failed"),
            ));
        }
        Ok(resp)
    }

    /// Send `ping` to the helper and update [`HelperStartupTimings`] from the reply.
    pub async fn ping(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("ping", "", timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("HELPER_PING_FAILED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Helper ping failed"),
            ));
        }
        Ok(resp)
    }

    /// Control physical display power (`0` = off, `2` = normal on) on `display_id` (default `0`).
    ///
    /// Uses `helper-v3`'s `set_display_power "<0|2> <displayId>"` wire command.
    pub async fn set_display_power(
        &self,
        power_on: bool,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mode = if power_on { 2 } else { 0 };
        let disp = display_id.unwrap_or(0);
        let payload = format!("{mode} {disp}");
        let resp = self.request("set_display_power", &payload, timeout).await?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(ProtocolError::coded(
                resp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("DISPLAY_POWER_UNSUPPORTED"),
                resp.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("set_display_power failed"),
            ));
        }
        Ok(resp)
    }

    /// Validate and inject a multi-finger [`TouchPlan`](crate::gestures::TouchPlan) (`inject_touch_plan`).
    pub async fn inject_touch_plan(
        &self,
        plan: &crate::gestures::TouchPlan,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        plan.validate()
            .map_err(|msg| ProtocolError::coded("TOUCH_PLAN_INVALID", msg))?;
        self.inject_touch_plan_json(&plan.to_json_payload(), timeout)
            .await
    }

    /// Inject a multi-finger [`TouchPlan`](crate::gestures::TouchPlan) JSON payload (`inject_touch_plan`).
    pub async fn inject_touch_plan_json(
        &self,
        plan_json: &str,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let resp = self
            .request("inject_touch_plan", plan_json, timeout)
            .await?;
        require_ok(&resp, "TOUCH_PLAN_FAILED", "inject_touch_plan failed")?;
        Ok(resp)
    }

    /// Start the helper's Channel B H.264 video stream (`video_stream_start`).
    /// Returns the JSON reply (including `"socket"` e.g. `<ctl_socket>_video`).
    pub async fn video_stream_start(
        &self,
        max_size: u32,
        bit_rate: u32,
        max_fps: u32,
        display_id: Option<u32>,
        profile: &str,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let payload = serde_json::json!({
            "max_size": max_size,
            "bit_rate": bit_rate,
            "max_fps": max_fps,
            "display_id": display_id,
            "profile": profile,
        })
        .to_string();
        let resp = self
            .request("video_stream_start", &payload, timeout)
            .await?;
        require_ok(&resp, "VIDEO_STREAM_FAILED", "video_stream_start failed")?;
        Ok(resp)
    }

    /// Stop the helper's Channel B video stream (`video_stream_stop`).
    pub async fn video_stream_stop(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("video_stream_stop", "", timeout).await?;
        require_ok(&resp, "VIDEO_STREAM_FAILED", "video_stream_stop failed")?;
        Ok(resp)
    }

    /// Request an immediate IDR sync frame on the helper's video stream (`video_request_sync`).
    pub async fn video_stream_request_sync(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("video_request_sync", "", timeout).await?;
        require_ok(&resp, "VIDEO_STREAM_FAILED", "video_request_sync failed")?;
        Ok(resp)
    }

    /// Start the helper's audio capture channel (`audio_stream_start`).
    pub async fn audio_stream_start(
        &self,
        sample_rate: u32,
        channels: u16,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.audio_stream_start_with_source(
            sample_rate,
            channels.min(u8::MAX as u16) as u8,
            None,
            timeout,
        )
        .await
    }

    /// Start the helper's audio capture channel (`audio_stream_start`) with an optional source
    /// (`"mic"` or `"playback"`).
    pub async fn audio_stream_start_with_source(
        &self,
        sample_rate: u32,
        channels: u8,
        source: Option<&str>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut obj = serde_json::Map::new();
        obj.insert("sample_rate".to_string(), serde_json::json!(sample_rate));
        obj.insert("channels".to_string(), serde_json::json!(channels));
        if let Some(src) = source.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("source".to_string(), serde_json::json!(src));
        }
        let payload = Value::Object(obj).to_string();
        let resp = self
            .request("audio_stream_start", &payload, timeout)
            .await?;
        require_ok(&resp, "AUDIO_STREAM_FAILED", "audio_stream_start failed")?;
        Ok(resp)
    }

    /// Stop the helper's audio capture channel (`audio_stream_stop`).
    pub async fn audio_stream_stop(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("audio_stream_stop", "", timeout).await?;
        require_ok(&resp, "AUDIO_STREAM_FAILED", "audio_stream_stop failed")?;
        Ok(resp)
    }

    /// Start the helper's binary `InputFast` channel (`input_fast_start`).
    pub async fn input_fast_start(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("input_fast_start", "", timeout).await?;
        require_ok(&resp, "INPUT_FAST_FAILED", "input_fast_start failed")?;
        Ok(resp)
    }

    /// Stop the helper's binary `InputFast` channel (`input_fast_stop`).
    pub async fn input_fast_stop(&self, timeout: Duration) -> ProtocolResult<Value> {
        let resp = self.request("input_fast_stop", "", timeout).await?;
        require_ok(&resp, "INPUT_FAST_FAILED", "input_fast_stop failed")?;
        Ok(resp)
    }

    /// Create a virtual USB HID device on Android via `/dev/uhid` (`uhid_create`).
    pub async fn uhid_create(
        &self,
        id: u32,
        kind: &str,
        name: &str,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        self.uhid_create_on_display(id, kind, name, None, timeout)
            .await
    }

    /// Create a virtual USB HID device on Android via `/dev/uhid` (`uhid_create`), optionally
    /// associating it with `display_id` so `AgentHelper` binds input to that display.
    pub async fn uhid_create_on_display(
        &self,
        id: u32,
        kind: &str,
        name: &str,
        display_id: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut obj = serde_json::json!({
            "id": id,
            "kind": kind,
            "name": name,
        });
        if let Some(did) = display_id {
            obj["display_id"] = serde_json::json!(did);
        }
        let payload = obj.to_string();
        let resp = self.request("uhid_create", &payload, timeout).await?;
        require_ok(&resp, "UHID_FAILED", "uhid_create failed")?;
        Ok(resp)
    }

    /// Send a raw HID input report (`uhid_input`, hex-encoded bytes).
    pub async fn uhid_input(
        &self,
        id: u32,
        report: &[u8],
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut hex = String::with_capacity(report.len() * 2);
        for b in report {
            use std::fmt::Write;
            let _ = write!(hex, "{b:02x}");
        }
        let payload = serde_json::json!({
            "id": id,
            "hex": hex,
        })
        .to_string();
        let resp = self.request("uhid_input", &payload, timeout).await?;
        require_ok(&resp, "UHID_FAILED", "uhid_input failed")?;
        Ok(resp)
    }

    /// Destroy a virtual USB HID device (`uhid_destroy`).
    pub async fn uhid_destroy(&self, id: u32, timeout: Duration) -> ProtocolResult<Value> {
        let payload = serde_json::json!({ "id": id }).to_string();
        let resp = self.request("uhid_destroy", &payload, timeout).await?;
        require_ok(&resp, "UHID_FAILED", "uhid_destroy failed")?;
        Ok(resp)
    }

    /// IME-safe paste of `text` into the focused (or `coords`) editable node.
    ///
    /// The helper snapshots the current clipboard, sets `text`, performs `ACTION_PASTE`
    /// (falling back to `KEYCODE_PASTE`), and restores the snapshot in a `finally` block. The
    /// helper never echoes `text` back; only lengths / booleans are returned.
    pub async fn ime_paste(
        &self,
        text: &str,
        coords: Option<(i32, i32)>,
        display_id: Option<u32>,
        settle_ms: Option<u32>,
        timeout: Duration,
    ) -> ProtocolResult<ImePasteOutcome> {
        let resp = self
            .request(
                "ime_paste",
                &build_ime_paste_payload(text, coords, display_id, settle_ms),
                timeout,
            )
            .await?;
        parse_ime_paste_response(&resp)
    }

    /// Dump AX nodes plus rev-7 semantics ([`HelperNodeSemantics`]) aligned with `dump.nodes`.
    /// Older helpers (v6) yield heuristically inferred semantics instead of failing.
    pub async fn dump_ax_v7(
        &self,
        force_clear: bool,
        display_id: Option<u32>,
        interactive_only: bool,
        include_empty: bool,
        timeout: Duration,
    ) -> ProtocolResult<HelperAxDumpV7> {
        let payload = format_dump_ax_payload(force_clear, display_id);
        let resp = self.request("dump", &payload, timeout).await?;
        parse_helper_ax_dump_v7(&resp, interactive_only, include_empty)
    }

    async fn open_side_stream(
        &self,
        socket_label: &str,
        timeout: Duration,
        timeout_code: &str,
    ) -> ProtocolResult<BufReader<BoxedAdbStream>> {
        let stream = if let Some(addr_str) = socket_label.strip_prefix("direct:") {
            let addr: SocketAddr = addr_str.parse().map_err(|e| {
                ProtocolError::coded(
                    "HELPER_CONNECT_FAILED",
                    format!("Invalid direct helper socket address {addr_str:?}: {e}"),
                )
            })?;
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| {
                    ProtocolError::coded(
                        timeout_code,
                        "Timed out opening a side-channel helper socket.",
                    )
                })??;
            let _ = tcp.set_nodelay(true);
            BoxedAdbStream::new(tcp)
        } else {
            let abstract_spec = format!("localabstract:{socket_label}");
            self.adb
                .open_service_stream(&self.serial, &abstract_spec, timeout)
                .await?
        };
        let mut reader = BufReader::new(stream);
        let auth_token = self
            .last_auth_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ref tok) = auth_token {
            Self::authenticate_stream(&mut reader, tok, timeout).await?;
        }
        Ok(reader)
    }

    /// Open a dedicated, authenticated `fast_mode` connection to the running helper (rev 7+).
    ///
    /// Starts the helper lazily (via `ping`) when no control connection exists yet. Fails with
    /// `FAST_MODE_UNSUPPORTED` on helpers older than rev 7 so callers can fall back cleanly.
    pub async fn open_fast_channel(&self, timeout: Duration) -> ProtocolResult<HelperFastClient> {
        if self.active_socket_name().is_none() {
            self.ping(timeout).await?;
        }
        let label = self.active_socket_name().ok_or_else(|| {
            ProtocolError::coded(
                "FAST_MODE_UNSUPPORTED",
                "Helper is running in `--once` mode; no persistent socket for fast_mode.",
            )
        })?;
        let reader = self
            .open_side_stream(&label, timeout, "FAST_MODE_TIMEOUT")
            .await?;
        HelperFastClient::handshake(reader, timeout).await
    }

    async fn send_release_all_oob(
        &self,
        socket_label: &str,
        timeout: Duration,
    ) -> ProtocolResult<Value> {
        let mut reader = self
            .open_side_stream(socket_label, timeout, "RELEASE_ALL_TIMEOUT")
            .await?;
        let resp = tokio::time::timeout(timeout, async {
            reader.get_mut().write_all(b"release_all\n").await?;
            reader.get_mut().flush().await?;
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(ProtocolError::coded(
                    "RELEASE_ALL_FAILED",
                    "Helper closed out-of-band socket before answering release_all.",
                ));
            }
            let val: Value = serde_json::from_str(&line)?;
            Ok::<Value, ProtocolError>(val)
        })
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "RELEASE_ALL_TIMEOUT",
                "Timed out waiting for out-of-band release_all response.",
            )
        })??;
        let _ = reader.get_mut().shutdown().await;
        require_ok(&resp, "RELEASE_ALL_FAILED", "release_all failed")?;
        Ok(resp)
    }

    /// Release all active injected pointers and UHID input state (`release_all`, used by `estop`).
    ///
    /// Never queues behind an in-flight blocking helper command: if the primary control mutex is
    /// currently held, opens an ephemeral out-of-band connection to the helper socket (which
    /// `AgentHelper` handles before acquiring `commandLock`).
    pub async fn release_all(&self) -> ProtocolResult<Value> {
        let timeout = Duration::from_secs(2);
        if self.conn.try_lock().is_err()
            && let Some(socket_label) = self.active_socket_name()
        {
            return self.send_release_all_oob(&socket_label, timeout).await;
        }
        let resp = self.request("release_all", "", timeout).await?;
        require_ok(&resp, "RELEASE_ALL_FAILED", "release_all failed")?;
        Ok(resp)
    }

    fn clear_cached_session(&self) {
        if let Ok(mut sock) = self.last_socket.lock() {
            *sock = None;
        }
        if let Ok(mut sec) = self.last_secret.lock() {
            *sec = None;
        }
        if let Ok(mut tok) = self.last_auth_token.lock() {
            *tok = None;
        }
    }

    async fn teardown_conn(&self, mut conn: HelperConn) {
        self.clear_cached_session();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            let _ = conn.stream.get_mut().write_all(b"quit\n").await;
            let _ = conn.stream.get_mut().flush().await;
            let _ = conn.stream.get_mut().shutdown().await;
        })
        .await;
        drop(conn.child_stdin.take());
        if let Some(mut sw) = conn.shell_writer.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), sw.shutdown()).await;
        }
        for task in conn.drain_tasks.drain(..) {
            task.abort();
        }
        if let Some(mut child) = conn.child.take() {
            if tokio::time::timeout(Duration::from_millis(800), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
            }
        }
        if let Some(local_port) = conn.local_port {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                self.adb.remove_forward(&self.serial, local_port),
            )
            .await;
        }
    }

    /// Gracefully disconnect `AgentHelper` (`quit\n`) and remove forwarded TCP port.
    pub async fn close(&self) {
        let existing = self.conn.lock().await.take();
        self.clear_cached_session();
        if let Some(conn) = existing {
            self.teardown_conn(conn).await;
        }
    }
}

fn require_ok(resp: &Value, default_code: &str, default_msg: &str) -> ProtocolResult<()> {
    if resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(());
    }
    Err(ProtocolError::coded(
        resp.get("error")
            .and_then(Value::as_str)
            .unwrap_or(default_code),
        resp.get("message")
            .and_then(Value::as_str)
            .unwrap_or(default_msg),
    ))
}

fn spawn_ready_drain<R>(
    reader_src: R,
    tail_bg: PipeTail,
    ready_tx: tokio::sync::oneshot::Sender<Option<String>>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut reader = BufReader::new(reader_src);
        let mut ready_tx = Some(ready_tx);
        let mut buf = Vec::with_capacity(256);
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    tail_bg.push(&buf);
                    if let Some(tx) = ready_tx.take() {
                        let line = String::from_utf8_lossy(&buf);
                        if let Some((_sock, tok)) = parse_helper_ready_line(&line) {
                            let _ = tx.send(tok);
                            continue;
                        }
                        ready_tx = Some(tx);
                    }
                }
            }
        }
        let mut sink = [0u8; 2048];
        while let Ok(n) = reader.read(&mut sink).await {
            if n == 0 {
                break;
            }
            tail_bg.push(&sink[..n]);
        }
    })
}

/// Binary `InputFast` wire frame length (30 bytes big-endian, matching `AgentHelper.java`).
pub const INPUT_FAST_EVENT_LEN: usize = 30;
/// `InputFast` kind: pointer touch event.
pub const INPUT_FAST_KIND_TOUCH: u8 = 1;
/// `InputFast` kind: key event.
pub const INPUT_FAST_KIND_KEY: u8 = 2;
/// `InputFast` kind: release all active pointers.
pub const INPUT_FAST_KIND_RELEASE_ALL: u8 = 3;
/// `InputFast` action: down.
pub const INPUT_FAST_ACTION_DOWN: u8 = 0;
/// `InputFast` action: move.
pub const INPUT_FAST_ACTION_MOVE: u8 = 1;
/// `InputFast` action: up.
pub const INPUT_FAST_ACTION_UP: u8 = 2;
/// `InputFast` action: cancel.
pub const INPUT_FAST_ACTION_CANCEL: u8 = 3;
/// Fire-and-forget flag: helper does not send the 1-byte status reply (`0x00`/`0x01`).
pub const FLAG_NO_ACK: u32 = 0x01;

/// 30-byte big-endian binary event for the helper's `localabstract:<socket>_input` channel.
///
/// Layout (30 bytes BE):
/// `[0] kind: u8`, `[1..5] display_id: i32`, `[5..9] pointer_id: i32`, `[9] action: u8`,
/// `[10..14] x: f32`, `[14..18] y: f32`, `[18..22] pressure: f32`, `[22..26] meta: i32`,
/// `[26..30] flags: u32`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InputFastEvent {
    pub kind: u8,
    pub display_id: i32,
    pub pointer_id: i32,
    pub action: u8,
    pub x: f32,
    pub y: f32,
    pub pressure: f32,
    pub meta: i32,
    pub flags: u32,
}

impl InputFastEvent {
    /// Construct a touch event.
    pub fn touch(
        display_id: i32,
        pointer_id: i32,
        action: u8,
        x: f32,
        y: f32,
        pressure: f32,
        flags: u32,
    ) -> Self {
        Self {
            kind: INPUT_FAST_KIND_TOUCH,
            display_id,
            pointer_id,
            action,
            x,
            y,
            pressure,
            meta: 0,
            flags,
        }
    }

    /// Construct a key event (`pointer_id` carries the Android keycode).
    pub fn key(display_id: i32, keycode: i32, action: u8, meta: i32, flags: u32) -> Self {
        Self {
            kind: INPUT_FAST_KIND_KEY,
            display_id,
            pointer_id: keycode,
            action,
            x: 0.0,
            y: 0.0,
            pressure: 0.0,
            meta,
            flags,
        }
    }

    /// Construct a release-all safety event.
    pub fn release_all(display_id: i32, flags: u32) -> Self {
        Self {
            kind: INPUT_FAST_KIND_RELEASE_ALL,
            display_id,
            pointer_id: 0,
            action: INPUT_FAST_ACTION_CANCEL,
            x: 0.0,
            y: 0.0,
            pressure: 0.0,
            meta: 0,
            flags,
        }
    }

    /// UP and CANCEL of a touch or key, and RELEASE_ALL.
    pub fn is_release(&self) -> bool {
        self.kind == INPUT_FAST_KIND_RELEASE_ALL
            || (matches!(self.kind, INPUT_FAST_KIND_TOUCH | INPUT_FAST_KIND_KEY)
                && matches!(self.action, INPUT_FAST_ACTION_UP | INPUT_FAST_ACTION_CANCEL))
    }

    /// Encode into the 30-byte big-endian wire frame.
    pub fn encode_be(&self) -> [u8; INPUT_FAST_EVENT_LEN] {
        let mut out = [0u8; INPUT_FAST_EVENT_LEN];
        out[0] = self.kind;
        out[1..5].copy_from_slice(&self.display_id.to_be_bytes());
        out[5..9].copy_from_slice(&self.pointer_id.to_be_bytes());
        out[9] = self.action;
        out[10..14].copy_from_slice(&self.x.to_be_bytes());
        out[14..18].copy_from_slice(&self.y.to_be_bytes());
        out[18..22].copy_from_slice(&self.pressure.to_be_bytes());
        out[22..26].copy_from_slice(&self.meta.to_be_bytes());
        out[26..30].copy_from_slice(&self.flags.to_be_bytes());
        out
    }

    /// Decode a 30-byte big-endian wire frame.
    pub fn decode_be(buf: &[u8]) -> ProtocolResult<Self> {
        if buf.len() != INPUT_FAST_EVENT_LEN {
            return Err(ProtocolError::coded(
                "INPUT_FAST_BAD_FRAME",
                format!(
                    "InputFastEvent expects {INPUT_FAST_EVENT_LEN} bytes, got {}.",
                    buf.len()
                ),
            ));
        }
        Ok(Self {
            kind: buf[0],
            display_id: i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
            pointer_id: i32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]),
            action: buf[9],
            x: f32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]),
            y: f32::from_be_bytes([buf[14], buf[15], buf[16], buf[17]]),
            pressure: f32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]),
            meta: i32::from_be_bytes([buf[22], buf[23], buf[24], buf[25]]),
            flags: u32::from_be_bytes([buf[26], buf[27], buf[28], buf[29]]),
        })
    }
}

/// Persistent binary `InputFast` client (`localabstract:<socket>_input`, 32-byte secret handshake).
pub struct InputFastClient {
    stream: BoxedAdbStream,
    poisoned: bool,
}

impl std::fmt::Debug for InputFastClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputFastClient")
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl InputFastClient {
    /// Authenticate over an already-open stream by sending the 32 raw secret bytes.
    pub async fn from_stream(
        mut stream: BoxedAdbStream,
        secret: &[u8; 32],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        tokio::time::timeout(timeout, async {
            stream.write_all(secret).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "INPUT_FAST_TIMEOUT",
                "Timed out sending InputFast auth secret.",
            )
        })??;
        Ok(Self {
            stream,
            poisoned: false,
        })
    }

    /// Returns `true` if a prior write/read/timeout/batch-rejection left this stream desynchronized.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Connect to an InputFast loopback/forwarded TCP socket and send the 32-byte secret.
    pub async fn connect_tcp(
        addr: SocketAddr,
        secret: &[u8; 32],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "INPUT_FAST_TIMEOUT",
                    format!("Timed out connecting InputFast socket {addr}."),
                )
            })??;
        let _ = tcp.set_nodelay(true);
        Self::from_stream(BoxedAdbStream::new(tcp), secret, timeout).await
    }

    /// Connect to `localabstract:<socket_name>` via [`AdbClient::open_service_stream`]
    /// (works over `--direct-adb` serverless transport and TCP-5037 smart socket).
    pub async fn connect_localabstract(
        adb: &AdbClient,
        serial: &str,
        socket_name: &str,
        secret: &[u8; 32],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let service = if socket_name.starts_with("localabstract:") {
            socket_name.to_string()
        } else {
            format!("localabstract:{socket_name}")
        };
        let stream = adb.open_service_stream(serial, &service, timeout).await?;
        Self::from_stream(stream, secret, timeout).await
    }

    /// Send one 30-byte BE event and await the 1-byte ack unless `FLAG_NO_ACK` is set.
    pub async fn send(&mut self, event: &InputFastEvent, timeout: Duration) -> ProtocolResult<()> {
        if self.poisoned {
            return Err(ProtocolError::coded(
                "INPUT_FAST_POISONED",
                "InputFast stream is poisoned after a prior error; reconnect required.",
            ));
        }
        let frame = event.encode_be();
        let res = tokio::time::timeout(timeout, async {
            self.stream.write_all(&frame).await?;
            self.stream.flush().await?;
            if (event.flags & FLAG_NO_ACK) == 0 {
                let mut ack = [0u8; 1];
                self.stream.read_exact(&mut ack).await?;
                if ack[0] != 0 {
                    return Err(ProtocolError::coded(
                        "INPUT_FAST_FAILED",
                        format!(
                            "Helper InputFast rejected event with status 0x{:02x}.",
                            ack[0]
                        ),
                    ));
                }
            }
            Ok::<(), ProtocolError>(())
        })
        .await
        .map_err(|_| ProtocolError::coded("INPUT_FAST_TIMEOUT", "InputFast send timed out."))
        .and_then(|inner| inner);
        if let Err(ref err) = res
            && err.code() != "INPUT_FAST_FAILED"
        {
            self.poisoned = true;
        }
        res
    }

    /// Send a batch of events in order, awaiting acks for any without `FLAG_NO_ACK`.
    pub async fn send_batch(
        &mut self,
        events: &[InputFastEvent],
        timeout: Duration,
    ) -> ProtocolResult<()> {
        if self.poisoned {
            return Err(ProtocolError::coded(
                "INPUT_FAST_POISONED",
                "InputFast stream is poisoned after a prior error; reconnect required.",
            ));
        }
        if events.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(events.len() * INPUT_FAST_EVENT_LEN);
        let mut expect_acks = 0usize;
        for ev in events {
            buf.extend_from_slice(&ev.encode_be());
            if (ev.flags & FLAG_NO_ACK) == 0 {
                expect_acks += 1;
            }
        }
        let res = tokio::time::timeout(timeout, async {
            self.stream.write_all(&buf).await?;
            self.stream.flush().await?;
            let mut first_rejected: Option<u8> = None;
            for _ in 0..expect_acks {
                let mut ack = [0u8; 1];
                self.stream.read_exact(&mut ack).await?;
                if ack[0] != 0 && first_rejected.is_none() {
                    first_rejected = Some(ack[0]);
                }
            }
            if let Some(status) = first_rejected {
                return Err(ProtocolError::coded(
                    "INPUT_FAST_FAILED",
                    format!(
                        "Helper InputFast batch event rejected (status 0x{:02x}).",
                        status
                    ),
                ));
            }
            Ok::<(), ProtocolError>(())
        })
        .await
        .map_err(|_| ProtocolError::coded("INPUT_FAST_TIMEOUT", "InputFast batch send timed out."))
        .and_then(|inner| inner);
        if res.is_err() {
            // Mark poisoned on any batch error (including rejection or partial ack timeout) so
            // callers discard and reconnect rather than risking desynchronized ack framing.
            self.poisoned = true;
        }
        res
    }

    /// Close the binary InputFast stream cleanly.
    pub async fn close(mut self) {
        let _ = self.stream.shutdown().await;
    }
}

// ---------------------------------------------------------------------------------------------
// Rev 7: IME-safe paste
// ---------------------------------------------------------------------------------------------

/// Result of a helper `ime_paste` (never carries the pasted text).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImePasteOutcome {
    pub pasted: bool,
    /// `action_paste`, `keycode_paste` or `none`.
    pub method: String,
    pub verified: bool,
    /// `true` once the helper restored (or cleared) the pre-paste clipboard in its `finally`.
    pub clipboard_restored: bool,
    pub had_previous_clip: bool,
    pub supports_paste: bool,
    pub password: bool,
    /// UTF-16 length of the pasted text as counted by the helper.
    pub length: usize,
    /// Helper error code when `pasted == false` (e.g. `PASTE_FAILED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// JSON payload for the helper `ime_paste` command.
pub fn build_ime_paste_payload(
    text: &str,
    coords: Option<(i32, i32)>,
    display_id: Option<u32>,
    settle_ms: Option<u32>,
) -> String {
    let mut body = serde_json::json!({ "text": text });
    if let Some((x, y)) = coords {
        body["x"] = serde_json::json!(x);
        body["y"] = serde_json::json!(y);
    }
    if let Some(d) = display_id {
        body["display_id"] = serde_json::json!(d);
    }
    if let Some(ms) = settle_ms {
        body["settle_ms"] = serde_json::json!(ms.min(2000));
    }
    body.to_string()
}

/// Android API-level feature gates for host-side command selection.
/// Pure functions (synthetic-testable): API 26-29 must never be sent API-34+-only
/// commands (`clearCache`, `ACTION_IME_ENTER` is API 30+, `injectInputEventToTarget`
/// API 31+, VirtualDisplay needs API 29+). The embedded DEX (rev 8) itself guards
/// these device-side; the host mirrors the gates so old devices fail soft, not hard.
pub fn api_supports_clear_cache(api_level: u32) -> bool {
    api_level >= 34
}
pub fn api_supports_ime_enter(api_level: u32) -> bool {
    api_level >= 30
}
pub fn api_supports_vdisplay(api_level: u32) -> bool {
    api_level >= 29
}
pub fn api_supports_inject_to_target(api_level: u32) -> bool {
    api_level >= 31
}
/// Whether `ime_paste` (helper rev >= 7) is safe to attempt on this API level.
/// Clipboard snapshot/restore is API 26+ safe; below API 26 callers must use
/// `ACTION_SET_TEXT` fallback instead.
pub fn api_supports_ime_paste(api_level: u32) -> bool {
    api_level >= 26
}
/// `chmod 0400` read-only DEX compliance: required on API 34+ (Android 14-16
/// targetSdk restrictions), harmless on API 26-33 where the file is world-readable
/// only to the shell user anyway. Host always pushes 0400 (see `adb.rs`).
pub fn dex_requires_readonly(api_level: u32) -> bool {
    api_level >= 34
}

/// Parse a helper `ime_paste` reply.
///
/// * `ok:true` / `PASTE_FAILED` -> `Ok(ImePasteOutcome)` (inspect `pasted`, `clipboard_restored`);
/// * `UNKNOWN_CMD` (helper rev <= 6) -> `Err(IME_PASTE_UNSUPPORTED)`;
/// * any other failure (`NO_FOCUSED_INPUT`, `CLIPBOARD_SNAPSHOT_FAILED`, ...) -> `Err(code)`.
pub fn parse_ime_paste_response(resp: &Value) -> ProtocolResult<ImePasteOutcome> {
    let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let code = resp.get("error").and_then(Value::as_str);
    if !ok && code != Some("PASTE_FAILED") {
        let code = code.unwrap_or("IME_PASTE_FAILED");
        if code == "UNKNOWN_CMD" {
            return Err(ProtocolError::coded(
                "IME_PASTE_UNSUPPORTED",
                "Helper predates rev 7 and has no `ime_paste` command.",
            ));
        }
        return Err(ProtocolError::coded(
            code,
            resp.get("message")
                .and_then(Value::as_str)
                .unwrap_or("ime_paste failed"),
        ));
    }
    let b = |k: &str| resp.get(k).and_then(Value::as_bool).unwrap_or(false);
    Ok(ImePasteOutcome {
        pasted: ok && resp.get("pasted").and_then(Value::as_bool).unwrap_or(true),
        method: resp
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string(),
        verified: b("verified"),
        clipboard_restored: b("clipboard_restored"),
        had_previous_clip: b("had_previous_clip"),
        supports_paste: b("supports_paste"),
        password: b("password"),
        length: resp.get("length").and_then(Value::as_u64).unwrap_or(0) as usize,
        error: if ok { None } else { code.map(str::to_string) },
    })
}

// ---------------------------------------------------------------------------------------------
// Rev 7: Flutter / Compose / WebView AX semantics
// ---------------------------------------------------------------------------------------------

/// UI framework that owns an AX node's subtree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxFramework {
    #[default]
    Native,
    Webview,
    Flutter,
    Compose,
}

impl AxFramework {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Webview => "webview",
            Self::Flutter => "flutter",
            Self::Compose => "compose",
        }
    }

    /// Parse the helper's `framework` string (`webview` / `flutter` / `compose`).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "webview" | "web" | "chromium" => Self::Webview,
            "flutter" => Self::Flutter,
            "compose" | "jetpack_compose" => Self::Compose,
            _ => Self::Native,
        }
    }

    /// Framework a host view introduces from its class name (same rules as `AgentHelper`).
    pub fn from_class_name(class_name: &str) -> Self {
        if class_name.contains("WebView") {
            Self::Webview
        } else if class_name.starts_with("io.flutter.") || class_name.contains("FlutterView") {
            Self::Flutter
        } else if class_name.starts_with("androidx.compose.ui.platform.")
            || class_name.ends_with("ComposeView")
        {
            Self::Compose
        } else {
            Self::Native
        }
    }

    /// Priority when frameworks nest (a WebView inside Flutter is still a WebView subtree).
    fn rank(self) -> u8 {
        match self {
            Self::Native => 0,
            Self::Compose => 1,
            Self::Flutter => 2,
            Self::Webview => 3,
        }
    }

    fn max(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Rev-7 semantics that [`AxNode`] does not carry, aligned 1:1 with a dump's `nodes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperNodeSemantics {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub index_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<i32>,
    pub framework: AxFramework,
    /// Node is the host view that introduces `framework` (e.g. `FlutterView`, `WebView`).
    #[serde(default)]
    pub framework_root: bool,
    /// `AccessibilityNodeInfo.getInputType()` (`InputType` bit mask) for editable nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_type: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_text_length: Option<u32>,
    #[serde(default)]
    pub multi_line: bool,
    /// `ACTION_SET_TEXT` advertised; `None` when unknown (v6 helper / uiautomator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_set_text: Option<bool>,
    /// `ACTION_PASTE` advertised; `None` when unknown (v6 helper / uiautomator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_paste: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_title: String,
    /// `true` when parsed from helper rev-7 fields, `false` when heuristically inferred.
    #[serde(default)]
    pub from_helper: bool,
}

impl HelperNodeSemantics {
    /// `InputType` class is `TYPE_CLASS_TEXT` with a password variation, or `TYPE_CLASS_NUMBER`
    /// with `TYPE_NUMBER_VARIATION_PASSWORD`.
    pub fn input_type_is_password(&self) -> bool {
        let Some(t) = self.input_type else {
            return false;
        };
        let class = t & 0x0F;
        let variation = t & 0xFF0;
        (class == 0x01 && matches!(variation, 0x80 | 0x90 | 0xE0))
            || (class == 0x02 && variation == 0x10)
    }

    /// Short human hint for the keyboard class (`text`, `number`, `phone`, `datetime`).
    pub fn input_kind(&self) -> Option<&'static str> {
        match self.input_type? & 0x0F {
            0x01 => Some("text"),
            0x02 => Some("number"),
            0x03 => Some("phone"),
            0x04 => Some("datetime"),
            _ => None,
        }
    }
}

/// Dump plus rev-7 semantics (one entry per `dump.nodes` element, same order).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HelperAxDumpV7 {
    pub dump: HelperAxDump,
    pub semantics: Vec<HelperNodeSemantics>,
    /// `true` when the helper emitted rev-7 fields (`index_path`) for at least one node.
    pub helper_v7: bool,
}

type SemanticsKey = (Option<i32>, String);

fn json_u32(obj: &serde_json::Map<String, Value>, key: &str) -> Option<u32> {
    obj.get(key)
        .and_then(Value::as_i64)
        .and_then(|v| u32::try_from(v).ok())
}

/// Parse rev-7 fields from a raw helper `dump` reply keyed by `(window_id, index_path)`.
/// Returns an empty map for v6 dumps (no `index_path`).
pub fn parse_helper_v7_semantics(resp: &Value) -> HashMap<SemanticsKey, HelperNodeSemantics> {
    let mut out = HashMap::new();
    let Some(items) = resp.get("nodes").and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(path) = obj
            .get("index_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
        else {
            continue;
        };
        let window_id = obj
            .get("window_id")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok());
        let mut framework = obj
            .get("framework")
            .and_then(Value::as_str)
            .map(AxFramework::parse)
            .unwrap_or_default();
        for (flag, fw) in [
            ("in_compose", AxFramework::Compose),
            ("in_flutter", AxFramework::Flutter),
            ("in_webview", AxFramework::Webview),
        ] {
            if obj.get(flag).and_then(Value::as_bool) == Some(true) {
                framework = framework.max(fw);
            }
        }
        let editable = obj.get("editable").and_then(Value::as_bool) == Some(true);
        let tri = |k: &str| match obj.get(k).and_then(Value::as_bool) {
            Some(v) => Some(v),
            // rev 7 omits both flags on non-editable nodes that advertise neither action.
            None if !editable => Some(false),
            None => None,
        };
        let sem = HelperNodeSemantics {
            index_path: path.to_string(),
            window_id,
            framework,
            framework_root: obj.get("framework_root").and_then(Value::as_bool) == Some(true),
            input_type: json_u32(obj, "input_type"),
            max_text_length: json_u32(obj, "max_text_length").filter(|v| *v > 0),
            multi_line: obj.get("multi_line").and_then(Value::as_bool) == Some(true),
            supports_set_text: tri("supports_set_text"),
            supports_paste: tri("supports_paste"),
            container_title: obj
                .get("container_title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            from_helper: true,
        };
        out.insert((window_id, path.to_string()), sem);
    }
    out
}

/// Infer framework subtrees for any node list (v6 helper, `uiautomator`, filtered dumps) from the
/// pre-order depth structure, host class names, Compose `test_tag`s and Chromium `web_role`s.
pub fn infer_ax_frameworks(nodes: &[AxNode]) -> Vec<(AxFramework, bool)> {
    let mut out = Vec::with_capacity(nodes.len());
    // (depth, inherited framework for descendants, window id)
    let mut stack: Vec<(usize, AxFramework, Option<i32>)> = Vec::new();
    for node in nodes {
        while let Some(&(d, _, w)) = stack.last() {
            if d >= node.depth || w != node.window_id {
                stack.pop();
            } else {
                break;
            }
        }
        let inherited = stack.last().map(|e| e.1).unwrap_or_default();
        let own = AxFramework::from_class_name(&node.class_name);
        let mut fw = inherited.max(own);
        if fw == AxFramework::Native && !node.web_role.is_empty() {
            fw = AxFramework::Webview;
        }
        let is_root = own != AxFramework::Native && own.rank() > inherited.rank();
        out.push((fw, is_root));
        stack.push((node.depth, fw, node.window_id));
    }
    out
}

/// Align helper rev-7 semantics with `nodes`, inferring them where the helper gave none.
pub fn align_node_semantics(
    nodes: &[AxNode],
    helper: &HashMap<SemanticsKey, HelperNodeSemantics>,
) -> Vec<HelperNodeSemantics> {
    let inferred = infer_ax_frameworks(nodes);
    nodes
        .iter()
        .zip(inferred)
        .map(|(node, (fw, root))| {
            if let Some(sem) = helper.get(&(node.window_id, node.index_path.clone())) {
                let mut sem = sem.clone();
                // Keep the heuristic framework when the helper had none (e.g. web_role only).
                sem.framework = sem.framework.max(fw);
                return sem;
            }
            HelperNodeSemantics {
                index_path: node.index_path.clone(),
                window_id: node.window_id,
                framework: fw,
                framework_root: root,
                ..HelperNodeSemantics::default()
            }
        })
        .collect()
}

/// Parse a helper `dump` reply into [`HelperAxDumpV7`] (works for v6 replies too).
pub fn parse_helper_ax_dump_v7(
    resp: &Value,
    interactive_only: bool,
    include_empty: bool,
) -> ProtocolResult<HelperAxDumpV7> {
    let dump = parse_helper_ax_dump(resp, interactive_only, include_empty)?;
    let helper = parse_helper_v7_semantics(resp);
    let helper_v7 = !helper.is_empty();
    let semantics = align_node_semantics(&dump.nodes, &helper);
    Ok(HelperAxDumpV7 {
        dump,
        semantics,
        helper_v7,
    })
}

// ---------------------------------------------------------------------------------------------
// Rev 7: pipelined binary `fast_mode` on the authenticated control socket
// ---------------------------------------------------------------------------------------------

/// `fast_mode` framing version this client speaks.
pub const FAST_VERSION: u32 = 1;
/// Request body header: `u8 op | u8 flags | u32 seq`.
pub const FAST_REQUEST_HEADER_LEN: usize = 6;
/// Ack body fixed part: `u8 status | u32 seq | u32 elapsed_us | u16 detail_len`.
pub const FAST_ACK_FIXED_LEN: usize = 11;
/// Largest frame body either side accepts.
pub const FAST_MAX_FRAME: usize = 1024 * 1024;
/// Largest ack detail the helper sends (longer details are replaced by a stub).
pub const FAST_MAX_DETAIL: usize = 8192;
/// Fire-and-forget: the helper sends no ack for this frame.
pub const FAST_FLAG_NO_ACK: u8 = 0x01;
pub const FAST_OP_TAP: u8 = 0x01;
pub const FAST_OP_SWIPE: u8 = 0x02;
pub const FAST_OP_KEY: u8 = 0x03;
pub const FAST_OP_SET_TEXT: u8 = 0x04;
pub const FAST_OP_IME_PASTE: u8 = 0x05;
pub const FAST_OP_PING: u8 = 0x06;
pub const FAST_OP_RELEASE_ALL: u8 = 0x07;
pub const FAST_STATUS_OK: u8 = 0;
pub const FAST_STATUS_FAILED: u8 = 1;
pub const FAST_STATUS_BAD_REQUEST: u8 = 2;
pub const FAST_STATUS_UNKNOWN_OP: u8 = 3;
const FAST_TEXT_CLEAR: u8 = 0x01;
const FAST_TEXT_HAS_POINT: u8 = 0x02;

/// One compact `fast_mode` command.
#[derive(Clone, PartialEq)]
pub enum FastOp {
    Tap {
        x: i32,
        y: i32,
        hold_ms: u32,
        display_id: u32,
    },
    Swipe {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        steps: u32,
        display_id: u32,
    },
    Key {
        keycode: i32,
        meta: i32,
        hold_ms: u32,
        display_id: u32,
    },
    /// Accessibility `ACTION_SET_TEXT` on the focused (or `point`) editable.
    SetText {
        text: String,
        clear: bool,
        point: Option<(i32, i32)>,
        display_id: Option<u32>,
    },
    /// Clipboard snapshot -> paste -> restore (helper-side `finally`).
    ImePaste {
        text: String,
        point: Option<(i32, i32)>,
        display_id: Option<u32>,
    },
    Ping,
    ReleaseAll,
}

impl std::fmt::Debug for FastOp {
    // Never prints text payloads (audit/log redaction rule).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SetText {
                text,
                clear,
                point,
                display_id,
            } => f
                .debug_struct("SetText")
                .field("text_len", &text.chars().count())
                .field("clear", clear)
                .field("point", point)
                .field("display_id", display_id)
                .finish(),
            Self::ImePaste {
                text,
                point,
                display_id,
            } => f
                .debug_struct("ImePaste")
                .field("text_len", &text.chars().count())
                .field("point", point)
                .field("display_id", display_id)
                .finish(),
            Self::Tap {
                x,
                y,
                hold_ms,
                display_id,
            } => f
                .debug_struct("Tap")
                .field("x", x)
                .field("y", y)
                .field("hold_ms", hold_ms)
                .field("display_id", display_id)
                .finish(),
            Self::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
                steps,
                display_id,
            } => f
                .debug_struct("Swipe")
                .field("from", &(x1, y1))
                .field("to", &(x2, y2))
                .field("duration_ms", duration_ms)
                .field("steps", steps)
                .field("display_id", display_id)
                .finish(),
            Self::Key {
                keycode,
                meta,
                hold_ms,
                display_id,
            } => f
                .debug_struct("Key")
                .field("keycode", keycode)
                .field("meta", meta)
                .field("hold_ms", hold_ms)
                .field("display_id", display_id)
                .finish(),
            Self::Ping => f.write_str("Ping"),
            Self::ReleaseAll => f.write_str("ReleaseAll"),
        }
    }
}

fn clamp_i32(v: u32) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

impl FastOp {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::Tap { .. } => FAST_OP_TAP,
            Self::Swipe { .. } => FAST_OP_SWIPE,
            Self::Key { .. } => FAST_OP_KEY,
            Self::SetText { .. } => FAST_OP_SET_TEXT,
            Self::ImePaste { .. } => FAST_OP_IME_PASTE,
            Self::Ping => FAST_OP_PING,
            Self::ReleaseAll => FAST_OP_RELEASE_ALL,
        }
    }

    /// Whether the op carries user text (callers must never log it).
    pub fn carries_text(&self) -> bool {
        matches!(self, Self::SetText { .. } | Self::ImePaste { .. })
    }

    /// Op mutates device state (everything except `Ping`).
    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::Ping)
    }

    fn encode_payload(&self, out: &mut Vec<u8>) -> ProtocolResult<()> {
        let put = |out: &mut Vec<u8>, v: i32| out.extend_from_slice(&v.to_be_bytes());
        match self {
            Self::Tap {
                x,
                y,
                hold_ms,
                display_id,
            } => {
                put(out, *x);
                put(out, *y);
                put(out, clamp_i32((*hold_ms).min(5000)));
                put(out, clamp_i32(*display_id));
            }
            Self::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
                steps,
                display_id,
            } => {
                for v in [*x1, *y1, *x2, *y2] {
                    put(out, v);
                }
                put(out, clamp_i32(*duration_ms));
                put(out, clamp_i32((*steps).max(1)));
                put(out, clamp_i32(*display_id));
            }
            Self::Key {
                keycode,
                meta,
                hold_ms,
                display_id,
            } => {
                put(out, *keycode);
                put(out, *meta);
                put(out, clamp_i32((*hold_ms).min(2000)));
                put(out, clamp_i32(*display_id));
            }
            Self::SetText {
                text,
                clear,
                point,
                display_id,
            } => encode_text_payload(out, text, *clear, *point, *display_id)?,
            Self::ImePaste {
                text,
                point,
                display_id,
            } => encode_text_payload(out, text, false, *point, *display_id)?,
            Self::Ping | Self::ReleaseAll => {}
        }
        Ok(())
    }
}

fn encode_text_payload(
    out: &mut Vec<u8>,
    text: &str,
    clear: bool,
    point: Option<(i32, i32)>,
    display_id: Option<u32>,
) -> ProtocolResult<()> {
    let bytes = text.as_bytes();
    if bytes.len() + 32 > FAST_MAX_FRAME {
        return Err(ProtocolError::coded(
            "FAST_FRAME_TOO_LARGE",
            format!(
                "fast_mode text payload of {} bytes exceeds the frame limit.",
                bytes.len()
            ),
        ));
    }
    let mut flags = 0u8;
    if clear {
        flags |= FAST_TEXT_CLEAR;
    }
    if point.is_some() {
        flags |= FAST_TEXT_HAS_POINT;
    }
    out.push(flags);
    let disp = display_id.map(clamp_i32).unwrap_or(-1);
    let (x, y) = point.unwrap_or((-1, -1));
    out.extend_from_slice(&disp.to_be_bytes());
    out.extend_from_slice(&x.to_be_bytes());
    out.extend_from_slice(&y.to_be_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Encode one length-prefixed `fast_mode` request frame (`u32 BE len | body`).
pub fn encode_fast_frame(seq: u32, op: &FastOp, no_ack: bool) -> ProtocolResult<Vec<u8>> {
    let mut body = Vec::with_capacity(FAST_REQUEST_HEADER_LEN + 32);
    body.push(op.opcode());
    body.push(if no_ack { FAST_FLAG_NO_ACK } else { 0 });
    body.extend_from_slice(&seq.to_be_bytes());
    op.encode_payload(&mut body)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// One `fast_mode` acknowledgement (`detail` is the helper's JSON result minus any text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FastAck {
    pub status: u8,
    pub seq: u32,
    /// Helper-side execution time in microseconds.
    pub elapsed_us: u32,
    pub detail: Value,
}

impl FastAck {
    pub fn is_ok(&self) -> bool {
        self.status == FAST_STATUS_OK
    }

    /// Helper error code (`detail.error`) or a status-derived code.
    pub fn error_code(&self) -> Option<String> {
        if self.is_ok() {
            return None;
        }
        Some(
            self.detail
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| match self.status {
                    FAST_STATUS_BAD_REQUEST => "FAST_BAD_FRAME".to_string(),
                    FAST_STATUS_UNKNOWN_OP => "FAST_UNKNOWN_OP".to_string(),
                    _ => "FAST_OP_FAILED".to_string(),
                }),
        )
    }
}

/// Decode an ack frame body (without the 4-byte length prefix).
pub fn decode_fast_ack(body: &[u8]) -> ProtocolResult<FastAck> {
    if body.len() < FAST_ACK_FIXED_LEN {
        return Err(ProtocolError::coded(
            "FAST_BAD_ACK",
            format!("fast_mode ack body too short ({} bytes).", body.len()),
        ));
    }
    let status = body[0];
    let seq = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let elapsed_us = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
    let detail_len = u16::from_be_bytes([body[9], body[10]]) as usize;
    if FAST_ACK_FIXED_LEN + detail_len != body.len() {
        return Err(ProtocolError::coded(
            "FAST_BAD_ACK",
            format!(
                "fast_mode ack detail length {detail_len} does not match body ({} bytes).",
                body.len()
            ),
        ));
    }
    let raw = &body[FAST_ACK_FIXED_LEN..];
    let detail = if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(raw).unwrap_or(Value::Null)
    };
    Ok(FastAck {
        status,
        seq,
        elapsed_us,
        detail,
    })
}

/// Encode an ack frame (`u32 BE len | body`); used by mock helpers in tests.
pub fn encode_fast_ack(status: u8, seq: u32, elapsed_us: u32, detail: &str) -> Vec<u8> {
    let d = detail.as_bytes();
    let d = &d[..d.len().min(FAST_MAX_DETAIL)];
    let body_len = FAST_ACK_FIXED_LEN + d.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.push(status);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&elapsed_us.to_be_bytes());
    out.extend_from_slice(&(d.len() as u16).to_be_bytes());
    out.extend_from_slice(d);
    out
}

/// Decoded request frame (`u8 op | u8 flags | u32 seq | payload`); used by mock helpers in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastRequestHeader {
    pub op: u8,
    pub flags: u8,
    pub seq: u32,
}

/// Split a request body into its header and op payload.
pub fn decode_fast_request(body: &[u8]) -> ProtocolResult<(FastRequestHeader, &[u8])> {
    if body.len() < FAST_REQUEST_HEADER_LEN {
        return Err(ProtocolError::coded(
            "FAST_BAD_FRAME",
            "fast_mode request body shorter than its header.",
        ));
    }
    Ok((
        FastRequestHeader {
            op: body[0],
            flags: body[1],
            seq: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
        },
        &body[FAST_REQUEST_HEADER_LEN..],
    ))
}

/// Persistent pipelined `fast_mode` client over a dedicated authenticated helper connection.
///
/// Sequence ids are monotonic per connection (never `0`, which the helper reserves for
/// frame-level errors); every acked frame is matched against its expected sequence id.
pub struct HelperFastClient {
    stream: BufReader<BoxedAdbStream>,
    next_seq: u32,
    helper_rev: u32,
    fast_version: u32,
    frames_sent: u64,
    last_rtt_us: u64,
    poisoned: bool,
}

impl std::fmt::Debug for HelperFastClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperFastClient")
            .field("helper_rev", &self.helper_rev)
            .field("fast_version", &self.fast_version)
            .field("next_seq", &self.next_seq)
            .field("frames_sent", &self.frames_sent)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

/// Result of a pipelined `fast_mode` batch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FastBatchOutcome {
    pub acks: Vec<FastAck>,
    /// Client-observed round trip for the whole batch (write -> last ack) in microseconds.
    pub rtt_us: u64,
}

impl FastBatchOutcome {
    pub fn all_ok(&self) -> bool {
        self.acks.iter().all(FastAck::is_ok)
    }
}

impl HelperFastClient {
    /// Switch an authenticated line-mode helper connection into `fast_mode`.
    pub async fn handshake(
        mut stream: BufReader<BoxedAdbStream>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let reply = tokio::time::timeout(timeout, async {
            stream.get_mut().write_all(b"fast_mode\n").await?;
            stream.get_mut().flush().await?;
            let mut line = String::new();
            let n = stream.read_line(&mut line).await?;
            if n == 0 {
                return Err(ProtocolError::coded(
                    "FAST_MODE_UNSUPPORTED",
                    "Helper closed the socket instead of entering fast_mode.",
                ));
            }
            Ok::<Value, ProtocolError>(serde_json::from_str(line.trim())?)
        })
        .await
        .map_err(|_| {
            ProtocolError::coded("FAST_MODE_TIMEOUT", "Timed out entering helper fast_mode.")
        })??;
        if reply.get("ok").and_then(Value::as_bool) != Some(true)
            || reply.get("fast_mode").and_then(Value::as_bool) != Some(true)
        {
            let code = reply.get("error").and_then(Value::as_str).unwrap_or("");
            return Err(ProtocolError::coded(
                "FAST_MODE_UNSUPPORTED",
                format!(
                    "Helper did not enter fast_mode ({}); helper rev 7+ is required.",
                    if code.is_empty() {
                        "no error code"
                    } else {
                        code
                    }
                ),
            ));
        }
        let fast_version = reply
            .get("fast_version")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        if fast_version != FAST_VERSION {
            return Err(ProtocolError::coded(
                "FAST_MODE_UNSUPPORTED",
                format!("Helper fast_version {fast_version} != client {FAST_VERSION}."),
            ));
        }
        Ok(Self {
            stream,
            next_seq: 1,
            helper_rev: reply.get("helper_rev").and_then(Value::as_u64).unwrap_or(0) as u32,
            fast_version,
            frames_sent: 0,
            last_rtt_us: 0,
            poisoned: false,
        })
    }

    /// Connect to a loopback/forwarded helper TCP socket, authenticate and enter `fast_mode`.
    pub async fn connect_tcp(
        addr: SocketAddr,
        auth_token: Option<&str>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "FAST_MODE_TIMEOUT",
                    format!("Timed out connecting fast_mode socket {addr}."),
                )
            })??;
        let _ = tcp.set_nodelay(true);
        let mut reader = BufReader::new(BoxedAdbStream::new(tcp));
        if let Some(tok) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
            HelperDexClient::authenticate_stream(&mut reader, tok, timeout).await?;
        }
        Self::handshake(reader, timeout).await
    }

    pub fn helper_rev(&self) -> u32 {
        self.helper_rev
    }

    pub fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    pub fn last_rtt_us(&self) -> u64 {
        self.last_rtt_us
    }

    /// Next sequence id that will be assigned.
    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    /// `true` after a transport/protocol error: the stream state is unknown and the client must
    /// be dropped (callers reconnect; never blindly re-send mutating frames).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn alloc_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        seq
    }

    async fn read_ack(&mut self) -> ProtocolResult<FastAck> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(FAST_ACK_FIXED_LEN..=FAST_ACK_FIXED_LEN + FAST_MAX_DETAIL).contains(&len) {
            return Err(ProtocolError::coded(
                "FAST_BAD_ACK",
                format!("fast_mode ack length {len} out of range."),
            ));
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).await?;
        decode_fast_ack(&body)
    }

    /// Send one op and await its ack.
    pub async fn send(&mut self, op: &FastOp, timeout: Duration) -> ProtocolResult<FastAck> {
        let mut out = self.pipeline(std::slice::from_ref(op), timeout).await?;
        out.acks.pop().ok_or_else(|| {
            ProtocolError::coded("FAST_BAD_ACK", "fast_mode returned no ack for a single op.")
        })
    }

    /// Pipeline `ops` in one write and await all acks in order (sequence-checked).
    pub async fn pipeline(
        &mut self,
        ops: &[FastOp],
        timeout: Duration,
    ) -> ProtocolResult<FastBatchOutcome> {
        if self.poisoned {
            return Err(ProtocolError::coded(
                "FAST_MODE_POISONED",
                "fast_mode connection is in an unknown state; reconnect first.",
            ));
        }
        if ops.is_empty() {
            return Ok(FastBatchOutcome {
                acks: Vec::new(),
                rtt_us: 0,
            });
        }
        let mut buf = Vec::with_capacity(ops.len() * 24);
        let mut seqs = Vec::with_capacity(ops.len());
        for op in ops {
            let seq = self.alloc_seq();
            buf.extend_from_slice(&encode_fast_frame(seq, op, false)?);
            seqs.push(seq);
        }
        let t0 = Instant::now();
        let res = tokio::time::timeout(timeout, async {
            self.stream.get_mut().write_all(&buf).await?;
            self.stream.get_mut().flush().await?;
            let mut acks = Vec::with_capacity(seqs.len());
            for expected in &seqs {
                let ack = self.read_ack().await?;
                if ack.seq != *expected {
                    return Err(ProtocolError::coded(
                        "FAST_SEQ_MISMATCH",
                        format!(
                            "fast_mode ack seq {} does not match expected {expected}.",
                            ack.seq
                        ),
                    ));
                }
                acks.push(ack);
            }
            Ok::<Vec<FastAck>, ProtocolError>(acks)
        })
        .await;
        let acks = match res {
            Ok(Ok(acks)) => acks,
            Ok(Err(err)) => {
                self.poisoned = true;
                return Err(err);
            }
            Err(_) => {
                self.poisoned = true;
                return Err(ProtocolError::coded(
                    "FAST_MODE_TIMEOUT",
                    "fast_mode batch timed out; outcome unknown.",
                ));
            }
        };
        self.frames_sent += ops.len() as u64;
        let rtt_us = t0.elapsed().as_micros() as u64;
        self.last_rtt_us = rtt_us;
        Ok(FastBatchOutcome { acks, rtt_us })
    }

    /// Fire-and-forget pipeline (`FAST_FLAG_NO_ACK`); returns the assigned sequence ids.
    pub async fn send_no_ack(
        &mut self,
        ops: &[FastOp],
        timeout: Duration,
    ) -> ProtocolResult<Vec<u32>> {
        if self.poisoned {
            return Err(ProtocolError::coded(
                "FAST_MODE_POISONED",
                "fast_mode connection is in an unknown state; reconnect first.",
            ));
        }
        let mut buf = Vec::new();
        let mut seqs = Vec::with_capacity(ops.len());
        for op in ops {
            let seq = self.alloc_seq();
            buf.extend_from_slice(&encode_fast_frame(seq, op, true)?);
            seqs.push(seq);
        }
        let res = tokio::time::timeout(timeout, async {
            self.stream.get_mut().write_all(&buf).await?;
            self.stream.get_mut().flush().await
        })
        .await;
        match res {
            Ok(Ok(())) => {
                self.frames_sent += ops.len() as u64;
                Ok(seqs)
            }
            Ok(Err(e)) => {
                self.poisoned = true;
                Err(e.into())
            }
            Err(_) => {
                self.poisoned = true;
                Err(ProtocolError::coded(
                    "FAST_MODE_TIMEOUT",
                    "fast_mode write timed out; outcome unknown.",
                ))
            }
        }
    }

    /// Close the fast channel cleanly.
    pub async fn close(mut self) {
        let _ = self.stream.get_mut().shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn embedded_helper_dex_has_valid_dex_magic() {
        assert!(EMBEDDED_HELPER_DEX.len() > 8_000);
        assert_eq!(&EMBEDDED_HELPER_DEX[0..4], b"dex\n");
        let dir = tempfile::tempdir().unwrap();
        let path = materialize_helper_dex(dir.path()).unwrap();
        assert!(path.is_file());
        assert_eq!(std::fs::read(&path).unwrap(), EMBEDDED_HELPER_DEX);
    }

    #[test]
    fn dump_ax_payload_and_toast_parsing_work() {
        assert_eq!(format_dump_ax_payload(false, None), "-1 0");
        assert_eq!(format_dump_ax_payload(true, None), "-1 1");
        assert_eq!(format_dump_ax_payload(false, Some(2)), "2 0");
        assert_eq!(format_dump_ax_payload(true, Some(3)), "3 1");

        let resp = serde_json::json!({
            "ok": true,
            "toasts": [
                {"text": "Saved draft", "package": "com.example.app"},
                "Copied to clipboard",
                {"text": "   ", "package": "com.example.empty"}
            ]
        });
        assert_eq!(
            parse_helper_toasts(&resp),
            vec!["Saved draft".to_string(), "Copied to clipboard".to_string()]
        );
    }

    #[tokio::test]
    async fn helper_socket_e2e_dump_ax_toasts_inject_tap_and_vdisplay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let received = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                let (cmd, payload) = match trimmed.split_once(' ') {
                    Some((c, b64)) => {
                        let raw = B64.decode(b64.trim()).unwrap_or_default();
                        (c.to_string(), String::from_utf8_lossy(&raw).to_string())
                    }
                    None => (trimmed.to_string(), String::new()),
                };
                if cmd == "quit" {
                    let _ = reader
                        .get_mut()
                        .write_all(b"{\"ok\":true,\"quit\":true}\n")
                        .await;
                    break;
                }
                received_srv
                    .lock()
                    .await
                    .push((cmd.clone(), payload.clone()));
                let reply = match cmd.as_str() {
                    "dump" => serde_json::json!({
                        "ok": true,
                        "api": 35,
                        "nodes": [{
                            "index": 0,
                            "depth": 0,
                            "child_count": 0,
                            "package": "com.android.settings",
                            "class_name": "android.widget.Button",
                            "text": "Continue",
                            "content_desc": "",
                            "resource_id": "com.android.settings:id/continue",
                            "hint": "",
                            "bounds": {"x": 100, "y": 200, "width": 300, "height": 100},
                            "clickable": true,
                            "long_clickable": false,
                            "enabled": true,
                            "focused": false,
                            "selected": false,
                            "checked": false,
                            "scrollable": false,
                            "editable": false,
                            "password": false,
                            "visible": true
                        }],
                        "toasts": [
                            {"text": "Settings updated", "package": "com.android.settings"}
                        ]
                    }),
                    "inject_tap" => serde_json::json!({
                        "ok": true, "x": 540, "y": 1200, "hold_ms": 40, "display_id": 2
                    }),
                    "inject_drag" => serde_json::json!({"ok": true, "steps": 12, "display_id": 2}),
                    "inject_pinch" => serde_json::json!({"ok": true, "steps": 10, "display_id": 2}),
                    "vdisplay_create" => serde_json::json!({
                        "ok": true, "display_id": 2, "width": 720, "height": 1280, "dpi": 320
                    }),
                    "vdisplay_list" => serde_json::json!({
                        "ok": true, "displays": [{"display_id": 2, "width": 720, "height": 1280}]
                    }),
                    "vdisplay_destroy" => serde_json::json!({
                        "ok": true, "display_id": 2, "removed_tasks": 1
                    }),
                    _ => serde_json::json!({"ok": false, "error": "UNKNOWN_CMD"}),
                };
                let wire = format!("{reply}\n");
                reader.get_mut().write_all(wire.as_bytes()).await.unwrap();
                reader.get_mut().flush().await.unwrap();
            }
        });

        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();

        // 1. dump_ax defaults to force_clear=false (-1 0)
        let nodes = client
            .dump_ax(false, false, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].text, "Continue");

        // 2. dump_ax_with_options passes display_id + returns both nodes and toasts
        let (nodes2, toasts) = client
            .dump_ax_with_options(false, Some(2), false, false, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(nodes2.len(), 1);
        assert_eq!(toasts, vec!["Settings updated".to_string()]);

        // 3. inject_tap / inject_drag / inject_pinch with display_id=Some(2)
        let tap = client
            .inject_tap(540, 1200, Some(2), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(tap["display_id"], 2);
        let drag = client
            .inject_drag(
                100,
                900,
                100,
                300,
                12,
                300,
                80,
                Some(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(drag["display_id"], 2);
        let pinch = client
            .inject_pinch(
                360,
                640,
                80.0,
                180.0,
                15.0,
                10,
                300,
                Some(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(pinch["display_id"], 2);

        // 4. vdisplay_create / vdisplay_list / vdisplay_destroy
        let created = client
            .vdisplay_create(720, 1280, 320, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(created["display_id"], 2);
        let listed = client.vdisplay_list(Duration::from_secs(2)).await.unwrap();
        assert_eq!(listed["displays"].as_array().unwrap().len(), 1);
        let destroyed = client
            .vdisplay_destroy(2, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(destroyed["removed_tasks"], 1);

        client.close().await;
        srv.await.unwrap();

        let log = received.lock().await;
        assert_eq!(log[0], ("dump".into(), "-1 0".into()));
        assert_eq!(log[1], ("dump".into(), "2 0".into()));
        assert_eq!(log[2], ("inject_tap".into(), "540 1200 40 2".into()));
        assert_eq!(
            log[3],
            ("inject_drag".into(), "100 900 100 300 12 300 80 2".into())
        );
        assert_eq!(
            log[4],
            (
                "inject_pinch".into(),
                "360 640 80.0 180.0 15.0 10 300 2".into()
            )
        );
    }

    #[test]
    fn ready_line_and_nice_name_cmd_builders_work() {
        assert_eq!(
            parse_helper_ready_line("READY agent_android_helper_abc123 deadbeef\n"),
            Some((
                "agent_android_helper_abc123".to_string(),
                Some("deadbeef".to_string())
            ))
        );
        assert_eq!(
            parse_helper_ready_line("READY agent_android_helper_abc123"),
            Some(("agent_android_helper_abc123".to_string(), None))
        );
        assert_eq!(parse_helper_ready_line("ping"), None);

        let cmd = build_helper_socket_shell_cmd("/data/local/tmp/h.dex", "sock1");
        assert_eq!(
            cmd,
            "CLASSPATH=/data/local/tmp/h.dex app_process / --nice-name=agent-android-helper dev.agentandroid.helper.AgentHelper --socket sock1 --require-auth --watchdog"
        );
        let once = build_helper_once_shell_cmd("/data/local/tmp/h.dex", "ping", "");
        assert!(once.contains("app_process / --nice-name=agent-android-helper"));
        assert!(once.ends_with("--once ping"));
    }

    #[tokio::test]
    async fn helper_socket_auth_and_new_wire_commands_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_token = "0123456789abcdef0123456789abcdef".to_string();
        let token_srv = expected_token.clone();

        let received = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            // First line must be raw `auth <token>\n` (not base64)
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim(), format!("auth {token_srv}"));
            reader
                .get_mut()
                .write_all(b"{\"ok\":true,\"authenticated\":true}\n")
                .await
                .unwrap();
            reader.get_mut().flush().await.unwrap();

            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                let (cmd, payload) = match trimmed.split_once(' ') {
                    Some((c, b64)) => {
                        let raw = B64.decode(b64.trim()).unwrap_or_default();
                        (c.to_string(), String::from_utf8_lossy(&raw).to_string())
                    }
                    None => (trimmed.to_string(), String::new()),
                };
                if cmd == "quit" {
                    let _ = reader
                        .get_mut()
                        .write_all(b"{\"ok\":true,\"quit\":true}\n")
                        .await;
                    break;
                }
                received_srv
                    .lock()
                    .await
                    .push((cmd.clone(), payload.clone()));
                let reply = match cmd.as_str() {
                    "dump" => serde_json::json!({
                        "ok": true,
                        "truncated": true,
                        "ime_bounds": {"x": 0, "y": 1500, "width": 1080, "height": 900},
                        "nodes": [{
                            "index": 0,
                            "depth": 0,
                            "child_count": 0,
                            "package": "com.example.app",
                            "class_name": "android.widget.SeekBar",
                            "text": "50",
                            "content_desc": "Volume",
                            "resource_id": "com.example.app:id/vol",
                            "bounds": {"x": 40, "y": 400, "width": 900, "height": 80},
                            "clickable": true,
                            "checkable": true,
                            "state_desc": "50 percent",
                            "role_desc": "Slider",
                            "drawing_order": 3,
                            "display_id": 0,
                            "window_id": 12,
                            "window_layer": 2,
                            "can_scroll_forward": true,
                            "range_min": 0.0,
                            "range_max": 100.0,
                            "range_current": 50.0,
                            "chromeRole": "slider",
                            "targetUrl": "https://example.com",
                            "visible": true
                        }]
                    }),
                    "vdisplay_park" => serde_json::json!({
                        "ok": true, "display_id": 2, "parked_tasks": 1, "hidden": true
                    }),
                    "display_info" => serde_json::json!({
                        "ok": true, "display_id": 2, "width": 720, "height": 1280, "density_dpi": 320, "rotation": 0
                    }),
                    "set_text_at" => serde_json::json!({
                        "ok": true, "text": "hello", "verified": true
                    }),
                    "ime_enter" => serde_json::json!({"ok": true}),
                    "set_progress" => serde_json::json!({"ok": true, "value": 0.75}),
                    "inject_drag" => serde_json::json!({
                        "ok": true,
                        "steps": 8,
                        "display_id": 0,
                        "scroll": {"scroll_y": 240, "max_scroll_y": 1200}
                    }),
                    "set_target_uid" => serde_json::json!({"ok": true}),
                    _ => serde_json::json!({"ok": false, "error": "UNKNOWN_CMD"}),
                };
                let wire = format!("{reply}\n");
                reader.get_mut().write_all(wire.as_bytes()).await.unwrap();
                reader.get_mut().flush().await.unwrap();
            }
        });

        let client = HelperDexClient::connect_socket_with_token(
            addr,
            Some(&expected_token),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let (dump, _toasts) = client
            .dump_ax_full(false, Some(0), false, false, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(dump.truncated);
        assert_eq!(
            dump.ime_bounds,
            Some(crate::types::AxBounds::new(0, 1500, 1080, 900))
        );
        assert_eq!(dump.nodes.len(), 1);
        assert!(dump.nodes[0].checkable);
        assert_eq!(dump.nodes[0].state_desc, "50 percent");
        assert_eq!(dump.nodes[0].role_desc, "Slider");
        assert_eq!(dump.nodes[0].range_max, Some(100.0));
        assert_eq!(dump.nodes[0].web_role, "slider");
        assert_eq!(dump.nodes[0].target_url, "https://example.com");

        let park = client
            .vdisplay_park(2, true, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(park["hidden"], true);

        let info = client
            .display_info(2, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(info["width"], 720);

        let st = client
            .set_text_at(
                100,
                200,
                "hello",
                Some(2),
                false,
                Some(64),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(st["verified"], true);

        client
            .ime_enter(Some(2), Duration::from_secs(2))
            .await
            .unwrap();
        let prog = client
            .set_progress(Some((400, 440)), 0.75, Some(0), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(prog["value"], 0.75);

        let drag = client
            .inject_drag_with_hold_before_move(
                100,
                500,
                100,
                200,
                8,
                300,
                50,
                400,
                Some(0),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(drag["scroll"]["scroll_y"], 240);

        client
            .set_target_uid(Some(10123), Duration::from_secs(2))
            .await
            .unwrap();

        client.close().await;
        srv.await.unwrap();

        let log = received.lock().await;
        assert_eq!(log[1], ("vdisplay_park".into(), "2 1".into()));
        assert_eq!(log[2], ("display_info".into(), "2".into()));
        assert_eq!(log[3].0, "set_text_at");
        let parsed_set: Value = serde_json::from_str(&log[3].1).unwrap();
        assert_eq!(parsed_set["x"], 100);
        assert_eq!(parsed_set["y"], 200);
        assert_eq!(parsed_set["display_id"], 2);
        assert_eq!(parsed_set["clear"], false);
        assert_eq!(parsed_set["max_text_length"], 64);
        assert_eq!(log[4], ("ime_enter".into(), "2".into()));
        assert_eq!(log[5], ("set_progress".into(), "400 440 0.75 0".into()));
        assert_eq!(
            log[6],
            (
                "inject_drag".into(),
                "100 500 100 200 8 300 50 0 400".into()
            )
        );
        assert_eq!(log[7], ("set_target_uid".into(), "10123".into()));
    }

    #[tokio::test]
    async fn helper_ping_timings_and_set_display_power_wire_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                let (cmd, payload) = match trimmed.split_once(' ') {
                    Some((c, b64)) => {
                        let raw = B64.decode(b64.trim()).unwrap_or_default();
                        (c.to_string(), String::from_utf8_lossy(&raw).to_string())
                    }
                    None => (trimmed.to_string(), String::new()),
                };
                if cmd == "quit" {
                    let _ = reader
                        .get_mut()
                        .write_all(b"{\"ok\":true,\"quit\":true}\n")
                        .await;
                    break;
                }
                received_srv
                    .lock()
                    .await
                    .push((cmd.clone(), payload.clone()));
                let reply = match cmd.as_str() {
                    "ping" => serde_json::json!({
                        "ok": true,
                        "set_display_power": true,
                        "watchdog_active": true,
                        "watchdog_beats": 42,
                        "timings": {
                            "init_ms": 18,
                            "uiautomation_ms": 94,
                            "socket_ms": 3
                        }
                    }),
                    "set_display_power" => {
                        let mut parts = payload.split_whitespace();
                        let mode: i32 = parts.next().unwrap().parse().unwrap();
                        let did: u32 = parts.next().unwrap().parse().unwrap();
                        if did == 99 {
                            serde_json::json!({
                                "ok": false,
                                "error": "DISPLAY_POWER_UNSUPPORTED",
                                "message": "Display 99 unsupported"
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "mode": mode,
                                "power_on": mode == 2,
                                "display_id": did
                            })
                        }
                    }
                    _ => serde_json::json!({"ok": false, "error": "UNKNOWN_CMD"}),
                };
                let wire = format!("{reply}\n");
                reader.get_mut().write_all(wire.as_bytes()).await.unwrap();
                reader.get_mut().flush().await.unwrap();
            }
        });

        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let ping_val = client.ping(Duration::from_secs(2)).await.unwrap();
        assert_eq!(ping_val["set_display_power"], true);

        let t = client.startup_timings();
        assert_eq!(t.helper_init_ms, 18);
        assert_eq!(t.helper_uiautomation_ms, 94);
        assert_eq!(t.helper_socket_ms, 3);
        assert!(t.watchdog_active);
        assert_eq!(t.watchdog_beats, 42);

        let off = client
            .set_display_power(false, None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(off["mode"], 0);
        assert_eq!(off["power_on"], false);
        assert_eq!(off["display_id"], 0);

        let on = client
            .set_display_power(true, Some(1), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(on["mode"], 2);
        assert_eq!(on["power_on"], true);
        assert_eq!(on["display_id"], 1);

        let err = client
            .set_display_power(false, Some(99), Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "DISPLAY_POWER_UNSUPPORTED");

        client.close().await;
        srv.await.unwrap();

        let log = received.lock().await;
        assert_eq!(log[0], ("ping".into(), String::new()));
        assert_eq!(log[1], ("set_display_power".into(), "0 0".into()));
        assert_eq!(log[2], ("set_display_power".into(), "2 1".into()));
        assert_eq!(log[3], ("set_display_power".into(), "0 99".into()));
    }

    #[test]
    fn input_fast_event_30_byte_be_codec_roundtrips_and_rejects_bad_len() {
        let ev = InputFastEvent::touch(
            2,
            5,
            INPUT_FAST_ACTION_MOVE,
            540.5,
            1200.25,
            0.75,
            FLAG_NO_ACK,
        );
        let wire = ev.encode_be();
        assert_eq!(wire.len(), 30);
        assert_eq!(wire[0], INPUT_FAST_KIND_TOUCH);
        assert_eq!(wire[9], INPUT_FAST_ACTION_MOVE);
        let decoded = InputFastEvent::decode_be(&wire).unwrap();
        assert_eq!(decoded, ev);

        let key_ev = InputFastEvent::key(0, 66, INPUT_FAST_ACTION_DOWN, 1, 0);
        assert_eq!(
            InputFastEvent::decode_be(&key_ev.encode_be()).unwrap(),
            key_ev
        );

        let rel = InputFastEvent::release_all(0, FLAG_NO_ACK);
        assert_eq!(rel.kind, INPUT_FAST_KIND_RELEASE_ALL);
        assert_eq!(InputFastEvent::decode_be(&rel.encode_be()).unwrap(), rel);

        assert_eq!(
            InputFastEvent::decode_be(&[0u8; 29]).unwrap_err().code(),
            "INPUT_FAST_BAD_FRAME"
        );
    }

    #[tokio::test]
    async fn input_fast_client_loopback_secret_ack_and_no_ack_batch() {
        let secret = [0xA7u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_sec = [0u8; 32];
            sock.read_exact(&mut got_sec).await.unwrap();
            assert_eq!(got_sec, secret);

            let mut frame = [0u8; INPUT_FAST_EVENT_LEN];
            // 1. Acked touch event -> reply 0x00
            sock.read_exact(&mut frame).await.unwrap();
            let ev1 = InputFastEvent::decode_be(&frame).unwrap();
            assert_eq!(ev1.flags, 0);
            sock.write_all(&[0x00]).await.unwrap();

            // 2. Batch of 2 NO_ACK events -> no reply
            sock.read_exact(&mut frame).await.unwrap();
            let ev2 = InputFastEvent::decode_be(&frame).unwrap();
            assert_eq!(ev2.flags, FLAG_NO_ACK);
            sock.read_exact(&mut frame).await.unwrap();
            let ev3 = InputFastEvent::decode_be(&frame).unwrap();
            assert_eq!(ev3.kind, INPUT_FAST_KIND_RELEASE_ALL);

            // 3. Acked event rejected by helper -> reply 0x01
            sock.read_exact(&mut frame).await.unwrap();
            sock.write_all(&[0x01]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let mut client = InputFastClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        client
            .send(
                &InputFastEvent::touch(0, 1, INPUT_FAST_ACTION_DOWN, 100.0, 200.0, 1.0, 0),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        client
            .send_batch(
                &[
                    InputFastEvent::touch(
                        0,
                        1,
                        INPUT_FAST_ACTION_MOVE,
                        150.0,
                        250.0,
                        1.0,
                        FLAG_NO_ACK,
                    ),
                    InputFastEvent::release_all(0, FLAG_NO_ACK),
                ],
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let err = client
            .send(
                &InputFastEvent::key(0, 4, INPUT_FAST_ACTION_DOWN, 0, 0),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "INPUT_FAST_FAILED");
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_dex_v5_touch_plan_video_audio_uhid_and_fast_commands_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let seen_srv = Arc::clone(&seen);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                let mut parts = trimmed.splitn(2, ' ');
                let cmd = parts.next().unwrap_or("");
                let payload = parts
                    .next()
                    .map(|b| String::from_utf8(B64.decode(b).unwrap()).unwrap())
                    .unwrap_or_default();
                seen_srv.lock().await.push((cmd.to_string(), payload));
                let reply = match cmd {
                    "quit" => break,
                    "video_stream_start" => "{\"ok\":true,\"socket\":\"h_video\"}\n",
                    "audio_stream_start" => "{\"ok\":true,\"socket\":\"h_audio\"}\n",
                    "input_fast_start" => "{\"ok\":true,\"socket\":\"h_input\"}\n",
                    _ => "{\"ok\":true}\n",
                };
                reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
                reader.get_mut().flush().await.unwrap();
            }
        });

        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let plan = crate::gestures::build_ease_in_out_drag(100, 200, 300, 400, 80, 0).unwrap();
        client
            .inject_touch_plan(&plan, Duration::from_secs(2))
            .await
            .unwrap();
        let vs = client
            .video_stream_start(
                1280,
                4_000_000,
                30,
                Some(0),
                "baseline",
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(vs["socket"], "h_video");
        client
            .video_stream_request_sync(Duration::from_secs(2))
            .await
            .unwrap();
        client
            .video_stream_stop(Duration::from_secs(2))
            .await
            .unwrap();
        let aus = client
            .audio_stream_start(48_000, 2, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(aus["socket"], "h_audio");
        client
            .audio_stream_stop(Duration::from_secs(2))
            .await
            .unwrap();
        let ifs = client
            .input_fast_start(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ifs["socket"], "h_input");
        client
            .uhid_create_on_display(1, "keyboard", "agent-kbd", Some(2), Duration::from_secs(2))
            .await
            .unwrap();
        client
            .uhid_create(2, "mouse", "agent-mouse", Duration::from_secs(2))
            .await
            .unwrap();
        client
            .uhid_input(
                1,
                &[0x02, 0x00, 0x04, 0, 0, 0, 0, 0],
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        client
            .uhid_destroy(1, Duration::from_secs(2))
            .await
            .unwrap();
        let rel = client.release_all().await.unwrap();
        assert_eq!(rel["ok"], true);
        client.close().await;
        srv.await.unwrap();

        let recorded = seen.lock().await;
        let cmds: Vec<&str> = recorded.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(
            cmds,
            vec![
                "inject_touch_plan",
                "video_stream_start",
                "video_request_sync",
                "video_stream_stop",
                "audio_stream_start",
                "audio_stream_stop",
                "input_fast_start",
                "uhid_create",
                "uhid_create",
                "uhid_input",
                "uhid_destroy",
                "release_all",
                "quit"
            ]
        );
        assert!(recorded[7].1.contains("\"display_id\":2"));
        assert!(!recorded[8].1.contains("display_id"));
        assert!(recorded[9].1.contains("\"0200040000000000\""));
    }

    #[tokio::test]
    async fn release_all_uses_nonblocking_side_channel_while_primary_conn_is_busy() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let (unblock_tx, unblock_rx) = tokio::sync::oneshot::channel::<()>();
        let unblock_rx = Arc::new(Mutex::new(Some(unblock_rx)));

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let rx_slot = Arc::clone(&unblock_rx);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim().to_string();
                        line.clear();
                        if trimmed.starts_with("auth ") {
                            let _ = reader.get_mut().write_all(b"{\"ok\":true}\n").await;
                            let _ = reader.get_mut().flush().await;
                        } else if trimmed == "slow_cmd" {
                            if let Some(rx) = rx_slot.lock().await.take() {
                                let _ = rx.await;
                            }
                            let _ = reader
                                .get_mut()
                                .write_all(b"{\"ok\":true,\"slow\":true}\n")
                                .await;
                            let _ = reader.get_mut().flush().await;
                        } else if trimmed == "release_all" {
                            let _ = reader
                                .get_mut()
                                .write_all(b"{\"ok\":true,\"released_pointers\":2}\n")
                                .await;
                            let _ = reader.get_mut().flush().await;
                            break;
                        } else if trimmed == "quit" {
                            break;
                        }
                    }
                });
            }
        });

        let client =
            HelperDexClient::connect_socket_with_token(addr, Some(token), Duration::from_secs(2))
                .await
                .unwrap();

        let slow_client = client.clone();
        let slow_task = tokio::spawn(async move {
            slow_client
                .request("slow_cmd", "", Duration::from_secs(5))
                .await
        });

        // Wait briefly for `slow_task` to acquire `self.conn`.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let t0 = Instant::now();
        let rel = client.release_all().await.unwrap();
        assert_eq!(rel["ok"], true);
        assert_eq!(rel["released_pointers"], 2);
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "OOB release_all must not wait behind slow primary command"
        );

        let _ = unblock_tx.send(());
        let slow_res = slow_task.await.unwrap().unwrap();
        assert_eq!(slow_res["slow"], true);
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn audio_stream_start_with_source_encodes_optional_source() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed == "quit" {
                    reader
                        .get_mut()
                        .write_all(b"{\"ok\":true,\"quit\":true}\n")
                        .await
                        .unwrap();
                    break;
                }
                let (_cmd, b64) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
                let payload = String::from_utf8(B64.decode(b64).unwrap()).unwrap();
                received_srv.lock().await.push(payload);
                reader
                    .get_mut()
                    .write_all(b"{\"ok\":true,\"socket\":\"h_audio\"}\n")
                    .await
                    .unwrap();
            }
        });

        let client = HelperDexClient::connect_socket_with_token(addr, None, Duration::from_secs(2))
            .await
            .unwrap();
        client
            .audio_stream_start_with_source(48_000, 2, Some("playback"), Duration::from_secs(2))
            .await
            .unwrap();
        client
            .audio_stream_start(44_100, 1, Duration::from_secs(2))
            .await
            .unwrap();
        client.close().await;
        srv.await.unwrap();

        let payloads = received.lock().await;
        assert_eq!(payloads.len(), 2);
        let first: Value = serde_json::from_str(&payloads[0]).unwrap();
        assert_eq!(first["sample_rate"], 48_000);
        assert_eq!(first["channels"], 2);
        assert_eq!(first["source"], "playback");

        let second: Value = serde_json::from_str(&payloads[1]).unwrap();
        assert_eq!(second["sample_rate"], 44_100);
        assert_eq!(second["channels"], 1);
        assert!(second.get("source").is_none());
    }

    // ------------------------------------------------------------------------------------------
    // Rev 7 tests
    // ------------------------------------------------------------------------------------------

    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                a += u32::from(byte);
                b += a;
            }
            a %= 65_521;
            b %= 65_521;
        }
        (b << 16) | a
    }

    #[test]
    fn embedded_helper_dex_v8_hash_header_checksum_and_strings() {
        assert_eq!(HELPER_DEX_REV, 8);
        assert_eq!(embedded_helper_dex_sha256(), EMBEDDED_HELPER_DEX_SHA256);
        let dex = EMBEDDED_HELPER_DEX;
        // `dex\n0NN\0` magic with a 3-digit version.
        assert_eq!(&dex[0..4], b"dex\n");
        assert!(dex[4..7].iter().all(u8::is_ascii_digit));
        assert_eq!(dex[7], 0);
        let checksum = u32::from_le_bytes([dex[8], dex[9], dex[10], dex[11]]);
        assert_eq!(checksum, adler32(&dex[12..]), "DEX Adler-32 checksum");
        let file_size = u32::from_le_bytes([dex[32], dex[33], dex[34], dex[35]]) as usize;
        assert_eq!(file_size, dex.len());
        let header_size = u32::from_le_bytes([dex[36], dex[37], dex[38], dex[39]]);
        assert_eq!(header_size, 0x70);
        let endian = u32::from_le_bytes([dex[40], dex[41], dex[42], dex[43]]);
        assert_eq!(endian, 0x1234_5678);
        // The rev-7 command strings are compiled into the DEX string pool.
        for needle in [
            &b"fast_mode"[..],
            b"ime_paste",
            b"supports_set_text",
            b"supports_paste",
            b"in_flutter",
            b"in_webview",
            b"clipboard_restored",
            b"window_state",
            b"--require-auth",
            b"--watchdog",
        ] {
            assert!(
                dex.windows(needle.len()).any(|w| w == needle),
                "embedded DEX is missing {:?}",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn fast_frame_codec_roundtrips_and_redacts_text_in_debug() {
        let op = FastOp::Tap {
            x: 540,
            y: -3,
            hold_ms: 40,
            display_id: 2,
        };
        let frame = encode_fast_frame(7, &op, false).unwrap();
        let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(len, frame.len() - 4);
        assert_eq!(len, FAST_REQUEST_HEADER_LEN + 16);
        let (hdr, payload) = decode_fast_request(&frame[4..]).unwrap();
        assert_eq!(
            hdr,
            FastRequestHeader {
                op: FAST_OP_TAP,
                flags: 0,
                seq: 7
            }
        );
        assert_eq!(&payload[0..4], &540i32.to_be_bytes());
        assert_eq!(&payload[4..8], &(-3i32).to_be_bytes());
        assert_eq!(&payload[8..12], &40i32.to_be_bytes());
        assert_eq!(&payload[12..16], &2i32.to_be_bytes());

        let no_ack = encode_fast_frame(8, &FastOp::Ping, true).unwrap();
        assert_eq!(no_ack.len(), 4 + FAST_REQUEST_HEADER_LEN);
        assert_eq!(no_ack[5], FAST_FLAG_NO_ACK);

        // Korean / emoji UTF-8 text with a target point and display.
        let text = "안녕하세요 👋 테스트";
        let st = FastOp::SetText {
            text: text.into(),
            clear: true,
            point: Some((10, 20)),
            display_id: Some(3),
        };
        let frame = encode_fast_frame(9, &st, false).unwrap();
        let (hdr, p) = decode_fast_request(&frame[4..]).unwrap();
        assert_eq!(hdr.op, FAST_OP_SET_TEXT);
        assert_eq!(p[0], 0x03); // clear | has_point
        assert_eq!(&p[1..5], &3i32.to_be_bytes());
        assert_eq!(&p[5..9], &10i32.to_be_bytes());
        assert_eq!(&p[9..13], &20i32.to_be_bytes());
        let tlen = u32::from_be_bytes([p[13], p[14], p[15], p[16]]) as usize;
        assert_eq!(&p[17..17 + tlen], text.as_bytes());

        let paste = FastOp::ImePaste {
            text: "비밀 메모".into(),
            point: None,
            display_id: None,
        };
        let frame = encode_fast_frame(10, &paste, false).unwrap();
        let (_, p) = decode_fast_request(&frame[4..]).unwrap();
        assert_eq!(p[0], 0);
        assert_eq!(&p[1..5], &(-1i32).to_be_bytes());
        assert!(paste.carries_text() && st.carries_text() && !op.carries_text());
        assert!(!FastOp::Ping.is_mutating() && FastOp::ReleaseAll.is_mutating());

        let dbg = format!("{st:?} {paste:?}");
        assert!(!dbg.contains("안녕") && !dbg.contains("비밀"), "{dbg}");
        assert!(dbg.contains("text_len"));

        // Ack codec.
        let ack = encode_fast_ack(FAST_STATUS_OK, 9, 812, r#"{"ok":true,"applied":true}"#);
        let a = decode_fast_ack(&ack[4..]).unwrap();
        assert!(a.is_ok());
        assert_eq!((a.seq, a.elapsed_us), (9, 812));
        assert_eq!(a.detail["applied"], true);
        assert_eq!(a.error_code(), None);
        let bad = encode_fast_ack(FAST_STATUS_UNKNOWN_OP, 1, 0, "");
        let b = decode_fast_ack(&bad[4..]).unwrap();
        assert_eq!(b.error_code().as_deref(), Some("FAST_UNKNOWN_OP"));
        assert_eq!(
            decode_fast_ack(&[0u8; 5]).unwrap_err().code(),
            "FAST_BAD_ACK"
        );
        let mut corrupt = ack[4..].to_vec();
        corrupt.pop();
        assert_eq!(
            decode_fast_ack(&corrupt).unwrap_err().code(),
            "FAST_BAD_ACK"
        );
        assert_eq!(
            decode_fast_request(&[1, 0]).unwrap_err().code(),
            "FAST_BAD_FRAME"
        );
        let huge = FastOp::SetText {
            text: "x".repeat(FAST_MAX_FRAME),
            clear: false,
            point: None,
            display_id: None,
        };
        assert_eq!(
            encode_fast_frame(1, &huge, false).unwrap_err().code(),
            "FAST_FRAME_TOO_LARGE"
        );
    }

    /// Mock rev-7 (or rev-6 when `v7 == false`) helper speaking the line protocol, `fast_mode`
    /// and `ime_paste`. Logs `(cmd_or_op, seq, text_len)` only, never raw text.
    async fn spawn_mock_helper(
        listener: TcpListener,
        token: Option<&'static str>,
        v7: bool,
        log: Arc<Mutex<Vec<String>>>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut authed = token.is_none();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let trimmed = line.trim();
                        let (cmd, rest) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
                        let w = reader.get_mut();
                        if cmd == "auth" {
                            authed = Some(rest) == token;
                            let _ = w
                                .write_all(if authed {
                                    b"{\"ok\":true,\"authenticated\":true}\n" as &[u8]
                                } else {
                                    b"{\"ok\":false,\"error\":\"AUTH_FAILED\"}\n"
                                })
                                .await;
                            if !authed {
                                return;
                            }
                            continue;
                        }
                        if !authed {
                            let _ = w
                                .write_all(b"{\"ok\":false,\"error\":\"AUTH_REQUIRED\"}\n")
                                .await;
                            return;
                        }
                        let payload = String::from_utf8(B64.decode(rest).unwrap_or_default())
                            .unwrap_or_default();
                        let reply = match cmd {
                            "quit" => {
                                let _ = w.write_all(b"{\"ok\":true,\"quit\":true}\n").await;
                                return;
                            }
                            "ping" => {
                                serde_json::json!({"ok": true, "api": 35, "helper_rev": if v7 {7} else {6}, "fast_batch": v7})
                            }
                            "fast_mode" if v7 => {
                                log.lock().await.push("fast_mode".into());
                                let _ = w
                                    .write_all(b"{\"ok\":true,\"fast_mode\":true,\"fast_version\":1,\"helper_rev\":7,\"max_frame\":1048576}\n")
                                    .await;
                                serve_mock_fast(&mut reader, &log).await;
                                return;
                            }
                            "ime_paste" if v7 => {
                                let body: Value = serde_json::from_str(&payload).unwrap();
                                let text = body["text"].as_str().unwrap_or("");
                                log.lock()
                                    .await
                                    .push(format!("ime_paste len={}", text.chars().count()));
                                if text.contains("FAIL") {
                                    serde_json::json!({"ok": false, "pasted": false, "method": "none", "clipboard_restored": true, "had_previous_clip": true, "error": "PASTE_FAILED", "message": "rejected"})
                                } else {
                                    serde_json::json!({"ok": true, "pasted": true, "method": "action_paste", "verified": true, "supports_paste": true, "password": false, "length": text.encode_utf16().count(), "had_previous_clip": true, "clipboard_restored": true})
                                }
                            }
                            other => {
                                serde_json::json!({"ok": false, "error": "UNKNOWN_CMD", "message": format!("Unknown helper command: {other}")})
                            }
                        };
                        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    }
                });
            }
        })
    }

    async fn serve_mock_fast(reader: &mut BufReader<TcpStream>, log: &Arc<Mutex<Vec<String>>>) {
        loop {
            let mut len_buf = [0u8; 4];
            if reader.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).await.is_err() {
                return;
            }
            let (hdr, payload) = decode_fast_request(&body).unwrap();
            let text_len = if matches!(hdr.op, FAST_OP_SET_TEXT | FAST_OP_IME_PASTE) {
                let tl = u32::from_be_bytes([payload[13], payload[14], payload[15], payload[16]]);
                std::str::from_utf8(&payload[17..17 + tl as usize])
                    .unwrap()
                    .chars()
                    .count()
            } else {
                0
            };
            log.lock()
                .await
                .push(format!("op={} seq={} len={text_len}", hdr.op, hdr.seq));
            if hdr.flags & FAST_FLAG_NO_ACK != 0 {
                continue;
            }
            let (status, detail, seq) = match hdr.op {
                FAST_OP_TAP | FAST_OP_SWIPE | FAST_OP_KEY | FAST_OP_PING | FAST_OP_RELEASE_ALL => {
                    (FAST_STATUS_OK, r#"{"ok":true}"#.to_string(), hdr.seq)
                }
                FAST_OP_SET_TEXT => (
                    FAST_STATUS_OK,
                    r#"{"ok":true,"applied":true,"verified":true,"supports_set_text":true}"#.into(),
                    hdr.seq,
                ),
                FAST_OP_IME_PASTE => (
                    FAST_STATUS_OK,
                    r#"{"ok":true,"pasted":true,"clipboard_restored":true}"#.into(),
                    hdr.seq,
                ),
                // Simulates a desynchronised helper answering with the wrong sequence id.
                0x7E => (FAST_STATUS_OK, "{}".into(), hdr.seq.wrapping_add(100)),
                _ => (
                    FAST_STATUS_UNKNOWN_OP,
                    r#"{"ok":false,"error":"FAST_UNKNOWN_OP"}"#.into(),
                    hdr.seq,
                ),
            };
            let ack = encode_fast_ack(status, seq, 42, &detail);
            if reader.get_mut().write_all(&ack).await.is_err() {
                return;
            }
        }
    }

    #[tokio::test]
    async fn fast_channel_pipelines_monotonic_seqs_over_authenticated_helper_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_mock_helper(listener, Some("tok7"), true, Arc::clone(&log)).await;

        let helper =
            HelperDexClient::connect_socket_with_token(addr, Some("tok7"), Duration::from_secs(2))
                .await
                .unwrap();
        let mut fast = helper
            .open_fast_channel(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(fast.helper_rev(), 7);
        assert_eq!(fast.next_seq(), 1);

        let ops = vec![
            FastOp::Tap {
                x: 100,
                y: 200,
                hold_ms: 40,
                display_id: 0,
            },
            FastOp::Swipe {
                x1: 500,
                y1: 1600,
                x2: 500,
                y2: 400,
                duration_ms: 250,
                steps: 12,
                display_id: 0,
            },
            FastOp::Key {
                keycode: 66,
                meta: 0,
                hold_ms: 20,
                display_id: 0,
            },
            FastOp::SetText {
                text: "한국어 입력 ✅".into(),
                clear: true,
                point: None,
                display_id: None,
            },
            FastOp::ImePaste {
                text: "붙여넣기".into(),
                point: Some((300, 900)),
                display_id: Some(0),
            },
        ];
        let out = fast.pipeline(&ops, Duration::from_secs(2)).await.unwrap();
        assert!(out.all_ok());
        let seqs: Vec<u32> = out.acks.iter().map(|a| a.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
        assert!(out.acks.iter().all(|a| a.elapsed_us == 42));
        assert_eq!(out.acks[4].detail["clipboard_restored"], true);
        assert_eq!(fast.frames_sent(), 5);

        let ping = fast
            .send(&FastOp::Ping, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ping.seq, 6);
        let fire = fast
            .send_no_ack(&[FastOp::ReleaseAll], Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(fire, vec![7]);
        // The connection stays in sync after a fire-and-forget frame.
        let after = fast
            .send(&FastOp::Ping, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(after.seq, 8);

        let entries = log.lock().await.clone();
        assert_eq!(entries[0], "fast_mode");
        assert!(
            entries.contains(&"op=4 seq=4 len=8".to_string()),
            "{entries:?}"
        );
        assert!(
            entries.contains(&"op=5 seq=5 len=4".to_string()),
            "{entries:?}"
        );
        assert!(
            entries.contains(&"op=7 seq=7 len=0".to_string()),
            "{entries:?}"
        );
        fast.close().await;
        helper.close().await;
        srv.abort();
    }

    #[tokio::test]
    async fn fast_channel_seq_mismatch_poisons_and_v6_helper_reports_unsupported() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_mock_helper(listener, None, true, Arc::clone(&log)).await;
        let mut fast = HelperFastClient::connect_tcp(addr, None, Duration::from_secs(2))
            .await
            .unwrap();
        // Craft a raw frame with op 0x7E (mock answers with a wrong seq).
        let frame = {
            let mut body = vec![0x7E, 0];
            body.extend_from_slice(&1u32.to_be_bytes());
            let mut f = (body.len() as u32).to_be_bytes().to_vec();
            f.extend_from_slice(&body);
            f
        };
        fast.stream.get_mut().write_all(&frame).await.unwrap();
        fast.next_seq = 2;
        // The stale ack for seq 101 is read when seq 2 is expected.
        let err = fast
            .send(&FastOp::Ping, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "FAST_SEQ_MISMATCH");
        assert!(fast.is_poisoned());
        let again = fast
            .send(&FastOp::Ping, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(again.code(), "FAST_MODE_POISONED");
        srv.abort();

        let listener6 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr6 = listener6.local_addr().unwrap();
        let srv6 =
            spawn_mock_helper(listener6, None, false, Arc::new(Mutex::new(Vec::new()))).await;
        let err = HelperFastClient::connect_tcp(addr6, None, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "FAST_MODE_UNSUPPORTED");
        let helper6 = HelperDexClient::connect_socket(addr6, Duration::from_secs(2))
            .await
            .unwrap();
        let err = helper6
            .ime_paste("안녕", None, None, None, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "IME_PASTE_UNSUPPORTED");
        helper6.close().await;
        srv6.abort();
    }

    #[tokio::test]
    async fn ime_paste_roundtrip_reports_restore_without_echoing_text() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_mock_helper(listener, None, true, Arc::clone(&log)).await;
        let helper = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let ok = helper
            .ime_paste(
                "한글 😀 paste",
                Some((5, 6)),
                Some(0),
                Some(150),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(ok.pasted && ok.verified && ok.clipboard_restored && ok.had_previous_clip);
        assert_eq!(ok.method, "action_paste");
        assert_eq!(ok.length, "한글 😀 paste".encode_utf16().count());
        let failed = helper
            .ime_paste("FAIL", None, None, None, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!failed.pasted);
        assert!(
            failed.clipboard_restored,
            "restore must run even on failure"
        );
        assert_eq!(failed.error.as_deref(), Some("PASTE_FAILED"));
        let ser = serde_json::to_string(&ok).unwrap();
        assert!(!ser.contains("한글"));
        assert_eq!(
            log.lock().await.clone(),
            vec![
                "ime_paste len=10".to_string(),
                "ime_paste len=4".to_string()
            ]
        );
        helper.close().await;
        srv.abort();

        let payload: Value = serde_json::from_str(&build_ime_paste_payload(
            "가",
            Some((1, 2)),
            Some(3),
            Some(9999),
        ))
        .unwrap();
        assert_eq!(payload["settle_ms"], 2000);
        assert_eq!(
            (payload["x"].as_i64(), payload["y"].as_i64()),
            (Some(1), Some(2))
        );
        assert_eq!(payload["display_id"], 3);
        let err = parse_ime_paste_response(&serde_json::json!({
            "ok": false, "error": "NO_FOCUSED_INPUT", "message": "none"
        }))
        .unwrap_err();
        assert_eq!(err.code(), "NO_FOCUSED_INPUT");
        let err = parse_ime_paste_response(&serde_json::json!({
            "ok": false, "error": "CLIPBOARD_SNAPSHOT_FAILED"
        }))
        .unwrap_err();
        assert_eq!(err.code(), "CLIPBOARD_SNAPSHOT_FAILED");
    }

    fn v7_node(
        depth: u64,
        index: u64,
        path: &str,
        class: &str,
        extra: serde_json::Value,
    ) -> serde_json::Value {
        let mut n = serde_json::json!({
            "index": index, "depth": depth, "child_count": 0,
            "package": "com.example.app", "class_name": class,
            "text": "", "content_desc": "", "resource_id": "", "hint": "",
            "bounds": {"x": 0, "y": depth as i64 * 100, "width": 400, "height": 90},
            "clickable": false, "long_clickable": false, "enabled": true, "focused": false,
            "selected": false, "checked": false, "scrollable": false, "editable": false,
            "password": false, "visible": true, "window_id": 11, "index_path": path,
        });
        if let (Some(dst), Some(src)) = (n.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        n
    }

    #[test]
    fn v7_semantics_tag_flutter_webview_compose_without_losing_nested_controls() {
        let resp = serde_json::json!({
            "ok": true,
            "nodes": [
                v7_node(0, 0, "0", "android.widget.FrameLayout", serde_json::json!({})),
                v7_node(1, 0, "0.0", "io.flutter.embedding.android.FlutterView",
                    serde_json::json!({"framework": "flutter", "in_flutter": true, "framework_root": true})),
                v7_node(2, 0, "0.0.0", "android.widget.EditText", serde_json::json!({
                    "framework": "flutter", "in_flutter": true, "editable": true, "focused": true,
                    "hint": "이메일", "input_type": 0x21, "max_text_length": 64,
                    "supports_set_text": true, "supports_paste": true,
                    "state_desc": "required", "role_desc": "Text field",
                    "error": "Invalid email", "tooltip_text": "Your login", "pane_title": "Sign in"
                })),
                v7_node(2, 1, "0.0.1", "android.widget.Button", serde_json::json!({
                    "framework": "flutter", "in_flutter": true, "clickable": true, "text": "Continue"
                })),
                v7_node(1, 1, "0.1", "android.webkit.WebView",
                    serde_json::json!({"framework": "webview", "in_webview": true, "framework_root": true})),
                v7_node(2, 0, "0.1.0", "android.widget.EditText", serde_json::json!({
                    "framework": "webview", "in_webview": true, "editable": true,
                    "password": true, "input_type": 0x81, "supports_set_text": true, "supports_paste": false,
                    "web_role": "textbox"
                })),
                v7_node(1, 2, "0.2", "androidx.compose.ui.platform.ComposeView",
                    serde_json::json!({"framework": "compose", "in_compose": true, "framework_root": true})),
                v7_node(2, 0, "0.2.0", "android.view.View", serde_json::json!({
                    "framework": "compose", "in_compose": true, "clickable": true,
                    "content_desc": "Settings", "test_tag": "settings_btn"
                })),
            ]
        });
        let v7 = parse_helper_ax_dump_v7(&resp, false, true).unwrap();
        assert!(v7.helper_v7);
        assert_eq!(v7.semantics.len(), v7.dump.nodes.len());
        let find = |path: &str| {
            let i = v7
                .dump
                .nodes
                .iter()
                .position(|n| n.index_path == path)
                .unwrap_or_else(|| panic!("node {path} lost"));
            (&v7.dump.nodes[i], &v7.semantics[i])
        };
        let (email, es) = find("0.0.0");
        assert_eq!(es.framework, AxFramework::Flutter);
        assert!(es.from_helper);
        assert_eq!(es.supports_set_text, Some(true));
        assert_eq!(es.supports_paste, Some(true));
        assert_eq!(es.input_type, Some(0x21));
        assert_eq!(es.input_kind(), Some("text"));
        assert_eq!(es.max_text_length, Some(64));
        assert!(!es.input_type_is_password());
        assert_eq!(email.hint, "이메일");
        assert_eq!(email.state_desc, "required");
        assert_eq!(email.role_desc, "Text field");
        assert_eq!(email.error, "Invalid email");
        assert_eq!(email.tooltip_text.as_deref(), Some("Your login"));
        assert_eq!(email.pane_title.as_deref(), Some("Sign in"));
        let (btn, bs) = find("0.0.1");
        assert!(btn.clickable);
        assert_eq!(bs.framework, AxFramework::Flutter);
        assert_eq!(bs.supports_set_text, Some(false));
        let (_, root) = find("0.0");
        assert!(root.framework_root);
        let (pw, ps) = find("0.1.0");
        assert!(pw.password && pw.text.is_empty());
        assert_eq!(ps.framework, AxFramework::Webview);
        assert!(ps.input_type_is_password());
        assert_eq!(ps.supports_paste, Some(false));
        let (_, cs) = find("0.2.0");
        assert_eq!(cs.framework, AxFramework::Compose);
        let (_, top) = find("0");
        assert_eq!(top.framework, AxFramework::Native);
        let json = serde_json::to_value(&v7.semantics[0]).unwrap();
        assert_eq!(json["framework"], "native");
    }

    #[test]
    fn v6_dump_falls_back_to_inferred_framework_semantics() {
        // v6 helper: no index_path / framework fields at all.
        let mut nodes = Vec::new();
        for (depth, index, class, extra) in [
            (
                0u64,
                0u64,
                "android.widget.FrameLayout",
                serde_json::json!({}),
            ),
            (
                1,
                0,
                "io.flutter.embedding.android.FlutterView",
                serde_json::json!({}),
            ),
            (
                2,
                0,
                "android.view.View",
                serde_json::json!({"clickable": true, "content_desc": "Play"}),
            ),
            (
                1,
                1,
                "android.widget.TextView",
                serde_json::json!({"text": "Native label"}),
            ),
            (1, 2, "android.webkit.WebView", serde_json::json!({})),
            (
                2,
                0,
                "android.view.View",
                serde_json::json!({"clickable": true, "text": "Link"}),
            ),
        ] {
            let mut n = v7_node(depth, index, "", class, extra);
            n.as_object_mut().unwrap().remove("index_path");
            nodes.push(n);
        }
        let resp = serde_json::json!({"ok": true, "nodes": nodes});
        let v7 = parse_helper_ax_dump_v7(&resp, false, true).unwrap();
        assert!(!v7.helper_v7);
        let fw_of = |label: &str| {
            let i = v7.dump.nodes.iter().position(|n| n.label == label).unwrap();
            (v7.semantics[i].framework, v7.semantics[i].from_helper)
        };
        assert_eq!(fw_of("Play"), (AxFramework::Flutter, false));
        assert_eq!(fw_of("Native label").0, AxFramework::Native);
        assert_eq!(fw_of("Link").0, AxFramework::Webview);
        assert!(
            v7.semantics
                .iter()
                .all(|s| s.supports_set_text.is_none() || !s.from_helper)
        );

        // Standalone inference over parsed AxNodes (e.g. uiautomator) with web_role-only hints.
        let parsed = vec![
            AxNode {
                class_name: "android.view.View".into(),
                web_role: "button".into(),
                depth: 0,
                ..AxNode::default()
            },
            AxNode {
                class_name: "androidx.compose.ui.platform.AndroidComposeView".into(),
                depth: 0,
                window_id: Some(2),
                ..AxNode::default()
            },
            AxNode {
                class_name: "android.view.View".into(),
                depth: 1,
                window_id: Some(2),
                ..AxNode::default()
            },
        ];
        let inferred = infer_ax_frameworks(&parsed);
        assert_eq!(inferred[0], (AxFramework::Webview, false));
        assert_eq!(inferred[1], (AxFramework::Compose, true));
        assert_eq!(inferred[2], (AxFramework::Compose, false));
        assert_eq!(AxFramework::parse("Flutter"), AxFramework::Flutter);
        assert_eq!(AxFramework::parse("weird"), AxFramework::Native);
    }

    #[test]
    fn helper_cmd_safety_classification_blocks_mutating_and_stateful_once_fallback() {
        for stateful in [
            "vdisplay_create",
            "vdisplay_capture",
            "vdisplay_destroy",
            "uhid_create",
            "uhid_input",
            "uhid_destroy",
            "video_stream_start",
            "audio_stream_start",
            "input_fast_start",
            "release_all",
            "set_target_uid",
        ] {
            assert!(
                helper_cmd_requires_persistent_socket(stateful),
                "{stateful} must require persistent socket"
            );
            assert!(
                !helper_cmd_is_read_only(stateful),
                "{stateful} must not be read-only"
            );
        }
        for mutating in [
            "inject_tap",
            "inject_drag",
            "inject_pinch",
            "inject_key",
            "inject_touch_plan",
            "set_text",
            "set_text_ex",
            "set_text_at",
            "ime_paste",
            "ime_enter",
            "set_clipboard",
            "set_display_power",
            "unknown_future_cmd",
        ] {
            assert!(
                !helper_cmd_is_read_only(mutating),
                "{mutating} must not be auto-retried after write"
            );
        }
        for ro in [
            "ping",
            "dump",
            "display_info",
            "window_state",
            "get_clipboard",
        ] {
            assert!(helper_cmd_is_read_only(ro));
            assert!(!helper_cmd_requires_persistent_socket(ro));
        }
    }

    #[tokio::test]
    async fn helper_request_clears_cached_session_on_eof_and_never_retries_mutating_write() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0 && line.starts_with("inject_tap "));
            // Drop socket without replying (EOF after command was written).
        });

        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(client.active_socket_name().is_some());
        let err = client
            .request("inject_tap", "100 200", Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "HELPER_EOF");
        // Teardown must clear cached socket/secret so stale side-channel lookups cannot proceed.
        assert!(client.active_socket_name().is_none());
        assert!(client.last_secret.lock().unwrap().is_none());
        assert!(client.last_auth_token.lock().unwrap().is_none());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn input_fast_client_poisons_stream_after_batch_rejection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = [0x42u8; 32];

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_secret = [0u8; 32];
            sock.read_exact(&mut got_secret).await.unwrap();
            assert_eq!(got_secret, secret);
            let mut batch_buf = [0u8; INPUT_FAST_EVENT_LEN * 2];
            sock.read_exact(&mut batch_buf).await.unwrap();
            // Reject first event, accept second -> both acks sent on the wire.
            sock.write_all(&[0x01, 0x00]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let mut client = InputFastClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!client.is_poisoned());
        let events = [
            InputFastEvent::touch(0, 1, INPUT_FAST_ACTION_DOWN, 10.0, 20.0, 1.0, 0),
            InputFastEvent::touch(0, 1, INPUT_FAST_ACTION_UP, 10.0, 20.0, 0.0, 0),
        ];
        let err = client
            .send_batch(&events, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "INPUT_FAST_FAILED");
        assert!(client.is_poisoned());
        // Any subsequent write on the poisoned stream must fail closed immediately.
        let err2 = client
            .send(&events[0], Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err2.code(), "INPUT_FAST_POISONED");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_window_state_preserves_flag_secure_and_fails_closed_when_empty() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(sock);
            let mut reader = BufReader::new(r);
            for idx in 0..2 {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                assert!(n > 0 && line.starts_with("window_state"));
                let resp = if idx == 0 {
                    serde_json::json!({
                        "ok": true,
                        "windows": "  Window #1 Window{abc u0 com.example.secure/Main}:\n    mHasSurface=true isOnScreen=true isVisible=true\n    mSecure=true fl=FLAG_SECURE\n  mCurrentFocus=Window{abc u0 com.example.secure/Main}\n",
                        "activities": "  topResumedActivity=ActivityRecord{1 u0 com.example.secure/.Main t1}\n"
                    })
                } else {
                    serde_json::json!({
                        "ok": true,
                        "windows": "   ",
                        "activities": ""
                    })
                };
                w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
                w.flush().await.unwrap();
            }
        });

        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let (wins, acts) = client
            .window_state(true, Duration::from_secs(2))
            .await
            .unwrap();
        let sec = crate::parse_flag_secure(&wins, "");
        assert!(sec.flag_secure && sec.capture_blocked);
        let fg = crate::parse_foreground_state(&acts, &wins);
        assert_eq!(fg.primary_package.as_deref(), Some("com.example.secure"));

        // Empty window dump MUST return an error so caller fails closed to `adb shell dumpsys`.
        let err = client
            .window_state(false, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "WINDOW_STATE_EMPTY");
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vdisplay_capture_rejects_incomplete_png() {
        let mut raw = Vec::new();
        for word in [2u32, 2, 1, 0] {
            raw.extend_from_slice(&word.to_le_bytes());
        }
        raw.extend_from_slice(&[200u8; 16]);
        let (png, _, _) = crate::decode_raw_screencap_to_png(&raw).unwrap();
        let replies = [B64.encode(&png), B64.encode(&png[..png.len() - 12])];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            for b64 in replies {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let resp = serde_json::json!({ "ok": true, "png_base64": b64 });
                let wire = format!("{resp}\n");
                reader.get_mut().write_all(wire.as_bytes()).await.unwrap();
            }
        });
        let client = HelperDexClient::connect_socket(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let t = Duration::from_secs(2);
        let whole = client.vdisplay_capture(3, t).await.unwrap();
        assert_eq!(whole["png_base64"], B64.encode(&png));
        let err = client.vdisplay_capture(3, t).await.unwrap_err();
        assert_eq!(err.code(), "SCREENCAP_TRUNCATED");
        srv.await.unwrap();
    }

    #[test]
    fn api_level_gates_cover_android_8_9_and_14_16() {
        // Android 8 (26), 8.1 (27), 9 (28), 10 (29): no API34 clearCache, no IME_ENTER.
        for api in [26u32, 27, 28, 29] {
            assert!(!api_supports_clear_cache(api), "api {api}");
            assert!(!api_supports_ime_enter(api), "api {api}");
            assert!(api_supports_ime_paste(api), "api {api}");
            assert!(!dex_requires_readonly(api), "api {api}");
        }
        assert!(!api_supports_vdisplay(28));
        assert!(api_supports_vdisplay(29));
        assert!(api_supports_ime_enter(30));
        assert!(!api_supports_inject_to_target(30));
        assert!(api_supports_inject_to_target(31));
        // Android 14 (34), 15 (35), 16 (36): everything on, readonly required.
        for api in [34u32, 35, 36] {
            assert!(api_supports_clear_cache(api), "api {api}");
            assert!(dex_requires_readonly(api), "api {api}");
            assert!(api_supports_ime_paste(api), "api {api}");
        }
        assert!(!api_supports_ime_paste(25));
    }

    #[test]
    fn ime_paste_payload_preserves_korean_emoji_mixed() {
        let payload = build_ime_paste_payload("안녕하세요 👋 Wi-Fi 123 설정", None, Some(0), Some(5000));
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["text"], "안녕하세요 👋 Wi-Fi 123 설정");
        assert_eq!(v["display_id"], 0);
        assert_eq!(v["settle_ms"], 2000); // clamped
        // Multi-byte Hangul + emoji round-trip without loss.
        let multi = "한글😀테스트\n둘째줄";
        let p2 = build_ime_paste_payload(multi, Some((10, 20)), None, None);
        let v2: serde_json::Value = serde_json::from_str(&p2).unwrap();
        assert_eq!(v2["text"], multi);
        assert_eq!(v2["x"], 10);
    }

}
