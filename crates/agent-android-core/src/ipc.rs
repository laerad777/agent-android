//! Cross-platform JSON-RPC 2.0 daemon IPC (`0600` Unix domain socket on Linux/macOS,
//! Windows Named Pipe on Windows) with per-RPC timeouts and client-disconnect cancellation.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::control_lock::{DEFAULT_WAIT_TIMEOUT, MAX_WAIT_TIMEOUT};
use crate::error::{CoreError, CoreResult, Outcome, is_policy_error_code};
#[cfg(unix)]
use crate::runtime_paths::resolve_runtime_dir;

pub const SOCKET_ENV_VAR: &str = "AGENT_ANDROID_SOCKET";
/// Optional Unix UID authorized to perform operator-privileged daemon IPC connections/RPCs.
pub const OPERATOR_UID_ENV: &str = "AGENT_ANDROID_OPERATOR_UID";
/// Default client-side timeout for standard daemon IPC device RPCs.
pub const DEFAULT_IPC_TIMEOUT_SECS: u64 = 45;

/// Unforgeable kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) attached to a local UDS connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCredentials {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// Read `AGENT_ANDROID_OPERATOR_UID` from the environment if set to a valid Unix UID.
pub fn operator_uid_from_env() -> Option<u32> {
    std::env::var(OPERATOR_UID_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// Check whether `peer` satisfies an optional `expected_operator_uid` gate (fail-closed when
/// `expected_operator_uid` is `Some` and peer UID is missing or mismatched).
pub fn is_peer_authorized_for_operator_uid(
    peer: Option<PeerCredentials>,
    expected_operator_uid: Option<u32>,
) -> bool {
    match expected_operator_uid {
        Some(expected) => peer.and_then(|p| p.uid) == Some(expected),
        None => true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Returns `true` when `err` indicates that no local daemon is listening on the IPC socket/pipe
/// (so callers may optionally fall back to direct in-process execution).
///
/// Crucially, `IPC_TIMEOUT`, `IPC_CLOSED`, and structured daemon RPC errors return `false` so a
/// busy/timed-out daemon never causes callers to open competing direct device sessions.
pub fn is_daemon_unreachable(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            )
    )
}

/// Compute a safe client-side IPC timeout for a daemon JSON-RPC call.
///
/// Long-waiting operations (`control_lock(wait)`, `wait_ready`, `wait`, `wait_auth`, `script`)
/// receive their configured `timeout + 30s` margin, while ordinary device RPCs are strictly
/// capped so a stalled daemon can never hang a client indefinitely.
pub fn recommended_ipc_timeout(method: &str, params: &Value) -> Duration {
    const MARGIN_SECS: f64 = 30.0;
    let parse_wait = |key: &str, default_s: f64, max_s: f64| -> Duration {
        let base = params
            .get(key)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(default_s)
            .clamp(0.1, max_s);
        Duration::from_secs_f64(base + MARGIN_SECS)
    };

    let lower = method.trim().to_ascii_lowercase();
    let base_method = lower
        .strip_prefix("android_")
        .or_else(|| lower.strip_prefix("phone_"))
        .unwrap_or(&lower);

    match base_method {
        "ping" | "daemon_status" | "capabilities" | "daemon_sleep" | "sleep" => {
            Duration::from_secs(15)
        }
        "control_lock" => {
            let op = params
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("status")
                .trim()
                .to_ascii_lowercase();
            if matches!(op.as_str(), "wait" | "watch") {
                parse_wait("timeout", DEFAULT_WAIT_TIMEOUT, MAX_WAIT_TIMEOUT)
            } else {
                Duration::from_secs(20)
            }
        }
        "wait_ready" | "wait-ready" | "watch_ready" | "watch-ready" => {
            parse_wait("timeout", 600.0, MAX_WAIT_TIMEOUT)
        }
        "wait" => parse_wait("timeout", 15.0, MAX_WAIT_TIMEOUT),
        "wait_auth" | "wait-auth" => parse_wait("timeout", 120.0, MAX_WAIT_TIMEOUT),
        "script" => parse_wait("timeout_s", 30.0, 300.0),
        "batch" => {
            let steps_len = params
                .get("steps")
                .and_then(Value::as_array)
                .map_or(1, Vec::len);
            Duration::from_secs(((steps_len as u64) * 15).clamp(60, 300))
        }
        "audio_listen" | "audio-listen" => {
            let dur_ms = params
                .get("duration_ms")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(5_000.0)
                .clamp(100.0, 60_000.0);
            Duration::from_secs_f64((dur_ms / 1000.0) + 60.0)
        }
        "vision_dag" | "vision-dag" => {
            let max_steps = params.get("max_steps").and_then(Value::as_u64).unwrap_or(6);
            Duration::from_secs(max_steps.saturating_mul(10).clamp(60, 300))
        }
        "diagnose" | "visual_ground" | "visual-ground" | "ground_visual" | "ground-visual" => {
            Duration::from_secs(120)
        }
        "push" | "push_file" | "pull" | "pull_file" => Duration::from_secs(120),
        "setup" => {
            let downloading = params
                .get("allow_download")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || params
                    .get("build_prototypes")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            if downloading {
                Duration::from_secs(600)
            } else {
                Duration::from_secs(60)
            }
        }
        _ => Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS),
    }
}

/// Resolve the cross-platform daemon IPC endpoint (Unix socket or Windows Named Pipe).
pub fn default_ipc_endpoint(runtime_dir: Option<&Path>) -> PathBuf {
    if let Ok(raw) = std::env::var(SOCKET_ENV_VAR) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(unix)]
    {
        resolve_runtime_dir(runtime_dir).join("daemon.sock")
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
        PathBuf::from(format!(r"\\.\pipe\agent-android-{user}"))
    }
}

/// Handler trait invoked by the IPC daemon for every incoming JSON-RPC method.
#[async_trait::async_trait]
pub trait RpcDispatcher: Send + Sync + 'static {
    async fn dispatch(&self, method: &str, params: Value) -> CoreResult<Value>;

    /// Dispatch an incoming JSON-RPC request with optional kernel [`PeerCredentials`]
    /// (`SO_PEERCRED` PID/UID/GID on Unix domain sockets).
    async fn dispatch_with_peer(
        &self,
        method: &str,
        params: Value,
        _peer: Option<PeerCredentials>,
    ) -> CoreResult<Value> {
        self.dispatch(method, params).await
    }
}

/// Wait until the peer closes the IPC connection (EOF or read error).
async fn wait_for_peer_disconnect<R: AsyncBufRead + Unpin>(reader: &mut R) {
    match reader.fill_buf().await {
        Ok([]) | Err(_) => {}
        Ok(_) => std::future::pending::<()>().await,
    }
}

async fn handle_ipc_connection<R, W>(
    read_half: R,
    mut write_half: W,
    disp: Arc<dyn RpcDispatcher>,
    peer: Option<PeerCredentials>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    loop {
        line.clear();
        let read_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = reader.read_line(&mut line) => res,
        };
        let n = match read_res {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        let _ = n;

        let req = match serde_json::from_str::<RpcRequest>(&line) {
            Ok(r) => r,
            Err(err) => {
                let resp = RpcResponse {
                    jsonrpc: "2.0".into(),
                    id: Value::Null,
                    result: None,
                    error: Some(serde_json::json!({
                        "error": "INVALID_JSON_RPC",
                        "message": err.to_string(),
                    })),
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = write_half.write_all(out.as_bytes()).await;
                    let _ = write_half.flush().await;
                }
                continue;
            }
        };

        let should_stop = matches!(req.method.as_str(), "shutdown" | "daemon_stop");
        // `daemon_sleep` / `sleep` may be invoked fire-and-forget; all other RPCs are immediately
        // cancelled if the client disconnects so orphaned requests never keep holding device locks.
        let cancel_on_disconnect = !matches!(req.method.as_str(), "daemon_sleep" | "sleep");
        let resp_opt = if cancel_on_disconnect {
            tokio::select! {
                resp = handle_rpc_request(req, &disp, peer) => Some(resp),
                _ = wait_for_peer_disconnect(&mut reader) => None,
                _ = async {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => None,
            }
        } else {
            tokio::select! {
                resp = handle_rpc_request(req, &disp, peer) => Some(resp),
                _ = async {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => None,
            }
        };

        let Some(resp) = resp_opt else {
            break;
        };
        if let Ok(mut out) = serde_json::to_string(&resp) {
            out.push('\n');
            if write_half.write_all(out.as_bytes()).await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
        if should_stop {
            let _ = shutdown_tx.send(true);
            break;
        }
    }
}

async fn drain_ipc_tasks(mut tasks: JoinSet<()>) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(unix)]
pub async fn serve_ipc(endpoint: PathBuf, dispatcher: Arc<dyn RpcDispatcher>) -> CoreResult<()> {
    serve_ipc_with_operator_uid(endpoint, dispatcher, None).await
}

/// Run the Unix domain socket JSON-RPC 2.0 daemon with an optional `expected_operator_uid`
/// connection-level `SO_PEERCRED` UID gate.
#[cfg(unix)]
pub async fn serve_ipc_with_operator_uid(
    endpoint: PathBuf,
    dispatcher: Arc<dyn RpcDispatcher>,
    expected_operator_uid: Option<u32>,
) -> CoreResult<()> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    serve_ipc_until_with_operator_uid(endpoint, dispatcher, expected_operator_uid, async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    })
    .await
}

/// Run the Unix domain socket JSON-RPC 2.0 daemon until `shutdown` resolves (or `daemon_stop`),
/// then cancel all in-flight RPC tasks and clean up the socket file.
#[cfg(unix)]
pub async fn serve_ipc_until<F>(
    endpoint: PathBuf,
    dispatcher: Arc<dyn RpcDispatcher>,
    shutdown: F,
) -> CoreResult<()>
where
    F: std::future::Future<Output = ()>,
{
    serve_ipc_until_with_operator_uid(endpoint, dispatcher, None, shutdown).await
}

/// Run the Unix domain socket JSON-RPC 2.0 daemon until `shutdown` resolves (or `daemon_stop`),
/// enforcing an optional `expected_operator_uid` via `SO_PEERCRED` on every accepted connection.
#[cfg(unix)]
pub async fn serve_ipc_until_with_operator_uid<F>(
    endpoint: PathBuf,
    dispatcher: Arc<dyn RpcDispatcher>,
    expected_operator_uid: Option<u32>,
    shutdown: F,
) -> CoreResult<()>
where
    F: std::future::Future<Output = ()>,
{
    if let Some(parent) = endpoint.parent() {
        crate::runtime_paths::create_missing_private_dirs(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&endpoint) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "Refusing symlink IPC socket endpoint: {}",
                    endpoint.display()
                ),
            ));
        }
        if daemon_is_alive(&endpoint).await {
            return Err(CoreError::coded(
                "DAEMON_ALREADY_RUNNING",
                format!(
                    "An active agent-android daemon is already listening on {}.",
                    endpoint.display()
                ),
            ));
        }
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "Refusing to overwrite non-socket path at IPC endpoint: {}",
                    endpoint.display()
                ),
            ));
        }
        std::fs::remove_file(&endpoint)?;
    }
    let listener = tokio::net::UnixListener::bind(&endpoint)?;
    let (bound_uid, bound_ino) = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _ = std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600));
        match std::fs::symlink_metadata(&endpoint) {
            Ok(meta) => (Some(meta.uid()), Some(meta.ino())),
            Err(_) => (None, None),
        }
    };

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = &mut shutdown => break,
            _ = async {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => break,
            accept_res = listener.accept() => {
                let (stream, _) = accept_res?;
                let peer = stream.peer_cred().ok().map(|cred| PeerCredentials {
                    pid: cred.pid().and_then(|p| u32::try_from(p).ok()),
                    uid: Some(cred.uid()),
                    gid: Some(cred.gid()),
                });
                // Fail-closed peer UID verification (reject connections from other local users
                // or from UIDs not matching `expected_operator_uid` when configured).
                let required_uid = expected_operator_uid.or(bound_uid);
                let peer_ok = match (peer.and_then(|p| p.uid), required_uid) {
                    (Some(uid), Some(expected_uid)) => uid == expected_uid,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                if !peer_ok {
                    drop(stream);
                    continue;
                }
                let disp = Arc::clone(&dispatcher);
                let tx = shutdown_tx.clone();
                let rx = shutdown_rx.clone();
                tasks.spawn(async move {
                    let (read_half, write_half) = stream.into_split();
                    handle_ipc_connection(read_half, write_half, disp, peer, tx, rx).await;
                });
            }
        }
    }

    let _ = shutdown_tx.send(true);
    drain_ipc_tasks(tasks).await;
    // Verify inode still matches our bound socket before unlinking (avoids unlinking a replacement daemon).
    let should_unlink = match bound_ino {
        Some(expected_ino) => {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&endpoint)
                .ok()
                .is_some_and(|meta| meta.ino() == expected_ino)
        }
        None => true,
    };
    if should_unlink {
        let _ = std::fs::remove_file(&endpoint);
    }
    Ok(())
}

#[cfg(unix)]
pub async fn call_ipc(endpoint: &Path, method: &str, params: Value) -> CoreResult<Value> {
    let timeout = recommended_ipc_timeout(method, &params);
    call_ipc_with_timeout(endpoint, method, params, timeout).await
}

/// Send one JSON-RPC 2.0 request to a running Unix socket daemon with an explicit timeout.
///
/// If the timeout expires, the socket is dropped immediately so the daemon detects peer EOF
/// and cancels the in-flight RPC.
#[cfg(unix)]
pub async fn call_ipc_with_timeout(
    endpoint: &Path,
    method: &str,
    params: Value,
    timeout: Duration,
) -> CoreResult<Value> {
    let connect_timeout = timeout.min(Duration::from_secs(5));
    let stream = tokio::time::timeout(connect_timeout, tokio::net::UnixStream::connect(endpoint))
        .await
        .map_err(|_| {
            CoreError::coded(
                "IPC_TIMEOUT",
                format!(
                    "Timed out connecting to daemon socket {} for '{method}'",
                    endpoint.display()
                ),
            )
        })??;
    let (read_half, mut write_half) = stream.into_split();
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Value::Number(1.into()),
        method: method.into(),
        params,
    };
    let mut raw = serde_json::to_string(&req)?;
    raw.push('\n');

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let io_res = tokio::time::timeout(timeout, async {
        write_half.write_all(raw.as_bytes()).await?;
        write_half.flush().await?;
        let n = reader.read_line(&mut line).await?;
        Ok::<usize, std::io::Error>(n)
    })
    .await;

    match io_res {
        Ok(Ok(0)) => Err(CoreError::coded(
            "IPC_CLOSED",
            format!("Daemon closed connection before responding to '{method}'"),
        )),
        Ok(Ok(_)) => parse_rpc_response(&line),
        Ok(Err(e)) => Err(CoreError::Io(e)),
        Err(_) => Err(CoreError::coded(
            "IPC_TIMEOUT",
            format!(
                "Daemon IPC request '{method}' timed out after {:.1}s",
                timeout.as_secs_f64()
            ),
        )),
    }
}

#[cfg(windows)]
pub async fn serve_ipc(endpoint: PathBuf, dispatcher: Arc<dyn RpcDispatcher>) -> CoreResult<()> {
    serve_ipc_until(endpoint, dispatcher, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

#[cfg(windows)]
pub async fn serve_ipc_until<F>(
    endpoint: PathBuf,
    dispatcher: Arc<dyn RpcDispatcher>,
    shutdown: F,
) -> CoreResult<()>
where
    F: std::future::Future<Output = ()>,
{
    use tokio::net::windows::named_pipe::ServerOptions;
    let pipe_name = endpoint.to_string_lossy().to_string();
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = &mut shutdown => break,
            _ = async {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => break,
            res = server.connect() => {
                res?;
            }
        }
        let connected = server;
        server = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&pipe_name)?;
        let disp = Arc::clone(&dispatcher);
        let tx = shutdown_tx.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move {
            let (read_half, write_half) = tokio::io::split(connected);
            handle_ipc_connection(read_half, write_half, disp, None, tx, rx).await;
        });
    }
    let _ = shutdown_tx.send(true);
    drain_ipc_tasks(tasks).await;
    Ok(())
}

#[cfg(windows)]
pub async fn call_ipc(endpoint: &Path, method: &str, params: Value) -> CoreResult<Value> {
    let timeout = recommended_ipc_timeout(method, &params);
    call_ipc_with_timeout(endpoint, method, params, timeout).await
}

#[cfg(windows)]
pub async fn call_ipc_with_timeout(
    endpoint: &Path,
    method: &str,
    params: Value,
    timeout: Duration,
) -> CoreResult<Value> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;

    let pipe_name = endpoint.to_string_lossy().to_string();
    let client = {
        let mut attempts = 0usize;
        loop {
            match ClientOptions::new().open(&pipe_name) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 10 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
    };
    let (read_half, mut write_half) = tokio::io::split(client);
    let req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Value::Number(1.into()),
        method: method.into(),
        params,
    };
    let mut raw = serde_json::to_string(&req)?;
    raw.push('\n');

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let io_res = tokio::time::timeout(timeout, async {
        write_half.write_all(raw.as_bytes()).await?;
        write_half.flush().await?;
        let n = reader.read_line(&mut line).await?;
        Ok::<usize, std::io::Error>(n)
    })
    .await;

    match io_res {
        Ok(Ok(0)) => Err(CoreError::coded(
            "IPC_CLOSED",
            format!("Daemon closed connection before responding to '{method}'"),
        )),
        Ok(Ok(_)) => parse_rpc_response(&line),
        Ok(Err(e)) => Err(CoreError::Io(e)),
        Err(_) => Err(CoreError::coded(
            "IPC_TIMEOUT",
            format!(
                "Daemon IPC request '{method}' timed out after {:.1}s",
                timeout.as_secs_f64()
            ),
        )),
    }
}

fn parse_rpc_response(line: &str) -> CoreResult<Value> {
    let resp: RpcResponse = serde_json::from_str(line)?;
    if let Some(err) = resp.error {
        let code = err
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("RPC_ERROR")
            .to_string();
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("daemon RPC error")
            .to_string();
        let outcome = match err.get("outcome").and_then(Value::as_str) {
            Some("unknown") => Outcome::Unknown,
            Some("done") => Outcome::Done,
            _ => Outcome::NotSent,
        };
        let hint = err
            .get("hint")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let details = err.get("details").cloned();
        let is_policy = err
            .get("is_policy")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || is_policy_error_code(&code);
        return Err(CoreError::Coded {
            code,
            message: msg,
            outcome,
            hint,
            details,
            is_policy,
        });
    }
    Ok(resp.result.unwrap_or(Value::Null))
}

/// Check whether a resident daemon is currently reachable at `endpoint`.
pub async fn daemon_is_alive(endpoint: &Path) -> bool {
    #[cfg(unix)]
    if !endpoint.exists() {
        return false;
    }
    call_ipc_with_timeout(
        endpoint,
        "ping",
        serde_json::json!({}),
        Duration::from_millis(500),
    )
    .await
    .is_ok()
}

async fn handle_rpc_request(
    req: RpcRequest,
    dispatcher: &Arc<dyn RpcDispatcher>,
    peer: Option<PeerCredentials>,
) -> RpcResponse {
    match dispatcher
        .dispatch_with_peer(&req.method, req.params, peer)
        .await
    {
        Ok(result) => RpcResponse {
            jsonrpc: "2.0".into(),
            id: req.id,
            result: Some(result),
            error: None,
        },
        Err(err) => {
            let mut env = err.to_json_envelope();
            if err.is_policy()
                && let Some(obj) = env.as_object_mut()
            {
                obj.insert("is_policy".into(), Value::Bool(true));
            }
            RpcResponse {
                jsonrpc: "2.0".into(),
                id: req.id,
                result: None,
                error: Some(env),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(unix)]
    struct BlockingDispatcher {
        started: Arc<tokio::sync::Notify>,
        dropped: Arc<AtomicBool>,
    }

    #[cfg(unix)]
    struct DropFlag(Arc<AtomicBool>);
    #[cfg(unix)]
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl RpcDispatcher for BlockingDispatcher {
        async fn dispatch(&self, method: &str, _params: Value) -> CoreResult<Value> {
            if method == "ping" {
                return Ok(serde_json::json!({ "ok": true }));
            }
            let _guard = DropFlag(Arc::clone(&self.dropped));
            self.started.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    #[test]
    fn recommended_timeouts_scale_with_wait_operations() {
        assert_eq!(
            recommended_ipc_timeout("status", &serde_json::json!({})),
            Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS)
        );
        assert_eq!(
            recommended_ipc_timeout("android_capabilities", &serde_json::json!({})),
            Duration::from_secs(15)
        );
        assert_eq!(
            recommended_ipc_timeout(
                "android_control_lock",
                &serde_json::json!({"operation": "wait", "timeout": 120.0})
            ),
            Duration::from_secs(150)
        );
        assert_eq!(
            recommended_ipc_timeout("android_wait_ready", &serde_json::json!({"timeout": 60.0})),
            Duration::from_secs(90)
        );
        assert_eq!(
            recommended_ipc_timeout("setup", &serde_json::json!({"allow_download": true})),
            Duration::from_secs(600)
        );
        assert_eq!(
            recommended_ipc_timeout("setup", &serde_json::json!({"allow_download": false})),
            Duration::from_secs(60)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn client_timeout_disconnect_cancels_inflight_daemon_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("test-cancel.sock");
        let started = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let disp = Arc::new(BlockingDispatcher {
            started: Arc::clone(&started),
            dropped: Arc::clone(&dropped),
        });
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sock_for_srv = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_ipc_until(sock_for_srv, disp, async move {
                let _ = stop_rx.await;
            })
            .await;
        });

        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let err = call_ipc_with_timeout(
            &sock,
            "hang_forever",
            serde_json::json!({}),
            Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "IPC_TIMEOUT");
        assert!(!is_daemon_unreachable(&err));

        // Dropping the timed-out client socket must cancel the in-flight RPC on the daemon!
        for _ in 0..40 {
            if dropped.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            dropped.load(Ordering::SeqCst),
            "in-flight daemon RPC was not cancelled on client disconnect"
        );

        // Subsequent ping still succeeds cleanly
        let ping = call_ipc(&sock, "ping", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(ping["ok"], true);

        let _ = stop_tx.send(());
        let _ = srv.await;
    }

    #[cfg(unix)]
    struct PeerEchoDispatcher;

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl RpcDispatcher for PeerEchoDispatcher {
        async fn dispatch(&self, _method: &str, _params: Value) -> CoreResult<Value> {
            Ok(serde_json::json!({ "peer": null }))
        }

        async fn dispatch_with_peer(
            &self,
            _method: &str,
            _params: Value,
            peer: Option<PeerCredentials>,
        ) -> CoreResult<Value> {
            Ok(serde_json::json!({ "peer": peer }))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn so_peercred_captures_pid_uid_and_enforces_operator_uid_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("peercred.sock");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sock_srv = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_ipc_until_with_operator_uid(
                sock_srv,
                Arc::new(PeerEchoDispatcher),
                None,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        });

        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let resp = call_ipc(&sock, "whoami", serde_json::json!({}))
            .await
            .unwrap();
        let peer: PeerCredentials = serde_json::from_value(resp["peer"].clone()).unwrap();
        assert_eq!(peer.pid, Some(std::process::id()));
        assert!(peer.uid.is_some());
        assert!(peer.gid.is_some());
        assert!(is_peer_authorized_for_operator_uid(Some(peer), peer.uid));
        assert!(!is_peer_authorized_for_operator_uid(
            Some(peer),
            Some(peer.uid.unwrap().wrapping_add(1))
        ));

        let _ = stop_tx.send(());
        let _ = srv.await;

        // Mismatched expected_operator_uid must fail closed (drop connection -> IPC_CLOSED)
        let sock_bad = tmp.path().join("peercred-bad.sock");
        let (stop_tx2, stop_rx2) = tokio::sync::oneshot::channel::<()>();
        let sock_srv2 = sock_bad.clone();
        let bad_uid = peer.uid.unwrap().wrapping_add(1);
        let srv2 = tokio::spawn(async move {
            let _ = serve_ipc_until_with_operator_uid(
                sock_srv2,
                Arc::new(PeerEchoDispatcher),
                Some(bad_uid),
                async move {
                    let _ = stop_rx2.await;
                },
            )
            .await;
        });

        for _ in 0..40 {
            if sock_bad.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let err = call_ipc(&sock_bad, "whoami", serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err.code(), "IPC_CLOSED" | "IO_ERROR"),
            "expected connection to be rejected/closed, got: {err:?}"
        );

        let _ = stop_tx2.send(());
        let _ = srv2.await;
    }

    #[test]
    fn parse_rpc_response_preserves_outcome_unknown_is_policy_hint_and_inner_details() {
        let unk = CoreError::Coded {
            code: "INPUT_TRANSPORT_ERROR".into(),
            message: "mid-flight drop".into(),
            outcome: Outcome::Unknown,
            hint: Some("Observe before retrying.".into()),
            details: Some(serde_json::json!({ "seq": 42 })),
            is_policy: false,
        };
        let wire = serde_json::to_string(&RpcResponse {
            jsonrpc: "2.0".into(),
            id: Value::Number(1.into()),
            result: None,
            error: Some(unk.to_json_envelope()),
        })
        .unwrap();
        let parsed = parse_rpc_response(&wire).unwrap_err();
        assert_eq!(parsed.code(), "INPUT_TRANSPORT_ERROR");
        assert_eq!(parsed.outcome(), Outcome::Unknown);
        assert_eq!(parsed.exit_code(), crate::error::EXIT_UNKNOWN);
        let env = parsed.to_json_envelope();
        assert_eq!(env["hint"], "Observe before retrying.");
        // Inner `details` must NOT be double-nested with the outer error envelope
        assert_eq!(env["details"], serde_json::json!({ "seq": 42 }));
        assert!(env["details"].get("error").is_none());

        // Custom policy error with `is_policy: true` and canonical policy code
        let wire_policy = serde_json::to_string(&RpcResponse {
            jsonrpc: "2.0".into(),
            id: Value::Number(2.into()),
            result: None,
            error: Some(serde_json::json!({
                "ok": false,
                "outcome": "not_sent",
                "error": "CUSTOM_POLICY_GATE",
                "message": "blocked",
                "is_policy": true,
                "hint": "Operator approval needed",
                "details": { "pkg": "com.bank.app" }
            })),
        })
        .unwrap();
        let parsed_pol = parse_rpc_response(&wire_policy).unwrap_err();
        assert!(parsed_pol.is_policy());
        assert_eq!(parsed_pol.exit_code(), crate::error::EXIT_POLICY);
        assert_eq!(
            parsed_pol.to_json_envelope()["details"]["pkg"],
            "com.bank.app"
        );
    }

    #[test]
    fn recommended_ipc_timeout_scales_long_running_rpcs() {
        assert_eq!(
            recommended_ipc_timeout("audio_listen", &serde_json::json!({ "duration_ms": 30000 })),
            Duration::from_secs(90)
        );
        assert_eq!(
            recommended_ipc_timeout(
                "android_vision_dag",
                &serde_json::json!({ "max_steps": 12 })
            ),
            Duration::from_secs(120)
        );
        assert_eq!(
            recommended_ipc_timeout("vision_dag", &serde_json::json!({ "max_steps": 100 })),
            Duration::from_secs(300)
        );
        assert_eq!(
            recommended_ipc_timeout("diagnose", &serde_json::json!({})),
            Duration::from_secs(120)
        );
        assert_eq!(
            recommended_ipc_timeout("visual_ground", &serde_json::json!({})),
            Duration::from_secs(120)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_ipc_refuses_clobbering_live_daemon_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("live.sock");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let sock_srv = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_ipc_until(sock_srv, Arc::new(PeerEchoDispatcher), async move {
                let _ = stop_rx.await;
            })
            .await;
        });
        for _ in 0..40 {
            if daemon_is_alive(&sock).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(daemon_is_alive(&sock).await);

        // Second daemon on the same socket MUST fail with DAEMON_ALREADY_RUNNING
        let dup_err = serve_ipc_until(sock.clone(), Arc::new(PeerEchoDispatcher), async {})
            .await
            .unwrap_err();
        assert_eq!(dup_err.code(), "DAEMON_ALREADY_RUNNING");
        // Original daemon must remain alive and healthy
        assert!(daemon_is_alive(&sock).await);

        let _ = stop_tx.send(());
        let _ = srv.await;

        // Broken symlink at socket path must fail closed with UNSAFE_OUTPUT_PATH
        let sym = tmp.path().join("broken.sock");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent-target"), &sym).unwrap();
        let sym_err = serve_ipc_until(sym, Arc::new(PeerEchoDispatcher), async {})
            .await
            .unwrap_err();
        assert_eq!(sym_err.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(sym_err.exit_code(), crate::error::EXIT_POLICY);
    }
}
