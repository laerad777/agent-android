//! Android screen recording to owner-only `0600` MP4 files.
//!
//! * Every `screenrecord` segment runs as `adb shell 'echo $$; exec screenrecord ...'`, so the
//!   first stdout line is the exact on-device PID of that `screenrecord` process. Stop sends
//!   `kill -INT <pid>` to that PID only and then waits for `adb shell` to exit, so the MP4
//!   `moov` atom finalizes cleanly. A device-wide `pkill -INT -x screenrecord` is kept only as
//!   a last-resort fallback when the PID-scoped stop does not finish in time.
//! * Recordings longer than the 180 s `screenrecord` limit roll over into successive <= 180 s
//!   segments; on stop all segments are pulled and concatenated losslessly with host
//!   `ffmpeg -f concat -safe 0 -i list.txt -c copy` (first segment + warning without `ffmpeg`).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::adb::{AdbClient, find_in_path, shell_quote_arg};
use crate::error::{ProtocolError, ProtocolResult};
use crate::process::{
    DEFAULT_PIPE_TAIL_BYTES, PipeTail, background_command, format_pipe_tails, spawn_pipe_drain,
};

const MOCK_MP4_BYTES: &[u8] =
    b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free";

/// Hard per-process limit of Android `screenrecord --time-limit`.
pub const SCREENRECORD_SEGMENT_MAX_SECONDS: u32 = 180;
/// Upper bound for a whole (segmented) recording session.
pub const SCREENRECORD_MAX_TOTAL_SECONDS: f64 = 3600.0;

const PID_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const PID_STOP_GRACE: Duration = Duration::from_secs(6);
const PKILL_STOP_GRACE: Duration = Duration::from_secs(3);
const CONCAT_TIMEOUT: Duration = Duration::from_secs(120);

/// Optional `screenrecord` encoder parameters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScreenRecordOptions {
    /// `--size WxH` (both dimensions must be non-zero).
    pub size: Option<(u32, u32)>,
    /// `--bit-rate N` in bits per second (must be non-zero).
    pub bit_rate: Option<u32>,
}

impl ScreenRecordOptions {
    fn validate(&self) -> ProtocolResult<()> {
        if let Some((w, h)) = self.size {
            if w == 0 || h == 0 || w > 8192 || h > 8192 {
                return Err(ProtocolError::coded(
                    "INVALID_PARAMS",
                    format!("Invalid screenrecord size {w}x{h} (expected 1..=8192 per side)."),
                ));
            }
        }
        if self.bit_rate == Some(0) {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                "screenrecord bit rate must be greater than zero.",
            ));
        }
        Ok(())
    }
}

/// Split a requested duration into successive `screenrecord` segment lengths of at most
/// [`SCREENRECORD_SEGMENT_MAX_SECONDS`] each (total clamped to `1..=3600` s).
pub fn plan_screenrecord_segments(max_seconds: f64) -> Vec<u32> {
    let total = if max_seconds.is_finite() {
        max_seconds.clamp(1.0, SCREENRECORD_MAX_TOTAL_SECONDS)
    } else {
        f64::from(SCREENRECORD_SEGMENT_MAX_SECONDS)
    };
    let mut remaining = (total.round() as u32).max(1);
    let mut segments = Vec::new();
    while remaining > 0 {
        let seg = remaining.min(SCREENRECORD_SEGMENT_MAX_SECONDS);
        segments.push(seg);
        remaining -= seg;
    }
    segments
}

/// Remote temp path of segment `index` for recording session `session_id`.
pub fn screenrecord_segment_remote_path(session_id: &str, index: usize) -> String {
    format!("/data/local/tmp/agent-android-rec-{session_id}-{index:03}.mp4")
}

/// Build the on-device shell command for one segment: `echo $$; exec screenrecord ...`.
///
/// `echo $$` prints the PID of the shell, and `exec` replaces that shell with
/// `screenrecord`, so the printed PID is exactly the recorder's PID.
pub fn build_screenrecord_shell_cmd(
    remote_path: &str,
    time_limit_secs: u32,
    options: &ScreenRecordOptions,
) -> String {
    let mut parts = vec![
        "echo $$;".to_string(),
        "exec".to_string(),
        "screenrecord".to_string(),
        "--time-limit".to_string(),
        time_limit_secs
            .clamp(1, SCREENRECORD_SEGMENT_MAX_SECONDS)
            .to_string(),
    ];
    if let Some((w, h)) = options.size {
        if w > 0 && h > 0 {
            parts.push("--size".to_string());
            parts.push(format!("{w}x{h}"));
        }
    }
    if let Some(bit_rate) = options.bit_rate {
        if bit_rate > 0 {
            parts.push("--bit-rate".to_string());
            parts.push(bit_rate.to_string());
        }
    }
    parts.push(shell_quote_arg(remote_path));
    parts.join(" ")
}

/// Build the PID-scoped stop command arguments (`kill -INT <pid>`).
pub fn build_screenrecord_stop_args(pid: u32) -> Vec<String> {
    vec!["kill".to_string(), "-INT".to_string(), pid.to_string()]
}

/// Parse the first stdout line of a segment (`echo $$`) into the remote PID.
pub fn parse_remote_pid(line: &str) -> Option<u32> {
    line.trim().parse::<u32>().ok().filter(|pid| *pid > 1)
}

/// Build an `ffmpeg` concat-demuxer list (`file '<path>'` per line, `'` escaped as `'\''`).
pub fn build_ffmpeg_concat_list(segments: &[PathBuf]) -> String {
    let mut out = String::new();
    for seg in segments {
        let escaped = seg.to_string_lossy().replace('\'', "'\\''");
        out.push_str("file '");
        out.push_str(&escaped);
        out.push_str("'\n");
    }
    out
}

/// Build lossless `ffmpeg` concat arguments: `-f concat -safe 0 -i <list> -c copy <output>`.
pub fn build_ffmpeg_concat_args(list_path: &Path, output_path: &Path) -> Vec<String> {
    vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-y".to_string(),
        "-f".to_string(),
        "concat".to_string(),
        "-safe".to_string(),
        "0".to_string(),
        "-i".to_string(),
        list_path.to_string_lossy().to_string(),
        "-c".to_string(),
        "copy".to_string(),
        output_path.to_string_lossy().to_string(),
    ]
}

fn set_private_file_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    std::io::Write::write_all(&mut file, bytes)?;
    drop(file);
    set_private_file_mode(path);
    Ok(())
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Result of assembling pulled segments into the final MP4.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConcatOutcome {
    method: &'static str,
    warning: Option<String>,
}

/// Assemble local `segments` into `output` (`0600`): a single segment is moved, several are
/// concatenated losslessly with `ffmpeg`; without `ffmpeg` (or on failure) only the first
/// segment is kept and a warning is returned.
async fn assemble_segments(
    ffmpeg: Option<&Path>,
    segments: &[PathBuf],
    output: &Path,
    work_dir: &Path,
) -> ProtocolResult<ConcatOutcome> {
    let Some(first) = segments.first() else {
        return Err(ProtocolError::coded(
            "RECORD_PULL_FAILED",
            "No screen recording segments were captured.",
        ));
    };
    let keep_first = |reason: String| -> ProtocolResult<ConcatOutcome> {
        std::fs::copy(first, output)?;
        set_private_file_mode(output);
        Ok(ConcatOutcome {
            method: "first_segment_only",
            warning: Some(reason),
        })
    };
    if segments.len() == 1 {
        std::fs::copy(first, output)?;
        set_private_file_mode(output);
        return Ok(ConcatOutcome {
            method: "single",
            warning: None,
        });
    }
    let Some(ffmpeg) = ffmpeg else {
        return keep_first(format!(
            "Host ffmpeg not found; kept only the first of {} segments.",
            segments.len()
        ));
    };
    let list_path = work_dir.join("concat_list.txt");
    write_private_file(&list_path, build_ffmpeg_concat_list(segments).as_bytes())?;
    let args = build_ffmpeg_concat_args(&list_path, output);
    let run = background_command(ffmpeg)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(CONCAT_TIMEOUT, run).await {
        Ok(Ok(out)) if out.status.success() && output.is_file() => {
            set_private_file_mode(output);
            Ok(ConcatOutcome {
                method: "ffmpeg_concat",
                warning: None,
            })
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let tail: String = stderr
                .chars()
                .rev()
                .take(512)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            keep_first(format!(
                "ffmpeg concat failed ({}); kept only the first of {} segments: {}",
                out.status,
                segments.len(),
                tail.trim()
            ))
        }
        Ok(Err(err)) => keep_first(format!(
            "ffmpeg concat could not run ({err}); kept only the first of {} segments.",
            segments.len()
        )),
        Err(_) => keep_first(format!(
            "ffmpeg concat timed out; kept only the first of {} segments.",
            segments.len()
        )),
    }
}

#[derive(Default)]
struct SegmentState {
    current_pid: Option<u32>,
    started_remote: Vec<String>,
    stderr_tails: Vec<PipeTail>,
    finished: bool,
}

type SharedSegmentState = Arc<StdMutex<SegmentState>>;

fn with_state<T>(state: &SharedSegmentState, f: impl FnOnce(&mut SegmentState) -> T) -> T {
    match state.lock() {
        Ok(mut guard) => f(&mut guard),
        Err(poisoned) => f(&mut poisoned.into_inner()),
    }
}

struct LiveSession {
    adb: AdbClient,
    stop_flag: Arc<AtomicBool>,
    state: SharedSegmentState,
    supervisor: JoinHandle<()>,
}

struct ActiveRecording {
    method: String,
    serial: String,
    output_path: PathBuf,
    started_at: Instant,
    max_seconds: f64,
    segments_planned: usize,
    options: ScreenRecordOptions,
    live: Option<LiveSession>,
}

/// Sequentially run planned segments until all finish or `stop_flag` is raised.
async fn run_segment_supervisor(
    adb_bin: PathBuf,
    serial: String,
    plan: Vec<(String, u32)>,
    options: ScreenRecordOptions,
    stop_flag: Arc<AtomicBool>,
    state: SharedSegmentState,
) {
    for (remote, secs) in plan {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let cmd = build_screenrecord_shell_cmd(&remote, secs, &options);
        let spawned = background_command(&adb_bin)
            .args(["-s", serial.as_str(), "shell", cmd.as_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let Ok(mut child) = spawned else {
            break;
        };
        // Keep stdin open for the lifetime of the segment (dropped after `wait`).
        let stdin_guard = child.stdin.take();
        let stderr_tail = child
            .stderr
            .take()
            .map(|pipe| spawn_pipe_drain(pipe, DEFAULT_PIPE_TAIL_BYTES).0);
        with_state(&state, |st| {
            st.started_remote.push(remote.clone());
            if let Some(tail) = stderr_tail {
                st.stderr_tails.push(tail);
            }
        });
        if let Some(out) = child.stdout.take() {
            let mut reader = BufReader::new(out);
            let mut line = String::new();
            if let Ok(Ok(n)) =
                tokio::time::timeout(PID_WAIT_TIMEOUT, reader.read_line(&mut line)).await
            {
                if n > 0 {
                    if let Some(pid) = parse_remote_pid(&line) {
                        with_state(&state, |st| st.current_pid = Some(pid));
                    }
                }
            }
            let _ = spawn_pipe_drain(reader, DEFAULT_PIPE_TAIL_BYTES);
        }
        let _ = child.wait().await;
        drop(stdin_guard);
        with_state(&state, |st| st.current_pid = None);
    }
    with_state(&state, |st| st.finished = true);
}

/// Manages active MP4 screen recording sessions.
#[derive(Clone)]
pub struct ScreenRecorder {
    runtime_dir: PathBuf,
    mock: bool,
    active: Arc<Mutex<Option<ActiveRecording>>>,
}

impl ScreenRecorder {
    pub fn new(runtime_dir: PathBuf, mock: bool) -> Self {
        Self {
            runtime_dir,
            mock,
            active: Arc::new(Mutex::new(None)),
        }
    }

    /// Start a recording with default encoder settings (see [`Self::start_with_options`]).
    pub async fn start(
        &self,
        adb: Option<&AdbClient>,
        serial: &str,
        output_path: Option<PathBuf>,
        max_seconds: f64,
    ) -> ProtocolResult<serde_json::Value> {
        self.start_with_options(
            adb,
            serial,
            output_path,
            max_seconds,
            ScreenRecordOptions::default(),
        )
        .await
    }

    /// Start a recording of up to `max_seconds` (1..=3600; > 180 s rolls over into segments)
    /// with optional `--size` / `--bit-rate`.
    pub async fn start_with_options(
        &self,
        adb: Option<&AdbClient>,
        serial: &str,
        output_path: Option<PathBuf>,
        max_seconds: f64,
        options: ScreenRecordOptions,
    ) -> ProtocolResult<serde_json::Value> {
        options.validate()?;
        let mut guard = self.active.lock().await;
        if guard.is_some() {
            return Err(ProtocolError::coded(
                "RECORDING_ALREADY_ACTIVE",
                "A screen recording is already active; stop it first.",
            ));
        }

        let segments = plan_screenrecord_segments(max_seconds);
        let capped_secs = f64::from(segments.iter().sum::<u32>());
        let rec_dir = self.runtime_dir.join("recordings");
        std::fs::create_dir_all(&rec_dir)?;
        let short = Uuid::new_v4().simple().to_string();
        let session_id = short[..8].to_string();
        let target = output_path.unwrap_or_else(|| rec_dir.join(format!("rec_{session_id}.mp4")));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        if self.mock {
            *guard = Some(ActiveRecording {
                method: "mock".into(),
                serial: serial.to_string(),
                output_path: target,
                started_at: Instant::now(),
                max_seconds: capped_secs,
                segments_planned: segments.len(),
                options,
                live: None,
            });
            drop(guard);
            return Ok(self.status().await);
        }

        let adb_client = adb.ok_or_else(|| {
            ProtocolError::coded(
                "ADB_NOT_FOUND",
                "ADB client required for live screen recording.",
            )
        })?;
        let adb_bin = adb_client.resolve_adb_path()?;
        let plan: Vec<(String, u32)> = segments
            .iter()
            .enumerate()
            .map(|(idx, secs)| (screenrecord_segment_remote_path(&session_id, idx), *secs))
            .collect();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let state: SharedSegmentState = Arc::new(StdMutex::new(SegmentState::default()));
        let supervisor = tokio::spawn(run_segment_supervisor(
            adb_bin,
            serial.to_string(),
            plan,
            options,
            Arc::clone(&stop_flag),
            Arc::clone(&state),
        ));

        // Wait briefly for the first segment to report its PID so an immediate failure
        // (e.g. `screenrecord` missing or refusing to start) surfaces at start time.
        let deadline = Instant::now() + PID_WAIT_TIMEOUT;
        loop {
            let (pid, finished) = with_state(&state, |st| (st.current_pid, st.finished));
            if pid.is_some() {
                break;
            }
            if finished || supervisor.is_finished() {
                let tails = with_state(&state, |st| {
                    st.stderr_tails
                        .last()
                        .map(|t| format_pipe_tails(None, Some(t)))
                        .unwrap_or_default()
                });
                let remotes = with_state(&state, |st| st.started_remote.clone());
                for remote in remotes {
                    let _ = adb_client
                        .shell(serial, &["rm", "-f", &remote], Duration::from_secs(5))
                        .await;
                }
                return Err(ProtocolError::coded(
                    "RECORD_START_FAILED",
                    format!("screenrecord exited before reporting its PID{tails}"),
                ));
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        *guard = Some(ActiveRecording {
            method: "adb_screenrecord".into(),
            serial: serial.to_string(),
            output_path: target,
            started_at: Instant::now(),
            max_seconds: capped_secs,
            segments_planned: segments.len(),
            options,
            live: Some(LiveSession {
                adb: adb_client.clone(),
                stop_flag,
                state,
                supervisor,
            }),
        });
        drop(guard);
        Ok(self.status().await)
    }

    pub async fn stop(&self, ignore_missing: bool) -> ProtocolResult<serde_json::Value> {
        let Some(mut rec) = self.active.lock().await.take() else {
            return Ok(serde_json::json!({
                "ok": true,
                "outcome": "done",
                "recording": false,
                "stopped": false,
                "message": "No active screen recording.",
            }));
        };
        let duration_s = (rec.started_at.elapsed().as_secs_f64() * 100.0).round() / 100.0;

        if rec.method == "mock" {
            write_private_file(&rec.output_path, MOCK_MP4_BYTES)?;
            return Ok(serde_json::json!({
                "ok": true,
                "outcome": "done",
                "recording": false,
                "stopped": true,
                "method": "mock",
                "output_path": rec.output_path.display().to_string(),
                "size_bytes": MOCK_MP4_BYTES.len(),
                "mode": "0600",
                "duration_s": duration_s,
                "segments": 1,
            }));
        }

        let Some(live) = rec.live.take() else {
            return Ok(serde_json::json!({
                "ok": true,
                "outcome": "done",
                "recording": false,
                "stopped": true,
                "duration_s": duration_s,
            }));
        };
        let stop_method = Self::stop_live_session(&rec.serial, &live).await;
        let LiveSession {
            adb,
            state,
            mut supervisor,
            ..
        } = live;
        if tokio::time::timeout(Duration::from_millis(50), &mut supervisor)
            .await
            .is_err()
        {
            supervisor.abort();
        }
        tokio::time::sleep(Duration::from_millis(250)).await;

        let remotes = with_state(&state, |st| st.started_remote.clone());
        let assembled =
            Self::pull_and_assemble(&adb, &rec.serial, &remotes, &rec.output_path).await;
        for remote in &remotes {
            let _ = adb
                .shell(&rec.serial, &["rm", "-f", remote], Duration::from_secs(5))
                .await;
        }

        match assembled {
            Ok((size_bytes, outcome)) => {
                let mut body = serde_json::json!({
                    "ok": true,
                    "outcome": "done",
                    "recording": false,
                    "stopped": true,
                    "method": rec.method,
                    "stop_method": stop_method,
                    "output_path": rec.output_path.display().to_string(),
                    "size_bytes": size_bytes,
                    "mode": "0600",
                    "duration_s": duration_s,
                    "segments": remotes.len(),
                    "assembly": outcome.method,
                });
                if let Some(warning) = outcome.warning {
                    body["warning"] = serde_json::Value::String(warning);
                }
                Ok(body)
            }
            Err(err) if ignore_missing => Ok(serde_json::json!({
                "ok": true,
                "outcome": "done",
                "recording": false,
                "stopped": true,
                "pulled": false,
                "method": rec.method,
                "stop_method": stop_method,
                "duration_s": duration_s,
                "warning": err.to_string(),
            })),
            Err(err) => Err(ProtocolError::coded("RECORD_PULL_FAILED", err.to_string())),
        }
    }

    /// PID-scoped stop: `kill -INT <pid>` and wait for the supervisor; fall back to a
    /// device-wide `pkill -INT -x screenrecord` only if that does not finish in time.
    async fn stop_live_session(serial: &str, live: &LiveSession) -> &'static str {
        live.stop_flag.store(true, Ordering::Release);
        let pid_deadline = Instant::now() + PID_WAIT_TIMEOUT;
        let pid = loop {
            let (pid, finished) = with_state(&live.state, |st| (st.current_pid, st.finished));
            if pid.is_some() || finished || Instant::now() >= pid_deadline {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        if let Some(pid) = pid {
            let args = build_screenrecord_stop_args(pid);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = live
                .adb
                .shell(serial, &arg_refs, Duration::from_secs(4))
                .await;
        }
        if Self::wait_finished(&live.state, PID_STOP_GRACE).await {
            return if pid.is_some() {
                "kill_pid"
            } else {
                "already_finished"
            };
        }
        if live
            .adb
            .shell(
                serial,
                &["pkill", "-INT", "-x", "screenrecord"],
                Duration::from_secs(4),
            )
            .await
            .is_err()
        {
            let _ = live
                .adb
                .shell(
                    serial,
                    &["pkill", "-INT", "screenrecord"],
                    Duration::from_secs(4),
                )
                .await;
        }
        if Self::wait_finished(&live.state, PKILL_STOP_GRACE).await {
            "pkill_fallback"
        } else {
            "forced"
        }
    }

    async fn wait_finished(state: &SharedSegmentState, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if with_state(state, |st| st.finished) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn pull_and_assemble(
        adb: &AdbClient,
        serial: &str,
        remotes: &[String],
        output: &Path,
    ) -> ProtocolResult<(u64, ConcatOutcome)> {
        if remotes.is_empty() {
            return Err(ProtocolError::coded(
                "RECORD_PULL_FAILED",
                "No screen recording segments were started.",
            ));
        }
        if remotes.len() == 1 {
            let size = adb
                .pull_file(serial, &remotes[0], output, true, Duration::from_secs(30))
                .await?;
            set_private_file_mode(output);
            return Ok((
                size,
                ConcatOutcome {
                    method: "single",
                    warning: None,
                },
            ));
        }

        let parent = output
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let stem = output
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "recording".to_string());
        let work_dir = parent.join(format!(".{stem}.segments"));
        create_private_dir(&work_dir)?;

        let mut pulled = Vec::new();
        let mut pull_errors = Vec::new();
        for (idx, remote) in remotes.iter().enumerate() {
            let local = work_dir.join(format!("seg_{idx:03}.mp4"));
            match adb
                .pull_file(serial, remote, &local, true, Duration::from_secs(60))
                .await
            {
                Ok(_) => pulled.push(local),
                Err(err) => pull_errors.push(format!("segment {idx}: {err}")),
            }
        }
        let result = async {
            let ffmpeg = find_in_path(if cfg!(windows) {
                "ffmpeg.exe"
            } else {
                "ffmpeg"
            });
            let mut outcome =
                assemble_segments(ffmpeg.as_deref(), &pulled, output, &work_dir).await?;
            if !pull_errors.is_empty() {
                let missing = format!(
                    "Some segments could not be pulled: {}",
                    pull_errors.join("; ")
                );
                outcome.warning = Some(match outcome.warning.take() {
                    Some(w) => format!("{w} {missing}"),
                    None => missing,
                });
            }
            let size = std::fs::metadata(output)?.len();
            Ok::<_, ProtocolError>((size, outcome))
        }
        .await;
        let _ = std::fs::remove_dir_all(&work_dir);
        result
    }

    pub async fn status(&self) -> serde_json::Value {
        let guard = self.active.lock().await;
        match guard.as_ref() {
            Some(rec) => {
                let (pid, segments_started) = rec
                    .live
                    .as_ref()
                    .map(|live| {
                        with_state(&live.state, |st| (st.current_pid, st.started_remote.len()))
                    })
                    .unwrap_or((None, 0));
                serde_json::json!({
                    "ok": true,
                    "outcome": "done",
                    "recording": true,
                    "method": rec.method,
                    "output_path": rec.output_path.display().to_string(),
                    "elapsed_s": (rec.started_at.elapsed().as_secs_f64() * 100.0).round() / 100.0,
                    "max_seconds": rec.max_seconds,
                    "segments_planned": rec.segments_planned,
                    "segments_started": segments_started,
                    "remote_pid_known": pid.is_some(),
                    "size": rec.options.size.map(|(w, h)| format!("{w}x{h}")),
                    "bit_rate": rec.options.bit_rate,
                })
            }
            None => serde_json::json!({
                "ok": true,
                "outcome": "done",
                "recording": false,
                "method": null,
                "output_path": null,
                "elapsed_s": 0.0,
                "max_seconds": null,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_segments_at_most_180_seconds() {
        assert_eq!(plan_screenrecord_segments(30.0), vec![30]);
        assert_eq!(plan_screenrecord_segments(180.0), vec![180]);
        assert_eq!(plan_screenrecord_segments(181.0), vec![180, 1]);
        assert_eq!(plan_screenrecord_segments(400.0), vec![180, 180, 40]);
        assert_eq!(plan_screenrecord_segments(0.0), vec![1]);
        assert_eq!(plan_screenrecord_segments(f64::NAN), vec![180]);
        let capped = plan_screenrecord_segments(1.0e9);
        assert_eq!(capped.iter().sum::<u32>(), 3600);
        assert!(
            capped
                .iter()
                .all(|s| *s <= SCREENRECORD_SEGMENT_MAX_SECONDS)
        );
    }

    #[test]
    fn builds_pid_scoped_screenrecord_commands() {
        let remote = screenrecord_segment_remote_path("abcd1234", 2);
        assert_eq!(remote, "/data/local/tmp/agent-android-rec-abcd1234-002.mp4");
        let plain = build_screenrecord_shell_cmd(&remote, 90, &ScreenRecordOptions::default());
        assert_eq!(
            plain,
            "echo $$; exec screenrecord --time-limit 90 /data/local/tmp/agent-android-rec-abcd1234-002.mp4"
        );
        let opts = ScreenRecordOptions {
            size: Some((720, 1280)),
            bit_rate: Some(4_000_000),
        };
        let tuned = build_screenrecord_shell_cmd("/data/local/tmp/a b.mp4", 999, &opts);
        assert_eq!(
            tuned,
            "echo $$; exec screenrecord --time-limit 180 --size 720x1280 --bit-rate 4000000 '/data/local/tmp/a b.mp4'"
        );
        assert_eq!(
            build_screenrecord_stop_args(4242),
            vec!["kill", "-INT", "4242"]
        );
        assert_eq!(parse_remote_pid(" 4242\r\n"), Some(4242));
        assert_eq!(parse_remote_pid("1"), None);
        assert_eq!(parse_remote_pid("screenrecord: error"), None);
        assert!(
            ScreenRecordOptions {
                size: Some((0, 10)),
                bit_rate: None
            }
            .validate()
            .is_err()
        );
        assert!(
            ScreenRecordOptions {
                size: None,
                bit_rate: Some(0)
            }
            .validate()
            .is_err()
        );
        assert!(opts.validate().is_ok());
    }

    #[test]
    fn builds_ffmpeg_concat_list_and_args() {
        let list = build_ffmpeg_concat_list(&[
            PathBuf::from("/tmp/x/seg_000.mp4"),
            PathBuf::from("/tmp/it's/seg_001.mp4"),
        ]);
        assert_eq!(
            list,
            "file '/tmp/x/seg_000.mp4'\nfile '/tmp/it'\\''s/seg_001.mp4'\n"
        );
        let args = build_ffmpeg_concat_args(Path::new("/tmp/l.txt"), Path::new("/tmp/out.mp4"));
        let joined = args.join(" ");
        assert!(joined.contains("-f concat -safe 0 -i /tmp/l.txt -c copy /tmp/out.mp4"));
        assert!(joined.contains("-y"));
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn assemble_without_ffmpeg_keeps_first_segment_with_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("seg_000.mp4");
        let b = tmp.path().join("seg_001.mp4");
        std::fs::write(&a, b"first").unwrap();
        std::fs::write(&b, b"second").unwrap();
        let out = tmp.path().join("out.mp4");
        let outcome = assemble_segments(None, &[a.clone(), b], &out, tmp.path())
            .await
            .unwrap();
        assert_eq!(outcome.method, "first_segment_only");
        assert!(outcome.warning.unwrap().contains("ffmpeg"));
        assert_eq!(std::fs::read(&out).unwrap(), b"first");
        #[cfg(unix)]
        assert_eq!(mode_of(&out), 0o600);

        let single_out = tmp.path().join("single.mp4");
        let single = assemble_segments(None, &[a], &single_out, tmp.path())
            .await
            .unwrap();
        assert_eq!(single.method, "single");
        assert!(single.warning.is_none());
        assert!(
            assemble_segments(None, &[], &single_out, tmp.path())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn assemble_concats_losslessly_when_ffmpeg_present() {
        let Some(ffmpeg) = find_in_path("ffmpeg") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let mut segs = Vec::new();
        for idx in 0..2 {
            let seg = tmp.path().join(format!("seg_{idx:03}.mp4"));
            let ok = background_command(&ffmpeg)
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "testsrc=size=32x32:rate=5",
                    "-frames:v",
                    "5",
                    "-c:v",
                    "mpeg4",
                ])
                .arg(&seg)
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !ok {
                return;
            }
            segs.push(seg);
        }
        let work = tmp.path().join("work");
        create_private_dir(&work).unwrap();
        let out = tmp.path().join("joined.mp4");
        let outcome = assemble_segments(Some(&ffmpeg), &segs, &out, &work)
            .await
            .unwrap();
        assert_eq!(outcome.method, "ffmpeg_concat", "{outcome:?}");
        assert!(std::fs::metadata(&out).unwrap().len() > 0);
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&out), 0o600);
            assert_eq!(mode_of(&work.join("concat_list.txt")), 0o600);
            assert_eq!(mode_of(&work), 0o700);
        }
    }

    #[tokio::test]
    async fn mock_recorder_writes_private_file_and_reports_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = ScreenRecorder::new(tmp.path().to_path_buf(), true);
        let status = rec
            .start_with_options(
                None,
                "mock",
                None,
                400.0,
                ScreenRecordOptions {
                    size: Some((720, 1280)),
                    bit_rate: Some(2_000_000),
                },
            )
            .await
            .unwrap();
        assert_eq!(status["recording"], true);
        assert_eq!(status["segments_planned"], 3);
        assert_eq!(status["max_seconds"], 400.0);
        assert_eq!(status["size"], "720x1280");
        assert!(rec.start(None, "mock", None, 5.0).await.is_err());
        let stopped = rec.stop(false).await.unwrap();
        assert_eq!(stopped["stopped"], true);
        let out = PathBuf::from(stopped["output_path"].as_str().unwrap());
        assert_eq!(std::fs::read(&out).unwrap(), MOCK_MP4_BYTES);
        #[cfg(unix)]
        assert_eq!(mode_of(&out), 0o600);
        assert_eq!(rec.stop(false).await.unwrap()["stopped"], false);
        assert!(
            rec.start_with_options(
                None,
                "mock",
                None,
                5.0,
                ScreenRecordOptions {
                    size: None,
                    bit_rate: Some(0)
                }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn live_start_without_adb_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = ScreenRecorder::new(tmp.path().to_path_buf(), false);
        let err = rec.start(None, "serial", None, 10.0).await.unwrap_err();
        assert_eq!(err.code(), "ADB_NOT_FOUND");
        assert_eq!(rec.status().await["recording"], false);
    }
}
