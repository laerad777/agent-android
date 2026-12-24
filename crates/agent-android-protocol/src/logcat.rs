//! Resident `adb logcat -v threadtime` ring buffer with `seq` cursor and filters.
//!
//! * Streams over a native TCP-5037 `exec:logcat` service when the ADB server is reachable
//!   (zero subprocess), falling back to the `adb logcat` CLI.
//! * Lines are read as raw bytes (`read_until(b'\n')`) and decoded lossily, so a single
//!   invalid UTF-8 byte from a misbehaving app never terminates the capture.
//! * `LogcatFilter.tail` returns the newest matching entries (not the oldest).
//! * [`logcat_dump`] performs a one-shot `logcat -d [-b <buffers>] [-t N]` read.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Child;
use tokio::task::JoinHandle;

use crate::adb::{AdbClient, join_shell_args};
use crate::error::{ProtocolError, ProtocolResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogcatEntry {
    pub seq: u64,
    pub timestamp: String,
    pub pid: u32,
    pub tid: u32,
    pub level: String,
    pub tag: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogcatFilter {
    pub pid: Option<u32>,
    pub tags: Vec<String>,
    pub level: Option<String>,
    pub grep: Option<String>,
    pub after: u64,
    pub limit: usize,
    /// Return the newest `limit` matching entries (after `after`) instead of the oldest.
    #[serde(default)]
    pub tail: bool,
}

/// Logcat ring buffers accepted by `-b` (validated to keep shell args inert).
pub const LOGCAT_BUFFERS: &[&str] = &[
    "main", "system", "crash", "events", "radio", "kernel", "all", "default",
];

/// Options for [`LogcatCapture::start_with_options`].
#[derive(Debug, Clone, Default)]
pub struct LogcatStartOptions {
    /// Ring buffers (`-b`), e.g. `["main", "crash"]`. Empty = device default.
    pub buffers: Vec<String>,
    /// Number of recent lines to replay at start (`-T N`, default 25).
    pub recent_lines: Option<u32>,
}

fn level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().chars().next() {
        Some('V') => 1,
        Some('D') => 2,
        Some('I') => 3,
        Some('W') => 4,
        Some('E') => 5,
        Some('F') | Some('A') => 6,
        _ => 0,
    }
}

/// Parse one `adb logcat -v threadtime` line into a structured `LogcatEntry`.
pub fn parse_logcat_line(line: &str, seq: u64) -> Option<LogcatEntry> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]+?)\s*:\s?(.*)$",
        )
        .ok()
    })
    .as_ref()?;
    let caps = re.captures(line.trim_end())?;
    Some(LogcatEntry {
        seq,
        timestamp: caps[1].to_string(),
        pid: caps[2].parse().unwrap_or(0),
        tid: caps[3].parse().unwrap_or(0),
        level: caps[4].to_string(),
        tag: caps[5].trim().to_string(),
        message: caps[6].to_string(),
    })
}

/// Validate `-b` buffer names against [`LOGCAT_BUFFERS`].
pub fn validate_logcat_buffers<S: AsRef<str>>(buffers: &[S]) -> ProtocolResult<Vec<String>> {
    let mut out = Vec::new();
    for b in buffers {
        let name = b.as_ref().trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if !LOGCAT_BUFFERS.contains(&name.as_str()) {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                format!("Unsupported logcat buffer {name:?} (expected one of {LOGCAT_BUFFERS:?})."),
            ));
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// Build `logcat` argv: streaming (`-T N`) or one-shot dump (`-d [-t N]`), with `-b` buffers.
pub fn build_logcat_args(buffers: &[String], dump: bool, lines: Option<u32>) -> Vec<String> {
    let mut args = vec!["logcat".to_string(), "-v".into(), "threadtime".into()];
    for b in buffers {
        args.push("-b".into());
        args.push(b.clone());
    }
    if dump {
        args.push("-d".into());
        if let Some(n) = lines.filter(|n| *n > 0) {
            args.push("-t".into());
            args.push(n.to_string());
        }
    } else {
        args.push("-T".into());
        args.push(lines.unwrap_or(25).max(1).to_string());
    }
    args
}

/// Lossily decode raw logcat output and parse every `threadtime` line (seq starting at 1).
pub fn parse_logcat_dump(raw: &[u8]) -> Vec<LogcatEntry> {
    let text = String::from_utf8_lossy(raw);
    let mut seq = 0u64;
    text.lines()
        .filter_map(|l| {
            let e = parse_logcat_line(l, seq + 1)?;
            seq += 1;
            Some(e)
        })
        .collect()
}

/// One-shot `logcat -d` read (optionally `-b crash` etc. and last `max_lines`).
pub async fn logcat_dump(
    adb: &AdbClient,
    serial: &str,
    buffers: &[&str],
    max_lines: Option<u32>,
    timeout: Duration,
) -> ProtocolResult<Vec<LogcatEntry>> {
    let bufs = validate_logcat_buffers(buffers)?;
    let args = build_logcat_args(&bufs, true, max_lines);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let raw = adb.exec_out(serial, &refs, timeout).await?;
    Ok(parse_logcat_dump(&raw))
}

struct InnerState {
    running: bool,
    serial: Option<String>,
    next_seq: u64,
    max_entries: usize,
    entries: VecDeque<LogcatEntry>,
    output_path: Option<PathBuf>,
    transport: Option<String>,
}

type LogcatProcess = Arc<tokio::sync::Mutex<Option<(Option<Child>, JoinHandle<()>)>>>;

fn ingest_line(state: &Mutex<InnerState>, out_path: Option<&PathBuf>, raw: &[u8]) {
    let line = String::from_utf8_lossy(raw);
    let parsed = {
        let Ok(mut st) = state.lock() else {
            return;
        };
        let seq = st.next_seq;
        if let Some(entry) = parse_logcat_line(&line, seq) {
            st.next_seq += 1;
            while st.entries.len() >= st.max_entries {
                st.entries.pop_front();
            }
            st.entries.push_back(entry.clone());
            Some(entry)
        } else {
            None
        }
    };
    if let (Some(entry), Some(path)) = (parsed, out_path) {
        if let Ok(mut json_line) = serde_json::to_string(&entry) {
            json_line.push('\n');
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(path) {
                let _ = f.write_all(json_line.as_bytes());
            }
        }
    }
}

/// Pump raw lines from `reader` into the ring buffer until EOF / error.
async fn pump_lines<R: AsyncRead + Unpin>(
    reader: R,
    state: Arc<Mutex<InnerState>>,
    out_path: Option<PathBuf>,
) {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => ingest_line(&state, out_path.as_ref(), &buf),
        }
    }
    if let Ok(mut st) = state.lock() {
        st.running = false;
    }
}

/// Resident in-memory logcat ring buffer with incremental `seq` cursor reads.
#[derive(Clone)]
pub struct LogcatCapture {
    state: Arc<Mutex<InnerState>>,
    child: LogcatProcess,
    mock: bool,
}

impl LogcatCapture {
    pub fn new(mock: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(InnerState {
                running: false,
                serial: None,
                next_seq: 1,
                max_entries: 5000,
                entries: VecDeque::with_capacity(512),
                output_path: None,
                transport: None,
            })),
            child: Arc::new(tokio::sync::Mutex::new(None)),
            mock,
        }
    }

    pub async fn start(
        &self,
        adb: Option<&AdbClient>,
        serial: &str,
        max_entries: usize,
        output_path: Option<PathBuf>,
    ) -> ProtocolResult<serde_json::Value> {
        self.start_with_options(
            adb,
            serial,
            max_entries,
            output_path,
            LogcatStartOptions::default(),
        )
        .await
    }

    /// Start capture with explicit `-b` buffers / replay depth.
    pub async fn start_with_options(
        &self,
        adb: Option<&AdbClient>,
        serial: &str,
        max_entries: usize,
        output_path: Option<PathBuf>,
        opts: LogcatStartOptions,
    ) -> ProtocolResult<serde_json::Value> {
        let buffers = validate_logcat_buffers(&opts.buffers)?;
        self.stop().await;

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // Another device's lines must not be read as this one's. Cursors keep counting.
            if st.serial.as_deref() != Some(serial) {
                st.entries.clear();
            }
            st.running = true;
            st.serial = Some(serial.to_string());
            st.max_entries = max_entries.clamp(100, 50_000);
            st.output_path = output_path.clone();
            st.transport = Some(if self.mock { "mock" } else { "pending" }.into());
            if self.mock {
                for (lvl, tag, msg) in [
                    (
                        "I",
                        "ActivityTaskManager",
                        "START u0 {cmp=com.android.settings/.Settings}",
                    ),
                    ("D", "AgentAndroid", "Mock logcat stream started"),
                    ("W", "Settings", "Wi-Fi scan throttled"),
                ] {
                    let seq = st.next_seq;
                    st.next_seq += 1;
                    st.entries.push_back(LogcatEntry {
                        seq,
                        timestamp: "12-07 10:00:00.000".into(),
                        pid: 1234,
                        tid: 1234,
                        level: lvl.into(),
                        tag: tag.into(),
                        message: msg.into(),
                    });
                }
            }
        }

        if let Some(ref p) = output_path {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if !p.exists() {
                std::fs::write(p, b"")?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
            }
        }

        if !self.mock {
            let adb_client = adb.ok_or_else(|| {
                ProtocolError::coded("ADB_NOT_FOUND", "ADB client required for live logcat.")
            })?;
            let args = build_logcat_args(&buffers, false, opts.recent_lines);
            let state_bg = Arc::clone(&self.state);
            let out_bg = output_path.clone();

            // Prefer native `exec:logcat` via `open_service_stream` (direct-adb & TCP-5037).
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let service = format!("exec:{}", join_shell_args(&refs));
            let (child, handle, transport) = match adb_client
                .open_service_stream(serial, &service, Duration::from_secs(5))
                .await
            {
                Ok(stream) => (
                    None,
                    tokio::spawn(pump_lines(stream, state_bg, out_bg)),
                    if adb_client.uses_direct_transport(serial) {
                        "direct_exec"
                    } else {
                        "tcp5037_exec"
                    },
                ),
                Err(err) if adb_client.uses_direct_transport(serial) => return Err(err),
                Err(_) => {
                    let mut cmd = adb_client.adb_command()?;
                    cmd.args(AdbClient::cli_target_args(serial))
                        .args(&args)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true);
                    let mut child = cmd.spawn()?;
                    let stdout = child.stdout.take().ok_or_else(|| {
                        ProtocolError::coded("LOGCAT_START_FAILED", "logcat stdout unavailable")
                    })?;
                    (
                        Some(child),
                        tokio::spawn(pump_lines(stdout, state_bg, out_bg)),
                        "adb_cli",
                    )
                }
            };
            if let Ok(mut st) = self.state.lock() {
                st.transport = Some(transport.into());
            }
            *self.child.lock().await = Some((child, handle));
        }

        Ok(self.status())
    }

    pub fn read(&self, filter: &LogcatFilter) -> ProtocolResult<serde_json::Value> {
        let min_rank = filter.level.as_deref().map(level_rank).unwrap_or(0);
        let grep_re = match filter.grep.as_deref() {
            Some(pat) if !pat.trim().is_empty() => Some(Regex::new(pat).map_err(|e| {
                ProtocolError::coded("INVALID_PARAMS", format!("Invalid grep regex: {e}"))
            })?),
            _ => None,
        };
        let limit = if filter.limit == 0 {
            200
        } else {
            filter.limit.min(5000)
        };

        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let matches = |e: &LogcatEntry| {
            if e.seq <= filter.after {
                return false;
            }
            if let Some(pid) = filter.pid {
                if e.pid != pid {
                    return false;
                }
            }
            if !filter.tags.is_empty()
                && !filter
                    .tags
                    .iter()
                    .any(|t| e.tag.eq_ignore_ascii_case(t.trim()))
            {
                return false;
            }
            if min_rank > 0 && level_rank(&e.level) < min_rank {
                return false;
            }
            if let Some(ref re) = grep_re {
                if !re.is_match(&e.message) && !re.is_match(&e.tag) {
                    return false;
                }
            }
            true
        };
        let matched: Vec<LogcatEntry> = if filter.tail {
            let mut newest: Vec<LogcatEntry> = st
                .entries
                .iter()
                .rev()
                .filter(|e| matches(e))
                .take(limit)
                .cloned()
                .collect();
            newest.reverse();
            newest
        } else {
            st.entries
                .iter()
                .filter(|e| matches(e))
                .take(limit)
                .cloned()
                .collect()
        };
        let next_cursor = matched
            .last()
            .map(|e| e.seq)
            .unwrap_or_else(|| st.next_seq.saturating_sub(1));
        Ok(serde_json::json!({
            "ok": true,
            "outcome": "done",
            "running": st.running,
            "count": matched.len(),
            "tail": filter.tail,
            "next_cursor": next_cursor,
            "entries": matched,
        }))
    }

    pub async fn stop(&self) -> serde_json::Value {
        if let Some((child, handle)) = self.child.lock().await.take() {
            handle.abort();
            // Until the reader is gone it can still add a line.
            let _ = handle.await;
            if let Some(mut child) = child {
                let _ = child.kill().await;
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.running = false;
        serde_json::json!({
            "ok": true,
            "outcome": "done",
            "running": false,
            "buffered": st.entries.len(),
        })
    }

    pub fn status(&self) -> serde_json::Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({
            "ok": true,
            "outcome": "done",
            "running": st.running,
            "serial": st.serial,
            "buffered": st.entries.len(),
            "next_cursor": st.next_seq.saturating_sub(1),
            "transport": st.transport,
            "output_path": st.output_path.as_ref().map(|p| p.display().to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn parses_threadtime_logcat_line() {
        let e =
            parse_logcat_line("12-06 22:10:01.123  1234  5678 W MyTag : warning text", 7).unwrap();
        assert_eq!(e.seq, 7);
        assert_eq!(e.pid, 1234);
        assert_eq!(e.level, "W");
        assert_eq!(e.tag, "MyTag");
        assert_eq!(e.message, "warning text");
    }

    #[tokio::test]
    async fn invalid_utf8_lines_never_stop_the_pump_and_tail_reads_newest() {
        let cap = LogcatCapture::new(true);
        let (mut w, r) = tokio::io::duplex(4096);
        let state = Arc::clone(&cap.state);
        let pump = tokio::spawn(pump_lines(r, state, None));
        let mut payload = Vec::new();
        payload.extend_from_slice(b"12-06 22:10:01.123  1  1 I Bad : \xff\xfe broken\n");
        for i in 0..10 {
            payload.extend_from_slice(
                format!("12-06 22:10:02.{i:03}  2  2 E App : line {i}\n").as_bytes(),
            );
        }
        w.write_all(&payload).await.unwrap();
        drop(w);
        pump.await.unwrap();

        let all = cap
            .read(&LogcatFilter {
                limit: 100,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(all["count"], 11);
        assert!(
            all["entries"][0]["message"]
                .as_str()
                .unwrap()
                .contains('\u{FFFD}')
        );

        let oldest = cap
            .read(&LogcatFilter {
                tags: vec!["App".into()],
                limit: 3,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(oldest["entries"][0]["message"], "line 0");

        let newest = cap
            .read(&LogcatFilter {
                tags: vec!["App".into()],
                limit: 3,
                tail: true,
                ..Default::default()
            })
            .unwrap();
        let msgs: Vec<&str> = newest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert_eq!(msgs, vec!["line 7", "line 8", "line 9"]);
        assert_eq!(newest["next_cursor"], 11);
        // Tail honors the `after` cursor baseline.
        let after = cap
            .read(&LogcatFilter {
                after: 10,
                limit: 5,
                tail: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(after["count"], 1);
    }

    #[test]
    fn builds_dump_and_stream_args_with_validated_buffers() {
        let bufs = validate_logcat_buffers(&["crash", "MAIN", "crash"]).unwrap();
        assert_eq!(bufs, vec!["crash", "main"]);
        assert!(validate_logcat_buffers(&["main; rm -rf /"]).is_err());
        assert_eq!(
            build_logcat_args(&bufs, true, Some(50)),
            vec![
                "logcat",
                "-v",
                "threadtime",
                "-b",
                "crash",
                "-b",
                "main",
                "-d",
                "-t",
                "50"
            ]
        );
        assert_eq!(
            build_logcat_args(&[], false, None),
            vec!["logcat", "-v", "threadtime", "-T", "25"]
        );
        let dump = parse_logcat_dump(
            b"--------- beginning of crash\n12-06 22:10:01.123  9  9 F libc : Fatal signal 11\n\xff\n",
        );
        assert_eq!(dump.len(), 1);
        assert_eq!(dump[0].seq, 1);
        assert_eq!(dump[0].level, "F");
    }

    #[tokio::test]
    async fn mock_start_reports_transport_and_status() {
        let cap = LogcatCapture::new(true);
        let st = cap.start(None, "MOCK", 100, None).await.unwrap();
        assert_eq!(st["running"], true);
        assert_eq!(st["transport"], "mock");
        assert_eq!(st["buffered"], 3);
        let stopped = cap.stop().await;
        assert_eq!(stopped["running"], false);
    }

    #[tokio::test]
    async fn live_start_uses_direct_adb_open_service_stream() {
        use crate::adb::AdbServerRpc;
        use crate::direct_adb::{
            A_CNXN, A_MAXDATA, A_OKAY, A_OPEN, A_VERSION, A_WRTE, AdbKeyPair, AdbMessage,
        };
        use tokio::net::TcpListener;

        let dead_5037 = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dev_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dev_addr = dev_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = dev_listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::features=shell_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            let svc = String::from_utf8_lossy(&open.payload);
            assert!(svc.starts_with("exec:logcat"), "unexpected service: {svc}");
            let local_id = open.arg0;
            AdbMessage::new(A_OKAY, 31, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            AdbMessage::new(
                A_WRTE,
                31,
                local_id,
                b"12-08 10:00:00.123  111  222 I DirectLog : hello direct logcat\n".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", dead_5037),
        )
        .with_direct_mode(true)
        .with_direct_key_pair(AdbKeyPair::generate().unwrap());
        let serial = dev_addr.to_string();

        let cap = LogcatCapture::new(false);
        let st = cap
            .start_with_options(
                Some(&adb),
                &serial,
                100,
                None,
                LogcatStartOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(st["transport"], "direct_exec");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let res = cap
                .read(&LogcatFilter {
                    limit: 10,
                    ..Default::default()
                })
                .unwrap();
            if res["count"] == 1 {
                assert_eq!(res["entries"][0]["tag"], "DirectLog");
                assert_eq!(res["entries"][0]["message"], "hello direct logcat");
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cap.stop().await;
        srv.await.unwrap();
    }
}
