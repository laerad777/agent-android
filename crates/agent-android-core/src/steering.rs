//! Human-in-the-loop [`SteeringQueue`] (`steering.jsonl`) and [`TakeoverObservationGuard`]
//! (`takeover.seq`) for safe operator intervention and post-takeover observation invalidation.

use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

const STEERING_FILENAME: &str = "steering.jsonl";
const STEERING_LOCK_FILENAME: &str = "steering.lock";
const TAKEOVER_SEQ_FILENAME: &str = "takeover.seq";
const TAKEOVER_LOCK_FILENAME: &str = "takeover.lock";

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn acquire_private_lock(
    runtime_dir: &std::path::Path,
    lock_path: &std::path::Path,
) -> CoreResult<std::fs::File> {
    ensure_private_dir(runtime_dir)?;
    if let Ok(meta) = std::fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::coded(
            "UNSAFE_OUTPUT_PATH",
            format!("Refusing symlink lock file: {}", lock_path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600))?;
    }
    file.lock_exclusive()?;
    Ok(file)
}

/// A human-in-the-loop steering instruction queued for the active automation loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringMessage {
    pub id: String,
    pub text: String,
    pub source: String,
    pub timestamp_ms: u64,
}

/// Persistent `0600` JSONL queue (`<runtime_dir>/steering.jsonl`) supporting atomic append,
/// non-destructive peek, and atomic drain-truncate across processes.
#[derive(Debug)]
pub struct SteeringQueue {
    runtime_dir: PathBuf,
    path: PathBuf,
    lock_path: PathBuf,
    guard: Mutex<()>,
}

impl SteeringQueue {
    /// Create a steering queue backed by `<runtime_dir>/steering.jsonl`.
    pub fn new(runtime_dir: PathBuf) -> Self {
        let path = runtime_dir.join(STEERING_FILENAME);
        let lock_path = runtime_dir.join(STEERING_LOCK_FILENAME);
        Self {
            runtime_dir,
            path,
            lock_path,
            guard: Mutex::new(()),
        }
    }

    /// Return the path to `steering.jsonl`.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn with_locked<T>(&self, f: impl FnOnce() -> CoreResult<T>) -> CoreResult<T> {
        let _mem_guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let lock_file = acquire_private_lock(&self.runtime_dir, &self.lock_path)?;
        let res = f();
        let _ = lock_file.unlock();
        res
    }

    fn parse_jsonl(bytes: &[u8]) -> CoreResult<Vec<SteeringMessage>> {
        let text = std::str::from_utf8(bytes).map_err(|e| {
            CoreError::coded(
                "STEERING_CORRUPT",
                format!("Invalid UTF-8 in steering.jsonl: {e}"),
            )
        })?;
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: SteeringMessage = serde_json::from_str(trimmed)?;
            out.push(msg);
        }
        Ok(out)
    }

    /// Atomically append a steering message to `steering.jsonl` (`0600`).
    pub fn push(&self, text: &str, source: &str) -> CoreResult<SteeringMessage> {
        let cleaned = text.trim();
        if cleaned.is_empty() {
            return Err(CoreError::coded(
                "INVALID_ARGS",
                "Steering message text cannot be empty.",
            ));
        }
        let msg = SteeringMessage {
            id: Uuid::new_v4().to_string(),
            text: cleaned.to_string(),
            source: if source.trim().is_empty() {
                "operator".to_string()
            } else {
                source.trim().to_string()
            },
            timestamp_ms: now_epoch_ms(),
        };
        let mut line = serde_json::to_vec(&msg)?;
        line.push(b'\n');

        self.with_locked(|| {
            let mut buf = read_private_bytes(&self.path)?.unwrap_or_default();
            if !buf.is_empty() && !buf.ends_with(b"\n") {
                buf.push(b'\n');
            }
            buf.extend_from_slice(&line);
            write_private_bytes(&self.path, &buf)?;
            Ok(msg)
        })
    }

    /// Non-destructively read all queued steering messages in FIFO order.
    pub fn peek(&self) -> CoreResult<Vec<SteeringMessage>> {
        self.with_locked(|| match read_private_bytes(&self.path)? {
            Some(bytes) if !bytes.is_empty() => Self::parse_jsonl(&bytes),
            _ => Ok(Vec::new()),
        })
    }

    /// Atomically read and truncate `steering.jsonl`, returning all queued messages in FIFO order.
    pub fn drain(&self) -> CoreResult<Vec<SteeringMessage>> {
        self.with_locked(|| {
            let msgs = match read_private_bytes(&self.path)? {
                Some(bytes) if !bytes.is_empty() => Self::parse_jsonl(&bytes)?,
                _ => Vec::new(),
            };
            if self.path.exists() || !msgs.is_empty() {
                write_private_bytes(&self.path, b"")?;
            }
            Ok(msgs)
        })
    }
}

/// Tracks human takeover/pause/resume generation counters (`takeover.seq`, `0600`) so any
/// pre-takeover `observation_id` is rejected with `STALE_OBSERVATION`.
#[derive(Debug)]
pub struct TakeoverObservationGuard {
    runtime_dir: PathBuf,
    path: PathBuf,
    lock_path: PathBuf,
    pub takeover_generation: AtomicU64,
    guard: Mutex<()>,
}

impl TakeoverObservationGuard {
    /// Create a takeover observation guard backed by `<runtime_dir>/takeover.seq`.
    pub fn new(runtime_dir: PathBuf) -> Self {
        let path = runtime_dir.join(TAKEOVER_SEQ_FILENAME);
        let lock_path = runtime_dir.join(TAKEOVER_LOCK_FILENAME);
        let initial = Self::read_seq_nonfatal(&path);
        Self {
            runtime_dir,
            path,
            lock_path,
            takeover_generation: AtomicU64::new(initial),
            guard: Mutex::new(()),
        }
    }

    /// Return the path to `takeover.seq`.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn read_seq_nonfatal(path: &std::path::Path) -> u64 {
        match read_private_bytes(path) {
            Ok(Some(bytes)) => String::from_utf8_lossy(&bytes)
                .trim()
                .parse::<u64>()
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn read_seq_strict(&self) -> CoreResult<u64> {
        match read_private_bytes(&self.path)? {
            None => Ok(0),
            Some(bytes) => {
                let s = String::from_utf8_lossy(&bytes);
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Ok(0);
                }
                trimmed.parse::<u64>().map_err(|_| {
                    CoreError::with_details(
                        "STALE_OBSERVATION",
                        "Corrupted takeover.seq; failing closed until fresh observation.",
                        Some("Call `observe` again to obtain a current generation.".into()),
                        json!({ "path": self.path.display().to_string() }),
                    )
                })
            }
        }
    }

    /// Return the current takeover generation synchronized with `takeover.seq`.
    pub fn current_generation(&self) -> u64 {
        let disk = Self::read_seq_nonfatal(&self.path);
        let mut cur = self.takeover_generation.load(Ordering::SeqCst);
        while disk > cur {
            match self.takeover_generation.compare_exchange_weak(
                cur,
                disk,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return disk,
                Err(actual) => cur = actual,
            }
        }
        cur
    }

    /// Increment `takeover_generation` on human takeover / pause / resume and persist atomically
    /// to `takeover.seq` (`0600`).
    pub fn increment(&self) -> CoreResult<u64> {
        let _mem_guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let lock_file = acquire_private_lock(&self.runtime_dir, &self.lock_path)?;
        let res = (|| {
            let disk = self.read_seq_strict()?;
            let mem = self.takeover_generation.load(Ordering::SeqCst);
            let next = disk.max(mem).saturating_add(1);
            write_private_bytes(&self.path, format!("{next}\n").as_bytes())?;
            self.takeover_generation.store(next, Ordering::SeqCst);
            Ok(next)
        })();
        let _ = lock_file.unlock();
        res
    }

    /// Validate that an observation captured at `obs_gen` has not been superseded by a human
    /// takeover/pause/resume. Rejects stale generations with `STALE_OBSERVATION`.
    pub fn validate_observation_generation(&self, obs_gen: u64) -> CoreResult<()> {
        let disk = self.read_seq_strict()?;
        let mem = self.takeover_generation.load(Ordering::SeqCst);
        let current = disk.max(mem);
        if disk > mem {
            self.takeover_generation.store(current, Ordering::SeqCst);
        }
        if obs_gen < current {
            return Err(CoreError::with_details(
                "STALE_OBSERVATION",
                format!(
                    "Observation generation {obs_gen} predates human takeover generation {current}."
                ),
                Some(
                    "Screen control changed during human takeover; call `observe` again before acting."
                        .into(),
                ),
                json!({
                    "observation_generation": obs_gen,
                    "takeover_generation": current,
                }),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steering_queue_persists_peeks_and_drains_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let q1 = SteeringQueue::new(tmp.path().to_path_buf());
        assert!(q1.peek().unwrap().is_empty());

        let m1 = q1.push("pause after checkout", "operator_cli").unwrap();
        let m2 = q1.push("use Korean keyboard", "mcp_operator").unwrap();
        assert_eq!(m1.text, "pause after checkout");
        assert_eq!(m2.source, "mcp_operator");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(q1.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Cross-process restart sees both messages.
        let q2 = SteeringQueue::new(tmp.path().to_path_buf());
        let peeked = q2.peek().unwrap();
        assert_eq!(peeked.len(), 2);
        assert_eq!(peeked[0].id, m1.id);
        assert_eq!(peeked[1].id, m2.id);

        let drained = q2.drain().unwrap();
        assert_eq!(drained, peeked);
        assert!(q2.peek().unwrap().is_empty());
        assert!(q2.drain().unwrap().is_empty());
    }

    #[test]
    fn steering_queue_rejects_empty_text() {
        let tmp = tempfile::tempdir().unwrap();
        let q = SteeringQueue::new(tmp.path().to_path_buf());
        let err = q.push("   ", "operator").unwrap_err();
        assert_eq!(err.code(), "INVALID_ARGS");
    }

    #[test]
    fn takeover_guard_increments_persists_and_rejects_stale_observations() {
        let tmp = tempfile::tempdir().unwrap();
        let g1 = TakeoverObservationGuard::new(tmp.path().to_path_buf());
        let gen0 = g1.current_generation();
        assert_eq!(gen0, 0);
        g1.validate_observation_generation(gen0).unwrap();

        // Human pause/takeover/resume increments generation on disk.
        let gen1 = g1.increment().unwrap();
        assert_eq!(gen1, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(g1.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fresh process sees persisted generation and rejects gen0 with STALE_OBSERVATION.
        let g2 = TakeoverObservationGuard::new(tmp.path().to_path_buf());
        assert_eq!(g2.current_generation(), 1);
        let err = g2.validate_observation_generation(gen0).unwrap_err();
        assert_eq!(err.code(), "STALE_OBSERVATION");

        // Observation captured at gen1 succeeds until next takeover.
        g2.validate_observation_generation(gen1).unwrap();
        let gen2 = g2.increment().unwrap();
        assert_eq!(gen2, 2);
        assert_eq!(
            g1.validate_observation_generation(gen1).unwrap_err().code(),
            "STALE_OBSERVATION"
        );
        g1.validate_observation_generation(gen2).unwrap();
    }
}
