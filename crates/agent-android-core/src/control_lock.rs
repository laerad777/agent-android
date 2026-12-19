//! Cooperative multi-session control lock with cross-platform `fs2` locking,
//! event-driven FIFO `wait` handoff, and reversible `KeepAwakeManager`.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

pub const SESSION_ENV: &str = "AGENT_ANDROID_SESSION";
pub const DEFAULT_TTL: u64 = 300;
pub const MAX_TTL: u64 = 3600;
pub const DEFAULT_WAIT_TIMEOUT: f64 = 300.0;
pub const MAX_WAIT_TIMEOUT: f64 = 3600.0;
pub const DEFAULT_WAIT_INTERVAL: f64 = 0.5;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredLease {
    owner_key: String,
    owner: String,
    reason: String,
    expires_at: f64,
    #[serde(default)]
    epoch: u64,
}

/// Public control-lock status (omits private `owner_key`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicLease {
    pub owner: String,
    pub reason: String,
    pub expires_at: f64,
    pub mine: bool,
    #[serde(default)]
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlLockResponse {
    pub ok: bool,
    pub control_lock: Option<PublicLease>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_awake_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_epoch: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WaitLockOptions {
    pub session_key: Option<String>,
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub ttl: Option<u64>,
    #[serde(default)]
    pub auto_acquire: bool,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlLockWaitResponse {
    pub ok: bool,
    pub waited_s: f64,
    pub timed_out: bool,
    pub acquired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub already_mine: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_lock: Option<PublicLease>,
    pub control_lock: Option<PublicLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_awake_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

struct LockWaiter {
    notify: Notify,
    active: AtomicBool,
}

impl LockWaiter {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            active: AtomicBool::new(true),
        }
    }

    fn wake(&self) {
        if self.active.load(Ordering::Acquire) {
            self.notify.notify_one();
        }
    }
}

struct LockCoordinator {
    waiters: Mutex<HashMap<PathBuf, VecDeque<Arc<LockWaiter>>>>,
}

impl LockCoordinator {
    fn global() -> &'static Self {
        static INST: OnceLock<LockCoordinator> = OnceLock::new();
        INST.get_or_init(|| Self {
            waiters: Mutex::new(HashMap::new()),
        })
    }

    fn norm(dir: &Path) -> PathBuf {
        std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
    }

    fn register(&self, dir: &Path, waiter: Arc<LockWaiter>) {
        let key = Self::norm(dir);
        let mut map = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key).or_default().push_back(waiter);
    }

    fn unregister(&self, dir: &Path, waiter: &Arc<LockWaiter>) {
        waiter.active.store(false, Ordering::Release);
        let key = Self::norm(dir);
        let mut map = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(q) = map.get_mut(&key) {
            q.retain(|w| !Arc::ptr_eq(w, waiter) && w.active.load(Ordering::Acquire));
            if q.is_empty() {
                map.remove(&key);
            }
        }
    }

    fn is_head(&self, dir: &Path, waiter: &Arc<LockWaiter>) -> bool {
        let key = Self::norm(dir);
        let mut map = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = map.get_mut(&key) else {
            return true;
        };
        while let Some(front) = q.front() {
            if !front.active.load(Ordering::Acquire) {
                q.pop_front();
            } else {
                break;
            }
        }
        match q.front() {
            Some(front) => Arc::ptr_eq(front, waiter),
            None => {
                map.remove(&key);
                true
            }
        }
    }

    fn notify_next(&self, dir: &Path) {
        let key = Self::norm(dir);
        let target = {
            let mut map = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            let Some(q) = map.get_mut(&key) else {
                return;
            };
            while let Some(front) = q.front() {
                if !front.active.load(Ordering::Acquire) {
                    q.pop_front();
                } else {
                    break;
                }
            }
            let target = q.front().cloned();
            if target.is_none() {
                map.remove(&key);
            }
            target
        };
        if let Some(w) = target {
            w.wake();
        }
    }
}

struct WaiterGuard {
    dir: PathBuf,
    waiter: Arc<LockWaiter>,
    acquired: bool,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        LockCoordinator::global().unregister(&self.dir, &self.waiter);
        if !self.acquired {
            LockCoordinator::global().notify_next(&self.dir);
        }
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn hash_session_key(session_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(session_key.as_bytes());
    format!("{:x}", h.finalize())
}

pub fn resolve_session_key(explicit: Option<&str>) -> Option<String> {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    std::env::var(SESSION_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Cooperative exclusive Android control lock with `fs2` gate + monotonic `control_epoch` + FIFO `wait`.
#[derive(Debug, Clone)]
pub struct ControlLock {
    directory: PathBuf,
    state_path: PathBuf,
    gate_path: PathBuf,
    epoch_path: PathBuf,
    session_epochs_path: PathBuf,
    external_lock_path: Option<PathBuf>,
    external_lock: Arc<std::sync::Mutex<Option<ExternalDeviceLock>>>,
}

impl ControlLock {
    pub fn new(runtime_dir: &Path, mock: bool) -> Self {
        let dir = runtime_dir.join(if mock {
            "mock-control"
        } else {
            "device-control"
        });
        Self::in_dir(dir)
    }

    pub fn in_dir(directory: PathBuf) -> Self {
        let state_path = directory.join("lease.json");
        let gate_path = directory.join("gate");
        let epoch_path = directory.join("control_epoch.seq");
        let session_epochs_path = directory.join("session_epochs.json");
        Self {
            directory,
            state_path,
            gate_path,
            epoch_path,
            session_epochs_path,
            external_lock_path: None,
            external_lock: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Configure an optional coexisting external `O_EXCL` lock file
    /// (e.g. `/tmp/adb-<serial>.lock` shared with shell scripts/LaunchAgents).
    #[must_use]
    pub fn with_external_lock_path(mut self, path: Option<PathBuf>) -> Self {
        self.external_lock_path = path;
        self
    }

    pub fn external_lock_path(&self) -> Option<&Path> {
        self.external_lock_path.as_deref()
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Construct a `PublicLease` projection from an integer millisecond expiry.
    pub fn public_lease_from_ms(
        owner: String,
        reason: String,
        expires_at_ms: u64,
        mine: bool,
        epoch: u64,
    ) -> PublicLease {
        PublicLease {
            owner,
            reason,
            expires_at: (expires_at_ms as f64) / 1000.0,
            mine,
            epoch,
        }
    }

    fn acquire_external(&self) -> CoreResult<()> {
        let Some(path) = self.external_lock_path.clone() else {
            return Ok(());
        };
        if let Ok(guard) = self.external_lock.lock() {
            if guard.is_some() {
                return Ok(());
            }
        }
        let (lock, reclaimed) = ExternalDeviceLock::acquire(&path)?;
        let _ = reclaimed;
        if let Ok(mut guard) = self.external_lock.lock() {
            *guard = Some(lock);
        }
        Ok(())
    }

    fn release_external(&self) {
        if let Ok(mut guard) = self.external_lock.lock() {
            let _ = guard.take();
        }
    }

    fn open_gate(&self) -> CoreResult<File> {
        ensure_private_dir(&self.directory)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.gate_path)?;
        Ok(file)
    }

    fn read_lease(&self) -> CoreResult<Option<StoredLease>> {
        match read_private_bytes(&self.state_path)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            None => Ok(None),
        }
    }

    fn write_lease(&self, lease: &StoredLease) -> CoreResult<()> {
        let bytes = serde_json::to_vec(lease)?;
        write_private_bytes(&self.state_path, &bytes)
    }

    fn read_session_epochs(&self) -> CoreResult<HashMap<String, u64>> {
        match read_private_bytes(&self.session_epochs_path)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes).unwrap_or_default()),
            None => Ok(HashMap::new()),
        }
    }

    fn write_session_epochs(&self, map: &HashMap<String, u64>) -> CoreResult<()> {
        let bytes = serde_json::to_vec(map)?;
        write_private_bytes(&self.session_epochs_path, &bytes)
    }

    fn record_persisted_session_epoch(&self, owner_hash: &str, epoch: u64) -> CoreResult<()> {
        if epoch == 0 {
            return Ok(());
        }
        let mut map = self.read_session_epochs()?;
        map.insert(owner_hash.to_string(), epoch);
        if map.len() > 256 {
            let mut entries: Vec<(String, u64)> = map.into_iter().collect();
            entries.sort_by_key(|(_, ep)| std::cmp::Reverse(*ep));
            entries.truncate(128);
            map = entries.into_iter().collect();
        }
        self.write_session_epochs(&map)
    }

    fn clear_persisted_session_epoch(&self, owner_hash: &str) -> CoreResult<()> {
        let mut map = self.read_session_epochs()?;
        if map.remove(owner_hash).is_some() {
            self.write_session_epochs(&map)?;
        }
        Ok(())
    }

    /// Return the last control epoch issued to `session_key` (persisted across fresh CLI
    /// processes so a preempted or E-STOP'd session cannot bypass fencing by omitting
    /// `--control-epoch`). Returns `0` when the session has no prior un-released epoch.
    pub fn persisted_session_epoch(&self, session_key: Option<&str>) -> CoreResult<u64> {
        let Some(raw) = session_key.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(0);
        };
        let hash = hash_session_key(raw);
        let map = self.read_session_epochs()?;
        Ok(map.get(&hash).copied().unwrap_or(0))
    }

    fn read_epoch_seq(&self) -> CoreResult<u64> {
        match read_private_bytes(&self.epoch_path)? {
            Some(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    CoreError::coded(
                        "CORRUPT_CONTROL_EPOCH",
                        "Invalid UTF-8 in control_epoch.seq",
                    )
                })?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return Ok(0);
                }
                trimmed.parse::<u64>().map_err(|_| {
                    CoreError::coded(
                        "CORRUPT_CONTROL_EPOCH",
                        "Invalid integer in control_epoch.seq",
                    )
                })
            }
            None => Ok(0),
        }
    }

    fn write_epoch_seq(&self, epoch: u64) -> CoreResult<()> {
        write_private_bytes(&self.epoch_path, epoch.to_string().as_bytes())
    }

    fn next_monotonic_epoch(&self, floor: u64) -> CoreResult<u64> {
        let cur = self.read_epoch_seq()?.max(floor);
        let next = cur.saturating_add(1).max(1);
        self.write_epoch_seq(next)?;
        Ok(next)
    }

    /// Return the current persisted monotonic control epoch (`0` before first acquisition).
    pub fn current_epoch(&self) -> CoreResult<u64> {
        let seq = self.read_epoch_seq()?;
        let active_epoch = self
            .read_lease()?
            .filter(|l| l.expires_at > now_epoch_f64())
            .map(|l| l.epoch)
            .unwrap_or(0);
        Ok(seq.max(active_epoch))
    }

    /// Return `true` when an unexpired control lease is currently held.
    pub fn has_active_lease(&self) -> CoreResult<bool> {
        Ok(self
            .read_lease()?
            .is_some_and(|l| l.expires_at > now_epoch_f64()))
    }

    /// Return the current control epoch when a lease is active or after an E-STOP/preemption bump.
    pub fn current_epoch_if_active_or_bumped(&self) -> CoreResult<u64> {
        self.current_epoch()
    }

    fn to_public(lease: Option<&StoredLease>, caller_key: Option<&str>) -> Option<PublicLease> {
        let l = lease?;
        Some(PublicLease {
            owner: l.owner.clone(),
            reason: l.reason.clone(),
            expires_at: l.expires_at,
            mine: caller_key.is_some_and(|k| k == l.owner_key),
            epoch: l.epoch,
        })
    }

    fn deny(lease: &StoredLease, caller_key: Option<&str>) -> CoreError {
        CoreError::with_details(
            "CONTROL_LOCKED",
            format!("Control is held by {}: {}", lease.owner, lease.reason),
            None,
            serde_json::json!({ "control_lock": Self::to_public(Some(lease), caller_key) }),
        )
    }

    pub fn status(&self, session_key: Option<&str>) -> CoreResult<Option<PublicLease>> {
        let caller_hash = session_key.map(hash_session_key);
        let mut lease = self.read_lease()?;
        let mut cleared = false;
        if lease
            .as_ref()
            .is_some_and(|l| l.expires_at <= now_epoch_f64())
        {
            if let Ok(gate) = self.open_gate() {
                if gate.try_lock_exclusive().is_ok() {
                    let _ = std::fs::remove_file(&self.state_path);
                    let _ = FileExt::unlock(&gate);
                    lease = None;
                    cleared = true;
                }
            }
        }
        if cleared {
            LockCoordinator::global().notify_next(&self.directory);
        }
        Ok(Self::to_public(lease.as_ref(), caller_hash.as_deref()))
    }

    fn validate_acquire_params(
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<(String, String, String, u64)> {
        let raw_key = session_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::coded(
                    "SESSION_REQUIRED",
                    format!(
                        "Provide session_key or set {SESSION_ENV} to a private per-session key."
                    ),
                )
            })?;
        if raw_key.len() > 512 {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "Session key must contain 1-512 characters.",
            ));
        }
        let caller_hash = hash_session_key(raw_key);
        let reason_str = reason
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .unwrap_or("interactive control");
        let ttl_val = ttl.unwrap_or(DEFAULT_TTL);
        if !(1..=MAX_TTL).contains(&ttl_val) {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Lock TTL must be 1-{MAX_TTL} seconds."),
            ));
        }
        let owner_str = owner
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("session-{}", &caller_hash[..10]));
        Ok((caller_hash, owner_str, reason_str.to_string(), ttl_val))
    }

    pub fn change(
        &self,
        operation: &str,
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<ControlLockResponse> {
        let op = operation.trim().to_ascii_lowercase();
        if op == "status" || op.is_empty() {
            let lock_status = self.status(session_key)?;
            let epoch = lock_status
                .as_ref()
                .map(|l| l.epoch)
                .or_else(|| self.current_epoch().ok());
            return Ok(ControlLockResponse {
                ok: true,
                control_lock: lock_status,
                keep_awake_active: None,
                control_epoch: epoch,
            });
        }
        if op != "acquire" && op != "release" {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "Expected acquire, release, wait or status.",
            ));
        }

        let (caller_hash, acquire_meta) = if op == "acquire" {
            let (hash, owner_str, reason_str, ttl_val) =
                Self::validate_acquire_params(session_key, owner, reason, ttl)?;
            (hash, Some((owner_str, reason_str, ttl_val)))
        } else {
            let raw_key = session_key
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::coded(
                        "SESSION_REQUIRED",
                        format!(
                            "Provide session_key or set {SESSION_ENV} to a private per-session key."
                        ),
                    )
                })?;
            (hash_session_key(raw_key), None)
        };

        let gate = self.open_gate()?;
        gate.try_lock_exclusive().map_err(|_| {
            CoreError::coded(
                "CONTROL_BUSY",
                "A device operation is in progress. Retry when it finishes.",
            )
        })?;

        let mut released = false;
        let result = (|| {
            let mut lease = self.read_lease()?;
            if lease
                .as_ref()
                .is_some_and(|l| l.expires_at <= now_epoch_f64())
            {
                let _ = std::fs::remove_file(&self.state_path);
                lease = None;
                released = true;
            }
            if let Some(ref existing) = lease {
                if existing.owner_key != caller_hash {
                    return Err(Self::deny(existing, Some(&caller_hash)));
                }
            }
            if op == "release" {
                let _ = std::fs::remove_file(&self.state_path);
                let _ = self.clear_persisted_session_epoch(&caller_hash);
                released = true;
                let cur_epoch = self.current_epoch().ok();
                return Ok(ControlLockResponse {
                    ok: true,
                    control_lock: None,
                    keep_awake_active: None,
                    control_epoch: cur_epoch,
                });
            }
            let (owner_str, reason_str, ttl_val) = acquire_meta.ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "acquire/refresh requires session_key, owner, reason and ttl parameters.",
                )
            })?;
            if op == "acquire" {
                // Coexist with external consumers: fail closed if a live external
                // holder owns the per-device lock file. Orphan cleanup is atomic.
                self.acquire_external()?;
            }
            let epoch = match lease {
                Some(ref existing) if existing.owner_key == caller_hash && existing.epoch >= 1 => {
                    existing.epoch
                }
                _ => self.next_monotonic_epoch(0)?,
            };
            let new_lease = StoredLease {
                owner_key: caller_hash.clone(),
                owner: owner_str,
                reason: reason_str,
                expires_at: now_epoch_f64() + ttl_val as f64,
                epoch,
            };
            self.write_lease(&new_lease)?;
            self.record_persisted_session_epoch(&caller_hash, epoch)?;
            Ok(ControlLockResponse {
                ok: true,
                control_lock: Self::to_public(Some(&new_lease), Some(&caller_hash)),
                keep_awake_active: Some(true),
                control_epoch: Some(epoch),
            })
        })();

        let _ = FileExt::unlock(&gate);
        if released && op == "release" && result.is_ok() {
            LockCoordinator::global().notify_next(&self.directory);
        }
        if op == "release" && result.is_ok() {
            self.release_external();
        }
        result
    }

    pub async fn wait(&self, opts: &WaitLockOptions) -> CoreResult<ControlLockWaitResponse> {
        let timeout_s = opts.timeout.unwrap_or(DEFAULT_WAIT_TIMEOUT);
        if !timeout_s.is_finite() || timeout_s <= 0.0 || timeout_s > MAX_WAIT_TIMEOUT {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("timeout must be in (0, {MAX_WAIT_TIMEOUT}], got {timeout_s}"),
            ));
        }
        let interval_s = opts.interval.unwrap_or(DEFAULT_WAIT_INTERVAL);
        if !interval_s.is_finite() || !(0.05..=60.0).contains(&interval_s) {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("interval must be in [0.05, 60.0], got {interval_s}"),
            ));
        }
        if opts.auto_acquire {
            Self::validate_acquire_params(
                opts.session_key.as_deref(),
                opts.owner.as_deref(),
                opts.reason.as_deref(),
                opts.ttl,
            )?;
        }
        ensure_private_dir(&self.directory)?;

        let waiter = Arc::new(LockWaiter::new());
        LockCoordinator::global().register(&self.directory, Arc::clone(&waiter));
        let mut guard = WaiterGuard {
            dir: self.directory.clone(),
            waiter: Arc::clone(&waiter),
            acquired: false,
        };

        let start = Instant::now();
        let mut saw_other_lock = false;
        let mut previous_lock: Option<PublicLease> = None;

        loop {
            let lease = self.status(opts.session_key.as_deref())?;
            let elapsed = start.elapsed().as_secs_f64();

            if let Some(ref existing) = lease {
                if existing.mine {
                    if opts.auto_acquire {
                        let res = self.change(
                            "acquire",
                            opts.session_key.as_deref(),
                            opts.owner.as_deref(),
                            opts.reason.as_deref(),
                            opts.ttl,
                        )?;
                        guard.acquired = true;
                        return Ok(ControlLockWaitResponse {
                            ok: true,
                            waited_s: round3(elapsed),
                            timed_out: false,
                            acquired: true,
                            already_mine: Some(true),
                            release_reason: Some("renewed".into()),
                            previous_lock,
                            control_lock: res.control_lock,
                            control_epoch: res.control_epoch,
                            keep_awake_active: res.keep_awake_active,
                            error: None,
                            message: None,
                        });
                    }
                    return Ok(ControlLockWaitResponse {
                        ok: true,
                        waited_s: round3(elapsed),
                        timed_out: false,
                        acquired: false,
                        already_mine: Some(true),
                        release_reason: Some("already_mine".into()),
                        previous_lock,
                        control_lock: Some(existing.clone()),
                        control_epoch: Some(existing.epoch),
                        keep_awake_active: None,
                        error: None,
                        message: None,
                    });
                }
                saw_other_lock = true;
                previous_lock = Some(existing.clone());
            } else if LockCoordinator::global().is_head(&self.directory, &waiter) {
                let release_reason = if !saw_other_lock {
                    "already_free"
                } else {
                    "released"
                };
                if opts.auto_acquire {
                    match self.change(
                        "acquire",
                        opts.session_key.as_deref(),
                        opts.owner.as_deref(),
                        opts.reason.as_deref(),
                        opts.ttl,
                    ) {
                        Ok(res) => {
                            guard.acquired = true;
                            return Ok(ControlLockWaitResponse {
                                ok: true,
                                waited_s: round3(elapsed),
                                timed_out: false,
                                acquired: true,
                                already_mine: Some(false),
                                release_reason: Some(release_reason.into()),
                                previous_lock,
                                control_lock: res.control_lock,
                                control_epoch: res.control_epoch,
                                keep_awake_active: res.keep_awake_active,
                                error: None,
                                message: None,
                            });
                        }
                        Err(err) if matches!(err.code(), "CONTROL_LOCKED" | "CONTROL_BUSY") => {
                            saw_other_lock = true;
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    return Ok(ControlLockWaitResponse {
                        ok: true,
                        waited_s: round3(elapsed),
                        timed_out: false,
                        acquired: false,
                        already_mine: Some(false),
                        release_reason: Some(release_reason.into()),
                        previous_lock,
                        control_lock: None,
                        control_epoch: self.current_epoch().ok(),
                        keep_awake_active: None,
                        error: None,
                        message: None,
                    });
                }
            } else {
                LockCoordinator::global().notify_next(&self.directory);
            }

            let remaining = timeout_s - start.elapsed().as_secs_f64();
            if remaining <= 0.0 {
                return Ok(ControlLockWaitResponse {
                    ok: false,
                    waited_s: round3(start.elapsed().as_secs_f64()),
                    timed_out: true,
                    acquired: false,
                    already_mine: None,
                    release_reason: None,
                    previous_lock,
                    control_lock: self.status(opts.session_key.as_deref())?,
                    control_epoch: self.current_epoch().ok(),
                    keep_awake_active: None,
                    error: Some("LOCK_WAIT_TIMEOUT".into()),
                    message: Some(format!(
                        "Timed out after {timeout_s:.1}s waiting for control lock."
                    )),
                });
            }
            let wait_s = interval_s.min(remaining).max(0.01);
            let _ = tokio::time::timeout(Duration::from_secs_f64(wait_s), waiter.notify.notified())
                .await;
        }
    }

    pub fn check_admitted(&self, session_key: Option<&str>) -> CoreResult<()> {
        let caller_hash = session_key.map(hash_session_key);
        let lease = self.read_lease()?;
        if let Some(ref existing) = lease {
            if existing.expires_at > now_epoch_f64()
                && caller_hash.as_deref() != Some(existing.owner_key.as_str())
            {
                return Err(Self::deny(existing, caller_hash.as_deref()));
            }
        }
        Ok(())
    }

    /// Convenience wrapper over `change("acquire", ...)`.
    pub fn acquire(
        &self,
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<ControlLockResponse> {
        self.change("acquire", session_key, owner, reason, ttl)
    }

    /// Convenience wrapper over `change("release", ...)`.
    pub fn release(&self, session_key: Option<&str>) -> CoreResult<ControlLockResponse> {
        self.change("release", session_key, None, None, None)
    }

    /// Assert that `session_key` owns an active unexpired control lease.
    pub fn assert_owner(&self, session_key: Option<&str>) -> CoreResult<PublicLease> {
        let raw_key = session_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::coded(
                    "SESSION_REQUIRED",
                    format!(
                        "Provide session_key or set {SESSION_ENV} to a private per-session key."
                    ),
                )
            })?;
        let caller_hash = hash_session_key(raw_key);
        let lease = self.status(Some(raw_key))?;
        match lease {
            Some(pub_lease) if pub_lease.mine => Ok(pub_lease),
            Some(other) => Err(CoreError::with_details(
                "CONTROL_LOCKED",
                format!("Control is held by {}: {}", other.owner, other.reason),
                None,
                serde_json::json!({
                    "control_lock": other,
                    "caller_hash_prefix": &caller_hash[..8],
                }),
            )),
            None => Err(CoreError::coded(
                "CONTROL_LOCK_NOT_HELD",
                "No active control lock lease is currently held.",
            )),
        }
    }

    /// Renew an active lease held by `session_key` while preserving its `control_epoch`.
    pub fn renew(
        &self,
        session_key: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<ControlLockResponse> {
        let raw_key = session_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::coded(
                    "SESSION_REQUIRED",
                    format!(
                        "Provide session_key or set {SESSION_ENV} to a private per-session key."
                    ),
                )
            })?;
        if raw_key.len() > 512 {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "Session key must contain 1-512 characters.",
            ));
        }
        let caller_hash = hash_session_key(raw_key);
        let ttl_val = ttl.unwrap_or(DEFAULT_TTL);
        if !(1..=MAX_TTL).contains(&ttl_val) {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Lock TTL must be 1-{MAX_TTL} seconds."),
            ));
        }

        let gate = self.open_gate()?;
        gate.try_lock_exclusive().map_err(|_| {
            CoreError::coded(
                "CONTROL_BUSY",
                "A device operation is in progress. Retry when it finishes.",
            )
        })?;

        let result = (|| {
            let mut lease = self.read_lease()?;
            if lease
                .as_ref()
                .is_some_and(|l| l.expires_at <= now_epoch_f64())
            {
                let _ = std::fs::remove_file(&self.state_path);
                lease = None;
            }
            let Some(existing) = lease else {
                return Err(CoreError::coded(
                    "CONTROL_LOCK_NOT_HELD",
                    "No active control lock lease to renew.",
                ));
            };
            if existing.owner_key != caller_hash {
                return Err(Self::deny(&existing, Some(&caller_hash)));
            }
            let preserved_epoch = if existing.epoch >= 1 {
                existing.epoch
            } else {
                self.next_monotonic_epoch(0)?
            };
            let updated = StoredLease {
                owner_key: existing.owner_key,
                owner: existing.owner,
                reason: existing.reason,
                expires_at: now_epoch_f64() + ttl_val as f64,
                epoch: preserved_epoch,
            };
            self.write_lease(&updated)?;
            self.record_persisted_session_epoch(&caller_hash, preserved_epoch)?;
            Ok(ControlLockResponse {
                ok: true,
                control_lock: Self::to_public(Some(&updated), Some(&caller_hash)),
                keep_awake_active: Some(true),
                control_epoch: Some(preserved_epoch),
            })
        })();

        let _ = FileExt::unlock(&gate);
        result
    }

    /// Forcefully preempt any existing lease and issue a strictly newer monotonic `control_epoch`.
    pub fn preempt(
        &self,
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<ControlLockResponse> {
        let (caller_hash, owner_str, reason_str, ttl_val) =
            Self::validate_acquire_params(session_key, owner, reason, ttl)?;
        let gate = self.open_gate()?;
        gate.try_lock_exclusive().map_err(|_| {
            CoreError::coded(
                "CONTROL_BUSY",
                "A device operation is in progress. Retry when it finishes.",
            )
        })?;

        let result = (|| {
            let prev_epoch = self.read_lease()?.map(|l| l.epoch).unwrap_or(0);
            let epoch = self.next_monotonic_epoch(prev_epoch)?;
            let new_lease = StoredLease {
                owner_key: caller_hash.clone(),
                owner: owner_str,
                reason: reason_str,
                expires_at: now_epoch_f64() + ttl_val as f64,
                epoch,
            };
            self.write_lease(&new_lease)?;
            self.record_persisted_session_epoch(&caller_hash, epoch)?;
            Ok(ControlLockResponse {
                ok: true,
                control_lock: Self::to_public(Some(&new_lease), Some(&caller_hash)),
                keep_awake_active: Some(true),
                control_epoch: Some(epoch),
            })
        })();

        let _ = FileExt::unlock(&gate);
        if result.is_ok() {
            LockCoordinator::global().notify_next(&self.directory);
        }
        result
    }

    /// Preempt an existing lease only if it has already expired (or is free/owned by caller),
    /// refusing with `CONTROL_LOCKED` if another session still holds an active unexpired lease.
    pub fn preempt_if_expired(
        &self,
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
    ) -> CoreResult<ControlLockResponse> {
        let (caller_hash, owner_str, reason_str, ttl_val) =
            Self::validate_acquire_params(session_key, owner, reason, ttl)?;
        let gate = self.open_gate()?;
        gate.try_lock_exclusive().map_err(|_| {
            CoreError::coded(
                "CONTROL_BUSY",
                "A device operation is in progress. Retry when it finishes.",
            )
        })?;

        let mut cleared_expired = false;
        let result = (|| {
            let mut lease = self.read_lease()?;
            let prev_epoch = lease.as_ref().map(|l| l.epoch).unwrap_or(0);
            if let Some(ref existing) = lease {
                if existing.expires_at > now_epoch_f64() {
                    if existing.owner_key != caller_hash {
                        return Err(Self::deny(existing, Some(&caller_hash)));
                    }
                } else {
                    let _ = std::fs::remove_file(&self.state_path);
                    lease = None;
                    cleared_expired = true;
                }
            }
            let epoch = match lease {
                Some(ref existing) if existing.owner_key == caller_hash && existing.epoch >= 1 => {
                    existing.epoch
                }
                _ => self.next_monotonic_epoch(prev_epoch)?,
            };
            let new_lease = StoredLease {
                owner_key: caller_hash.clone(),
                owner: owner_str,
                reason: reason_str,
                expires_at: now_epoch_f64() + ttl_val as f64,
                epoch,
            };
            self.write_lease(&new_lease)?;
            self.record_persisted_session_epoch(&caller_hash, epoch)?;
            Ok(ControlLockResponse {
                ok: true,
                control_lock: Self::to_public(Some(&new_lease), Some(&caller_hash)),
                keep_awake_active: Some(true),
                control_epoch: Some(epoch),
            })
        })();

        let _ = FileExt::unlock(&gate);
        if cleared_expired && result.is_ok() {
            LockCoordinator::global().notify_next(&self.directory);
        }
        result
    }

    /// Forcefully release any active control lease on E-STOP and bump the monotonic `control_epoch`
    /// so any previous epoch holder fails closed with `EPOCH_MISMATCH`.
    pub fn force_release_on_estop(&self) -> CoreResult<u64> {
        let gate = self.open_gate()?;
        gate.lock_exclusive()?;
        let result = (|| {
            let prev_epoch = self.read_lease()?.map(|l| l.epoch).unwrap_or(0);
            let next_epoch = self.next_monotonic_epoch(prev_epoch)?;
            match std::fs::remove_file(&self.state_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            Ok(next_epoch)
        })();
        let _ = FileExt::unlock(&gate);
        if result.is_ok() {
            LockCoordinator::global().notify_next(&self.directory);
        }
        if result.is_ok() {
            self.release_external();
        }
        result
    }

    /// Validate that an active, unexpired lease exists matching `expected_epoch` (and `session_key` if provided).
    /// Fails closed with `EPOCH_MISMATCH` (`EXIT_POLICY`) including `current_epoch` in `details`.
    pub fn validate_epoch(
        &self,
        expected_epoch: u64,
        session_key: Option<&str>,
    ) -> CoreResult<PublicLease> {
        let caller_hash = session_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(hash_session_key);
        let mut lease = self.read_lease()?;
        if lease
            .as_ref()
            .is_some_and(|l| l.expires_at <= now_epoch_f64())
        {
            if let Ok(gate) = self.open_gate() {
                if gate.try_lock_exclusive().is_ok() {
                    let _ = std::fs::remove_file(&self.state_path);
                    let _ = FileExt::unlock(&gate);
                }
            }
            lease = None;
        }
        let current_epoch = self.current_epoch().unwrap_or(0);
        let Some(active) = lease else {
            return Err(CoreError::epoch_mismatch(
                expected_epoch,
                current_epoch,
                format!(
                    "Control epoch mismatch: expected {expected_epoch}, but no active control lease (current_epoch={current_epoch})."
                ),
            ));
        };
        if expected_epoch == 0 || active.epoch != expected_epoch {
            return Err(CoreError::epoch_mismatch(
                expected_epoch,
                active.epoch,
                format!(
                    "Control epoch mismatch: expected {expected_epoch}, current lease epoch is {}.",
                    active.epoch
                ),
            ));
        }
        if let Some(raw_key) = session_key {
            let trimmed = raw_key.trim();
            if trimmed.is_empty() || hash_session_key(trimmed) != active.owner_key {
                return Err(CoreError::epoch_mismatch(
                    expected_epoch,
                    active.epoch,
                    format!(
                        "Control epoch {expected_epoch} is held by another session (owner={}, current_epoch={}).",
                        active.owner, active.epoch
                    ),
                ));
            }
        }
        Self::to_public(Some(&active), caller_hash.as_deref()).ok_or_else(|| {
            CoreError::epoch_mismatch(
                expected_epoch,
                active.epoch,
                "Control epoch mismatch: active lease could not be projected to a public lease.",
            )
        })
    }
}

type SettingSnapshots = Arc<Mutex<HashMap<String, (Option<String>, Option<String>)>>>;

/// Snapshot & restore manager for Android `stay_on_while_plugged_in` & `screen_off_timeout`.
#[derive(Debug, Default, Clone)]
pub struct KeepAwakeManager {
    snapshots: SettingSnapshots,
}

impl KeepAwakeManager {
    pub fn is_active(&self) -> bool {
        !self
            .snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    pub fn record_snapshot(
        &self,
        serial: &str,
        orig_stay_on: Option<String>,
        orig_timeout: Option<String>,
    ) {
        let mut map = self.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(serial.to_string())
            .or_insert((orig_stay_on, orig_timeout));
    }

    pub fn take_all(&self) -> Vec<(String, Option<String>, Option<String>)> {
        let mut map = self.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(s, (a, b))| (s, a, b)).collect()
    }
}

/// PID liveness without `unsafe` (crates forbid it): `kill(pid, 0)` via the
/// `kill` utility on Unix, `/proc/<pid>` on Linux. `Err` = provably dead/not permitted
/// must be distinguished: ESRCH => dead; EPERM/other => ambiguous (treat as alive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidLiveness {
    Alive,
    Dead,
    Ambiguous,
}

pub fn pid_liveness(pid: u32) -> PidLiveness {
    if pid == 0 {
        return PidLiveness::Ambiguous;
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new(&format!("/proc/{pid}")).exists() {
            return PidLiveness::Alive;
        }
        return PidLiveness::Dead;
    }
    #[cfg(not(target_os = "linux"))]
    {
        match std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Ok(s) if s.success() => PidLiveness::Alive,
            Ok(_) => {
                // kill -0 failed: ESRCH (dead) vs EPERM (alive, other uid) are
                // indistinguishable via exit code alone -> ambiguous, never steal.
                PidLiveness::Ambiguous
            }
            Err(_) => PidLiveness::Ambiguous,
        }
    }
}

/// Ownership/status snapshot of an external lock file (read-only; never mutates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalLockStatus {
    pub path: PathBuf,
    pub exists: bool,
    pub holder_pid: Option<u32>,
    pub liveness: Option<PidLiveness>,
    pub mine: bool,
    pub mode: Option<u32>,
}

pub fn read_lock_pid(path: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(path).ok()?;
    for tok in text.split_whitespace() {
        if let Ok(pid) = tok.parse::<u32>() {
            if pid > 0 {
                return Some(pid);
            }
        }
    }
    None
}

pub fn external_lock_status(path: &Path) -> ExternalLockStatus {
    let mypid = std::process::id();
    let holder = read_lock_pid(path);
    #[cfg(unix)]
    let mode = std::fs::metadata(path).ok().map(|m| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    });
    #[cfg(not(unix))]
    let mode: Option<u32> = None;
    ExternalLockStatus {
        path: path.to_path_buf(),
        exists: path.exists(),
        liveness: holder.map(pid_liveness),
        mine: holder == Some(mypid),
        holder_pid: holder,
        mode,
    }
}

/// External POSIX `O_EXCL` per-device lock coexisting with shell/LaunchAgent consumers.
/// Claims atomically with `create_new` (0600), writes `"{pid}\n"`, fsyncs.
/// Refuses live/ambiguous holders; reclaims only provably-dead orphans atomically.
/// Releases only its own PID match on `Drop`.
#[derive(Debug)]
pub struct ExternalDeviceLock {
    path: PathBuf,
    pid: u32,
    released: bool,
}

impl ExternalDeviceLock {
    /// Returns `(guard, reclaimed_orphan)`.
    pub fn acquire(path: &Path) -> CoreResult<(Self, bool)> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        match Self::try_create_new(path) {
            Ok(g) => return Ok((g, false)),
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            Err(_) => {}
        }
        // Exists: inspect holder. Never steal alive/ambiguous.
        let pid = read_lock_pid(path);
        let Some(holder) = pid else {
            return Err(CoreError::coded(
                "EXTERNAL_LOCK_HELD",
                format!(
                    "External lock {} exists with unreadable ownership; refusing to steal an ambiguous lock.",
                    path.display()
                ),
            ));
        };
        if holder == std::process::id() {
            return Err(CoreError::coded(
                "EXTERNAL_LOCK_HELD",
                format!(
                    "External lock {} is already held by this process.",
                    path.display()
                ),
            ));
        }
        match pid_liveness(holder) {
            PidLiveness::Alive | PidLiveness::Ambiguous => Err(CoreError::coded(
                "EXTERNAL_LOCK_HELD",
                format!(
                    "External lock {} is held by live/ambiguous pid {holder}; refusing to steal.",
                    path.display()
                ),
            )),
            PidLiveness::Dead => {
                // Atomic reclaim: rename orphan aside, verify unchanged, then O_EXCL retry.
                let aside = unique_aside_path(path);
                match std::fs::rename(path, &aside) {
                    Ok(()) => {
                        if read_lock_pid(&aside) != Some(holder) {
                            let _ = std::fs::rename(&aside, path);
                            return Err(CoreError::coded(
                                "EXTERNAL_LOCK_HELD",
                                format!(
                                    "External lock {} changed during reclaim; refusing.",
                                    path.display()
                                ),
                            ));
                        }
                    }
                    Err(_) => {
                        return Err(CoreError::coded(
                            "EXTERNAL_LOCK_HELD",
                            format!(
                                "Could not atomically reclaim dead external lock {}.",
                                path.display()
                            ),
                        ));
                    }
                }
                match Self::try_create_new(path) {
                    Ok(g) => {
                        let _ = std::fs::remove_file(&aside);
                        Ok((g, true))
                    }
                    Err(e) => {
                        let _ = std::fs::rename(&aside, path);
                        Err(e.into())
                    }
                }
            }
        }
    }

    fn try_create_new(path: &Path) -> std::io::Result<Self> {
        use std::io::Write;
        let pid = std::process::id();
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path)?;
        writeln!(f, "{pid}")?;
        f.sync_all()?;
        drop(f);
        // Close the empty-file race window: a concurrent same-process
        // contender that observes the file between create_new and the pid
        // write previously saw "unreadable ownership" and then, after the
        // writer finished, could reclaim it as an orphan. Re-read our own
        // pid once; if another writer has displaced us, fail closed so
        // exactly one `create_new` winner is ever reported.
        if read_lock_pid(path) != Some(pid) {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            path: path.to_path_buf(),
            pid,
            released: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn holder_pid(&self) -> u32 {
        self.pid
    }

    pub fn release(mut self) {
        self.released = true;
        if read_lock_pid(&self.path) == Some(self.pid) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Drop for ExternalDeviceLock {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if read_lock_pid(&self.path) == Some(self.pid) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn unique_aside_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_file_name(format!(
        ".{}.reclaim.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("lock"),
        std::process::id(),
        n
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fifo_wait_and_exclusive_control_lock_work() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = ControlLock::in_dir(tmp.path().join("ctl"));
        let r1 = lock
            .change("acquire", Some("sess-a"), Some("A"), Some("qa"), Some(60))
            .unwrap();
        assert!(r1.ok);
        assert_eq!(
            lock.check_admitted(Some("sess-b")).unwrap_err().code(),
            "CONTROL_LOCKED"
        );
        let lock_b = lock.clone();
        let waiter = tokio::spawn(async move {
            lock_b
                .wait(&WaitLockOptions {
                    session_key: Some("sess-b".into()),
                    owner: Some("B".into()),
                    reason: Some("next".into()),
                    ttl: Some(60),
                    auto_acquire: true,
                    timeout: Some(5.0),
                    interval: Some(2.0),
                })
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        lock.change("release", Some("sess-a"), None, None, None)
            .unwrap();
        let res = waiter.await.unwrap();
        assert!(res.ok && res.acquired);
        assert!(res.waited_s < 1.0, "event-driven wakeup should be instant");
        assert!(res.control_epoch.unwrap_or(0) >= 2);
    }

    #[test]
    fn control_epoch_monotonic_renew_preempt_and_validate_epoch() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = ControlLock::in_dir(tmp.path().join("ctl"));
        assert_eq!(lock.current_epoch().unwrap(), 0);

        // First acquire -> epoch 1
        let a1 = lock
            .acquire(Some("sess-a"), Some("A"), Some("run"), Some(60))
            .unwrap();
        assert_eq!(a1.control_epoch, Some(1));
        assert_eq!(a1.control_lock.as_ref().unwrap().epoch, 1);
        assert_eq!(lock.current_epoch().unwrap(), 1);

        // Same-owner renew preserves epoch 1
        let r1 = lock.renew(Some("sess-a"), Some(120)).unwrap();
        assert_eq!(r1.control_epoch, Some(1));
        assert_eq!(r1.control_lock.as_ref().unwrap().epoch, 1);
        let a1_again = lock
            .acquire(Some("sess-a"), Some("A"), Some("run"), Some(90))
            .unwrap();
        assert_eq!(a1_again.control_epoch, Some(1));

        // validate_epoch passes for matching epoch & owner, fails for wrong epoch or wrong owner
        let valid = lock.validate_epoch(1, Some("sess-a")).unwrap();
        assert!(valid.mine && valid.epoch == 1);

        let mismatch_epoch = lock.validate_epoch(99, Some("sess-a")).unwrap_err();
        assert_eq!(mismatch_epoch.code(), "EPOCH_MISMATCH");
        assert_eq!(mismatch_epoch.exit_code(), crate::error::EXIT_POLICY);
        assert_eq!(
            mismatch_epoch.to_json_envelope()["details"]["current_epoch"],
            1
        );

        let mismatch_owner = lock.validate_epoch(1, Some("sess-b")).unwrap_err();
        assert_eq!(mismatch_owner.code(), "EPOCH_MISMATCH");

        // Release keeps persisted control_epoch.seq; re-acquire bumps to epoch 2
        let rel = lock.release(Some("sess-a")).unwrap();
        assert_eq!(rel.control_epoch, Some(1));
        assert_eq!(
            lock.validate_epoch(1, Some("sess-a")).unwrap_err().code(),
            "EPOCH_MISMATCH"
        );

        let a2 = lock
            .acquire(Some("sess-b"), Some("B"), Some("takeover"), Some(60))
            .unwrap();
        assert_eq!(a2.control_epoch, Some(2));
        assert_eq!(lock.current_epoch().unwrap(), 2);

        // Preempt bumps to epoch 3 and invalidates epoch 2
        let p3 = lock
            .preempt(Some("sess-c"), Some("C"), Some("urgent"), Some(60))
            .unwrap();
        assert_eq!(p3.control_epoch, Some(3));
        let stale = lock.validate_epoch(2, Some("sess-b")).unwrap_err();
        assert_eq!(stale.code(), "EPOCH_MISMATCH");
        assert_eq!(stale.to_json_envelope()["details"]["current_epoch"], 3);
    }

    #[test]
    fn legacy_lease_without_epoch_deserializes_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ctl");
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = serde_json::json!({
            "owner_key": hash_session_key("sess-legacy"),
            "owner": "legacy",
            "reason": "old",
            "expires_at": now_epoch_f64() + 120.0
        });
        std::fs::write(dir.join("lease.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let lock = ControlLock::in_dir(dir);
        let st = lock.status(Some("sess-legacy")).unwrap().unwrap();
        assert!(st.mine);
        assert_eq!(st.epoch, 0);
        // Renewing legacy lease promotes it to epoch >= 1
        let renewed = lock.renew(Some("sess-legacy"), Some(60)).unwrap();
        assert!(renewed.control_epoch.unwrap_or(0) >= 1);
    }

    #[test]
    fn has_active_lease_and_preempt_if_expired_enforce_active_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ctl");
        let lock = ControlLock::in_dir(dir.clone());

        assert!(!lock.has_active_lease().unwrap());
        assert_eq!(lock.current_epoch_if_active_or_bumped().unwrap(), 0);

        let acq = lock
            .acquire(Some("sess-a"), Some("A"), Some("work"), Some(60))
            .unwrap();
        assert_eq!(acq.control_epoch, Some(1));
        assert!(lock.has_active_lease().unwrap());
        assert_eq!(lock.current_epoch_if_active_or_bumped().unwrap(), 1);

        // Active lease owned by another session cannot be preempted via preempt_if_expired
        let denied = lock
            .preempt_if_expired(Some("sess-b"), Some("B"), Some("steal"), Some(60))
            .unwrap_err();
        assert_eq!(denied.code(), "CONTROL_LOCKED");

        // Backdate lease expiration so it is expired
        let expired_lease = StoredLease {
            owner_key: hash_session_key("sess-a"),
            owner: "A".into(),
            reason: "work".into(),
            expires_at: now_epoch_f64() - 10.0,
            epoch: 1,
        };
        std::fs::write(
            dir.join("lease.json"),
            serde_json::to_vec(&expired_lease).unwrap(),
        )
        .unwrap();
        assert!(!lock.has_active_lease().unwrap());

        let taken = lock
            .preempt_if_expired(Some("sess-b"), Some("B"), Some("takeover"), Some(60))
            .unwrap();
        assert_eq!(taken.control_epoch, Some(2));
        assert!(lock.has_active_lease().unwrap());
        assert_eq!(lock.current_epoch_if_active_or_bumped().unwrap(), 2);

        // E-STOP bumps epoch even with no active lease
        let bumped = lock.force_release_on_estop().unwrap();
        assert_eq!(bumped, 3);
        assert!(!lock.has_active_lease().unwrap());
        assert_eq!(lock.current_epoch_if_active_or_bumped().unwrap(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn external_lock_live_holder_refused_and_ambiguous_never_stolen() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("adb-SYNTH.lock");
        let (g, reclaimed) = ExternalDeviceLock::acquire(&p).unwrap();
        assert!(!reclaimed);
        assert_eq!(read_lock_pid(&p), Some(std::process::id()));
        // Second acquire by same process: refused (already held by this pid).
        let err = ExternalDeviceLock::acquire(&p).unwrap_err();
        assert_eq!(err.code(), "EXTERNAL_LOCK_HELD");
        // Live other pid (parent = this test process's parent is alive): use pid 1.
        let p2 = tmp.path().join("adb-live.lock");
        std::fs::write(&p2, "1\n").unwrap();
        let err2 = ExternalDeviceLock::acquire(&p2).unwrap_err();
        assert_eq!(err2.code(), "EXTERNAL_LOCK_HELD");
        assert_eq!(read_lock_pid(&p2), Some(1));
        // Ambiguous (unreadable): refused.
        let p3 = tmp.path().join("adb-amb.lock");
        std::fs::write(&p3, "not-a-pid\n").unwrap();
        assert_eq!(
            ExternalDeviceLock::acquire(&p3).unwrap_err().code(),
            "EXTERNAL_LOCK_HELD"
        );
        drop(g);
        assert!(!p.exists());
    }

    #[cfg(unix)]
    #[test]
    fn external_lock_dead_orphan_reclaimed_atomically_and_mode_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("adb-dead.lock");
        // Spawn a child that exits immediately, reuse its (now dead) pid.
        let dead_pid = {
            let mut c = std::process::Command::new("true")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap_or_else(|_| std::process::Command::new("/bin/true").spawn().unwrap());
            let pid = c.id();
            let _ = c.wait();
            // On Linux /proc may lag briefly; settle.
            std::thread::sleep(std::time::Duration::from_millis(50));
            pid
        };
        std::fs::write(&p, format!("{dead_pid}\n")).unwrap();
        // If the pid got reused/alive, skip reclaim assertion (environment dependent).
        if pid_liveness(dead_pid) == PidLiveness::Dead {
            let (g, reclaimed) = ExternalDeviceLock::acquire(&p).unwrap();
            assert!(reclaimed);
            assert_eq!(g.holder_pid(), std::process::id());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            let st = external_lock_status(&p);
            assert!(st.mine);
            g.release();
            assert!(!p.exists());
        }
    }

    #[test]
    fn external_lock_concurrent_contention_single_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("adb-race.lock");
        let wins = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        // Hold every acquired guard until all contenders have attempted, so a
        // winner releasing early cannot legitimately admit a second winner
        // (the previous version raced guard-drop against late attempts).
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let pp = p.clone();
            let w = wins.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let guard = ExternalDeviceLock::acquire(&pp).ok().map(|(g, _)| g);
                if guard.is_some() {
                    w.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                b.wait();
                drop(guard);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // Exactly one create_new wins; losers see live/ambiguous same-pid holder.
        assert_eq!(wins.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn control_lock_external_path_acquire_release_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("adb-SYNTH_SERIAL_001.lock");
        let lock =
            ControlLock::in_dir(tmp.path().join("ctl")).with_external_lock_path(Some(ext.clone()));
        let r = lock
            .change("acquire", Some("sess-a"), Some("A"), Some("qa"), Some(60))
            .unwrap();
        assert!(r.ok);
        assert!(ext.exists());
        lock.change("release", Some("sess-a"), None, None, None)
            .unwrap();
        assert!(!ext.exists());
    }
}
