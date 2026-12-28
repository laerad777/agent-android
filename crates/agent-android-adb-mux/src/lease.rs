use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ClockSource;
use crate::json::{self, Scalar};
use crate::util::{sibling_path, system_clock, unique_suffix, unix_ms};

/// Injectable liveness probe for lock owner PIDs.
pub type PidAliveProbe = Arc<dyn Fn(u32) -> bool + Send + Sync>;

const MAX_SERIAL_LEN: usize = 96;
const MAX_ACQUIRE_ATTEMPTS: usize = 16;
const MAX_RECLAIM_ATTEMPTS: usize = 4;
const DEFAULT_GUARD_TTL: Duration = Duration::from_secs(2);
const DEFAULT_GUARD_WAIT: Duration = Duration::from_secs(5);

/// Default PID liveness probe.
///
/// On Linux `/proc` is checked when mounted; otherwise `kill -0` is used on
/// Unix. Permission-denied errors are treated as alive (fail closed: never
/// reclaim a lock just because the probe lacks permission to signal it).
pub fn default_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let proc_root = Path::new("/proc");
        if proc_root.is_dir() {
            return proc_root.join(pid.to_string()).exists();
        }
    }
    #[cfg(unix)]
    {
        match std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .output()
        {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                let missing = stderr.contains("no such process")
                    || stderr.contains("not found")
                    || stderr.contains("no process");
                !missing
            }
            Err(_) => true,
        }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Errors returned by [`AdbLeaseManager`] operations.
#[derive(Debug)]
pub enum LeaseError {
    InvalidSerial(String),
    InvalidOwnerPid,
    InvalidLeaseDuration,
    LeaseOverflow,
    ClockRegression {
        last_ms: u64,
        now_ms: u64,
    },
    Busy {
        serial: String,
        holder: Option<Box<LeaseInfo>>,
    },
    Unauthorized {
        serial: String,
        owner_pid: u32,
        current_owner_pid: u32,
    },
    LeaseExpired {
        serial: String,
        pid: u32,
        expired_at_ms: u64,
    },
    NotHeld {
        serial: String,
    },
    SymlinkRejected {
        path: PathBuf,
    },
    NotRegularFile {
        path: PathBuf,
    },
    Corrupt {
        path: PathBuf,
        reason: String,
    },
    LeaseLost {
        serial: String,
    },
    GuardTimeout {
        serial: String,
    },
    Io(io::Error),
}

impl LeaseError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidSerial(_) => "INVALID_SERIAL",
            Self::InvalidOwnerPid => "INVALID_OWNER_PID",
            Self::InvalidLeaseDuration => "INVALID_LEASE_DURATION",
            Self::LeaseOverflow => "LEASE_OVERFLOW",
            Self::ClockRegression { .. } => "CLOCK_REGRESSION",
            Self::Busy { .. } => "DEVICE_BUSY",
            Self::Unauthorized { .. } => "UNAUTHORIZED_RELEASE",
            Self::LeaseExpired { .. } => "LEASE_EXPIRED",
            Self::NotHeld { .. } => "NOT_HELD",
            Self::SymlinkRejected { .. } => "SYMLINK_REJECTED",
            Self::NotRegularFile { .. } => "NOT_REGULAR_FILE",
            Self::Corrupt { .. } => "CORRUPT_LEASE",
            Self::LeaseLost { .. } => "LEASE_LOST",
            Self::GuardTimeout { .. } => "GUARD_TIMEOUT",
            Self::Io(_) => "LEASE_IO_ERROR",
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSerial(reason) => write!(f, "invalid device serial: {reason}"),
            Self::InvalidOwnerPid => write!(f, "invalid owner PID 0"),
            Self::InvalidLeaseDuration => write!(f, "lease duration must be greater than zero"),
            Self::LeaseOverflow => write!(f, "lease deadline overflows u64 milliseconds"),
            Self::ClockRegression { last_ms, now_ms } => {
                write!(f, "clock regressed from {last_ms}ms to {now_ms}ms")
            }
            Self::Busy { serial, holder } => match holder {
                Some(info) => write!(
                    f,
                    "lease for {serial:?} is held by pid {} (expires_at_ms={})",
                    info.pid, info.expires_at_ms
                ),
                None => write!(f, "lease for {serial:?} is busy"),
            },
            Self::Unauthorized {
                serial,
                owner_pid,
                current_owner_pid,
            } => write!(
                f,
                "pid {owner_pid} is not authorized to modify lease for {serial:?} (held by pid {current_owner_pid})"
            ),
            Self::LeaseExpired {
                serial,
                pid,
                expired_at_ms,
            } => write!(
                f,
                "lease for {serial:?} held by pid {pid} expired at {expired_at_ms}ms"
            ),
            Self::NotHeld { serial } => write!(f, "no active lease held for {serial:?}"),
            Self::SymlinkRejected { path } => {
                write!(f, "refusing symlink lock file {}", path.display())
            }
            Self::NotRegularFile { path } => {
                write!(f, "lock path is not a regular file: {}", path.display())
            }
            Self::Corrupt { path, reason } => {
                write!(f, "corrupt lock metadata at {}: {reason}", path.display())
            }
            Self::LeaseLost { serial } => {
                write!(f, "lease for {serial:?} was lost or is no longer owned")
            }
            Self::GuardTimeout { serial } => {
                write!(f, "timed out waiting for reclamation guard on {serial:?}")
            }
            Self::Io(err) => write!(f, "lease I/O error: {err}"),
        }
    }
}

impl std::error::Error for LeaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for LeaseError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parsed metadata of a lease lock file.
///
/// `Debug` redacts `token` so lease tokens never leak into diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct LeaseInfo {
    pub serial: String,
    pub pid: u32,
    pub token: String,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
    pub path: PathBuf,
}

impl fmt::Debug for LeaseInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseInfo")
            .field("serial", &self.serial)
            .field("pid", &self.pid)
            .field("token", &"[REDACTED]")
            .field("acquired_at_ms", &self.acquired_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("path", &self.path)
            .finish()
    }
}

impl LeaseInfo {
    /// Whether `now_ms` is at or past the lock's expiry timestamp.
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Remaining lease time in milliseconds, saturating at zero.
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }
}

/// An acquired exclusive device lease.
///
/// Leases are released explicitly through [`AdbLeaseManager::release`] or
/// [`Lease::release`]; dropping a `Lease` intentionally does not delete the
/// lock file (a crashed owner must be recovered via TTL/PID stale reclaim).
///
/// `Debug` redacts `token` so lease tokens never leak into diagnostics.
#[derive(Clone)]
pub struct Lease {
    pub serial: String,
    pub pid: u32,
    pub token: String,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
    pub path: PathBuf,
    manager: AdbLeaseManager,
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("serial", &self.serial)
            .field("pid", &self.pid)
            .field("token", &"[REDACTED]")
            .field("acquired_at_ms", &self.acquired_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("path", &self.path)
            .finish()
    }
}

impl PartialEq for Lease {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial
            && self.pid == other.pid
            && self.token == other.token
            && self.acquired_at_ms == other.acquired_at_ms
            && self.expires_at_ms == other.expires_at_ms
            && self.path == other.path
    }
}

impl Eq for Lease {}

impl Lease {
    pub fn info(&self) -> LeaseInfo {
        LeaseInfo {
            serial: self.serial.clone(),
            pid: self.pid,
            token: self.token.clone(),
            acquired_at_ms: self.acquired_at_ms,
            expires_at_ms: self.expires_at_ms,
            path: self.path.clone(),
        }
    }

    /// Extend this lease using the manager's TTL and current clock.
    pub fn renew(&self) -> Result<Self, LeaseError> {
        self.manager.renew(self)
    }

    /// Release this lease if it is still owned by this token.
    pub fn release(&self) -> Result<bool, LeaseError> {
        self.manager.release(self)
    }

    pub fn is_expired(&self) -> bool {
        self.manager.now_ms() >= self.expires_at_ms
    }

    pub fn remaining(&self) -> Duration {
        Duration::from_millis(self.expires_at_ms.saturating_sub(self.manager.now_ms()))
    }

    /// Remaining lease time in milliseconds at `now_ms`, saturating at zero.
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }

    /// True once `now_ms` reaches `expires_at_ms`.
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// Atomic file-lock lease manager scoped to a directory.
///
/// Lock files are acquired with `OpenOptions::create_new(true)`
/// (`O_CREAT | O_EXCL` on Unix). Symlinks are rejected. Stale locks (expired
/// TTL or dead PID according to the injected probe) are reclaimed under a
/// short-lived guard file with a full snapshot compare-and-swap recheck before
/// deletion.
#[derive(Clone)]
pub struct AdbLeaseManager {
    root: PathBuf,
    ttl: Duration,
    pid_alive: PidAliveProbe,
    clock: ClockSource,
    guard_ttl: Duration,
    guard_wait_timeout: Duration,
    last_now_ms: Arc<Mutex<Option<u64>>>,
}

impl fmt::Debug for AdbLeaseManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdbLeaseManager")
            .field("root", &self.root)
            .field("ttl", &self.ttl)
            .field("guard_ttl", &self.guard_ttl)
            .field("guard_wait_timeout", &self.guard_wait_timeout)
            .finish_non_exhaustive()
    }
}

impl AdbLeaseManager {
    pub fn new(root: impl Into<PathBuf>, ttl: Duration) -> Self {
        Self {
            root: root.into(),
            ttl,
            pid_alive: Arc::new(default_pid_alive),
            clock: system_clock(),
            guard_ttl: DEFAULT_GUARD_TTL,
            guard_wait_timeout: DEFAULT_GUARD_WAIT,
            last_now_ms: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_pid_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn(u32) -> bool + Send + Sync + 'static,
    {
        self.pid_alive = Arc::new(probe);
        self
    }

    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self.last_now_ms = Arc::new(Mutex::new(None));
        self
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_guard_ttl(mut self, ttl: Duration) -> Self {
        self.guard_ttl = ttl;
        self
    }

    pub fn with_guard_wait_timeout(mut self, timeout: Duration) -> Self {
        self.guard_wait_timeout = timeout;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn now_ms(&self) -> u64 {
        unix_ms((self.clock)())
    }

    /// Most recent monotonic timestamp observed by this manager.
    pub fn last_now_ms(&self) -> Option<u64> {
        *self
            .last_now_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Deterministic lock path for a serial. Serial bytes outside the safe
    /// filename alphabet are hex-encoded behind a `~` prefix, and `.`/`..`,
    /// empty, whitespace, and control-character serials are rejected so paths
    /// always stay confined to the manager root.
    pub fn lock_path(&self, serial: &str) -> Result<PathBuf, LeaseError> {
        let encoded = encode_serial(serial)?;
        let path = self.root.join(format!("{encoded}.lock"));
        if path.parent() != Some(self.root.as_path()) {
            return Err(LeaseError::InvalidSerial(
                "serial escapes lock root".to_string(),
            ));
        }
        Ok(path)
    }

    /// Try to acquire the exclusive lease for `serial` owned by the current PID.
    pub fn acquire(&self, serial: &str) -> Result<Lease, LeaseError> {
        self.acquire_with_pid(serial, std::process::id())
    }

    /// Try to acquire the exclusive lease for `serial` owned by `owner_pid`.
    ///
    /// Automatically reclaims a stale lock (expired TTL or dead owner PID)
    /// before retrying creation. Returns [`LeaseError::Busy`] when a live lock
    /// exists or another contender wins the retry race.
    pub fn acquire_with_pid(&self, serial: &str, owner_pid: u32) -> Result<Lease, LeaseError> {
        let path = self.lock_path(serial)?;
        validate_owner_pid(owner_pid)?;
        let ttl_ms = validate_ttl(self.ttl)?;
        let now_system = (self.clock)();
        let now_ms = unix_ms(now_system);
        let expires_at_ms = compute_deadline(now_ms, ttl_ms)?;
        self.observe_clock(now_ms)?;

        fs::create_dir_all(&self.root)?;
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for attempt in 0..MAX_ACQUIRE_ATTEMPTS {
            let (attempt_sys, attempt_ms, attempt_expires) = if attempt == 0 {
                (now_system, now_ms, expires_at_ms)
            } else {
                let sys = (self.clock)();
                let ms = unix_ms(sys);
                self.observe_clock(ms)?;
                (sys, ms, compute_deadline(ms, ttl_ms)?)
            };

            if let Some(lease) =
                self.try_create_lock(&path, serial, owner_pid, attempt_ms, attempt_expires)?
            {
                return Ok(lease);
            }

            let Some(snapshot) = read_regular_snapshot(&path)? else {
                continue;
            };
            let parsed = parse_lock_payload(&snapshot.bytes, &path)
                .ok()
                .filter(|payload| payload.serial == serial);
            if !self.snapshot_is_stale(&snapshot, parsed.as_ref(), attempt_ms, attempt_sys) {
                return Err(LeaseError::Busy {
                    serial: serial.to_string(),
                    holder: parsed.map(|payload| Box::new(payload.into_info(path.clone()))),
                });
            }

            let _ = self.reclaim_stale_inner(serial, &path)?;
        }
        Err(LeaseError::Busy {
            serial: serial.to_string(),
            holder: self.inspect_raw(&path, serial).ok().flatten().map(Box::new),
        })
    }

    /// Inspect the current lock file for `serial` without reclaiming it.
    pub fn inspect(&self, serial: &str) -> Result<Option<LeaseInfo>, LeaseError> {
        let path = self.lock_path(serial)?;
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.inspect_raw(&path, serial)
    }

    /// Look up the live lease for `serial`, reclaiming it automatically if
    /// stale (expired TTL or dead owner PID).
    pub fn active_lease(&self, serial: &str) -> Result<Option<LeaseInfo>, LeaseError> {
        let path = self.lock_path(serial)?;
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = self.reclaim_stale_inner(serial, &path)?;
        self.inspect_raw(&path, serial)
    }

    /// Sorted list of serials with live leases, reclaiming any stale leases
    /// first.
    pub fn active_serials(&self) -> Result<Vec<String>, LeaseError> {
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut serials = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("lock") {
                continue;
            }
            let path_lock = path_mutex(&path);
            let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(snapshot) = read_regular_snapshot(&path)? else {
                continue;
            };
            let Ok(payload) = parse_lock_payload(&snapshot.bytes, &path) else {
                continue;
            };
            let _ = self.reclaim_stale_inner(&payload.serial, &path)?;
            if let Some(info) = self.inspect_raw(&path, &payload.serial)? {
                serials.push(info.serial);
            }
        }
        serials.sort();
        serials.dedup();
        Ok(serials)
    }

    /// Explicitly reclaim all stale locks under `root` and return how many were
    /// removed.
    pub fn reclaim_all_expired(&self) -> Result<usize, LeaseError> {
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        if !self.root.exists() {
            return Ok(0);
        }
        let mut count = 0usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("lock") {
                continue;
            }
            let path_lock = path_mutex(&path);
            let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(snapshot) = read_regular_snapshot(&path)? else {
                continue;
            };
            let Ok(payload) = parse_lock_payload(&snapshot.bytes, &path) else {
                continue;
            };
            if self.reclaim_stale_inner(&payload.serial, &path)?.is_some() {
                count += 1;
            }
        }
        Ok(count)
    }

    fn inspect_raw(&self, path: &Path, serial: &str) -> Result<Option<LeaseInfo>, LeaseError> {
        let Some(snapshot) = read_regular_snapshot(path)? else {
            return Ok(None);
        };
        let payload = parse_lock_payload(&snapshot.bytes, path)?;
        if payload.serial != serial {
            return Err(LeaseError::Corrupt {
                path: path.to_path_buf(),
                reason: "lock serial mismatch".to_string(),
            });
        }
        Ok(Some(payload.into_info(path.to_path_buf())))
    }

    /// Reclaim a stale lock if present. Returns metadata of the removed stale
    /// lease, or `None` when no lock exists or it is still valid.
    ///
    /// The stale decision is always re-checked under an exclusive reclamation
    /// guard against the exact snapshot read before the guard was taken; if the
    /// file changed in between, reclamation aborts and re-evaluates.
    pub fn reclaim_stale(&self, serial: &str) -> Result<Option<LeaseInfo>, LeaseError> {
        let path = self.lock_path(serial)?;
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reclaim_stale_inner(serial, &path)
    }

    fn reclaim_stale_inner(
        &self,
        serial: &str,
        path: &Path,
    ) -> Result<Option<LeaseInfo>, LeaseError> {
        for _ in 0..MAX_RECLAIM_ATTEMPTS {
            let now_system = (self.clock)();
            let now_ms = unix_ms(now_system);
            let Some(snapshot) = read_regular_snapshot(path)? else {
                return Ok(None);
            };
            let parsed = parse_lock_payload(&snapshot.bytes, path)
                .ok()
                .filter(|payload| payload.serial == serial);
            if !self.snapshot_is_stale(&snapshot, parsed.as_ref(), now_ms, now_system) {
                return Ok(None);
            }

            let guard = self.acquire_guard(serial, path)?;
            let current = match read_regular_snapshot(path)? {
                Some(current) => current,
                None => return Ok(None),
            };
            if current != snapshot {
                // Compare-and-swap mismatch: another owner/reclaimer changed
                // the lock between our snapshot and acquiring the guard.
                drop(guard);
                continue;
            }
            let current_parsed = parse_lock_payload(&current.bytes, path)
                .ok()
                .filter(|payload| payload.serial == serial);
            if !self.snapshot_is_stale(&current, current_parsed.as_ref(), now_ms, now_system) {
                return Ok(None);
            }

            match fs::remove_file(path) {
                Ok(()) => {
                    let info = match current_parsed {
                        Some(payload) => payload.into_info(path.to_path_buf()),
                        None => LeaseInfo {
                            serial: serial.to_string(),
                            pid: 0,
                            token: String::new(),
                            acquired_at_ms: 0,
                            expires_at_ms: 0,
                            path: path.to_path_buf(),
                        },
                    };
                    drop(guard);
                    return Ok(Some(info));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                #[cfg(windows)]
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return Ok(None),
                Err(err) => return Err(err.into()),
            }
        }
        Ok(None)
    }

    /// Renew a held lease if its token is still current and not expired.
    ///
    /// The lock file is replaced atomically under the reclamation guard; an old
    /// lease handle with the same token remains usable for release, while a
    /// handle whose lease was reclaimed returns [`LeaseError::LeaseLost`] and
    /// an expired lease is removed and returns [`LeaseError::LeaseExpired`].
    pub fn renew(&self, lease: &Lease) -> Result<Lease, LeaseError> {
        let path = self.lock_path(&lease.serial)?;
        let ttl_ms = validate_ttl(self.ttl)?;
        let now_ms = self.now_ms();
        let expires_at_ms = compute_deadline(now_ms, ttl_ms)?;
        self.observe_clock(now_ms)?;
        if path != lease.path {
            return Err(LeaseError::LeaseLost {
                serial: lease.serial.clone(),
            });
        }
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = self.acquire_guard(&lease.serial, &path)?;
        let Some(snapshot) = read_regular_snapshot(&path)? else {
            return Err(LeaseError::LeaseLost {
                serial: lease.serial.clone(),
            });
        };
        let payload =
            parse_lock_payload(&snapshot.bytes, &path).map_err(|_| LeaseError::LeaseLost {
                serial: lease.serial.clone(),
            })?;
        if payload.serial != lease.serial
            || payload.pid != lease.pid
            || payload.token != lease.token
        {
            return Err(LeaseError::LeaseLost {
                serial: lease.serial.clone(),
            });
        }
        if payload.is_expired_at(now_ms) {
            let _ = fs::remove_file(&path);
            return Err(LeaseError::LeaseExpired {
                serial: payload.serial,
                pid: payload.pid,
                expired_at_ms: payload.expires_at_ms,
            });
        }

        self.write_renewed_lock(&path, &payload, expires_at_ms)
    }

    /// Renew a live lease held by `owner_pid`, extending its deadline to
    /// `now_ms + ttl` while preserving `acquired_at_ms` and `token`.
    pub fn renew_for_pid(&self, serial: &str, owner_pid: u32) -> Result<Lease, LeaseError> {
        let path = self.lock_path(serial)?;
        validate_owner_pid(owner_pid)?;
        let ttl_ms = validate_ttl(self.ttl)?;
        let now_ms = self.now_ms();
        let expires_at_ms = compute_deadline(now_ms, ttl_ms)?;
        self.observe_clock(now_ms)?;

        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = self.acquire_guard(serial, &path)?;
        let Some(snapshot) = read_regular_snapshot(&path)? else {
            return Err(LeaseError::NotHeld {
                serial: serial.to_string(),
            });
        };
        let payload = parse_lock_payload(&snapshot.bytes, &path)?;
        if payload.serial != serial {
            return Err(LeaseError::Corrupt {
                path,
                reason: "lock serial mismatch".to_string(),
            });
        }
        if payload.is_expired_at(now_ms) {
            let _ = fs::remove_file(&path);
            return Err(LeaseError::LeaseExpired {
                serial: payload.serial,
                pid: payload.pid,
                expired_at_ms: payload.expires_at_ms,
            });
        }
        if payload.pid != owner_pid {
            return Err(LeaseError::Unauthorized {
                serial: serial.to_string(),
                owner_pid,
                current_owner_pid: payload.pid,
            });
        }

        self.write_renewed_lock(&path, &payload, expires_at_ms)
    }

    fn write_renewed_lock(
        &self,
        path: &Path,
        payload: &LockPayload,
        expires_at_ms: u64,
    ) -> Result<Lease, LeaseError> {
        let encoded = encode_lock_payload(
            &payload.serial,
            payload.pid,
            &payload.token,
            payload.acquired_at_ms,
            expires_at_ms,
        );
        let temp_path = sibling_path(path, &format!(".tmp.{}", unique_suffix()));
        let write_result = (|| -> Result<(), LeaseError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            file.write_all(encoded.as_bytes())?;
            drop(file);
            fs::rename(&temp_path, path)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }

        Ok(Lease {
            serial: payload.serial.clone(),
            pid: payload.pid,
            token: payload.token.clone(),
            acquired_at_ms: payload.acquired_at_ms,
            expires_at_ms,
            path: path.to_path_buf(),
            manager: self.clone(),
        })
    }

    /// Release a lease only when the on-disk lock still carries the same
    /// serial/PID/token. Returns `false` without deleting anything if the lock
    /// is absent or belongs to a newer owner. If the token matches but the
    /// lease already expired, removes the expired lock and returns
    /// [`LeaseError::LeaseExpired`].
    pub fn release(&self, lease: &Lease) -> Result<bool, LeaseError> {
        let path = self.lock_path(&lease.serial)?;
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;
        if path != lease.path {
            return Err(LeaseError::LeaseLost {
                serial: lease.serial.clone(),
            });
        }
        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if read_regular_snapshot(&path)?.is_none() {
            return Ok(false);
        }
        let _guard = self.acquire_guard(&lease.serial, &path)?;
        let Some(snapshot) = read_regular_snapshot(&path)? else {
            return Ok(false);
        };
        let Ok(payload) = parse_lock_payload(&snapshot.bytes, &path) else {
            // Fail closed: never delete a corrupt lock we cannot prove we own.
            return Ok(false);
        };
        if payload.serial != lease.serial
            || payload.pid != lease.pid
            || payload.token != lease.token
        {
            return Ok(false);
        }
        if payload.is_expired_at(now_ms) {
            let _ = fs::remove_file(&path);
            return Err(LeaseError::LeaseExpired {
                serial: payload.serial,
                pid: payload.pid,
                expired_at_ms: payload.expires_at_ms,
            });
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Release a live lease held by `owner_pid`. Only the current owner PID
    /// may release it; expired leases are removed and reported as
    /// [`LeaseError::LeaseExpired`].
    pub fn release_for_pid(&self, serial: &str, owner_pid: u32) -> Result<(), LeaseError> {
        let path = self.lock_path(serial)?;
        validate_owner_pid(owner_pid)?;
        let now_ms = self.now_ms();
        self.observe_clock(now_ms)?;

        let path_lock = path_mutex(&path);
        let _path_guard = path_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = self.acquire_guard(serial, &path)?;
        let Some(snapshot) = read_regular_snapshot(&path)? else {
            return Err(LeaseError::NotHeld {
                serial: serial.to_string(),
            });
        };
        let payload = parse_lock_payload(&snapshot.bytes, &path)?;
        if payload.serial != serial {
            return Err(LeaseError::Corrupt {
                path,
                reason: "lock serial mismatch".to_string(),
            });
        }
        if payload.is_expired_at(now_ms) {
            let _ = fs::remove_file(&path);
            return Err(LeaseError::LeaseExpired {
                serial: payload.serial,
                pid: payload.pid,
                expired_at_ms: payload.expires_at_ms,
            });
        }
        if payload.pid != owner_pid {
            return Err(LeaseError::Unauthorized {
                serial: serial.to_string(),
                owner_pid,
                current_owner_pid: payload.pid,
            });
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Err(LeaseError::NotHeld {
                serial: serial.to_string(),
            }),
            Err(err) => Err(err.into()),
        }
    }

    fn observe_clock(&self, now_ms: u64) -> Result<(), LeaseError> {
        let mut guard = self
            .last_now_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(last_ms) = *guard {
            if now_ms < last_ms {
                return Err(LeaseError::ClockRegression { last_ms, now_ms });
            }
        }
        *guard = Some(now_ms);
        Ok(())
    }

    fn snapshot_is_stale(
        &self,
        snapshot: &FileSnapshot,
        parsed: Option<&LockPayload>,
        now_ms: u64,
        now_system: SystemTime,
    ) -> bool {
        match parsed {
            Some(payload) => payload.expires_at_ms <= now_ms || !(self.pid_alive)(payload.pid),
            None => {
                // Unparseable metadata (e.g. an owner crashed mid-write or a
                // foreign file occupies the lock path). Fail closed until the
                // file is at least TTL-old before reclaiming.
                let age = snapshot
                    .modified
                    .and_then(|modified| now_system.duration_since(modified).ok())
                    .unwrap_or_default();
                age >= self.ttl
            }
        }
    }

    fn try_create_lock(
        &self,
        path: &Path,
        serial: &str,
        pid: u32,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Option<Lease>, LeaseError> {
        let token = generate_token(serial, now_ms);
        let encoded = encode_lock_payload(serial, pid, &token, now_ms, expires_at_ms);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
            #[cfg(windows)]
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                std::thread::yield_now();
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        if let Err(err) = file.write_all(encoded.as_bytes()) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err.into());
        }
        drop(file);
        Ok(Some(Lease {
            serial: serial.to_string(),
            pid,
            token,
            acquired_at_ms: now_ms,
            expires_at_ms,
            path: path.to_path_buf(),
            manager: self.clone(),
        }))
    }

    fn acquire_guard(&self, serial: &str, lock_path: &Path) -> Result<GuardFile, LeaseError> {
        let guard_path = sibling_path(lock_path, ".guard");
        let wait_start = Instant::now();
        loop {
            let now_system = (self.clock)();
            let now_ms = unix_ms(now_system);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            match options.open(&guard_path) {
                Ok(mut file) => {
                    let token = generate_token(&format!("guard:{serial}"), now_ms);
                    let encoded = encode_guard_payload(std::process::id(), &token, now_ms);
                    if let Err(err) = file.write_all(encoded.as_bytes()) {
                        drop(file);
                        let _ = fs::remove_file(&guard_path);
                        return Err(err.into());
                    }
                    drop(file);
                    return Ok(GuardFile {
                        path: guard_path,
                        token,
                    });
                }
                Err(err) if is_guard_contention(&err) => {
                    let meta = match fs::symlink_metadata(&guard_path) {
                        Ok(meta) => meta,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        #[cfg(windows)]
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            std::thread::yield_now();
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    };
                    if meta.file_type().is_symlink() {
                        return Err(LeaseError::SymlinkRejected { path: guard_path });
                    }
                    if !meta.file_type().is_file() {
                        return Err(LeaseError::NotRegularFile { path: guard_path });
                    }
                    let bytes = match fs::read(&guard_path) {
                        Ok(bytes) => bytes,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        #[cfg(windows)]
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            std::thread::yield_now();
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    };
                    let guard_ttl_ms = duration_ms(self.guard_ttl);
                    let stale = match parse_guard_payload(&bytes) {
                        Ok(payload) => {
                            let age_ms = now_ms.saturating_sub(payload.created_at_ms);
                            !(self.pid_alive)(payload.pid) || age_ms >= guard_ttl_ms
                        }
                        Err(_) => {
                            let age = meta
                                .modified()
                                .ok()
                                .and_then(|modified| now_system.duration_since(modified).ok())
                                .unwrap_or_default();
                            age >= self.guard_ttl
                        }
                    };
                    if stale {
                        let quarantine =
                            sibling_path(&guard_path, &format!(".stale.{}", unique_suffix()));
                        match fs::rename(&guard_path, &quarantine) {
                            Ok(()) => {
                                let moved = fs::read(&quarantine).unwrap_or_default();
                                if moved == bytes {
                                    let _ = fs::remove_file(&quarantine);
                                    continue;
                                }
                                // We raced a fresh guard into quarantine: try
                                // to restore it without overwriting a newer
                                // guard. If the path was reoccupied, leave the
                                // quarantined guard in place rather than risk
                                // dropping a live owner's guard.
                                if fs::hard_link(&quarantine, &guard_path).is_ok() {
                                    let _ = fs::remove_file(&quarantine);
                                }
                                continue;
                            }
                            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                            Err(err) => return Err(err.into()),
                        }
                    }
                    if wait_start.elapsed() >= self.guard_wait_timeout {
                        return Err(LeaseError::GuardTimeout {
                            serial: serial.to_string(),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
}

struct GuardFile {
    path: PathBuf,
    token: String,
}

impl Drop for GuardFile {
    fn drop(&mut self) {
        // The guard content token is embedded in the file; only remove if it
        // still matches ours (a stuck guard may have been reclaimed after TTL).
        let path = &self.path;
        if let Ok(bytes) = fs::read(path) {
            if let Ok(payload) = parse_guard_payload(&bytes) {
                if payload.token == self.token {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

#[cfg(windows)]
fn is_guard_contention(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
    )
}

#[cfg(not(windows))]
fn is_guard_contention(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists
}

/// Process-wide per-lock-path mutex so in-process threads never hold
/// overlapping open file handles across deletes, renames, or `create_new`.
fn path_mutex(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let table = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = table.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    if map.len() > 64 {
        map.retain(|_, weak| weak.strong_count() > 0);
    }
    let lock = Arc::new(Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
}

fn encode_serial(serial: &str) -> Result<String, LeaseError> {
    if serial.is_empty() {
        return Err(LeaseError::InvalidSerial(
            "serial must not be empty".to_string(),
        ));
    }
    if serial.len() > MAX_SERIAL_LEN {
        return Err(LeaseError::InvalidSerial(format!(
            "serial exceeds {MAX_SERIAL_LEN} bytes"
        )));
    }
    if serial == "." || serial == ".." {
        return Err(LeaseError::InvalidSerial(
            "serial must not be a dot path component".to_string(),
        ));
    }
    if serial.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(LeaseError::InvalidSerial(
            "serial must not contain whitespace or control characters".to_string(),
        ));
    }
    let safe = serial
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'));
    if safe {
        return Ok(serial.to_string());
    }
    let mut encoded = String::with_capacity(1 + serial.len() * 2);
    encoded.push('~');
    for byte in serial.bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    Ok(encoded)
}

fn validate_owner_pid(pid: u32) -> Result<(), LeaseError> {
    if pid == 0 {
        return Err(LeaseError::InvalidOwnerPid);
    }
    Ok(())
}

fn validate_ttl(ttl: Duration) -> Result<u64, LeaseError> {
    let ms = duration_ms(ttl);
    if ms == 0 {
        return Err(LeaseError::InvalidLeaseDuration);
    }
    Ok(ms)
}

fn compute_deadline(now_ms: u64, ttl_ms: u64) -> Result<u64, LeaseError> {
    now_ms.checked_add(ttl_ms).ok_or(LeaseError::LeaseOverflow)
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn generate_token(serial: &str, now_ms: u64) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = DefaultHasher::new();
    std::process::id().hash(&mut hasher);
    now_ms.hash(&mut hasher);
    seq.hash(&mut hasher);
    nanos.hash(&mut hasher);
    serial.hash(&mut hasher);
    format!("{:016x}{:016x}", hasher.finish(), seq)
}

fn encode_lock_payload(
    serial: &str,
    pid: u32,
    token: &str,
    acquired_at_ms: u64,
    expires_at_ms: u64,
) -> String {
    let mut out = String::from("{\"version\":1,\"serial\":");
    json::push_quoted(&mut out, serial);
    out.push_str(&format!(",\"pid\":{pid},\"token\":"));
    json::push_quoted(&mut out, token);
    out.push_str(&format!(
        ",\"acquired_at_ms\":{acquired_at_ms},\"expires_at_ms\":{expires_at_ms}}}\n"
    ));
    out
}

#[derive(Clone, PartialEq, Eq)]
struct LockPayload {
    serial: String,
    pid: u32,
    token: String,
    acquired_at_ms: u64,
    expires_at_ms: u64,
}

impl fmt::Debug for LockPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockPayload")
            .field("serial", &self.serial)
            .field("pid", &self.pid)
            .field("token", &"[REDACTED]")
            .field("acquired_at_ms", &self.acquired_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl LockPayload {
    fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    fn into_info(self, path: PathBuf) -> LeaseInfo {
        LeaseInfo {
            serial: self.serial,
            pid: self.pid,
            token: self.token,
            acquired_at_ms: self.acquired_at_ms,
            expires_at_ms: self.expires_at_ms,
            path,
        }
    }
}

fn parse_lock_payload(bytes: &[u8], path: &Path) -> Result<LockPayload, LeaseError> {
    let corrupt = |reason: String| LeaseError::Corrupt {
        path: path.to_path_buf(),
        reason,
    };
    let text =
        std::str::from_utf8(bytes).map_err(|err| corrupt(format!("invalid UTF-8: {err}")))?;
    let entries = json::parse_flat_object(text.trim()).map_err(corrupt)?;
    let mut version = None;
    let mut serial = None;
    let mut pid = None;
    let mut token = None;
    let mut acquired_at_ms = None;
    let mut expires_at_ms = None;
    for (key, value) in entries {
        match (key.as_str(), value) {
            ("version", Scalar::U64(value)) => version = Some(value),
            ("serial", Scalar::Str(value)) => serial = Some(value),
            ("pid", Scalar::U64(value)) => {
                let value = u32::try_from(value)
                    .map_err(|_| corrupt(format!("pid {value} out of range")))?;
                pid = Some(value);
            }
            ("token", Scalar::Str(value)) => token = Some(value),
            ("acquired_at_ms", Scalar::U64(value)) => acquired_at_ms = Some(value),
            ("expires_at_ms", Scalar::U64(value)) => expires_at_ms = Some(value),
            (key, _) => return Err(corrupt(format!("unexpected field or type: {key:?}"))),
        }
    }
    if version.is_some_and(|version| version != 1) {
        return Err(corrupt(format!("unsupported lock version {version:?}")));
    }
    Ok(LockPayload {
        serial: serial.ok_or_else(|| corrupt("missing serial".to_string()))?,
        pid: pid.ok_or_else(|| corrupt("missing pid".to_string()))?,
        token: token.ok_or_else(|| corrupt("missing token".to_string()))?,
        acquired_at_ms: acquired_at_ms
            .ok_or_else(|| corrupt("missing acquired_at_ms".to_string()))?,
        expires_at_ms: expires_at_ms.ok_or_else(|| corrupt("missing expires_at_ms".to_string()))?,
    })
}

fn encode_guard_payload(pid: u32, token: &str, created_at_ms: u64) -> String {
    let mut out = String::from("{\"pid\":");
    out.push_str(&format!("{pid},\"token\":"));
    json::push_quoted(&mut out, token);
    out.push_str(&format!(",\"created_at_ms\":{created_at_ms}}}\n"));
    out
}

struct GuardPayload {
    pid: u32,
    token: String,
    created_at_ms: u64,
}

fn parse_guard_payload(bytes: &[u8]) -> Result<GuardPayload, LeaseError> {
    let invalid = |reason: &str| LeaseError::Corrupt {
        path: PathBuf::new(),
        reason: reason.to_string(),
    };
    let text =
        std::str::from_utf8(bytes).map_err(|err| invalid(&format!("invalid UTF-8: {err}")))?;
    let entries = json::parse_flat_object(text.trim()).map_err(|err| invalid(&err))?;
    let mut pid = None;
    let mut token = None;
    let mut created_at_ms = None;
    for (key, value) in entries {
        match (key.as_str(), value) {
            ("pid", Scalar::U64(value)) => {
                let value = u32::try_from(value).map_err(|_| invalid("guard pid out of range"))?;
                pid = Some(value);
            }
            ("token", Scalar::Str(value)) => token = Some(value),
            ("created_at_ms", Scalar::U64(value)) => created_at_ms = Some(value),
            (key, _) => return Err(invalid(&format!("unexpected guard field {key:?}"))),
        }
    }
    Ok(GuardPayload {
        pid: pid.ok_or_else(|| invalid("missing guard pid"))?,
        token: token.ok_or_else(|| invalid("missing guard token"))?,
        created_at_ms: created_at_ms.ok_or_else(|| invalid("missing guard created_at_ms"))?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileSnapshot {
    bytes: Vec<u8>,
    len: u64,
    modified: Option<SystemTime>,
}

fn read_regular_snapshot(path: &Path) -> Result<Option<FileSnapshot>, LeaseError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(LeaseError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(LeaseError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(windows)]
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let after = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if after.file_type().is_symlink() {
        return Err(LeaseError::SymlinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !after.file_type().is_file() {
        return Err(LeaseError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(FileSnapshot {
        len: meta.len(),
        modified: meta.modified().ok(),
        bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::thread;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("adb-mux-lease-test-{tag}-{}", unique_suffix()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn fake_clock(
        start_ms: u64,
    ) -> (
        Arc<AtomicU64>,
        impl Fn() -> SystemTime + Send + Sync + 'static,
    ) {
        let clock = Arc::new(AtomicU64::new(start_ms));
        let clock_handle = Arc::clone(&clock);
        let now = move || UNIX_EPOCH + Duration::from_millis(clock_handle.load(Ordering::SeqCst));
        (clock, now)
    }

    #[test]
    fn acquire_release_and_busy() {
        let dir = TempDir::new("cycle");
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5));
        let lease = manager.acquire("S21").unwrap();
        assert_eq!(lease.serial, "S21");
        assert_eq!(lease.pid, std::process::id());
        assert!(lease.path.exists());
        assert_eq!(lease.info(), manager.inspect("S21").unwrap().unwrap());
        assert!(!lease.is_expired());

        match manager.acquire("S21").unwrap_err() {
            LeaseError::Busy { serial, holder } => {
                assert_eq!(serial, "S21");
                assert_eq!(holder.unwrap().token, lease.token);
            }
            other => panic!("expected Busy, got {other:?}"),
        }
        assert!(lease.release().unwrap());
        assert!(!lease.release().unwrap());
        assert!(manager.inspect("S21").unwrap().is_none());
        let lease2 = manager.acquire("S21").unwrap();
        assert_ne!(lease2.token, lease.token);
        assert!(lease2.release().unwrap());
    }

    #[test]
    fn diagnostics_never_expose_lease_tokens() {
        let dir = TempDir::new("diag");
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5));
        let lease = manager.acquire("S21").unwrap();
        let token = lease.token.clone();

        let lease_dbg = format!("{lease:?}");
        assert!(!lease_dbg.contains(&token));
        assert!(lease_dbg.contains("[REDACTED]"));

        let info_dbg = format!("{:?}", lease.info());
        assert!(!info_dbg.contains(&token));
        assert!(info_dbg.contains("[REDACTED]"));

        let err = manager.acquire("S21").unwrap_err();
        let err_dbg = format!("{err:?}");
        let err_disp = format!("{err}");
        assert!(!err_dbg.contains(&token));
        assert!(!err_disp.contains(&token));

        assert!(lease.release().unwrap());
    }

    #[test]
    fn ttl_expiry_reclaims_and_old_lease_is_fenced() {
        let dir = TempDir::new("ttl");
        let (clock, now) = fake_clock(1_700_000_000_000);
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_millis(100)).with_clock(now);
        let old = manager.acquire("S8").unwrap();

        clock.fetch_add(99, Ordering::SeqCst);
        assert!(matches!(
            manager.acquire("S8"),
            Err(LeaseError::Busy { .. })
        ));
        clock.fetch_add(2, Ordering::SeqCst);
        assert!(old.is_expired());
        assert_eq!(old.remaining(), Duration::ZERO);

        let new = manager.acquire("S8").unwrap();
        assert_ne!(old.token, new.token);
        // A stale owner's release must not delete the new owner's lock.
        assert!(!old.release().unwrap());
        assert_eq!(manager.inspect("S8").unwrap().unwrap().token, new.token);
        assert!(new.release().unwrap());
    }

    #[test]
    fn dead_pid_is_reclaimed_even_before_ttl() {
        let dir = TempDir::new("deadpid");
        let (clock, now) = fake_clock(1_700_000_000_000);
        let dead_pid = 999_999u32;
        let now_ms = clock.load(Ordering::SeqCst);
        let payload = encode_lock_payload("G7", dead_pid, "dead-token", now_ms, now_ms + 60_000);
        fs::write(dir.path.join("G7.lock"), payload).unwrap();

        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(60))
            .with_clock(now)
            .with_pid_probe(move |pid| pid != dead_pid);
        let reclaimed = manager.reclaim_stale("G7").unwrap().unwrap();
        assert_eq!(reclaimed.pid, dead_pid);
        assert_eq!(reclaimed.token, "dead-token");
        assert!(manager.inspect("G7").unwrap().is_none());
        let lease = manager.acquire("G7").unwrap();
        assert_eq!(lease.pid, std::process::id());
        assert!(lease.release().unwrap());
    }

    #[test]
    fn alive_pid_blocks_reclaim_before_ttl() {
        let dir = TempDir::new("alive");
        let (clock, now) = fake_clock(1_700_000_000_000);
        let now_ms = clock.load(Ordering::SeqCst);
        let payload = encode_lock_payload("S21", 4242, "live-token", now_ms, now_ms + 60_000);
        fs::write(dir.path.join("S21.lock"), payload).unwrap();
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(60))
            .with_clock(now)
            .with_pid_probe(|pid| pid == 4242);
        assert!(manager.reclaim_stale("S21").unwrap().is_none());
        assert!(matches!(
            manager.acquire("S21"),
            Err(LeaseError::Busy { .. })
        ));
        let manager_dead = manager.with_pid_probe(|_| false);
        assert!(manager_dead.reclaim_stale("S21").unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_lock_is_rejected_and_target_untouched() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("symlink");
        let target = dir.path.join("target.txt");
        fs::write(&target, "preserve me").unwrap();
        symlink(&target, dir.path.join("S21.lock")).unwrap();
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5));
        assert!(matches!(
            manager.acquire("S21"),
            Err(LeaseError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            manager.inspect("S21"),
            Err(LeaseError::SymlinkRejected { .. })
        ));
        assert_eq!(fs::read_to_string(&target).unwrap(), "preserve me");
    }

    #[test]
    fn serial_encoding_stays_inside_root() {
        let dir = TempDir::new("serial");
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5));
        assert!(matches!(
            manager.lock_path(""),
            Err(LeaseError::InvalidSerial(_))
        ));
        assert!(matches!(
            manager.lock_path(".."),
            Err(LeaseError::InvalidSerial(_))
        ));
        assert!(matches!(
            manager.lock_path(&"x".repeat(MAX_SERIAL_LEN + 1)),
            Err(LeaseError::InvalidSerial(_))
        ));

        let weird = manager.lock_path("../../etc/passwd").unwrap();
        assert_eq!(weird.parent(), Some(dir.path.as_path()));
        assert!(matches!(
            manager.lock_path("a/b").unwrap().file_name().unwrap().to_string_lossy().as_ref(),
            s if s.starts_with('~')
        ));

        let one = manager.acquire("a/b").unwrap();
        let two = manager.acquire("a?b").unwrap();
        assert_ne!(one.path, two.path);
        assert!(one.release().unwrap());
        assert!(two.release().unwrap());
        assert!(manager.acquire("S21+").unwrap().release().unwrap());
    }

    #[test]
    fn renew_extends_expiry_and_detects_lost_lease() {
        let dir = TempDir::new("renew");
        let (clock, now) = fake_clock(1_700_000_000_000);
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_millis(100)).with_clock(now);
        let lease = manager.acquire("S21").unwrap();
        let original_expires = lease.expires_at_ms;
        clock.fetch_add(90, Ordering::SeqCst);
        let renewed = manager.renew(&lease).unwrap();
        assert_eq!(renewed.token, lease.token);
        assert_eq!(renewed.acquired_at_ms, lease.acquired_at_ms);
        assert_eq!(renewed.expires_at_ms, original_expires + 90);

        clock.fetch_add(80, Ordering::SeqCst);
        assert!(matches!(
            manager.acquire("S21"),
            Err(LeaseError::Busy { .. })
        ));
        clock.fetch_add(30, Ordering::SeqCst);
        let stolen = manager.acquire("S21").unwrap();
        assert!(matches!(
            manager.renew(&lease),
            Err(LeaseError::LeaseLost { .. })
        ));
        assert!(!lease.release().unwrap());
        assert_eq!(manager.inspect("S21").unwrap().unwrap().token, stolen.token);
        assert!(stolen.release().unwrap());
    }

    #[test]
    fn release_with_mismatched_token_does_not_delete_lock() {
        let dir = TempDir::new("mismatch");
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5));
        let lease = manager.acquire("S21").unwrap();
        let mut rogue = lease.clone();
        rogue.token = "rogue".to_string();
        assert!(!manager.release(&rogue).unwrap());
        assert_eq!(manager.inspect("S21").unwrap().unwrap().token, lease.token);
        let mut wrong_path = lease.clone();
        wrong_path.path = dir.path.join("other.lock");
        assert!(matches!(
            manager.release(&wrong_path),
            Err(LeaseError::LeaseLost { .. })
        ));
        assert!(lease.release().unwrap());
    }

    #[test]
    fn corrupt_lock_is_busy_while_fresh_and_reclaimed_after_ttl() {
        let dir = TempDir::new("corrupt");
        let base = SystemTime::now();
        let offset_ms = Arc::new(AtomicU64::new(0));
        let handle = Arc::clone(&offset_ms);
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_millis(100))
            .with_clock(move || base + Duration::from_millis(handle.load(Ordering::SeqCst)));
        fs::write(dir.path.join("S21.lock"), b"not-json").unwrap();
        match manager.acquire("S21").unwrap_err() {
            LeaseError::Busy { holder, .. } => assert!(holder.is_none()),
            other => panic!("expected Busy, got {other:?}"),
        }
        offset_ms.store(10_000, Ordering::SeqCst);
        let lease = manager.acquire("S21").unwrap();
        assert_eq!(lease.serial, "S21");
        assert!(lease.release().unwrap());
    }

    #[test]
    fn stale_guard_is_reclaimed() {
        let dir = TempDir::new("stale_guard");
        let (clock, now) = fake_clock(1_700_000_000_000);
        let now_ms = clock.load(Ordering::SeqCst);
        // Stale lock (expired) plus stale guard owned by a dead pid.
        let stale_lock = encode_lock_payload("S21", 123, "old", now_ms, now_ms.saturating_sub(1));
        fs::write(dir.path.join("S21.lock"), stale_lock).unwrap();
        let stale_guard = encode_guard_payload(999_999, "deadguard", now_ms);
        fs::write(dir.path.join("S21.lock.guard"), stale_guard).unwrap();
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(5))
            .with_clock(now)
            .with_pid_probe(|pid| pid != 999_999);
        let lease = manager.acquire("S21").unwrap();
        assert!(lease.release().unwrap());
    }

    #[test]
    fn concurrent_acquire_respects_exclusivity() {
        let dir = TempDir::new("concurrent");
        let (_clock, now) = fake_clock(1_700_000_000_000);
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(30)).with_clock(now);
        // Seed an expired lock so all contenders race through stale reclaim.
        let seed = encode_lock_payload("S21", 123, "seed", 1, 2);
        fs::write(dir.path.join("S21.lock"), seed).unwrap();

        let active = Arc::new(AtomicU64::new(0));
        let completed = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let manager = manager.clone();
            let active = Arc::clone(&active);
            let completed = Arc::clone(&completed);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..3 {
                    let lease = loop {
                        match manager.acquire("S21") {
                            Ok(lease) => break lease,
                            Err(LeaseError::Busy { .. }) => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(other) => panic!("unexpected acquire error: {other:?}"),
                        }
                    };
                    let previous = active.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(previous, 0, "two holders observed simultaneously");
                    assert_eq!(manager.inspect("S21").unwrap().unwrap().token, lease.token);
                    thread::sleep(Duration::from_millis(1));
                    active.fetch_sub(1, Ordering::SeqCst);
                    assert!(lease.release().unwrap());
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(completed.load(Ordering::SeqCst), 18);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(manager.inspect("S21").unwrap().is_none());
    }

    #[test]
    fn dead_pid_probe_marks_lock_stale_despite_long_ttl() {
        let dir = TempDir::new("probe_flag");
        let alive = Arc::new(AtomicBool::new(true));
        let manager = AdbLeaseManager::new(&dir.path, Duration::from_secs(600))
            .with_pid_probe(move |_pid| alive.load(Ordering::SeqCst));
        let first = manager.acquire("S21").unwrap();
        let second = manager.clone().with_pid_probe(|_| true);
        assert!(matches!(
            second.acquire("S21"),
            Err(LeaseError::Busy { .. })
        ));
        assert!(first.release().unwrap());
        let held = manager.acquire("S21").unwrap();
        let dead = manager.with_pid_probe(|_| false);
        assert!(dead.reclaim_stale("S21").unwrap().is_some());
        let reclaimed = dead.acquire("S21").unwrap();
        assert_ne!(reclaimed.token, held.token);
        assert!(!held.release().unwrap());
        assert!(reclaimed.release().unwrap());
    }
}
