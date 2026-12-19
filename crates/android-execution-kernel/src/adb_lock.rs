//! Exclusive per-device ADB lease manager.
//!
//! Shared USB/LAN ADB devices (for example a Galaxy S21+ `R3CR409R71J` used by
//! two workers) must never have overlapping input sessions. Each device serial
//! is guarded by a single exclusive lease identified by `owner_pid` and a
//! monotonic-clock deadline `lease_until_ms`. Expired leases are reclaimed
//! automatically on the next observation; a non-owner release is rejected with
//! [`AdbLockError::UnauthorizedRelease`], and a live competing acquisition is
//! rejected with [`AdbLockError::DeviceBusy`].

use std::collections::BTreeMap;

/// An active exclusive lease for one ADB device serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbLease {
    pub serial: String,
    pub owner_pid: u32,
    pub acquired_at_ms: u64,
    pub lease_until_ms: u64,
}

impl AdbLease {
    /// True once the monotonic clock reaches the lease deadline.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.lease_until_ms
    }

    /// Remaining lease time in milliseconds, saturating at zero.
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.lease_until_ms.saturating_sub(now_ms)
    }
}

/// Fail-closed ADB lock errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbLockError {
    /// Serial is empty or contains whitespace/control characters.
    InvalidSerial,
    /// Owner PID `0` is not a valid owner identity.
    InvalidOwnerPid,
    /// Lease duration is zero or exceeds the monotonic clock range.
    InvalidLeaseDuration,
    /// `now_ms + lease_ms` overflows `u64`.
    LeaseOverflow,
    /// The monotonic clock moved backwards relative to a prior observation.
    ClockRegression { last_ms: u64, now_ms: u64 },
    /// Another live lease holds the device.
    DeviceBusy {
        serial: String,
        owner_pid: u32,
        lease_until_ms: u64,
    },
    /// A non-owner attempted to release a live lease.
    UnauthorizedRelease {
        serial: String,
        owner_pid: u32,
        current_owner_pid: u32,
    },
    /// No lease exists for this serial (never acquired, already released, or
    /// reclaimed after expiry).
    NotHeld { serial: String },
    /// The lease expired before the requested owner operation.
    LeaseExpired {
        serial: String,
        owner_pid: u32,
        expired_at_ms: u64,
    },
}

impl AdbLockError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidSerial => "INVALID_SERIAL",
            Self::InvalidOwnerPid => "INVALID_OWNER_PID",
            Self::InvalidLeaseDuration => "INVALID_LEASE_DURATION",
            Self::LeaseOverflow => "LEASE_OVERFLOW",
            Self::ClockRegression { .. } => "CLOCK_REGRESSION",
            Self::DeviceBusy { .. } => "DEVICE_BUSY",
            Self::UnauthorizedRelease { .. } => "UNAUTHORIZED_RELEASE",
            Self::NotHeld { .. } => "NOT_HELD",
            Self::LeaseExpired { .. } => "LEASE_EXPIRED",
        }
    }
}

/// Per-serial exclusive ADB lease manager driven by a caller-supplied
/// monotonic millisecond clock.
#[derive(Debug, Clone, Default)]
pub struct AdbLockManager {
    leases: BTreeMap<String, AdbLease>,
    last_now_ms: Option<u64>,
}

impl AdbLockManager {
    /// Create an empty manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Most recent monotonic timestamp observed by this manager.
    pub fn last_now_ms(&self) -> Option<u64> {
        self.last_now_ms
    }

    /// Number of lease records currently stored (may include expired records
    /// that have not yet been reclaimed by a clock-advancing call).
    pub fn stored_len(&self) -> usize {
        self.leases.len()
    }

    /// True when no lease records are stored.
    pub fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }

    /// Acquire an exclusive lease for `serial`.
    ///
    /// If a prior lease for the serial has reached `lease_until_ms <= now_ms`,
    /// it is reclaimed and the new lease is granted. Otherwise the call fails
    /// with [`AdbLockError::DeviceBusy`], even when the caller is the current
    /// owner.
    pub fn acquire(
        &mut self,
        serial: &str,
        owner_pid: u32,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<AdbLease, AdbLockError> {
        validate_serial(serial)?;
        validate_owner(owner_pid)?;
        let lease_until_ms = compute_deadline(now_ms, lease_ms)?;
        self.advance_clock(now_ms)?;
        self.purge_expired(now_ms);

        if let Some(existing) = self.leases.get(serial) {
            return Err(AdbLockError::DeviceBusy {
                serial: existing.serial.clone(),
                owner_pid: existing.owner_pid,
                lease_until_ms: existing.lease_until_ms,
            });
        }

        let lease = AdbLease {
            serial: serial.to_string(),
            owner_pid,
            acquired_at_ms: now_ms,
            lease_until_ms,
        };
        self.leases.insert(serial.to_string(), lease.clone());
        Ok(lease)
    }

    /// Release a live lease. Only the current owner may release it; expired
    /// leases are removed and reported as [`AdbLockError::LeaseExpired`].
    pub fn release(
        &mut self,
        serial: &str,
        owner_pid: u32,
        now_ms: u64,
    ) -> Result<(), AdbLockError> {
        validate_serial(serial)?;
        validate_owner(owner_pid)?;
        self.advance_clock(now_ms)?;

        let Some(existing) = self.leases.get(serial).cloned() else {
            return Err(AdbLockError::NotHeld {
                serial: serial.to_string(),
            });
        };

        if existing.is_expired(now_ms) {
            let expired_at_ms = existing.lease_until_ms;
            self.leases.remove(serial);
            return Err(AdbLockError::LeaseExpired {
                serial: serial.to_string(),
                owner_pid: existing.owner_pid,
                expired_at_ms,
            });
        }

        if existing.owner_pid != owner_pid {
            return Err(AdbLockError::UnauthorizedRelease {
                serial: serial.to_string(),
                owner_pid,
                current_owner_pid: existing.owner_pid,
            });
        }

        self.leases.remove(serial);
        Ok(())
    }

    /// Renew a live lease held by `owner_pid`, extending its deadline to
    /// `now_ms + lease_ms`. `acquired_at_ms` is preserved.
    pub fn renew(
        &mut self,
        serial: &str,
        owner_pid: u32,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<AdbLease, AdbLockError> {
        validate_serial(serial)?;
        validate_owner(owner_pid)?;
        let new_deadline = compute_deadline(now_ms, lease_ms)?;
        self.advance_clock(now_ms)?;

        let Some(existing) = self.leases.get(serial).cloned() else {
            return Err(AdbLockError::NotHeld {
                serial: serial.to_string(),
            });
        };
        if existing.is_expired(now_ms) {
            self.leases.remove(serial);
            return Err(AdbLockError::LeaseExpired {
                serial: serial.to_string(),
                owner_pid: existing.owner_pid,
                expired_at_ms: existing.lease_until_ms,
            });
        }
        if existing.owner_pid != owner_pid {
            return Err(AdbLockError::UnauthorizedRelease {
                serial: serial.to_string(),
                owner_pid,
                current_owner_pid: existing.owner_pid,
            });
        }

        let renewed = AdbLease {
            serial: existing.serial,
            owner_pid: existing.owner_pid,
            acquired_at_ms: existing.acquired_at_ms,
            lease_until_ms: new_deadline,
        };
        self.leases.insert(serial.to_string(), renewed.clone());
        Ok(renewed)
    }

    /// Look up the live lease for `serial`, reclaiming it automatically if the
    /// monotonic clock has reached its deadline.
    pub fn active_lease(
        &mut self,
        serial: &str,
        now_ms: u64,
    ) -> Result<Option<AdbLease>, AdbLockError> {
        validate_serial(serial)?;
        self.advance_clock(now_ms)?;
        self.purge_expired(now_ms);
        Ok(self.leases.get(serial).cloned())
    }

    /// Sorted list of serials with live leases at `now_ms`, reclaiming any
    /// expired leases first.
    pub fn active_serials(&mut self, now_ms: u64) -> Result<Vec<String>, AdbLockError> {
        self.advance_clock(now_ms)?;
        self.purge_expired(now_ms);
        Ok(self.leases.keys().cloned().collect())
    }

    /// Explicitly reclaim expired leases at `now_ms` and return how many were
    /// removed.
    pub fn reclaim_expired(&mut self, now_ms: u64) -> Result<usize, AdbLockError> {
        self.advance_clock(now_ms)?;
        Ok(self.purge_expired(now_ms))
    }

    fn advance_clock(&mut self, now_ms: u64) -> Result<(), AdbLockError> {
        if let Some(last_ms) = self.last_now_ms {
            if now_ms < last_ms {
                return Err(AdbLockError::ClockRegression { last_ms, now_ms });
            }
        }
        self.last_now_ms = Some(now_ms);
        Ok(())
    }

    fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| !lease.is_expired(now_ms));
        before - self.leases.len()
    }
}

fn validate_serial(serial: &str) -> Result<(), AdbLockError> {
    if serial.is_empty() || serial.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AdbLockError::InvalidSerial);
    }
    Ok(())
}

fn validate_owner(owner_pid: u32) -> Result<(), AdbLockError> {
    if owner_pid == 0 {
        return Err(AdbLockError::InvalidOwnerPid);
    }
    Ok(())
}

fn compute_deadline(now_ms: u64, lease_ms: u64) -> Result<u64, AdbLockError> {
    if lease_ms == 0 {
        return Err(AdbLockError::InvalidLeaseDuration);
    }
    now_ms
        .checked_add(lease_ms)
        .ok_or(AdbLockError::LeaseOverflow)
}
