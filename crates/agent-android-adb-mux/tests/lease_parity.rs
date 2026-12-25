use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_android_adb_mux::{AdbLeaseManager, LeaseError};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "adb-mux-lease-parity-{tag}-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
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
    let handle = Arc::clone(&clock);
    let now = move || UNIX_EPOCH + Duration::from_millis(handle.load(Ordering::SeqCst));
    (clock, now)
}

fn mgr_with_lease(
    tag: &str,
    serial: &str,
    pid: u32,
    start_ms: u64,
    ttl_ms: u64,
) -> (TempDir, Arc<AtomicU64>, AdbLeaseManager) {
    let dir = TempDir::new(tag);
    let (clock, now) = fake_clock(start_ms);
    let mgr = AdbLeaseManager::new(&dir.path, Duration::from_millis(ttl_ms))
        .with_clock(now)
        .with_pid_probe(|_| true);
    mgr.acquire_with_pid(serial, pid).unwrap();
    (dir, clock, mgr)
}

#[test]
fn parity_busy_rejects_same_and_other_pid() {
    let (_dir, _clock, mgr) = mgr_with_lease("busy", "R3CR409R71J", 101, 1_000, 1_000);
    assert!(matches!(
        mgr.acquire_with_pid("R3CR409R71J", 101),
        Err(LeaseError::Busy { .. })
    ));
    assert!(matches!(
        mgr.acquire_with_pid("R3CR409R71J", 202),
        Err(LeaseError::Busy { .. })
    ));
}

#[test]
fn parity_unauthorized_release_and_renew_rejected() {
    let (_dir, _clock, mgr) = mgr_with_lease("unauth", "R3CR409R71J", 101, 1_000, 1_000);
    match mgr.release_for_pid("R3CR409R71J", 202).unwrap_err() {
        LeaseError::Unauthorized {
            serial,
            owner_pid,
            current_owner_pid,
        } => {
            assert_eq!(serial, "R3CR409R71J");
            assert_eq!(owner_pid, 202);
            assert_eq!(current_owner_pid, 101);
        }
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    assert!(matches!(
        mgr.renew_for_pid("R3CR409R71J", 202),
        Err(LeaseError::Unauthorized { .. })
    ));
    // Original owner can still release.
    mgr.release_for_pid("R3CR409R71J", 101).unwrap();
    assert!(matches!(
        mgr.release_for_pid("R3CR409R71J", 101),
        Err(LeaseError::NotHeld { .. })
    ));
}

#[test]
fn parity_expiry_at_exact_boundary_and_one_ms_before() {
    let (_dir, clock, mgr) = mgr_with_lease("boundary", "R3CR409R71J", 101, 0, 1_000);
    clock.store(999, Ordering::SeqCst);
    let live = mgr.active_lease("R3CR409R71J").unwrap().unwrap();
    assert!(!live.is_expired_at(999));
    assert_eq!(live.remaining_ms(999), 1);

    clock.store(1_000, Ordering::SeqCst);
    assert!(live.is_expired_at(1_000));
    assert_eq!(live.remaining_ms(1_000), 0);
    assert_eq!(mgr.active_lease("R3CR409R71J").unwrap(), None);
}

#[test]
fn parity_expired_lease_reclaimed_by_acquire() {
    let (_dir, clock, mgr) = mgr_with_lease("reclaim", "R3CR409R71J", 101, 0, 1_000);
    clock.store(1_000, Ordering::SeqCst);
    let lease = mgr.acquire_with_pid("R3CR409R71J", 202).unwrap();
    assert_eq!(lease.pid, 202);
    assert_eq!(lease.acquired_at_ms, 1_000);
    assert_eq!(lease.expires_at_ms, 2_000);
}

#[test]
fn parity_release_and_renew_expired_lease_fail_and_cleanup() {
    let (_dir, clock, mgr) = mgr_with_lease("exp_rel", "R3CR409R71J", 101, 0, 1_000);
    clock.store(1_500, Ordering::SeqCst);
    match mgr.release_for_pid("R3CR409R71J", 101).unwrap_err() {
        LeaseError::LeaseExpired {
            serial,
            pid,
            expired_at_ms,
        } => {
            assert_eq!(serial, "R3CR409R71J");
            assert_eq!(pid, 101);
            assert_eq!(expired_at_ms, 1_000);
        }
        other => panic!("expected LeaseExpired, got {other:?}"),
    }
    assert!(matches!(
        mgr.release_for_pid("R3CR409R71J", 101),
        Err(LeaseError::NotHeld { .. })
    ));

    let (_dir2, clock2, mgr2) = mgr_with_lease("exp_ren", "R3CR409R71J", 101, 0, 1_000);
    clock2.store(1_000, Ordering::SeqCst);
    assert!(matches!(
        mgr2.renew_for_pid("R3CR409R71J", 101),
        Err(LeaseError::LeaseExpired { .. })
    ));
    assert!(mgr2.inspect("R3CR409R71J").unwrap().is_none());
}

#[test]
fn parity_lingering_lease_handle_cannot_renew_or_release_after_expiry() {
    let dir = TempDir::new("lingering");
    let (clock, now) = fake_clock(1_000);
    let mgr = AdbLeaseManager::new(&dir.path, Duration::from_millis(500))
        .with_clock(now)
        .with_pid_probe(|_| true);
    let lease = mgr.acquire("R3CR409R71J").unwrap();

    clock.store(1_500, Ordering::SeqCst);
    assert!(matches!(
        lease.renew(),
        Err(LeaseError::LeaseExpired { .. })
    ));
    assert!(mgr.inspect("R3CR409R71J").unwrap().is_none());

    // Reacquire and expire again; calling release() on expired handle cleans up and reports LeaseExpired.
    let lease2 = mgr.acquire("R3CR409R71J").unwrap();
    clock.store(2_000, Ordering::SeqCst);
    assert!(matches!(
        lease2.release(),
        Err(LeaseError::LeaseExpired { .. })
    ));
    assert!(mgr.inspect("R3CR409R71J").unwrap().is_none());
}

#[test]
fn parity_renew_preserves_acquired_at_and_extends_deadline() {
    let (_dir, clock, mgr) = mgr_with_lease("renew_ok", "R3CR409R71J", 101, 100, 1_000);
    clock.store(500, Ordering::SeqCst);
    let renewed = mgr
        .clone()
        .with_ttl(Duration::from_millis(2_000))
        .renew_for_pid("R3CR409R71J", 101)
        .unwrap();
    assert_eq!(renewed.acquired_at_ms, 100);
    assert_eq!(renewed.expires_at_ms, 2_500);
}

#[test]
fn parity_active_serials_sorted_and_reclaim_all_expired() {
    let dir = TempDir::new("serials");
    let (clock, now) = fake_clock(0);
    let mgr = AdbLeaseManager::new(&dir.path, Duration::from_millis(100))
        .with_clock(now)
        .with_pid_probe(|_| true);
    mgr.acquire_with_pid("zeta", 1).unwrap();
    mgr.acquire_with_pid("alpha", 2).unwrap();
    mgr.clone()
        .with_ttl(Duration::from_millis(1_000))
        .acquire_with_pid("R3CR409R71J", 3)
        .unwrap();

    clock.store(10, Ordering::SeqCst);
    assert_eq!(
        mgr.active_serials().unwrap(),
        vec!["R3CR409R71J", "alpha", "zeta"]
    );

    clock.store(100, Ordering::SeqCst);
    assert_eq!(mgr.reclaim_all_expired().unwrap(), 2);
    assert_eq!(mgr.active_serials().unwrap(), vec!["R3CR409R71J"]);
}

#[test]
fn parity_clock_regression_rejected_across_operations() {
    let (_dir, clock, mgr) = mgr_with_lease("clk_reg", "R3CR409R71J", 101, 100, 1_000);
    clock.store(99, Ordering::SeqCst);
    assert!(matches!(
        mgr.acquire_with_pid("other", 202),
        Err(LeaseError::ClockRegression {
            last_ms: 100,
            now_ms: 99
        })
    ));
    assert!(matches!(
        mgr.release_for_pid("R3CR409R71J", 101),
        Err(LeaseError::ClockRegression { .. })
    ));
    assert!(matches!(
        mgr.renew_for_pid("R3CR409R71J", 101),
        Err(LeaseError::ClockRegression { .. })
    ));
    assert!(matches!(
        mgr.active_lease("R3CR409R71J"),
        Err(LeaseError::ClockRegression { .. })
    ));
    assert!(matches!(
        mgr.active_serials(),
        Err(LeaseError::ClockRegression { .. })
    ));
    assert!(matches!(
        mgr.reclaim_all_expired(),
        Err(LeaseError::ClockRegression { .. })
    ));
}

#[test]
fn parity_invalid_inputs_do_not_advance_clock() {
    let dir = TempDir::new("invalid");
    let (clock, now) = fake_clock(500);
    let mgr = AdbLeaseManager::new(&dir.path, Duration::from_millis(1_000))
        .with_clock(now)
        .with_pid_probe(|_| true);

    assert!(matches!(
        mgr.acquire_with_pid("", 101),
        Err(LeaseError::InvalidSerial(_))
    ));
    assert!(matches!(
        mgr.acquire_with_pid("bad serial", 101),
        Err(LeaseError::InvalidSerial(_))
    ));
    assert!(matches!(
        mgr.acquire_with_pid("adb\nserial", 101),
        Err(LeaseError::InvalidSerial(_))
    ));
    assert!(matches!(
        mgr.acquire_with_pid("R3CR409R71J", 0),
        Err(LeaseError::InvalidOwnerPid)
    ));
    assert!(matches!(
        mgr.clone()
            .with_ttl(Duration::ZERO)
            .acquire_with_pid("R3CR409R71J", 101),
        Err(LeaseError::InvalidLeaseDuration)
    ));
    assert_eq!(mgr.last_now_ms(), None);

    clock.store(100, Ordering::SeqCst);
    assert!(mgr.acquire_with_pid("192.168.0.25:5555", 101).is_ok());
    assert!(mgr.acquire_with_pid("emulator-5554", 101).is_ok());
}

#[test]
fn parity_lease_overflow_rejected() {
    let dir = TempDir::new("overflow");
    let now_ms = 1_700_000_000_000u64;
    let (_clock, now) = fake_clock(now_ms);
    let ttl_ms = u64::MAX - now_ms + 1;
    let mgr = AdbLeaseManager::new(&dir.path, Duration::from_millis(ttl_ms)).with_clock(now);
    assert!(matches!(
        mgr.acquire_with_pid("R3CR409R71J", 101),
        Err(LeaseError::LeaseOverflow)
    ));
}

#[test]
fn parity_error_codes_are_stable() {
    assert_eq!(
        LeaseError::InvalidSerial("x".into()).code(),
        "INVALID_SERIAL"
    );
    assert_eq!(LeaseError::InvalidOwnerPid.code(), "INVALID_OWNER_PID");
    assert_eq!(
        LeaseError::InvalidLeaseDuration.code(),
        "INVALID_LEASE_DURATION"
    );
    assert_eq!(LeaseError::LeaseOverflow.code(), "LEASE_OVERFLOW");
    assert_eq!(
        LeaseError::ClockRegression {
            last_ms: 2,
            now_ms: 1
        }
        .code(),
        "CLOCK_REGRESSION"
    );
    assert_eq!(
        LeaseError::Busy {
            serial: "s".into(),
            holder: None
        }
        .code(),
        "DEVICE_BUSY"
    );
    assert_eq!(
        LeaseError::Unauthorized {
            serial: "s".into(),
            owner_pid: 1,
            current_owner_pid: 2
        }
        .code(),
        "UNAUTHORIZED_RELEASE"
    );
    assert_eq!(
        LeaseError::LeaseExpired {
            serial: "s".into(),
            pid: 1,
            expired_at_ms: 2
        }
        .code(),
        "LEASE_EXPIRED"
    );
    assert_eq!(
        LeaseError::NotHeld { serial: "s".into() }.code(),
        "NOT_HELD"
    );
}
