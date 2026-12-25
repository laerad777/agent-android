use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_android_adb_mux::{
    AdbLeaseManager, AuditEntry, AuditLog, AuditResult, BreakerConfig, DeviceFailure,
    DeviceHealthBreaker, DeviceMuxScheduler, Priority, SchedulerConfig, read_audit_lines,
};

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
            "adb-mux-sim-test-{tag}-{}-{nanos:x}-{seq}",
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

#[test]
fn offline_mux_simulation_integrates_scheduler_lease_breaker_and_redacted_audit() {
    let dir = TempDir::new("sim");
    let lease_dir = dir.path.join("leases");
    let audit_path = dir.path.join("audit.jsonl");

    let t0 = Instant::now();
    let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(Duration::from_millis(50), 3));
    let mut breaker = DeviceHealthBreaker::new(BreakerConfig::new(2, Duration::from_millis(200)));
    let leases = AdbLeaseManager::new(&lease_dir, Duration::from_millis(500))
        .with_clock(|| UNIX_EPOCH + Duration::from_millis(1_700_000_000_000));
    let audit = AuditLog::new_with_clock(&audit_path, || {
        UNIX_EPOCH + Duration::from_millis(1_700_000_000_000)
    })
    .unwrap();

    scheduler.submit_at("S21+", Priority::InteractiveAct, "tap", t0);
    scheduler.submit_at("S8", Priority::ReadOnlySms, "sms.read", t0);
    scheduler.submit_at("G7", Priority::BackgroundHealth, "health.ping", t0);

    let tickets = scheduler.dispatch_ready_at(t0);
    assert_eq!(tickets.len(), 3);

    for ticket in tickets {
        let _permit = breaker.allow_request(&ticket.serial, t0).unwrap();
        let lease = leases.acquire(&ticket.serial).unwrap();

        let entry = AuditEntry::new(
            &ticket.serial,
            &ticket.action,
            Duration::from_millis(5),
            AuditResult::Success,
        )
        .with_detail(
            "safe=0507-0000-1234 card=4111-1111-1111-1111 api_key=sk-secret-1234567890abcdef https://u:p@example.com/p",
        )
        .with_field("pin", "998877");
        audit.record(entry).unwrap();

        breaker.record_success(&ticket.serial, t0);
        assert!(lease.release().unwrap());
        scheduler.complete_ticket(&ticket).unwrap();
    }

    // Exercise breaker unauthorized latch and manual approval.
    breaker.record_failure("S8", DeviceFailure::UNAUTHORIZED, t0);
    assert!(breaker.requires_usb_debug_auth("S8"));
    assert!(breaker.allow_request("S8", t0).is_err());
    assert!(breaker.approve_usb_debug_auth("S8", t0));
    assert!(breaker.allow_request("S8", t0).is_ok());

    let lines = read_audit_lines(&audit_path).unwrap();
    assert_eq!(lines.len(), 3);
    for line in &lines {
        assert!(!line.contains("0507-0000-1234"));
        assert!(!line.contains("4111-1111-1111-1111"));
        assert!(!line.contains("sk-secret-1234567890abcdef"));
        assert!(!line.contains("u:p@example.com"));
        assert!(!line.contains("998877"));
        assert!(!line.contains("[MASKED]"));
        assert!(!line.contains("[REDACTED_RRN]"));
        assert!(line.contains("[REDACTED]"));
        assert!(line.contains("[REDACTED:CARD]"));
    }
    assert_eq!(fs::read_dir(&lease_dir).unwrap().count(), 0);
}
