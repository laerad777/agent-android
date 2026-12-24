//! Persisted safety state must stay closed when its file is damaged, redirected or unwritable.

use std::path::Path;

use agent_android_core::{
    EXIT_POLICY, EstopController, HIDInputQuarantine, SteeringQueue, TaintTracker,
    TakeoverObservationGuard, load_pause_record,
};

fn estop(dir: &Path) -> EstopController {
    // Pin the kill-switch to a missing file so the host environment cannot change the result.
    EstopController::new(dir.to_path_buf()).with_kill_switch_file(Some(dir.join("no.kill")))
}

#[test]
fn damaged_estop_file_keeps_estop_active() {
    for damaged in [&b""[..], b"{\"active\":fal", b"{}", b"\xff\xfe"] {
        let tmp = tempfile::tempdir().unwrap();
        let ctrl = estop(tmp.path());
        std::fs::write(ctrl.estop_path(), damaged).unwrap();

        let err = ctrl.check_fast().unwrap_err();
        assert_eq!(err.code(), "ESTOP_ACTIVE", "content {damaged:?}");
        assert_eq!(err.exit_code(), EXIT_POLICY);
        assert!(ctrl.status().unwrap().active, "content {damaged:?}");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_state_files_keep_every_gate_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    // Each target says "all clear"; following the link would open the gate.
    let link = |name: &Path, body: &str| {
        let target = outside.path().join(name.file_name().unwrap());
        std::fs::write(&target, body).unwrap();
        std::fs::create_dir_all(name.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, name).unwrap();
    };

    let ctrl = estop(tmp.path());
    link(
        &ctrl.estop_path(),
        r#"{"active":false,"reason":"","triggered_by":"","triggered_at":""}"#,
    );
    assert_eq!(ctrl.check_fast().unwrap_err().code(), "ESTOP_ACTIVE");

    let quarantine = HIDInputQuarantine::new(tmp.path().to_path_buf());
    link(
        &quarantine.record_path("SYNTH-1"),
        r#"{"quarantined":false,"serial_hash":"","action":"","reason":"","tripped_at":""}"#,
    );
    assert_eq!(
        quarantine
            .assert_not_quarantined("SYNTH-1")
            .unwrap_err()
            .code(),
        "INPUT_QUARANTINED"
    );

    link(
        &tmp.path().join("pause.json"),
        r#"{"paused":false,"reason":null,"paused_at":""}"#,
    );
    assert!(load_pause_record(tmp.path()).is_some_and(|p| p.paused));

    let taint_path = tmp.path().join("taint.json");
    link(&taint_path, r#"{"tainted":false,"generation":0}"#);
    let taint = TaintTracker::with_path(taint_path);
    assert_eq!(taint.assert_clean().unwrap_err().code(), "SESSION_TAINTED");
}

#[test]
fn damaged_taint_file_stays_tainted_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("taint.json");
    std::fs::write(&path, b"{\"tainted\":fal").unwrap();

    let taint = TaintTracker::with_path(path);
    assert!(taint.state().tainted);
    assert!(taint.abort_flag().load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(taint.assert_clean().unwrap_err().code(), "SESSION_TAINTED");
}

/// The final name fits in NAME_MAX but the longer temporary name does not, so every write fails
/// while a read still reports "no such file". ENOSPC or a read-only mount look the same.
#[cfg(unix)]
#[test]
fn taint_holds_when_it_cannot_be_persisted() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("t".repeat(250));
    let taint = TaintTracker::with_path(path.clone());

    taint.mark_tainted("tap", "socket dropped mid-dispatch", Some(1));
    assert!(!path.exists(), "precondition: the write must have failed");

    assert_eq!(taint.assert_clean().unwrap_err().code(), "SESSION_TAINTED");
}

#[cfg(unix)]
#[test]
fn nothing_is_admitted_while_no_record_can_be_saved() {
    let tmp = tempfile::tempdir().unwrap();
    let taint = TaintTracker::with_path(tmp.path().join("t".repeat(250)));
    assert_eq!(taint.assert_clean().unwrap_err().code(), "SESSION_TAINTED");
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A directory that takes no new file makes every save fail, as a full disk does. Not for root,
/// whom the mode does not stop.
#[cfg(unix)]
#[test]
fn a_failed_save_blocks_until_a_record_is_saved_also_after_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("taint.json");
    let taint = TaintTracker::with_path(path.clone());
    taint.assert_clean().unwrap();

    set_mode(tmp.path(), 0o500);
    taint.mark_tainted("tap", "socket dropped mid-dispatch", Some(1));
    taint.clear_on_observe("obs_while_full");
    let held = taint.assert_clean().unwrap_err().code().to_string();
    let restarted = TaintTracker::with_path(path.clone());
    let after_restart = restarted.assert_clean().unwrap_err().code().to_string();

    set_mode(tmp.path(), 0o700);
    assert_eq!(held, "SESSION_TAINTED");
    assert_eq!(after_restart, "SESSION_TAINTED");
    // Freed space alone opens nothing: the change that was blocked stays blocked.
    let later = TaintTracker::with_path(path.clone());
    assert_eq!(later.assert_clean().unwrap_err().code(), "SESSION_TAINTED");
    later.clear_on_observe("obs_after");
    later.assert_clean().unwrap();
    TaintTracker::with_path(path).assert_clean().unwrap();
}

#[cfg(unix)]
#[test]
fn a_clean_record_that_could_not_be_emptied_is_not_trusted_after_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("taint.json");
    std::fs::write(&path, br#"{"tainted":false,"generation":0}"#).unwrap();

    set_mode(&path, 0o400);
    set_mode(tmp.path(), 0o500);
    TaintTracker::with_path(path.clone()).mark_tainted("tap", "socket dropped", Some(1));
    let restarted = TaintTracker::with_path(path).assert_clean();
    set_mode(tmp.path(), 0o700);

    assert_eq!(restarted.unwrap_err().code(), "SESSION_TAINTED");
}

#[test]
fn damaged_takeover_counter_rejects_observations_and_is_not_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let guard = TakeoverObservationGuard::new(tmp.path().to_path_buf());
    std::fs::write(guard.path(), b"7x").unwrap();

    assert_eq!(
        guard
            .validate_observation_generation(u64::MAX)
            .unwrap_err()
            .code(),
        "STALE_OBSERVATION"
    );
    // Restarting the count from zero would revalidate observations taken before a takeover.
    assert!(guard.increment().is_err());
    assert_eq!(std::fs::read(guard.path()).unwrap(), b"7x");
}

#[test]
fn drain_keeps_operator_messages_when_the_queue_has_a_damaged_line() {
    let tmp = tempfile::tempdir().unwrap();
    let queue = SteeringQueue::new(tmp.path().to_path_buf());
    queue.push("stop before paying", "operator").unwrap();
    let mut damaged = std::fs::read(queue.path()).unwrap();
    damaged.extend_from_slice(b"{\"id\":\n");
    std::fs::write(queue.path(), &damaged).unwrap();

    assert!(queue.drain().is_err());
    assert_eq!(std::fs::read(queue.path()).unwrap(), damaged);
}
