#![forbid(unsafe_code)]

use std::net::TcpListener;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-android")
}

#[test]
fn mux_simulate_and_bench_run_offline_with_redacted_audit() {
    let tmp = TempDir::new().unwrap();
    let audit_path = tmp.path().join("mux_sim_audit.jsonl");

    let sim = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "mux",
            "simulate",
            "--devices",
            "SYNTH-A,SYNTH-B",
            "--tasks",
            "20",
            "--seed",
            "42",
            "--audit",
            audit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sim.status.success(), "stderr: {}", String::from_utf8_lossy(&sim.stderr));
    let val: Value = serde_json::from_slice(&sim.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["redacted"], true);
    assert_eq!(val["total_completed"], 20);
    assert!(audit_path.is_file());

    let bench = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "mux",
            "bench",
            "--devices",
            "SYNTH-A,SYNTH-B",
            "--tasks",
            "50",
            "--seed",
            "7",
        ])
        .output()
        .unwrap();
    assert!(bench.status.success());
    let bench_val: Value = serde_json::from_slice(&bench.stdout).unwrap();
    assert_eq!(bench_val["ok"], true);
    assert_eq!(bench_val["completed"], 50);
}

#[test]
fn mux_lease_gates_control_and_routes_distinct_devices_and_primary_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let lease_dir = tmp.path().join("leases");

    // 1. Acquire without --allow-control is denied with CONTROL_DISABLED (exit 3)
    let denied = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--mock",
            "mux",
            "lease",
            "acquire",
            "--serial",
            "SYNTH-A",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(3));
    let denied_val: Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(denied_val["error"], "CONTROL_DISABLED");

    // 2. Distinct devices acquire independently with --allow-control --mock and session ownership
    for serial in ["SYNTH-A", "SYNTH-B"] {
        let acq = Command::new(cli_bin())
            .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
            .env("AGENT_ANDROID_SESSION", "sess-worker-1")
            .env("ILUX_CORE_MODE", "off")
            .args([
                "--allow-control",
                "--mock",
                "mux",
                "lease",
                "acquire",
                "--serial",
                serial,
                "--owner",
                "worker-1",
                "--lease-dir",
                lease_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(acq.status.success(), "acquire {serial}: {}", String::from_utf8_lossy(&acq.stdout));
        let v: Value = serde_json::from_slice(&acq.stdout).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["serial"], serial);
    }

    // 2b. Cross-invocation renew & release succeed with same session, fail with wrong session (even same --owner label)
    let wrong_rel = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "sess-attacker")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "release",
            "--serial",
            "SYNTH-A",
            "--owner",
            "worker-1",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wrong_rel.status.success());

    let renew = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "sess-worker-1")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "renew",
            "--serial",
            "SYNTH-A",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(renew.status.success(), "renew: {}", String::from_utf8_lossy(&renew.stdout));

    let rel = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "sess-worker-1")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "release",
            "--serial",
            "SYNTH-A",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rel.status.success(), "release: {}", String::from_utf8_lossy(&rel.stdout));

    // 2c. Missing session key fails closed
    let no_sess = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env_remove("AGENT_ANDROID_SESSION")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "acquire",
            "--serial",
            "SYNTH-NO-SESS",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_sess.status.success());
    let no_sess_val: Value = serde_json::from_slice(&no_sess.stdout).unwrap();
    assert_eq!(no_sess_val["error"], "SESSION_KEY_REQUIRED");

    // 3. Same-device concurrent acquire is denied while a live process holds the lease
    let mgr = agent_android_adb_mux::AdbLeaseManager::new(
        &lease_dir,
        std::time::Duration::from_secs(30),
    );
    let _held = mgr.acquire("SYNTH-BUSY").unwrap();
    let busy = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "sess-worker-1")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "acquire",
            "--serial",
            "SYNTH-BUSY",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!busy.status.success());
    drop(_held);

    // 4. Primary mode with unreachable loopback fails closed (no local fallback)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);

    let primary_fail = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "test-session-1")
        .env("ILUX_CORE_MODE", "primary")
        .env("ILUX_CORE_ADDR", dead_addr.to_string())
        .args([
            "--allow-control",
            "mux",
            "lease",
            "acquire",
            "--serial",
            "SYNTH-C",
        ])
        .output()
        .unwrap();
    assert!(!primary_fail.status.success());
    let primary_val: Value = serde_json::from_slice(&primary_fail.stdout).unwrap();
    assert_eq!(primary_val["ok"], false);
    assert!(!lease_dir.join("SYNTH-C.lock").exists());

    // 5. Breaker reset without --allow-control is denied
    let brk_denied = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["--mock", "mux", "breaker", "reset", "--serial", "SYNTH-A"])
        .output()
        .unwrap();
    assert_eq!(brk_denied.status.code(), Some(3));

    // 6. Pause and E-STOP deny mux lease mutations while read-only status stays allowed
    let pause_cmd = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["pause", "--reason", "human takeover"])
        .output()
        .unwrap();
    assert!(pause_cmd.status.success());

    let paused_acq = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("AGENT_ANDROID_SESSION", "sess-worker-1")
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--allow-control",
            "--mock",
            "mux",
            "lease",
            "acquire",
            "--serial",
            "SYNTH-PAUSED",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(paused_acq.status.code(), Some(3));
    let paused_val: Value = serde_json::from_slice(&paused_acq.stdout).unwrap();
    assert_eq!(paused_val["error"], "PAUSED_BY_HUMAN");

    let status_while_paused = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("ILUX_CORE_MODE", "off")
        .args([
            "--mock",
            "mux",
            "lease",
            "status",
            "--serial",
            "SYNTH-B",
            "--lease-dir",
            lease_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(status_while_paused.status.success());

    // 7. --audit and --lease-dir path traversal outside runtime_dir are rejected
    let bad_audit = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "mux",
            "simulate",
            "--devices",
            "SYNTH-A",
            "--tasks",
            "5",
            "--audit",
            "../escape.jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_audit.status.code(), Some(3));
    let bad_audit_val: Value = serde_json::from_slice(&bad_audit.stdout).unwrap();
    assert_eq!(bad_audit_val["error"], "UNSAFE_OUTPUT_PATH");
}

fn lease(tmp: &TempDir, session: &str, operation: &str, serial: &str) -> Command {
    let mut cmd = Command::new(cli_bin());
    cmd.env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .env("ILUX_CORE_MODE", "off")
        .args(["--allow-control", "--session", session, "mux", "lease", operation])
        .args(["--serial", serial])
        .stdout(std::process::Stdio::piped());
    cmd
}

#[test]
fn concurrent_sessions_get_a_device_lease_exactly_once() {
    let tmp = TempDir::new().unwrap();
    for round in 0..30 {
        let serial = format!("SYNTH-RACE-{round}");
        let children: Vec<_> = (0..8)
            .map(|n| lease(&tmp, &format!("session-{n}"), "acquire", &serial).spawn().unwrap())
            .collect();
        let mut winners = Vec::new();
        for (n, child) in children.into_iter().enumerate() {
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                winners.push(n);
            } else {
                let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(reply["error"], "DEVICE_BUSY", "{reply}");
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: sessions {winners:?}");

        // The winner, and nobody else, can give the device back.
        let winner = winners[0];
        let other = format!("session-{}", (winner + 1) % 8);
        assert!(!lease(&tmp, &other, "release", &serial).output().unwrap().status.success());
        let released = lease(&tmp, &format!("session-{winner}"), "release", &serial).output().unwrap();
        assert!(released.status.success(), "{}", String::from_utf8_lossy(&released.stdout));
        assert!(lease(&tmp, &other, "acquire", &serial).output().unwrap().status.success());
    }
}
