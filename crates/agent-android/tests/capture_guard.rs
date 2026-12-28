//! `record start` / `logcat start` must not report success for a capture that dies with the CLI
//! process. Every invocation is offline: `--mock`, or a `--mock` daemon on a private runtime dir.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

use serde_json::Value;

const CAPTURES: [&str; 2] = ["record", "logcat"];

fn cli(runtime_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-android"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("AGENT_ANDROID_") {
            cmd.env_remove(name);
        }
    }
    // Fail closed instead of reaching a real adb if a command ever leaves the mock.
    cmd.env("AGENT_ANDROID_ADB_PATH", runtime_dir.join("no-adb"))
        .env("ANDROID_ADB_SERVER_HOST", "127.0.0.1")
        .env("ANDROID_ADB_SERVER_PORT", "1")
        .arg("--runtime-dir")
        .arg(runtime_dir)
        .args(args);
    cmd
}

fn run(mut cmd: Command) -> (i32, Value) {
    let out = cmd.output().expect("run agent-android CLI");
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let payload = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("invalid JSON stdout ({err}): {stdout:?}"));
    (out.status.code().expect("exit code"), payload)
}

fn assert_daemon_required(case: &str, (code, payload): (i32, Value)) {
    assert_eq!(payload["error"], "DAEMON_REQUIRED", "{case}: {payload}");
    assert_eq!(payload["ok"], false, "{case}: {payload}");
    assert_eq!(payload["outcome"], "not_sent", "{case}: {payload}");
    assert_eq!(code, 1, "{case}");
}

#[test]
fn capture_start_is_refused_on_every_daemon_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    let flags: [&[&str]; 8] = [
        &[],
        &["--no-daemon"],
        &["--dry-run"],
        &["--strict-block"],
        &["--direct-adb"],
        &["--lock-package", "com.android.settings"],
        &["--approval-mode", "confirm_flag"],
        &["--session", "worker-a"],
    ];
    let envs = [
        ("AGENT_ANDROID_STRICT_BLOCK", "true"),
        ("AGENT_ANDROID_DIRECT_ADB", "true"),
        ("AGENT_ANDROID_APPROVAL_MODE", "confirm_flag"),
        ("AGENT_ANDROID_SESSION", "worker-a"),
    ];
    for capture in CAPTURES {
        for extra in flags {
            let mut args = vec!["--mock", "--allow-control"];
            args.extend_from_slice(extra);
            args.extend([capture, "start"]);
            assert_daemon_required(&args.join(" "), run(cli(tmp.path(), &args)));
        }
        for (name, value) in envs {
            let mut cmd = cli(tmp.path(), &["--mock", "--allow-control", capture, "start"]);
            cmd.env(name, value);
            assert_daemon_required(&format!("{name} {capture}"), run(cmd));
        }
        // The core trims the action, so the guard has to as well.
        let padded = ["--mock", "--allow-control", capture, " Start "];
        assert_daemon_required(capture, run(cli(tmp.path(), &padded)));
    }
    assert!(
        !tmp.path().join("recordings").exists(),
        "a refused capture must not have started"
    );
}

#[test]
fn bypassed_capture_stop_status_read_and_control_gate_are_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    for bypass in ["--no-daemon", "--dry-run"] {
        for args in [
            ["record", "status"],
            ["record", "stop"],
            ["logcat", "status"],
            ["logcat", "stop"],
            ["logcat", "read"],
        ] {
            let (code, payload) = run(cli(tmp.path(), &["--mock", bypass, args[0], args[1]]));
            assert_eq!(code, 0, "{bypass} {args:?}: {payload}");
            assert_eq!(payload["ok"], true, "{bypass} {args:?}: {payload}");
        }
    }
    let (code, payload) = run(cli(
        tmp.path(),
        &["--mock", "--no-daemon", "record", "start"],
    ));
    assert_eq!(payload["error"], "CONTROL_DISABLED", "{payload}");
    assert_eq!(code, 3);
}

#[cfg(unix)]
mod with_daemon {
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    struct Daemon(Child);

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_mock_daemon(runtime_dir: &Path) -> Daemon {
        let child = cli(
            runtime_dir,
            &["--mock", "--allow-control", "daemon", "start"],
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mock daemon");
        let daemon = Daemon(child);
        let deadline = Instant::now() + Duration::from_secs(20);
        while run(cli(runtime_dir, &["daemon", "status"])).1["running"] == false {
            assert!(Instant::now() < deadline, "mock daemon did not come up");
            std::thread::sleep(Duration::from_millis(50));
        }
        daemon
    }

    #[test]
    fn capture_survives_between_invocations_only_through_the_daemon() {
        let tmp = tempfile::tempdir().unwrap();
        let mut daemon = start_mock_daemon(tmp.path());
        for (capture, active) in [("record", "recording"), ("logcat", "running")] {
            let is_active = || {
                let (code, payload) = run(cli(tmp.path(), &[capture, "status"]));
                assert_eq!(code, 0, "{payload}");
                payload[active].clone()
            };

            // A live daemon does not help an invocation that bypasses it.
            let bypassed = ["--mock", "--dry-run", "--allow-control", capture, "start"];
            assert_daemon_required(capture, run(cli(tmp.path(), &bypassed)));
            assert_eq!(is_active(), false);

            let (code, payload) = run(cli(tmp.path(), &["--allow-control", capture, "start"]));
            assert_eq!(code, 0, "{payload}");
            assert_eq!(is_active(), true);

            let (code, payload) = run(cli(tmp.path(), &[capture, "stop"]));
            assert_eq!(code, 0, "{payload}");
            assert_eq!(is_active(), false);
        }
        // D9: a read-only program may still stop the log capture of a daemon that has control.
        let (code, payload) = run(cli(tmp.path(), &["--allow-control", "logcat", "start"]));
        assert_eq!(code, 0, "{payload}");
        let (code, payload) = run(cli(tmp.path(), &["logcat", "stop"]));
        assert_eq!(code, 0, "read-only logcat stop: {payload}");
        let (code, payload) = run(cli(tmp.path(), &["logcat", "status"]));
        assert_eq!(code, 0, "{payload}");
        assert_eq!(payload["running"], false, "{payload}");

        // A crashed daemon leaves its socket behind; start still has to be refused.
        daemon.0.kill().unwrap();
        daemon.0.wait().unwrap();
        assert!(tmp.path().join("daemon.sock").exists());
        for capture in CAPTURES {
            let start = ["--allow-control", capture, "start"];
            assert_daemon_required(capture, run(cli(tmp.path(), &start)));
        }
    }
}
