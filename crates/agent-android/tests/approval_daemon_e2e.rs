//! A receipt given on the command line reaches the daemon that presses, against a fake `adb`.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use agent_android_core::approval::{ApprovalBroker, ApprovalDecisionKind};
use serde_json::Value;
use tempfile::TempDir;

fn fake_adb(dir: &Path) {
    let script = format!(
        r#"#!/bin/sh
d='{}'
case "$*" in
  *devices*) printf 'List of devices attached\nfake-serial device product:p model:m\n' ;;
  *"uiautomator dump"*) echo '<hierarchy rotation="0"><node class="android.widget.Button" text="Place order" clickable="true" package="com.example.shop" enabled="true" bounds="[40,900][1040,1000]" /></hierarchy>' ;;
  *"--once inject_tap"*) echo tap >> "$d/pressed"; echo '{{"ok":true}}' ;;
  *"wm size"*) echo 'Physical size: 1080x2400' ;;
  *"wm density"*) echo 'Physical density: 420' ;;
  *"dumpsys display"*) echo 'mCurrentOrientation=0' ;;
esac
exit 0
"#,
        dir.display()
    );
    let adb = dir.join("adb");
    std::fs::write(&adb, script).unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn program(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-android"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("AGENT_ANDROID_") {
            command.env_remove(name);
        }
    }
    command
        .env("AGENT_ANDROID_ADB_PATH", dir.join("adb"))
        .env("ANDROID_ADB_SERVER_PORT", "1")
        .arg("--runtime-dir")
        .arg(dir.join("runtime"))
        .arg("--allow-control")
        .args(args);
    command
}

fn answer(dir: &Path, args: &[&str]) -> Value {
    let output = program(dir, args).output().unwrap();
    let text = if output.stdout.is_empty() {
        output.stderr
    } else {
        output.stdout
    };
    serde_json::from_slice(&text)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&text)))
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_receipt_reaches_the_daemon_that_presses() {
    let dir = TempDir::new().unwrap();
    fake_adb(dir.path());
    let _daemon = Daemon(
        program(dir.path(), &["daemon", "start"])
            .env("AGENT_ANDROID_APPROVAL_MODE", "broker_required")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    while answer(dir.path(), &["daemon", "status"])["running"] != true {
        assert!(started.elapsed() < Duration::from_secs(30), "no daemon");
        std::thread::sleep(Duration::from_millis(100));
    }
    let asked = answer(dir.path(), &["tap", "Place order"]);
    let card = asked["details"]["card_id"].as_str().expect("card");
    let broker =
        ApprovalBroker::default().with_disk_path(dir.path().join("runtime/approvals.json"));
    broker
        .decide(card, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let receipt = broker
        .issue_receipt_for_card(card, "com.example.shop", 0)
        .unwrap();
    let receipt = serde_json::to_string(&receipt).unwrap();
    let pressed = answer(
        dir.path(),
        &["tap", "Place order", "--approval-receipt", &receipt],
    );
    assert_eq!(pressed["ok"], true, "{pressed}");
    let log = std::fs::read_to_string(dir.path().join("pressed")).unwrap();
    assert_eq!(log.lines().count(), 1);
}

/// A read-only program does not start the log capture of a daemon that has control.
#[test]
fn a_read_only_program_does_not_start_the_log_capture() {
    let dir = TempDir::new().unwrap();
    fake_adb(dir.path());
    let with_control = program(dir.path(), &["logcat", "start"]);
    let mut read_only = Command::new(with_control.get_program());
    read_only.args(with_control.get_args().filter(|a| *a != "--allow-control"));
    for (name, value) in with_control.get_envs() {
        match value {
            Some(value) => read_only.env(name, value),
            None => read_only.env_remove(name),
        };
    }
    let output = read_only.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("CONTROL_DISABLED"), "{text}");
}
