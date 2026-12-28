//! Two programs on one device: one presses at a time, and what a press leaves unfinished is told to
//! the next, against a fake `adb`.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

/// A shop screen with a `Place order` button that is gone once it has been pressed. A press takes
/// two seconds to arrive: `sending` appears when it starts, a line in `pressed` when it lands.
/// While `lose` exists, the answer to a press is lost.
fn fake_adb(dir: &Path) {
    let script = format!(
        r#"#!/bin/sh
d='{}'
case "$*" in
  *devices*) printf 'List of devices attached\nfake-serial device product:p model:m\n' ;;
  *"uiautomator dump"*)
    if [ -e "$d/pressed" ]; then what='class="android.widget.TextView" text="Order placed"'
    else what='class="android.widget.Button" text="Place order" clickable="true"'; fi
    echo "<hierarchy rotation=\"0\"><node $what package=\"com.example.shop\" enabled=\"true\" bounds=\"[40,900][1040,1000]\" /></hierarchy>" ;;
  *"--once inject_tap"*) : > "$d/sending"; sleep 2; echo tap >> "$d/pressed"; [ -e "$d/lose" ] || echo '{{"ok":true}}' ;;
  *"wm size"*) echo 'Physical size: 1080x2400' ;;
  *"wm density"*) echo 'Physical density: 420' ;;
esac
exit 0
"#,
        dir.display()
    );
    let adb = dir.join("adb");
    std::fs::write(&adb, script).unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// `tap "Place order" --confirm-risky`, as one program.
fn tap(dir: &Path) -> Command {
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
        .args(["--allow-control", "tap", "Place order", "--confirm-risky"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn answer(program: Child) -> String {
    let output = program.wait_with_output().unwrap();
    let text = if output.stdout.is_empty() {
        output.stderr
    } else {
        output.stdout
    };
    let value: Value = serde_json::from_slice(&text)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&text)));
    let message = value["message"].as_str().unwrap_or_default();
    match value["error"].as_str() {
        Some(code) => format!("{code}: {message}"),
        None => "done".to_string(),
    }
}

/// Start a tap and wait until its press is on the way.
fn press_in_flight(dir: &Path) -> Child {
    let program = tap(dir).spawn().unwrap();
    let started = Instant::now();
    while !dir.join("sending").exists() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "nothing was sent"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    program
}

fn presses(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("pressed")).map_or(0, |log| log.lines().count())
}

#[test]
fn a_second_program_looks_again_after_the_first_one_has_pressed() {
    let dir = TempDir::new().unwrap();
    fake_adb(dir.path());
    let first = press_in_flight(dir.path());
    let second = tap(dir.path()).spawn().unwrap();
    assert_eq!(answer(first), "done");
    // The button it was told to press is gone by the time it looks.
    let second = answer(second);
    assert_ne!(second, "done");
    assert_eq!(presses(dir.path()), 1, "{second}");
}

#[test]
fn the_turn_of_a_killed_program_is_taken_over() {
    let dir = TempDir::new().unwrap();
    fake_adb(dir.path());
    let mut first = press_in_flight(dir.path());
    first.kill().unwrap();
    first.wait().unwrap();
    let started = Instant::now();
    // Not kept waiting, and told that the press of the dead one has no outcome.
    let next = answer(tap(dir.path()).spawn().unwrap());
    assert!(started.elapsed() < Duration::from_secs(20), "{next}");
    assert_names_the_press(&next);
}

#[test]
fn a_press_whose_answer_was_lost_is_named() {
    let dir = TempDir::new().unwrap();
    fake_adb(dir.path());
    std::fs::write(dir.path().join("lose"), "").unwrap();
    let first = answer(tap(dir.path()).spawn().unwrap());
    assert!(first.starts_with("INPUT_TRANSPORT_ERROR"), "{first}");
    assert_names_the_press(&answer(tap(dir.path()).spawn().unwrap()));
}

fn assert_names_the_press(refusal: &str) {
    for said in ["SESSION_TAINTED", "`tap`", "an accessibility selector"] {
        assert!(refusal.contains(said), "{said}: {refusal}");
    }
    assert!(!refusal.contains("Place order"), "selector value reached the journal: {refusal}");
}
