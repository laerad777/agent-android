//! `AGENT_ANDROID_ALLOW_CONTROL=1`, as the refusals say to set it.

#![forbid(unsafe_code)]

use std::process::{Command, Output, Stdio};

fn run(bin: &str, value: &str, args: &[&str]) -> Output {
    let runtime = tempfile::tempdir().unwrap();
    let mut command = Command::new(bin);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("AGENT_ANDROID_") {
            command.env_remove(name);
        }
    }
    command
        // Never a real adb, should anything leave the mock.
        .env("AGENT_ANDROID_ADB_PATH", runtime.path().join("no-adb"))
        .env("AGENT_ANDROID_ALLOW_CONTROL", value)
        .env("AGENT_ANDROID_RUNTIME_DIR", runtime.path())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn the_value_the_messages_name_allows_control() {
    let cli = env!("CARGO_BIN_EXE_agent-android");
    for (value, allowed) in [
        ("1", true),
        ("true", true),
        ("yes", true),
        ("0", false),
        ("false", false),
    ] {
        let output = run(cli, value, &["--mock", "--no-daemon", "home"]);
        let said = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), allowed, "{value}: {said}");
        assert_eq!(
            said.contains("CONTROL_DISABLED"),
            !allowed,
            "{value}: {said}"
        );
    }
}

#[test]
fn the_mcp_program_takes_the_same_value() {
    let output = run(
        env!("CARGO_BIN_EXE_agent-android-mcp"),
        "1",
        &["--mock", "--no-daemon"],
    );
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
}
