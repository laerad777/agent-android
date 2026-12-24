//! Audit F3, F4, F5 through the built binary. Every invocation is offline: `--mock`, or a
//! `--mock` daemon on a private runtime dir.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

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

fn ok(mut cmd: Command) {
    let out = cmd.output().expect("run agent-android CLI");
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A directory the user made, readable by their group.
fn shared_dir(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o775)).unwrap();
}

fn wait_exit(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("process did not exit");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal(child: &Child, name: &str) {
    let sent = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

#[test]
fn output_files_leave_the_users_directory_modes_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let proj = tmp.path().join("proj");
    shared_dir(&proj);
    shared_dir(&proj.join("out"));
    let run = |args: &[&str]| {
        let mut cmd = cli(&rt, args);
        cmd.current_dir(&proj);
        ok(cmd);
    };

    run(&["--mock", "screenshot", "-o", "./shot.png"]);
    run(&["--mock", "bench", "eval", "--junit-out", "./out/report.xml"]);
    // Bare file names have an empty parent.
    run(&["--mock", "screenshot", "-o", "bare.png"]);
    run(&["--mock", "bench", "eval", "--junit-out", "bare.xml"]);
    assert_eq!(mode(&proj), 0o775);
    assert_eq!(mode(&proj.join("out")), 0o775);
    for file in ["shot.png", "out/report.xml", "bare.png", "bare.xml"] {
        assert_eq!(mode(&proj.join(file)), 0o600, "{file}");
    }

    // Directories the tool has to create are its own, and private.
    run(&["--mock", "screenshot", "-o", "new/deeper/shot.png"]);
    assert_eq!(mode(&proj.join("new")), 0o700);
    assert_eq!(mode(&proj.join("new/deeper")), 0o700);
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_mock_daemon(runtime_dir: &Path, extra: &[&str]) -> Daemon {
    let mut args = vec!["--mock", "--allow-control", "daemon", "start"];
    args.extend_from_slice(extra);
    let child = cli(runtime_dir, &args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mock daemon");
    let daemon = Daemon(child);
    let mut status = vec!["daemon", "status"];
    status.extend_from_slice(extra);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let out = cli(runtime_dir, &status).output().unwrap();
        let payload: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        if payload["ok"] == true && payload["running"] != false {
            return daemon;
        }
        assert!(Instant::now() < deadline, "mock daemon did not come up");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn daemon_socket_in_a_shared_directory_keeps_its_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let shared = tmp.path().join("shared");
    shared_dir(&shared);
    let socket = shared.join("aa.sock");
    let socket_args = ["--socket", socket.to_str().unwrap()];

    let mut daemon = start_mock_daemon(&rt, &socket_args);
    assert_eq!(mode(&shared), 0o775);
    assert_eq!(mode(&socket), 0o600);
    ok(cli(
        &rt,
        &["daemon", "stop", socket_args[0], socket_args[1]],
    ));
    assert!(wait_exit(&mut daemon.0).success());
}
