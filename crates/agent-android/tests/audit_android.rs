//! Audit F2 to F5 through the built binary. Every invocation is offline: `--mock`, or a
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

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Mcp {
    fn start(runtime_dir: &Path, global: &[&str]) -> Self {
        Self::start_with_env(runtime_dir, global, &[])
    }

    fn start_with_env(runtime_dir: &Path, global: &[&str], env: &[(&str, &str)]) -> Self {
        let mut args = global.to_vec();
        args.extend(["--allow-control", "mcp"]);
        let mut child = cli(runtime_dir, &args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 0,
        }
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let (is_error, text) = self.call_raw(tool, arguments);
        assert!(!is_error, "{tool}: {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    /// The tool result's `isError` flag and text.
    fn call_raw(&mut self, tool: &str, arguments: Value) -> (bool, String) {
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        writeln!(self.stdin.as_mut().unwrap(), "{req}").unwrap();
        loop {
            let mut line = String::new();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "mcp closed");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == self.next_id {
                let result = &msg["result"];
                let text = result["content"][0]["text"].as_str().unwrap_or("");
                return (result["isError"] == true, text.to_string());
            }
        }
    }

    fn close(&mut self) -> ExitStatus {
        self.stdin = None;
        wait_exit(&mut self.child)
    }
}

fn file_count(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| entries.count())
}

/// The mock only writes the file when the recording is stopped.
fn start_recording(mcp: &mut Mcp) -> std::path::PathBuf {
    let started = mcp.call(
        "android_record",
        json!({ "action": "start", "output_path": "clip.mp4" }),
    );
    let path = std::path::PathBuf::from(
        started["output_path"]
            .as_str()
            .unwrap_or_else(|| panic!("no output_path: {started}")),
    );
    assert!(!path.exists());
    path
}

#[test]
fn mcp_stdio_exit_stops_the_recording() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mcp = Mcp::start(tmp.path(), &["--mock"]);
    let clip = start_recording(&mut mcp);
    assert!(mcp.close().success());
    assert!(clip.exists(), "recording was never stopped");
}

#[test]
fn mcp_signals_run_the_same_cleanup() {
    for name in ["-INT", "-TERM"] {
        let tmp = tempfile::tempdir().unwrap();
        let mut mcp = Mcp::start(tmp.path(), &["--mock"]);
        let clip = start_recording(&mut mcp);
        signal(&mcp.child, name);
        // Stdin stays open: only the signal ends the server.
        let status = wait_exit(&mut mcp.child);
        assert!(status.success(), "{name}: {status}");
        assert!(clip.exists(), "{name}: recording was never stopped");
    }
}

#[test]
fn mcp_http_exits_cleanly_on_sigterm() {
    let tmp = tempfile::tempdir().unwrap();
    let mut child = cli(tmp.path(), &["--mock", "mcp", "--http", "--port", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp http");
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("listening") {
        line.clear();
        assert!(
            stderr.read_line(&mut line).unwrap() > 0,
            "http never listened"
        );
    }
    std::fs::create_dir_all(tmp.path().join("observations")).unwrap();
    signal(&child, "-TERM");
    let status = wait_exit(&mut child);
    assert!(status.success(), "{status}");
    assert!(!tmp.path().join("observations").exists());
}

#[test]
fn observation_screenshots_are_capped_and_removed_on_mcp_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mcp = Mcp::start(tmp.path(), &["--mock"]);
    let observations = tmp.path().join("observations");
    let mut last = Value::Null;
    for _ in 0..25 {
        last = mcp.call("android_observe", json!({}));
    }
    assert_eq!(file_count(&observations), 20);
    let newest = last["image_path"].as_str().expect("image_path");
    assert!(Path::new(newest).exists(), "the newest capture was pruned");
    assert!(mcp.close().success());
    assert!(!observations.exists(), "captures outlived the server");
}

#[test]
fn mcp_exit_leaves_a_live_daemons_captures_until_the_daemon_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let mut daemon = start_mock_daemon(tmp.path(), &[]);
    let observations = tmp.path().join("observations");

    let mut mcp = Mcp::start(tmp.path(), &[]);
    mcp.call("android_observe", json!({}));
    assert!(mcp.close().success());
    assert_eq!(file_count(&observations), 1);

    ok(cli(tmp.path(), &["daemon", "stop"]));
    assert!(wait_exit(&mut daemon.0).success());
    assert!(!observations.exists(), "captures outlived the daemon");
}

#[test]
fn fill_secret_is_bound_by_the_host_and_refuses_a_plain_field() {
    const SECRET: &str = "Zq9-SYNTHETIC-pw!42";
    let attempt = |binding: &[(&str, &str)]| {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = vec![("AGENT_ANDROID_SECRET_DEMO", SECRET)];
        env.extend_from_slice(binding);
        let mut mcp = Mcp::start_with_env(tmp.path(), &["--mock"], &env);
        mcp.call("android_control_lock", json!({ "operation": "acquire" }));
        mcp.call("android_observe", json!({}));
        // The mock's focused search box is not a password field.
        let (is_error, text) = mcp.call_raw(
            "android_fill_secret",
            json!({ "alias": "demo", "selector": "Search settings", "allow_any_non_sensitive": true }),
        );
        assert!(is_error, "{text}");
        assert!(!text.contains(SECRET), "{text}");
        text
    };

    let unbound = attempt(&[]);
    assert!(unbound.contains("SECRET_SCOPE_DENIED"), "{unbound}");
    assert!(
        unbound.contains("AGENT_ANDROID_ALIAS_PACKAGES_DEMO=com.example.app"),
        "{unbound}"
    );
    let bound = attempt(&[("AGENT_ANDROID_ALIAS_PACKAGES_DEMO", "com.android.settings")]);
    assert!(bound.contains("SECRET_FIELD_REQUIRED"), "{bound}");
}
