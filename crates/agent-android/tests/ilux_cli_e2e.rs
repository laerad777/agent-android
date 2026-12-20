#![forbid(unsafe_code)]

use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use android_ilux_cutover::{
    cutover::{CutoverMode, LeaseWireContract},
    runtime::{IluxRuntime, IluxRuntimeConfig},
};
use serde_json::{Value, json};
use tempfile::TempDir;

const DEFAULT_SERVER_BIN: &str = "/Users/jerome/.local/bin/ilux-core-server";
const WAYBILL: &str = "60249-9434-7809";

fn server_bin() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("ILUX_CORE_SERVER_BIN") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let default = PathBuf::from(DEFAULT_SERVER_BIN);
    default.is_file().then_some(default)
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-android")
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

struct LiveServer {
    shutdown_file: PathBuf,
    child: Option<Child>,
}

impl LiveServer {
    fn spawn(bin: &Path, addr: SocketAddr, data_dir: &Path, shutdown_file: PathBuf) -> Self {
        let _ = fs::remove_file(&shutdown_file);
        let child = Command::new(bin)
            .arg("--bind")
            .arg(addr.to_string())
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--shutdown-file")
            .arg(&shutdown_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ilux-core-server");

        let mut server = Self {
            shutdown_file,
            child: Some(child),
        };
        let probe = IluxRuntime::from_config(IluxRuntimeConfig {
            mode: CutoverMode::Primary,
            addr,
            timeout: Duration::from_millis(500),
            lease_contract: LeaseWireContract::Main,
        })
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if probe.health(None).is_ok() {
                return server;
            }
            if let Some(child) = server.child.as_mut() {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("ilux-core-server exited early: {status}");
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ilux-core-server on {addr}"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn shutdown_cleanly(mut self) {
        fs::write(&self.shutdown_file, b"stop\n").unwrap();
        let mut child = self.child.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(
                    status.code(),
                    Some(0),
                    "expected clean exit 0, got {status}"
                );
                return;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ilux-core-server did not exit cleanly");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = fs::write(&self.shutdown_file, b"stop\n");
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_cli(args: &[&str], envs: &[(&str, &str)]) -> (i32, Value) {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args)
        .env_remove("ILUX_CORE_MODE")
        .env_remove("ILUX_CORE_ADDR")
        .env_remove("ILUX_CORE_TIMEOUT_MS")
        .env_remove("ILUX_CORE_LEASE_CONTRACT");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("run agent-android CLI");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let json: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("invalid JSON stdout ({e}): stdout={stdout:?} stderr={stderr:?}");
    });
    (code, json)
}

#[test]
fn cli_defaults_to_off_mode_and_rejects_non_loopback_addr() {
    let (code, payload) = run_cli(&["ilux", "status"], &[]);
    assert_eq!(code, 0);
    assert_eq!(payload["mode"], "off");
    assert_eq!(payload["addr"], "127.0.0.1:18790");
    assert_eq!(payload["timeout_ms"], 2000);
    assert_eq!(payload["lease_contract"], "main");

    let (bad_code, bad_payload) = run_cli(
        &["ilux", "status"],
        &[
            ("ILUX_CORE_MODE", "primary"),
            ("ILUX_CORE_ADDR", "10.0.0.1:18790"),
        ],
    );
    assert_ne!(bad_code, 0);
    assert_eq!(bad_payload["ok"], false);
    assert_eq!(bad_payload["error"], "ILUX_CONFIG_INVALID");
}

#[test]
fn cli_e2e_live_server_off_shadow_and_primary_lock_restart() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let wal_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let addr_str = addr.to_string();

    let intent = json!({
        "order_key": "cli-e2e-1",
        "buyer_id": "reflexion",
        "product": { "model_key": "S21+", "name": "갤럭시" },
        "option_color": "black",
        "quantity": 1,
        "random_address": "서울시 강남구 역삼동 1-1",
        "safe_phone": "0507-0000-1234",
        "target_amount_won": 120000
    });
    let proof_ok = json!({
        "buyer_id": "reflexion",
        "product": { "model_key": "S21+", "name": "갤럭시" },
        "option_color": "black",
        "quantity": 1,
        "address": "서울시 강남구 역삼동 1-1",
        "safe_phone": "0507-0000-1234",
        "button_amount_won": 120000,
        "card": "naver_pay_line_friends_shinhan_9905"
    });
    let proof_plus1 = json!({
        "buyer_id": "reflexion",
        "product": { "model_key": "S21+", "name": "갤럭시" },
        "option_color": "black",
        "quantity": 1,
        "address": "서울시 강남구 역삼동 1-1",
        "safe_phone": "0507-0000-1234",
        "button_amount_won": 120001,
        "card": "naver_pay_line_friends_shinhan_9905"
    });

    let intent_str = intent.to_string();
    let proof_ok_str = proof_ok.to_string();
    let proof_plus1_str = proof_plus1.to_string();

    // (a) off mode: 0 TCP calls against idle listener
    let idle = TcpListener::bind("127.0.0.1:0").unwrap();
    idle.set_nonblocking(true).unwrap();
    let idle_addr = idle.local_addr().unwrap().to_string();
    let (off_code, off_json) = run_cli(
        &[
            "ilux",
            "purchase-gate",
            "--intent-json",
            &intent_str,
            "--proof-json",
            &proof_ok_str,
        ],
        &[
            ("ILUX_CORE_MODE", "off"),
            ("ILUX_CORE_ADDR", &idle_addr),
            ("ILUX_CORE_TIMEOUT_MS", "2000"),
        ],
    );
    assert_eq!(off_code, 0);
    assert_eq!(off_json["ok"], true);
    assert_eq!(off_json["mode"], "off");
    assert_eq!(off_json["decision"], "allow");
    assert_eq!(
        idle.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // Spawn live server v1
    let server_v1 = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop-1"));

    // (b) shadow mode: local authority + remote comparison + redacted audit
    let req_id = format!("api_key=leak-nope 900101-1234567 {WAYBILL}");
    let (sh_code, sh_json) = run_cli(
        &[
            "ilux",
            "purchase-gate",
            "--intent-json",
            &intent_str,
            "--proof-json",
            &proof_ok_str,
            "--request-id",
            &req_id,
        ],
        &[
            ("ILUX_CORE_MODE", "shadow"),
            ("ILUX_CORE_ADDR", &addr_str),
            ("ILUX_CORE_TIMEOUT_MS", "2000"),
        ],
    );
    assert_eq!(sh_code, 0);
    assert_eq!(sh_json["mode"], "shadow");
    assert_eq!(sh_json["shadow"], "agreed");
    let audit = sh_json["audit"].as_str().unwrap();
    assert!(audit.contains(WAYBILL), "{audit}");
    assert!(!audit.contains("leak-nope"), "{audit}");
    assert!(!audit.contains("900101"), "{audit}");

    // (c) primary mode: exact 1-won Allow + +1 won AmountMismatch (EXIT_POLICY = 3)
    let primary_envs = [
        ("ILUX_CORE_MODE", "primary"),
        ("ILUX_CORE_ADDR", addr_str.as_str()),
        ("ILUX_CORE_TIMEOUT_MS", "2000"),
    ];
    let (allow_code, allow_json) = run_cli(
        &[
            "ilux",
            "purchase-gate",
            "--intent-json",
            &intent_str,
            "--proof-json",
            &proof_ok_str,
        ],
        &primary_envs,
    );
    assert_eq!(allow_code, 0);
    assert_eq!(allow_json["decision"], "allow");

    let (block_code, block_json) = run_cli(
        &[
            "ilux",
            "purchase-gate",
            "--intent-json",
            &intent_str,
            "--proof-json",
            &proof_plus1_str,
        ],
        &primary_envs,
    );
    assert_eq!(block_code, 3);
    assert_eq!(block_json["decision"], "block");
    assert_eq!(block_json["block_reason"], "amount_mismatch");

    // Primary CLI `agent-android lock acquire|release` across separate processes & live server restart!
    let rt_a = TempDir::new().unwrap();
    let rt_b = TempDir::new().unwrap();
    let rt_a_str = rt_a.path().to_str().unwrap();
    let rt_b_str = rt_b.path().to_str().unwrap();
    let cli_serial = format!("TEST-CLI-{}", std::process::id());

    let (acq1_code, acq1_json) = run_cli(
        &[
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--serial",
            &cli_serial,
            "--runtime-dir",
            rt_a_str,
            "--session",
            "cli-sess-a",
            "lock",
            "acquire",
            "--owner",
            "cli-worker-a",
            "--ttl",
            "60",
        ],
        &primary_envs,
    );
    assert_eq!(acq1_code, 0, "{acq1_json}");
    assert_eq!(acq1_json["control_epoch"], 1);

    let (busy_code, busy_json) = run_cli(
        &[
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--serial",
            &cli_serial,
            "--runtime-dir",
            rt_b_str,
            "--session",
            "cli-sess-b",
            "lock",
            "acquire",
            "--owner",
            "cli-worker-b",
            "--ttl",
            "60",
        ],
        &primary_envs,
    );
    assert_ne!(busy_code, 0);
    assert_eq!(busy_json["error"], "CONTROL_LOCKED");

    // Restart live server on same WAL dir (clean exit 0)
    server_v1.shutdown_cleanly();
    let server_v2 = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop-2"));

    // Cross-process release by session A using persisted 0600 ilux_lease.json receipt
    let (rel1_code, rel1_json) = run_cli(
        &[
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--serial",
            &cli_serial,
            "--runtime-dir",
            rt_a_str,
            "--session",
            "cli-sess-a",
            "lock",
            "release",
        ],
        &primary_envs,
    );
    assert_eq!(rel1_code, 0, "{rel1_json}");
    assert_eq!(rel1_json["control_epoch"], 1);

    // Session B acquires monotonic fencing token 2!
    let (acq2_code, acq2_json) = run_cli(
        &[
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--serial",
            &cli_serial,
            "--runtime-dir",
            rt_b_str,
            "--session",
            "cli-sess-b",
            "lock",
            "acquire",
            "--owner",
            "cli-worker-b",
            "--ttl",
            "60",
        ],
        &primary_envs,
    );
    assert_eq!(acq2_code, 0, "{acq2_json}");
    assert_eq!(acq2_json["control_epoch"], 2);

    let (rel2_code, rel2_json) = run_cli(
        &[
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--serial",
            &cli_serial,
            "--runtime-dir",
            rt_b_str,
            "--session",
            "cli-sess-b",
            "lock",
            "release",
        ],
        &primary_envs,
    );
    assert_eq!(rel2_code, 0, "{rel2_json}");
    assert_eq!(rel2_json["control_epoch"], 2);

    server_v2.shutdown_cleanly();
}
