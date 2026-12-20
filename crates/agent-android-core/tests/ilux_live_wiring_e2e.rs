#![forbid(unsafe_code)]

use std::{
    fs,
    net::{SocketAddr, TcpListener},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use agent_android_core::{
    AndroidClient, IluxCutoverMode, IluxLeaseWireContract, IluxRuntimeConfig, MockAndroidBackend,
    PurchaseIntentInput, PurchaseProductInput, PurchaseProofInput,
};
use android_ilux_cutover::{cutover::DEFAULT_PURCHASE_CARD, runtime::IluxRuntime};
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

fn test_serial(tag: &str) -> String {
    format!("TEST-{tag}-{}", std::process::id())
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
            mode: IluxCutoverMode::Primary,
            addr,
            timeout: Duration::from_millis(500),
            lease_contract: IluxLeaseWireContract::Main,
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
                panic!("ilux-core-server failed to exit cleanly");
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

fn sample_inputs(amount: i64) -> (PurchaseIntentInput, PurchaseProofInput) {
    let product = PurchaseProductInput {
        model_key: "S21+".to_string(),
        name: "갤럭시".to_string(),
    };
    let intent = PurchaseIntentInput {
        order_key: "core-e2e-1".to_string(),
        buyer_id: "reflexion".to_string(),
        product: product.clone(),
        option_color: "black".to_string(),
        quantity: NonZeroU32::MIN,
        random_address: "서울시 송파구 올림픽로 300".to_string(),
        safe_phone: "0507-0000-1234".to_string(),
        target_amount_won: amount,
        exact_amount_card_override: None,
    };
    let proof = PurchaseProofInput {
        buyer_id: "reflexion".to_string(),
        product: Some(product),
        option_color: Some("black".to_string()),
        quantity: Some(NonZeroU32::MIN),
        address: Some("서울시 송파구 올림픽로 300".to_string()),
        safe_phone: Some("0507-0000-1234".to_string()),
        button_amount_won: Some(amount),
        card: Some(DEFAULT_PURCHASE_CARD.to_string()),
    };
    (intent, proof)
}

#[tokio::test]
async fn android_client_off_mode_is_zero_tcp_local_authority() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();

    let rt_dir = TempDir::new().unwrap();
    let ilux = IluxRuntime::from_config(IluxRuntimeConfig {
        mode: IluxCutoverMode::Off,
        addr,
        timeout: Duration::from_millis(1000),
        lease_contract: IluxLeaseWireContract::Main,
    })
    .unwrap();

    let off_serial = test_serial("OFF");
    let client = AndroidClient::with_backend(
        Arc::new(MockAndroidBackend::new()),
        Some(off_serial),
        true,
        false,
        false,
        None,
        rt_dir.path().to_path_buf(),
    )
    .with_ilux_runtime(ilux);

    assert_eq!(client.ilux_mode().unwrap(), IluxCutoverMode::Off);
    let acq = client
        .control_lock_op(
            "acquire",
            Some("sess-off"),
            Some("worker-off"),
            None,
            Some(30),
            false,
        )
        .await
        .unwrap();
    assert!(acq.ok);
    assert_eq!(acq.control_epoch, Some(1));

    let rel = client
        .control_lock_op("release", Some("sess-off"), None, None, None, false)
        .await
        .unwrap();
    assert!(rel.ok);

    let (intent, proof) = sample_inputs(250_000);
    let gate = client
        .evaluate_purchase_gate(&intent, &proof, None)
        .unwrap();
    assert!(gate.ok);
    assert_eq!(gate.mode, "off");
    assert_eq!(gate.decision, "allow");
    assert!(gate.shadow.is_none());

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "off mode must never connect over TCP"
    );
}

#[tokio::test]
async fn android_client_shadow_and_primary_live_server_wiring_e2e() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let wal_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let server_v1 = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop-1"));

    // --- Shadow mode: local authority + remote comparison & redacted audit ---
    let shadow_dir = TempDir::new().unwrap();
    let shadow_rt = IluxRuntime::from_config(IluxRuntimeConfig {
        mode: IluxCutoverMode::Shadow,
        addr,
        timeout: Duration::from_millis(2000),
        lease_contract: IluxLeaseWireContract::Main,
    })
    .unwrap();
    let shadow_serial = test_serial("SHADOW");
    let shadow_client = AndroidClient::with_backend(
        Arc::new(MockAndroidBackend::new()),
        Some(shadow_serial),
        true,
        false,
        false,
        None,
        shadow_dir.path().to_path_buf(),
    )
    .with_ilux_runtime(shadow_rt);

    let (intent, proof) = sample_inputs(150_000);
    let req_id = format!("token=secret-abc 900101-1234567 {WAYBILL}");
    let shadow_res = shadow_client
        .evaluate_purchase_gate(&intent, &proof, Some(&req_id))
        .unwrap();
    assert!(shadow_res.ok);
    assert_eq!(shadow_res.mode, "shadow");
    assert_eq!(shadow_res.shadow.as_deref(), Some("agreed"));
    assert!(shadow_res.audit.contains(WAYBILL));
    assert!(!shadow_res.audit.contains("secret-abc"));
    assert!(!shadow_res.audit.contains("900101"));

    // Shadow control_lock_op stays local only (does not consume remote token 1)
    let shadow_acq = shadow_client
        .control_lock_op(
            "acquire",
            Some("sess-shadow"),
            Some("shadow-w"),
            None,
            Some(30),
            false,
        )
        .await
        .unwrap();
    assert!(shadow_acq.ok);
    let _ = shadow_client
        .control_lock_op("release", Some("sess-shadow"), None, None, None, false)
        .await
        .unwrap();

    // --- Primary mode: real purchase gates + persistent ADB fencing across restart ---
    let primary_dir_a = TempDir::new().unwrap();
    let primary_dir_b = TempDir::new().unwrap();
    let primary_serial = test_serial("PRIMARY");
    let make_primary = |dir: &Path| {
        let rt = IluxRuntime::from_config(IluxRuntimeConfig {
            mode: IluxCutoverMode::Primary,
            addr,
            timeout: Duration::from_millis(2000),
            lease_contract: IluxLeaseWireContract::Main,
        })
        .unwrap();
        AndroidClient::with_backend(
            Arc::new(MockAndroidBackend::new()),
            Some(primary_serial.clone()),
            true,
            false,
            false,
            None,
            dir.to_path_buf(),
        )
        .with_ilux_runtime(rt)
    };

    let client_a = make_primary(primary_dir_a.path());
    let client_b = make_primary(primary_dir_b.path());

    // Exact 1-won Allow
    let allow = client_a
        .evaluate_purchase_gate(&intent, &proof, None)
        .unwrap();
    assert!(allow.ok);
    assert_eq!(allow.decision, "allow");

    // +1 won / -1 won -> AmountMismatch
    let mut plus_one = proof.clone();
    plus_one.button_amount_won = Some(150_001);
    let res_plus = client_a
        .evaluate_purchase_gate(&intent, &plus_one, None)
        .unwrap();
    assert!(!res_plus.ok);
    assert!(res_plus.is_policy);
    assert_eq!(res_plus.block_reason.as_deref(), Some("amount_mismatch"));

    let mut minus_one = proof.clone();
    minus_one.button_amount_won = Some(149_999);
    let res_minus = client_a
        .evaluate_purchase_gate(&intent, &minus_one, None)
        .unwrap();
    assert!(!res_minus.ok);
    assert_eq!(res_minus.block_reason.as_deref(), Some("amount_mismatch"));

    // Unassigned buyer -> UnassignedBuyer
    let mut unassigned_intent = intent.clone();
    let mut unassigned_proof = proof.clone();
    unassigned_intent.buyer_id = "unassigned_buyer_x".to_string();
    unassigned_proof.buyer_id = "unassigned_buyer_x".to_string();
    let res_buyer = client_a
        .evaluate_purchase_gate(&unassigned_intent, &unassigned_proof, None)
        .unwrap();
    assert!(!res_buyer.ok);
    assert_eq!(res_buyer.block_reason.as_deref(), Some("unassigned_buyer"));

    // Real persistent ADB lease Fencing Token (1 -> Busy -> restart -> Busy -> release -> 2)
    let acq_1 = client_a
        .control_lock_op(
            "acquire",
            Some("sess-a"),
            Some("worker-a"),
            Some("live"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert!(acq_1.ok);
    assert_eq!(acq_1.control_epoch, Some(1));

    let busy_1 = client_b
        .control_lock_op(
            "acquire",
            Some("sess-b"),
            Some("worker-b"),
            Some("live"),
            Some(60),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(busy_1.code(), "CONTROL_LOCKED");

    // Cleanly stop server v1 (exit 0) and restart server v2 on the same WAL data dir
    server_v1.shutdown_cleanly();
    let server_v2 = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop-2"));

    // Still busy after restart
    let busy_after_restart = client_b
        .control_lock_op(
            "acquire",
            Some("sess-b"),
            Some("worker-b"),
            Some("live"),
            Some(60),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(busy_after_restart.code(), "CONTROL_LOCKED");

    // Client A releases token 1 against restarted server
    let rel_1 = client_a
        .control_lock_op("release", Some("sess-a"), None, None, None, false)
        .await
        .unwrap();
    assert!(rel_1.ok);
    assert_eq!(rel_1.control_epoch, Some(1));

    // Client B now acquires fencing token 2!
    let acq_2 = client_b
        .control_lock_op(
            "acquire",
            Some("sess-b"),
            Some("worker-b"),
            Some("live"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert!(acq_2.ok);
    assert_eq!(acq_2.control_epoch, Some(2));

    // Client B releases token 2 cleanly
    let rel_2 = client_b
        .control_lock_op("release", Some("sess-b"), None, None, None, false)
        .await
        .unwrap();
    assert!(rel_2.ok);
    assert_eq!(rel_2.control_epoch, Some(2));

    server_v2.shutdown_cleanly();
}

#[tokio::test]
async fn android_client_corrupt_ilux_lease_receipt_fails_closed() {
    let rt_dir = TempDir::new().unwrap();
    let control_dir = rt_dir.path().join("mock-control");
    fs::create_dir_all(&control_dir).unwrap();
    fs::write(control_dir.join("ilux_lease.json"), b"{corrupt json").unwrap();

    let primary_rt = IluxRuntime::from_config(IluxRuntimeConfig {
        mode: IluxCutoverMode::Primary,
        addr: "127.0.0.1:18790".parse().unwrap(),
        timeout: Duration::from_millis(500),
        lease_contract: IluxLeaseWireContract::Main,
    })
    .unwrap();
    let corrupt_serial = test_serial("CORRUPT");
    let client = AndroidClient::with_backend(
        Arc::new(MockAndroidBackend::new()),
        Some(corrupt_serial),
        true,
        false,
        false,
        None,
        rt_dir.path().to_path_buf(),
    )
    .with_ilux_runtime(primary_rt);

    let err_status = client
        .control_lock_op("status", Some("sess-a"), None, None, None, false)
        .await
        .unwrap_err();
    assert_eq!(err_status.code(), "CORRUPT_ILUX_LEASE");

    let err_release = client
        .control_lock_op("release", Some("sess-a"), None, None, None, false)
        .await
        .unwrap_err();
    assert_eq!(err_release.code(), "CORRUPT_ILUX_LEASE");
}
