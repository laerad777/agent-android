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
    AndroidAction, AndroidClient, ENV_ILUX_CORE_URL, IluxCutoverMode, IluxLeaseWireContract,
    IluxRuntimeConfig, MockAndroidBackend, PurchaseIntentInput, PurchaseProductInput,
    PurchaseProofInput, WaitLockOptions,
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

#[tokio::test]
async fn android_client_primary_mutation_fence_e2e_holder_allowed_foreign_blocked() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    assert_eq!(ENV_ILUX_CORE_URL, "ILUX_CORE_URL");

    let tmp = TempDir::new().unwrap();
    let wal_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let server = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop-fence"));

    let shared_rt_dir = TempDir::new().unwrap();
    let serial = test_serial("FENCE");
    let make_client = || {
        let rt = IluxRuntime::from_config(IluxRuntimeConfig {
            mode: IluxCutoverMode::Primary,
            addr,
            timeout: Duration::from_millis(2000),
            lease_contract: IluxLeaseWireContract::Main,
        })
        .unwrap();
        AndroidClient::with_backend(
            Arc::new(MockAndroidBackend::new()),
            Some(serial.clone()),
            true,
            false,
            false,
            None,
            shared_rt_dir.path().to_path_buf(),
        )
        .with_ilux_runtime(rt)
    };

    let holder = make_client();
    let foreign = make_client();

    // Owner contains invisible ZWSP (must be sanitized so acquire succeeds) + phone PII
    // (must be redacted in any CONTROL_LOCKED / EPOCH_MISMATCH error reflected to other sessions).
    let acq = holder
        .control_lock_op(
            "acquire",
            Some("sess-holder"),
            Some("worker\u{200b}010-9999-8888"),
            Some("checkout"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert!(acq.ok);
    let ep1 = acq.control_epoch.unwrap();
    assert_eq!(ep1, 1);

    // 1. Legitimate holder succeeds with explicit control_epoch = Some(1)
    let act_explicit = holder
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-holder".to_string()),
            control_epoch: Some(ep1),
            ..AndroidAction::default()
        })
        .await
        .unwrap();
    assert_eq!(act_explicit["ok"], true);

    // Respect default 50ms min action interval before second mutation.
    tokio::time::sleep(Duration::from_millis(65)).await;

    // 2. Legitimate holder succeeds with control_epoch = None (observed epoch matches ilux_lease.json)
    let act_observed = holder
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-holder".to_string()),
            control_epoch: None,
            ..AndroidAction::default()
        })
        .await
        .unwrap();
    assert_eq!(act_observed["ok"], true);

    // 3. observe/status reflects active ilux_lease.json for holder and foreign alike
    let st_holder = holder.status(None, Some("sess-holder")).await.unwrap();
    assert_eq!(st_holder["control_lock"]["mine"], true);
    assert_eq!(st_holder["control_lock"]["epoch"], ep1);
    let st_foreign = foreign.status(None, Some("sess-foreign")).await.unwrap();
    assert_eq!(st_foreign["control_lock"]["mine"], false);
    assert_eq!(st_foreign["control_lock"]["epoch"], ep1);

    // 4. Foreign session with control_epoch = None is BLOCKED with CONTROL_LOCKED & redacted owner
    let err_foreign_none = foreign
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-foreign".to_string()),
            control_epoch: None,
            ..AndroidAction::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_foreign_none.code(), "CONTROL_LOCKED");
    assert!(
        !err_foreign_none.to_string().contains("010-9999-8888"),
        "CONTROL_LOCKED leaked raw owner PII: {err_foreign_none}"
    );

    // 5. Foreign anonymous session (session_key = None) is also BLOCKED with CONTROL_LOCKED
    let err_anon = foreign
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: None,
            control_epoch: None,
            ..AndroidAction::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_anon.code(), "CONTROL_LOCKED");

    // 6. Foreign session guessing holder's fencing token is BLOCKED with EPOCH_MISMATCH
    let err_foreign_ep = foreign
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-foreign".to_string()),
            control_epoch: Some(ep1),
            ..AndroidAction::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_foreign_ep.code(), "EPOCH_MISMATCH");
    assert!(!err_foreign_ep.to_string().contains("010-9999-8888"));

    // 7. Holder passing stale/wrong fencing token is BLOCKED with EPOCH_MISMATCH
    let err_wrong_ep = holder
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-holder".to_string()),
            control_epoch: Some(ep1 + 99),
            ..AndroidAction::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_wrong_ep.code(), "EPOCH_MISMATCH");

    // 8. wait_control_lock respects active ilux_lease.json and times out for foreign session
    let wait_res = foreign
        .wait_control_lock(&WaitLockOptions {
            session_key: Some("sess-foreign".to_string()),
            timeout: Some(0.15),
            interval: Some(0.05),
            auto_acquire: false,
            ..WaitLockOptions::default()
        })
        .await
        .unwrap();
    assert!(wait_res.timed_out);
    assert!(!wait_res.acquired);

    // 9. Clean release clears ilux_lease.json -> stale epoch 1 fails closed with EPOCH_MISMATCH
    let rel1 = holder
        .control_lock_op("release", Some("sess-holder"), None, None, None, false)
        .await
        .unwrap();
    assert!(rel1.ok);
    assert_eq!(rel1.control_epoch, Some(ep1));

    let err_stale_after_release = holder
        .act(&AndroidAction {
            action: "press_key".to_string(),
            key: Some("HOME".to_string()),
            session_key: Some("sess-holder".to_string()),
            control_epoch: Some(ep1),
            ..AndroidAction::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_stale_after_release.code(), "EPOCH_MISMATCH");

    // 10. Foreign acquires token 2; E-STOP releases primary lease both locally AND on live server!
    let acq2 = foreign
        .control_lock_op(
            "acquire",
            Some("sess-foreign"),
            Some("worker-foreign"),
            Some("takeover"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert_eq!(acq2.control_epoch, Some(2));

    let estop_res = foreign
        .estop_trigger(Some("fence-test".to_string()), "operator", None)
        .await
        .unwrap();
    assert_eq!(estop_res["ok"], true);
    let st_after_estop = foreign.status(None, Some("sess-foreign")).await.unwrap();
    assert!(st_after_estop["control_lock"].is_null());

    // A fresh unpaused client against the SAME live server immediately acquires token 3,
    // proving E-STOP released the remote ilux-core-server lease as well as ilux_lease.json!
    let clean_rt_dir = TempDir::new().unwrap();
    let clean_rt = IluxRuntime::from_config(IluxRuntimeConfig {
        mode: IluxCutoverMode::Primary,
        addr,
        timeout: Duration::from_millis(2000),
        lease_contract: IluxLeaseWireContract::Main,
    })
    .unwrap();
    let clean_client = AndroidClient::with_backend(
        Arc::new(MockAndroidBackend::new()),
        Some(serial.clone()),
        true,
        false,
        false,
        None,
        clean_rt_dir.path().to_path_buf(),
    )
    .with_ilux_runtime(clean_rt);
    let acq3 = clean_client
        .control_lock_op(
            "acquire",
            Some("sess-clean"),
            Some("worker-clean"),
            Some("post-estop"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert_eq!(acq3.control_epoch, Some(3));
    let _ = clean_client
        .control_lock_op("release", Some("sess-clean"), None, None, None, false)
        .await
        .unwrap();

    // 11. Invalid order_key + unknown buyer -> block_reason == "invalid_params" (NOT "ilux_unavailable")
    // AND shadow mode agrees with live ilux-core-server (0 drifts)!
    let (mut bad_intent, mut bad_proof) = sample_inputs(150_000);
    bad_intent.order_key = "ORD\u{200b}BAD".to_string();
    bad_intent.buyer_id = "unknown_buyer".to_string();
    bad_proof.buyer_id = "unknown_buyer".to_string();
    let gate_primary = clean_client
        .evaluate_purchase_gate(&bad_intent, &bad_proof, None)
        .unwrap();
    assert!(!gate_primary.ok);
    assert_eq!(gate_primary.block_reason.as_deref(), Some("invalid_params"));

    let shadow_rt = IluxRuntime::from_config(IluxRuntimeConfig {
        mode: IluxCutoverMode::Shadow,
        addr,
        timeout: Duration::from_millis(2000),
        lease_contract: IluxLeaseWireContract::Main,
    })
    .unwrap();
    let shadow_client = AndroidClient::with_backend(
        Arc::new(MockAndroidBackend::new()),
        Some(serial),
        true,
        false,
        false,
        None,
        clean_rt_dir.path().to_path_buf(),
    )
    .with_ilux_runtime(shadow_rt);
    let gate_shadow = shadow_client
        .evaluate_purchase_gate(&bad_intent, &bad_proof, None)
        .unwrap();
    assert!(!gate_shadow.ok);
    assert_eq!(gate_shadow.block_reason.as_deref(), Some("invalid_params"));
    assert_eq!(gate_shadow.shadow.as_deref(), Some("agreed"));

    server.shutdown_cleanly();
}
