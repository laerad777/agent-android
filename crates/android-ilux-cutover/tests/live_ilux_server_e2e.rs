#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fs,
    net::{SocketAddr, TcpListener},
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use android_ilux_cutover::{
    cutover::{
        local_evaluate_purchase_gate, AdbLeaseRequest, AuditOutcome, CutoverMode, LeaseError,
        LeaseGrant, LeaseWireContract, LocalAdbLeases, Product, PurchaseBlock, PurchaseDecision,
        PurchaseIntent, PurchaseOutcome, PurchaseProof, ShadowObservation, DEFAULT_PURCHASE_CARD,
    },
    http_client::{ClientError, RequestId},
    runtime::{
        IluxRuntime, IluxRuntimeConfig, RuntimeConfigError, DEFAULT_ILUX_CORE_ADDR,
        DEFAULT_ILUX_CORE_TIMEOUT_MS, ENV_ILUX_CORE_ADDR, ENV_ILUX_CORE_LEASE_CONTRACT,
        ENV_ILUX_CORE_MODE, ENV_ILUX_CORE_TIMEOUT_MS,
    },
};

const DEFAULT_SERVER_BIN: &str = "/Users/jerome/.local/bin/ilux-core-server";
const WAYBILL: &str = "60249-9434-7809";

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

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

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ilux-android-e2e-{prefix}-{}-{stamp}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

struct LiveIluxServer {
    addr: SocketAddr,
    shutdown_file: PathBuf,
    child: Option<Child>,
}

impl LiveIluxServer {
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
            addr,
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
                    panic!("ilux-core-server exited prematurely: {status}");
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ilux-core-server /healthz on {addr}"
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
                    "expected clean exit 0 from ilux-core-server, got {status}"
                );
                return;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ilux-core-server did not exit within 5s after shutdown file");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for LiveIluxServer {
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

#[derive(Default)]
struct InMemoryLocalLeases {
    active: Option<(String, String, LeaseGrant)>,
    counter: u64,
}

impl LocalAdbLeases for InMemoryLocalLeases {
    fn acquire(
        &mut self,
        key: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        if self
            .active
            .as_ref()
            .is_some_and(|(_, _, grant)| now_ms < grant.expires_at_ms)
        {
            return Err(LeaseError::Busy);
        }
        self.counter += 1;
        let grant = LeaseGrant {
            fencing_token: NonZeroU64::new(self.counter).unwrap(),
            expires_at_ms: now_ms + ttl_ms.get(),
        };
        self.active = Some((key.to_owned(), owner.to_owned(), grant));
        Ok(grant)
    }

    fn release(
        &mut self,
        key: &str,
        owner: &str,
        token: NonZeroU64,
        now_ms: u64,
    ) -> Result<(), LeaseError> {
        if self.active.as_ref().is_some_and(|(k, o, grant)| {
            k == key && o == owner && grant.fencing_token == token && now_ms < grant.expires_at_ms
        }) {
            self.active = None;
            Ok(())
        } else {
            Err(LeaseError::StaleToken)
        }
    }
}

struct PanicLocalLeases;

impl LocalAdbLeases for PanicLocalLeases {
    fn acquire(
        &mut self,
        _: &str,
        _: &str,
        _: u64,
        _: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        panic!("primary mode must never invoke local acquire")
    }

    fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
        panic!("primary mode must never invoke local release")
    }
}

fn sample_checkout(amount: i64) -> (PurchaseIntent<'static>, PurchaseProof<'static>) {
    let product = Product {
        model_key: "S21+",
        name: "갤럭시",
    };
    let quantity = NonZeroU32::MIN;
    let intent = PurchaseIntent {
        order_key: "order-live-e2e-1",
        buyer_id: "reflexion",
        product,
        option_color: "black",
        quantity,
        random_address: "서울시 강남구 테헤란로 123",
        safe_phone: "0507-0000-1234",
        target_amount_won: amount,
        exact_amount_card_override: None,
    };
    let proof = PurchaseProof {
        buyer_id: "reflexion",
        product: Some(product),
        option_color: Some("black"),
        quantity: Some(quantity),
        address: Some("서울시 강남구 테헤란로 123"),
        safe_phone: Some("0507-0000-1234"),
        button_amount_won: Some(amount),
        card: Some(DEFAULT_PURCHASE_CARD),
    };
    (intent, proof)
}

fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| map.get(key).cloned()
}

#[test]
fn runtime_env_defaults_to_off_loopback_and_2000ms() {
    let runtime = IluxRuntime::from_lookup(lookup_from(&[])).unwrap();
    assert_eq!(runtime.mode(), CutoverMode::Off);
    assert_eq!(runtime.addr(), DEFAULT_ILUX_CORE_ADDR.parse().unwrap());
    assert_eq!(
        runtime.timeout(),
        Duration::from_millis(DEFAULT_ILUX_CORE_TIMEOUT_MS)
    );
    assert_eq!(runtime.lease_contract(), LeaseWireContract::Main);
}

#[test]
fn runtime_env_rejects_invalid_mode_timeout_and_non_loopback_addr() {
    assert_eq!(
        IluxRuntime::from_lookup(lookup_from(&[(ENV_ILUX_CORE_MODE, "bogus")])).unwrap_err(),
        RuntimeConfigError::InvalidMode
    );
    assert_eq!(
        IluxRuntime::from_lookup(lookup_from(&[
            (ENV_ILUX_CORE_MODE, "primary"),
            (ENV_ILUX_CORE_ADDR, "10.0.0.5:18790"),
        ]))
        .unwrap_err(),
        RuntimeConfigError::Client(ClientError::NonLoopback)
    );
    assert_eq!(
        IluxRuntime::from_lookup(lookup_from(&[
            (ENV_ILUX_CORE_MODE, "primary"),
            (ENV_ILUX_CORE_ADDR, "localhost:18790"),
        ]))
        .unwrap_err(),
        RuntimeConfigError::InvalidAddr
    );
    assert_eq!(
        IluxRuntime::from_lookup(lookup_from(&[
            (ENV_ILUX_CORE_MODE, "primary"),
            (ENV_ILUX_CORE_TIMEOUT_MS, "0"),
        ]))
        .unwrap_err(),
        RuntimeConfigError::InvalidTimeout
    );
    assert_eq!(
        IluxRuntime::from_lookup(lookup_from(&[
            (ENV_ILUX_CORE_MODE, "primary"),
            (ENV_ILUX_CORE_LEASE_CONTRACT, "v99"),
        ]))
        .unwrap_err(),
        RuntimeConfigError::InvalidLeaseContract
    );
}

#[test]
fn e2e_off_mode_makes_zero_tcp_calls_and_uses_local_authority() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();

    let runtime = IluxRuntime::from_lookup(lookup_from(&[
        (ENV_ILUX_CORE_MODE, "off"),
        (ENV_ILUX_CORE_ADDR, &addr.to_string()),
        (ENV_ILUX_CORE_TIMEOUT_MS, "1500"),
    ]))
    .unwrap();
    assert_eq!(runtime.mode(), CutoverMode::Off);

    let (intent, proof) = sample_checkout(100_000);
    let mut audits = Vec::new();
    let outcome = runtime.evaluate_purchase(
        &intent,
        &proof,
        None,
        local_evaluate_purchase_gate,
        |event| audits.push(event.to_string()),
    );
    assert_eq!(
        outcome,
        PurchaseOutcome {
            decision: Ok(()),
            shadow: None,
        }
    );
    assert_eq!(audits.len(), 1);

    let mut local = InMemoryLocalLeases::default();
    let lease = runtime
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: "R3CR409R71J",
                owner: "worker-off",
                now_ms: 10_000,
                ttl_ms: NonZeroU64::new(30_000).unwrap(),
            },
            None,
            &mut local,
            |_| {},
        )
        .unwrap();
    assert_eq!(lease.fencing_token().get(), 1);
    assert_eq!(
        runtime.release_adb_lease(&lease, 10_050, None, &mut local, |_| {}),
        Ok(())
    );

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "off mode must issue zero TCP connections"
    );
}

#[test]
fn e2e_live_server_shadow_mode_local_authority_comparison_and_redacted_audit() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new("shadow");
    let data_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let server = LiveIluxServer::spawn(&bin, addr, &data_dir, tmp.path().join("stop"));

    let runtime = IluxRuntime::from_lookup(lookup_from(&[
        (ENV_ILUX_CORE_MODE, "shadow"),
        (ENV_ILUX_CORE_ADDR, &server.addr.to_string()),
        (ENV_ILUX_CORE_TIMEOUT_MS, "2000"),
    ]))
    .unwrap();
    assert_eq!(runtime.mode(), CutoverMode::Shadow);

    let req_id = RequestId::new(&format!(
        "api_key=supersecret 900101-1234567 010-2345-6789 {WAYBILL}"
    ))
    .unwrap();

    // 1. Agreement case: local Allow + live server Allow
    let (intent, proof) = sample_checkout(100_000);
    let mut audit_line = String::new();
    let agreed = runtime.evaluate_purchase(
        &intent,
        &proof,
        Some(&req_id),
        local_evaluate_purchase_gate,
        |event| audit_line = event.to_string(),
    );
    assert_eq!(
        agreed,
        PurchaseOutcome {
            decision: Ok(()),
            shadow: Some(ShadowObservation::Agreed),
        }
    );
    assert!(
        audit_line.contains(WAYBILL),
        "waybill must be preserved: {audit_line}"
    );
    assert!(!audit_line.contains("supersecret"), "{audit_line}");
    assert!(!audit_line.contains("900101"), "{audit_line}");
    assert!(!audit_line.contains("010-2345-6789"), "{audit_line}");
    assert!(!audit_line.contains("테헤란로"), "{audit_line}");

    // 2. Drift case: local remains authoritative even when remote disagrees (+1 won)
    let mut proof_plus_one = proof;
    proof_plus_one.button_amount_won = Some(100_001);
    let drift = runtime.evaluate_purchase(
        &intent,
        &proof_plus_one,
        Some(&req_id),
        |_, _| Ok(()),
        |event| {
            assert_eq!(event.mode, CutoverMode::Shadow);
            assert_eq!(
                event.outcome,
                AuditOutcome::Purchase(PurchaseOutcome {
                    decision: Ok(()),
                    shadow: Some(ShadowObservation::Drift {
                        local: Ok(()),
                        remote: Err(PurchaseBlock::AmountMismatch),
                    }),
                })
            );
        },
    );
    assert_eq!(drift.decision, Ok(()));
    assert_eq!(
        drift.shadow,
        Some(ShadowObservation::Drift {
            local: Ok(()),
            remote: Err(PurchaseBlock::AmountMismatch),
        })
    );

    // 3. Shadow ADB lease uses local only (zero remote lease mutation)
    let mut local = InMemoryLocalLeases::default();
    let local_lease = runtime
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: "R3CR409R71J",
                owner: "shadow-worker",
                now_ms: 1000,
                ttl_ms: NonZeroU64::new(30_000).unwrap(),
            },
            Some(&req_id),
            &mut local,
            |_| {},
        )
        .unwrap();
    assert_eq!(local_lease.fencing_token().get(), 1);

    // Verify remote server was untouched by shadow: a primary client still receives token 1.
    let primary = IluxRuntime::from_lookup(lookup_from(&[
        (ENV_ILUX_CORE_MODE, "primary"),
        (ENV_ILUX_CORE_ADDR, &server.addr.to_string()),
        (ENV_ILUX_CORE_TIMEOUT_MS, "2000"),
    ]))
    .unwrap();
    let remote_lease = primary
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: "R3CR409R71J",
                owner: "primary-probe",
                now_ms: 1000,
                ttl_ms: NonZeroU64::new(30_000).unwrap(),
            },
            None,
            &mut PanicLocalLeases,
            |_| {},
        )
        .unwrap();
    assert_eq!(remote_lease.fencing_token().get(), 1);
    assert_eq!(
        primary.release_adb_lease(&remote_lease, 1000, None, &mut PanicLocalLeases, |_| {}),
        Ok(())
    );
    assert_eq!(
        runtime.release_adb_lease(&local_lease, 1010, None, &mut local, |_| {}),
        Ok(())
    );

    server.shutdown_cleanly();
}

#[test]
fn e2e_live_server_primary_purchase_and_persistent_fencing_across_restart() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new("primary");
    let data_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();

    let server_v1 = LiveIluxServer::spawn(&bin, addr, &data_dir, tmp.path().join("stop-1"));

    let runtime = IluxRuntime::from_lookup(lookup_from(&[
        (ENV_ILUX_CORE_MODE, "primary"),
        (ENV_ILUX_CORE_ADDR, &addr.to_string()),
        (ENV_ILUX_CORE_TIMEOUT_MS, "2000"),
    ]))
    .unwrap();
    assert_eq!(runtime.mode(), CutoverMode::Primary);
    assert_eq!(runtime.health(None), Ok(()));

    let no_local = |_: &PurchaseIntent<'_>, _: &PurchaseProof<'_>| -> PurchaseDecision {
        panic!("primary mode must never invoke local fallback")
    };

    // 1. Exact 1-won Allow (naver_pay_line_friends_shinhan_9905)
    let (intent, proof) = sample_checkout(100_000);
    let allow = runtime.evaluate_purchase(&intent, &proof, None, no_local, |_| {});
    assert_eq!(
        allow,
        PurchaseOutcome {
            decision: Ok(()),
            shadow: None,
        }
    );

    // 1b. Real personal mobile number as safe_phone is blocked (AttestationMismatch) by live server & local gate
    let mut mobile_intent = intent;
    let mut mobile_proof = proof;
    mobile_intent.safe_phone = "010-2345-6789";
    mobile_proof.safe_phone = Some("010-2345-6789");
    assert_eq!(
        local_evaluate_purchase_gate(&mobile_intent, &mobile_proof),
        Err(PurchaseBlock::AttestationMismatch)
    );
    let mobile_block =
        runtime.evaluate_purchase(&mobile_intent, &mobile_proof, None, no_local, |_| {});
    assert_eq!(
        mobile_block,
        PurchaseOutcome {
            decision: Err(PurchaseBlock::AttestationMismatch),
            shadow: None,
        }
    );

    // 2. +1 won -> AmountMismatch
    let mut proof_plus = proof;
    proof_plus.button_amount_won = Some(100_001);
    assert_eq!(
        runtime
            .evaluate_purchase(&intent, &proof_plus, None, no_local, |_| {})
            .decision,
        Err(PurchaseBlock::AmountMismatch)
    );

    // 3. -1 won -> AmountMismatch
    let mut proof_minus = proof;
    proof_minus.button_amount_won = Some(99_999);
    assert_eq!(
        runtime
            .evaluate_purchase(&intent, &proof_minus, None, no_local, |_| {})
            .decision,
        Err(PurchaseBlock::AmountMismatch)
    );

    // 4. Unassigned buyer -> UnassignedBuyer
    let mut unassigned_intent = intent;
    let mut unassigned_proof = proof;
    unassigned_intent.buyer_id = "unassigned_stranger";
    unassigned_proof.buyer_id = "unassigned_stranger";
    assert_eq!(
        runtime
            .evaluate_purchase(
                &unassigned_intent,
                &unassigned_proof,
                None,
                no_local,
                |_| {}
            )
            .decision,
        Err(PurchaseBlock::UnassignedBuyer)
    );

    // 5. Real persistent ADB lease Fencing Token (1 -> Busy -> restart -> Busy -> release -> 2)
    let lease_1 = runtime
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: "R3CR409R71J",
                owner: "worker-alpha",
                now_ms: 0,
                ttl_ms: NonZeroU64::new(60_000).unwrap(),
            },
            None,
            &mut PanicLocalLeases,
            |_| {},
        )
        .unwrap();
    assert_eq!(lease_1.lease_key(), "adb:R3CR409R71J");
    assert_eq!(lease_1.fencing_token().get(), 1);

    // Contender gets Busy while token 1 is active
    assert_eq!(
        runtime
            .acquire_adb_lease(
                AdbLeaseRequest {
                    serial: "R3CR409R71J",
                    owner: "worker-beta",
                    now_ms: 0,
                    ttl_ms: NonZeroU64::new(60_000).unwrap(),
                },
                None,
                &mut PanicLocalLeases,
                |_| {},
            )
            .unwrap_err(),
        LeaseError::Busy
    );

    // Cleanly stop Server #1 (exit 0) and restart Server #2 on the same WAL data dir & address
    server_v1.shutdown_cleanly();

    let server_v2 = LiveIluxServer::spawn(&bin, addr, &data_dir, tmp.path().join("stop-2"));
    assert_eq!(runtime.health(None), Ok(()));

    // After restart, token 1 lease is still persisted -> Busy
    assert_eq!(
        runtime
            .acquire_adb_lease(
                AdbLeaseRequest {
                    serial: "R3CR409R71J",
                    owner: "worker-beta",
                    now_ms: 0,
                    ttl_ms: NonZeroU64::new(60_000).unwrap(),
                },
                None,
                &mut PanicLocalLeases,
                |_| {},
            )
            .unwrap_err(),
        LeaseError::Busy
    );

    // Release token 1 against restarted server -> Ok
    assert_eq!(
        runtime.release_adb_lease(&lease_1, 0, None, &mut PanicLocalLeases, |_| {}),
        Ok(())
    );

    // Acquire again -> monotonic Fencing Token 2 persisted across restart
    let lease_2 = runtime
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: "R3CR409R71J",
                owner: "worker-beta",
                now_ms: 0,
                ttl_ms: NonZeroU64::new(60_000).unwrap(),
            },
            None,
            &mut PanicLocalLeases,
            |_| {},
        )
        .unwrap();
    assert_eq!(lease_2.fencing_token().get(), 2);

    // Releasing stale token 1 fails closed with StaleToken
    assert_eq!(
        runtime.release_adb_lease(&lease_1, 0, None, &mut PanicLocalLeases, |_| {}),
        Err(LeaseError::StaleToken)
    );

    // Release token 2 -> Ok
    assert_eq!(
        runtime.release_adb_lease(&lease_2, 0, None, &mut PanicLocalLeases, |_| {}),
        Ok(())
    );

    // Cleanly stop Server #2 (exit 0)
    server_v2.shutdown_cleanly();
}
