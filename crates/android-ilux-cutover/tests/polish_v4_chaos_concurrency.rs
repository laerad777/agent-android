#![forbid(unsafe_code)]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Barrier, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use android_ilux_cutover::{
    cutover::{
        local_evaluate_purchase_gate, AdbLease, AdbLeaseCutoverRouter, AdbLeaseRequest,
        CutoverMode, LeaseError, LeaseGrant, LeaseWireContract, LocalAdbLeases, Product,
        PurchaseBlock, PurchaseCutoverRouter, PurchaseDecision, PurchaseIntent, PurchaseProof,
        ShadowObservation, DEFAULT_PURCHASE_CARD,
    },
    http_client::{ClientError, IluxClient, RequestId},
    redaction::redact,
    runtime::{IluxRuntime, IluxRuntimeConfig},
};

const DEFAULT_SERVER_BIN: &str = "/Users/jerome/.local/bin/ilux-core-server";
const WAYBILL: &str = "60249-9434-7809";

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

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
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ilux-android-polish-{prefix}-{}-{stamp}-{seq}",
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

struct LiveServer {
    addr: SocketAddr,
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
            addr,
            shutdown_file,
            child: Some(child),
        };
        let probe = IluxClient::new(addr, Duration::from_millis(500)).unwrap();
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

struct PanicLocalLeases;

impl LocalAdbLeases for PanicLocalLeases {
    fn acquire(
        &mut self,
        _: &str,
        _: &str,
        _: u64,
        _: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        panic!("primary mode must never fall back to local acquire")
    }

    fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
        panic!("primary mode must never fall back to local release")
    }
}

fn sample_checkout(amount: i64) -> (PurchaseIntent<'static>, PurchaseProof<'static>) {
    let product = Product {
        model_key: "S21+",
        name: "갤럭시",
    };
    let quantity = NonZeroU32::MIN;
    let intent = PurchaseIntent {
        order_key: "polish-v4-order",
        buyer_id: "reflexion",
        product,
        option_color: "black",
        quantity,
        random_address: "서울시 강남구 테헤란로 999",
        safe_phone: "0507-0000-1234",
        target_amount_won: amount,
        exact_amount_card_override: None,
    };
    let proof = PurchaseProof {
        buyer_id: "reflexion",
        product: Some(product),
        option_color: Some("black"),
        quantity: Some(quantity),
        address: Some("서울시 강남구 테헤란로 999"),
        safe_phone: Some("0507-0000-1234"),
        button_amount_won: Some(amount),
        card: Some(DEFAULT_PURCHASE_CARD),
    };
    (intent, proof)
}

fn no_local(_: &PurchaseIntent<'_>, _: &PurchaseProof<'_>) -> PurchaseDecision {
    panic!("primary must not invoke local fallback")
}

/// Fault-injecting TCP stub that counts total accepted connections to prove
/// ZERO automatic retries on mutating lease RPCs and purchase gates.
fn spawn_fault_stub(
    handler: impl Fn(&mut std::net::TcpStream) + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let mut req_buf = [0u8; 4096];
                    let _ = stream.read(&mut req_buf);
                    handler(&mut stream);
                    // Wait briefly to detect any unwanted automatic retry.
                    let retry_deadline = Instant::now() + Duration::from_millis(80);
                    while Instant::now() < retry_deadline {
                        if let Ok((extra, _)) = listener.accept() {
                            hits_clone.fetch_add(1, Ordering::SeqCst);
                            drop(extra);
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, hits, handle)
}

#[test]
fn chaos_slowloris_partial_body_enforces_total_wall_clock_deadline_without_retry() {
    let (addr, hits, handle) = spawn_fault_stub(|stream| {
        let head =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n";
        if stream.write_all(head).is_err() {
            return;
        }
        // Drip 1 byte every 25ms -> would take >1s; 180ms total deadline must cut it off.
        for _ in 0..42 {
            if stream.write_all(b"{").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    });

    let client = IluxClient::new(addr, Duration::from_millis(180)).unwrap();
    let started = Instant::now();
    let router = AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client);
    let err = router
        .acquire(
            AdbLeaseRequest {
                serial: "R3CWCHAOS01",
                owner: "chaos-worker",
                now_ms: 1000,
                ttl_ms: NonZeroU64::new(30_000).unwrap(),
            },
            None,
            &mut PanicLocalLeases,
            |_| {},
        )
        .unwrap_err();
    let elapsed = started.elapsed();

    handle.join().unwrap();
    assert_eq!(err, LeaseError::Unavailable(ClientError::Timeout));
    assert!(
        elapsed < Duration::from_millis(750),
        "total deadline did not bound slowloris body drip: {elapsed:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "mutating acquire_lease must never retry automatically"
    );
}

#[test]
fn chaos_fault_stub_rejects_framing_attacks_409_503_and_never_retries_lease_rpc() {
    let cases: &[(&str, &[u8], ClientError)] = &[
        (
            "duplicate_content_length",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 41\r\nContent-Length: 41\r\n\r\n{\"id\":\"1\",\"ok\":true,\"result\":{\"passed\":true}}",
            ClientError::Protocol,
        ),
        (
            "chunked_transfer_encoding",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            ClientError::Protocol,
        ),
        (
            "truncated_body",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"id\":\"1\",\"ok\":true",
            ClientError::Protocol,
        ),
        (
            "trailing_garbage_after_content_length",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 44\r\n\r\n{\"id\":\"1\",\"ok\":true,\"result\":{\"passed\":true}}TRAILING_GARBAGE",
            ClientError::Protocol,
        ),
        (
            "oversized_body_over_64kib",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n{}",
            ClientError::Protocol,
        ),
        (
            "schema_conflict_409",
            b"HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            ClientError::SchemaConflict,
        ),
        (
            "service_unavailable_503",
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            ClientError::HttpStatus(503),
        ),
    ];

    for (name, raw_resp, expected_err) in cases {
        let payload = raw_resp.to_vec();
        let (addr, hits, handle) = spawn_fault_stub(move |stream| {
            let _ = stream.write_all(&payload);
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });
        let client = IluxClient::new(addr, Duration::from_secs(2)).unwrap();
        let router = AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client);
        let err = router
            .acquire(
                AdbLeaseRequest {
                    serial: "R3CWCHAOS02",
                    owner: "chaos-worker",
                    now_ms: 1000,
                    ttl_ms: NonZeroU64::new(30_000).unwrap(),
                },
                None,
                &mut PanicLocalLeases,
                |_| {},
            )
            .unwrap_err();
        handle.join().unwrap();
        assert_eq!(
            err,
            LeaseError::Unavailable(*expected_err),
            "case={name} unexpected lease error"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "case={name} triggered unexpected retry on mutating lease RPC"
        );

        // Also verify purchase primary rejects trailing garbage / framing faults & shadow stays immune.
        let payload2 = raw_resp.to_vec();
        let (addr2, hits2, handle2) = spawn_fault_stub(move |stream| {
            let _ = stream.write_all(&payload2);
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });
        let client2 = IluxClient::new(addr2, Duration::from_secs(2)).unwrap();
        let (intent, proof) = sample_checkout(100_000);
        let primary_out = PurchaseCutoverRouter::new(CutoverMode::Primary, &client2).evaluate(
            &intent,
            &proof,
            None,
            no_local,
            |_| {},
        );
        handle2.join().unwrap();
        assert_eq!(
            primary_out.decision,
            Err(PurchaseBlock::Unavailable(*expected_err)),
            "case={name} primary purchase must fail closed"
        );
        assert_eq!(hits2.load(Ordering::SeqCst), 1);

        let payload3 = raw_resp.to_vec();
        let (addr3, hits3, handle3) = spawn_fault_stub(move |stream| {
            let _ = stream.write_all(&payload3);
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });
        let client3 = IluxClient::new(addr3, Duration::from_secs(2)).unwrap();
        let shadow_out = PurchaseCutoverRouter::new(CutoverMode::Shadow, &client3).evaluate(
            &intent,
            &proof,
            None,
            local_evaluate_purchase_gate,
            |_| {},
        );
        handle3.join().unwrap();
        assert_eq!(
            shadow_out.decision,
            Ok(()),
            "case={name} shadow must preserve local authority"
        );
        assert_eq!(
            shadow_out.shadow,
            Some(ShadowObservation::Unavailable(*expected_err)),
            "case={name} shadow must report Unavailable"
        );
        assert_eq!(hits3.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn chaos_oversized_headers_over_8kib_rejected_without_retry() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Pad: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        "x".repeat(8200)
    );
    let (addr, hits, handle) = spawn_fault_stub(move |stream| {
        let _ = stream.write_all(raw.as_bytes());
    });
    let client = IluxClient::new(addr, Duration::from_secs(2)).unwrap();
    assert_eq!(client.health(None), Err(ClientError::Protocol));
    handle.join().unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn redaction_hardening_covers_u_fe63_all_22_rrn_separators_nested_secrets_and_waybill() {
    let separators: &[(&str, &str)] = &[
        ("compact", ""),
        ("hyphen", "-"),
        ("u2010", "\u{2010}"),
        ("u2011", "\u{2011}"),
        ("u2012", "\u{2012}"),
        ("u2013", "\u{2013}"),
        ("u2014", "\u{2014}"),
        ("u2015", "\u{2015}"),
        ("u2212", "\u{2212}"),
        ("ufe63_small_hyphen", "\u{fe63}"),
        ("uff0d", "\u{ff0d}"),
        ("tilde", "~"),
        ("u301c", "\u{301c}"),
        ("uff5e", "\u{ff5e}"),
        ("u223c", "\u{223c}"),
        ("u02dc", "\u{02dc}"),
        ("dot", "."),
        ("space", " "),
        ("nbsp", "\u{a0}"),
        ("space_combining_tilde", " \u{0303}"),
        ("nbsp_combining_tilde", "\u{a0}\u{0303}"),
        ("json_escaped_fe63", "\\ufe63"),
        ("json_escaped_u2010", "\\u2010"),
        ("json_escaped_decomposed", "\\u00a0\\u0303"),
    ];
    assert!(separators.len() >= 22);
    for (label, sep) in separators {
        let raw = format!("case 900101{sep}1234567 waybill {WAYBILL}");
        let scrubbed = redact(&raw);
        assert_eq!(
            scrubbed,
            format!("case [REDACTED:RRN] waybill {WAYBILL}"),
            "separator {label} failed redaction"
        );
        assert!(!scrubbed.contains("900101"), "{label}: {scrubbed}");
        assert!(!scrubbed.contains("1234567"), "{label}: {scrubbed}");
        assert!(scrubbed.contains(WAYBILL), "{label}: {scrubbed}");
        assert_eq!(redact(&scrubbed), scrubbed, "{label} not idempotent");
    }

    // Nested & unclosed JSON secrets + Cookie/Authorization + api_key=waybill
    let secret_cases: &[(&str, &str)] = &[
        (&format!("api_key={WAYBILL}"), "api_key=[REDACTED]"),
        (
            &format!("Cookie: sid=topsecret; theme=dark {WAYBILL}"),
            &format!("Cookie: [REDACTED] {WAYBILL}"),
        ),
        (
            &format!("Authorization: Bearer topsecret {WAYBILL}"),
            &format!("Authorization: [REDACTED] {WAYBILL}"),
        ),
        (
            &format!(r#"{{"token":{{"nested":"{WAYBILL}","deep":[1,2]}},"ok":true}}"#),
            r#"{"token":"[REDACTED]","ok":true}"#,
        ),
        (
            &format!(r#"{{"secret":{{"unclosed":"{WAYBILL}"#),
            r#"{"secret":"[REDACTED]""#,
        ),
        (
            &format!(r#"{{"password":"unclosed-{WAYBILL}"#),
            r#"{"password":"[REDACTED]""#,
        ),
    ];
    for (input, expected) in secret_cases {
        assert_eq!(redact(input), *expected, "input={input}");
    }

    // CRLF / control-character header injection must fail before network I/O
    for bad in [
        "req\r\nX-Injected: 1",
        "req\nX-Injected: 1",
        "req\0null",
        "req\u{2028}sep",
        "req\u{2029}para",
    ] {
        assert_eq!(RequestId::new(bad), Err(ClientError::InvalidRequestId));
    }
}

#[test]
fn concurrency_8_thread_adb_lease_race_against_live_ilux_server() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new("race8");
    let wal_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let server = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop"));

    let runtime = Arc::new(
        IluxRuntime::from_config(IluxRuntimeConfig {
            mode: CutoverMode::Primary,
            addr: server.addr,
            timeout: Duration::from_secs(3),
            lease_contract: LeaseWireContract::Main,
        })
        .unwrap(),
    );

    const THREADS: usize = 8;
    const ROUNDS: usize = 4;

    let active_holders = Arc::new(AtomicUsize::new(0));
    let max_concurrent_holders = Arc::new(AtomicUsize::new(0));
    let observed_tokens: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let stale_lease: Arc<Mutex<Option<AdbLease>>> = Arc::new(Mutex::new(None));

    for round in 0..ROUNDS {
        let barrier = Arc::new(Barrier::new(THREADS));
        let winners = Arc::new(AtomicUsize::new(0));
        let busy_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(THREADS);

        for tid in 0..THREADS {
            let rt = Arc::clone(&runtime);
            let bar = Arc::clone(&barrier);
            let active = Arc::clone(&active_holders);
            let max_active = Arc::clone(&max_concurrent_holders);
            let tokens = Arc::clone(&observed_tokens);
            let winners_c = Arc::clone(&winners);
            let busy_c = Arc::clone(&busy_count);
            let stale_slot = Arc::clone(&stale_lease);

            handles.push(thread::spawn(move || {
                let owner = format!("race-r{round}-t{tid}");
                bar.wait();
                let res = rt.acquire_adb_lease(
                    AdbLeaseRequest {
                        serial: "R3CWRACE801",
                        owner: &owner,
                        now_ms: 0,
                        ttl_ms: NonZeroU64::new(30_000).unwrap(),
                    },
                    None,
                    &mut PanicLocalLeases,
                    |_| {},
                );
                match res {
                    Ok(lease) => {
                        winners_c.fetch_add(1, Ordering::SeqCst);
                        let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(now_active, Ordering::SeqCst);
                        assert_eq!(
                            now_active, 1,
                            "mutual exclusion violated: {now_active} simultaneous holders"
                        );
                        let tok = lease.fencing_token().get();
                        tokens.lock().unwrap().push(tok);
                        // Hold briefly so contenders racing the server definitely hit Busy.
                        thread::sleep(Duration::from_millis(25));
                        active.fetch_sub(1, Ordering::SeqCst);
                        rt.release_adb_lease(&lease, 0, None, &mut PanicLocalLeases, |_| {})
                            .expect("winner must release its own live fencing token");
                        if round == 0 {
                            *stale_slot.lock().unwrap() = Some(lease);
                        }
                    }
                    Err(LeaseError::Busy) => {
                        busy_c.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(other) => {
                        panic!("unexpected race error in round {round} thread {tid}: {other:?}")
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            winners.load(Ordering::SeqCst),
            1,
            "round {round}: exactly 1 winner must acquire the exclusive lease"
        );
        assert_eq!(
            busy_count.load(Ordering::SeqCst),
            THREADS - 1,
            "round {round}: all other 7 threads must observe Busy"
        );
    }

    assert_eq!(max_concurrent_holders.load(Ordering::SeqCst), 1);

    // Tokens must be strictly monotonic: 1, 2, 3, 4
    let tokens = observed_tokens.lock().unwrap().clone();
    assert_eq!(tokens, vec![1, 2, 3, 4]);

    // Stale token 1 from round 0 must be rejected after subsequent rounds.
    let stale = stale_lease.lock().unwrap().take().unwrap();
    assert_eq!(
        runtime.release_adb_lease(&stale, 0, None, &mut PanicLocalLeases, |_| {}),
        Err(LeaseError::StaleToken)
    );

    server.shutdown_cleanly();
}
