#![forbid(unsafe_code)]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use android_ilux_cutover::{
    cutover::{
        local_evaluate_purchase_gate, AdbLease, AdbLeaseCutoverRouter, AdbLeaseRequest,
        CutoverMode, LeaseError, LeaseGrant, LeaseWireContract, LocalAdbLeases, Product,
        PurchaseBlock, PurchaseCutoverRouter, PurchaseIntent, PurchaseProof, ShadowObservation,
        DEFAULT_PURCHASE_CARD,
    },
    http_client::{ClientError, IluxClient, RemoteCode, RequestId},
    json,
    redaction::redact,
    runtime::{
        IluxRuntime, IluxRuntimeConfig, RuntimeConfigError, ENV_ILUX_CORE_ADDR,
        ENV_ILUX_CORE_LEASE_CONTRACT, ENV_ILUX_CORE_MODE, ENV_ILUX_CORE_TIMEOUT_MS,
        ENV_ILUX_CORE_URL,
    },
};

const DEFAULT_SERVER_BIN: &str = "/Users/jerome/.local/bin/ilux-core-server";
const WAYBILL: &str = "60249-9434-7809";

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Deterministic std-only SplitMix64 PRNG.
#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }

    fn chance(&mut self, numerator: usize, denominator: usize) -> bool {
        self.range(denominator) < numerator
    }
}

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
            "ilux-android-v5-{prefix}-{}-{stamp}-{seq}",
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
            .arg("--max-concurrent")
            .arg("32")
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
                "timed out waiting for ilux-core-server at {addr}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = fs::write(&self.shutdown_file, b"shutdown\n");
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + Duration::from_secs(3);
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

/// Strip Rust line/block comments and string/char literals so static code gates inspect only code.
fn strip_rust_comments_and_literals(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut block_depth: usize = 0;
    while i < bytes.len() {
        if block_depth > 0 {
            if bytes.get(i..i + 2) == Some(b"/*") {
                block_depth += 1;
                i += 2;
            } else if bytes.get(i..i + 2) == Some(b"*/") {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"/*") {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal: r#"..."# / br#"..."#
        if (bytes[i] == b'r' || (bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'r')))
            && !i
                .checked_sub(1)
                .is_some_and(|p| bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_')
        {
            let start = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0;
            while bytes.get(start + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if bytes.get(start + hashes) == Some(&b'"') {
                out.push(' ');
                i = start + hashes + 1;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        let mut matched = 0;
                        while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                            matched += 1;
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            break;
                        }
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Normal or byte string literal
        if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        // Char literal (not a lifetime like `'a` or `'static`)
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                // Escaped char literal like `'\n'`, `'\u{...}'`, `'\''`
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    out.push(' ');
                    i = j + 1;
                    continue;
                }
            } else if bytes.get(i + 1).is_some() {
                if let Some(ch) = source[i + 1..].chars().next() {
                    let close = i + 1 + ch.len_utf8();
                    if bytes.get(close) == Some(&b'\'') {
                        out.push(' ');
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn contains_ident(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = ident.as_bytes();
    let mut from = 0;
    while let Some(pos) = code[from..].find(ident) {
        let start = from + pos;
        let end = start + needle.len();
        let left_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let right_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

#[test]
fn static_zero_panic_no_unsafe_no_float_no_deps_gate() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let lib_src = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
    assert!(
        lib_src.contains("#![forbid(unsafe_code)]"),
        "crate root must keep #![forbid(unsafe_code)]"
    );

    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    for forbidden_section in ["[dev-dependencies]", "[build-dependencies]"] {
        assert!(
            !cargo_toml.contains(forbidden_section),
            "android-ilux-cutover must remain 0-external-deps; found {forbidden_section}"
        );
    }
    let mut in_deps = false;
    let mut dep_lines = Vec::new();
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps && !line.is_empty() && !line.starts_with('#') {
            dep_lines.push(line.to_string());
        }
    }
    assert_eq!(
        dep_lines,
        vec!["android-core-platform.workspace = true".to_string()],
        "android-ilux-cutover may depend solely on internal android-core-platform; found {dep_lines:?}"
    );

    let prod_files = [
        "lib.rs",
        "cutover.rs",
        "http_client.rs",
        "json.rs",
        "redaction.rs",
        "runtime.rs",
    ];
    let forbidden_calls = [
        ".unwrap(",
        ".expect(",
        "panic!(",
        "todo!(",
        "unimplemented!(",
        "unreachable!(",
    ];
    for file in prod_files {
        let raw = fs::read_to_string(src_dir.join(file)).unwrap();
        let code = strip_rust_comments_and_literals(&raw);
        for pat in forbidden_calls {
            assert!(
                !code.contains(pat),
                "production src/{file} contains forbidden panic construct `{pat}`"
            );
        }
        assert!(
            !contains_ident(&code, "unsafe"),
            "production src/{file} contains `unsafe`"
        );
        assert!(
            !contains_ident(&code, "f32") && !contains_ident(&code, "f64"),
            "production src/{file} contains floating-point type"
        );
    }
}

#[test]
fn redaction_ilux_edb802f93995_and_gap1_gap8_parity_matrix() {
    let cases: &[(&str, &str)] = &[
        // Escaped JSON `\"`, `\\\"`, `\\\\\"`, nested escaped JSON, and Bearer/Basic inside escaped JSON
        (
            r#"payload="{\"api_key\":\"sk-live-999\",\"password\":\"hunter2\",\"waybill\":\"60249-9434-7809\"}""#,
            r#"payload="{\"api_key\":\"[REDACTED]\",\"password\":\"[REDACTED]\",\"waybill\":\"60249-9434-7809\"}""#,
        ),
        (
            r#"{\"token\":{\"inner\":\"hunter2\"},\"ok\":true}"#,
            r#"{\"token\":\"[REDACTED]\",\"ok\":true}"#,
        ),
        (
            r#"payload="{\"token\":\"a\\\"SECRET\",\"ok\":true}""#,
            r#"payload="{\"token\":\"[REDACTED]\",\"ok\":true}""#,
        ),
        (
            r#"payload="{\"token\":\"end\\\\\",\"waybill\":\"60249-9434-7809\"}""#,
            r#"payload="{\"token\":\"[REDACTED]\",\"waybill\":\"60249-9434-7809\"}""#,
        ),
        (
            r#"payload="{\"msg\":\"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\"}""#,
            r#"payload="{\"msg\":\"Bearer [REDACTED]\"}""#,
        ),
        (
            r#"payload="{\"msg\":\"Basic dXNlcjpwYXNz\"}""#,
            r#"payload="{\"msg\":\"Basic [REDACTED]\"}""#,
        ),
        (
            r#"{\"p\\u0061ssword\":\"hunter2\",\"waybill\":\"60249-9434-7809\"}"#,
            r#"{\"p\\u0061ssword\":\"[REDACTED]\",\"waybill\":\"60249-9434-7809\"}"#,
        ),
        // `token: Bearer <JWT>` & `secret=Basic <b64>`
        (
            "token: Bearer eyJhbGciOiJIUzI1NiJ9.secret 60249-9434-7809",
            "token: [REDACTED] 60249-9434-7809",
        ),
        ("secret=Basic dXNlcjpwYXNz", "secret=[REDACTED]"),
        ("token: Bearer ,foo", "token: [REDACTED] ,foo"),
        // Standalone Bearer/Basic without false-positive prose masking
        (
            "failed auth Bearer eyJhbGciOiJIUzI1NiJ9.secret ok",
            "failed auth Bearer [REDACTED] ok",
        ),
        (
            "header Basic dXNlcjpwYXNz== ok",
            "header Basic [REDACTED] ok",
        ),
        (
            "Basic auth failed; Basic check; Basic error; Basic authentication; Basic Settings",
            "Basic auth failed; Basic check; Basic error; Basic authentication; Basic Settings",
        ),
        // Prefixed credential keys vs non-secret allowlist
        (
            "db_password=hunter2 ssg_api_key=sk-123 jwt_token=tok99 oauth_secret=sec1 tls_private_key=pem",
            "db_password=[REDACTED] ssg_api_key=[REDACTED] jwt_token=[REDACTED] oauth_secret=[REDACTED] tls_private_key=[REDACTED]",
        ),
        (
            "model_key=1316O order_key=ORD-1 lease_key=adb:1 idempotency_key=ID-9 fencing_token=7",
            "model_key=1316O order_key=ORD-1 lease_key=adb:1 idempotency_key=ID-9 fencing_token=7",
        ),
        // Full-width digits `０-９`, full-width `+`, dot-phone
        ("주민번호 ９００１０１-１２３４５６７ 끝", "주민번호 [REDACTED:RRN] 끝"),
        ("연락처 ０１０-１２３４-５６７８ 끝", "연락처 [REDACTED:PHONE] 끝"),
        ("연락처 ＋８２-１０-１２３４-５６７８ 끝", "연락처 [REDACTED:PHONE] 끝"),
        ("연락처 010.1234.5678 끝", "연락처 [REDACTED:PHONE] 끝"),
        ("연락처 ０１０．１２３４．５６７８ 끝", "연락처 [REDACTED:PHONE] 끝"),
        ("연락처 +82.10.1234.5678 끝", "연락처 [REDACTED:PHONE] 끝"),
        // 1..9-digit bank accounts vs BRN preservation
        ("계좌 110-123456789 입금", "계좌 [REDACTED:ACCOUNT] 입금"),
        ("계좌 123-4-567890 입금", "계좌 [REDACTED:ACCOUNT] 입금"),
        ("계좌 123-456789-01-234", "계좌 [REDACTED:ACCOUNT]"),
        ("사업자 123-45-67891", "사업자 123-45-67891"),
        // 15-digit Amex
        ("카드 3782 822463 10005 결제", "카드 [REDACTED:CARD] 결제"),
        ("카드 3412-567890-12345 결제", "카드 [REDACTED:CARD] 결제"),
        ("카드 ３７８２ ８２２４６３ １０００５ 결제", "카드 [REDACTED:CARD] 결제"),
        // U+FE63 + GAP-1 8 extra RRN separators + compound separators
        ("900101\u{fe63}1234567 60249-9434-7809", "[REDACTED:RRN] 60249-9434-7809"),
        ("주민 900101 - 1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{3000}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\t1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101/1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\\1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{200b}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{2000}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{202f}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{205f}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101-\u{0303}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        // Waybill MUST NOT be restored inside secret contexts
        ("Authorization: Bearer 60249-9434-7809", "Authorization: [REDACTED]"),
        ("Cookie: sid=60249-9434-7809", "Cookie: [REDACTED]"),
        ("api_key=60249-9434-7809", "api_key=[REDACTED]"),
        (r#"{"api_key":"60249-9434-7809"}"#, r#"{"api_key":"[REDACTED]"}"#),
        (
            "https://admin:60249-9434-7809@db.internal/app",
            "https://[REDACTED]@db.internal/app",
        ),
        // Adjacent PII + secret / URL idempotence
        (
            "010-1234-5678password=secret",
            "[REDACTED:PHONE]password=[REDACTED]",
        ),
        (
            "a_010-1234-5678http://user:pass@host/p",
            "a_[REDACTED:PHONE]http://[REDACTED]@host/p",
        ),
        (
            "123-45-67891110-123456789110-123456789",
            "[REDACTED:ACCOUNT]",
        ),
        // #113 Red-Team parity vectors (ilux 9381408348b7)
        ("api_key%3DSecretUrlEq1%26ok=1", "api_key%3D[REDACTED]%26ok=1"),
        ("token%3ASecretUrlCol2", "token%3A[REDACTED]"),
        (
            "secretkey=Sec1 accesstoken=Sec2 refreshtoken=Sec3 privatekey=Sec4 clientsecret=Sec5",
            "secretkey=[REDACTED] accesstoken=[REDACTED] refreshtoken=[REDACTED] privatekey=[REDACTED] clientsecret=[REDACTED]",
        ),
        (
            "Authorization: Bearer\r\n eyJhbGciOiJIUzI1NiJ9.SecretObs.sig\r\nstatus=ok",
            "Authorization: [REDACTED]\r\nstatus=ok",
        ),
        ("주민 900101_1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("주민 900101\u{00ad}1234567 확인", "주민 [REDACTED:RRN] 확인"),
        ("연락처 (010) 1234-5678 끝", "연락처 [REDACTED:PHONE] 끝"),
        ("연락처 （０１０） １２３４-５６７８ 끝", "연락처 [REDACTED:PHONE] 끝"),
        (
            "//admin:SecretProtoRel@internal.local/api",
            "//[REDACTED]@internal.local/api",
        ),
        // #257 P3: non-PII mixed ASCII+fullwidth digit run before URL must reset `in_scheme_run`
        (
            "a0１２３４https://user:pass@host/api",
            "a0１２３４https://[REDACTED]@host/api",
        ),
    ];

    for (input, expected) in cases {
        let once = redact(input);
        assert_eq!(once, *expected, "mismatch for input={input:?}");
        let twice = redact(&once);
        assert_eq!(twice, once, "non-idempotent for input={input:?}");
    }

    // >64-byte prefixed key buffer sliding window
    let long_key = format!("{}_api_key=SecretLongKey99", "a".repeat(60));
    let long_redacted = redact(&long_key);
    assert!(
        !long_redacted.contains("SecretLongKey99"),
        "{long_redacted}"
    );
    assert_eq!(redact(&long_redacted), long_redacted);

    // #207 #4, #200 #3, & #251 P3: RequestId::new never leaks #113 secrets/PII, reassembled RRN,
    // or chained `900101!1234567api_key=TopSecret999`
    for (raw, forbidden) in [
        ("api_key%3DAND_SECRET_1", "AND_SECRET_1"),
        ("secretkey=AND_SECRET_2", "AND_SECRET_2"),
        ("(010) 1234-5678", "1234"),
        ("//admin:AND_SECRET_4@internal.local/api", "AND_SECRET_4"),
        ("900101!1234567", "1234567"),
        ("900101!1234567api_key=TopSecret999", "TopSecret999"),
        ("900101!1234567api_key=TopSecret999", "1234567"),
        ("900101?1234567db_password=SecretChain88", "SecretChain88"),
    ] {
        let id = RequestId::new(raw).unwrap();
        assert!(
            !id.as_str().contains(forbidden),
            "RequestId leaked {forbidden:?} from {raw:?} -> {:?}",
            id.as_str()
        );
        assert_eq!(RequestId::new(id.as_str()).unwrap(), id);
    }
}

fn drain_http_request(stream: &mut TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let content_len: usize = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + content_len {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[test]
fn wire_contract_gap9_gap12_parity_gate() {
    // GAP-12: RequestId preserves safe tokens, sanitizes unsafe visible chars, rejects control chars.
    assert_eq!(RequestId::new("req-123").unwrap().as_str(), "req-123");
    assert_eq!(
        RequestId::new("req-한글-123").unwrap().as_str(),
        "req-__-123"
    );
    assert_eq!(
        RequestId::new("ok status=200 60249-9434-7809")
            .unwrap()
            .as_str(),
        "ok_status_200_60249-9434-7809"
    );
    let scrubbed = RequestId::new("api_key=secret 900101 - 1234567 60249-9434-7809").unwrap();
    assert_eq!(
        scrubbed.as_str(),
        "api_key_[REDACTED]_[REDACTED:RRN]_60249-9434-7809"
    );
    assert_eq!(RequestId::new(scrubbed.as_str()).unwrap(), scrubbed);

    // GAP-9: Missing X-Ilux-Schema-Version on 200 /rpc is rejected with SchemaConflict.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drain_http_request(&mut stream);
        let body = r#"{"id":"1","ok":true,"result":{"passed":true}}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(raw.as_bytes());
    });
    let client = IluxClient::new(addr, Duration::from_secs(1)).unwrap();
    let product = Product {
        model_key: "S21+",
        name: "갤럭시",
    };
    let intent = PurchaseIntent {
        order_key: "order-gap9",
        buyer_id: "reflexion",
        product,
        option_color: "black",
        quantity: NonZeroU32::MIN,
        random_address: "addr",
        safe_phone: "0507-1111-2222",
        target_amount_won: 1000,
        exact_amount_card_override: None,
    };
    let proof = PurchaseProof {
        buyer_id: "reflexion",
        product: Some(product),
        option_color: Some("black"),
        quantity: Some(NonZeroU32::MIN),
        address: Some("addr"),
        safe_phone: Some("0507-1111-2222"),
        button_amount_won: Some(1000),
        card: Some(DEFAULT_PURCHASE_CARD),
    };
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        local_evaluate_purchase_gate,
        |_| {},
    );
    assert_eq!(
        outcome.decision,
        Err(PurchaseBlock::Unavailable(ClientError::SchemaConflict))
    );
    handle.join().unwrap();

    // #193 #2 / #207 #15: Missing X-Ilux-Schema-Version on 200 /healthz is also rejected with SchemaConflict.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drain_http_request(&mut stream);
        let body = r#"{"ok":true,"schema_version":1,"status":"healthy"}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(raw.as_bytes());
    });
    let client = IluxClient::new(addr, Duration::from_secs(1)).unwrap();
    assert_eq!(client.health(None), Err(ClientError::SchemaConflict));
    handle.join().unwrap();
}

#[test]
fn wave2_hardening_runtime_env_keys_phones_invisible_and_shadow_invalid_params() {
    use std::{collections::BTreeMap, num::NonZeroU64};

    let lookup = |pairs: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    // #207 #8 & #9: strict fail-closed env parsing (no silent downgrade on empty/whitespace/uppercase)
    for bad_mode in ["", "   ", "\t\n", "OFF", "  off  ", "PRIMARY", "Shadow\n"] {
        assert_eq!(
            IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_MODE, bad_mode)])),
            Err(RuntimeConfigError::InvalidMode),
            "bad_mode={bad_mode:?}"
        );
    }
    for bad_addr in ["", "   ", " 127.0.0.1:18790 ", "127.0.0.1:18790\n"] {
        assert_eq!(
            IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_ADDR, bad_addr)])),
            Err(RuntimeConfigError::InvalidAddr),
            "bad_addr={bad_addr:?}"
        );
    }
    for bad_timeout in ["", "   ", " 2000 ", "+2000", "0", "-5"] {
        assert_eq!(
            IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_TIMEOUT_MS, bad_timeout)])),
            Err(RuntimeConfigError::InvalidTimeout),
            "bad_timeout={bad_timeout:?}"
        );
    }
    for bad_contract in ["", "   ", "MAIN", " main ", "specified"] {
        assert_eq!(
            IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_LEASE_CONTRACT, bad_contract)])),
            Err(RuntimeConfigError::InvalidLeaseContract),
            "bad_contract={bad_contract:?}"
        );
    }
    assert!(LeaseWireContract::Main.is_v1_canonical());
    assert!(!LeaseWireContract::Specified.is_v1_canonical());

    // #206 #7: ILUX_CORE_URL support alongside ILUX_CORE_ADDR
    let cfg_v4 =
        IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_URL, "http://127.0.0.1:18791")]))
            .unwrap();
    assert_eq!(cfg_v4.addr, "127.0.0.1:18791".parse().unwrap());
    let cfg_v4_slash =
        IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_URL, "http://127.0.0.1:18792/")]))
            .unwrap();
    assert_eq!(cfg_v4_slash.addr, "127.0.0.1:18792".parse().unwrap());
    let cfg_v6 =
        IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_URL, "http://[::1]:18793")]))
            .unwrap();
    assert_eq!(cfg_v6.addr, "[::1]:18793".parse().unwrap());
    let cfg_both_match = IluxRuntimeConfig::from_lookup(lookup(&[
        (ENV_ILUX_CORE_ADDR, "127.0.0.1:18794"),
        (ENV_ILUX_CORE_URL, "http://127.0.0.1:18794"),
    ]))
    .unwrap();
    assert_eq!(cfg_both_match.addr, "127.0.0.1:18794".parse().unwrap());
    assert_eq!(
        IluxRuntimeConfig::from_lookup(lookup(&[
            (ENV_ILUX_CORE_ADDR, "127.0.0.1:18794"),
            (ENV_ILUX_CORE_URL, "http://127.0.0.1:18795"),
        ])),
        Err(RuntimeConfigError::InvalidAddr)
    );
    for bad_url in [
        "",
        "   ",
        "http://localhost:18790",
        "https://127.0.0.1:18790",
        "http://127.0.0.1:18790/rpc",
        "http://user@127.0.0.1:18790",
    ] {
        assert_eq!(
            IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_URL, bad_url)])),
            Err(RuntimeConfigError::InvalidAddr),
            "bad_url={bad_url:?}"
        );
    }
    assert_eq!(
        IluxRuntimeConfig::from_lookup(lookup(&[(ENV_ILUX_CORE_URL, "http://10.0.0.1:18790")])),
        Err(RuntimeConfigError::Client(ClientError::NonLoopback))
    );

    // #199 #1 & #180: invalid order_key/model_key, invisible Unicode, and real-mobile bypasses
    let base_prod = Product {
        model_key: "SM-S931N",
        name: "갤럭시 S25",
    };
    let make_valid = || {
        (
            PurchaseIntent {
                order_key: "ORD-1",
                buyer_id: "jiyoung_c",
                product: base_prod,
                option_color: "black",
                quantity: NonZeroU32::MIN,
                random_address: "서울 강남구",
                safe_phone: "0507-1234-5678",
                target_amount_won: 100_000,
                exact_amount_card_override: None,
            },
            PurchaseProof {
                buyer_id: "jiyoung_c",
                product: Some(base_prod),
                option_color: Some("black"),
                quantity: Some(NonZeroU32::MIN),
                address: Some("서울 강남구"),
                safe_phone: Some("0507-1234-5678"),
                button_amount_won: Some(100_000),
                card: Some("kb_alt_card"),
            },
        )
    };

    for bad_key in [
        "",
        " ",
        "ORD 1",
        "ORD\u{200b}1",
        "ORD\u{2800}1",
        "ORD\u{feff}1",
    ] {
        let (mut intent, proof) = make_valid();
        intent.order_key = bad_key;
        assert_eq!(
            local_evaluate_purchase_gate(&intent, &proof),
            Err(PurchaseBlock::Unavailable(ClientError::Remote(
                RemoteCode::InvalidParams
            ))),
            "bad_order_key={bad_key:?}"
        );

        let (mut intent2, mut proof2) = make_valid();
        intent2.product.model_key = bad_key;
        proof2.product = Some(intent2.product);
        assert_eq!(
            local_evaluate_purchase_gate(&intent2, &proof2),
            Err(PurchaseBlock::Unavailable(ClientError::Remote(
                RemoteCode::InvalidParams
            ))),
            "bad_model_key={bad_key:?}"
        );
    }

    // Invisible-only card / text rejected as MissingAttestation even for jiyoung_c
    for invis in ["\u{200b}", "\u{feff}", "\u{3164}", "\u{00ad}", "\u{2800}"] {
        let (intent, mut proof) = make_valid();
        proof.card = Some(invis);
        assert_eq!(
            local_evaluate_purchase_gate(&intent, &proof),
            Err(PurchaseBlock::MissingAttestation),
            "invis_card={invis:?}"
        );
    }

    // Real-mobile & non-050* bypass vectors blocked as AttestationMismatch (matching ilux a40574857419)
    for bypass_phone in [
        "0507-0000-1234 / 010-1234-5678",
        "1) 010-1234-5678",
        "001-82-10-1234-5678",
        "002-82-10-1234-5678",
        "00700-82-10-1234-5678",
        "𝟎𝟏𝟎-𝟏𝟐𝟑𝟒-𝟓𝟔𝟕𝟖",
        "٠١٠-١٢٣٤-٥٦٧٨",
        "02-555-1234",
        "070-1234-5678",
        "1588-1234",
        "not-a-phone",
        "0507-123-456",
        "0507-1234-56789",
        "０５０７-１２３４-５６７８",
    ] {
        let (mut intent, mut proof) = make_valid();
        intent.safe_phone = bypass_phone;
        proof.safe_phone = Some(bypass_phone);
        assert_eq!(
            local_evaluate_purchase_gate(&intent, &proof),
            Err(PurchaseBlock::AttestationMismatch),
            "bypass_phone={bypass_phone:?}"
        );
    }

    // #199 #3: ADB serial/owner rejects invisible Unicode
    struct DummyLeases;
    impl LocalAdbLeases for DummyLeases {
        fn acquire(
            &mut self,
            _: &str,
            _: &str,
            _: u64,
            _: NonZeroU64,
        ) -> Result<LeaseGrant, LeaseError> {
            panic!("invalid serial/owner must fail before acquire");
        }
        fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
            Ok(())
        }
    }
    let dummy_client =
        IluxClient::new("127.0.0.1:18790".parse().unwrap(), Duration::from_secs(1)).unwrap();
    let lease_router = AdbLeaseCutoverRouter::new(CutoverMode::Off, &dummy_client);
    for bad_serial in [
        "R3CR\u{200b}409",
        "R3CR\u{feff}409",
        "R3CR\u{2800}409",
        "R3CR\u{fe0f}409",
    ] {
        let err = lease_router
            .acquire(
                AdbLeaseRequest {
                    serial: bad_serial,
                    owner: "worker-1",
                    now_ms: 1000,
                    ttl_ms: NonZeroU64::new(5000).unwrap(),
                },
                None,
                &mut DummyLeases,
                |_| {},
            )
            .unwrap_err();
        assert_eq!(err, LeaseError::InvalidInput, "bad_serial={bad_serial:?}");
        assert!(AdbLease::from_persisted_primary(
            bad_serial,
            "worker-1",
            LeaseGrant {
                fencing_token: NonZeroU64::new(1).unwrap(),
                expires_at_ms: 6000,
            },
            "127.0.0.1:18790".parse().unwrap(),
            LeaseWireContract::Main,
        )
        .is_err());
    }

    // #199 #2: Shadow mode reports Remote(InvalidParams) mismatch as Drift (not Unavailable)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drain_http_request(&mut stream);
        let body = r#"{"id":"1","ok":false,"error":{"code":"invalid_params","message":"bad key"}}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Ilux-Schema-Version: 1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(raw.as_bytes());
    });
    let shadow_client = IluxClient::new(addr, Duration::from_secs(1)).unwrap();
    let (intent, proof) = make_valid();
    let shadow_outcome = PurchaseCutoverRouter::new(CutoverMode::Shadow, &shadow_client).evaluate(
        &intent,
        &proof,
        None,
        |_, _| Ok(()),
        |_| {},
    );
    assert_eq!(
        shadow_outcome.shadow,
        Some(ShadowObservation::Drift {
            local: Ok(()),
            remote: Err(PurchaseBlock::Unavailable(ClientError::Remote(
                RemoteCode::InvalidParams
            ))),
        })
    );
    handle.join().unwrap();
}

fn to_fullwidth_digits(ascii: &str) -> String {
    ascii
        .chars()
        .map(|c| match c {
            '0'..='9' => char::from_u32(0xff10 + (c as u32 - '0' as u32)).unwrap(),
            '+' => '\u{ff0b}',
            '.' => '\u{ff0e}',
            '-' => '\u{ff0d}',
            other => other,
        })
        .collect()
}

#[test]
fn fuzz_redaction_12000_cases_zero_panic_idempotent_zero_pii_leak() {
    let mut rng = SplitMix64::new(0xA11D_0005_F022_0001);

    // Phase A: 4,000 pure adversarial chaos strings -> 0 panics + 100% idempotence
    let chaos_tokens = [
        "\"",
        "'",
        "\\\"",
        "\\\\\\\"",
        "\\\\\\\\",
        "{",
        "}",
        "[",
        "]",
        ":",
        "=",
        ",",
        ";",
        " ",
        "\t",
        "\r\n",
        "\n",
        "\u{2028}",
        "?",
        "&",
        "#",
        "@",
        "://",
        "https://",
        "token",
        "password",
        "db_password",
        "ssg_api_key",
        "api_key",
        "Cookie",
        "Authorization",
        "Bearer",
        "Basic",
        "Basic auth failed",
        "eyJhbGciOiJIUzI1NiJ9.sig",
        "dXNlcjpwYXNz==",
        "010-1234-5678",
        "010.1234.5678",
        "９００１０１-１２３４５６７",
        "900101 - 1234567",
        "900101\u{fe63}1234567",
        "3782 822463 10005",
        "110-123456789",
        "60249-9434-7809",
        "[REDACTED]",
        "[REDACTED:RRN]",
        "한글",
        "📱",
        "model_key=1316O",
        "fencing_token=9",
        "123-45-67891",
        "%70assword",
        "\\u006ben",
        "abc",
        "0",
        "9",
    ];
    for case in 0..4_000 {
        let len = 1 + rng.range(18);
        let mut input = String::new();
        for _ in 0..len {
            input.push_str(rng.pick::<&str>(&chaos_tokens));
        }
        let once = redact(&input);
        let twice = redact(&once);
        assert_eq!(
            twice, once,
            "chaos redaction non-idempotent at case={case} input={input:?} once={once:?} twice={twice:?}"
        );
    }

    // Phase B: 8,000 structured PII/secret injection cases -> 0 panics + 100% idempotence + 0 PII leaks
    let rrn_seps = [
        "",
        "-",
        "\u{2010}",
        "\u{2011}",
        "\u{2012}",
        "\u{2013}",
        "\u{2014}",
        "\u{2015}",
        "\u{2212}",
        "\u{fe63}",
        "\u{ff0d}",
        "~",
        "\u{301c}",
        "\u{ff5e}",
        "\u{223c}",
        "\u{02dc}",
        ".",
        " ",
        "\t",
        "/",
        "\\",
        "\u{00a0}",
        "\u{2000}",
        "\u{200b}",
        "\u{202f}",
        "\u{205f}",
        "\u{3000}",
        " - ",
        " ~ ",
        " / ",
        "-\u{0303}",
        " \u{0303}",
        "\\u2010",
        "\\u00a0\\u0303",
    ];
    let secret_keys = [
        "api_key",
        "ssg_api_key",
        "db_password",
        "jwt_token",
        "oauth_secret",
        "client_secret",
        "access_token",
        "refresh_token",
        "x-api-key",
        "user_session_id",
        "tls_private_key",
    ];
    let phone_prefixes = ["010", "011", "016", "017", "018", "019"];
    let phone_seps = ["-", ".", " ", "\u{2010}", "\u{fe63}"];
    let prefixes = [
        "log ",
        "audit: ",
        "주문 확인 ",
        "status=ok ",
        "model_key=1316O ",
        "Basic auth failed ",
    ];

    for case in 0..8_000 {
        let marker = format!("Z{:08X}", rng.next_u64() as u32);
        let kind = case % 10;
        let (payload, leak_needle, preserve_waybill) = match kind {
            0 => {
                // RRN with random separator (ASCII or full-width)
                let yy = 50 + rng.range(50);
                let mm = 1 + rng.range(12);
                let dd = 1 + rng.range(28);
                let tail = 1_000_000 + rng.range(8_999_999);
                let sep = *rng.pick(&rrn_seps);
                let raw = format!("{yy:02}{mm:02}{dd:02}{sep}{tail:07}");
                let (rendered, needle) = if rng.chance(1, 3) && !sep.starts_with("\\u") {
                    let fw = to_fullwidth_digits(&raw);
                    let fw_tail = to_fullwidth_digits(&format!("{tail:07}"));
                    (fw, fw_tail)
                } else {
                    (raw, format!("{tail:07}"))
                };
                (rendered, needle, true)
            }
            1 => {
                // Domestic / dot / full-width mobile phone
                let pfx = *rng.pick(&phone_prefixes);
                let mid = 1000 + rng.range(8999);
                let end = 1000 + rng.range(8999);
                let sep = *rng.pick(&phone_seps);
                let raw = format!("{pfx}{sep}{mid:04}{sep}{end:04}");
                if rng.chance(1, 3) {
                    let fw = to_fullwidth_digits(&raw);
                    let fw_end = to_fullwidth_digits(&format!("{end:04}"));
                    (fw, fw_end, true)
                } else {
                    (raw, format!("{mid:04}{sep}{end:04}"), true)
                }
            }
            2 => {
                // International +82 mobile phone
                let pfx = &(*rng.pick(&phone_prefixes))[1..];
                let mid = 1000 + rng.range(8999);
                let end = 1000 + rng.range(8999);
                let sep = if rng.chance(1, 2) { "-" } else { "." };
                let raw = format!("+82{sep}{pfx}{sep}{mid:04}{sep}{end:04}");
                (raw, format!("{mid:04}{sep}{end:04}"), true)
            }
            3 => {
                // 16-digit card or 15-digit Amex
                if rng.chance(1, 2) {
                    let a = 4000 + rng.range(5000);
                    let b = 1000 + rng.range(8999);
                    let c = 1000 + rng.range(8999);
                    let d = 1000 + rng.range(8999);
                    let sep = if rng.chance(1, 2) { "-" } else { " " };
                    let raw = format!("{a:04}{sep}{b:04}{sep}{c:04}{sep}{d:04}");
                    (raw, format!("{b:04}{sep}{c:04}"), true)
                } else {
                    let head = if rng.chance(1, 2) { "34" } else { "37" };
                    let p1 = 10 + rng.range(89);
                    let p2 = 100_000 + rng.range(899_999);
                    let p3 = 10_000 + rng.range(89_999);
                    let sep = if rng.chance(1, 2) { " " } else { "-" };
                    let raw = format!("{head}{p1:02}{sep}{p2:06}{sep}{p3:05}");
                    (raw, format!("{p2:06}"), true)
                }
            }
            4 => {
                // Bank account with 1..9-digit segments (including 3-9 and 3-1-6)
                let bank = 100 + rng.range(899);
                if rng.chance(1, 2) {
                    let body = 100_000_000 + rng.range(899_999_999);
                    (format!("{bank:03}-{body:09}"), format!("{body:09}"), true)
                } else {
                    let mid = rng.range(10);
                    let tail = 100_000 + rng.range(899_999);
                    (
                        format!("{bank:03}-{mid}-{tail:06}"),
                        format!("{tail:06}"),
                        true,
                    )
                }
            }
            5 => {
                // Prefixed key=value or token: Bearer <JWT>
                let k = *rng.pick(&secret_keys);
                let secret_val = format!("sec_{marker}");
                if rng.chance(1, 2) {
                    (format!("{k}: Bearer eyJ.{secret_val}"), secret_val, true)
                } else {
                    (format!("{k}={secret_val}"), secret_val, true)
                }
            }
            6 => {
                // Escaped JSON with nested `\\\"` or `\\\\`
                let k = *rng.pick(&secret_keys);
                let secret_val = format!("esc_{marker}");
                let raw = if rng.chance(1, 2) {
                    format!(r#"payload="{{\"{k}\":\"a\\\"{secret_val}\",\"ok\":true}}""#)
                } else {
                    format!(r#"payload="{{\"{k}\":\"{secret_val}\\\\\",\"ok\":true}}""#)
                };
                (raw, secret_val, true)
            }
            7 => {
                // Standalone Bearer or Basic b64
                if rng.chance(1, 2) {
                    let tok = format!("eyJhbGci.{marker}.sig");
                    (format!("auth Bearer {tok}"), tok, true)
                } else {
                    let tok = format!("dXNlcg{marker}==");
                    (format!("auth Basic {tok}"), tok, true)
                }
            }
            8 => {
                // URL userinfo
                let pass = format!("pw_{marker}");
                (
                    format!("https://admin:{pass}@127.0.0.1:8080/api"),
                    pass,
                    true,
                )
            }
            _ => {
                // Header Authorization/Cookie with trailing standalone waybill
                let tok = format!("hdr_{marker}");
                (format!("Authorization: Bearer {tok}"), tok, true)
            }
        };

        let pfx = *rng.pick(&prefixes);
        let input = if preserve_waybill && rng.chance(1, 2) {
            format!("{pfx}{payload} {WAYBILL}")
        } else {
            format!("{pfx}{payload}")
        };
        let once = redact(&input);
        let twice = redact(&once);
        assert_eq!(
            twice, once,
            "structured redaction non-idempotent at case={case} input={input:?} once={once:?}"
        );
        assert!(
            !once.contains(&leak_needle),
            "PII/secret leak at case={case} needle={leak_needle:?} input={input:?} once={once:?}"
        );
        if input.ends_with(WAYBILL) {
            assert!(
                once.contains(WAYBILL),
                "standalone waybill lost at case={case} input={input:?} once={once:?}"
            );
        }
    }
}

#[test]
fn fuzz_json_6000_cases_deep_nesting_surrogates_and_malformed_escapes() {
    // 1. Extreme recursion depth (10,000 deep) -> must fail closed with 0 stack overflow
    let deep_arr = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(!json::validate(&deep_arr));

    let deep_obj = format!("{}{}", r#"{"a":"#.repeat(10_000), "}".repeat(10_000));
    assert!(!json::validate(&deep_obj));

    let deep_alt = format!("{}0{}", r#"[{"a":"#.repeat(5_000), "}]".repeat(5_000));
    assert!(!json::validate(&deep_alt));

    // Exact MAX_DEPTH boundary check: depth 31 passes, depth 32 fails
    let at_31 = format!(
        "{}0{}",
        "[".repeat(json::MAX_DEPTH - 1),
        "]".repeat(json::MAX_DEPTH - 1)
    );
    assert!(json::validate(&at_31));
    let at_32 = format!(
        "{}0{}",
        "[".repeat(json::MAX_DEPTH),
        "]".repeat(json::MAX_DEPTH)
    );
    assert!(!json::validate(&at_32));

    // 2. Surrogate pairs & malformed escapes
    assert_eq!(
        json::parse_string_literal(r#""\uD83D\uDCF1""#).as_deref(),
        Some("📱")
    );
    assert_eq!(
        json::parse_string_literal(r#""\uD800\uDC00""#).as_deref(),
        Some("\u{10000}")
    );
    assert_eq!(
        json::parse_string_literal(r#""\uDBFF\uDFFF""#).as_deref(),
        Some("\u{10FFFF}")
    );
    for malformed in [
        r#""\uD800""#,
        r#""\uDBFF""#,
        r#""\uDC00""#,
        r#""\uDFFF""#,
        r#""\uDC00\uD800""#,
        r#""\uD83D\uD83D""#,
        r#""\uD83D\u0041""#,
        r#""\uD83D\uDC""#,
        r#""\uD83D\"#,
        r#""\u123""#,
        r#""\u123G""#,
        r#""\u한글""#,
        r#""\q""#,
        "\"raw\nnewline\"",
        "\"raw\0nul\"",
        "\"unterminated",
        r#"{"a":1,"a":2}"#,
        r#"{"\u0061":1,"a":2}"#,
        "01",
        "-",
        "1e+",
        "1.",
        "[1,]",
        r#"{"a":1,}"#,
    ] {
        assert!(
            !json::validate(malformed),
            "malformed JSON unexpectedly accepted: {malformed:?}"
        );
    }

    // 3. 6,000 deterministic SplitMix64 malformed/deep/random JSON inputs -> 0 panics
    let mut rng = SplitMix64::new(0x1501_0005_F022_6000);
    let fragments = [
        "{",
        "}",
        "[",
        "]",
        ":",
        ",",
        "\"",
        "\\",
        "\\\"",
        "\\\\",
        "\\n",
        "\\t",
        "\\u",
        "\\u0061",
        "\\uD83D",
        "\\uDCF1",
        "\\uD800",
        "\\uDC00",
        "\\u한글",
        "true",
        "false",
        "null",
        "0",
        "01",
        "-0",
        "-1",
        "1e+9",
        "1e-",
        "1.",
        "999999999999999999999999999999",
        " ",
        "\n",
        "\x00",
        "a",
        "b",
        "한",
        "📱",
    ];
    for case in 0..6_000 {
        let input = match case % 4 {
            0 => {
                // Random deep nesting (depth 1..200)
                let d = 1 + rng.range(200);
                let mut s = String::new();
                let mut closers = Vec::with_capacity(d);
                for _ in 0..d {
                    if rng.chance(1, 2) {
                        s.push('[');
                        closers.push(']');
                    } else {
                        s.push_str(r#"{"k":"#);
                        closers.push('}');
                    }
                }
                s.push_str(rng.pick::<&str>(&["null", "true", "123", r#""\uD83D\uDCF1""#, r#""\uD800""#]));
                for c in closers.into_iter().rev() {
                    s.push(c);
                }
                s
            }
            1 => {
                // Random escape / surrogate torture inside string
                let n = 1 + rng.range(24);
                let mut s = String::from("\"");
                for _ in 0..n {
                    s.push_str(rng.pick::<&str>(&fragments));
                }
                if rng.chance(3, 4) {
                    s.push('"');
                }
                s
            }
            2 => {
                // Random malformed token soup
                let n = 1 + rng.range(32);
                let mut s = String::new();
                for _ in 0..n {
                    s.push_str(rng.pick::<&str>(&fragments));
                }
                s
            }
            _ => {
                // Valid shallow JSON object with unique keys -> must always validate true!
                let n = rng.range(6);
                let mut s = String::from("{");
                for i in 0..n {
                    if i > 0 {
                        s.push(',');
                    }
                    let val = *rng.pick(&[
                        "true",
                        "false",
                        "null",
                        "0",
                        "42",
                        "-7",
                        r#""ok\uD83D\uDCF1""#,
                        r#"[1,2,"x"]"#,
                    ]);
                    s.push_str(&format!(r#""k{i}":{val}"#));
                }
                s.push('}');
                assert!(json::validate(&s), "valid JSON rejected: {s}");
                continue;
            }
        };
        let _ = json::validate(&input);
    }

    // 4. Live loopback TCP check: 10,000-deep JSON response over HTTP fails closed with Protocol
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drain_http_request(&mut stream);
        let body = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Ilux-Schema-Version: 1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(raw.as_bytes());
    });
    let client = IluxClient::new(addr, Duration::from_secs(2)).unwrap();
    assert_eq!(client.health(None), Err(ClientError::Protocol));
    handle.join().unwrap();
}

#[test]
fn differential_fuzz_2048_purchase_cutover_cases_against_live_ilux_server() {
    let Some(bin) = server_bin() else {
        eprintln!("SKIP: ilux-core-server binary not present at {DEFAULT_SERVER_BIN}");
        return;
    };

    let tmp = TempDir::new("diff2048");
    let wal_dir = tmp.path().join("wal");
    let addr = free_loopback_addr();
    let server = LiveServer::spawn(&bin, addr, &wal_dir, tmp.path().join("stop"));

    let runtime = Arc::new(
        IluxRuntime::from_config(IluxRuntimeConfig {
            mode: CutoverMode::Shadow,
            addr: server.addr,
            timeout: Duration::from_secs(3),
            lease_contract: Default::default(),
        })
        .unwrap(),
    );

    const THREADS: usize = 16;
    const CASES_PER_THREAD: usize = 128; // 16 * 128 = 2,048 randomized live differential cases

    let ok_hits = Arc::new(AtomicUsize::new(0));
    let amount_hits = Arc::new(AtomicUsize::new(0));
    let buyer_hits = Arc::new(AtomicUsize::new(0));
    let missing_hits = Arc::new(AtomicUsize::new(0));
    let mismatch_hits = Arc::new(AtomicUsize::new(0));
    let card_hits = Arc::new(AtomicUsize::new(0));
    let jiyoung_alt_ok = Arc::new(AtomicUsize::new(0));
    let real_mobile_blocked = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let runtime = Arc::clone(&runtime);
        let ok_hits = Arc::clone(&ok_hits);
        let amount_hits = Arc::clone(&amount_hits);
        let buyer_hits = Arc::clone(&buyer_hits);
        let missing_hits = Arc::clone(&missing_hits);
        let mismatch_hits = Arc::clone(&mismatch_hits);
        let card_hits = Arc::clone(&card_hits);
        let jiyoung_alt_ok = Arc::clone(&jiyoung_alt_ok);
        let real_mobile_blocked = Arc::clone(&real_mobile_blocked);

        handles.push(thread::spawn(move || {
            let mut rng = SplitMix64::new(0xD1FF_2048_0000_0000 ^ ((tid as u64 + 1) * 0x9E37_79B9));
            let valid_buyers = ["reflexion", "reflex777", "lgdirect", "jiyoung_c"];
            let invalid_buyers = ["unknown_buyer", "admin", "guest"];
            let models = [
                ("SM-S931N", "갤럭시 S25"),
                ("SM-S928N", "갤럭시 S24 울트라"),
                ("1316O", "삼성 공기청정기"),
                ("S21+", "갤럭시 S21+"),
            ];
            let colors = ["티타늄 블랙", "아이스 블루", "실버 쉐도우", "팬텀 바이올렛"];
            let addresses = [
                "서울 강남구 테헤란로 123 101동",
                "경기 성남시 분당구 판교역로 45",
                "부산 해운대구 센텀중앙로 78",
            ];
            let safe_phones = [
                "0507-1234-5678",
                "0508-9876-5432",
                "0504-2222-3333",
                "02-555-1234",
            ];
            let real_mobiles = [
                "010-1234-5678",
                "01012345678",
                "011-234-5678",
                "016.3456.7890",
                "017-4567-8901",
                "018-5678-9012",
                "019-6789-0123",
                "+82-10-1234-5678",
                "0082-10-1234-5678",
                "82-010-1234-5678",
                "０１０-１２３４-５６７８",
            ];
            let alt_cards = [
                "kb_card_1234",
                "hyundai_s21_override",
                "shinhan_alt_8888",
            ];

            for i in 0..CASES_PER_THREAD {
                let order_key = format!("ORD-DIFF-T{tid}-{i:04}");
                let (intent_buyer, proof_buyer) = match rng.range(16) {
                    0 => (*rng.pick(&invalid_buyers), *rng.pick(&valid_buyers)),
                    1 => {
                        let b = *rng.pick(&valid_buyers);
                        let other = *rng.pick(&valid_buyers);
                        (b, other)
                    }
                    _ => {
                        let b = *rng.pick(&valid_buyers);
                        (b, b)
                    }
                };

                let (model_key, prod_name) = *rng.pick(&models);
                let intent_product = Product {
                    model_key,
                    name: prod_name,
                };
                let intent_color = *rng.pick(&colors);
                let intent_qty = NonZeroU32::new(1 + (rng.range(4) as u32)).unwrap();
                let intent_addr = *rng.pick(&addresses);

                let use_real_mobile = rng.chance(1, 7);
                let intent_phone = if use_real_mobile {
                    *rng.pick(&real_mobiles)
                } else {
                    *rng.pick(&safe_phones)
                };

                let target_amount_won: i64 = match rng.range(20) {
                    0 => 0,
                    1 => -100,
                    _ => 10_000 + (rng.range(2_500_000) as i64),
                };

                let button_amount_won: Option<i64> = match rng.range(12) {
                    0 => None,
                    1 => Some(target_amount_won + 1), // +1원 drift test
                    2 => Some(target_amount_won - 1), // -1원 drift test
                    3 => Some(target_amount_won + 100),
                    _ => Some(target_amount_won),
                };

                let exact_amount_card_override: Option<&str> = match rng.range(10) {
                    0 => Some(DEFAULT_PURCHASE_CARD),
                    1 | 2 => Some(*rng.pick(&alt_cards)),
                    3 => Some("   "),
                    _ => None,
                };

                let proof_card: Option<&str> = match rng.range(12) {
                    0 => None,
                    1 => Some("  "),
                    2 | 3 => Some(*rng.pick(&alt_cards)),
                    4 => exact_amount_card_override,
                    _ => Some(DEFAULT_PURCHASE_CARD),
                };

                let proof_product = match rng.range(16) {
                    0 => None,
                    1 => Some(Product {
                        model_key,
                        name: "   ",
                    }),
                    2 => {
                        let (mk2, pn2) = *rng.pick(&models);
                        Some(Product {
                            model_key: mk2,
                            name: pn2,
                        })
                    }
                    _ => Some(intent_product),
                };

                let proof_color = match rng.range(16) {
                    0 => None,
                    1 => Some(" "),
                    2 => Some(*rng.pick(&colors)),
                    _ => Some(intent_color),
                };

                let proof_qty = match rng.range(16) {
                    0 => None,
                    1 => Some(NonZeroU32::new(1 + (rng.range(5) as u32)).unwrap()),
                    _ => Some(intent_qty),
                };

                let proof_addr = match rng.range(16) {
                    0 => None,
                    1 => Some(""),
                    2 => Some(*rng.pick(&addresses)),
                    _ => Some(intent_addr),
                };

                let proof_phone = match rng.range(16) {
                    0 => None,
                    1 => Some(" "),
                    2 => Some(*rng.pick(&safe_phones)),
                    _ => Some(intent_phone),
                };

                let intent = PurchaseIntent {
                    order_key: &order_key,
                    buyer_id: intent_buyer,
                    product: intent_product,
                    option_color: intent_color,
                    quantity: intent_qty,
                    random_address: intent_addr,
                    safe_phone: intent_phone,
                    target_amount_won,
                    exact_amount_card_override,
                };
                let proof = PurchaseProof {
                    buyer_id: proof_buyer,
                    product: proof_product,
                    option_color: proof_color,
                    quantity: proof_qty,
                    address: proof_addr,
                    safe_phone: proof_phone,
                    button_amount_won,
                    card: proof_card,
                };

                let outcome = runtime.evaluate_purchase(
                    &intent,
                    &proof,
                    None,
                    local_evaluate_purchase_gate,
                    |_| {},
                );

                assert_eq!(
                    outcome.shadow,
                    Some(ShadowObservation::Agreed),
                    "DRIFT detected at tid={tid} case={i}: buyer=({intent_buyer:?},{proof_buyer:?}) \
                     amt=({target_amount_won},{button_amount_won:?}) phone=({intent_phone:?},{proof_phone:?}) \
                     override={exact_amount_card_override:?} card={proof_card:?} outcome={outcome:?}"
                );

                match outcome.decision {
                    Ok(()) => {
                        ok_hits.fetch_add(1, Ordering::Relaxed);
                        if intent_buyer == "jiyoung_c"
                            && exact_amount_card_override.is_none()
                            && proof_card != Some(DEFAULT_PURCHASE_CARD)
                        {
                            jiyoung_alt_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(PurchaseBlock::AmountMismatch) => {
                        amount_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(PurchaseBlock::UnassignedBuyer) => {
                        buyer_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(PurchaseBlock::MissingAttestation) => {
                        missing_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(PurchaseBlock::AttestationMismatch) => {
                        mismatch_hits.fetch_add(1, Ordering::Relaxed);
                        if use_real_mobile {
                            real_mobile_blocked.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(PurchaseBlock::WrongCard) => {
                        card_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected local block variant: {other:?}"),
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let total = ok_hits.load(Ordering::Relaxed)
        + amount_hits.load(Ordering::Relaxed)
        + buyer_hits.load(Ordering::Relaxed)
        + missing_hits.load(Ordering::Relaxed)
        + mismatch_hits.load(Ordering::Relaxed)
        + card_hits.load(Ordering::Relaxed);
    assert_eq!(total, THREADS * CASES_PER_THREAD);
    assert!(
        ok_hits.load(Ordering::Relaxed) > 100,
        "insufficient Ok(()) coverage"
    );
    assert!(
        amount_hits.load(Ordering::Relaxed) > 50,
        "insufficient AmountMismatch coverage"
    );
    assert!(
        buyer_hits.load(Ordering::Relaxed) > 50,
        "insufficient UnassignedBuyer coverage"
    );
    assert!(
        missing_hits.load(Ordering::Relaxed) > 50,
        "insufficient MissingAttestation coverage"
    );
    assert!(
        mismatch_hits.load(Ordering::Relaxed) > 50,
        "insufficient AttestationMismatch coverage"
    );
    assert!(
        card_hits.load(Ordering::Relaxed) > 50,
        "insufficient WrongCard coverage"
    );
    assert!(
        jiyoung_alt_ok.load(Ordering::Relaxed) > 5,
        "insufficient JiyoungC non-default card pass coverage"
    );
    assert!(
        real_mobile_blocked.load(Ordering::Relaxed) > 20,
        "insufficient real-mobile 010..019 block coverage"
    );
}

#[test]
fn w4_redaction_r4_25_and_ilux_parity_vectors() {
    let cases: &[(&str, &str)] = &[
        // #69 / #73 / #79: 0082 Korea international mobile prefix
        (
            "연락처 0082-10-1234-5678 확인",
            "연락처 [REDACTED:PHONE] 확인",
        ),
        (
            "연락처 0082 10 1234 5678 확인",
            "연락처 [REDACTED:PHONE] 확인",
        ),
        (
            "연락처 0082-010-1234-5678 확인",
            "연락처 [REDACTED:PHONE] 확인",
        ),
        // #73 / R4-25: zero-width obfuscated phones (ZWNJ/ZWJ/WJ)
        ("010\u{200c}-1234-5678", "[REDACTED:PHONE]"),
        ("010\u{200d}1234\u{2060}5678", "[REDACTED:PHONE]"),
        // #73 / R4-25: Greek & Cyrillic homoglyph & fullwidth Latin secret keys
        ("\u{03b1}pi_key=GREEKAND9999", "\u{03b1}pi_key=[REDACTED]"),
        ("\u{0430}pi_key=CYRILLIC9999", "\u{0430}pi_key=[REDACTED]"),
        (
            "\u{ff41}\u{ff50}\u{ff49}_key=FULLWIDTH99",
            "\u{ff41}\u{ff50}\u{ff49}_key=[REDACTED]",
        ),
        // #73: triple-escaped JSON secret
        (
            r#"{\\\"api_key\\\":\\\"TripleEsc99\\\"}"#,
            r#"{\\\"api_key\\\":\\\"[REDACTED]\\\"}"#,
        ),
        // #73 / #79: chained card+RRN and card+card
        (
            "4111-2222-3333-4444900101-1234567",
            "[REDACTED:CARD][REDACTED:RRN]",
        ),
        (
            "4111-2222-3333-44445555-6666-7777-8888",
            "[REDACTED:CARD][REDACTED:CARD]",
        ),
        // Unclosed quote in Cookie header must NOT leak trailing waybill
        ("Cookie: \"unclosed 60249-9434-7809", "Cookie: [REDACTED]"),
        // Balanced quote in Cookie header preserves trailing waybill
        (
            "Cookie: sid=\"SecVal\" 60249-9434-7809",
            "Cookie: [REDACTED] 60249-9434-7809",
        ),
    ];

    for (input, expected) in cases {
        let once = redact(input);
        assert_eq!(once, *expected, "mismatch for input={input:?}");
        assert_eq!(redact(&once), once, "non-idempotent for input={input:?}");
    }

    // R4-25 & #329 P1 RequestId vectors
    for (raw, forbidden) in [
        ("010\u{200c}-1234-5678", "1234"),
        ("010\u{200d}1234\u{2060}5678", "5678"),
        ("\u{03b1}pi_key=GREEKAND9999", "GREEKAND9999"),
        ("\u{0430}pi_key=CYRILLIC9999", "CYRILLIC9999"),
        ("\u{ff41}\u{ff50}\u{ff49}_key=FULLWIDTH99", "FULLWIDTH99"),
        (r#"\\\"api_key\\\":\\\"TripleEsc99\\\""#, "TripleEsc99"),
        ("900101?1234567apikey = SecVal999", "SecVal999"),
        ("900101?1234567apikey = SecVal999", "1234567"),
        ("4111-2222-3333-4444900101-1234567", "4444"),
        ("4111-2222-3333-4444900101-1234567", "1234567"),
    ] {
        let id = RequestId::new(raw).unwrap();
        assert!(
            !id.as_str().contains(forbidden),
            "RequestId leaked {forbidden:?} from {raw:?} -> {:?}",
            id.as_str()
        );
        assert_eq!(RequestId::new(id.as_str()).unwrap(), id);
    }
}

#[test]
fn w4_purchase_gate_validation_ordering_parity() {
    // Identifier keys (order_key, intent.product.model_key, proof.product.model_key)
    // MUST be validated BEFORE buyer_id allowlist, matching ilux-core-server 406b95a1f6a2+.
    let bad_keys = [
        "",
        " ",
        "ORD 1",
        "ORD\u{200b}1",
        "ORD\u{feff}1",
        "ORD\u{2800}1",
    ];
    for bad in bad_keys {
        for buyer in ["unknown_buyer", "REFLEXION"] {
            let intent_bad_ok = PurchaseIntent {
                order_key: bad,
                buyer_id: buyer,
                product: Product {
                    model_key: "SM-S931N",
                    name: "Galaxy",
                },
                option_color: "black",
                quantity: NonZeroU32::MIN,
                random_address: "Seoul",
                safe_phone: "0507-1234-5678",
                target_amount_won: 50_000,
                exact_amount_card_override: None,
            };
            let proof_ok = PurchaseProof {
                buyer_id: buyer,
                product: Some(Product {
                    model_key: "SM-S931N",
                    name: "Galaxy",
                }),
                option_color: Some("black"),
                quantity: Some(NonZeroU32::MIN),
                address: Some("Seoul"),
                safe_phone: Some("0507-1234-5678"),
                button_amount_won: Some(50_000),
                card: Some(DEFAULT_PURCHASE_CARD),
            };
            assert_eq!(
                local_evaluate_purchase_gate(&intent_bad_ok, &proof_ok),
                Err(PurchaseBlock::Unavailable(ClientError::Remote(
                    RemoteCode::InvalidParams
                ))),
                "expected InvalidParams before UnassignedBuyer for order_key={bad:?}"
            );

            let mut intent_ok = intent_bad_ok;
            intent_ok.order_key = "VALID-ORD-1";
            let mut proof_bad_mk = proof_ok;
            proof_bad_mk.product = Some(Product {
                model_key: bad,
                name: "Galaxy",
            });
            assert_eq!(
                local_evaluate_purchase_gate(&intent_ok, &proof_bad_mk),
                Err(PurchaseBlock::Unavailable(ClientError::Remote(
                    RemoteCode::InvalidParams
                ))),
                "expected InvalidParams before UnassignedBuyer for proof.model_key={bad:?}"
            );
        }
    }
}

#[test]
fn w5_redaction_r4_r5_parity_and_runtime_timeout_cap() {
    // 1. Wave 5 Redactor R4/R5 full vector matrix: 0 leaks + 100% idempotence
    let leak_vectors: &[(&str, &str)] = &[
        ("api_key\u{ff1d}FWEQ9999", "FWEQ9999"),
        ("api_key\u{ff1a}FWCOL9999", "FWCOL9999"),
        ("\u{ff21}\u{ff30}\u{ff29}_\u{ff2b}\u{ff25}\u{ff39}=FWUPPER9999", "FWUPPER9999"),
        (
            r#"\\\\\\\"api_key\\\\\\\":\\\\\\\"QUAD7BS9999\\\\\\\""#,
            "QUAD7BS9999",
        ),
        (
            r#"\\\\\\\\"api_key\\\\\\\\":\\\\\\\\"QUAD8BS9999\\\\\\\\""#,
            "QUAD8BS9999",
        ),
        (
            r#"\\\\\\\\\\\\\\\"api_key\\\\\\\\\\\\\\\":\\\\\\\\\\\\\\\"QUAD15BS9999\\\\\\\\\\\\\\\""#,
            "QUAD15BS9999",
        ),
        (r#"{"api_key"\u003a"UESC9999"}"#, "UESC9999"),
        (r#"api_key\u003dUESCEQ9999"#, "UESCEQ9999"),
        (
            "https://shop.local/?api_key%253DDBL9999%2526token%253ATOK9999%2523frag",
            "DBL9999",
        ),
        (
            "https://shop.local/?api_key%253DDBL9999%2526token%253ATOK9999%2523frag",
            "TOK9999",
        ),
        (
            "B\u{0435}arer eyJhbGciOiJIUzI1NiJ9.CYRBEARER999.sig",
            "CYRBEARER999",
        ),
        (
            "\u{0392}earer eyJhbGciOiJIUzI1NiJ9.GRKBEARER999.sig",
            "GRKBEARER999",
        ),
        ("B\u{0430}sic dXNlcjpwYXNzQ1lS", "dXNlcjpwYXNzQ1lS"),
        (
            "Bea\u{200b}rer eyJhbGciOiJIUzI1NiJ9.ZWSPBEARER999.sig",
            "ZWSPBEARER999",
        ),
        ("t\u{0585}ken=ARM9999", "ARM9999"),
        ("\u{1d41a}\u{1d429}\u{1d422}_key=MATH9999", "MATH9999"),
        ("api\u{034f}_key=CGJ9999", "CGJ9999"),
        (
            "\u{0660}\u{0661}\u{0660}-\u{0661}\u{0662}\u{0663}\u{0664}-\u{0665}\u{0666}\u{0667}\u{0668}",
            "\u{0665}\u{0666}\u{0667}\u{0668}",
        ),
        (
            "\u{1d7ce}\u{1d7cf}\u{1d7ce}-\u{1d7cf}\u{1d7d0}\u{1d7d1}\u{1d7d2}-\u{1d7d3}\u{1d7d4}\u{1d7d5}\u{1d7d6}",
            "\u{1d7d3}\u{1d7d4}\u{1d7d5}\u{1d7d6}",
        ),
    ];

    for (raw, needle) in leak_vectors {
        let once = redact(raw);
        let twice = redact(&once);
        assert!(
            !once.contains(needle),
            "W5 redaction leaked {needle:?} in raw={raw:?} -> once={once:?}"
        );
        assert_eq!(twice, once, "W5 redaction not idempotent on raw={raw:?}");
    }

    // Preservation invariants
    assert_eq!(redact(WAYBILL), WAYBILL);
    assert_eq!(redact("Basic auth failed"), "Basic auth failed");
    assert_eq!(redact("fencing_token=12345"), "fencing_token=12345");

    // 2. #415 P2-2: ILUX_CORE_TIMEOUT_MS upper bound <= 60_000 ms
    assert_eq!(
        android_ilux_cutover::runtime::MAX_ILUX_CORE_TIMEOUT_MS,
        60_000
    );
    let ok_cfg = IluxRuntimeConfig::from_lookup(|k| match k {
        "ILUX_CORE_TIMEOUT_MS" => Some("60000".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(ok_cfg.timeout, Duration::from_millis(60_000));

    for bad_timeout in ["60001", "999999999999", "0", "+1000", "01000"] {
        let err = IluxRuntimeConfig::from_lookup(|k| match k {
            "ILUX_CORE_TIMEOUT_MS" => Some(bad_timeout.to_string()),
            _ => None,
        });
        assert!(
            err.is_err(),
            "expected ILUX_CORE_TIMEOUT_MS={bad_timeout} to be rejected"
        );
    }
}
