use std::{
    cell::Cell,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    num::{NonZeroU32, NonZeroU64},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use android_ilux_cutover::{
    cutover::{
        AdbLease, AdbLeaseCutoverRouter, AdbLeaseRequest, AuditOutcome, CutoverMode, LeaseError,
        LeaseGrant, LeaseWireContract, LocalAdbLeases, Product, PurchaseBlock,
        PurchaseCutoverRouter, PurchaseDecision, PurchaseIntent, PurchaseOutcome, PurchaseProof,
        ShadowObservation,
    },
    http_client::{ClientError, IluxClient, RemoteCode, RequestId},
    redaction::redact,
};

const HEALTH: &str = r#"{"ok":true,"schema_version":1,"status":"healthy"}"#;
const PASS: &str = r#"{"id":"1","ok":true,"result":{"passed":true}}"#;
const ACQUIRED: &str = r#"{"id":"1","ok":true,"result":{"fencing_token":1,"expires_at_ms":31000}}"#;
const RELEASED: &str = r#"{"id":"1","ok":true,"result":{"released":true}}"#;
const WAYBILL: &str = "60249-9434-7809";
const BUYER: &str = "reflexion";
const CARD: &str = "naver_pay_line_friends_shinhan_9905";
const TIMEOUT: Duration = Duration::from_secs(3);

macro_rules! gates {
    ($function:ident; $($name:ident: $case:expr),+ $(,)?) => {
        $(#[test] fn $name() { $function($case); })+
    };
}

struct Request {
    line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn read(stream: &mut TcpStream) -> Self {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.ends_with("\r\n"));
        line.truncate(line.len() - 2);
        let mut headers = Vec::new();
        loop {
            let mut header = String::new();
            assert!(reader.read_line(&mut header).unwrap() > 0);
            if header == "\r\n" {
                break;
            }
            let (name, value) = header
                .strip_suffix("\r\n")
                .unwrap()
                .split_once(": ")
                .unwrap();
            headers.push((name.to_owned(), value.to_owned()));
        }
        let mut body = vec![
            0;
            headers
                .iter()
                .find(|(name, _)| name == "Content-Length")
                .map_or(0, |(_, length)| length.parse::<usize>().unwrap())
        ];
        reader.read_exact(&mut body).unwrap();
        Self {
            line,
            headers,
            body: String::from_utf8(body).unwrap(),
        }
    }

    fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
    }

    fn rpc(&self, method: &str) {
        assert_eq!(self.line, "POST /rpc HTTP/1.1");
        assert_eq!(self.header("X-Ilux-Schema-Version"), Some("1"));
        assert_eq!(self.header("Content-Type"), Some("application/json"));
        assert_eq!(self.header("Connection"), Some("close"));
        assert!(
            self.body
                .starts_with(&format!(r#"{{"id":"1","method":"{method}","params":{{"#)),
            "{}",
            self.body
        );
    }
}

fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn serve_on(
    listener: TcpListener,
    action: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (IluxClient, JoinHandle<Request>) {
    serve_timed(listener, TIMEOUT, action)
}

fn serve_timed(
    listener: TcpListener,
    timeout: Duration,
    action: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (IluxClient, JoinHandle<Request>) {
    let client = IluxClient::new(listener.local_addr().unwrap(), timeout).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let start = Instant::now();
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, peer)) => {
                    assert!(peer.ip().is_loopback());
                    break socket;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT =>
                {
                    thread::park_timeout(Duration::from_millis(1));
                }
                Err(e) => panic!("loopback did not accept a request: {e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let request = Request::read(&mut socket);
        action(&mut socket);
        request
    });
    (client, server)
}

fn response(status: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nX-Ilux-Schema-Version: 1\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn respond(status: &str, body: &str) -> (IluxClient, JoinHandle<Request>) {
    let response = response(status, body);
    serve_on(bind(), move |socket| {
        socket.write_all(response.as_bytes()).unwrap()
    })
}

fn respond_on(listener: TcpListener, body: &str) -> (IluxClient, JoinHandle<Request>) {
    let response = response("200 OK", body);
    serve_on(listener, move |socket| {
        socket.write_all(response.as_bytes()).unwrap()
    })
}

fn rpc_error(code: &str) -> String {
    format!(
        r#"{{"id":"1","ok":false,"error":{{"code":"{code}","message":"api_key=never-log-me 주민번호: 900101-1234567","decision":"test"}}}}"#
    )
}

fn checkout(amount: i64) -> (PurchaseIntent<'static>, PurchaseProof<'static>) {
    let product = Product {
        model_key: "S21+",
        name: "갤럭시",
    };
    let quantity = NonZeroU32::MIN;
    let intent = PurchaseIntent {
        order_key: "order-1",
        buyer_id: BUYER,
        product,
        option_color: "black",
        quantity,
        random_address: "private-address",
        safe_phone: "0507-0000-1234",
        target_amount_won: amount,
        exact_amount_card_override: None,
    };
    let proof = PurchaseProof {
        buyer_id: BUYER,
        product: Some(product),
        option_color: Some("black"),
        quantity: Some(quantity),
        address: Some("private-address"),
        safe_phone: Some("0507-0000-1234"),
        button_amount_won: Some(amount),
        card: Some(CARD),
    };
    (intent, proof)
}

fn no_local(_: &PurchaseIntent<'_>, _: &PurchaseProof<'_>) -> PurchaseDecision {
    panic!("primary used its local fallback")
}

fn primary(client: &IluxClient) -> PurchaseOutcome {
    let (intent, proof) = checkout(100);
    PurchaseCutoverRouter::new(CutoverMode::Primary, client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |_| {},
    )
}

fn idle() -> (TcpListener, IluxClient) {
    let listener = bind();
    listener.set_nonblocking(true).unwrap();
    let client = IluxClient::new(listener.local_addr().unwrap(), TIMEOUT).unwrap();
    (listener, client)
}

fn untouched(listener: &TcpListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn primary_exact_wire_contract_for_purchase() {
    let (client, server) = respond("200 OK", PASS);
    assert_eq!(
        primary(&client),
        PurchaseOutcome {
            decision: Ok(()),
            shadow: None
        }
    );
    let request = server.join().unwrap();
    request.rpc("phone_purchase.evaluate_gate");
    assert_eq!(request.header("X-Request-Id"), None);
    assert_eq!(
        request.body,
        concat!(
            r#"{"id":"1","method":"phone_purchase.evaluate_gate","params":{"intent":{"order_key":"order-1","buyer_id":"reflexion","product":{"model_key":"S21+","name":"갤럭시"},"#,
            r#""option_color":"black","quantity":1,"random_address":"private-address","safe_phone":"0507-0000-1234","target_amount_won":100},"proof":{"buyer_id":"reflexion","#,
            r#""product":{"model_key":"S21+","name":"갤럭시"},"option_color":"black","quantity":1,"address":"private-address","safe_phone":"0507-0000-1234","#,
            r#""button_amount_won":100,"card":"naver_pay_line_friends_shinhan_9905"}}}"#,
        )
    );
}

#[test]
fn health_method_path_host_and_correlation() {
    let listener = bind();
    let host = listener.local_addr().unwrap().to_string();
    let (client, server) = respond_on(listener, HEALTH);
    assert_eq!(
        client.health(Some(&RequestId::new(" test-42 ").unwrap())),
        Ok(())
    );
    let request = server.join().unwrap();
    assert_eq!(request.line, "GET /healthz HTTP/1.1");
    assert_eq!(request.header("Host"), Some(host.as_str()));
    assert_eq!(request.header("X-Request-Id"), Some("test-42"));
    assert_eq!(request.header("Content-Length"), None);
    assert_eq!(request.header("Content-Type"), None);
    assert_eq!(request.body, "");
}

#[test]
fn health_supports_ipv6_loopback() {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let (client, server) = respond_on(listener, HEALTH);
    assert_eq!(client.health(None), Ok(()));
    assert_eq!(server.join().unwrap().header("Host"), Some(host.as_str()));
}

#[test]
fn endpoint_accepts_other_ipv4_loopback_addresses() {
    let endpoint: SocketAddr = "127.0.0.2:7221".parse().unwrap();
    assert!(IluxClient::new(endpoint, TIMEOUT).is_ok());
}

fn health_wire((body, expected): (&str, Result<(), ClientError>)) {
    let (client, server) = respond("200 OK", body);
    assert_eq!(client.health(None), expected);
    assert_eq!(server.join().unwrap().line, "GET /healthz HTTP/1.1");
}

gates!(health_wire;
    health_order_independent: (r#"{ "status":"healthy", "schema_version":1, "ok":true }"#, Ok(())),
    health_escape_in_status: (r#"{"ok":true,"schema_version":1,"status":"h\u0065althy"}"#, Ok(())),
    health_extra_future_field: (r#"{"ok":true,"schema_version":1,"status":"healthy","meta":[{"x":null},-23.55e+7]}"#, Ok(())),
    health_schema_two: (r#"{"ok":true,"schema_version":2,"status":"healthy"}"#, Err(ClientError::SchemaConflict)),
    health_schema_zero: (r#"{"ok":true,"schema_version":0,"status":"healthy"}"#, Err(ClientError::SchemaConflict)),
    health_schema_string: (r#"{"ok":true,"schema_version":"1","status":"healthy"}"#, Err(ClientError::Protocol)),
    health_schema_exp: (r#"{"ok":true,"schema_version":1e0,"status":"healthy"}"#, Err(ClientError::Protocol)),
    health_schema_missing: (r#"{"ok":true,"status":"healthy"}"#, Err(ClientError::Protocol)),
    health_status_missing: (r#"{"ok":true,"schema_version":1}"#, Err(ClientError::Protocol)),
    health_status_uppercase: (r#"{"ok":true,"schema_version":1,"status":"Healthy"}"#, Err(ClientError::Protocol)),
    health_degraded: (r#"{"ok":true,"schema_version":1,"status":"degraded"}"#, Err(ClientError::Protocol)),
    health_false: (r#"{"ok":false,"schema_version":1,"status":"healthy"}"#, Err(ClientError::Protocol)),
    health_ok_numeric: (r#"{"ok":1,"schema_version":1,"status":"healthy"}"#, Err(ClientError::Protocol)),
    health_duplicate_status: (r#"{"ok":true,"schema_version":1,"status":"degraded","status":"healthy"}"#, Err(ClientError::Protocol)),
    health_array: (r#"[{"ok":true,"schema_version":1,"status":"healthy"}]"#, Err(ClientError::Protocol)),
    health_empty: ("", Err(ClientError::Protocol)),
);

fn non_loopback(address: &str) {
    assert_eq!(
        IluxClient::new(address.parse().unwrap(), TIMEOUT).unwrap_err(),
        ClientError::NonLoopback
    );
}

gates!(non_loopback;
    rejects_ipv4_any: "0.0.0.0:8080",
    rejects_ipv6_any: "[::]:8080",
    rejects_private_10: "10.0.0.1:8080",
    rejects_private_172: "172.16.0.1:8080",
    rejects_private_192: "192.168.1.1:8080",
    rejects_public_ipv4: "203.0.113.7:8080",
    rejects_public_ipv6: "[2001:db8::127:1]:8080",
    rejects_link_local_ipv4: "169.254.0.1:8080",
    rejects_link_local_ipv6: "[fe80::1]:8080",
    rejects_broadcast: "255.255.255.255:8080",
    rejects_multicast: "224.0.0.1:8080",
    rejects_mapped_remote: "[::ffff:192.0.2.1]:8080",
    rejects_mapped_loopback: "[::ffff:127.0.0.1]:8080",
);

#[test]
fn invalid_endpoint_and_deadline_never_open_a_socket() {
    let (listener, _) = idle();
    let endpoint = listener.local_addr().unwrap();
    assert_eq!(
        IluxClient::new(endpoint, Duration::ZERO).unwrap_err(),
        ClientError::InvalidTimeout
    );
    assert_eq!(
        IluxClient::new(endpoint, Duration::MAX).unwrap_err(),
        ClientError::InvalidTimeout
    );
    assert_eq!(
        IluxClient::new("127.0.0.1:0".parse().unwrap(), TIMEOUT).unwrap_err(),
        ClientError::InvalidEndpoint
    );
    untouched(&listener);
}

fn protocol_wire((raw, expected): (&[u8], ClientError)) {
    let owned = raw.to_owned();
    let (client, server) = serve_on(bind(), move |socket| {
        let _ = socket.write_all(&owned);
    });
    assert_eq!(
        primary(&client).decision,
        Err(PurchaseBlock::Unavailable(expected))
    );
    server.join().unwrap().rpc("phone_purchase.evaluate_gate");
}

gates!(protocol_wire;
    http_empty_socket: (b"", ClientError::Protocol),
    http_early_eof_head: (b"HTTP/1.1 200 OK\r\nContent-Len", ClientError::Protocol),
    http_early_eof_body: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{}", ClientError::Protocol),
    http_bare_lf: (b"HTTP/1.1 200 OK\nContent-Length: 0\n\n", ClientError::Protocol),
    http_one_zero: (b"HTTP/1.0 200 OK\r\n\r\n", ClientError::Protocol),
    http_no_reason_separator: (b"HTTP/1.1 200\r\n\r\n", ClientError::Protocol),
    http_bad_status_width: (b"HTTP/1.1 2000 Nope\r\n\r\n", ClientError::Protocol),
    http_invalid_status: (b"HTTP/1.1 600 Nope\r\n\r\n", ClientError::Protocol),
    http_control_in_status: (b"HTTP/1.1 200 O\0K\r\n\r\n", ClientError::Protocol),
    http_empty_header_name: (b"HTTP/1.1 200 OK\r\n: 5\r\n\r\n", ClientError::Protocol),
    http_missing_header_colon: (b"HTTP/1.1 200 OK\r\nContent-Length 5\r\n\r\n", ClientError::Protocol),
    http_space_in_header_name: (b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n", ClientError::Protocol),
    http_folded_header: (b"HTTP/1.1 200 OK\r\nX-Something: one\r\n two\r\n\r\n", ClientError::Protocol),
    http_ctl_in_header: (b"HTTP/1.1 200 OK\r\nX-Something: a\x7f\r\n\r\n", ClientError::Protocol),
    http_mismatched_schema_header: (b"HTTP/1.1 200 OK\r\nX-Ilux-Schema-Version: 2\r\n\r\n", ClientError::SchemaConflict),
    http_decimal_schema_header: (b"HTTP/1.1 200 OK\r\nX-Ilux-Schema-Version: 1.0\r\n\r\n", ClientError::SchemaConflict),
    http_plain_text_409_still_means_schema_conflict: (b"HTTP/1.1 409 Conflict\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n", ClientError::SchemaConflict),
    http_duplicate_schema_header: (b"HTTP/1.1 200 OK\r\nX-Ilux-Schema-Version: 1\r\nx-ilux-schema-version: 1\r\n\r\n", ClientError::Protocol),
    http_missing_length: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", ClientError::Protocol),
    http_empty_length: (b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", ClientError::Protocol),
    http_signed_length: (b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n", ClientError::Protocol),
    http_negative_length: (b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", ClientError::Protocol),
    http_combined_lengths: (b"HTTP/1.1 200 OK\r\nContent-Length: 0, 0\r\n\r\n", ClientError::Protocol),
    http_duplicate_lengths: (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n", ClientError::Protocol),
    http_mismatched_lengths: (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 99\r\n\r\n", ClientError::Protocol),
    http_large_length: (b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n", ClientError::Protocol),
    http_overflowing_length: (b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999999\r\n\r\n", ClientError::Protocol),
    http_content_type_missing: (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", ClientError::Protocol),
    http_content_type_wrong: (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}", ClientError::Protocol),
    http_content_type_duplicate: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-type: application/json\r\n\r\n", ClientError::Protocol),
    http_chunked_rejected: (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ClientError::Protocol),
    http_transfer_encoding_with_length_rejected: (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: identity\r\n\r\n", ClientError::Protocol),
    http_json_invalid_utf8: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n\xff", ClientError::Protocol),
);

#[test]
fn http_bounded_total_header_size() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\nX-Overlong: {}\r\n\r\n",
        "a".repeat(8192)
    );
    protocol_wire((raw.as_bytes(), ClientError::Protocol));
}

#[test]
fn http_content_length_does_not_require_eof() {
    let reply = response("200 OK", HEALTH);
    let (client, server) = serve_on(bind(), move |socket| {
        socket.write_all(reply.as_bytes()).unwrap();
        assert_eq!(
            socket.read(&mut [0]).unwrap(),
            0,
            "client must finish without waiting for EOF"
        );
    });
    assert_eq!(client.health(None), Ok(()));
    server.join().unwrap();
}

#[test]
fn http_header_names_are_case_insensitive_and_allow_ows() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\ncOnTeNt-TyPe:\tApplication/JSON; charset=utf-8\r\nx-IlUx-ScHeMa-VeRsIoN:\t1 \r\ncontent-LENGTH: {} \r\n\r\n{PASS}",
        PASS.len()
    );
    let (client, server) = serve_on(bind(), move |socket| {
        socket.write_all(raw.as_bytes()).unwrap()
    });
    assert_eq!(primary(&client).decision, Ok(()));
    server.join().unwrap();
}

#[test]
fn http_missing_schema_header_rejected_on_rpc() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{PASS}",
        PASS.len()
    );
    protocol_wire((raw.as_bytes(), ClientError::SchemaConflict));
}

fn purchase_bad_json(body: &str) {
    let (client, server) = respond("200 OK", body);
    assert_eq!(
        primary(&client).decision,
        Err(PurchaseBlock::Unavailable(ClientError::Protocol))
    );
    server.join().unwrap().rpc("phone_purchase.evaluate_gate");
}

gates!(purchase_bad_json;
    rpc_empty_body: "",
    rpc_non_object: "[]",
    rpc_json_null: "null",
    rpc_wrong_id: r#"{"id":"2","ok":true,"result":{"passed":true}}"#,
    rpc_padded_id: r#"{"id":"01","ok":true,"result":{"passed":true}}"#,
    rpc_untrimmed_id: r#"{"id":"1 ","ok":true,"result":{"passed":true}}"#,
    rpc_empty_id: r#"{"id":"","ok":true,"result":{"passed":true}}"#,
    rpc_non_ascii_id: r#"{"id":"１","ok":true,"result":{"passed":true}}"#,
    rpc_id_numeric: r#"{"id":1,"ok":true,"result":{"passed":true}}"#,
    rpc_missing_id: r#"{"ok":true,"result":{"passed":true}}"#,
    rpc_duplicate_id: r#"{"id":"2","id":"1","ok":true,"result":{"passed":true}}"#,
    rpc_escaped_duplicate_id: r#"{"id":"2","\u0069d":"1","ok":true,"result":{"passed":true}}"#,
    rpc_duplicate_ok: r#"{"id":"1","ok":false,"ok":true,"result":{"passed":true}}"#,
    rpc_duplicate_result: r#"{"id":"1","ok":true,"result":{},"result":{"passed":true}}"#,
    rpc_duplicate_passed: r#"{"id":"1","ok":true,"result":{"passed":false,"passed":true}}"#,
    rpc_ok_string: r#"{"id":"1","ok":"true","result":{"passed":true}}"#,
    rpc_ok_missing: r#"{"id":"1","result":{"passed":true}}"#,
    rpc_result_missing: r#"{"id":"1","ok":true}"#,
    rpc_result_array: r#"{"id":"1","ok":true,"result":[{"passed":true}]}"#,
    rpc_passed_false: r#"{"id":"1","ok":true,"result":{"passed":false}}"#,
    rpc_passed_null: r#"{"id":"1","ok":true,"result":{"passed":null}}"#,
    rpc_passed_string: r#"{"id":"1","ok":true,"result":{"passed":"true"}}"#,
    rpc_passed_missing: r#"{"id":"1","ok":true,"result":{}}"#,
    rpc_pass_and_error: r#"{"id":"1","ok":true,"result":{"passed":true},"error":null}"#,
    rpc_error_and_pass: r#"{"id":"1","ok":false,"error":{"code":"amount_mismatch","message":"blocked"},"result":{"passed":true}}"#,
    rpc_error_missing_message: r#"{"id":"1","ok":false,"error":{"code":"amount_mismatch"}}"#,
    rpc_error_message_not_string: r#"{"id":"1","ok":false,"error":{"code":"amount_mismatch","message":{}}}"#,
    rpc_error_missing_code: r#"{"id":"1","ok":false,"error":{"message":"no"}}"#,
    rpc_error_empty_code: r#"{"id":"1","ok":false,"error":{"code":"","message":"no"}}"#,
    rpc_error_code_not_string: r#"{"id":"1","ok":false,"error":{"code":9,"message":"no"}}"#,
    rpc_error_missing_error: r#"{"id":"1","ok":false}"#,
    rpc_trailing_value: r#"{"id":"1","ok":true,"result":{"passed":true}} null"#,
    rpc_trailing_comma: r#"{"id":"1","ok":true,"result":{"passed":true},}"#,
    rpc_trailing_array_comma: r#"{"id":"1","ok":true,"result":{"passed":true},"more":[null,]}"#,
    rpc_leading_zero_json: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":01}}"#,
    rpc_bad_number_exponent: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":1e+}}"#,
    rpc_bad_number_fraction: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":1.}}"#,
    rpc_unrecognized_escape: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\q"}}"#,
    rpc_invalid_hex_escape: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\u12x0"}}"#,
    rpc_invalid_utf8_boundary_escape: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\u한글"}}"#,
    rpc_unpaired_high_surrogate: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\uD800"}}"#,
    rpc_invalid_surrogate_pair: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\uD800\uA000"}}"#,
    rpc_unpaired_low_surrogate: r#"{"id":"1","ok":true,"result":{"passed":true,"ext":"\uDC00"}}"#,
    rpc_unescaped_control: "{\"id\":\"1\",\"ok\":true,\"result\":{\"passed\":true,\"ext\":\"a\nb\"}}",
    rpc_non_json_whitespace: "\u{a0}{\"id\":\"1\",\"ok\":true,\"result\":{\"passed\":true}}",
);

#[test]
fn rpc_response_depth_is_bounded() {
    let deep = format!(
        r#"{{"id":"1","ok":true,"result":{{"passed":true,"extra":{}null{}}}}}"#,
        "[".repeat(33),
        "]".repeat(33)
    );
    purchase_bad_json(&deep);
}

#[test]
fn rpc_accepts_equivalent_json_escaping_and_valid_future_fields() {
    let good = r#"{"\u0069d":"\u0031","ok":true,"result":{"p\u0061ssed":true,"label":"\uD83D\uDCF1","future":[null,-0.1e-2]}}"#;
    let (client, server) = respond("200 OK", good);
    assert_eq!(primary(&client).decision, Ok(()));
    server.join().unwrap();
}

#[test]
fn rpc_escapes_untrusted_checkout_strings() {
    let (client, server) = respond("200 OK", PASS);
    let (mut intent, mut proof) = checkout(100);
    intent.order_key = "case\u{1f}\"\\📱\r\n\t";
    intent.random_address = "\"},\"buyer_id\":\"surprise";
    intent.exact_amount_card_override = Some("explicit\"card");
    proof.address = Some(intent.random_address);
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |_| {},
    );
    assert_eq!(outcome.decision, Ok(()));
    let request = server.join().unwrap();
    assert!(request
        .body
        .contains(r#""order_key":"case\u001f\"\\📱\r\n\t""#));
    assert!(request
        .body
        .contains(r#""random_address":"\"},\"buyer_id\":\"surprise""#));
    assert!(request
        .body
        .contains(r#""exact_amount_card_override":"explicit\"card""#));
}

#[test]
fn rpc_oversized_request_rejected_before_connecting() {
    let (listener, client) = idle();
    let (mut intent, proof) = checkout(100);
    let large = "a".repeat(65536);
    intent.random_address = &large;
    let result = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |_| {},
    );
    assert_eq!(
        result.decision,
        Err(PurchaseBlock::Unavailable(ClientError::RequestTooLarge))
    );
    untouched(&listener);
}

fn status_wire((status, expected): (&str, ClientError)) {
    let (client, server) = respond(status, PASS);
    assert_eq!(
        primary(&client).decision,
        Err(PurchaseBlock::Unavailable(expected))
    );
    server.join().unwrap().rpc("phone_purchase.evaluate_gate");
}

gates!(status_wire;
    status_100_continue_is_not_final: ("100 Continue", ClientError::HttpStatus(100)),
    status_201_is_not_rpc_success: ("201 Created", ClientError::HttpStatus(201)),
    status_204_is_not_rpc_success: ("204 No Content", ClientError::HttpStatus(204)),
    status_302_is_not_followed: ("302 Found", ClientError::HttpStatus(302)),
    status_307_is_not_followed: ("307 Temporary Redirect", ClientError::HttpStatus(307)),
    status_400_bad_request: ("400 Bad Request", ClientError::HttpStatus(400)),
    status_401_unauthorized: ("401 Unauthorized", ClientError::HttpStatus(401)),
    status_404_not_found: ("404 Not Found", ClientError::HttpStatus(404)),
    status_405_wrong_method: ("405 Method Not Allowed", ClientError::HttpStatus(405)),
    status_409_beats_passing_body: ("409 Conflict", ClientError::SchemaConflict),
    status_413_payload_limit: ("413 Payload Too Large", ClientError::HttpStatus(413)),
    status_429_rate_limit: ("429 Too Many Requests", ClientError::HttpStatus(429)),
    status_500_failure: ("500 Internal Server Error", ClientError::HttpStatus(500)),
    status_503_failure: ("503 Unavailable", ClientError::HttpStatus(503)),
);

#[test]
fn primary_fails_closed_when_listener_refuses_connection() {
    let (listener, client) = idle();
    drop(listener);
    assert_eq!(
        primary(&client).decision,
        Err(PurchaseBlock::Unavailable(ClientError::Transport(
            std::io::ErrorKind::ConnectionRefused
        )))
    );
}

fn deadline((head, health): (bool, bool)) {
    let prefix = if head {
        "HTTP/1.1 200"
    } else {
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{"
    };
    let (client, server) = serve_timed(bind(), Duration::from_millis(150), move |socket| {
        socket.write_all(prefix.as_bytes()).unwrap();
        assert_eq!(
            socket.read(&mut [0]).unwrap(),
            0,
            "client must close after deadline"
        );
    });
    if health {
        assert_eq!(client.health(None), Err(ClientError::Timeout));
    } else {
        assert_eq!(
            primary(&client).decision,
            Err(PurchaseBlock::Unavailable(ClientError::Timeout))
        );
    }
    server.join().unwrap();
}

gates!(deadline;
    health_timeout_partial_headers: (true, true),
    health_timeout_partial_body: (false, true),
    primary_timeout_partial_headers: (true, false),
    primary_timeout_partial_body: (false, false),
);

#[test]
fn deadline_does_not_restart_for_each_read() {
    let (client, server) = serve_timed(bind(), Duration::from_millis(200), |socket| {
        for byte in b"HTTP/1.1 200 OK\r\n" {
            if socket.write_all(&[*byte]).is_err() {
                break;
            }
            thread::park_timeout(Duration::from_millis(25));
        }
    });
    assert_eq!(client.health(None), Err(ClientError::Timeout));
    server.join().unwrap();
}

fn amount_primary((expected, observed, reply, block): (i64, Option<i64>, &str, PurchaseDecision)) {
    let (client, server) = respond("200 OK", reply);
    let (intent, mut proof) = checkout(expected);
    proof.button_amount_won = observed;
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |_| {},
    );
    assert_eq!(outcome.decision, block);
    let request = server.join().unwrap();
    assert!(request
        .body
        .contains(&format!(r#""target_amount_won":{expected}"#)));
    let button = observed.map_or_else(|| "null".into(), |value| value.to_string());
    assert!(request
        .body
        .contains(&format!(r#""button_amount_won":{button}"#)));
}

const AMOUNT_MISMATCH: &str = r#"{"id":"1","ok":false,"error":{"code":"amount_mismatch","message":"the amounts did not match"}}"#;

gates!(amount_primary;
    primary_plus_one_remote_block: (100, Some(101), AMOUNT_MISMATCH, Err(PurchaseBlock::AmountMismatch)),
    primary_minus_one_remote_block: (100, Some(99), AMOUNT_MISMATCH, Err(PurchaseBlock::AmountMismatch)),
    primary_plus_one_cannot_pass_on_bad_peer: (100, Some(101), PASS, Err(PurchaseBlock::AmountMismatch)),
    primary_minus_one_cannot_pass_on_bad_peer: (100, Some(99), PASS, Err(PurchaseBlock::AmountMismatch)),
    primary_missing_amount_cannot_pass_on_bad_peer: (100, None, PASS, Err(PurchaseBlock::MissingAttestation)),
    primary_i64_max_exact: (i64::MAX, Some(i64::MAX), PASS, Ok(())),
    primary_i64_min_exact: (i64::MIN, Some(i64::MIN), PASS, Ok(())),
    primary_max_and_min_do_not_overflow: (i64::MAX, Some(i64::MIN), PASS, Err(PurchaseBlock::AmountMismatch)),
    primary_min_and_max_do_not_overflow: (i64::MIN, Some(i64::MAX), PASS, Err(PurchaseBlock::AmountMismatch)),
    primary_large_values_one_won_apart: (9_007_199_254_740_992, Some(9_007_199_254_740_993), PASS, Err(PurchaseBlock::AmountMismatch)),
    primary_zero_has_no_tolerance: (0, Some(-1), PASS, Err(PurchaseBlock::AmountMismatch)),
);

fn buyer_primary((assigned, observed, expected): (&str, &str, PurchaseDecision)) {
    let (client, server) = respond("200 OK", PASS);
    let (mut intent, mut proof) = checkout(100);
    intent.buyer_id = assigned;
    proof.buyer_id = observed;
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |_| {},
    );
    assert_eq!(outcome.decision, expected);
    let request = server.join().unwrap();
    assert!(request
        .body
        .contains(&format!(r#""proof":{{"buyer_id":"{observed}""#)));
}

gates!(buyer_primary;
    buyer_empty: ("", "", Err(PurchaseBlock::UnassignedBuyer)),
    buyer_case_sensitive: ("REFLEXION", "REFLEXION", Err(PurchaseBlock::UnassignedBuyer)),
    buyer_unknown_matches_proof: ("unknown", "unknown", Err(PurchaseBlock::UnassignedBuyer)),
    buyer_proof_from_another_assigned_id: ("reflexion", "jiyoung_c", Err(PurchaseBlock::UnassignedBuyer)),
    buyer_reflex777: ("reflex777", "reflex777", Ok(())),
    buyer_lgdirect: ("lgdirect", "lgdirect", Ok(())),
    buyer_jiyoung: ("jiyoung_c", "jiyoung_c", Ok(())),
);

fn purchase_remote_error((code, expected): (&str, PurchaseBlock)) {
    let (client, server) = respond("200 OK", &rpc_error(code));
    let (intent, proof) = checkout(100);
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        None,
        no_local,
        |audit| {
            assert_eq!(
                audit.outcome,
                AuditOutcome::Purchase(PurchaseOutcome {
                    decision: Err(expected),
                    shadow: None
                })
            );
            let text = audit.to_string();
            assert!(
                !text.contains("never-log-me")
                    && !text.contains("900101")
                    && !text.contains("1234567")
            );
        },
    );
    assert_eq!(outcome.decision, Err(expected));
    server.join().unwrap().rpc("phone_purchase.evaluate_gate");
}

gates!(purchase_remote_error;
    remote_block_amount: ("amount_mismatch", PurchaseBlock::AmountMismatch),
    remote_block_buyer: ("unassigned_buyer", PurchaseBlock::UnassignedBuyer),
    remote_block_missing: ("missing_attestation", PurchaseBlock::MissingAttestation),
    remote_block_wrong_attestation: ("attestation_mismatch", PurchaseBlock::AttestationMismatch),
    remote_block_card: ("wrong_card", PurchaseBlock::WrongCard),
    remote_block_claimed: ("already_claimed", PurchaseBlock::AlreadyClaimed),
    remote_invalid_params: ("invalid_params", PurchaseBlock::Unavailable(ClientError::Remote(RemoteCode::InvalidParams))),
    remote_unavailable: ("StorageUnavailable", PurchaseBlock::Unavailable(ClientError::Remote(RemoteCode::StorageUnavailable))),
    remote_unknown_code_is_opaque: ("secret-9001011234567", PurchaseBlock::Unavailable(ClientError::Remote(RemoteCode::Other))),
);

fn off(local_result: PurchaseDecision) {
    let (listener, client) = idle();
    let (intent, proof) = checkout(100);
    let calls = Cell::new(0);
    let audits = Cell::new(0);
    let result = PurchaseCutoverRouter::new(CutoverMode::Off, &client).evaluate(
        &intent,
        &proof,
        None,
        |_, _| {
            calls.set(calls.get() + 1);
            local_result
        },
        |audit| {
            audits.set(audits.get() + 1);
            assert_eq!(audit.mode, CutoverMode::Off);
        },
    );
    assert_eq!(
        result,
        PurchaseOutcome {
            decision: local_result,
            shadow: None
        }
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(audits.get(), 1);
    untouched(&listener);
}

gates!(off;
    off_local_pass_only: Ok(()),
    off_local_block_only: Err(PurchaseBlock::WrongCard),
);

fn shadow((status, reply, decision, expected): (&str, &str, PurchaseDecision, ShadowObservation)) {
    let (client, server) = respond(status, reply);
    let (intent, proof) = checkout(100);
    let calls = Cell::new(0);
    let result = PurchaseCutoverRouter::new(CutoverMode::Shadow, &client).evaluate(
        &intent,
        &proof,
        None,
        |_, _| {
            calls.set(calls.get() + 1);
            decision
        },
        |audit| {
            assert_eq!(audit.mode, CutoverMode::Shadow);
            assert_eq!(
                audit.outcome,
                AuditOutcome::Purchase(PurchaseOutcome {
                    decision,
                    shadow: Some(expected)
                })
            );
        },
    );
    assert_eq!(
        result,
        PurchaseOutcome {
            decision,
            shadow: Some(expected)
        }
    );
    assert_eq!(calls.get(), 1);
    server.join().unwrap().rpc("phone_purchase.evaluate_gate");
}

const BLOCKED: PurchaseDecision = Err(PurchaseBlock::AmountMismatch);

gates!(shadow;
    shadow_agrees_pass: ("200 OK", PASS, Ok(()), ShadowObservation::Agreed),
    shadow_agrees_block: ("200 OK", AMOUNT_MISMATCH, BLOCKED, ShadowObservation::Agreed),
    shadow_remote_block_never_overrides_local_pass: ("200 OK", AMOUNT_MISMATCH, Ok(()), ShadowObservation::Drift { local: Ok(()), remote: BLOCKED }),
    shadow_remote_pass_never_overrides_local_block: ("200 OK", PASS, BLOCKED, ShadowObservation::Drift { local: BLOCKED, remote: Ok(()) }),
    shadow_disagreement_on_reason_is_drift: ("200 OK", AMOUNT_MISMATCH, Err(PurchaseBlock::WrongCard), ShadowObservation::Drift { local: Err(PurchaseBlock::WrongCard), remote: BLOCKED }),
    shadow_schema_conflict_not_policy_drift: ("409 Conflict", PASS, Ok(()), ShadowObservation::Unavailable(ClientError::SchemaConflict)),
    shadow_outage_does_not_override_local: ("503 Unavailable", PASS, BLOCKED, ShadowObservation::Unavailable(ClientError::HttpStatus(503))),
    shadow_invalid_rpc_not_policy_drift: ("200 OK", "{}", Ok(()), ShadowObservation::Unavailable(ClientError::Protocol)),
);

fn expected_safe_header(redacted: &str) -> String {
    let pre_sanitized: String = redacted
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric()
                || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']' | '=' | ' ')
            {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let re_scrubbed = redact(&pre_sanitized);
    let sanitized: String = re_scrubbed
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    redact(&sanitized).into_owned()
}

fn audit_redaction((input, expected): (&str, &str)) {
    assert_eq!(redact(input), expected, "raw redaction mismatch");
    assert_eq!(redact(expected), expected, "not idempotent");

    let expected_header = expected_safe_header(expected);
    let (client, server) = respond("200 OK", PASS);
    let (intent, proof) = checkout(100);
    let id = RequestId::new(input).unwrap();
    assert!(id
        .as_str()
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']')));
    let audits = Cell::new(0);
    let outcome = PurchaseCutoverRouter::new(CutoverMode::Primary, &client).evaluate(
        &intent,
        &proof,
        Some(&id),
        no_local,
        |audit| {
            audits.set(audits.get() + 1);
            assert_eq!(audit.request_id.unwrap().as_str(), expected_header);
            let line = audit.to_string();
            assert!(
                line.ends_with(&format!(" request_id={expected_header}")),
                "{line}"
            );
            assert!(!line.contains("private-address") && !line.contains("010-2345-6789"));
        },
    );
    assert_eq!(outcome.decision, Ok(()));
    assert_eq!(audits.get(), 1);
    let request = server.join().unwrap();
    assert_eq!(
        request.header("X-Request-Id"),
        Some(expected_header.as_str())
    );
}

fn rrn(separator: &str) {
    let raw = format!("req-900101{separator}1234567-{WAYBILL}");
    assert!(!redact(&raw).contains("900101"));
    assert!(!redact(&raw).contains("1234567"));
    audit_redaction((&raw, "req-[REDACTED:RRN]-60249-9434-7809"));
}

gates!(rrn;
    rrn_compact: "",
    rrn_hyphen: "-",
    rrn_unicode_hyphen: "\u{2010}",
    rrn_nonbreaking_hyphen: "\u{2011}",
    rrn_figure_dash: "\u{2012}",
    rrn_en_dash: "\u{2013}",
    rrn_em_dash: "\u{2014}",
    rrn_horizontal_bar: "\u{2015}",
    rrn_minus: "\u{2212}",
    rrn_small_hyphen: "\u{fe63}",
    rrn_fullwidth_hyphen: "\u{ff0d}",
    rrn_tilde: "~",
    rrn_wave_dash: "\u{301c}",
    rrn_fullwidth_tilde: "\u{ff5e}",
    rrn_operator_tilde: "\u{223c}",
    rrn_small_tilde: "\u{02dc}",
    rrn_dot: ".",
    rrn_space: " ",
    rrn_nbsp: "\u{a0}",
    rrn_space_decomposed: " \u{0303}",
    rrn_nbsp_decomposed: "\u{a0}\u{0303}",
    rrn_json_escaped_unicode_dash: "\\u2010",
    rrn_json_escaped_decomposed: "\\u00a0\\u0303",
);

gates!(audit_redaction;
    audit_cookie_header: ("Cookie: a=1; b=2 60249-9434-7809", "Cookie: [REDACTED] 60249-9434-7809"),
    audit_cookie_equals: ("Cookie=a=1; b=2 60249-9434-7809", "Cookie=[REDACTED] 60249-9434-7809"),
    audit_set_cookie: ("Set-Cookie: sid=x; path=/ 60249-9434-7809", "Set-Cookie: [REDACTED] 60249-9434-7809"),
    audit_authorization_header: ("Authorization: Bearer tok 60249-9434-7809", "Authorization: [REDACTED] 60249-9434-7809"),
    audit_authorization_basic: ("Proxy-Authorization: Basic tok 60249-9434-7809", "Proxy-Authorization: [REDACTED] 60249-9434-7809"),
    audit_cookie_unclosed_value: ("Cookie: sid=\"hunter2 60249-9434-7809", "Cookie: [REDACTED]"),
    audit_cookie_waybill_as_value: ("Cookie: sid= 60249-9434-7809", "Cookie: [REDACTED]"),
    audit_bearer_waybill_as_value: ("Authorization: Bearer 60249-9434-7809", "Authorization: [REDACTED]"),
    audit_basic_waybill_as_value: ("Authorization: bAsIc 60249-9434-7809", "Authorization: [REDACTED]"),
    audit_waybill_standalone: (WAYBILL, WAYBILL),
    audit_waybill_in_parentheses: ("운송장(60249-9434-7809) 확인", "운송장(60249-9434-7809) 확인"),
    audit_api_key_waybill: ("api_key=60249-9434-7809", "api_key=[REDACTED]"),
    audit_api_key_waybill_semicolon: ("api_key=60249-9434-7809;", "api_key=[REDACTED]"),
    audit_api_key_waybill_after_embedded_semicolon: ("api_key=prefix;60249-9434-7809", "api_key=[REDACTED]"),
    audit_api_key_waybill_quoted: ("api_key=\"60249-9434-7809\";", "api_key=[REDACTED]"),
    audit_token_waybill: ("token=60249-9434-7809", "token=[REDACTED]"),
    audit_access_token_waybill: ("access_token=60249-9434-7809", "access_token=[REDACTED]"),
    audit_refresh_token_waybill: ("refresh_token=60249-9434-7809", "refresh_token=[REDACTED]"),
    audit_named_secret_waybill: ("secret=60249-9434-7809", "secret=[REDACTED]"),
    audit_password_waybill: ("password=60249-9434-7809", "password=[REDACTED]"),
    audit_x_api_key_header: ("x-api-key: 60249-9434-7809", "x-api-key: [REDACTED]"),
    audit_casefold_secret: ("API_Key = hunter2", "API_Key = [REDACTED]"),
    audit_open_quote_double: ("api_key=\"hunter2 and more", "api_key=[REDACTED]"),
    audit_open_quote_single: ("api_key='hunter2 and more", "api_key=[REDACTED]"),
    audit_json_token_nested_object: (r#"{"token":{"nested":"60249-9434-7809","evidence":{"k":1}},"status":200}"#, r#"{"token":"[REDACTED]","status":200}"#),
    audit_json_token_nested_array: (r#"{"auth":{"token":[["60249-9434-7809"],"hunter2"]},"ok":true}"#, r#"{"auth":{"token":"[REDACTED]"},"ok":true}"#),
    audit_json_token_nested_escaped_quote: (r#"{"token":[{"v":"escaped\"}60249-9434-7809"}],"note":"ok"}"#, r#"{"token":"[REDACTED]","note":"ok"}"#),
    audit_json_token_open_object: (r#"{"token":{"inner":"60249-9434-7809"#, r#"{"token":"[REDACTED]""#),
    audit_json_token_mismatched_delimiter: (r#"{"token":[} "60249-9434-7809"],"status":"ok"}"#, r#"{"token":"[REDACTED]""#),
    audit_json_cookie_object: (r#"{"Cookie":{"sid":"60249-9434-7809"},"waybill":"60249-9434-7809"}"#, r#"{"Cookie":"[REDACTED]","waybill":"60249-9434-7809"}"#),
    audit_json_escaped_key: (r#"{"to\u006ben":"60249-9434-7809"}"#, r#"{"to\u006ben":"[REDACTED]"}"#),
    audit_json_scalar_numeric: (r#"{"password":654321,"ok":true}"#, r#"{"password":"[REDACTED]","ok":true}"#),
    audit_json_array_with_inner_secret_key: (r#"[{"meta":{"passWd":"hunter2"}},{"note":"ok"}]"#, r#"[{"meta":{"passWd":"[REDACTED]"}},{"note":"ok"}]"#),
    audit_url_encoded_credential_key: ("https://host/p?%70assword=hunter2&status=ok", "https://host/p?%70assword=[REDACTED]&status=ok"),
    audit_several_query_keys: ("?password=secret&access_token=hunter2&status=ok#fragment", "?password=[REDACTED]&access_token=[REDACTED]&status=ok#fragment"),
    audit_url_embedded_password: ("https://user:pass@host:8080/p", "https://[REDACTED]@host:8080/p"),
    audit_url_encoded_userinfo_ipv6: ("ssh://user:p%40ss@[::1]:22/p", "ssh://[REDACTED]@[::1]:22/p"),
    audit_url_at_in_path_is_not_userinfo: ("https://host:8080/p/test@name", "https://host:8080/p/test@name"),
    audit_local_grouped_phone: ("전화 010-2345-6789", "전화 [REDACTED:PHONE]"),
    audit_local_compact_phone: ("전화:01023456789", "전화:[REDACTED:PHONE]"),
    audit_international_phone: ("전화 +82-10-2345-6789", "전화 [REDACTED:PHONE]"),
    audit_numeric_card: ("카드=1234567890123456", "카드=[REDACTED:CARD]"),
    audit_card_spaces: ("카드 1234 5678 9012 3456", "카드 [REDACTED:CARD]"),
    audit_card_hyphens: ("카드 1234-5678-9012-3456", "카드 [REDACTED:CARD]"),
    audit_bank_account: ("입금 110-123-456789 완료", "입금 [REDACTED:ACCOUNT] 완료"),
    audit_compact_account: ("입금 123456789012 완료", "입금 [REDACTED:ACCOUNT] 완료"),
    audit_business_id_not_account: ("사업자 123-45-67891", "사업자 123-45-67891"),
    audit_several_identifier_shapes: ("60249-9434-7809 010-2345-6789 991231-1234567", "60249-9434-7809 [REDACTED:PHONE] [REDACTED:RRN]"),
    audit_non_credentials: ("identifier=case-42 dates=2026-12-19 amount=1009", "identifier=case-42 dates=2026-12-19 amount=1009"),
);

fn invalid_id(input: &str) {
    let (listener, _) = idle();
    assert_eq!(RequestId::new(input), Err(ClientError::InvalidRequestId));
    untouched(&listener);
}

gates!(invalid_id;
    request_id_rejects_crlf_injection: "id\r\nContent-Length: 99",
    request_id_rejects_cr: "id\rnext",
    request_id_rejects_lf: "id\nnext",
    request_id_rejects_nul: "id\0next",
    request_id_rejects_del: "id\u{7f}next",
    request_id_rejects_tab: "id\tnext",
    request_id_rejects_esc: "id\u{1b}next",
    request_id_rejects_form_feed: "id\u{0c}next",
    request_id_rejects_nextline: "id\u{85}next",
    request_id_rejects_line_separator: "id\u{2028}next",
    request_id_rejects_paragraph_separator: "id\u{2029}next",
);

#[test]
fn request_id_size_bound_is_in_bytes_after_scrubbing_too() {
    invalid_id(&"한".repeat(171));
    invalid_id(&format!("{} token=a", "a".repeat(503)));
    let at_limit = "한".repeat(170) + "ab";
    audit_redaction((&at_limit, &at_limit));
}

#[test]
fn redaction_confines_header_to_its_line_and_handles_multiline_json() {
    assert_eq!(
        redact("Cookie: a=1 60249-9434-7809\r\nstatus=ok"),
        "Cookie: [REDACTED] 60249-9434-7809\r\nstatus=ok"
    );
    assert_eq!(
        redact("{\"password\"\n:\t[\n\"60249-9434-7809\"\n],\"ok\":true}"),
        "{\"password\"\n:\t\"[REDACTED]\",\"ok\":true}"
    );
}

const SERIAL: &str = "R3CR409R71J";
const OWNER: &str = "pid-123";
const KEY: &str = "adb:R3CR409R71J";
const LEASE_PROTOCOL: LeaseError = LeaseError::Unavailable(ClientError::Protocol);

struct NoLocal;

impl LocalAdbLeases for NoLocal {
    fn acquire(
        &mut self,
        _: &str,
        _: &str,
        _: u64,
        _: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        panic!("primary attempted a local acquire")
    }

    fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
        panic!("primary attempted a local release")
    }
}

fn lease_request() -> AdbLeaseRequest<'static> {
    AdbLeaseRequest {
        serial: SERIAL,
        owner: OWNER,
        now_ms: 1000,
        ttl_ms: NonZeroU64::new(30000).unwrap(),
    }
}

fn specified(client: &IluxClient) -> AdbLeaseCutoverRouter<'_> {
    AdbLeaseCutoverRouter::new(CutoverMode::Primary, client)
        .with_lease_contract(LeaseWireContract::Specified)
}

fn acquire_specified(router: &AdbLeaseCutoverRouter<'_>) -> Result<AdbLease, LeaseError> {
    router.acquire(lease_request(), None, &mut NoLocal, |_| {})
}

fn acquire_specified_on(listener: &TcpListener) -> AdbLease {
    let (client, server) = respond_on(listener.try_clone().unwrap(), ACQUIRED);
    let grant = acquire_specified(&specified(&client)).unwrap();
    server.join().unwrap().rpc("storage.acquire_lease");
    grant
}

#[test]
fn adb_specified_acquire_and_release_exact_wire_contract() {
    let listener = bind();
    let (client, server) = respond_on(listener.try_clone().unwrap(), ACQUIRED);
    let id = RequestId::new("api_key=60249-9434-7809").unwrap();
    let lease = specified(&client)
        .acquire(lease_request(), Some(&id), &mut NoLocal, |audit| {
            assert_eq!(audit.outcome, AuditOutcome::Acquire(Ok(())));
            assert!(audit.to_string().ends_with("request_id=api_key_[REDACTED]"));
        })
        .unwrap();
    let request = server.join().unwrap();
    request.rpc("storage.acquire_lease");
    assert_eq!(request.header("X-Request-Id"), Some("api_key_[REDACTED]"));
    assert_eq!(
        request.body,
        r#"{"id":"1","method":"storage.acquire_lease","params":{"lease_key":"adb:R3CR409R71J","owner":"pid-123","now_ms":1000,"ttl_ms":30000}}"#
    );
    assert_eq!(lease.lease_key(), KEY);
    assert_eq!(lease.fencing_token().get(), 1);
    assert_eq!(lease.expires_at_ms(), 31000);

    let (client, server) = respond_on(listener, RELEASED);
    assert_eq!(
        specified(&client).release(&lease, 1010, Some(&id), &mut NoLocal, |audit| {
            assert_eq!(audit.outcome, AuditOutcome::Release(Ok(())));
            assert!(!audit.to_string().contains(WAYBILL));
        }),
        Ok(())
    );
    let request = server.join().unwrap();
    request.rpc("storage.release_lease");
    assert_eq!(
        request.body,
        r#"{"id":"1","method":"storage.release_lease","params":{"lease_key":"adb:R3CR409R71J","owner":"pid-123","fencing_token":1}}"#
    );
}

fn main_grant(token: u64, expires_at_ms: u64) -> String {
    format!(
        r#"{{"id":"1","ok":true,"result":{{"outcome":"Acquired","fencing_token":{token},"expires_at_ms":{expires_at_ms}}}}}"#
    )
}

#[test]
fn adb_main_acquire_and_release_exact_wire_contract() {
    let listener = bind();
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let expiry = now + 30000;
    let (client, server) = respond_on(listener.try_clone().unwrap(), &main_grant(42, expiry));
    let router = AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client);
    let grant = router
        .acquire(lease_request(), None, &mut NoLocal, |_| {})
        .unwrap();
    assert_eq!(grant.expires_at_ms(), expiry);
    let request = server.join().unwrap();
    request.rpc("storage.acquire_lease");
    assert_eq!(
        request.body,
        r#"{"id":"1","method":"storage.acquire_lease","params":{"lease_key":"adb:R3CR409R71J","owner":"pid-123","lease_ms":30000}}"#
    );
    let (client, server) = respond_on(
        listener,
        r#"{"id":"1","ok":true,"result":{"outcome":"Released"}}"#,
    );
    let router = AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client);
    assert_eq!(
        router.release(&grant, 1000, None, &mut NoLocal, |_| {}),
        Ok(())
    );
    let request = server.join().unwrap();
    request.rpc("storage.release_lease");
    assert_eq!(
        request.body,
        r#"{"id":"1","method":"storage.release_lease","params":{"lease_key":"adb:R3CR409R71J","fencing_token":42}}"#
    );
}

#[test]
fn adb_stale_release_does_not_substitute_new_token() {
    let listener = bind();
    let old = acquire_specified_on(&listener);
    let next = ACQUIRED.replace("\"fencing_token\":1", "\"fencing_token\":2");
    let (client, server) = respond_on(listener.try_clone().unwrap(), &next);
    let new = acquire_specified(&specified(&client)).unwrap();
    server.join().unwrap();
    let (client, server) = respond_on(
        listener.try_clone().unwrap(),
        &rpc_error("StaleFencingToken"),
    );
    let router = specified(&client);
    assert_eq!(
        router.release(&old, 1000, None, &mut NoLocal, |_| {}),
        Err(LeaseError::StaleToken)
    );
    assert!(server
        .join()
        .unwrap()
        .body
        .ends_with("\"fencing_token\":1}}"));
    let (client, server) = respond_on(listener, RELEASED);
    assert_eq!(
        specified(&client).release(&new, 1000, None, &mut NoLocal, |_| {}),
        Ok(())
    );
    assert!(server
        .join()
        .unwrap()
        .body
        .ends_with("\"fencing_token\":2}}"));
}

fn specified_acquire_error((result, expected): (&str, LeaseError)) {
    let body = format!(r#"{{"id":"1","ok":true,"result":{result}}}"#);
    let (client, server) = respond("200 OK", &body);
    let actual = specified(&client).acquire(lease_request(), None, &mut NoLocal, |audit| {
        assert_eq!(audit.outcome, AuditOutcome::Acquire(Err(expected)));
    });
    assert_eq!(actual.unwrap_err(), expected);
    server.join().unwrap().rpc("storage.acquire_lease");
}

gates!(specified_acquire_error;
    adb_acquire_token_zero: (r#"{"fencing_token":0,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_negative: (r#"{"fencing_token":-1,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_string: (r#"{"fencing_token":"1","expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_fraction: (r#"{"fencing_token":1.0,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_exponent: (r#"{"fencing_token":1e0,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_overflow: (r#"{"fencing_token":18446744073709551616,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_missing: (r#"{"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_token_duplicate: (r#"{"fencing_token":1,"fencing_token":2,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_expiry_missing: (r#"{"fencing_token":1}"#, LEASE_PROTOCOL),
    adb_acquire_expiry_fraction: (r#"{"fencing_token":1,"expires_at_ms":31000.0}"#, LEASE_PROTOCOL),
    adb_acquire_expiry_string: (r#"{"fencing_token":1,"expires_at_ms":"31000"}"#, LEASE_PROTOCOL),
    adb_acquire_expiry_overflow: (r#"{"fencing_token":1,"expires_at_ms":18446744073709551616}"#, LEASE_PROTOCOL),
    adb_acquire_expiry_past: (r#"{"fencing_token":1,"expires_at_ms":999}"#, LeaseError::Expired),
    adb_acquire_expiry_equal_now: (r#"{"fencing_token":1,"expires_at_ms":1000}"#, LeaseError::Expired),
    adb_acquire_expiry_zero: (r#"{"fencing_token":1,"expires_at_ms":0}"#, LeaseError::Expired),
    adb_acquire_rejects_mixed_wire_dialect: (r#"{"outcome":"Acquired","fencing_token":1,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
    adb_acquire_rejects_busy_with_fake_token: (r#"{"outcome":"Busy","fencing_token":1,"expires_at_ms":31000}"#, LEASE_PROTOCOL),
);

fn main_acquire_error((body, expected): (&str, LeaseError)) {
    let listener = bind();
    let (client, server) = respond_on(listener.try_clone().unwrap(), body);
    let router = AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client);
    assert_eq!(
        router
            .acquire(lease_request(), None, &mut NoLocal, |_| {})
            .unwrap_err(),
        expected
    );
    server.join().unwrap().rpc("storage.acquire_lease");
    untouched(&listener);
}

gates!(main_acquire_error;
    adb_main_busy_is_exclusive: (r#"{"id":"1","ok":true,"result":{"outcome":"Busy"}}"#, LeaseError::Busy),
    adb_main_busy_with_grant_is_invalid: (r#"{"id":"1","ok":true,"result":{"outcome":"Busy","fencing_token":1}}"#, LEASE_PROTOCOL),
    adb_main_unknown_outcome: (r#"{"id":"1","ok":true,"result":{"outcome":"unknown","fencing_token":1,"expires_at_ms":31000}}"#, LEASE_PROTOCOL),
    adb_main_does_not_autodetect_specified_contract: (ACQUIRED, LEASE_PROTOCOL),
    adb_main_rejects_grant_expired_by_host_clock: (r#"{"id":"1","ok":true,"result":{"outcome":"Acquired","fencing_token":1,"expires_at_ms":31000}}"#, LeaseError::Expired),
);

fn specified_release_error((status, body, expected): (&str, &str, LeaseError)) {
    let listener = bind();
    let lease = acquire_specified_on(&listener);
    let addr = listener.local_addr().unwrap();
    let raw = response(status, body);
    let (client, server) = serve_on(listener.try_clone().unwrap(), move |socket| {
        socket.write_all(raw.as_bytes()).unwrap()
    });
    let router = specified(&client);
    assert_eq!(
        router.release(&lease, 1100, None, &mut NoLocal, |audit| {
            assert_eq!(audit.outcome, AuditOutcome::Release(Err(expected)));
        }),
        Err(expected)
    );
    let request = server.join().unwrap();
    request.rpc("storage.release_lease");
    assert_eq!(request.header("Host"), Some(addr.to_string().as_str()));
    untouched(&listener);
}

gates!(specified_release_error;
    adb_release_false: ("200 OK", r#"{"id":"1","ok":true,"result":{"released":false}}"#, LeaseError::StaleToken),
    adb_release_wrong_type: ("200 OK", r#"{"id":"1","ok":true,"result":{"released":"true"}}"#, LEASE_PROTOCOL),
    adb_release_missing: ("200 OK", r#"{"id":"1","ok":true,"result":{}}"#, LEASE_PROTOCOL),
    adb_release_specified_cannot_read_main_outcome: ("200 OK", r#"{"id":"1","ok":true,"result":{"outcome":"Released"}}"#, LEASE_PROTOCOL),
    adb_release_mixed_dialect: ("200 OK", r#"{"id":"1","ok":true,"result":{"outcome":"Busy","released":true}}"#, LEASE_PROTOCOL),
    adb_release_conflict_no_retry: ("409 Conflict", RELEASED, LeaseError::Unavailable(ClientError::SchemaConflict)),
    adb_release_unavailable_no_retry: ("503 Service Unavailable", RELEASED, LeaseError::Unavailable(ClientError::HttpStatus(503))),
    adb_release_wrong_rpc_id: ("200 OK", r#"{"id":"7","ok":true,"result":{"released":true}}"#, LEASE_PROTOCOL),
);

#[test]
fn adb_acquire_persistence_unavailable_is_not_a_local_grant() {
    let (client, server) = respond("200 OK", &rpc_error("StorageUnavailable"));
    assert_eq!(
        acquire_specified(&specified(&client)).unwrap_err(),
        LeaseError::Unavailable(ClientError::Remote(RemoteCode::StorageUnavailable))
    );
    server.join().unwrap().rpc("storage.acquire_lease");
}

#[test]
fn adb_acquire_schema_conflict_is_not_a_local_grant() {
    let (client, server) = respond("409 Conflict", ACQUIRED);
    assert_eq!(
        acquire_specified(&specified(&client)).unwrap_err(),
        LeaseError::Unavailable(ClientError::SchemaConflict)
    );
    server.join().unwrap().rpc("storage.acquire_lease");
}

#[test]
fn adb_acquire_partial_response_timeout_is_not_a_local_grant() {
    let (client, server) = serve_timed(bind(), Duration::from_millis(150), |socket| {
        socket.write_all(b"HTTP/1.1 200").unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    });
    assert_eq!(
        acquire_specified(&specified(&client)).unwrap_err(),
        LeaseError::Unavailable(ClientError::Timeout)
    );
    server.join().unwrap().rpc("storage.acquire_lease");
}

#[test]
fn adb_release_timeout_does_not_retry() {
    let listener = bind();
    let lease = acquire_specified_on(&listener);
    let (client, server) = serve_timed(
        listener.try_clone().unwrap(),
        Duration::from_millis(150),
        |socket| {
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        },
    );
    assert_eq!(
        specified(&client).release(&lease, 1010, None, &mut NoLocal, |_| {}),
        Err(LeaseError::Unavailable(ClientError::Timeout))
    );
    server.join().unwrap().rpc("storage.release_lease");
    untouched(&listener);
}

#[test]
fn adb_grant_can_expire_in_transit() {
    let raw = response("200 OK", &ACQUIRED.replace("31000", "1001"));
    let (client, server) = serve_on(bind(), move |socket| {
        thread::park_timeout(Duration::from_millis(10));
        socket.write_all(raw.as_bytes()).unwrap();
    });
    assert_eq!(
        acquire_specified(&specified(&client)).unwrap_err(),
        LeaseError::Expired
    );
    server.join().unwrap();
}

#[test]
fn adb_u64_fencing_token_released_without_rounding() {
    let listener = bind();
    let body = ACQUIRED.replace(
        "\"fencing_token\":1",
        "\"fencing_token\":18446744073709551615",
    );
    let (client, server) = respond_on(listener.try_clone().unwrap(), &body);
    let grant = acquire_specified(&specified(&client)).unwrap();
    assert_eq!(grant.fencing_token().get(), u64::MAX);
    server.join().unwrap();
    let (client, server) = respond_on(listener, RELEASED);
    assert_eq!(
        specified(&client).release(&grant, 1100, None, &mut NoLocal, |_| {}),
        Ok(())
    );
    assert!(server
        .join()
        .unwrap()
        .body
        .ends_with("\"fencing_token\":18446744073709551615}}"));
}

#[derive(Default)]
struct LocalStore {
    active: Option<(String, String, LeaseGrant)>,
    counter: u64,
}

impl LocalAdbLeases for LocalStore {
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

fn adb_local(mode: CutoverMode) {
    let (listener, client) = idle();
    let router = AdbLeaseCutoverRouter::new(mode, &client);
    let mut local = LocalStore::default();
    let result = router
        .acquire(lease_request(), None, &mut local, |audit| {
            assert_eq!(audit.mode, mode)
        })
        .unwrap();
    assert_eq!(result.fencing_token().get(), 1);
    assert_eq!(result.expires_at_ms(), 31000);
    let (key, owner, _) = local.active.as_ref().unwrap();
    assert_eq!((key.as_str(), owner.as_str()), (KEY, OWNER));
    let different_owner = AdbLeaseRequest {
        owner: "pid-456",
        ..lease_request()
    };
    assert_eq!(
        router
            .acquire(different_owner, None, &mut local, |_| {})
            .unwrap_err(),
        LeaseError::Busy
    );
    assert_eq!(
        router.release(&result, 1100, None, &mut local, |_| {}),
        Ok(())
    );
    let next = router
        .acquire(different_owner, None, &mut local, |_| {})
        .unwrap();
    assert_eq!(next.fencing_token().get(), 2);
    assert_eq!(
        router.release(&result, 1100, None, &mut local, |_| {}),
        Err(LeaseError::StaleToken)
    );
    assert_eq!(
        router.release(&next, 1100, None, &mut local, |_| {}),
        Ok(())
    );
    untouched(&listener);
}

gates!(adb_local;
    adb_off_uses_local_lease_only: CutoverMode::Off,
    adb_shadow_does_not_mutate_remote_storage: CutoverMode::Shadow,
);

#[test]
fn adb_off_and_shadow_share_local_authority() {
    let (listener, client) = idle();
    let mut local = LocalStore::default();
    let off = AdbLeaseCutoverRouter::new(CutoverMode::Off, &client);
    let shadow = AdbLeaseCutoverRouter::new(CutoverMode::Shadow, &client);
    let lease = off
        .acquire(lease_request(), None, &mut local, |_| {})
        .unwrap();
    assert_eq!(
        shadow.release(&lease, 1100, None, &mut local, |_| {}),
        Ok(())
    );
    untouched(&listener);
}

#[test]
fn adb_primary_does_not_release_a_local_token_even_on_same_key() {
    let (listener, client) = idle();
    let mut local = LocalStore::default();
    let lease = AdbLeaseCutoverRouter::new(CutoverMode::Off, &client)
        .acquire(lease_request(), None, &mut local, |_| {})
        .unwrap();
    assert_eq!(
        specified(&client).release(&lease, 1000, None, &mut NoLocal, |_| {}),
        Err(LeaseError::WrongAuthority)
    );
    untouched(&listener);
}

#[test]
fn adb_release_requires_same_remote_endpoint_dialect_and_authority() {
    let origin = bind();
    let lease = acquire_specified_on(&origin);
    let client = IluxClient::new(origin.local_addr().unwrap(), TIMEOUT).unwrap();
    let (other, alternate) = idle();
    for router in [
        specified(&alternate),
        AdbLeaseCutoverRouter::new(CutoverMode::Primary, &client),
        AdbLeaseCutoverRouter::new(CutoverMode::Off, &client),
        AdbLeaseCutoverRouter::new(CutoverMode::Shadow, &client),
    ] {
        assert_eq!(
            router.release(&lease, 1100, None, &mut NoLocal, |_| {}),
            Err(LeaseError::WrongAuthority)
        );
    }
    untouched(&origin);
    untouched(&other);
}

fn invalid_lease_request((serial, owner, now_ms): (&str, &str, u64)) {
    let (listener, client) = idle();
    let request = AdbLeaseRequest {
        serial,
        owner,
        now_ms,
        ..lease_request()
    };
    assert_eq!(
        specified(&client)
            .acquire(request, None, &mut NoLocal, |_| {})
            .unwrap_err(),
        LeaseError::InvalidInput
    );
    untouched(&listener);
}

gates!(invalid_lease_request;
    adb_rejects_empty_serial: ("", OWNER, 1000),
    adb_rejects_space_in_serial: ("serial a", OWNER, 1000),
    adb_rejects_control_in_serial: ("device\0", OWNER, 1000),
    adb_rejects_device_serial_line_separator: ("device\u{2028}next", OWNER, 1000),
    adb_rejects_empty_owner: (SERIAL, "", 1000),
    adb_rejects_whitespace_in_owner: (SERIAL, "pid\u{a0}1", 1000),
    adb_rejects_ttl_overflow: (SERIAL, OWNER, u64::MAX - 20),
);
