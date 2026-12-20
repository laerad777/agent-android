use std::{
    fmt::{self, Write as _},
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use crate::{
    json::{self, Value},
    redaction::redact,
};

const MAX_HEAD: usize = 8 * 1024;
/// Intentionally tighter than the server's 1 MiB ceiling so Android cutover RPCs stay bounded.
const MAX_BODY: usize = 64 * 1024;
const MAX_REQUEST_ID: usize = 512;
const RPC_ID: &str = "1";

/// Only scrubbed, single-line, visible-ASCII correlation tokens can enter the wire header or
/// audit log. Matches `ilux` `core-server` `sanitize_request_id` (`[A-Za-z0-9._:/\-\[\]]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(String);

impl RequestId {
    pub fn new(input: &str) -> Result<Self, ClientError> {
        let valid_raw = |text: &str| {
            text.len() <= MAX_REQUEST_ID
                && !text
                    .chars()
                    .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
        };
        if !valid_raw(input) {
            return Err(ClientError::InvalidRequestId);
        }
        let scrubbed = redact(input.trim_matches(' '));
        if !valid_raw(&scrubbed) {
            return Err(ClientError::InvalidRequestId);
        }
        // Pass 1 normalization keeps `=` intact so chained payloads like
        // `900101!1234567api_key=TopSecret999` become `900101_1234567api_key=TopSecret999`
        // and re-redaction masks BOTH the reassembled RRN AND the adjacent `api_key=...` secret
        // before `=` is finally normalized to `_`.
        let pre_sanitized = sanitize_request_id_preserving_eq(&scrubbed);
        let re_scrubbed = redact(&pre_sanitized);
        let sanitized = sanitize_request_id(&re_scrubbed);
        let final_id = redact(&sanitized);
        if final_id.len() > MAX_REQUEST_ID {
            return Err(ClientError::InvalidRequestId);
        }
        Ok(Self(final_id.into_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn sanitize_request_id_preserving_eq(redacted: &str) -> String {
    let mut out = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']' | '=' | ' ')
        {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn sanitize_request_id(redacted: &str) -> String {
    let mut out = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-' | '[' | ']') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Recognized RPC codes only. Arbitrary server text is never available to an audit sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCode {
    AmountMismatch,
    UnassignedBuyer,
    MissingAttestation,
    AttestationMismatch,
    WrongCard,
    AlreadyClaimed,
    InvalidParams,
    StorageUnavailable,
    StaleFencingToken,
    TokenExhausted,
    Other,
}

impl RemoteCode {
    fn from_wire(code: &str) -> Self {
        match code {
            "amount_mismatch" => Self::AmountMismatch,
            "unassigned_buyer" => Self::UnassignedBuyer,
            "missing_attestation" => Self::MissingAttestation,
            "attestation_mismatch" => Self::AttestationMismatch,
            "wrong_card" => Self::WrongCard,
            "already_claimed" => Self::AlreadyClaimed,
            "invalid_params" => Self::InvalidParams,
            "StorageUnavailable" => Self::StorageUnavailable,
            "StaleFencingToken" => Self::StaleFencingToken,
            "TokenExhausted" => Self::TokenExhausted,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    NonLoopback,
    InvalidEndpoint,
    InvalidTimeout,
    InvalidRequestId,
    RequestTooLarge,
    Timeout,
    Transport(io::ErrorKind),
    HttpStatus(u16),
    SchemaConflict,
    Protocol,
    Remote(RemoteCode),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ilux client: {self:?}")
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            io::ErrorKind::UnexpectedEof => Self::Protocol,
            kind => Self::Transport(kind),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IluxClient {
    endpoint: SocketAddr,
    timeout: Duration,
}

impl IluxClient {
    pub fn new(endpoint: SocketAddr, timeout: Duration) -> Result<Self, ClientError> {
        if !endpoint.ip().is_loopback() {
            return Err(ClientError::NonLoopback);
        }
        if endpoint.port() == 0 || matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0) {
            return Err(ClientError::InvalidEndpoint);
        }
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(ClientError::InvalidTimeout);
        }
        Ok(Self { endpoint, timeout })
    }

    pub(crate) const fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn health(&self, request_id: Option<&RequestId>) -> Result<(), ClientError> {
        let (body, schema) = self.exchange("GET /healthz", None, request_id)?;
        let reply = parse(&body)?;
        if schema != Some(true) {
            return Err(ClientError::SchemaConflict);
        }
        if reply.get("schema_version").and_then(Value::unsigned) != Some(1) {
            return match reply.get("schema_version").and_then(Value::unsigned) {
                Some(_) => Err(ClientError::SchemaConflict),
                None => Err(ClientError::Protocol),
            };
        }
        if reply.get("ok").and_then(Value::boolean) == Some(true)
            && reply.get("status").and_then(Value::text) == Some("healthy")
        {
            Ok(())
        } else {
            Err(ClientError::Protocol)
        }
    }

    pub(crate) fn rpc<T>(
        &self,
        method: &'static str,
        params: fmt::Arguments<'_>,
        request_id: Option<&RequestId>,
        result: impl FnOnce(&Value<'_>) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        let mut body = BoundedBody(String::new());
        write!(
            body,
            r#"{{"id":"{RPC_ID}","method":"{method}","params":{params}}}"#
        )
        .map_err(|_| ClientError::RequestTooLarge)?;
        let (body, schema) = self.exchange("POST /rpc", Some(&body.0), request_id)?;
        let reply = parse(&body)?;
        if schema != Some(true) {
            return Err(ClientError::SchemaConflict);
        }
        if reply.get("id").and_then(Value::text) != Some(RPC_ID) {
            return Err(ClientError::Protocol);
        }
        match reply.get("ok").and_then(Value::boolean) {
            Some(true) if reply.get("error").is_none() => {
                let value = reply
                    .get("result")
                    .filter(|v| v.is_object())
                    .ok_or(ClientError::Protocol)?;
                result(value)
            }
            Some(false) if reply.get("result").is_none() => {
                let error = reply.get("error").ok_or(ClientError::Protocol)?;
                let code = error
                    .get("code")
                    .and_then(Value::text)
                    .filter(|s| !s.is_empty())
                    .ok_or(ClientError::Protocol)?;
                error
                    .get("message")
                    .and_then(Value::text)
                    .ok_or(ClientError::Protocol)?;
                Err(ClientError::Remote(RemoteCode::from_wire(code)))
            }
            _ => Err(ClientError::Protocol),
        }
    }

    fn exchange(
        &self,
        request_line: &str,
        body: Option<&str>,
        request_id: Option<&RequestId>,
    ) -> Result<(Vec<u8>, Option<bool>), ClientError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(ClientError::InvalidTimeout)?;
        let mut head = format!(
            "{request_line} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.endpoint
        );
        if let Some(id) = request_id {
            head.push_str("X-Request-Id: ");
            head.push_str(id.as_str());
            head.push_str("\r\n");
        }
        if let Some(body) = body {
            head.push_str(
                "Content-Type: application/json\r\nX-Ilux-Schema-Version: 1\r\nContent-Length: ",
            );
            head.push_str(&body.len().to_string());
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let stream = TcpStream::connect_timeout(&self.endpoint, remaining(deadline)?)?;
        let mut stream = TimedStream { stream, deadline };
        stream.write_all(head.as_bytes())?;
        if let Some(body) = body {
            stream.write_all(body.as_bytes())?;
        }
        let mut input = BufReader::new(stream);
        let (length, schema) = response_head(&mut input)?;
        let mut body = vec![0; length];
        input.read_exact(&mut body)?;
        if !input.buffer().is_empty() {
            return Err(ClientError::Protocol);
        }
        // Probe for unexpected trailing bytes if peer sent extra data beyond Content-Length
        // without delaying normal servers that keep the socket open briefly until client closes.
        input.get_mut().stream.set_nonblocking(true)?;
        let mut trailing = [0u8; 1];
        loop {
            match input.get_mut().stream.read(&mut trailing) {
                Ok(0) => break,
                Ok(_) => return Err(ClientError::Protocol),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err.into()),
            }
        }
        remaining(deadline)?;
        Ok((body, schema))
    }
}

struct BoundedBody(String);

impl fmt::Write for BoundedBody {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.len() > MAX_BODY.saturating_sub(self.0.len()) {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

fn parse(body: &[u8]) -> Result<Value<'_>, ClientError> {
    std::str::from_utf8(body)
        .ok()
        .and_then(json::parse)
        .ok_or(ClientError::Protocol)
}

fn response_head(input: &mut impl BufRead) -> Result<(usize, Option<bool>), ClientError> {
    let mut budget = MAX_HEAD;
    let mut line = Vec::new();
    read_line(input, &mut line, &mut budget)?;
    let status = status_code(&line)?;
    let mut length = None;
    let mut schema = None;
    let mut json = None;
    loop {
        read_line(input, &mut line, &mut budget)?;
        if line.is_empty() {
            break;
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(ClientError::Protocol)?;
        let (name, value) = line.split_at(colon);
        if name.is_empty()
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            || value.iter().any(|b| *b < b' ' && *b != b'\t' || *b == 0x7f)
        {
            return Err(ClientError::Protocol);
        }
        let value = value
            .strip_prefix(b":")
            .ok_or(ClientError::Protocol)?
            .trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(ClientError::Protocol);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(ClientError::Protocol);
            }
            length = std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<usize>().ok());
            length
                .filter(|n| *n <= MAX_BODY)
                .ok_or(ClientError::Protocol)?;
        } else if name.eq_ignore_ascii_case(b"content-type") {
            let media_type = value
                .split(|b| *b == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if json
                .replace(media_type.eq_ignore_ascii_case(b"application/json"))
                .is_some()
            {
                return Err(ClientError::Protocol);
            }
        } else if name.eq_ignore_ascii_case(b"x-ilux-schema-version")
            && schema.replace(value == b"1").is_some()
        {
            return Err(ClientError::Protocol);
        }
    }
    // Reject HTTP/1.1 framing ambiguities before interpreting status codes so
    // a malformed peer cannot disguise a smuggling response as 409/503.
    if status == 409 || schema == Some(false) {
        return Err(ClientError::SchemaConflict);
    }
    if status != 200 {
        return Err(ClientError::HttpStatus(status));
    }
    if json != Some(true) {
        return Err(ClientError::Protocol);
    }
    let length = length.ok_or(ClientError::Protocol)?;
    Ok((length, schema))
}

fn status_code(line: &[u8]) -> Result<u16, ClientError> {
    let code = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or(ClientError::Protocol)?;
    let [a @ b'1'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', reason @ ..] = code else {
        return Err(ClientError::Protocol);
    };
    if reason.iter().any(|b| *b < b' ' || *b == 0x7f) {
        return Err(ClientError::Protocol);
    }
    Ok(u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'))
}

fn read_line(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
    budget: &mut usize,
) -> Result<(), ClientError> {
    line.clear();
    loop {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            return Err(ClientError::Protocol);
        }
        let newline = bytes.iter().position(|b| *b == b'\n');
        let count = newline.map_or(bytes.len(), |n| n + 1);
        *budget = budget.checked_sub(count).ok_or(ClientError::Protocol)?;
        line.extend_from_slice(bytes.get(..count).ok_or(ClientError::Protocol)?);
        input.consume(count);
        if newline.is_some() {
            if !line.ends_with(b"\r\n") {
                return Err(ClientError::Protocol);
            }
            line.truncate(line.len().saturating_sub(2));
            return Ok(());
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

struct TimedStream {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for TimedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.stream
                .set_read_timeout(Some(remaining(self.deadline)?))?;
            match self.stream.read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

impl Write for TimedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.stream
                .set_write_timeout(Some(remaining(self.deadline)?))?;
            match self.stream.write(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.stream
                .set_write_timeout(Some(remaining(self.deadline)?))?;
            match self.stream.flush() {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}
