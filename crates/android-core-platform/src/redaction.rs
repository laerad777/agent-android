//! Deterministic PII and secret redaction.
//!
//! Redaction is span-based: every detector reports byte ranges in the original
//! input, overlapping spans are merged, and each merged span is replaced by
//! [`REDACTION_MARKER`]. Non-sensitive text, including Korean 5-4-4 postal
//! codes that trail header values, is preserved byte-for-byte.

use std::fmt;
use std::ops::Deref;

/// Replacement marker emitted for every redacted value.
pub const REDACTION_MARKER: &str = "[REDACTED]";

type Span = (usize, usize);

/// A value that has already passed through a [`Redactor`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Redacted<T> {
    inner: T,
}

impl<T> Redacted<T> {
    /// Wrap an already-redacted value.
    pub const fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Borrow the redacted inner value.
    pub fn as_inner(&self) -> &T {
        &self.inner
    }

    /// Consume the wrapper and return the redacted inner value.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsRef<str>> Redacted<T> {
    /// Borrow the redacted value as a string slice.
    pub fn as_str(&self) -> &str {
        self.inner.as_ref()
    }
}

impl<T> Deref for Redacted<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T: fmt::Display> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl<T: fmt::Debug> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Redacted").field(&self.inner).finish()
    }
}

/// Stateless redactor. Cheap to construct and share.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Redactor;

impl Redactor {
    /// Construct a redactor.
    pub const fn new() -> Self {
        Self
    }

    /// Return a redacted copy of `input`.
    pub fn redact(&self, input: &str) -> String {
        let chars: Vec<(usize, char)> = input.char_indices().collect();
        let mut spans: Vec<Span> = Vec::new();

        collect_url_userinfo_spans(&chars, &mut spans);
        collect_header_spans(input, &mut spans);
        collect_assignment_spans(&chars, &mut spans);
        collect_json_spans(&chars, &mut spans);
        collect_rrn_spans(&chars, &mut spans);
        collect_card_spans(&chars, &mut spans);
        collect_phone_spans(&chars, &mut spans);

        let protected = collect_544_spans(&chars);
        let existing = spans.clone();
        let mut otp_spans = Vec::new();
        collect_otp_spans(input, &chars, &existing, &protected, &mut otp_spans);
        spans.extend(otp_spans);

        apply_spans(input, spans)
    }

    /// Redact `input` and wrap the result in [`Redacted`].
    pub fn redact_value(&self, input: &str) -> Redacted<String> {
        Redacted::new(self.redact(input))
    }
}

fn apply_spans(input: &str, mut spans: Vec<Span>) -> String {
    if spans.is_empty() {
        return input.to_string();
    }
    spans.sort_unstable();
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        if start > cursor {
            out.push_str(&input[cursor..start]);
        }
        out.push_str(REDACTION_MARKER);
        cursor = end;
    }
    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }
    out
}

fn char_end(chars: &[(usize, char)], idx: usize) -> usize {
    chars[idx].0 + chars[idx].1.len_utf8()
}

// ---------------------------------------------------------------------------
// URL userinfo
// ---------------------------------------------------------------------------

fn collect_url_userinfo_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i + 2 < n {
        if chars[i].1 == ':' && chars[i + 1].1 == '/' && chars[i + 2].1 == '/' {
            let user_start = i + 3;
            let mut j = user_start;
            let mut at_idx = None;
            while j < n {
                let c = chars[j].1;
                if c == '@' {
                    at_idx = Some(j);
                    break;
                }
                if c == '/'
                    || c == '?'
                    || c == '#'
                    || c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')
                {
                    break;
                }
                j += 1;
            }
            if let Some(at) = at_idx {
                if at > user_start {
                    spans.push((chars[user_start].0, chars[at].0));
                }
                i = at + 1;
                continue;
            }
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

const SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

fn collect_header_spans(input: &str, spans: &mut Vec<Span>) {
    let mut line_start = 0usize;
    for line in input.split_inclusive('\n') {
        let content_end = line.trim_end_matches(['\r', '\n']).len();
        let content = &line[..content_end];
        let trimmed = content.trim_start_matches([' ', '\t']);
        let leading = content.len() - trimmed.len();
        if let Some(colon) = trimmed.find(':') {
            let name = trimmed[..colon].trim();
            if SECRET_HEADER_NAMES
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h))
            {
                let after_colon = leading + colon + 1;
                let value_start = content[after_colon..]
                    .find(|c: char| c != ' ' && c != '\t')
                    .map(|p| after_colon + p)
                    .unwrap_or(content_end);
                if value_start < content_end {
                    let mut value_end = content_end;
                    let value_slice = &content[value_start..content_end];
                    if let Some(tail_rel) = trailing_544_start(value_slice) {
                        let abs_tail = value_start + tail_rel;
                        // Leave whitespace before the postal code outside the span.
                        let mut end = abs_tail;
                        while end > value_start
                            && matches!(content.as_bytes().get(end - 1), Some(b' ' | b'\t'))
                        {
                            end -= 1;
                        }
                        if end > value_start {
                            value_end = end;
                        }
                    }
                    if value_start < value_end {
                        spans.push((line_start + value_start, line_start + value_end));
                    }
                }
            }
        }
        line_start += line.len();
    }
}

fn trailing_544_start(slice: &str) -> Option<usize> {
    let trimmed = slice.trim_end_matches(|c: char| c.is_whitespace());
    let tail = trimmed
        .rsplit(|c: char| c.is_whitespace())
        .next()
        .unwrap_or(trimmed);
    if !is_544_token(tail) {
        return None;
    }
    let start = trimmed.len() - tail.len();
    if start == 0 {
        return None;
    }
    let before = slice.get(..start)?.chars().next_back()?;
    if before.is_whitespace() {
        Some(start)
    } else {
        None
    }
}

fn is_544_token(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 5
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

// ---------------------------------------------------------------------------
// Key=value assignments
// ---------------------------------------------------------------------------

const SECRET_KEYS_NORMALIZED: &[&str] = &[
    "xapikey",
    "apikey",
    "authorization",
    "proxyauthorization",
    "password",
    "passwd",
    "pwd",
    "passcode",
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "authtoken",
    "secret",
    "clientsecret",
    "session",
    "sessionid",
    "cookie",
    "setcookie",
    "otp",
    "pin",
    "verificationcode",
];

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_' && *c != '-' && !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_secret_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    SECRET_KEYS_NORMALIZED.contains(&normalized.as_str())
}

fn collect_assignment_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i].1 != '=' {
            i += 1;
            continue;
        }
        if i + 1 < n && chars[i + 1].1 == '=' {
            i += 1;
            continue;
        }
        // Walk back over key characters.
        let mut key_end = i;
        while key_end > 0 && matches!(chars[key_end - 1].1, ' ' | '\t') {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0 {
            let c = chars[key_start - 1].1;
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                key_start -= 1;
            } else {
                break;
            }
        }
        if key_start == key_end {
            i += 1;
            continue;
        }
        let key: String = chars[key_start..key_end].iter().map(|(_, c)| *c).collect();
        if !is_secret_key(&key) {
            i += 1;
            continue;
        }
        // Value starts after '=' and optional spaces.
        let mut j = i + 1;
        while j < n && matches!(chars[j].1, ' ' | '\t') {
            j += 1;
        }
        if j >= n || matches!(chars[j].1, '\r' | '\n') {
            i += 1;
            continue;
        }
        let value_start = chars[j].0;
        if matches!(chars[j].1, '"' | '\'') {
            let quote = chars[j].1;
            let mut k = j + 1;
            let mut escaped = false;
            let mut closed = None;
            while k < n && chars[k].1 != '\n' {
                let c = chars[k].1;
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    closed = Some(k);
                    break;
                }
                k += 1;
            }
            if let Some(close_idx) = closed {
                if close_idx > j + 1 {
                    spans.push((value_start, chars[close_idx].0));
                }
                i = close_idx + 1;
                continue;
            }
        }
        // Unquoted value: stop at a delimiter.
        let mut k = j;
        while k < n {
            let c = chars[k].1;
            if c.is_whitespace()
                || matches!(
                    c,
                    ';' | ',' | '&' | '}' | ']' | ')' | '"' | '\'' | '<' | '>' | '#'
                )
            {
                break;
            }
            k += 1;
        }
        if k > j {
            spans.push((value_start, char_end(chars, k - 1)));
        }
        i = k;
    }
}

// ---------------------------------------------------------------------------
// JSON string fields
// ---------------------------------------------------------------------------

fn collect_json_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i].1 != '"' {
            i += 1;
            continue;
        }
        let key_open = i;
        let key_close = match find_unescaped_quote(chars, key_open + 1) {
            Some(idx) => idx,
            None => {
                i += 1;
                continue;
            }
        };
        let key: String = chars[key_open + 1..key_close]
            .iter()
            .map(|(_, c)| *c)
            .collect();
        if !is_secret_key(&key) {
            i = key_close + 1;
            continue;
        }
        let mut j = key_close + 1;
        while j < n && chars[j].1.is_whitespace() {
            j += 1;
        }
        if j >= n || chars[j].1 != ':' {
            i = key_close + 1;
            continue;
        }
        j += 1;
        while j < n && chars[j].1.is_whitespace() {
            j += 1;
        }
        if j >= n {
            break;
        }
        if chars[j].1 == '"' {
            if let Some(close) = find_unescaped_quote(chars, j + 1) {
                if close > j + 1 {
                    spans.push((chars[j + 1].0, chars[close].0));
                }
                i = close + 1;
                continue;
            }
            break;
        }
        // Primitive JSON value (number, true/false/null).
        let value_start = j;
        let mut k = j;
        while k < n
            && !matches!(chars[k].1, ',' | '}' | ']' | '\r' | '\n')
            && !chars[k].1.is_whitespace()
        {
            k += 1;
        }
        if k > value_start {
            spans.push((chars[value_start].0, char_end(chars, k - 1)));
        }
        i = k;
    }
}

fn find_unescaped_quote(chars: &[(usize, char)], from: usize) -> Option<usize> {
    let mut escaped = false;
    let mut i = from;
    while i < chars.len() {
        let c = chars[i].1;
        if c == '\n' {
            return None;
        }
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// RRN, card, phone, OTP
// ---------------------------------------------------------------------------

fn is_rrn_separator(c: char) -> bool {
    matches!(
        c,
        '-' | '–' | '—' | '~' | '〜' | '～' | '∼' | '˜' | '.' | ' ' | '\u{00A0}'
    )
}

fn boundary_ok_after(chars: &[(usize, char)], idx: usize) -> bool {
    idx >= chars.len() || !chars[idx].1.is_ascii_digit()
}

fn collect_rrn_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i + 13 < n {
        if !chars[i].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && chars[i - 1].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        let head_ok = (i..i + 6).all(|k| chars[k].1.is_ascii_digit());
        let sep_ok = is_rrn_separator(chars[i + 6].1);
        let tail_ok = (i + 7..i + 14).all(|k| chars[k].1.is_ascii_digit());
        let after_ok = boundary_ok_after(chars, i + 14);
        if head_ok && sep_ok && tail_ok && after_ok {
            spans.push((chars[i].0, char_end(chars, i + 13)));
            i += 14;
        } else {
            i += 1;
        }
    }
}

fn collect_card_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if !chars[i].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 {
            let prev = chars[i - 1].1;
            if prev.is_ascii_digit() || prev == '-' || prev == '.' {
                i += 1;
                continue;
            }
        }
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut j = i;
        loop {
            let group_start = j;
            while j < n && chars[j].1.is_ascii_digit() {
                j += 1;
            }
            if j == group_start {
                break;
            }
            groups.push((group_start, j));
            if j + 1 < n && matches!(chars[j].1, '-' | ' ') && chars[j + 1].1.is_ascii_digit() {
                j += 1;
                continue;
            }
            break;
        }
        if groups.is_empty() {
            i += 1;
            continue;
        }
        let total: usize = groups.iter().map(|(s, e)| e - s).sum();
        let first_len = groups[0].1 - groups[0].0;
        let group_lens_ok = groups.iter().all(|(s, e)| (1..=6).contains(&(e - s)));
        let is_card = (13..=19).contains(&total)
            && if groups.len() == 1 {
                true
            } else {
                first_len == 4 && groups.len() >= 2 && groups.len() <= 5 && group_lens_ok
            };
        if is_card {
            let last_char = groups[groups.len() - 1].1 - 1;
            spans.push((chars[groups[0].0].0, char_end(chars, last_char)));
            i = groups[groups.len() - 1].1;
        } else {
            i += 1;
        }
    }
}

fn collect_phone_spans(chars: &[(usize, char)], spans: &mut Vec<Span>) {
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        let c = chars[i].1;
        if !c.is_ascii_digit() && c != '+' {
            i += 1;
            continue;
        }
        if i > 0 {
            let prev = chars[i - 1].1;
            if prev.is_ascii_digit() || matches!(prev, '-' | '+' | '.') {
                i += 1;
                continue;
            }
        }
        let start = i;
        let plus = c == '+';
        let mut j = i;
        if plus {
            j += 1;
            if j < n && matches!(chars[j].1, ' ' | '-') {
                j += 1;
            }
        }
        let mut digits = String::new();
        let mut had_separator = false;
        loop {
            let group_start = j;
            while j < n && chars[j].1.is_ascii_digit() {
                digits.push(chars[j].1);
                j += 1;
            }
            if j == group_start {
                break;
            }
            if j + 1 < n && matches!(chars[j].1, '-' | ' ' | '.') && chars[j + 1].1.is_ascii_digit()
            {
                had_separator = true;
                j += 1;
                continue;
            }
            break;
        }
        let end = j;
        if digits.is_empty() {
            i += 1;
            continue;
        }
        let after_ok = end >= n || !chars[end].1.is_ascii_digit();
        let valid = after_ok
            && if plus {
                (8..=15).contains(&digits.len())
            } else {
                digits.starts_with('0')
                    && if had_separator {
                        (9..=11).contains(&digits.len())
                    } else {
                        (10..=11).contains(&digits.len())
                    }
            };
        if valid {
            spans.push((chars[start].0, char_end(chars, end - 1)));
            i = end;
        } else {
            i += 1;
        }
    }
}

fn collect_544_spans(chars: &[(usize, char)]) -> Vec<Span> {
    let n = chars.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 15 <= n {
        if i > 0 && chars[i - 1].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        let p1 = (i..i + 5).all(|k| chars[k].1.is_ascii_digit());
        let s1 = chars[i + 5].1 == '-';
        let p2 = (i + 6..i + 10).all(|k| chars[k].1.is_ascii_digit());
        let s2 = chars[i + 10].1 == '-';
        let p3 = (i + 11..i + 15).all(|k| chars[k].1.is_ascii_digit());
        let after = boundary_ok_after(chars, i + 15);
        if p1 && s1 && p2 && s2 && p3 && after {
            out.push((chars[i].0, char_end(chars, i + 14)));
            i += 15;
        } else {
            i += 1;
        }
    }
    out
}

fn collect_otp_spans(
    input: &str,
    chars: &[(usize, char)],
    existing: &[Span],
    protected: &[Span],
    out: &mut Vec<Span>,
) {
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if !chars[i].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && chars[i - 1].1.is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i;
        while j < n && chars[j].1.is_ascii_digit() {
            j += 1;
        }
        let len = j - start;
        if (4..=8).contains(&len) && !attached_to_grouped_digits(chars, start, j) {
            let byte_start = chars[start].0;
            let byte_end = char_end(chars, j - 1);
            let overlaps_existing = overlaps(byte_start, byte_end, existing)
                || overlaps(byte_start, byte_end, protected);
            if !overlaps_existing && has_otp_context(input, byte_start, byte_end) {
                out.push((byte_start, byte_end));
            }
        }
        i = j;
    }
}

fn attached_to_grouped_digits(chars: &[(usize, char)], start: usize, end: usize) -> bool {
    let n = chars.len();
    if start >= 2 {
        let sep = chars[start - 1].1;
        if is_num_sep(sep) && chars[start - 2].1.is_ascii_digit() {
            return true;
        }
    }
    if end < n && is_num_sep(chars[end].1) {
        if end + 1 < n && chars[end + 1].1.is_ascii_digit() {
            return true;
        }
    }
    false
}

fn is_num_sep(c: char) -> bool {
    is_rrn_separator(c) || c == '\t'
}

fn overlaps(start: usize, end: usize, spans: &[Span]) -> bool {
    spans.iter().any(|(s, e)| start < *e && *s < end)
}

fn has_otp_context(input: &str, byte_start: usize, byte_end: usize) -> bool {
    let line_start = input[..byte_start].rfind('\n').map_or(0, |p| p + 1);
    let line_end = input[byte_end..]
        .find('\n')
        .map_or(input.len(), |p| byte_end + p);
    let context = format!(
        "{} {}",
        &input[line_start..byte_start],
        &input[byte_end..line_end]
    );
    let lowered = normalize_context(&context);
    if lowered.contains("인증") || lowered.contains("비밀번호") || lowered.contains("보안코드")
    {
        return true;
    }
    lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .any(|t| {
            t == "otp"
                || t == "pin"
                || t == "passcode"
                || t == "2fa"
                || t == "mfa"
                || t == "code"
                || t == "verify"
                || t.starts_with("verification")
                || t.contains("otp")
                || t.contains("passcode")
                || t.contains("authcode")
                || t.contains("securitycode")
        })
}

fn normalize_context(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for raw in input.chars() {
        if matches!(
            raw as u32,
            0x00AD
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0xFE00..=0xFE0F
                | 0xFEFF
        ) {
            continue;
        }
        let folded = match raw as u32 {
            0x3000 => ' ',
            0xFF01..=0xFF5E => char::from_u32(raw as u32 - 0xFEE0).unwrap_or(raw),
            _ => raw,
        };
        for lower in folded.to_lowercase() {
            out.push(lower);
        }
    }
    out
}
