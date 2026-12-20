//! Scrubbing for unstructured audit correlation text, not RPC payloads.
//!
//! Synchronized with canonical `ilux` (`commerce-kernel::Redactor`) including escaped JSON,
//! multi-token `Bearer`/`Basic`, prefixed credential keys, full-width digits, dot-phones,
//! 1..9-digit bank accounts, 15-digit Amex, extended/compound RRN separators, strict
//! `60249-9434-7809` waybill preservation outside secret contexts, and strict idempotence.

use std::borrow::Cow;

const MASK: &str = "[REDACTED]";
const JSON_MASK: &str = "\"[REDACTED]\"";
const ESCAPED_JSON_MASK: &str = "\\\"[REDACTED]\\\"";
const RRN: &str = "[REDACTED:RRN]";
const PHONE: &str = "[REDACTED:PHONE]";
const CARD: &str = "[REDACTED:CARD]";
const ACCOUNT: &str = "[REDACTED:ACCOUNT]";

const AUTH_SCHEMES: [&str; 7] = [
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "oauth",
    "token",
];

/// Mask credentials and personal identifiers without consuming standalone waybills.
/// If nothing matches, return the original slice without allocating.
/// Converges to a strict fixed point so `redact(&redact(x)) == redact(x)` holds universally.
pub fn redact(input: &str) -> Cow<'_, str> {
    let Cow::Owned(mut current) = redact_once(input) else {
        return Cow::Borrowed(input);
    };
    for _ in 0..4 {
        match redact_once(&current) {
            Cow::Borrowed(_) => break,
            Cow::Owned(next) if next == current => break,
            Cow::Owned(next) => current = next,
        }
    }
    Cow::Owned(current)
}

fn redact_once(input: &str) -> Cow<'_, str> {
    let mut out = None;
    let mut copied = 0;
    let mut cursor = 0;
    let mut query = false;
    let mut in_scheme_run = false;
    let mut last_redacted: Option<(usize, u8)> = None;

    while cursor < input.len() {
        let Some(rest) = input.get(cursor..) else {
            break;
        };
        let Some(ch) = first(rest) else {
            break;
        };
        if ch == '?' {
            query = true;
        } else if ch.is_whitespace() || matches!(ch, '#' | '<' | '>' | '"' | '\'') {
            query = false;
        }

        let (previous_byte, previous_char) = match last_redacted {
            Some((end, mask_last)) if end == cursor => {
                in_scheme_run = false;
                (Some(mask_last), Some(char::from(mask_last)))
            }
            _ => (
                cursor
                    .checked_sub(1)
                    .and_then(|index| input.as_bytes().get(index).copied()),
                input
                    .get(..cursor)
                    .and_then(|head| head.chars().next_back()),
            ),
        };

        let check_url = !in_scheme_run && ch.is_ascii_alphabetic();
        in_scheme_run = check_url || (in_scheme_run && ch.is_ascii() && scheme_byte(ch as u8));

        let escaped_prefix = rest.starts_with("\\\"");
        if escaped_prefix || !previous_byte.is_some_and(key_byte) {
            if let Some((start, end, mask)) = secret(rest, query) {
                replace(
                    &mut out,
                    input,
                    &mut copied,
                    cursor + start,
                    cursor + end,
                    mask,
                );
                cursor += end;
                last_redacted = Some((cursor, mask.as_bytes().last().copied().unwrap_or(b']')));
                in_scheme_run = false;
                continue;
            }
            if !escaped_prefix {
                if let Some((start, end)) = standalone_auth_scheme(rest) {
                    replace(
                        &mut out,
                        input,
                        &mut copied,
                        cursor + start,
                        cursor + end,
                        MASK,
                    );
                    cursor += end;
                    last_redacted = Some((cursor, b']'));
                    in_scheme_run = false;
                    continue;
                }
            }
        }
        if check_url {
            if let Some((start, end)) = url_userinfo(rest) {
                replace(
                    &mut out,
                    input,
                    &mut copied,
                    cursor + start,
                    cursor + end,
                    MASK,
                );
                cursor += end + 1; // Keep @ and resume at the host.
                in_scheme_run = false;
                continue;
            }
        }
        if (is_digit_char(ch) || ch == '+' || ch == '\u{ff0b}')
            && !previous_char.is_some_and(is_digit_char)
        {
            if let Some((end, mask)) = number(rest) {
                if let Some(mask) = mask {
                    replace(&mut out, input, &mut copied, cursor, cursor + end, mask);
                    cursor += end;
                    last_redacted = Some((cursor, b']'));
                    in_scheme_run = false;
                    continue;
                }
                cursor += end;
                continue;
            }
        }
        cursor += ch.len_utf8();
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut output) => {
            if let Some(tail) = input.get(copied..) {
                output.push_str(tail);
            }
            Cow::Owned(output)
        }
    }
}

fn replace(
    out: &mut Option<String>,
    input: &str,
    copied: &mut usize,
    start: usize,
    end: usize,
    mask: &str,
) {
    if input.get(start..end) == Some(mask) {
        return;
    }
    let out = out.get_or_insert_with(|| String::with_capacity(input.len()));
    if let Some(prefix) = input.get(*copied..start) {
        out.push_str(prefix);
    }
    out.push_str(mask);
    *copied = end;
}

fn first(input: &str) -> Option<char> {
    input.chars().next()
}

fn key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'%')
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn trim_horizontal(input: &str) -> &str {
    input.trim_start_matches(|c: char| !is_line_break(c) && c.is_whitespace())
}

fn current_line(input: &str) -> &str {
    let end = input.find(is_line_break).unwrap_or(input.len());
    input.get(..end).unwrap_or(input)
}

#[derive(Clone, Copy)]
enum Key {
    Credential,
    Cookie,
    Authorization,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteKind {
    None,
    Single,
    Double,
    EscapedDouble,
}

fn is_auth_scheme(word: &str) -> bool {
    AUTH_SCHEMES
        .iter()
        .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

fn standalone_auth_scheme(input: &str) -> Option<(usize, usize)> {
    let scheme_len = ["Bearer", "Basic"].into_iter().find_map(|scheme| {
        input
            .get(..scheme.len())
            .filter(|head| head.eq_ignore_ascii_case(scheme))
            .map(|_| scheme.len())
    })?;
    let after = input.get(scheme_len..)?;
    let trimmed = trim_horizontal(after);
    if trimmed.len() == after.len() || trimmed.is_empty() {
        return None;
    }
    let first_byte = *trimmed.as_bytes().first()?;
    if matches!(first_byte, b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}') {
        return None;
    }
    let start = input.len().checked_sub(trimmed.len())?;
    let line = current_line(trimmed);
    let token_end = line
        .find(|c: char| {
            c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\'' | '\\')
        })
        .unwrap_or(line.len());
    if token_end == 0 {
        return None;
    }
    let token = line.get(..token_end)?;
    if token == MASK || token.starts_with("[REDACTED") {
        return None;
    }
    let scheme = input.get(..scheme_len)?;
    // Avoid masking ordinary prose after "Basic " (e.g. "Basic auth failed"); require encoded-credential shape.
    if scheme.eq_ignore_ascii_case("basic") && !looks_like_basic_credential(token) {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") && !token.bytes().all(is_auth_token_byte) {
        return None;
    }
    Some((start, start + token_end))
}

fn looks_like_basic_credential(token: &str) -> bool {
    if token.len() < 8 || !token.bytes().all(is_auth_token_byte) {
        return false;
    }
    if token.bytes().any(|b| matches!(b, b'=' | b'+' | b'/')) {
        return true;
    }
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = token.bytes().any(|b| b.is_ascii_alphabetic());
    if has_digit && has_alpha {
        return true;
    }
    let bytes = token.as_bytes();
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_inner_upper = bytes
        .get(1..)
        .is_some_and(|tail| tail.iter().any(u8::is_ascii_uppercase));
    has_lower && has_inner_upper
}

fn is_auth_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b':')
}

fn secret(input: &str, query: bool) -> Option<(usize, usize, &'static str)> {
    let (key, key_end, quote) = recognize_key(input)?;
    let after_key = input.get(key_end..)?;
    let separator = if matches!(quote, QuoteKind::Double | QuoteKind::EscapedDouble) {
        after_key.trim_start_matches(char::is_whitespace)
    } else {
        trim_horizontal(after_key)
    };
    let delimiter = *separator.as_bytes().first()?;
    if !matches!(delimiter, b':' | b'=') {
        return None;
    }
    let after_separator = separator.get(1..)?;
    let escaped_json = quote == QuoteKind::EscapedDouble && delimiter == b':';
    let json = quote == QuoteKind::Double && delimiter == b':';
    let value = if json || escaped_json {
        after_separator.trim_start_matches(char::is_whitespace)
    } else {
        trim_horizontal(after_separator)
    };
    let start = input.len().checked_sub(value.len())?;
    let line = current_line(value);
    let end = if quote == QuoteKind::None && !matches!(key, Key::Credential) && !query {
        header_end(key, line)
    } else if escaped_json {
        escaped_json_end(value, line)
    } else {
        credential_end(value, line, json, query)
    };
    let mask = if escaped_json {
        ESCAPED_JSON_MASK
    } else if json {
        JSON_MASK
    } else {
        MASK
    };
    Some((start, start + end, mask))
}

fn recognize_key(input: &str) -> Option<(Key, usize, QuoteKind)> {
    let bytes = input.as_bytes();
    let (quote, mut index) = if bytes.starts_with(b"\\\"") {
        (QuoteKind::EscapedDouble, 2)
    } else if bytes.first() == Some(&b'"') {
        (QuoteKind::Double, 1)
    } else if bytes.first() == Some(&b'\'') {
        (QuoteKind::Single, 1)
    } else {
        (QuoteKind::None, 0)
    };
    let mut key = [0_u8; 64];
    let mut len = 0;
    while let Some(&byte) = bytes.get(index) {
        match quote {
            QuoteKind::EscapedDouble if bytes.get(index..index + 2) == Some(b"\\\"") => break,
            QuoteKind::Double if byte == b'"' => break,
            QuoteKind::Single if byte == b'\'' => break,
            QuoteKind::None if !key_byte(byte) => break,
            _ => (),
        }
        // Recognize URL-encoded keys and escaped ASCII JSON keys without decoding values.
        let (decoded, width) = match (byte, quote) {
            (b'%', QuoteKind::None) => (hex_byte(bytes.get(index + 1..index + 3)?)?, 3),
            (b'\\', QuoteKind::Double) if bytes.get(index + 1..index + 4) == Some(b"u00") => {
                (hex_byte(bytes.get(index + 4..index + 6)?)?, 6)
            }
            (b'\\', QuoteKind::EscapedDouble)
                if bytes.get(index + 1..index + 5) == Some(b"\\u00") =>
            {
                (hex_byte(bytes.get(index + 5..index + 7)?)?, 7)
            }
            _ => (byte, 1),
        };
        *key.get_mut(len)? = if decoded == b'-' {
            b'_'
        } else {
            decoded.to_ascii_lowercase()
        };
        index += width;
        len += 1;
    }
    match quote {
        QuoteKind::EscapedDouble => {
            if bytes.get(index..index + 2) != Some(b"\\\"") {
                return None;
            }
            index += 2;
        }
        QuoteKind::Double => {
            if bytes.get(index) != Some(&b'"') {
                return None;
            }
            index += 1;
        }
        QuoteKind::Single => {
            if bytes.get(index) != Some(&b'\'') {
                return None;
            }
            index += 1;
        }
        QuoteKind::None => (),
    }
    let normalized = key.get(..len)?;
    let key = classify_key(normalized)?;
    Some((key, index, quote))
}

fn classify_key(normalized: &[u8]) -> Option<Key> {
    match normalized {
        b"cookie" | b"set_cookie" => Some(Key::Cookie),
        b"authorization" | b"proxy_authorization" => Some(Key::Authorization),
        b"api_key" | b"apikey" | b"token" | b"secret" | b"password" | b"passwd" | b"pwd"
        | b"access_token" | b"refresh_token" | b"x_api_key" | b"client_secret" | b"session_id"
        | b"sessionid" | b"private_key" => Some(Key::Credential),
        _ if normalized.len() > 4
            && (normalized.ends_with(b"_api_key")
                || normalized.ends_with(b"_apikey")
                || normalized.ends_with(b"_secret_key")
                || normalized.ends_with(b"_private_key")
                || normalized.ends_with(b"_access_key")
                || normalized.ends_with(b"_auth_key")
                || normalized.ends_with(b"_signing_key")
                || normalized.ends_with(b"_encryption_key")
                || normalized.ends_with(b"_token")
                || normalized.ends_with(b"_secret")
                || normalized.ends_with(b"_password")
                || normalized.ends_with(b"_passwd")
                || normalized.ends_with(b"_pwd")
                || normalized.ends_with(b"_session_id")
                || normalized.ends_with(b"_sessionid")
                || normalized.ends_with(b"_cookie"))
            && !is_non_secret_key_suffix(normalized) =>
        {
            Some(Key::Credential)
        }
        _ => None,
    }
}

/// Non-secret domain identifiers ending with `_key` or `_token`.
fn is_non_secret_key_suffix(normalized: &[u8]) -> bool {
    matches!(
        normalized,
        b"model_key"
            | b"order_key"
            | b"lease_key"
            | b"idempotency_key"
            | b"other_key"
            | b"sort_key"
            | b"cache_key"
            | b"route_key"
            | b"lookup_key"
            | b"group_key"
            | b"primary_key"
            | b"foreign_key"
            | b"partition_key"
            | b"product_key"
            | b"item_key"
            | b"sku_key"
            | b"store_key"
            | b"mall_key"
            | b"batch_key"
            | b"job_key"
            | b"task_key"
            | b"event_key"
            | b"record_key"
            | b"fencing_token"
    )
}

fn hex_byte(bytes: &[u8]) -> Option<u8> {
    let [a, b] = *bytes else { return None };
    let high = char::from(a).to_digit(16)? as u8;
    let low = char::from(b).to_digit(16)? as u8;
    Some(high * 16 + low)
}

fn header_end(key: Key, line: &str) -> usize {
    let trimmed = line.trim_end_matches(char::is_whitespace);
    let Some((prefix, tail)) = trimmed
        .len()
        .checked_sub(15)
        .and_then(|cut| trimmed.split_at_checked(cut))
    else {
        return line.len();
    };
    let before = prefix.trim_end_matches(char::is_whitespace);
    if before.len() == prefix.len()
        || before.is_empty()
        || !waybill(tail)
        || before.ends_with(['=', ':', '&'])
        || !balanced_header_quotes(before)
    {
        return line.len();
    }
    if matches!(key, Key::Authorization) && is_auth_scheme(before) {
        return line.len();
    }
    before.len()
}

fn balanced_header_quotes(mut header: &str) -> bool {
    while let Some(start) = header.find(['"', '\'']) {
        let Some(tail) = header.as_bytes().get(start..) else {
            return false;
        };
        let Some(end) = quote_end(tail) else {
            return false;
        };
        let Some(next) = header.get(start + end..) else {
            return false;
        };
        header = next;
    }
    true
}

fn escaped_json_end(value: &str, line: &str) -> usize {
    if value.starts_with("\\\"") {
        return escaped_quote_end(value.as_bytes()).unwrap_or(value.len());
    }
    if matches!(value.as_bytes().first(), Some(b'{' | b'[')) {
        return escaped_collection_end(value.as_bytes()).unwrap_or(value.len());
    }
    line.find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '"'))
        .unwrap_or(line.len())
}

fn escaped_quote_end(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"\\\"") {
        return None;
    }
    let mut index = 2;
    while let Some(&byte) = bytes.get(index) {
        // Nested escaped backslash (`\\\\`) or nested escaped quote (`\\\"`) inside outer-escaped JSON.
        if bytes.get(index..index + 4) == Some(b"\\\\\\\\")
            || bytes.get(index..index + 4) == Some(b"\\\\\\\"")
        {
            index += 4;
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"\\\"") {
            return Some(index + 2);
        }
        if byte == b'\\' {
            index += 2;
            continue;
        }
        index += 1;
    }
    None
}

fn escaped_collection_end(bytes: &[u8]) -> Option<usize> {
    let mut end = 0;
    let mut stack = Vec::new();
    while let Some(&byte) = bytes.get(end) {
        if bytes.get(end..end + 2) == Some(b"\\\"") {
            end += escaped_quote_end(bytes.get(end..)?)?;
            continue;
        }
        match byte {
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(byte) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(end + 1);
                }
            }
            _ => (),
        }
        end += 1;
    }
    None
}

fn credential_end(value: &str, line: &str, json: bool, query: bool) -> usize {
    let end = match value.as_bytes().first() {
        Some(b'"') if json => quote_end(value.as_bytes()).unwrap_or(value.len()),
        Some(b'\'' | b'"') => quote_end(line.as_bytes()).unwrap_or(line.len()),
        Some(b'{' | b'[') => collection_end(value.as_bytes()).unwrap_or(value.len()),
        _ => {
            let first_end = line
                .find(|c: char| {
                    c.is_whitespace()
                        || (json && matches!(c, ',' | '}' | ']'))
                        || (query && matches!(c, '&' | '#'))
                })
                .unwrap_or(line.len());
            let first_word = line.get(..first_end).unwrap_or(line);
            if !json && !query && is_auth_scheme(first_word) {
                let rest = line.get(first_end..).unwrap_or_default();
                let after_ws = trim_horizontal(rest);
                if after_ws.len() < rest.len() && !after_ws.is_empty() {
                    let ws_len = rest.len().saturating_sub(after_ws.len());
                    let next_end = if matches!(after_ws.as_bytes().first(), Some(b'"' | b'\'')) {
                        quote_end(after_ws.as_bytes()).unwrap_or(after_ws.len())
                    } else {
                        after_ws
                            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
                            .unwrap_or(after_ws.len())
                    };
                    if next_end > 0 {
                        first_end + ws_len + next_end
                    } else {
                        first_end
                    }
                } else {
                    first_end
                }
            } else {
                first_end
            }
        }
    };
    if json {
        end
    } else {
        end + value
            .get(end..)
            .map_or(0, |tail| tail.bytes().take_while(|b| *b == b';').count())
    }
}

fn quote_end(quoted: &[u8]) -> Option<usize> {
    let quote = *quoted.first()?;
    let mut bytes = quoted.iter().enumerate().skip(1);
    while let Some((index, &byte)) = bytes.next() {
        if byte == quote {
            return Some(index + 1);
        }
        if byte == b'\\' {
            bytes.next();
        }
    }
    None
}

fn collection_end(bytes: &[u8]) -> Option<usize> {
    let mut end = 0;
    let mut stack = Vec::new();
    while let Some(&byte) = bytes.get(end) {
        match byte {
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(byte) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(end + 1);
                }
            }
            b'\'' | b'"' => {
                end += quote_end(bytes.get(end..)?)?;
                continue;
            }
            _ => (),
        }
        end += 1;
    }
    None
}

fn scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn url_userinfo(input: &str) -> Option<(usize, usize)> {
    let scheme_end = input.bytes().take_while(|b| scheme_byte(*b)).count();
    let authority = input.get(scheme_end..)?.strip_prefix("://")?;
    let prefix = scheme_end + 3;
    let end = authority
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>'))
        .unwrap_or(authority.len());
    authority
        .get(..end)?
        .rfind('@')
        .filter(|&at| at != 0)
        .map(|at| (prefix, prefix + at))
}

fn digit_value(c: char) -> Option<u8> {
    match c {
        '0'..='9' => Some(c as u8 - b'0'),
        '\u{ff10}'..='\u{ff19}' => Some((c as u32 - 0xff10) as u8),
        _ => None,
    }
}

fn is_digit_char(c: char) -> bool {
    digit_value(c).is_some()
}

/// Returns `(digit_count, byte_len)` for a run of ASCII or full-width digits.
fn digit_run(input: &str) -> (usize, usize) {
    let mut count = 0;
    let mut bytes = 0;
    for ch in input.chars() {
        if is_digit_char(ch) {
            count += 1;
            bytes += ch.len_utf8();
        } else {
            break;
        }
    }
    (count, bytes)
}

fn take_ascii_digits(input: &str, count: usize) -> Option<([u8; 3], usize)> {
    let mut out = [0_u8; 3];
    let mut bytes = 0;
    let mut chars = input.chars();
    for slot in out.iter_mut().take(count) {
        let ch = chars.next()?;
        *slot = b'0' + digit_value(ch)?;
        bytes += ch.len_utf8();
    }
    Some((out, bytes))
}

fn dash(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{fe63}' | '\u{ff0d}'
    )
}

fn is_rrn_sep_char(c: char) -> bool {
    dash(c)
        || matches!(
            c,
            '~' | '\u{301c}'
                | '\u{ff5e}'
                | '\u{223c}'
                | '\u{02dc}'
                | '.'
                | '\u{ff0e}'
                | ' '
                | '\t'
                | '/'
                | '\\'
                | '\u{00a0}'
                | '\u{2000}'..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
}

fn rrn_separator_unit(text: &str) -> usize {
    let width = if let Some(escaped) = text.strip_prefix("\\u").and_then(|t| t.get(..4)) {
        if escaped.bytes().all(|b| b.is_ascii_hexdigit())
            && u32::from_str_radix(escaped, 16)
                .ok()
                .and_then(char::from_u32)
                .is_some_and(is_rrn_sep_char)
        {
            6
        } else if first(text).is_some_and(is_rrn_sep_char) {
            1
        } else {
            return 0;
        }
    } else if let Some(c) = first(text).filter(|c| is_rrn_sep_char(*c)) {
        c.len_utf8()
    } else {
        return 0;
    };
    let tail = text.get(width..).unwrap_or_default();
    width
        + if tail.starts_with('\u{0303}') {
            '\u{0303}'.len_utf8()
        } else if tail.starts_with("\\u0303") {
            6
        } else {
            0
        }
}

/// Supports single and 1..=3-unit compound RRN separators (e.g. `" - "`, `"\u{3000}"`, `"\t"`,
/// `"/"`, `"\\"`, `"\u{200b}"`, `"\u{fe63}"`, `"\\u2010"`, `" \u{0303}"`).
fn rrn_separator(input: &str) -> usize {
    let mut total = 0;
    for _ in 0..3 {
        let Some(rest) = input.get(total..) else {
            break;
        };
        let step = rrn_separator_unit(rest);
        if step == 0 {
            break;
        }
        total += step;
    }
    total
}

fn waybill(text: &str) -> bool {
    let mut parts = text.split('-');
    [5, 4, 4].into_iter().all(|n| {
        parts
            .next()
            .is_some_and(|part| part.len() == n && part.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn number(input: &str) -> Option<(usize, Option<&'static str>)> {
    if let Some(prefix_len) = international_korea_prefix(input) {
        let after_prefix = input.get(prefix_len..)?;
        let sep = joiner(after_prefix, true, true);
        let start = prefix_len + sep;
        let end = phone(input.get(start..)?, false)?;
        return Some((start + end, Some(PHONE)));
    }
    let (initial_count, initial_bytes) = digit_run(input);
    if initial_count == 6 {
        let after_six = input.get(initial_bytes..).unwrap_or_default();
        let separator = rrn_separator(after_six);
        if separator != 0 {
            let tail = input.get(initial_bytes + separator..).unwrap_or_default();
            let (tail_count, tail_bytes) = digit_run(tail);
            if tail_count == 7 {
                return Some((initial_bytes + separator + tail_bytes, Some(RRN)));
            }
        }
    }
    if let Some((candidate, tail)) = input.split_at_checked(15) {
        if !starts_digit_group(tail) && waybill(candidate) {
            return Some((15, None));
        }
    }
    if let Some(end) = phone(input, true) {
        return Some((end, Some(PHONE)));
    }
    if let Some((end, _, _)) =
        groups(input, 4, |n| n == 4, true, false).filter(|(_, _, count)| *count == 4)
    {
        return Some((end, Some(CARD)));
    }
    if let Some(end) = amex_card(input) {
        return Some((end, Some(CARD)));
    }
    if let Some((end, sum, count, lengths)) = account_groups(input) {
        // Canonical BRNs (3-2-5) and ISO dates (4-2-2) are not bank account numbers.
        let brn_shape = count == 3 && sum == 10 && lengths[..3] == [3, 2, 5];
        if count >= 2 && sum >= 10 && !brn_shape {
            return Some((end, Some(ACCOUNT)));
        }
    }
    let mask = match initial_count {
        16 => Some(CARD),
        13 => Some(RRN),
        10..=15 => Some(ACCOUNT),
        _ => None,
    };
    (initial_count > 0).then_some((initial_bytes, mask))
}

fn international_korea_prefix(input: &str) -> Option<usize> {
    let mut chars = input.chars();
    let plus = chars.next()?;
    if plus != '+' && plus != '\u{ff0b}' {
        return None;
    }
    let d8 = chars.next()?;
    let d2 = chars.next()?;
    if digit_value(d8) == Some(8) && digit_value(d2) == Some(2) {
        Some(plus.len_utf8() + d8.len_utf8() + d2.len_utf8())
    } else {
        None
    }
}

/// Match 15-digit Amex card numbers in 4-6-5 grouping (e.g. `3782 822463 10005` or `3412-567890-12345`).
fn amex_card(input: &str) -> Option<usize> {
    let (head, _) = take_ascii_digits(input, 2)?;
    if !matches!(&head[..2], b"34" | b"37") {
        return None;
    }
    let (c1, len1) = digit_run(input);
    if c1 != 4 {
        return None;
    }
    let sep1 = joiner(input.get(len1..)?, true, false);
    if sep1 == 0 {
        return None;
    }
    let mid_start = len1 + sep1;
    let (c2, len2) = digit_run(input.get(mid_start..)?);
    if c2 != 6 {
        return None;
    }
    let sep2 = joiner(input.get(mid_start + len2..)?, true, false);
    if sep2 == 0 {
        return None;
    }
    let tail_start = mid_start + len2 + sep2;
    let (c3, len3) = digit_run(input.get(tail_start..)?);
    if c3 != 5 {
        return None;
    }
    let end = tail_start + len3;
    (!starts_digit_group(input.get(end..).unwrap_or_default())).then_some(end)
}

fn starts_digit_group(tail: &str) -> bool {
    first(tail).is_some_and(is_digit_char)
        || first(tail).is_some_and(|c| {
            dash(c)
                && tail
                    .get(c.len_utf8()..)
                    .and_then(first)
                    .is_some_and(is_digit_char)
        })
}

fn joiner(input: &str, spaces: bool, dot: bool) -> usize {
    first(input)
        .filter(|c| {
            dash(*c)
                || (spaces && matches!(c, ' ' | '\u{a0}'))
                || (dot && matches!(c, '.' | '\u{ff0e}'))
        })
        .map_or(0, char::len_utf8)
}

fn phone(input: &str, domestic: bool) -> Option<usize> {
    let prefix_digits = if domestic { 3 } else { 2 };
    let (digits_buf, prefix_bytes) = take_ascii_digits(input, prefix_digits)?;
    let head = if domestic {
        if digits_buf[0] != b'0' {
            return None;
        }
        &digits_buf[1..3]
    } else {
        &digits_buf[0..2]
    };
    if !matches!(head, b"10" | b"11" | b"16" | b"17" | b"18" | b"19") {
        return None;
    }
    let rest = input.get(prefix_bytes..)?;
    let separator = joiner(rest, true, true);
    if separator == 0 {
        let (tail_count, tail_bytes) = digit_run(rest);
        return matches!(tail_count, 7 | 8).then_some(prefix_bytes + tail_bytes);
    }
    let (mid_count, mid_bytes) = digit_run(rest.get(separator..)?);
    if !matches!(mid_count, 3 | 4) {
        return None;
    }
    let tail = rest.get(separator + mid_bytes..)?;
    let last_separator = joiner(tail, true, true);
    if last_separator == 0 {
        return None;
    }
    let (end_count, end_bytes) = digit_run(tail.get(last_separator..)?);
    let end = prefix_bytes + separator + mid_bytes + last_separator + end_bytes;
    (end_count == 4 && !starts_digit_group(input.get(end..).unwrap_or_default())).then_some(end)
}

fn groups(
    input: &str,
    max: usize,
    check: impl Fn(usize) -> bool,
    spaces: bool,
    dot: bool,
) -> Option<(usize, usize, usize)> {
    let mut end = 0;
    let mut sum = 0;
    let mut count = 0;
    let mut start = 0;
    loop {
        let (n, bytes) = digit_run(input.get(start..).unwrap_or_default());
        if !check(n) {
            // Do not mask an incomplete prefix of a hyphen-grouped value.
            if !spaces && n != 0 {
                return None;
            }
            break;
        }
        end = start + bytes;
        sum += n;
        count += 1;
        if count == max {
            break;
        }
        let separator = joiner(input.get(end..).unwrap_or_default(), spaces, dot);
        if separator == 0 {
            break;
        }
        start = end + separator;
    }
    (count > 0 && !starts_digit_group(input.get(end..).unwrap_or_default()))
        .then_some((end, sum, count))
}

fn account_groups(input: &str) -> Option<(usize, usize, usize, [usize; 3])> {
    let mut end = 0;
    let mut sum = 0;
    let mut count = 0;
    let mut start = 0;
    let mut first_three: [usize; 3] = [0; 3];
    loop {
        let (n, bytes) = digit_run(input.get(start..).unwrap_or_default());
        let valid_segment = if count == 0 {
            (2..=8).contains(&n)
        } else {
            n >= 1
        };
        if !valid_segment {
            if n != 0 {
                return None;
            }
            break;
        }
        if let Some(slot) = first_three.get_mut(count) {
            *slot = n;
        }
        end = start + bytes;
        sum += n;
        count += 1;
        let separator = joiner(input.get(end..).unwrap_or_default(), false, false);
        if separator == 0 {
            break;
        }
        start = end + separator;
    }
    (count > 0 && !starts_digit_group(input.get(end..).unwrap_or_default())).then_some((
        end,
        sum,
        count,
        first_three,
    ))
}
