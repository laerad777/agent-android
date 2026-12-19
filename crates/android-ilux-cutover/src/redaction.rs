//! Scrubbing for unstructured audit correlation text, not RPC payloads.

use std::borrow::Cow;

const MASK: &str = "[REDACTED]";
const JSON_MASK: &str = "\"[REDACTED]\"";
const RRN: &str = "[REDACTED:RRN]";
const PHONE: &str = "[REDACTED:PHONE]";
const CARD: &str = "[REDACTED:CARD]";
const ACCOUNT: &str = "[REDACTED:ACCOUNT]";

/// Mask credentials and personal identifiers without consuming standalone waybills.
/// If nothing matches, return the original slice.
pub fn redact(input: &str) -> Cow<'_, str> {
    let mut output = None;
    let mut last = 0;
    let mut at = 0;
    let mut query = false;
    while at < input.len() {
        let rest = &input[at..];
        let ch = rest.chars().next().expect("nonempty remainder");
        let previous = at.checked_sub(1).map(|i| input.as_bytes()[i]);
        if ch == '?' {
            query = true;
        } else if ch.is_whitespace() || matches!(ch, '#' | '"' | '\'' | '<' | '>') {
            query = false;
        }
        if !previous.is_some_and(key_byte) {
            if let Some((start, end, mask)) = credential(rest, query) {
                replace(input, &mut output, &mut last, at + start, at + end, mask);
                at += end;
                continue;
            }
        }
        if ch.is_ascii_alphabetic() && !previous.is_some_and(scheme_byte) {
            if let Some((start, end)) = userinfo(rest) {
                replace(input, &mut output, &mut last, at + start, at + end, MASK);
                at += end + 1;
                continue;
            }
        }
        if ch.is_ascii_digit() || ch == '+' {
            let (end, mask) = number(rest);
            if end != 0 {
                if let Some(mask) = mask {
                    replace(input, &mut output, &mut last, at, at + end, mask);
                }
                at += end;
                continue;
            }
        }
        at += ch.len_utf8();
    }
    match output {
        None => Cow::Borrowed(input),
        Some(mut text) => {
            text.push_str(&input[last..]);
            Cow::Owned(text)
        }
    }
}

fn replace(
    input: &str,
    output: &mut Option<String>,
    last: &mut usize,
    start: usize,
    end: usize,
    mask: &str,
) {
    let output = output.get_or_insert_with(|| String::with_capacity(input.len()));
    output.push_str(&input[*last..start]);
    output.push_str(mask);
    *last = end;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Secret,
    Cookie,
    Authorization,
}

fn key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'%')
}

fn hex_byte(text: &[u8]) -> Option<u8> {
    let [a, b] = text else { return None };
    Some((char::from(*a).to_digit(16)? * 16 + char::from(*b).to_digit(16)?) as u8)
}

fn key(text: &str) -> Option<(Key, Option<u8>, usize)> {
    let bytes = text.as_bytes();
    let quote = bytes.first().copied().filter(|b| matches!(b, b'"' | b'\''));
    let mut at = usize::from(quote.is_some());
    let mut name = [0; 24];
    let mut len = 0;
    loop {
        let Some(&b) = bytes.get(at) else {
            if quote.is_some() {
                return None;
            }
            break;
        };
        if Some(b) == quote {
            at += 1;
            break;
        }
        let (decoded, width) = match (b, quote) {
            (b'%', None) => (hex_byte(bytes.get(at + 1..at + 3)?)?, 3),
            (b'\\', Some(b'"')) if bytes.get(at + 1..at + 4) == Some(b"u00") => {
                (hex_byte(bytes.get(at + 4..at + 6)?)?, 6)
            }
            (b, _) if key_byte(b) => (b, 1),
            (_, None) => break,
            _ => return None,
        };
        *name.get_mut(len)? = if decoded == b'-' {
            b'_'
        } else {
            decoded.to_ascii_lowercase()
        };
        len += 1;
        at += width;
    }
    let kind = match &name[..len] {
        b"cookie" | b"set_cookie" => Key::Cookie,
        b"authorization" | b"proxy_authorization" => Key::Authorization,
        b"api_key" | b"apikey" | b"x_api_key" | b"token" | b"access_token" | b"refresh_token"
        | b"secret" | b"client_secret" | b"password" | b"passwd" | b"pwd" | b"private_key"
        | b"session_id" | b"sessionid" => Key::Secret,
        _ => return None,
    };
    Some((kind, quote, at))
}

fn trim_horizontal(text: &str) -> &str {
    text.trim_start_matches(|c: char| {
        c.is_whitespace() && !matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
    })
}

fn credential(text: &str, query: bool) -> Option<(usize, usize, &'static str)> {
    let (kind, quote, at) = key(text)?;
    let after_key = &text[at..];
    let separator = if quote == Some(b'"') {
        after_key.trim_start()
    } else {
        trim_horizontal(after_key)
    };
    let sep = *separator.as_bytes().first()?;
    if !matches!(sep, b'=' | b':') {
        return None;
    }
    let json = sep == b':' && quote == Some(b'"');
    let value = if json {
        separator[1..].trim_start()
    } else {
        trim_horizontal(&separator[1..])
    };
    let start = text.len() - value.len();
    let line = &value[..value
        .find(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}'])
        .unwrap_or(value.len())];
    let mut end = if quote.is_none() && kind != Key::Secret && !query {
        header_value_end(kind, line)
    } else {
        match value.as_bytes().first() {
            Some(b'"' | b'\'') => quote_end(line.as_bytes()).unwrap_or(line.len()),
            Some(b'{' | b'[') => collection_end(value.as_bytes()).unwrap_or(value.len()),
            _ => line
                .find(|c: char| {
                    c.is_whitespace()
                        || (json && matches!(c, ',' | '}' | ']'))
                        || (query && matches!(c, '&' | '#'))
                        || matches!(c, '"' | '\'')
                })
                .unwrap_or(line.len()),
        }
    };
    if !json && kind == Key::Secret {
        end += value[end..].bytes().take_while(|b| *b == b';').count();
    }
    Some((start, start + end, if json { JSON_MASK } else { MASK }))
}

fn header_value_end(kind: Key, line: &str) -> usize {
    let trimmed = line.trim_end();
    let Some(split) = trimmed
        .len()
        .checked_sub(15)
        .filter(|i| trimmed.is_char_boundary(*i))
    else {
        return line.len();
    };
    let (prefix, tail) = trimmed.split_at(split);
    let before = prefix.trim_end();
    let authentication_scheme = kind == Key::Authorization
        && [
            "bearer",
            "basic",
            "digest",
            "negotiate",
            "ntlm",
            "oauth",
            "token",
        ]
        .iter()
        .any(|scheme| before.eq_ignore_ascii_case(scheme));
    if waybill(tail)
        && before.len() < prefix.len()
        && !before.is_empty()
        && !before.ends_with(['=', ':', '&'])
        && !authentication_scheme
        && quotes_balanced(before)
    {
        before.len()
    } else {
        line.len()
    }
}

fn quote_end(bytes: &[u8]) -> Option<usize> {
    let quote = *bytes.first()?;
    let mut chars = bytes.iter().copied().enumerate().skip(1);
    while let Some((i, byte)) = chars.next() {
        if byte == quote {
            return Some(i + 1);
        }
        if byte == b'\\' {
            chars.next();
        }
    }
    None
}

fn quotes_balanced(mut text: &str) -> bool {
    while let Some(open) = text.find(['"', '\'']) {
        let Some(end) = quote_end(&text.as_bytes()[open..]) else {
            return false;
        };
        text = &text[open + end..];
    }
    true
}

fn collection_end(bytes: &[u8]) -> Option<usize> {
    let mut stack = Vec::new();
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        match *byte {
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(*byte) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(at + 1);
                }
            }
            b'"' | b'\'' => {
                at += quote_end(&bytes[at..])?;
                continue;
            }
            _ => (),
        }
        at += 1;
    }
    None
}

fn scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn userinfo(text: &str) -> Option<(usize, usize)> {
    let scheme = text.bytes().take_while(|b| scheme_byte(*b)).count();
    let rest = text[scheme..].strip_prefix("://")?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>'))
        .unwrap_or(rest.len());
    let at = rest[..end].rfind('@')?;
    (at != 0).then_some((scheme + 3, scheme + 3 + at))
}

fn digits(text: &str) -> usize {
    text.bytes().take_while(u8::is_ascii_digit).count()
}

fn dash(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{fe63}' | '\u{ff0d}'
    )
}

fn rrn_separator(text: &str) -> usize {
    fn separator(c: char) -> bool {
        dash(c)
            || matches!(
                c,
                '~' | '\u{301c}' | '\u{ff5e}' | '\u{223c}' | '\u{02dc}' | '.' | ' ' | '\u{a0}'
            )
    }
    let raw = text
        .chars()
        .next()
        .filter(|c| separator(*c))
        .map_or(0, char::len_utf8);
    let width = if raw == 0 {
        if let Some(escaped) = text.strip_prefix("\\u").and_then(|t| t.get(..4)) {
            if escaped.bytes().all(|b| b.is_ascii_hexdigit())
                && u32::from_str_radix(escaped, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .is_some_and(separator)
            {
                6
            } else {
                return 0;
            }
        } else {
            return 0;
        }
    } else {
        raw
    };
    let tail = &text[width..];
    width
        + if tail.starts_with('\u{303}') {
            2
        } else if tail.starts_with("\\u0303") {
            6
        } else {
            0
        }
}

fn waybill(text: &str) -> bool {
    let mut parts = text.split('-');
    [5, 4, 4].into_iter().all(|n| {
        parts
            .next()
            .is_some_and(|part| part.len() == n && part.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn digit_group_follows(text: &str) -> bool {
    text.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || text.chars().next().is_some_and(|c| {
            dash(c)
                && text
                    .as_bytes()
                    .get(c.len_utf8())
                    .is_some_and(u8::is_ascii_digit)
        })
}

fn joiner(text: &str, spaces: bool) -> usize {
    text.chars()
        .next()
        .filter(|c| dash(*c) || spaces && matches!(c, ' ' | '\u{a0}'))
        .map_or(0, char::len_utf8)
}

fn phone(text: &str, domestic: bool) -> Option<usize> {
    let width = if domestic { 3 } else { 2 };
    let prefix = text.get(..width)?;
    let prefix = if domestic {
        prefix.strip_prefix('0')?
    } else {
        prefix
    };
    if !matches!(prefix, "10" | "11" | "16" | "17" | "18" | "19") {
        return None;
    }
    let first = joiner(&text[width..], true);
    let middle = digits(&text[width + first..]);
    if first == 0 {
        return matches!(middle, 7 | 8).then_some(width + middle);
    }
    let next = width + first + middle;
    let second = joiner(&text[next..], true);
    if !matches!(middle, 3 | 4) || second == 0 || digits(&text[next + second..]) != 4 {
        return None;
    }
    let end = next + second + 4;
    (!digit_group_follows(&text[end..])).then_some(end)
}

fn number(text: &str) -> (usize, Option<&'static str>) {
    if let Some(national) = text.strip_prefix("+82") {
        let prefix = 3 + joiner(national, true);
        if let Some(end) = phone(&text[prefix..], false) {
            return (prefix + end, Some(PHONE));
        }
    }
    let n = digits(text);
    if n == 6 {
        let sep = rrn_separator(&text[n..]);
        if sep != 0 && digits(&text[n + sep..]) == 7 {
            return (n + sep + 7, Some(RRN));
        }
    }
    if n == 5 && text.get(..15).is_some_and(waybill) && !digit_group_follows(&text[15..]) {
        return (15, None);
    }
    if let Some(end) = phone(text, true) {
        return (end, Some(PHONE));
    }
    if let Some((end, _, 4)) = groups(text, 4, true, |n| n == 4) {
        return (end, Some(CARD));
    }
    if let Some((end, total, count)) = groups(text, 6, false, |n| (2..=8).contains(&n)) {
        if count >= 2 && total >= 10 && !text[..end].split('-').map(str::len).eq([3, 2, 5]) {
            return (end, Some(ACCOUNT));
        }
    }
    (
        n,
        match n {
            13 => Some(RRN),
            16 => Some(CARD),
            10..=15 => Some(ACCOUNT),
            _ => None,
        },
    )
}

fn groups(
    text: &str,
    max: usize,
    spaces: bool,
    valid: impl Fn(usize) -> bool,
) -> Option<(usize, usize, usize)> {
    let mut total = 0;
    let mut count = 0;
    let mut at = 0;
    let mut end = 0;
    while count < max {
        let n = digits(&text[at..]);
        if !valid(n) {
            if !spaces && n != 0 {
                return None;
            }
            break;
        }
        total += n;
        count += 1;
        end = at + n;
        let sep = joiner(&text[end..], spaces);
        if sep == 0 {
            break;
        }
        at = end + sep;
    }
    (!digit_group_follows(&text[end..])).then_some((end, total, count))
}
