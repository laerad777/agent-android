//! Scrubbing for unstructured audit correlation text, not RPC payloads.
//!
//! Synchronized with canonical `ilux` (`commerce-kernel::Redactor` through `#69`/`#73`/`#79`)
//! including: escaped/triple-escaped/unicode-escaped JSON, multi-token `Bearer`/`Basic`/`Token`/`OAuth`,
//! prefixed & compact credential keys (up to 512 chars), fullwidth Latin & Cyrillic/Greek confusable
//! homoglyph keys, URL-encoded `%3D`/`%3A` separators and `%26`/`%23` query stops, obs-fold multiline
//! HTTP headers, protocol-relative `//user:pass@host`, `0082`/`+82` & parenthesized mobile phones,
//! full-width digits, zero-width (`ZWNJ`/`ZWJ`/`WJ`/`ZWSP`/`BOM`/SHY) & combining-mark obfuscation,
//! dot-phones, 1..9-digit bank accounts, 15-digit Amex, chained card+RRN/card+phone/card+card,
//! extended/compound RRN separators, strict `60249-9434-7809` waybill preservation outside secret
//! contexts, zero panics, and strict fixed-point idempotence.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use crate::normalize::{fold_confusables, is_invisible_or_whitespace as is_invisible};

/// Canonical plain redaction marker.
pub const REDACTION_MARKER: &str = "[REDACTED]";
/// Canonical category marker for Korean Resident Registration Numbers.
pub const MASK_RRN: &str = "[REDACTED:RRN]";
/// Canonical category marker for phone numbers.
pub const MASK_PHONE: &str = "[REDACTED:PHONE]";
/// Canonical category marker for payment card numbers.
pub const MASK_CARD: &str = "[REDACTED:CARD]";
/// Canonical category marker for bank/safe accounts (`050*`, etc.).
pub const MASK_ACCOUNT: &str = "[REDACTED:ACCOUNT]";

const MASK: &str = REDACTION_MARKER;
const RRN: &str = MASK_RRN;
const PHONE: &str = MASK_PHONE;
const CARD: &str = MASK_CARD;
const ACCOUNT: &str = MASK_ACCOUNT;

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

/// Stateless canonical redactor. Cheap to construct and share.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Redactor;

impl Redactor {
    /// Construct a redactor.
    pub const fn new() -> Self {
        Self
    }

    /// Return a redacted copy of `input` (strict fixed point).
    pub fn redact(&self, input: &str) -> String {
        redact(input).into_owned()
    }

    /// Return a redacted `Cow<'a, str>`, borrowing `input` without allocating
    /// when nothing matches.
    pub fn redact_cow<'a>(&self, input: &'a str) -> Cow<'a, str> {
        redact(input)
    }

    /// Redact `input` and wrap the result in [`Redacted`].
    pub fn redact_value(&self, input: &str) -> Redacted<String> {
        Redacted::new(self.redact(input))
    }
}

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
    let mut current = match redact_once(input) {
        Cow::Borrowed(clean) => return Cow::Borrowed(clean),
        Cow::Owned(redacted) => redacted,
    };
    // Bounded fixed-point pass: redacting a trailing token can expose a previously
    // adjacent masked pattern (e.g. `4111-2222-3333-4444900101` or chained phones).
    // Already-redacted text returns `Cow::Borrowed` without allocating, so clean text
    // pays zero extra work.
    for _ in 0..64 {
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
    let mut just_replaced = false;
    let mut otp_line = OtpLine::default();
    let has_scheme = input.contains("//");
    let has_kv = input
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b':' | b'=' | b'%' | b'\\'))
        || input.contains('\u{ff1d}')
        || input.contains('\u{ff1a}');

    while cursor < input.len() {
        let prev_replaced = just_replaced;
        just_replaced = false;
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
        let previous_byte = cursor
            .checked_sub(1)
            .and_then(|index| input.as_bytes().get(index).copied());
        let check_url = has_scheme && !in_scheme_run && ch.is_ascii_alphabetic();
        in_scheme_run =
            has_scheme && (check_url || (in_scheme_run && ch.is_ascii() && scheme_byte(ch as u8)));
        let escaped_prefix =
            starts_escaped_quote(rest).is_some() || starts_unicode_quote(rest).is_some();
        let preceded_by_encoded_delim = (cursor >= 3
            && input
                .as_bytes()
                .get(cursor - 3..cursor)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"%26") || b.eq_ignore_ascii_case(b"%3f")))
            || (cursor >= 5
                && input.as_bytes().get(cursor - 5..cursor).is_some_and(|b| {
                    b.eq_ignore_ascii_case(b"%2526") || b.eq_ignore_ascii_case(b"%253f")
                }));
        let quoted_start = matches!(ch, '"' | '\'');
        let prev_is_key_char = input
            .get(..cursor)
            .and_then(|prefix| prefix.chars().next_back())
            .is_some_and(|prev| confusable_key_byte(prev).is_some());
        if escaped_prefix || quoted_start || preceded_by_encoded_delim || !prev_is_key_char {
            if has_kv {
                if let Some((start, end, mask)) = secret(rest, query || preceded_by_encoded_delim) {
                    replace(
                        &mut out,
                        input,
                        &mut copied,
                        cursor + start,
                        cursor + end,
                        mask,
                    );
                    cursor += end;
                    in_scheme_run = false;
                    just_replaced = true;
                    continue;
                }
            }
            if !escaped_prefix && !quoted_start {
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
                    in_scheme_run = false;
                    just_replaced = true;
                    continue;
                }
                if let Some(end) = provider_token(rest) {
                    replace(&mut out, input, &mut copied, cursor, cursor + end, MASK);
                    cursor += end;
                    in_scheme_run = false;
                    just_replaced = true;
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
        if has_scheme
            && ch == '/'
            && rest.starts_with("//")
            && !previous_byte.is_some_and(|b| matches!(b, b':' | b'/'))
        {
            if let Some((start, end)) = protocol_relative_userinfo(rest) {
                replace(
                    &mut out,
                    input,
                    &mut copied,
                    cursor + start,
                    cursor + end,
                    MASK,
                );
                cursor += end + 1;
                in_scheme_run = false;
                continue;
            }
        }
        if matches!(ch, '(' | '\u{ff08}') {
            if let Some(end) = parenthesized_phone(rest) {
                replace(&mut out, input, &mut copied, cursor, cursor + end, PHONE);
                cursor += end;
                in_scheme_run = false;
                just_replaced = true;
                continue;
            }
        }
        if (is_digit_char(ch) || ch == '+' || ch == '\u{ff0b}')
            && (prev_replaced
                || !input
                    .get(..cursor)
                    .and_then(|prefix| prefix.chars().next_back())
                    .is_some_and(is_digit_char))
        {
            if let Some((end, mask)) = number(rest) {
                if let Some(mask) = mask {
                    replace(&mut out, input, &mut copied, cursor, cursor + end, mask);
                    just_replaced = true;
                    cursor += end;
                    in_scheme_run = false;
                    continue;
                } else if !prev_replaced {
                    if let Some(otp_end) = otp_code(input, cursor, rest, &mut otp_line) {
                        replace(&mut out, input, &mut copied, cursor, cursor + otp_end, MASK);
                        just_replaced = true;
                        cursor += otp_end;
                        in_scheme_run = false;
                        continue;
                    }
                }
                cursor += end;
                in_scheme_run = false;
                continue;
            }
            if !prev_replaced {
                if let Some(end) = otp_code(input, cursor, rest, &mut otp_line) {
                    replace(&mut out, input, &mut copied, cursor, cursor + end, MASK);
                    cursor += end;
                    in_scheme_run = false;
                    just_replaced = true;
                    continue;
                }
            }
        }
        cursor += ch.len_utf8();
    }
    out.map_or(Cow::Borrowed(input), |mut output| {
        if let Some(tail) = input.get(copied..) {
            output.push_str(tail);
        }
        Cow::Owned(output)
    })
}

fn replace(
    out: &mut Option<String>,
    input: &str,
    copied: &mut usize,
    start: usize,
    end: usize,
    mask: &str,
) {
    if out.is_none() && input.get(start..end) == Some(mask) {
        return;
    }
    let out = out.get_or_insert_with(|| String::with_capacity(input.len()));
    if let Some(segment) = input.get(*copied..start) {
        out.push_str(segment);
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

/// Normalizes ASCII key characters, fullwidth Latin/digits/underscore/hyphen, and common
/// Cyrillic/Greek confusable homoglyphs to lowercase ASCII key bytes.
fn confusable_key_byte(ch: char) -> Option<u8> {
    if ch.is_ascii() {
        let byte = ch as u8;
        return key_byte(byte).then_some(byte);
    }
    match ch {
        '\u{ff21}'..='\u{ff3a}' => Some(b'a' + (ch as u32 - 0xff21) as u8),
        '\u{ff41}'..='\u{ff5a}' => Some(b'a' + (ch as u32 - 0xff41) as u8),
        '\u{ff10}'..='\u{ff19}' => Some(b'0' + (ch as u32 - 0xff10) as u8),
        '\u{ff3f}' | '\u{ff0d}' => Some(b'_'),
        // Cyrillic homoglyphs
        '\u{0430}' | '\u{0410}' => Some(b'a'),
        '\u{0412}' => Some(b'b'),
        '\u{0441}' | '\u{0421}' => Some(b'c'),
        '\u{0501}' => Some(b'd'),
        '\u{0435}' | '\u{0415}' => Some(b'e'),
        '\u{04bb}' | '\u{041d}' => Some(b'h'),
        '\u{0456}' | '\u{0406}' | '\u{0457}' => Some(b'i'),
        '\u{0458}' | '\u{0408}' => Some(b'j'),
        '\u{043a}' | '\u{041a}' | '\u{049b}' => Some(b'k'),
        '\u{043c}' | '\u{041c}' => Some(b'm'),
        '\u{043e}' | '\u{041e}' => Some(b'o'),
        '\u{0440}' | '\u{0420}' => Some(b'p'),
        '\u{0455}' | '\u{0405}' => Some(b's'),
        '\u{0442}' | '\u{0422}' => Some(b't'),
        '\u{0443}' | '\u{0423}' => Some(b'y'),
        '\u{0445}' | '\u{0425}' => Some(b'x'),
        '\u{051d}' => Some(b'w'),
        // Greek homoglyphs
        '\u{03b1}' | '\u{0391}' => Some(b'a'),
        '\u{0392}' => Some(b'b'),
        '\u{03b5}' | '\u{0395}' => Some(b'e'),
        '\u{0396}' => Some(b'z'),
        '\u{0397}' => Some(b'h'),
        '\u{03b7}' | '\u{03bd}' | '\u{039d}' => Some(b'n'),
        '\u{03b9}' | '\u{0399}' => Some(b'i'),
        '\u{03ba}' | '\u{039a}' => Some(b'k'),
        '\u{03bc}' | '\u{039c}' => Some(b'm'),
        '\u{03bf}' | '\u{039f}' => Some(b'o'),
        '\u{03c1}' | '\u{03a1}' => Some(b'p'),
        '\u{03c2}' | '\u{03f2}' | '\u{03f9}' => Some(b'c'),
        '\u{03c4}' | '\u{03a4}' => Some(b't'),
        '\u{03c5}' | '\u{03a5}' => Some(b'y'),
        '\u{03c7}' | '\u{03a7}' => Some(b'x'),
        // Armenian homoglyphs (e.g. `tօken=`)
        '\u{0561}' => Some(b'a'),
        '\u{0565}' => Some(b'e'),
        '\u{0570}' => Some(b'h'),
        '\u{056b}' => Some(b'i'),
        '\u{0574}' => Some(b'm'),
        '\u{0578}' => Some(b'n'),
        '\u{0585}' | '\u{0555}' => Some(b'o'),
        '\u{057a}' => Some(b'p'),
        '\u{0580}' => Some(b'r'),
        '\u{057d}' | '\u{054d}' => Some(b's'),
        '\u{057f}' => Some(b't'),
        '\u{0576}' => Some(b'u'),
        // Mathematical Alphanumeric Symbols Latin (Bold, Italic, Bold Italic, Sans-Serif, Monospace)
        '\u{1d400}'..='\u{1d433}' => Some(b'a' + ((ch as u32 - 0x1d400) % 26) as u8),
        '\u{1d434}'..='\u{1d467}' => Some(b'a' + ((ch as u32 - 0x1d434) % 26) as u8),
        '\u{1d468}'..='\u{1d49b}' => Some(b'a' + ((ch as u32 - 0x1d468) % 26) as u8),
        '\u{1d5a0}'..='\u{1d5d3}' => Some(b'a' + ((ch as u32 - 0x1d5a0) % 26) as u8),
        '\u{1d5d4}'..='\u{1d607}' => Some(b'a' + ((ch as u32 - 0x1d5d4) % 26) as u8),
        '\u{1d670}'..='\u{1d6a3}' => Some(b'a' + ((ch as u32 - 0x1d670) % 26) as u8),
        '\u{1d7ce}'..='\u{1d7ff}' => Some(b'0' + ((ch as u32 - 0x1d7ce) % 10) as u8),
        _ => None,
    }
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
    TripleEscapedDouble,
    Quad7EscapedDouble,
    Quad8EscapedDouble,
    Quad15EscapedDouble,
    UnicodeEscapedDouble,
    DoubleUnicodeEscapedDouble,
}

fn starts_escaped_quote(input: &str) -> Option<(QuoteKind, usize)> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'\\') {
        return None;
    }
    let bs = bytes.iter().take_while(|&&b| b == b'\\').count();
    if bytes.get(bs) != Some(&b'"') {
        return None;
    }
    let kind = match bs {
        1 => QuoteKind::EscapedDouble,
        3 => QuoteKind::TripleEscapedDouble,
        7 => QuoteKind::Quad7EscapedDouble,
        8 => QuoteKind::Quad8EscapedDouble,
        15 => QuoteKind::Quad15EscapedDouble,
        _ => return None,
    };
    Some((kind, bs + 1))
}

fn escaped_quote_bs_count(quote: QuoteKind) -> Option<usize> {
    match quote {
        QuoteKind::EscapedDouble => Some(1),
        QuoteKind::TripleEscapedDouble => Some(3),
        QuoteKind::Quad7EscapedDouble => Some(7),
        QuoteKind::Quad8EscapedDouble => Some(8),
        QuoteKind::Quad15EscapedDouble => Some(15),
        _ => None,
    }
}

fn starts_unicode_quote(input: &str) -> Option<(QuoteKind, usize)> {
    let bytes = input.as_bytes();
    if bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\\\u0022"))
    {
        return Some((QuoteKind::DoubleUnicodeEscapedDouble, 7));
    }
    if bytes
        .get(..6)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\u0022"))
    {
        return Some((QuoteKind::UnicodeEscapedDouble, 6));
    }
    None
}

fn is_key_obfuscator(c: char) -> bool {
    c == '\0'
        || matches!(c, '\u{0300}'..='\u{036f}')
        || (!c.is_ascii_whitespace()
            && !matches!(
                c,
                '\u{000b}' | '\u{000c}' | '\u{001c}'
                    ..='\u{001e}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
            )
            && is_invisible(c))
}

fn is_auth_scheme(word: &str) -> bool {
    AUTH_SCHEMES
        .iter()
        .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

fn match_confusable_auth_scheme(input: &str) -> Option<(&'static str, usize)> {
    let mut norm = [0_u8; 8];
    let mut norm_len = 0usize;
    let mut byte_pos = 0usize;
    for ch in input.chars() {
        if is_key_obfuscator(ch) {
            if norm_len == 0 {
                return None;
            }
            byte_pos += ch.len_utf8();
            continue;
        }
        let Some(b) = confusable_key_byte(ch) else {
            break;
        };
        if !b.is_ascii_alphabetic() {
            break;
        }
        if norm_len >= norm.len() {
            return None;
        }
        if let Some(slot) = norm.get_mut(norm_len) {
            *slot = b.to_ascii_lowercase();
            norm_len += 1;
        }
        byte_pos += ch.len_utf8();
    }
    let word = norm.get(..norm_len)?;
    let canonical = match word {
        b"bearer" => "bearer",
        b"basic" => "basic",
        b"token" => "token",
        b"oauth" => "oauth",
        _ => return None,
    };
    Some((canonical, byte_pos))
}

fn standalone_auth_scheme(input: &str) -> Option<(usize, usize)> {
    let (scheme, scheme_len) = match_confusable_auth_scheme(input)?;
    let after = input.get(scheme_len..)?;
    let trimmed = trim_horizontal(after);
    if trimmed.len() == after.len() || trimmed.is_empty() {
        return None;
    }
    let first_byte = *trimmed.as_bytes().first()?;
    if matches!(first_byte, b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}') {
        return None;
    }
    let start = input.len() - trimmed.len();
    let line = trimmed.get(..trimmed.find(['\r', '\n']).unwrap_or(trimmed.len()))?;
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
    // Avoid masking ordinary prose after "Basic " / "Token " / "OAuth ".
    if scheme == "basic" && !looks_like_basic_credential(token) {
        return None;
    }
    if (scheme == "token" || scheme == "oauth") && !looks_like_standalone_token(token) {
        return None;
    }
    if scheme == "bearer" && !token.bytes().all(is_auth_token_byte) {
        return None;
    }
    Some((start, start + token_end))
}

fn looks_like_standalone_token(token: &str) -> bool {
    if token.len() < 8 || !token.bytes().all(is_auth_token_byte) {
        return false;
    }
    if looks_like_basic_credential(token) {
        return true;
    }
    token
        .bytes()
        .any(|b| matches!(b, b'_' | b'-' | b'.' | b':' | b'~'))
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
        .is_some_and(|rest| rest.iter().any(u8::is_ascii_uppercase));
    has_lower && has_inner_upper
}

fn is_auth_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b':')
}

fn parse_separator(separator: &str, quote: QuoteKind) -> Option<(u8, usize, bool)> {
    let bytes = separator.as_bytes();
    if let Some(&b @ (b':' | b'=')) = bytes.first() {
        return Some((b, 1, false));
    }
    if let Some(ch) = first(separator) {
        if ch == '\u{ff1a}' {
            return Some((b':', ch.len_utf8(), false));
        }
        if ch == '\u{ff1d}' {
            return Some((b'=', ch.len_utf8(), false));
        }
    }
    if bytes.first() == Some(&b'%') && quote == QuoteKind::None {
        let decoded = hex_byte(bytes.get(1..3)?)?;
        if matches!(decoded, b':' | b'=') {
            return Some((decoded, 3, true));
        }
        if decoded == b'%' {
            if let Some(inner) = bytes.get(3..5).and_then(hex_byte) {
                if matches!(inner, b':' | b'=') {
                    return Some((inner, 5, true));
                }
            }
        }
    }
    if bytes
        .get(..6)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\u003a"))
    {
        return Some((b':', 6, false));
    }
    if bytes
        .get(..6)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\u003d"))
    {
        return Some((b'=', 6, false));
    }
    if bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\\\u003a"))
    {
        return Some((b':', 7, false));
    }
    if bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"\\\\u003d"))
    {
        return Some((b'=', 7, false));
    }
    None
}

fn secret(input: &str, query: bool) -> Option<(usize, usize, &'static str)> {
    let (key, key_end, quote) = recognize_key(input)?;
    let after_key = input.get(key_end..)?;
    let separator = if matches!(quote, QuoteKind::Double) || escaped_quote_bs_count(quote).is_some()
    {
        after_key.trim_start_matches(char::is_whitespace)
    } else {
        trim_horizontal(after_key)
    };
    let (delimiter, delim_len, encoded_delim) = parse_separator(separator, quote)?;
    let after_separator = separator.get(delim_len..)?;
    let escaped_bs = escaped_quote_bs_count(quote).filter(|_| delimiter == b':');
    let unicode_escaped_json = matches!(
        quote,
        QuoteKind::UnicodeEscapedDouble | QuoteKind::DoubleUnicodeEscapedDouble
    ) && delimiter == b':';
    let json = quote == QuoteKind::Double && delimiter == b':';
    let value = if json || escaped_bs.is_some() || unicode_escaped_json {
        after_separator.trim_start_matches(char::is_whitespace)
    } else {
        trim_horizontal(after_separator)
    };
    let start = input.len() - value.len();
    let line = value.get(..value.find(['\r', '\n']).unwrap_or(value.len()))?;
    let effective_query = query || encoded_delim;
    let end = if quote == QuoteKind::None && !matches!(key, Key::Credential) && !effective_query {
        let header_slice = obs_fold_header_slice(value);
        header_end(key, header_slice)
    } else if let Some(bs) = escaped_bs {
        if bs == 1 {
            escaped_json_end(value, line)
        } else if bs == 3 {
            triple_escaped_json_end(value, line)
        } else {
            multi_escaped_json_end(value, line, bs)
        }
    } else if unicode_escaped_json {
        unicode_escaped_json_end(value, line, quote)
    } else {
        credential_end(value, line, json, effective_query, encoded_delim)
    };
    let mask = match escaped_bs {
        Some(1) => "\\\"[REDACTED]\\\"",
        Some(3) => "\\\\\\\"[REDACTED]\\\\\\\"",
        Some(7) => "\\\\\\\\\\\\\\\"[REDACTED]\\\\\\\\\\\\\\\"",
        Some(8) => "\\\\\\\\\\\\\\\\\"[REDACTED]\\\\\\\\\\\\\\\\\"",
        Some(15) => "\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"[REDACTED]\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"",
        _ if quote == QuoteKind::UnicodeEscapedDouble && delimiter == b':' => {
            "\\u0022[REDACTED]\\u0022"
        }
        _ if quote == QuoteKind::DoubleUnicodeEscapedDouble && delimiter == b':' => {
            "\\\\u0022[REDACTED]\\\\u0022"
        }
        _ if json => "\"[REDACTED]\"",
        _ => MASK,
    };
    Some((start, start + end, mask))
}

fn matches_bs_quote(bytes: &[u8], pos: usize, bs: usize) -> bool {
    let Some(slice) = bytes.get(pos..pos + bs + 1) else {
        return false;
    };
    slice
        .get(..bs)
        .is_some_and(|s| s.iter().all(|&b| b == b'\\'))
        && slice.get(bs) == Some(&b'"')
}

fn multi_escaped_json_end(value: &str, line: &str, bs: usize) -> usize {
    let bytes = value.as_bytes();
    if matches_bs_quote(bytes, 0, bs) {
        let mut idx = bs + 1;
        while idx < bytes.len() {
            if matches_bs_quote(bytes, idx, bs) {
                return idx + bs + 1;
            }
            if bytes.get(idx) == Some(&b'\\') && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            idx += 1;
        }
        return value.len();
    }
    line.find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '"'))
        .unwrap_or(line.len())
}

fn triple_escaped_json_end(value: &str, line: &str) -> usize {
    if value.starts_with("\\\\\\\"") {
        return triple_escaped_quote_end(value.as_bytes()).unwrap_or(value.len());
    }
    if matches!(value.as_bytes().first(), Some(b'{' | b'[')) {
        return triple_escaped_collection_end(value.as_bytes()).unwrap_or(value.len());
    }
    line.find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '"'))
        .unwrap_or(line.len())
}

fn triple_escaped_quote_end(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"\\\\\\\"") {
        return None;
    }
    let mut index = 4;
    while index < bytes.len() {
        if bytes.get(index..index + 8) == Some(b"\\\\\\\\\\\\\\\\")
            || bytes.get(index..index + 8) == Some(b"\\\\\\\\\\\\\\\"")
        {
            index += 8;
            continue;
        }
        if bytes.get(index..index + 4) == Some(b"\\\\\\\"") {
            return Some(index + 4);
        }
        if bytes.get(index) == Some(&b'\\') && index + 1 < bytes.len() {
            index += 2;
            continue;
        }
        index += 1;
    }
    None
}

fn triple_escaped_collection_end(bytes: &[u8]) -> Option<usize> {
    let mut end = 0;
    let mut stack = Vec::new();
    while let Some(&byte) = bytes.get(end) {
        if bytes.get(end..end + 4) == Some(b"\\\\\\\"") {
            end += triple_escaped_quote_end(bytes.get(end..)?)?;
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

fn unicode_escaped_json_end(value: &str, line: &str, quote: QuoteKind) -> usize {
    let delim: &[u8] = match quote {
        QuoteKind::DoubleUnicodeEscapedDouble => b"\\\\u0022",
        _ => b"\\u0022",
    };
    let dlen = delim.len();
    if value
        .as_bytes()
        .get(..dlen)
        .is_some_and(|head| head.eq_ignore_ascii_case(delim))
    {
        let mut idx = dlen;
        while idx + dlen <= value.len() {
            if value
                .as_bytes()
                .get(idx..idx + dlen)
                .is_some_and(|slice| slice.eq_ignore_ascii_case(delim))
            {
                return idx + dlen;
            }
            idx += 1;
        }
        return value.len();
    }
    line.find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '"'))
        .unwrap_or(line.len())
}

fn obs_fold_header_slice(value: &str) -> &str {
    let mut end = value.find(['\r', '\n']).unwrap_or(value.len());
    while let Some(rest) = value.get(end..) {
        let nl_len = if rest.starts_with("\r\n") {
            2
        } else if rest.starts_with(['\r', '\n']) {
            1
        } else {
            break;
        };
        let Some(next) = rest.get(nl_len..) else {
            break;
        };
        if !matches!(next.as_bytes().first(), Some(b' ' | b'\t')) {
            break;
        }
        let next_end = next.find(['\r', '\n']).unwrap_or(next.len());
        end += nl_len + next_end;
    }
    value.get(..end).unwrap_or(value)
}

fn trim_horizontal(input: &str) -> &str {
    input.trim_start_matches(|c: char| c != '\r' && c != '\n' && c.is_whitespace())
}

fn recognize_key(input: &str) -> Option<(Key, usize, QuoteKind)> {
    let bytes = input.as_bytes();
    let (quote, mut index) = if let Some((kind, width)) = starts_unicode_quote(input) {
        (kind, width)
    } else if let Some((kind, width)) = starts_escaped_quote(input) {
        (kind, width)
    } else if bytes.first() == Some(&b'"') {
        (QuoteKind::Double, 1)
    } else if bytes.first() == Some(&b'\'') {
        (QuoteKind::Single, 1)
    } else {
        (QuoteKind::None, 0)
    };
    let mut key = [0_u8; 64];
    let mut len = 0;
    let mut total_chars = 0;
    while let Some(&byte) = bytes.get(index) {
        let ch = input.get(index..).and_then(first)?;
        if is_key_obfuscator(ch) {
            index += ch.len_utf8();
            continue;
        }
        match quote {
            QuoteKind::DoubleUnicodeEscapedDouble
                if bytes
                    .get(index..index + 7)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"\\\\u0022")) =>
            {
                break;
            }
            QuoteKind::UnicodeEscapedDouble
                if bytes
                    .get(index..index + 6)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"\\u0022")) =>
            {
                break;
            }
            QuoteKind::TripleEscapedDouble if bytes.get(index..index + 4) == Some(b"\\\\\\\"") => {
                break;
            }
            QuoteKind::Quad7EscapedDouble if matches_bs_quote(bytes, index, 7) => break,
            QuoteKind::Quad8EscapedDouble if matches_bs_quote(bytes, index, 8) => break,
            QuoteKind::Quad15EscapedDouble if matches_bs_quote(bytes, index, 15) => break,
            QuoteKind::EscapedDouble if bytes.get(index..index + 2) == Some(b"\\\"") => break,
            QuoteKind::Double if byte == b'"' => break,
            QuoteKind::Single if byte == b'\'' => break,
            QuoteKind::None if confusable_key_byte(ch).is_none() => break,
            _ => (),
        }
        // Stop before URL-encoded (`%3D`/`%3A`) or double-URL-encoded (`%253D`/`%253A`) delimiters in unquoted keys.
        if byte == b'%' && quote == QuoteKind::None {
            let decoded = hex_byte(bytes.get(index + 1..index + 3)?)?;
            if matches!(decoded, b'=' | b':') {
                break;
            }
            if decoded == b'%'
                && bytes
                    .get(index + 3..index + 5)
                    .and_then(hex_byte)
                    .is_some_and(|inner| matches!(inner, b'=' | b':'))
            {
                break;
            }
        }
        if total_chars >= 512 {
            return None;
        }
        let (decoded, width) = if !ch.is_ascii() {
            (confusable_key_byte(ch).unwrap_or(0xff), ch.len_utf8())
        } else {
            match (byte, quote) {
                (b'%', QuoteKind::None) => {
                    let first_byte = hex_byte(bytes.get(index + 1..index + 3)?)?;
                    if first_byte == b'%' {
                        if let Some(inner) = bytes.get(index + 3..index + 5).and_then(hex_byte) {
                            (inner, 5)
                        } else {
                            (first_byte, 3)
                        }
                    } else {
                        (first_byte, 3)
                    }
                }
                (b'\\', QuoteKind::Double | QuoteKind::Single)
                    if bytes.get(index + 1..index + 4) == Some(b"u00") =>
                {
                    (hex_byte(bytes.get(index + 4..index + 6)?)?, 6)
                }
                (
                    b'\\',
                    QuoteKind::EscapedDouble
                    | QuoteKind::TripleEscapedDouble
                    | QuoteKind::DoubleUnicodeEscapedDouble,
                ) if bytes.get(index + 1..index + 5) == Some(b"\\u00") => {
                    (hex_byte(bytes.get(index + 5..index + 7)?)?, 7)
                }
                _ => (byte, 1),
            }
        };
        let norm = if decoded == b'-' {
            b'_'
        } else {
            decoded.to_ascii_lowercase()
        };
        if len < key.len() {
            if let Some(slot) = key.get_mut(len) {
                *slot = norm;
                len += 1;
            }
        } else {
            key.copy_within(1.., 0);
            if let Some(last) = key.last_mut() {
                *last = norm;
            }
        }
        index += width;
        total_chars += 1;
    }
    match quote {
        QuoteKind::DoubleUnicodeEscapedDouble => {
            if !bytes
                .get(index..index + 7)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"\\\\u0022"))
            {
                return None;
            }
            index += 7;
        }
        QuoteKind::UnicodeEscapedDouble => {
            if !bytes
                .get(index..index + 6)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"\\u0022"))
            {
                return None;
            }
            index += 6;
        }
        QuoteKind::TripleEscapedDouble => {
            if bytes.get(index..index + 4) != Some(b"\\\\\\\"") {
                return None;
            }
            index += 4;
        }
        QuoteKind::Quad7EscapedDouble => {
            if !matches_bs_quote(bytes, index, 7) {
                return None;
            }
            index += 8;
        }
        QuoteKind::Quad8EscapedDouble => {
            if !matches_bs_quote(bytes, index, 8) {
                return None;
            }
            index += 9;
        }
        QuoteKind::Quad15EscapedDouble => {
            if !matches_bs_quote(bytes, index, 15) {
                return None;
            }
            index += 16;
        }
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
    let key = if total_chars > key.len() {
        classify_key_suffix(normalized)?
    } else {
        classify_key(normalized)?
    };
    Some((key, index, quote))
}

fn classify_key(normalized: &[u8]) -> Option<Key> {
    match normalized {
        b"cookie" | b"set_cookie" => Some(Key::Cookie),
        b"authorization" | b"proxy_authorization" => Some(Key::Authorization),
        b"api_key" | b"apikey" | b"token" | b"secret" | b"secretkey" | b"password" | b"passwd"
        | b"pwd" | b"access_token" | b"accesstoken" | b"refresh_token" | b"refreshtoken"
        | b"x_api_key" | b"client_secret" | b"clientsecret" | b"session_id" | b"sessionid"
        | b"private_key" | b"privatekey" => Some(Key::Credential),
        _ => classify_key_suffix(normalized),
    }
}

fn classify_key_suffix(normalized: &[u8]) -> Option<Key> {
    if normalized.len() > 4
        && (normalized.ends_with(b"_api_key")
            || normalized.ends_with(b"_apikey")
            || normalized.ends_with(b"_secret_key")
            || normalized.ends_with(b"_secretkey")
            || normalized.ends_with(b"_private_key")
            || normalized.ends_with(b"_privatekey")
            || normalized.ends_with(b"_access_key")
            || normalized.ends_with(b"_accesstoken")
            || normalized.ends_with(b"_refreshtoken")
            || normalized.ends_with(b"_clientsecret")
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
        && !is_non_secret_key_suffix(normalized)
    {
        Some(Key::Credential)
    } else {
        None
    }
}

/// Non-secret domain identifiers ending with `_key` or `_token` (e.g., `model_key`, `fencing_token`).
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
    let high = char::from(*bytes.first()?).to_digit(16)? as u8;
    let low = char::from(*bytes.get(1)?).to_digit(16)? as u8;
    Some(high * 16 + low)
}

/// Canonical Korea Post waybill (`5-4-4` ASCII digits separated by ASCII `-`, e.g. `60249-9434-7809`).
fn is_post_waybill(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 15 {
        return false;
    }
    bytes.get(5) == Some(&b'-')
        && bytes.get(10) == Some(&b'-')
        && bytes
            .get(0..5)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes
            .get(6..10)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
        && bytes
            .get(11..15)
            .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
}

fn header_end(key: Key, line: &str) -> usize {
    let trimmed = line.trim_end_matches(char::is_whitespace);
    let Some((prefix, waybill)) = trimmed
        .len()
        .checked_sub(15)
        .and_then(|cut| trimmed.split_at_checked(cut))
    else {
        return line.len();
    };
    let before = prefix.trim_end_matches(char::is_whitespace);
    if before.len() == prefix.len()
        || before.is_empty()
        || !is_post_waybill(waybill)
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
        let Some(slice) = header.as_bytes().get(start..) else {
            return false;
        };
        let Some(end) = quote_end(slice) else {
            return false;
        };
        let Some(rest) = header.get(start + end..) else {
            return false;
        };
        header = rest;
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
    while index < bytes.len() {
        if bytes.get(index..index + 4) == Some(b"\\\\\\\\")
            || bytes.get(index..index + 4) == Some(b"\\\\\\\"")
        {
            index += 4;
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"\\\"") {
            return Some(index + 2);
        }
        if bytes.get(index) == Some(&b'\\') {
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

fn credential_end(value: &str, line: &str, json: bool, query: bool, encoded_delim: bool) -> usize {
    let end = match value.as_bytes().first() {
        Some(b'"') if json => quote_end(value.as_bytes()).unwrap_or(value.len()),
        Some(b'\'' | b'"') => quote_end(line.as_bytes()).unwrap_or(line.len()),
        Some(b'{' | b'[') if json => collection_end(value.as_bytes()).unwrap_or(value.len()),
        Some(b'[')
            if value.starts_with(MASK)
                && (value.as_bytes().get(MASK.len()).is_none_or(|b| {
                    b.is_ascii_whitespace()
                        || matches!(b, b',' | b';' | b'}' | b']' | b')' | b'&' | b'#')
                        || (matches!(b, b'"' | b'\'')
                            && value.as_bytes().get(MASK.len() + 1).is_none_or(|next| {
                                next.is_ascii_whitespace()
                                    || matches!(
                                        next,
                                        b',' | b';' | b'}' | b']' | b')' | b'&' | b'#'
                                    )
                            }))
                }) || value.get(MASK.len()..).is_some_and(starts_with_url_scheme)) =>
        {
            MASK.len()
        }
        _ => {
            let mut first_end = line
                .find(|c: char| {
                    c.is_whitespace()
                        || (json && matches!(c, ',' | '}' | ']'))
                        || (query && matches!(c, '&' | '#'))
                })
                .unwrap_or(line.len());
            if query || encoded_delim {
                if let Some(pct_stop) = line.get(..first_end).and_then(find_encoded_query_stop) {
                    first_end = pct_stop;
                }
            }
            if !json && !query && line.get(..first_end).is_some_and(is_auth_scheme) {
                let rest = line.get(first_end..).unwrap_or_default();
                let after_ws = trim_horizontal(rest);
                if after_ws.len() < rest.len() && !after_ws.is_empty() {
                    let ws_len = rest.len() - after_ws.len();
                    let next_end = after_ws
                        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
                        .unwrap_or(after_ws.len());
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

fn find_encoded_query_stop(segment: &str) -> Option<usize> {
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes.get(i) == Some(&b'%') {
            if let Some(decoded) = bytes.get(i + 1..i + 3).and_then(hex_byte) {
                if matches!(decoded, b'&' | b'#') {
                    return Some(i);
                }
                if decoded == b'%'
                    && bytes
                        .get(i + 3..i + 5)
                        .and_then(hex_byte)
                        .is_some_and(|inner| matches!(inner, b'&' | b'#'))
                {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn protocol_relative_userinfo(input: &str) -> Option<(usize, usize)> {
    let authority = input.strip_prefix("//")?;
    let end = authority
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>'))
        .unwrap_or(authority.len());
    let span = authority.get(..end)?;
    let at = span.rfind('@').filter(|&pos| pos != 0)?;
    let host = span.get(at + 1..)?;
    if host.is_empty() || !span.get(..at)?.contains(':') {
        return None;
    }
    Some((2, 2 + at))
}

fn parenthesized_phone(input: &str) -> Option<usize> {
    let mut chars = input.chars();
    let open = chars.next()?;
    let close_expected = match open {
        '(' => ')',
        '\u{ff08}' => '\u{ff09}',
        _ => return None,
    };
    let open_len = open.len_utf8();
    let (digits_buf, prefix_bytes) = take_ascii_digits(input.get(open_len..)?, 3)?;
    if digits_buf[0] != b'0'
        || !matches!(
            &digits_buf[1..3],
            b"10" | b"11" | b"16" | b"17" | b"18" | b"19"
        )
    {
        return None;
    }
    let after_digits = input.get(open_len + prefix_bytes..)?;
    let close = first(after_digits)?;
    if close != close_expected {
        return None;
    }
    let after_close_pos = open_len + prefix_bytes + close.len_utf8();
    let after_close = input.get(after_close_pos..)?;
    let sep1 = joiner(after_close, true, true);
    let mid_start = after_close_pos + sep1;
    let (mid_count, mid_bytes) = digit_run(input.get(mid_start..)?);
    if !matches!(mid_count, 3 | 4) {
        return None;
    }
    let sep2 = joiner(input.get(mid_start + mid_bytes..)?, true, true);
    if sep2 == 0 {
        return None;
    }
    let tail_start = mid_start + mid_bytes + sep2;
    let (tail_count, tail_bytes) = digit_run(input.get(tail_start..)?);
    let end = tail_start + tail_bytes;
    (tail_count == 4 && !starts_digit_group(input.get(end..).unwrap_or_default())).then_some(end)
}

fn starts_with_url_scheme(input: &str) -> bool {
    let bytes = input.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    let scheme_end = bytes.iter().take_while(|b| scheme_byte(**b)).count();
    input
        .get(scheme_end..)
        .is_some_and(|rest| rest.starts_with("://"))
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
        '\u{0660}'..='\u{0669}' => Some((c as u32 - 0x0660) as u8),
        '\u{06f0}'..='\u{06f9}' => Some((c as u32 - 0x06f0) as u8),
        '\u{1d7ce}'..='\u{1d7ff}' => Some(((c as u32 - 0x1d7ce) % 10) as u8),
        _ => None,
    }
}

fn is_digit_char(c: char) -> bool {
    digit_value(c).is_some()
}

fn is_digit_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2060}'
            | '\u{feff}'
            | '\u{00ad}'
    )
}

/// Returns `(digit_count, byte_len)` for a run of ASCII or full-width digits,
/// ignoring combining diacritics or zero-width obfuscators embedded strictly between digits.
fn digit_run(input: &str) -> (usize, usize) {
    let mut count = 0;
    let mut bytes = 0;
    let mut pending = 0;
    for ch in input.chars() {
        if is_digit_char(ch) {
            bytes += pending + ch.len_utf8();
            pending = 0;
            count += 1;
        } else if count > 0 && is_digit_ignorable(ch) {
            pending += ch.len_utf8();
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
                | '/'
                | '\\'
                | '_'
                | ' '
                | '\t'
                | '\u{00a0}'
                | '\u{00ad}'
                | '\u{2000}'
                ..='\u{200d}' | '\u{202f}' | '\u{205f}' | '\u{2060}' | '\u{3000}' | '\u{feff}'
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

fn number(input: &str) -> Option<(usize, Option<&'static str>)> {
    if let Some(prefix_len) = international_korea_prefix(input) {
        let sep = joiner(input.get(prefix_len..).unwrap_or_default(), true, true);
        let start = prefix_len + sep;
        if let Some(rest) = input.get(start..) {
            if let Some(end) = phone(rest, false)
                .or_else(|| phone(rest, true))
                .or_else(|| parenthesized_phone(rest))
            {
                return Some((start + end, Some(PHONE)));
            }
        }
    }
    let (initial_count, initial_bytes) = digit_run(input);
    if initial_count == 6 {
        let separator = rrn_separator(input.get(initial_bytes..).unwrap_or_default());
        if separator != 0 {
            let (tail_count, tail_bytes) =
                digit_run(input.get(initial_bytes + separator..).unwrap_or_default());
            if tail_count == 7 {
                return Some((initial_bytes + separator + tail_bytes, Some(RRN)));
            }
        }
    }
    if let Some((waybill, tail)) = input.split_at_checked(15) {
        if !starts_digit_group(tail) && is_post_waybill(waybill) {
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
    if let Some(end) = chained_card_prefix(input) {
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
    if initial_count > 8 {
        let separator = rrn_separator(input.get(initial_bytes..).unwrap_or_default());
        if separator != 0 {
            let (tail_count, tail_bytes) =
                digit_run(input.get(initial_bytes + separator..).unwrap_or_default());
            if tail_count == 7 {
                return Some((initial_bytes + separator + tail_bytes, Some(RRN)));
            }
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

fn rrn_match(input: &str) -> Option<usize> {
    let (head_count, head_bytes) = digit_run(input);
    if head_count != 6 {
        return None;
    }
    let separator = rrn_separator(input.get(head_bytes..)?);
    if separator == 0 {
        return None;
    }
    let (tail_count, tail_bytes) = digit_run(input.get(head_bytes + separator..)?);
    (tail_count == 7).then_some(head_bytes + separator + tail_bytes)
}

fn card_prefix_end(input: &str) -> Option<usize> {
    let mut pos = 0;
    for _ in 0..3 {
        let (n, bytes) = digit_run(input.get(pos..)?);
        if n != 4 {
            return None;
        }
        pos += bytes;
        let sep = joiner(input.get(pos..)?, true, false);
        if sep == 0 {
            return None;
        }
        pos += sep;
    }
    let mut digits = 0;
    let mut fourth_bytes = 0;
    for ch in input.get(pos..)?.chars() {
        if is_digit_char(ch) {
            fourth_bytes += ch.len_utf8();
            digits += 1;
            if digits == 4 {
                break;
            }
        } else if digits > 0 && is_digit_ignorable(ch) {
            fourth_bytes += ch.len_utf8();
        } else {
            return None;
        }
    }
    (digits == 4).then_some(pos + fourth_bytes)
}

/// Non-recursively recognizes a 4-4-4-4 card number directly glued onto a trailing PII number
/// (e.g., `4111-2222-3333-4444900101-1234567`, `4111-2222-3333-4444010-1234-5678`, or
/// `4111-2222-3333-44445555-6666-7777-8888`) so each chained token is redacted cleanly.
fn chained_card_prefix(input: &str) -> Option<usize> {
    let card_end = card_prefix_end(input)?;
    let suffix = input.get(card_end..)?;
    if !first(suffix).is_some_and(is_digit_char) {
        return None;
    }
    let has_trailing_pii = rrn_match(suffix).is_some()
        || phone(suffix, true).is_some()
        || international_korea_prefix(suffix).is_some_and(|prefix_len| {
            let sep = joiner(suffix.get(prefix_len..).unwrap_or_default(), true, true);
            let start = prefix_len + sep;
            suffix
                .get(start..)
                .is_some_and(|s| phone(s, false).is_some() || phone(s, true).is_some())
        })
        || card_prefix_end(suffix).is_some()
        || digit_run(suffix).0 >= 10;
    has_trailing_pii.then_some(card_end)
}

fn international_korea_prefix(input: &str) -> Option<usize> {
    let mut chars = input.chars();
    let first = chars.next()?;
    if first == '+' || first == '\u{ff0b}' {
        let d8 = chars.next()?;
        let d2 = chars.next()?;
        if digit_value(d8) == Some(8) && digit_value(d2) == Some(2) {
            return Some(first.len_utf8() + d8.len_utf8() + d2.len_utf8());
        }
        return None;
    }
    if digit_value(first) == Some(0) {
        let d0 = chars.next()?;
        let d8 = chars.next()?;
        let d2 = chars.next()?;
        if digit_value(d0) == Some(0) && digit_value(d8) == Some(8) && digit_value(d2) == Some(2) {
            return Some(first.len_utf8() + d0.len_utf8() + d8.len_utf8() + d2.len_utf8());
        }
    }
    None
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

fn skip_digit_ignorables(input: &str) -> usize {
    let mut offset = 0;
    for ch in input.chars() {
        if is_digit_ignorable(ch) {
            offset += ch.len_utf8();
        } else {
            break;
        }
    }
    offset
}

fn joiner(input: &str, spaces: bool, dot: bool) -> usize {
    let lead = skip_digit_ignorables(input);
    let Some(rest) = input.get(lead..) else {
        return 0;
    };
    let Some(c) = first(rest) else { return 0 };
    if dash(c) {
        let mut len = lead + c.len_utf8();
        len += skip_digit_ignorables(input.get(len..).unwrap_or_default());
        if spaces {
            if let Some(sp) = input
                .get(len..)
                .and_then(first)
                .filter(|ch| matches!(ch, ' ' | '\u{a0}'))
            {
                len += sp.len_utf8();
                len += skip_digit_ignorables(input.get(len..).unwrap_or_default());
            }
        }
        return len;
    }
    if spaces && matches!(c, ' ' | '\u{a0}') {
        let mut len = lead + c.len_utf8();
        let after_sp_ign = skip_digit_ignorables(input.get(len..).unwrap_or_default());
        if let Some(d) = input
            .get(len + after_sp_ign..)
            .and_then(first)
            .filter(|ch| dash(*ch))
        {
            len += after_sp_ign + d.len_utf8();
            len += skip_digit_ignorables(input.get(len..).unwrap_or_default());
            if let Some(sp2) = input
                .get(len..)
                .and_then(first)
                .filter(|ch| matches!(ch, ' ' | '\u{a0}'))
            {
                len += sp2.len_utf8();
                len += skip_digit_ignorables(input.get(len..).unwrap_or_default());
            }
        }
        return len;
    }
    if dot && matches!(c, '.' | '\u{ff0e}') {
        let mut len = lead + c.len_utf8();
        len += skip_digit_ignorables(input.get(len..).unwrap_or_default());
        return len;
    }
    0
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
        let lead = skip_digit_ignorables(rest);
        let (tail_count, tail_bytes) = digit_run(rest.get(lead..).unwrap_or_default());
        return matches!(tail_count, 7 | 8).then_some(prefix_bytes + lead + tail_bytes);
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

fn is_token_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_word_boundary_after(bytes: &[u8], end: usize) -> bool {
    bytes
        .get(end)
        .is_none_or(|&b| !is_token_ident_byte(b) && b != b'.')
}

fn provider_token(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if rest.starts_with("sk-") {
        let mut idx = 3;
        for prefix in ["proj-", "ant-", "live-", "test-"] {
            if rest.get(idx..).is_some_and(|s| s.starts_with(prefix)) {
                idx += prefix.len();
                break;
            }
        }
        let body_start = idx;
        while bytes.get(idx).is_some_and(|&b| is_token_ident_byte(b)) {
            idx += 1;
        }
        if idx - body_start >= 16 && is_word_boundary_after(bytes, idx) {
            return Some(idx);
        }
    }
    if bytes.len() >= 4
        && bytes[0] == b'g'
        && bytes[1] == b'h'
        && matches!(bytes[2], b'p' | b'o' | b'u' | b's' | b'r')
        && bytes[3] == b'_'
    {
        let mut idx = 4;
        while bytes
            .get(idx)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            idx += 1;
        }
        if idx - 4 >= 20 && is_word_boundary_after(bytes, idx) {
            return Some(idx);
        }
    }
    if rest.starts_with("github_pat_") {
        let mut idx = "github_pat_".len();
        while bytes
            .get(idx)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            idx += 1;
        }
        if idx - "github_pat_".len() >= 20 && is_word_boundary_after(bytes, idx) {
            return Some(idx);
        }
    }
    if rest.starts_with("AKIA") || rest.starts_with("ASIA") {
        let mut idx = 4;
        while bytes
            .get(idx)
            .is_some_and(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            idx += 1;
        }
        if idx == 20 && is_word_boundary_after(bytes, idx) {
            return Some(idx);
        }
    }
    if bytes.len() >= 5
        && bytes[0] == b'x'
        && bytes[1] == b'o'
        && bytes[2] == b'x'
        && matches!(bytes[3], b'b' | b'a' | b'p' | b'r' | b's')
        && bytes[4] == b'-'
    {
        let mut idx = 5;
        while bytes
            .get(idx)
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            idx += 1;
        }
        if idx - 5 >= 10 && is_word_boundary_after(bytes, idx) {
            return Some(idx);
        }
    }
    if rest.starts_with("eyJ") {
        let mut idx = 3;
        while bytes.get(idx).is_some_and(|&b| is_token_ident_byte(b)) {
            idx += 1;
        }
        if idx - 3 >= 8 && bytes.get(idx) == Some(&b'.') {
            idx += 1;
            if rest.get(idx..).is_some_and(|s| s.starts_with("eyJ")) {
                idx += 3;
                let part2_start = idx;
                while bytes.get(idx).is_some_and(|&b| is_token_ident_byte(b)) {
                    idx += 1;
                }
                if idx - part2_start >= 8 && bytes.get(idx) == Some(&b'.') {
                    idx += 1;
                    let part3_start = idx;
                    while bytes.get(idx).is_some_and(|&b| is_token_ident_byte(b)) {
                        idx += 1;
                    }
                    if idx - part3_start >= 8 && is_word_boundary_after(bytes, idx) {
                        return Some(idx);
                    }
                }
            }
        }
    }
    None
}

fn otp_code(input: &str, cursor: usize, rest: &str, line: &mut OtpLine) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut len = 0;
    while bytes.get(len).is_some_and(u8::is_ascii_digit) {
        len += 1;
        if len > 8 {
            return None;
        }
    }
    if !(4..=8).contains(&len) {
        return None;
    }
    // Reject if preceded by digit-plus-separator (part of grouped digits).
    if let Some(prefix) = input.get(..cursor) {
        let mut rev = prefix.chars().rev();
        if let Some(sep) = rev.next() {
            if is_rrn_sep_or_tab(sep) && rev.next().is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
        }
    }
    // Reject if followed by digit or separator-plus-digit.
    if let Some(after) = rest.get(len..) {
        let mut fwd = after.chars();
        if let Some(sep) = fwd.next() {
            if sep.is_ascii_digit() {
                return None;
            }
            if is_rrn_sep_or_tab(sep) && fwd.next().is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
        }
    }
    (line.mentions_code_at(input, cursor) && !is_labelled_otherwise(input, cursor, cursor + len))
        .then_some(len)
}

fn is_rrn_sep_or_tab(ch: char) -> bool {
    matches!(
        ch,
        '-' | '\u{2010}'
            ..='\u{2015}'
                | '\u{2212}'
                | '\u{fe63}'
                | '\u{ff0d}'
                | '~'
                | '\u{301c}'
                | '\u{ff5e}'
                | '\u{223c}'
                | '\u{02dc}'
                | '.'
                | ' '
                | '\u{00a0}'
                | '/'
                | '\\'
                | '_'
                | '\t'
    )
}

/// Whether the line being scanned mentions a one-time code, worked out once per
/// line. Asking again for every number made long lines quadratic.
#[derive(Default)]
struct OtpLine {
    end: usize,
    mentions_code: bool,
}

impl OtpLine {
    fn mentions_code_at(&mut self, input: &str, cursor: usize) -> bool {
        if cursor >= self.end {
            let start = input[..cursor].rfind('\n').map_or(0, |p| p + 1);
            self.end = input[cursor..]
                .find('\n')
                .map_or(input.len(), |p| cursor + p);
            self.mentions_code = mentions_otp(&fold_confusables(&input[start..self.end]));
        }
        self.mentions_code
    }
}

fn mentions_otp(folded: &str) -> bool {
    ["인증번호", "인증코드", "verification", "passcode", "보안코드"]
        .iter()
        .any(|keyword| folded.contains(keyword))
        || folded
            .split(|c: char| !c.is_alphanumeric())
            .any(|token| {
                // The code may be glued to the word, as in "PIN1234".
                let word = token.trim_matches(|c: char| c.is_ascii_digit());
                token == "2fa" || matches!(word, "otp" | "pin")
            })
}

/// Whether the number says itself what it is: an order number, an amount or a
/// quantity. Only the word right before it and the unit right after it count,
/// so on a line about a one-time code everything unlabelled is still redacted.
fn is_labelled_otherwise(input: &str, start: usize, end: usize) -> bool {
    const KOREAN: [&str; 14] = [
        "주문번호",
        "송장번호",
        "운송장번호",
        "운송장",
        "예약번호",
        "접수번호",
        "상품번호",
        "우편번호",
        "금액",
        "가격",
        "합계",
        "총액",
        "수량",
        "포인트",
    ];
    const ENGLISH: [&str; 11] = [
        "order", "invoice", "tracking", "amount", "price", "total", "quantity", "qty", "zip",
        "zipcode", "postcode",
    ];
    const LABEL_WINDOW: usize = 48;

    let mut after = input[end..].chars();
    let unit = after.next();
    let unit_ends = after
        .next()
        .is_none_or(|c| !c.is_alphanumeric() || "을은이의에으".contains(c));
    if (matches!(unit, Some('원' | '개' | '건' | '년')) && unit_ends)
        || matches!(input[..start].chars().next_back(), Some('₩' | '$' | '€' | '￦'))
    {
        return true;
    }

    let window = input[..start]
        .char_indices()
        .rev()
        .take(LABEL_WINDOW)
        .take_while(|&(_, c)| c != '\n')
        .last()
        .map_or(start, |(at, _)| at);
    let before = fold_confusables(&input[window..start]);
    let mut words = before
        .rsplit(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty());
    let Some(last) = words.next() else {
        return false;
    };
    let last = last.strip_suffix(['은', '는', '이', '가', '을', '를']).unwrap_or(last);
    let label = match last {
        "번호" | "no" | "number" | "num" | "id" => {
            format!("{}{last}", words.next().unwrap_or_default())
        }
        _ => last.to_string(),
    };
    let english = ["number", "num", "no", "id"]
        .iter()
        .find_map(|suffix| label.strip_suffix(suffix))
        .unwrap_or(&label);
    KOREAN.iter().any(|name| label.ends_with(name))
        || ENGLISH.iter().any(|name| english.ends_with(name))
}
