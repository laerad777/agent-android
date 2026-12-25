//! Zero-dependency PII masking for RRNs (all separator variants), payment card numbers,
//! and secret tokens.
//!
//! Invariants:
//! - Korean RRNs (`YYMMDD-GXXXXXX`, 13 digits, valid month/day/gender digit 1-8) are masked
//!   in hyphen, space, dot, slash, tilde, and compact (no separator) variants, including
//!   full-width digits and zero-width obfuscation through normalization.
//! - Card numbers (12-19 digits, Luhn mod-10 valid) are masked with or without separators.
//! - Secret tokens (provider prefixes, JWTs, bearer/basic headers, Cookie/Set-Cookie,
//!   Authorization headers, and key-value secrets) are masked as a whole.
//! - Post office account numbers formatted `5-4-4` (e.g. `12345-1234-0005`) are preserved
//!   verbatim: they are never mistaken for an RRN or card number.

use crate::normalize::normalize_with_map;

/// Placeholder written for each masked category.
pub const MASK_RRN: &str = "[MASKED:RRN]";
/// Placeholder for masked card numbers.
pub const MASK_CARD: &str = "[MASKED:CARD]";
/// Placeholder for masked secret tokens.
pub const MASK_TOKEN: &str = "[MASKED:TOKEN]";

/// PII category of a masked span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MaskCategory {
    Card,
    Rrn,
    Token,
}

impl MaskCategory {
    pub fn token(self) -> &'static str {
        match self {
            Self::Card => "CARD",
            Self::Rrn => "RRN",
            Self::Token => "TOKEN",
        }
    }

    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Card => MASK_CARD,
            Self::Rrn => MASK_RRN,
            Self::Token => MASK_TOKEN,
        }
    }
}

/// One masked span in original (un-normalized) text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MaskSpan {
    pub category: MaskCategory,
    /// Byte offset in the original text.
    pub start: usize,
    /// Exclusive byte end offset in the original text.
    pub end: usize,
}

/// Result of masking a text blob.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskOutcome {
    pub masked: String,
    pub changed: bool,
    pub spans: Vec<MaskSpan>,
}

impl MaskOutcome {
    pub fn is_clean(&self) -> bool {
        self.spans.is_empty()
    }
}

/// Validate Korean RRN digit layout: `YYMMDD-GXXXXXX`, month 01-12, day 01-31,
/// gender/century digit 1-8.
pub fn korean_rrn_valid(digits: &str) -> bool {
    if digits.len() != 13 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let bytes = digits.as_bytes();
    let month = (bytes[2] - b'0') * 10 + (bytes[3] - b'0');
    let day = (bytes[4] - b'0') * 10 + (bytes[5] - b'0');
    let gender = bytes[6] - b'0';
    (1..=12).contains(&month) && (1..=31).contains(&day) && (1..=8).contains(&gender)
}

/// Luhn mod-10 check over a candidate card number.
pub fn luhn_valid(digits: &str) -> bool {
    if !(12..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut v = u32::from(b - b'0');
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[derive(Debug, Clone)]
struct RawSpan {
    category: MaskCategory,
    start: usize,
    end: usize,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_digit_byte(b: u8) -> bool {
    b.is_ascii_digit()
}

fn token_value_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=' | b'~')
}

fn boundary_before(bytes: &[u8], i: usize) -> bool {
    i == 0 || !is_word_byte(bytes[i - 1])
}

fn boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_word_byte(bytes[end])
}

fn boundary_after_token(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !token_value_char(bytes[end])
}

/// Parse the separator gap after a digit group. Returns the next digit index when the
/// gap (whitespace, `-`, `.`, `/`) is followed by another digit group.
fn parse_gap(bytes: &[u8], from: usize) -> Option<usize> {
    let mut k = from;
    while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
        k += 1;
    }
    if k < bytes.len() && matches!(bytes[k], b'-' | b'.' | b'/') {
        k += 1;
        while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        return (k < bytes.len() && is_digit_byte(bytes[k])).then_some(k);
    }
    (k > from && k < bytes.len() && is_digit_byte(bytes[k])).then_some(k)
}

struct DigitCandidate {
    /// Normalized byte start of the first digit.
    start: usize,
    /// Exclusive normalized byte end of the last digit.
    end: usize,
    groups: Vec<usize>,
    digits: String,
}

fn looks_like_post_office(bytes: &[u8], start: usize) -> bool {
    let mut i = start;
    let mut groups = Vec::with_capacity(3);
    loop {
        let group_start = i;
        while i < bytes.len() && is_digit_byte(bytes[i]) {
            i += 1;
        }
        if i == group_start {
            return false;
        }
        groups.push(i - group_start);
        if groups.len() == 3 {
            break;
        }
        match parse_gap(bytes, i) {
            Some(next) => i = next,
            None => return false,
        }
    }
    is_post_office_5_4_4(&groups)
}

fn scan_number(bytes: &[u8], start: usize) -> Option<DigitCandidate> {
    if !is_digit_byte(bytes[start]) {
        return None;
    }
    let mut i = start;
    let mut groups = Vec::new();
    let mut digits = String::new();
    loop {
        let group_start = i;
        while i < bytes.len() && is_digit_byte(bytes[i]) {
            digits.push(bytes[i] as char);
            i += 1;
        }
        if i == group_start {
            break;
        }
        groups.push(i - group_start);
        if is_post_office_5_4_4(&groups) {
            break;
        }
        let total = digits.len();
        let rrn_layout = groups.len() == 1
            || (groups.len() == 2 && groups[0] == 6)
            || (groups.len() == 3 && groups[0] == 6);
        if total == 13 && rrn_layout && korean_rrn_valid(&digits) {
            break;
        }
        let Some(next) = parse_gap(bytes, i) else {
            break;
        };
        if (12..=19).contains(&total) && luhn_valid(&digits) && looks_like_post_office(bytes, next)
        {
            break;
        }
        i = next;
    }
    if groups.is_empty() {
        return None;
    }
    Some(DigitCandidate {
        start,
        end: i,
        groups,
        digits,
    })
}

fn is_post_office_5_4_4(groups: &[usize]) -> bool {
    groups == [5, 4, 4]
}

fn is_hspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Locate the value span (first non-space to last non-space before line end) after a
/// `Header: value` keyword ending at `after_keyword`.
fn header_value_range(bytes: &[u8], after_keyword: usize) -> Option<(usize, usize)> {
    let mut j = after_keyword;
    while j < bytes.len() && is_hspace(bytes[j]) {
        j += 1;
    }
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && is_hspace(bytes[j]) {
        j += 1;
    }
    let start = j;
    while j < bytes.len() && bytes[j] != b'\n' && bytes[j] != b'\r' {
        j += 1;
    }
    let mut end = j;
    while end > start && is_hspace(bytes[end - 1]) {
        end -= 1;
    }
    (start < end).then_some((start, end))
}

fn post_office_boundary_before(b: u8) -> bool {
    !is_word_byte(b) && !matches!(b, b'=' | b':' | b'-' | b'.' | b'/')
}

fn post_office_boundary_after(b: u8) -> bool {
    !is_word_byte(b) && !matches!(b, b'=' | b':' | b'-' | b'.' | b'/')
}

/// Find a post office `5-4-4` number separated from surrounding text within `from..to`.
/// Numbers embedded in a `key=value` cookie pair are not considered separated.
fn find_separated_post_office(bytes: &[u8], from: usize, to: usize) -> Option<(usize, usize)> {
    let limit = to.min(bytes.len());
    let mut i = from;
    while i < limit {
        if is_digit_byte(bytes[i])
            && i > 0
            && post_office_boundary_before(bytes[i - 1])
            && let Some(candidate) = scan_number(&bytes[..limit], i)
            && is_post_office_5_4_4(&candidate.groups)
            && candidate.end <= limit
            && (candidate.end == limit || post_office_boundary_after(bytes[candidate.end]))
        {
            return Some((candidate.start, candidate.end));
        }
        i += 1;
    }
    None
}

/// Mask every byte of a header value while preserving any separated post office `5-4-4`
/// account number on the same line.
fn push_header_value_spans(
    bytes: &[u8],
    value_start: usize,
    value_end: usize,
    spans: &mut Vec<RawSpan>,
) {
    let mut segment_start = value_start;
    let mut cursor = value_start;
    while let Some((po_start, po_end)) = find_separated_post_office(bytes, cursor, value_end) {
        let mut segment_end = po_start;
        while segment_end > segment_start && is_hspace(bytes[segment_end - 1]) {
            segment_end -= 1;
        }
        if segment_end > segment_start {
            spans.push(RawSpan {
                category: MaskCategory::Token,
                start: segment_start,
                end: segment_end,
            });
        }
        let mut next = po_end;
        while next < value_end && is_hspace(bytes[next]) {
            next += 1;
        }
        segment_start = next;
        cursor = next;
    }
    let mut segment_end = value_end;
    while segment_end > segment_start && is_hspace(bytes[segment_end - 1]) {
        segment_end -= 1;
    }
    if segment_end > segment_start {
        spans.push(RawSpan {
            category: MaskCategory::Token,
            start: segment_start,
            end: segment_end,
        });
    }
}

fn classify_number(candidate: &DigitCandidate) -> Option<MaskCategory> {
    if is_post_office_5_4_4(&candidate.groups) {
        return None;
    }
    let total = candidate.digits.len();
    let rrn_layout = candidate.groups.len() == 1
        || (candidate.groups.len() == 2 && candidate.groups[0] == 6)
        || (candidate.groups.len() == 3 && candidate.groups[0] == 6);
    if total == 13 && rrn_layout && korean_rrn_valid(&candidate.digits) {
        return Some(MaskCategory::Rrn);
    }
    if (12..=19).contains(&total) && luhn_valid(&candidate.digits) {
        return Some(MaskCategory::Card);
    }
    None
}

fn scan_numbers(norm: &str, spans: &mut Vec<RawSpan>) {
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_digit_byte(bytes[i]) && boundary_before(bytes, i) {
            let Some(candidate) = scan_number(bytes, i) else {
                i += 1;
                continue;
            };
            if boundary_after(bytes, candidate.end) {
                if let Some(category) = classify_number(&candidate) {
                    spans.push(RawSpan {
                        category,
                        start: candidate.start,
                        end: candidate.end,
                    });
                }
                // Advance past the candidate so its inner digit runs are not rescanned.
                i = candidate.end;
                continue;
            }
            i = candidate.end;
            continue;
        }
        i += 1;
    }
}

fn starts_with_at(bytes: &[u8], i: usize, needle: &[u8]) -> bool {
    bytes.get(i..i + needle.len()) == Some(needle)
}

const SUB_PREFIXES: [&[u8]; 4] = [b"proj-", b"ant-", b"live-", b"test-"];
const KV_KEYWORDS: [&[u8]; 13] = [
    b"access_token",
    b"access-token",
    b"auth_token",
    b"auth-token",
    b"secret_key",
    b"secret-key",
    b"api_key",
    b"api-key",
    b"apikey",
    b"password",
    b"passwd",
    b"token",
    b"secret",
];

fn scan_tokens(norm: &str, original: &str, map: &[(usize, usize)], spans: &mut Vec<RawSpan>) {
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !boundary_before(bytes, i) {
            i += 1;
            continue;
        }
        // Header values are masked as a whole: Cookie, Set-Cookie, and Authorization
        // (Bearer/Basic/raw credentials of any length). Separated post office 5-4-4
        // numbers on the same line stay verbatim.
        let header_keyword = if starts_with_at(bytes, i, b"set-cookie") {
            Some(10)
        } else if starts_with_at(bytes, i, b"cookie") {
            Some(6)
        } else if starts_with_at(bytes, i, b"authorization") {
            Some(13)
        } else {
            None
        };
        if let Some(keyword_len) = header_keyword
            && let Some((value_start, value_end)) = header_value_range(bytes, i + keyword_len)
        {
            push_header_value_spans(bytes, value_start, value_end, spans);
            i = value_end;
            continue;
        }
        // sk-... provider keys.
        if starts_with_at(bytes, i, b"sk-") {
            let mut j = i + 3;
            for prefix in SUB_PREFIXES {
                if starts_with_at(bytes, j, prefix) {
                    j += prefix.len();
                    break;
                }
            }
            let value_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
            {
                j += 1;
            }
            if j - value_start >= 16 && boundary_after(bytes, j) {
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }
        // GitHub tokens: gh[pousr]_* and github_pat_*.
        if starts_with_at(bytes, i, b"gh")
            && bytes
                .get(i + 2)
                .is_some_and(|b| matches!(b, b'p' | b'o' | b'u' | b's' | b'r'))
            && bytes.get(i + 3) == Some(&b'_')
        {
            let mut j = i + 4;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j - (i + 4) >= 20 && boundary_after(bytes, j) {
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }
        if starts_with_at(bytes, i, b"github_pat_") {
            let mut j = i + 11;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j - (i + 11) >= 20 && boundary_after(bytes, j) {
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }
        // AWS access key IDs (case-sensitive in original text).
        if starts_with_at(bytes, i, b"akia") || starts_with_at(bytes, i, b"asia") {
            let j = i + 20;
            if j <= bytes.len()
                && bytes[i + 4..j].iter().all(|b| b.is_ascii_alphanumeric())
                && boundary_after(bytes, j)
            {
                let orig_start = map.get(i).map(|m| m.0).unwrap_or(0);
                let orig_end = map.get(j - 1).map(|m| m.1).unwrap_or(orig_start);
                if original
                    .get(orig_start..orig_end)
                    .is_some_and(|s| s.starts_with("AKIA") || s.starts_with("ASIA"))
                {
                    spans.push(RawSpan {
                        category: MaskCategory::Token,
                        start: i,
                        end: j,
                    });
                    i = j;
                    continue;
                }
            }
        }
        // Slack tokens: xox[baprs]-...
        if starts_with_at(bytes, i, b"xox")
            && bytes
                .get(i + 3)
                .is_some_and(|b| matches!(b, b'b' | b'a' | b'p' | b'r' | b's'))
            && bytes.get(i + 4) == Some(&b'-')
        {
            let mut j = i + 5;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                j += 1;
            }
            if j - (i + 5) >= 10 && boundary_after(bytes, j) {
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }
        // Standalone Bearer/Basic <credentials> (long token fallback outside headers).
        for keyword in [&b"bearer"[..], &b"basic"[..]] {
            if starts_with_at(bytes, i, keyword) {
                let mut j = i + keyword.len();
                let ws = j;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j > ws {
                    let value_start = j;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || matches!(bytes[j], b'.' | b'_' | b'-' | b'~' | b'+' | b'/' | b'='))
                    {
                        j += 1;
                    }
                    if j - value_start >= 12 && boundary_after_token(bytes, j) {
                        spans.push(RawSpan {
                            category: MaskCategory::Token,
                            start: i,
                            end: j,
                        });
                        i = j;
                        continue;
                    }
                }
            }
        }
        // JWTs: eyJ....eyJ....signature
        if starts_with_at(bytes, i, b"eyj") {
            let mut j = i;
            let mut ok = true;
            for seg in 0..3 {
                let seg_start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
                {
                    j += 1;
                }
                if j - seg_start < 8 {
                    ok = false;
                    break;
                }
                if seg < 2 {
                    if bytes.get(j) != Some(&b'.') {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
            }
            if ok && boundary_after_token(bytes, j) {
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: j,
                });
                i = j;
                continue;
            }
        }
        // key=value / key: value secret assignments.
        for keyword in KV_KEYWORDS {
            if !starts_with_at(bytes, i, keyword) {
                continue;
            }
            let mut j = i + keyword.len();
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j >= bytes.len() || !matches!(bytes[j], b':' | b'=') {
                continue;
            }
            j += 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let quote = match bytes.get(j) {
                Some(&b'"') => Some(b'"'),
                Some(&b'\'') => Some(b'\''),
                _ => None,
            };
            let value_start = j;
            let mut k = j + usize::from(quote.is_some());
            while k < bytes.len() && token_value_char(bytes[k]) {
                k += 1;
            }
            if k - (value_start + usize::from(quote.is_some())) >= 12 {
                if let Some(q) = quote {
                    if bytes.get(k) == Some(&q) {
                        k += 1;
                    }
                }
                spans.push(RawSpan {
                    category: MaskCategory::Token,
                    start: i,
                    end: k,
                });
                i = k;
                break;
            }
        }
        i += 1;
    }
}

fn category_priority(category: MaskCategory) -> u8 {
    match category {
        MaskCategory::Token => 3,
        MaskCategory::Rrn => 2,
        MaskCategory::Card => 1,
    }
}

fn map_span(map: &[(usize, usize)], start: usize, end: usize) -> Option<(usize, usize)> {
    if start >= end || end > map.len() {
        return None;
    }
    let orig_start = map[start].0;
    let orig_end = map[end - 1].1;
    (orig_start < orig_end).then_some((orig_start, orig_end))
}

/// Detect every maskable span in `text`, in original byte coordinates, non-overlapping.
pub fn detect_mask_spans(text: &str) -> Vec<MaskSpan> {
    let (norm, map) = normalize_with_map(text);
    let mut raw = Vec::new();
    scan_numbers(&norm, &mut raw);
    scan_tokens(&norm, text, &map, &mut raw);

    // Higher-priority categories claim overlaps first; a containing token hides inner PII.
    raw.sort_by(|a, b| {
        category_priority(b.category)
            .cmp(&category_priority(a.category))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });
    let mut accepted: Vec<RawSpan> = Vec::new();
    for span in raw {
        let overlaps = accepted
            .iter()
            .any(|a| span.start < a.end && a.start < span.end);
        if !overlaps {
            accepted.push(span);
        }
    }

    let mut out: Vec<MaskSpan> = accepted
        .into_iter()
        .filter_map(|span| {
            let (start, end) = map_span(&map, span.start, span.end)?;
            Some(MaskSpan {
                category: span.category,
                start,
                end,
            })
        })
        .collect();
    out.sort_by_key(|s| (s.start, s.end));
    out
}

/// Mask RRNs, card numbers, and secret tokens, returning the rewritten text, a changed
/// flag, and the replaced spans.
pub fn mask_text_detailed(text: &str) -> MaskOutcome {
    let spans = detect_mask_spans(text);
    if spans.is_empty() {
        return MaskOutcome {
            masked: text.to_string(),
            changed: false,
            spans,
        };
    }
    let mut masked = String::with_capacity(text.len());
    let mut last = 0usize;
    for span in &spans {
        masked.push_str(&text[last..span.start]);
        masked.push_str(span.category.placeholder());
        last = span.end;
    }
    masked.push_str(&text[last..]);
    MaskOutcome {
        masked,
        changed: true,
        spans,
    }
}

/// Mask RRNs, card numbers, and secret tokens; returns `(masked_text, changed)`.
pub fn mask_text(text: &str) -> (String, bool) {
    let outcome = mask_text_detailed(text);
    (outcome.masked, outcome.changed)
}

/// Stateless masker facade.
#[derive(Debug, Clone, Copy, Default)]
pub struct PiiMasker;

impl PiiMasker {
    pub fn mask(text: &str) -> (String, bool) {
        mask_text(text)
    }

    pub fn detect(text: &str) -> Vec<MaskSpan> {
        detect_mask_spans(text)
    }

    pub fn detailed(text: &str) -> MaskOutcome {
        mask_text_detailed(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_masked(input: &str, expected: &str) {
        let (masked, changed) = mask_text(input);
        assert!(changed, "expected change for {input:?}");
        assert_eq!(masked, expected);
    }

    fn assert_clean(input: &str) {
        let outcome = mask_text_detailed(input);
        assert!(
            !outcome.changed,
            "expected clean for {input:?}, got {:?}",
            outcome.spans
        );
        assert_eq!(outcome.masked, input);
    }

    #[test]
    fn rrn_hyphen_variant() {
        assert_masked(
            "주민번호 900101-1234567 입니다",
            "주민번호 [MASKED:RRN] 입니다",
        );
    }

    #[test]
    fn rrn_space_variant() {
        assert_masked("900101 1234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_dot_variant() {
        assert_masked("900101.1234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_slash_variant() {
        assert_masked("900101/1234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_compact_variant() {
        assert_masked("9001011234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_spaces_around_hyphen_variant() {
        assert_masked("900101 - 1234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_fullwidth_digits_variant() {
        assert_masked("９００１０１-１２３４５６７", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_zero_width_obfuscated_variant() {
        assert_masked("900\u{200B}101-123\u{00AD}4567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_foreigner_gender_digits_masked() {
        for gender in ['5', '6', '7', '8'] {
            let rrn = format!("850315-{gender}234567");
            let (masked, changed) = mask_text(&rrn);
            assert!(changed);
            assert_eq!(masked, "[MASKED:RRN]", "gender {gender}");
        }
    }

    #[test]
    fn invalid_rrn_month_day_or_gender_preserved() {
        assert_clean("901301-1234567");
        assert_clean("900132-1234567");
        assert_clean("900101-9234567");
        assert_clean("900101-0234567");
    }

    #[test]
    fn rrn_adjacent_to_text_not_masked() {
        assert_clean("abc900101-1234567");
        assert_clean("900101-1234567xyz");
    }

    #[test]
    fn rrn_three_group_variant_masked() {
        assert_masked("900101-1-234567", "[MASKED:RRN]");
    }

    #[test]
    fn rrn_tilde_separator_variants_masked() {
        for sep in [
            '~', '\u{301C}', '\u{FF5E}', '\u{223C}', '\u{02DC}', '\u{2013}', '\u{2014}', '\u{00A0}',
        ] {
            let input = format!("900101{sep}1234567");
            assert_masked(&input, "[MASKED:RRN]");
            assert_clean(&format!("60249-9434-7809{sep}ok"));
        }
    }

    #[test]
    fn post_office_5_4_4_preserved_on_tilde_rrn_line() {
        assert_masked(
            "900101~1234567 / 우체국 60249-9434-7809",
            "[MASKED:RRN] / 우체국 60249-9434-7809",
        );
        for sep in [
            '~', '\u{301C}', '\u{FF5E}', '\u{223C}', '\u{02DC}', '\u{2013}', '\u{2014}',
        ] {
            let input = format!("900101{sep}1234567 60249-9434-7809");
            assert_masked(&input, "[MASKED:RRN] 60249-9434-7809");
            let reversed = format!("60249-9434-7809 900101{sep}1234567");
            assert_masked(&reversed, "60249-9434-7809 [MASKED:RRN]");
        }
        assert_masked(
            "900101 1234567 60249-9434-7809",
            "[MASKED:RRN] 60249-9434-7809",
        );
        assert_masked(
            "4532-0151-1283-0366 60249-9434-7809",
            "[MASKED:CARD] 60249-9434-7809",
        );
    }

    #[test]
    fn post_office_5_4_4_preserved() {
        assert_clean("우체국 계좌 12345-1234-0005 로 입금");
    }

    #[test]
    fn post_office_5_4_4_even_when_luhn_valid_preserved() {
        // 12345-1234-0005 is Luhn valid; must still be preserved.
        assert!(luhn_valid("1234512340005"));
        assert_clean("12345-1234-0005");
    }

    #[test]
    fn post_office_5_4_4_with_spaces_preserved() {
        assert_clean("12345 1234 0005");
    }

    #[test]
    fn luhn_validation_basic() {
        assert!(luhn_valid("4532015112830366"));
        assert!(!luhn_valid("4532015112830367"));
        assert!(!luhn_valid("1234"));
    }

    #[test]
    fn card_plain_16_digits_masked() {
        assert_masked("카드 4532015112830366 결제", "카드 [MASKED:CARD] 결제");
    }

    #[test]
    fn card_hyphen_4_4_4_4_masked() {
        assert_masked("4532-0151-1283-0366", "[MASKED:CARD]");
    }

    #[test]
    fn card_space_4_4_4_4_masked() {
        assert_masked("4532 0151 1283 0366", "[MASKED:CARD]");
    }

    #[test]
    fn card_fullwidth_masked() {
        assert_masked("４５３２-０１５１-１２８３-０３６６", "[MASKED:CARD]");
    }

    #[test]
    fn card_zero_width_obfuscated_masked() {
        assert_masked("4532-\u{200B}0151-1283-0366", "[MASKED:CARD]");
    }

    #[test]
    fn card_amex_15_digits_masked() {
        assert_masked("3782 822463 10005", "[MASKED:CARD]");
    }

    #[test]
    fn card_invalid_luhn_preserved() {
        assert_clean("4532-0151-1283-0367");
    }

    #[test]
    fn card_short_number_preserved() {
        assert_clean("주문번호 12345678901");
    }

    #[test]
    fn card_20_digits_preserved() {
        assert_clean("12345678901234567890");
    }

    #[test]
    fn token_sk_prefix_masked() {
        assert_masked(
            "key sk-proj-abcdefghijklmnop1234 end",
            "key [MASKED:TOKEN] end",
        );
    }

    #[test]
    fn token_sk_plain_masked() {
        assert_masked("sk-abcdefghijklmnopqrstuvwx", "[MASKED:TOKEN]");
    }

    #[test]
    fn token_github_pat_masked() {
        assert_masked("ghp_abcdefghijklmnopqrstuvwxyz0123", "[MASKED:TOKEN]");
    }

    #[test]
    fn token_github_fine_grained_masked() {
        assert_masked("github_pat_abcdefghijklmnopqrstuvwxyz", "[MASKED:TOKEN]");
    }

    #[test]
    fn token_aws_access_key_masked() {
        assert_masked("AKIAIOSFODNN7EXAMPLE", "[MASKED:TOKEN]");
    }

    #[test]
    fn token_aws_lowercase_not_masked() {
        assert_clean("akiaiosfodnn7example");
    }

    #[test]
    fn token_slack_masked() {
        assert_masked("xoxb-1234567890-abcdef", "[MASKED:TOKEN]");
    }

    #[test]
    fn token_bearer_header_masked() {
        assert_masked(
            "Authorization: Bearer abcdefghijkl.mnopqrst",
            "Authorization: [MASKED:TOKEN]",
        );
    }

    #[test]
    fn token_cookie_and_set_cookie_headers_fully_masked() {
        assert_masked(
            "Cookie: session=abc123; csrftoken=xyz987; theme=dark",
            "Cookie: [MASKED:TOKEN]",
        );
        assert_masked(
            "Set-Cookie: sid=secretvalue; Path=/; HttpOnly; Secure",
            "Set-Cookie: [MASKED:TOKEN]",
        );
        assert_masked(
            "Set-Cookie: sid=secretvalue 60249-9434-7809",
            "Set-Cookie: [MASKED:TOKEN] 60249-9434-7809",
        );
        assert_masked(
            "Cookie: sid=secretvalue 60249-9434-7809 tail",
            "Cookie: [MASKED:TOKEN] 60249-9434-7809 [MASKED:TOKEN]",
        );
    }

    #[test]
    fn token_authorization_short_bearer_basic_and_raw_masked() {
        assert_masked("Authorization: Bearer a", "Authorization: [MASKED:TOKEN]");
        assert_masked("Authorization: Bearer xyz", "Authorization: [MASKED:TOKEN]");
        assert_masked("authorization: Basic YQ==", "authorization: [MASKED:TOKEN]");
        assert_masked(
            "Authorization: rawtoken123",
            "Authorization: [MASKED:TOKEN]",
        );
        assert_masked(
            "Authorization: rawtoken123 60249-9434-7809",
            "Authorization: [MASKED:TOKEN] 60249-9434-7809",
        );
        assert_clean("Authorization: ");
    }

    #[test]
    fn token_jwt_masked() {
        assert_masked(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
            "[MASKED:TOKEN]",
        );
    }

    #[test]
    fn token_kv_secret_masked() {
        assert_masked("api_key=abcdef1234567890&x=1", "[MASKED:TOKEN]&x=1");
    }

    #[test]
    fn token_kv_token_quoted_masked() {
        assert_masked("token: \"abcdef1234567890\" rest", "[MASKED:TOKEN] rest");
    }

    #[test]
    fn token_kv_short_value_preserved() {
        assert_clean("token: short");
    }

    #[test]
    fn mixed_text_masks_three_categories() {
        let input = "RRN 900101-1234567 card 4532-0151-1283-0366 key sk-abcdefghijklmnopqrstuvwx";
        assert_masked(
            input,
            "RRN [MASKED:RRN] card [MASKED:CARD] key [MASKED:TOKEN]",
        );
    }

    #[test]
    fn empty_and_plain_text_clean() {
        assert_clean("");
        assert_clean("안녕하세요. 오늘 날짜는 2026년 12월 18일입니다.");
    }

    #[test]
    fn change_flag_and_spans_original_offsets() {
        let input = "예 900101-1234567 끝";
        let outcome = mask_text_detailed(input);
        assert!(outcome.changed);
        assert_eq!(outcome.spans.len(), 1);
        let span = &outcome.spans[0];
        assert_eq!(span.category, MaskCategory::Rrn);
        assert_eq!(&input[span.start..span.end], "900101-1234567");
        assert!(outcome.masked.contains(MASK_RRN));
    }
}
