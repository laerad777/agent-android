//! Clean-room MIT deterministic PII redaction & session-scoped pseudonymization engine.
//!
//! Covers 7 PII categories before any text or screenshot leaves the host for an LLM:
//! - `Credentials` (structural password / credential field hints)
//! - `Card` (12-19 digit Luhn mod-10 validated card numbers, negative-cue filtered)
//! - `Iban` (ISO 7064 mod-97-10 validated IBANs)
//! - `KoreanRrn` (Korean 주민등록번호 `YYMMDD-[1-8]XXXXXX`)
//! - `Phone` (Korean `010-XXXX-XXXX`, `02-...`, E.164 international)
//! - `Email` (standard email addresses)
//! - `AuthCode` (context-keyword gated 4-8 digit OTP / 인증번호)
//!
//! Coordinates directly with `agent_android_vision::mask_png_regions` by returning the
//! `BBox` of every UI element whose text changed during redaction.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

use agent_android_protocol::AxNode;
use agent_android_vision::{BBox, UiElement};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::error::{CoreError, CoreResult};

pub const PRIVACY_MODE_ENV: &str = "AGENT_ANDROID_PRIVACY_MODE";
const MAX_PSEUDONYM_ENTRIES: usize = 50_000;

#[inline]
fn is_zero_width_or_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{00AD}' | '\u{2060}' | '\u{FEFF}'
    )
}

/// Apply Unicode NFKC normalization and strip zero-width / soft-hyphen obfuscation characters
/// (`\u{200B}-\u{200D}`, `\u{00AD}`, `\u{2060}`, `\u{FEFF}`) before PII or safety-keyword matching.
pub fn normalize_for_matching(input: &str) -> String {
    input
        .nfkc()
        .filter(|&c| !is_zero_width_or_ignorable(c))
        .collect()
}

/// Build an NFKC + zero-width-stripped string together with a per-byte mapping back to
/// `(orig_byte_start, orig_byte_end)` in `input` so regex matches on normalized text map
/// safely onto exact UTF-8 byte spans in the original string.
fn normalize_with_orig_map(input: &str) -> (String, Vec<(usize, usize)>) {
    let mut norm = String::with_capacity(input.len());
    let mut map: Vec<(usize, usize)> = Vec::with_capacity(input.len());
    for (orig_start, ch) in input.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_zero_width_or_ignorable(ch) {
            continue;
        }
        for nch in std::iter::once(ch).nfkc() {
            if is_zero_width_or_ignorable(nch) {
                continue;
            }
            let mut buf = [0u8; 4];
            let encoded = nch.encode_utf8(&mut buf);
            norm.push_str(encoded);
            for _ in 0..encoded.len() {
                map.push((orig_start, orig_end));
            }
        }
    }
    (norm, map)
}

fn map_norm_span(map: &[(usize, usize)], start: usize, end: usize) -> Option<(usize, usize)> {
    if start >= end || end > map.len() {
        return None;
    }
    let orig_start = map[start].0;
    let orig_end = map[end - 1].1;
    (orig_start < orig_end).then_some((orig_start, orig_end))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PiiCategory {
    Credentials,
    Card,
    Iban,
    KoreanRrn,
    Phone,
    Email,
    AuthCode,
    SecretToken,
    PersonName,
    Address,
    BankAccount,
    GovernmentId,
}

impl PiiCategory {
    pub fn token(self) -> &'static str {
        match self {
            Self::Credentials => "CREDENTIAL",
            Self::Card => "CARD",
            Self::Iban => "IBAN",
            Self::KoreanRrn => "KR_RRN",
            Self::Phone => "PHONE",
            Self::Email => "EMAIL",
            Self::AuthCode => "OTP",
            Self::SecretToken => "SECRET",
            Self::PersonName => "PER",
            Self::Address => "ADDR",
            Self::BankAccount => "ACCT",
            Self::GovernmentId => "ID",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    #[default]
    Irreversible,
    Pseudonymized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiSpan {
    pub start: usize,
    pub end: usize,
    pub category: PiiCategory,
    /// Higher priority wins on overlap (`3 = Structural`, `2 = Deterministic`).
    pub priority: u8,
}

/// Returns `true` if `AGENT_ANDROID_PRIVACY_MODE=1|true|yes` is enabled in the environment.
pub fn privacy_mode_env_enabled() -> bool {
    std::env::var(PRIVACY_MODE_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Detect Korean 5-4-4 parcel waybill numbers (e.g. `60249-9434-7809`) that are not cards.
fn is_korean_waybill_5_4_4(raw: &str) -> bool {
    let mut parts = raw.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if a.len() == 5
                && b.len() == 4
                && c.len() == 4
                && a.bytes().all(|x| x.is_ascii_digit())
                && b.bytes().all(|x| x.is_ascii_digit())
                && c.bytes().all(|x| x.is_ascii_digit())
    )
}

/// Validate a credit/debit card digit string with Luhn mod-10.
pub fn luhn_valid(digits: &str) -> bool {
    let bytes: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(12..=19).contains(&bytes.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in bytes.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.rem_euclid(10) == 0
}

/// Validate an IBAN via ISO 7064 mod-97-10 (`remainder == 1`).
pub fn iban_valid(candidate: &str) -> bool {
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    let bytes = cleaned.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    let rearranged = format!("{}{}", &cleaned[4..], &cleaned[..4]);
    let mut rem = 0u32;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            rem = (rem * 10 + d) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32) - ('A' as u32) + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Validate a Korean Resident Registration Number (`YYMMDD-[1-8]XXXXXX`) date fields.
pub fn korean_rrn_valid(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 13 {
        return false;
    }
    let month = digits[2] * 10 + digits[3];
    let day = digits[4] * 10 + digits[5];
    let gender = digits[6];
    (1..=12).contains(&month) && (1..=31).contains(&day) && (1..=8).contains(&gender)
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}\b")
    })
}

fn rrn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::error::static_regex(r"\b\d{6}-[1-8]\d{6}\b"))
}

fn iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::error::static_regex(r"(?i)\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"))
}

fn secret_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?x)
            \bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b
            | \bgh[pousr]_[A-Za-z0-9_]{20,}\b
            | \bgithub_pat_[A-Za-z0-9_]{20,}\b
            | \b(?:AKIA|ASIA)[0-9A-Z]{16}\b
            | \bxox[baprs]-[A-Za-z0-9\-]{10,}\b
            | (?i)\bBearer\s+[A-Za-z0-9._\-~+/]{12,}=*
            | \beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b
            ",
        )
    })
}

fn secret_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(
            r#"(?i)\b(?:api[_\-]?key|access[_\-]?token|auth[_\-]?token|secret[_\-]?key|token|secret)\s*[:=]\s*["']?([A-Za-z0-9._\-+/]{12,})["']?"#,
        )
    })
}

fn card_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::error::static_regex(r"\b(?:\d[ \-]?){12,18}\d\b"))
}

fn phone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?x)
            (?:\+\d{1,3}[\s\-]?)?(?:01[016789]|02|0[3-6]\d)[\s\-]?\d{3,4}[\s\-]?\d{4}\b
            | (?:\+1[\s\-.]?)?(?:\([2-9]\d{2}\)[\s\-.]?|\b[2-9]\d{2}[\s\-.])[2-9]\d{2}[\s\-.]\d{4}\b
            | \+[1-9]\d{0,2}[\s\-.]?(?:\(\d{1,4}\)[\s\-.]?)?\d{1,4}[\s\-.]\d{3,4}(?:[\s\-.]\d{2,4})?\b
            ",
        )
    })
}

fn otp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?ix)(?:\[Web발신\]\s*[^0-9\[]*?(?:인증번호|확인코드|보안코드|otp|인증코드|verification\ code|passcode)\s*[:：\-]?\s*\[?(\d{4,8})\]?
            |(?:인증번호|확인코드|보안코드|인증코드|otp|verification\ code|passcode|pin)[^0-9\[]*?(?:[:：\-]\s*)?\[?(\d{4,8})\]?
            |\[Web발신\][^0-9]{0,40}?\b(\d{4,8})\b)",
        )
    })
}

fn korean_bank_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)(?:계좌번호|계좌|입금계좌|출금계좌|받으실[^0-9]{0,12}계좌|KB국민은행|KB국민|국민은행|국민|신한은행|신한|우리은행|우리|하나은행|하나|NH농협은행|NH농협|농협은행|농협|NH|카카오뱅크|토스뱅크|케이뱅크|IBK기업은행|IBK기업|기업은행|기업|새마을금고|우체국|신협|수협|대구은행|부산은행|경남은행|광주은행|전북은행|제주은행|씨티은행|씨티)(?:은행|금고)?(?:번호)?[^0-9]{0,16}?(\d(?:[\- ]?\d){9,15})",
        )
    })
}

fn floor_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn looks_like_formatted_card_pan(raw_match: &str) -> bool {
    // Standard grouped PAN layouts (`4-4-4-4`, `4-6-5`, `4-4-4-3`, `4-4-4-4-3`) are unmistakably
    // payment cards rather than opaque order/tracking IDs.
    let parts: Vec<&str> = raw_match
        .split([' ', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 3 {
        return false;
    }
    let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    matches!(
        lens.as_slice(),
        [4, 4, 4, 4] | [4, 6, 5] | [4, 4, 4, 3] | [4, 4, 4, 4, 3] | [4, 4, 4, 4, 2]
    )
}

fn has_negative_card_cue_near(norm: &str, match_start: usize, match_end: usize) -> bool {
    let matched = &norm[match_start..match_end];
    // Never suppress clearly formatted card PAN groups (e.g. `4532-0151-1283-0366`).
    if looks_like_formatted_card_pan(matched) {
        return false;
    }
    let pos_win_start = floor_char_boundary_compat(norm, match_start.saturating_sub(48));
    let pos_win_end = ceil_char_boundary_compat(norm, (match_end + 48).min(norm.len()));
    let pos_lower = norm[pos_win_start..pos_win_end].to_ascii_lowercase();
    let pos = [
        "card",
        "visa",
        "master",
        "amex",
        "debit",
        "credit",
        "카드번호",
        "신용카드",
        "체크카드",
    ];
    if pos.iter().any(|k| pos_lower.contains(k)) {
        return false;
    }
    // Only suppress an unformatted digit run when a negative cue directly labels THAT number
    // immediately before it (within 24 bytes, without crossing sentence/clause punctuation).
    let pre_start = floor_char_boundary_compat(norm, match_start.saturating_sub(24));
    let prefix = &norm[pre_start..match_start];
    let clause = prefix
        .rsplit(['.', '!', '?', ',', ';', '\n', '\r'])
        .next()
        .unwrap_or(prefix)
        .to_ascii_lowercase();
    let trimmed =
        clause.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '：' | '#' | '-'));
    let neg = [
        "order",
        "order no",
        "order id",
        "order number",
        "tracking",
        "tracking no",
        "tracking number",
        "invoice",
        "waybill",
        "shipment",
        "serial",
        "imei",
        "주문번호",
        "운송장",
        "송장번호",
        "배송번호",
        "접수번호",
    ];
    neg.iter().any(|k| trimmed.ends_with(k))
}

pub fn is_credential_context(hint_or_id: &str) -> bool {
    let lower = normalize_for_matching(hint_or_id).to_ascii_lowercase();
    [
        "password",
        "passwd",
        "passcode",
        "비밀번호",
        "암호",
        "보안카드",
        "cvv",
        "cvc",
        "pin_code",
        "pin code",
        "secret_key",
        "api_key",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

fn has_clean_digit_boundaries_pub(s: &str, start: usize, end: usize) -> bool {
    let prev_ok = s[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_digit() && !c.is_ascii_alphanumeric());
    let next_ok = s[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_digit() && !c.is_ascii_alphanumeric());
    prev_ok && next_ok
}

/// Detect all deterministic PII spans in `text` (after NFKC + zero-width stripping) and merge
/// overlapping spans by priority & length, returning exact UTF-8 byte spans into `text`.
pub fn detect_pii_spans(text: &str, structural_credential: bool) -> Vec<PiiSpan> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    if structural_credential {
        return vec![PiiSpan {
            start: 0,
            end: text.len(),
            category: PiiCategory::Credentials,
            priority: 3,
        }];
    }

    let (norm, orig_map) = normalize_with_orig_map(text);
    if norm.trim().is_empty() {
        return Vec::new();
    }

    let mut spans: Vec<PiiSpan> = Vec::new();

    for m in secret_token_re().find_iter(&norm) {
        if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::SecretToken,
                priority: 3,
            });
        }
    }
    for cap in secret_kv_re().captures_iter(&norm) {
        if let Some(m) = cap.get(1) {
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::SecretToken,
                    priority: 3,
                });
            }
        }
    }
    for m in email_re().find_iter(&norm) {
        if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::Email,
                priority: 2,
            });
        }
    }
    for m in rrn_re().find_iter(&norm) {
        if korean_rrn_valid(m.as_str()) {
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::KoreanRrn,
                    priority: 2,
                });
            }
        }
    }
    for m in iban_re().find_iter(&norm) {
        if iban_valid(m.as_str()) {
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::Iban,
                    priority: 2,
                });
            }
        }
    }
    for m in card_re().find_iter(&norm) {
        if has_negative_card_cue_near(&norm, m.start(), m.end())
            || is_korean_waybill_5_4_4(m.as_str())
        {
            continue;
        }
        let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
        if luhn_valid(&digits) {
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::Card,
                    priority: 2,
                });
            }
        }
    }
    for m in phone_re().find_iter(&norm) {
        if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::Phone,
                priority: 2,
            });
        }
    }
    for cap in otp_re().captures_iter(&norm) {
        if let Some(m) = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3)) {
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::AuthCode,
                    priority: 2,
                });
            }
        }
    }

    for cap in korean_bank_context_re().captures_iter(&norm) {
        if let Some(m) = cap.get(1) {
            let digit_count = m.as_str().chars().filter(|c| c.is_ascii_digit()).count();
            if !(10..=16).contains(&digit_count) {
                continue;
            }
            if !has_clean_digit_boundaries_pub(&norm, m.start(), m.end()) {
                continue;
            }
            if let Some((start, end)) = map_norm_span(&orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::BankAccount,
                    priority: 2,
                });
            }
        }
    }

    spans.extend(crate::ner::detect_ner_spans_hybrid(text, None));

    merge_overlaps(spans)
}

fn merge_overlaps(mut spans: Vec<PiiSpan>) -> Vec<PiiSpan> {
    if spans.len() <= 1 {
        return spans;
    }
    // Highest priority first, then longest span, then earliest start.
    spans.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });
    let mut kept: Vec<PiiSpan> = Vec::with_capacity(spans.len());
    for s in spans {
        let overlaps = kept.iter().any(|k| s.start < k.end && k.start < s.end);
        if !overlaps {
            kept.push(s);
        }
    }
    kept.sort_by_key(|s| s.start);
    kept
}

/// Bounded in-memory LRU session-scoped pseudonym store (never persisted to disk).
#[derive(Debug)]
pub struct PseudonymStore {
    forward: HashMap<(PiiCategory, String), String>,
    reverse: HashMap<String, String>,
    order: VecDeque<(PiiCategory, String, String)>,
    max_entries: usize,
    salt: [u8; 32],
}

impl Default for PseudonymStore {
    fn default() -> Self {
        Self::with_capacity(MAX_PSEUDONYM_ENTRIES)
    }
}

fn fresh_session_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    salt[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    salt
}

impl PseudonymStore {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            salt: fresh_session_salt(),
        }
    }

    pub fn placeholder_for(&mut self, category: PiiCategory, original: &str) -> String {
        let key = (category, original.to_string());
        if let Some(existing) = self.forward.get(&key).cloned() {
            // Promote hit to MRU tail so active session tokens are not evicted by LRU.
            if let Some(pos) = self
                .order
                .iter()
                .position(|(c, o, _)| *c == category && o == original)
            {
                if let Some(item) = self.order.remove(pos) {
                    self.order.push_back(item);
                }
            }
            return existing;
        }
        let mut attempt: u32 = 0;
        let placeholder = loop {
            let mut h = Sha256::new();
            h.update(self.salt);
            h.update(category.token().as_bytes());
            h.update(b":");
            h.update(original.as_bytes());
            if attempt > 0 {
                h.update(b":");
                h.update(attempt.to_be_bytes());
            }
            let digest = h.finalize();
            let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
            let tag = encode_base36_5(num);
            let candidate = format!("<{}#{}>", category.token(), tag);
            if !self.reverse.contains_key(&candidate) {
                break candidate;
            }
            attempt = attempt.wrapping_add(1);
        };

        while self.order.len() >= self.max_entries {
            if let Some((old_cat, old_orig, old_ph)) = self.order.pop_front() {
                self.forward.remove(&(old_cat, old_orig));
                self.reverse.remove(&old_ph);
            }
        }
        self.forward.insert(key, placeholder.clone());
        self.reverse
            .insert(placeholder.clone(), original.to_string());
        self.order
            .push_back((category, original.to_string(), placeholder.clone()));
        placeholder
    }

    pub fn resolve(&self, placeholder: &str) -> Option<&str> {
        self.reverse.get(placeholder).map(String::as_str)
    }

    /// Strict placeholder reversal for write/type actions: refuses `[REDACTED:*]` or unknown
    /// `<TOKEN#xxxxx>` placeholders so redacted tokens are never literally typed into apps.
    pub fn substitute_strict(&self, input: &str) -> CoreResult<String> {
        static REDACTED_RE: OnceLock<Regex> = OnceLock::new();
        let red_re =
            REDACTED_RE.get_or_init(|| crate::error::static_regex(r"\[REDACTED:[A-Z_]+\]"));
        if red_re.is_match(input) {
            return Err(CoreError::policy(
                "REDACTED_TOKEN_REFUSED",
                "Refusing to write irreversible [REDACTED:*] placeholder into device input.",
            ));
        }
        static PH_RE: OnceLock<Regex> = OnceLock::new();
        let ph_re = PH_RE.get_or_init(|| crate::error::static_regex(r"<[A-Z_]+#[0-9a-z]{5}>"));
        let mut out = String::with_capacity(input.len());
        let mut last = 0usize;
        for m in ph_re.find_iter(input) {
            out.push_str(&input[last..m.start()]);
            let token = m.as_str();
            let resolved = self.resolve(token).ok_or_else(|| {
                CoreError::policy(
                    "UNRESOLVED_PSEUDONYM",
                    format!("Unknown or expired pseudonym placeholder '{token}'."),
                )
            })?;
            out.push_str(resolved);
            last = m.end();
        }
        out.push_str(&input[last..]);
        Ok(out)
    }
}

fn encode_base36_5(mut n: u32) -> String {
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = [b'0'; 5];
    for slot in buf.iter_mut().rev() {
        *slot = ALPHABET[(n % 36) as usize];
        n /= 36;
    }
    String::from_utf8_lossy(&buf).to_string()
}

/// Apply canonical `android_ilux_cutover::redaction::redact` as a complementary scrub pass
/// while preserving negative-cue-suppressed order/tracking numbers (e.g. `주문번호 4532015112830366`).
fn apply_canonical_ilux_redaction(input: &str) -> String {
    let mut protected: Vec<(usize, usize, String)> = Vec::new();
    for m in card_re().find_iter(input) {
        if has_negative_card_cue_near(input, m.start(), m.end()) {
            protected.push((m.start(), m.end(), m.as_str().to_string()));
        }
    }
    if protected.is_empty() {
        return android_ilux_cutover::redaction::redact(input).into_owned();
    }
    let mut masked_in = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut tokens: Vec<(String, String)> = Vec::with_capacity(protected.len());
    for (idx, (start, end, orig)) in protected.into_iter().enumerate() {
        if start < last {
            continue;
        }
        masked_in.push_str(&input[last..start]);
        let tok = format!("__ILUX_ORDER_REF_{idx}__");
        masked_in.push_str(&tok);
        tokens.push((tok, orig));
        last = end;
    }
    masked_in.push_str(&input[last..]);
    let mut scrubbed = android_ilux_cutover::redaction::redact(&masked_in).into_owned();
    for (tok, orig) in tokens {
        scrubbed = scrubbed.replace(&tok, &orig);
    }
    scrubbed
}

/// Redact PII in `text`, returning `(redacted_text, changed)`.
pub fn redact_text(
    text: &str,
    structural_credential: bool,
    mode: RedactionMode,
    mut store: Option<&mut PseudonymStore>,
) -> (String, bool) {
    let spans = detect_pii_spans(text, structural_credential);
    let mut out = if spans.is_empty() {
        text.to_string()
    } else {
        let mut buf = String::with_capacity(text.len());
        let mut last = 0usize;
        for s in spans {
            buf.push_str(&text[last..s.start]);
            let orig = &text[s.start..s.end];
            let replacement = match (mode, store.as_deref_mut()) {
                (RedactionMode::Pseudonymized, Some(st)) => st.placeholder_for(s.category, orig),
                _ => format!("[REDACTED:{}]", s.category.token()),
            };
            buf.push_str(&replacement);
            last = s.end;
        }
        buf.push_str(&text[last..]);
        buf
    };
    if !structural_credential && mode == RedactionMode::Irreversible {
        out = apply_canonical_ilux_redaction(&out);
    }
    let changed = out != text;
    (out, changed)
}

/// Redact all `UiElement` labels in-place and return the `BBox` list of every modified or
/// structurally sensitive element for coordinated visual screenshot masking (`mask_png_regions`).
pub fn redact_elements_and_collect_bounds(
    elements: &mut [UiElement],
    mode: RedactionMode,
    mut store: Option<&mut PseudonymStore>,
) -> Vec<BBox> {
    let mut flagged = Vec::new();
    // Pre-identify input elements adjacent to a credential-cue sibling label (above or left).
    let sibling_cred: Vec<bool> = elements
        .iter()
        .enumerate()
        .map(|(i, el)| {
            if el.role != "input" {
                return false;
            }
            if el.resource_id.as_deref().is_some_and(is_credential_context) {
                return true;
            }
            if i > 0 && is_credential_context(&elements[i - 1].label) {
                let prev_b = elements[i - 1].bounds;
                let dy = (el.bounds.y - prev_b.y).abs();
                if dy <= 220 {
                    return true;
                }
            }
            false
        })
        .collect();

    for (i, el) in elements.iter_mut().enumerate() {
        let structural = sibling_cred[i];
        let (redacted, changed) = redact_text(&el.label, structural, mode, store.as_deref_mut());
        if changed {
            el.label = redacted;
        }
        // Always mask structurally sensitive / credential boxes even when `changed == false`
        // (e.g., `password=true` fields whose text was already emptied by `AgentHelper`).
        if changed || structural {
            flagged.push(el.bounds);
        }
    }
    flagged
}

/// Strip a URL's query string and fragment so tokens, ids and query-borne PII never reach the
/// model. The CDP path always did this; the WebView DOM path did not.
pub(crate) fn strip_url_query_and_fragment(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

/// Whether an `AxNode` is a text input widget. Roles are normalized to `input` for
/// `EditText`/`TextInputEditText`/`textbox`, but nodes built outside the uiautomator parser keep
/// their class name, so both are honored.
fn is_text_input_node(node: &AxNode) -> bool {
    node.role.eq_ignore_ascii_case("input")
        || node.class_name.ends_with("EditText")
        || node.class_name.ends_with("AutoCompleteTextView")
}

/// Whether a node's text is structurally sensitive: a password field, a credential-context input
/// (its id, hint, description or label reference names a password/PIN), or an input sitting right
/// below a credential cue. `read` masks these values, so every other surface that echoes node text
/// (an ambiguity or near-miss diagnostic) has to mask them the same way instead of relying on the
/// text looking like PII.
pub fn node_is_structurally_sensitive(nodes: &[AxNode], idx: usize) -> bool {
    let Some(n) = nodes.get(idx) else {
        return false;
    };
    if n.password {
        return true;
    }
    if !is_text_input_node(n) {
        return false;
    }
    if is_credential_context(&n.resource_id)
        || is_credential_context(&n.hint)
        || is_credential_context(&n.content_desc)
        || (!n.labeled_by.is_empty() && is_credential_context(&n.labeled_by))
    {
        return true;
    }
    if idx > 0 && is_credential_context(&nodes[idx - 1].label) {
        let dy = (n.bounds.y - nodes[idx - 1].bounds.y).abs();
        if dy <= 220 {
            return true;
        }
    }
    false
}

/// Redact all sensitive text fields on `AxNode`s in-place (for `read`, `ax`, `find`, `scroll --until`,
/// and `observe`) and return bounding boxes of all redacted, `password=true`, or structural-credential
/// nodes so visual screenshot masking always covers them even when text is empty.
pub fn redact_ax_nodes(
    nodes: &mut [AxNode],
    mode: RedactionMode,
    mut store: Option<&mut PseudonymStore>,
) -> Vec<BBox> {
    let mut flagged = Vec::new();
    let structural_flags: Vec<bool> = (0..nodes.len())
        .map(|i| node_is_structurally_sensitive(nodes, i))
        .collect();

    for (i, n) in nodes.iter_mut().enumerate() {
        let structural = structural_flags[i];
        let mut any_changed = false;
        for field in [&mut n.text, &mut n.label, &mut n.content_desc] {
            let (red, ch) = redact_text(field, structural, mode, store.as_deref_mut());
            if ch {
                *field = red;
                any_changed = true;
            }
        }
        // Hints/state/errors are redacted for PII (never treated as structural password value themselves)
        for field in [&mut n.hint, &mut n.state_desc, &mut n.error] {
            if !field.is_empty() {
                let (red, ch) = redact_text(field, false, mode, store.as_deref_mut());
                if ch {
                    *field = red;
                    any_changed = true;
                }
            }
        }
        // Every other text-bearing field reaches the model too. These used to ship in plaintext:
        // the label reference, the role description, the developer test id, the WebView link
        // target and the custom action labels.
        if !n.labeled_by.is_empty() {
            let (red, ch) = redact_text(&n.labeled_by, structural, mode, store.as_deref_mut());
            if ch {
                n.labeled_by = red;
                any_changed = true;
            }
        }
        if !n.role_desc.is_empty() {
            let (red, ch) = redact_text(&n.role_desc, false, mode, store.as_deref_mut());
            if ch {
                n.role_desc = red;
                any_changed = true;
            }
        }
        if let Some(tag) = n.test_tag.clone() {
            if !tag.is_empty() {
                let (red, ch) = redact_text(&tag, false, mode, store.as_deref_mut());
                if ch {
                    n.test_tag = Some(red);
                    any_changed = true;
                }
            }
        }
        if !n.target_url.is_empty() {
            // A link target keeps its origin and path but never its query string or fragment.
            let stripped = strip_url_query_and_fragment(&n.target_url);
            let (red, _) = redact_text(&stripped, false, mode, store.as_deref_mut());
            if red != n.target_url {
                n.target_url = red;
                any_changed = true;
            }
        }
        for action in n.custom_actions.iter_mut() {
            if action.is_empty() {
                continue;
            }
            let (red, ch) = redact_text(action, false, mode, store.as_deref_mut());
            if ch {
                *action = red;
                any_changed = true;
            }
        }
        if any_changed || n.password || structural {
            let b = n.bounds;
            if b.width > 0 && b.height > 0 {
                flagged.push(BBox::new(b.x, b.y, b.width, b.height));
            }
        }
    }
    flagged
}

/// Redact toast strings in-place; returns `true` if any toast changed.
pub fn redact_toasts(
    toasts: &mut [String],
    mode: RedactionMode,
    mut store: Option<&mut PseudonymStore>,
) -> bool {
    let mut changed_any = false;
    for t in toasts.iter_mut() {
        let (red, ch) = redact_text(t, false, mode, store.as_deref_mut());
        if ch {
            *t = red;
            changed_any = true;
        }
    }
    changed_any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_luhn_card_iban_korean_rrn_phone_email_and_otp() {
        assert!(luhn_valid("4532015112830366"));
        assert!(!luhn_valid("4532015112830367"));
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("DE89370400440532013001"));
        assert!(korean_rrn_valid("900101-1234567"));

        let sample = "이메일 test@example.com 전화 010-1234-5678 카드 4532-0151-1283-0366 주민 900101-1234567 인증번호: 482910";
        let (red, changed) = redact_text(sample, false, RedactionMode::Irreversible, None);
        assert!(changed);
        assert!(red.contains("[REDACTED:EMAIL]"));
        assert!(red.contains("[REDACTED:PHONE]"));
        assert!(red.contains("[REDACTED:CARD]"));
        assert!(red.contains("[REDACTED:KR_RRN]"));
        assert!(red.contains("[REDACTED:OTP]"));
        assert!(!red.contains("test@example.com"));
        assert!(!red.contains("482910"));

        // Negative card cue suppresses false positive on order/tracking numbers
        let order = "주문번호 4532015112830366 배송 조회";
        let (ord_red, ord_changed) = redact_text(order, false, RedactionMode::Irreversible, None);
        assert!(!ord_changed);
        assert_eq!(ord_red, order);
    }

    #[test]
    fn pseudonym_store_roundtrips_and_refuses_redacted_on_write() {
        let mut store = PseudonymStore::default();
        let (masked, changed) = redact_text(
            "Contact alice@example.com",
            false,
            RedactionMode::Pseudonymized,
            Some(&mut store),
        );
        assert!(changed);
        assert!(masked.contains("<EMAIL#"));
        assert_eq!(
            store.substitute_strict(&masked).unwrap(),
            "Contact alice@example.com"
        );
        assert_eq!(
            store
                .substitute_strict("send [REDACTED:CARD]")
                .unwrap_err()
                .code(),
            "REDACTED_TOKEN_REFUSED"
        );
        assert_eq!(
            store
                .substitute_strict("send <EMAIL#zzzzz>")
                .unwrap_err()
                .code(),
            "UNRESOLVED_PSEUDONYM"
        );
    }

    #[test]
    fn nfkc_zero_width_secret_tokens_lowercase_iban_lru_and_empty_password_bounds() {
        // 1. NFKC fullwidth & zero-width-obfuscated email + card + secret tokens
        let obf = "mail t\u{200B}est\u{FEFF}@example.com key s\u{200C}k-proj-1234567890abcdefGHIJ gh\u{200D}p_1234567890abcdefghij1234 AWS AKIAIOSFODNN7EXAMPLE slack xoxb-1234567890-abcdef Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 api_key=superSecretValue12345 iban de89370400440532013000";
        let (red, changed) = redact_text(obf, false, RedactionMode::Irreversible, None);
        assert!(changed);
        assert!(!red.contains("example.com"));
        assert!(!red.contains("1234567890abcdefGHIJ"));
        assert!(!red.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!red.contains("xoxb-1234567890"));
        assert!(!red.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!red.contains("superSecretValue12345"));
        assert!(!red.contains("de89370400440532013000"));
        assert!(red.contains("[REDACTED:SECRET]"));
        assert!(red.contains("[REDACTED:EMAIL]"));
        assert!(red.contains("[REDACTED:IBAN]"));

        // 2. Empty password AxNode still produces a flagged BBox even when changed == false
        let mut nodes = vec![AxNode {
            role: "input".into(),
            password: true,
            text: String::new(),
            label: String::new(),
            bounds: agent_android_protocol::AxBounds::new(10, 20, 300, 60),
            ..Default::default()
        }];
        let flagged = redact_ax_nodes(&mut nodes, RedactionMode::Irreversible, None);
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0], BBox::new(10, 20, 300, 60));

        // 3. LRU eviction keeps recently-accessed pseudonym over older untouched one
        let mut lru = PseudonymStore::with_capacity(2);
        let p1 = lru.placeholder_for(PiiCategory::Email, "a@example.com");
        let p2 = lru.placeholder_for(PiiCategory::Email, "b@example.com");
        // Touch p1 -> p2 is now LRU
        let p1_again = lru.placeholder_for(PiiCategory::Email, "a@example.com");
        assert_eq!(p1, p1_again);
        let _p3 = lru.placeholder_for(PiiCategory::Email, "c@example.com");
        assert!(lru.resolve(&p1).is_some());
        assert!(lru.resolve(&p2).is_none());
    }

    #[test]
    fn pseudonym_store_uses_per_session_salt_and_handles_collisions() {
        let mut s1 = PseudonymStore::default();
        let mut s2 = PseudonymStore::default();
        let ph1 = s1.placeholder_for(PiiCategory::AuthCode, "123456");
        let ph2 = s2.placeholder_for(PiiCategory::AuthCode, "123456");
        assert_ne!(
            ph1, ph2,
            "independent sessions must not share deterministic unsalted placeholders"
        );
        // Same store stays stable for the same value.
        assert_eq!(s1.placeholder_for(PiiCategory::AuthCode, "123456"), ph1);

        // Simulate a direct tag collision in reverse table and verify collision probing avoids overwrite.
        let mut s3 = PseudonymStore::default();
        let target_ph = s3.placeholder_for(PiiCategory::Email, "first@example.com");
        // Reset forward map entry while keeping `target_ph` occupied by a different original.
        s3.forward.clear();
        s3.order.clear();
        s3.reverse
            .insert(target_ph.clone(), "occupant@example.com".into());
        let probed = s3.placeholder_for(PiiCategory::Email, "first@example.com");
        assert_ne!(probed, target_ph);
        assert_eq!(s3.resolve(&target_ph), Some("occupant@example.com"));
        assert_eq!(s3.resolve(&probed), Some("first@example.com"));
    }

    #[test]
    fn tightened_card_cue_redacts_real_pans_and_expands_phone_formats() {
        // Formatted PAN near "Order" must still be redacted (not suppressed by distant cue).
        let (red1, ch1) = redact_text(
            "Order confirmed! Paid with 4532-0151-1283-0366",
            false,
            RedactionMode::Irreversible,
            None,
        );
        assert!(ch1);
        assert!(red1.contains("[REDACTED:CARD]"));
        assert!(!red1.contains("4532-0151-1283-0366"));

        // Unformatted PAN in a separate clause after "주문번호" must still be redacted.
        let (red2, ch2) = redact_text(
            "주문번호 998123, 결제수단 4532015112830366",
            false,
            RedactionMode::Irreversible,
            None,
        );
        assert!(ch2);
        assert!(red2.contains("[REDACTED:CARD]"));

        // Non-Korean US & international phone numbers are redacted.
        for sample in [
            "Call +1-415-555-2671 now",
            "Reach us at (415) 555-2671",
            "UK office +44 20 7946 0958",
            "JP desk +81 3-1234-5678",
            "KR mobile +82-10-1234-5678",
        ] {
            let (red, ch) = redact_text(sample, false, RedactionMode::Irreversible, None);
            assert!(ch, "expected phone redaction for: {sample}");
            assert!(red.contains("[REDACTED:PHONE]"), "got: {red}");
        }
    }
    #[test]
    fn korean_otp_phone_rrn_bank_synthetic_coverage() {
        // OTP variants (synthetic codes only)
        for (sample, code) in [
            ("[Web발신] 인증번호는 482910 입니다", "482910"),
            ("[Web발신] 확인코드 123456 입력하세요", "123456"),
            ("보안코드: 789012", "789012"),
            ("OTP 445566", "445566"),
            ("[KB국민] 인증번호는 [654321]입니다", "654321"),
        ] {
            let (red, ch) = redact_text(sample, false, RedactionMode::Irreversible, None);
            assert!(ch, "OTP not redacted: {sample} -> {red}");
            assert!(!red.contains(code), "OTP leaked: {red}");
            assert!(red.contains("[REDACTED:OTP]"), "got: {red}");
        }
        // Korean phones: mobile + landline, dashed and bare
        for sample in [
            "연락처 010-1234-5678",
            "01012345678",
            "전화 02-123-4567",
            "031-1234-5678",
            "010 9876 5432",
        ] {
            let (red, ch) = redact_text(sample, false, RedactionMode::Irreversible, None);
            assert!(ch, "phone not redacted: {sample}");
            assert!(red.contains("[REDACTED:PHONE]"), "{sample} -> {red}");
        }
        // RRN synthetic (valid date/gender fields)
        let (red, ch) = redact_text(
            "주민등록번호 900101-2123456",
            false,
            RedactionMode::Irreversible,
            None,
        );
        assert!(ch && red.contains("[REDACTED:KR_RRN]") && !red.contains("900101"));
        // Invalid RRN date (month 13) must not be flagged as RRN.
        assert!(!korean_rrn_valid("901301-2123456"));
        // Bank accounts in banking context (synthetic numbers)
        for sample in [
            "입금계좌 신한 110-123-456789",
            "국민은행 계좌번호 123456-78-901234",
            "카카오뱅크 3333-01-1234567",
            "토스뱅크 계좌 1000-1234-5678",
            "우리은행 1002-345-678901",
        ] {
            let (red, ch) = redact_text(sample, false, RedactionMode::Irreversible, None);
            assert!(ch, "bank acct not redacted: {sample} -> {red}");
            assert!(red.contains("[REDACTED:ACCT]"), "{sample} -> {red}");
        }
        // Low false positives: ordinary numbers stay untouched.
        for sample in [
            "오늘 날짜 2026-12-10 회의",
            "가격 12,500원 할인",
            "주문 3개 수량 12개",
            "온도 23도 습도 45%",
            "버스 110번 12:30 도착",
        ] {
            let (red, ch) = redact_text(sample, false, RedactionMode::Irreversible, None);
            assert!(!ch, "false positive on ordinary numbers: {sample} -> {red}");
            assert_eq!(red, sample);
        }
    }

    #[test]
    fn redact_handles_empty_unicode_surrogates_and_oversized_inputs() {
        // Empty / whitespace-only.
        for s in ["", " ", "\n\t"] {
            let (out, changed) = redact_text(s, false, RedactionMode::Irreversible, None);
            assert_eq!(out, s);
            assert!(!changed);
        }
        // Structural credential on empty text still yields empty (no panic).
        let (out, _) = redact_text("", true, RedactionMode::Irreversible, None);
        assert_eq!(out, "");
        // Lone emoji / combining marks / ZWJ sequences pass through unchanged
        // when no PII pattern matches (no boundary panic).
        for s in [
            "\u{1F600}\u{1F525}",
            "e\u{301}clair",
            "\u{1F468}\u{200D}\u{1F4BB}",
        ] {
            let (out, _) = redact_text(s, false, RedactionMode::Irreversible, None);
            assert_eq!(out, s, "unicode passthrough: {s:?}");
        }
        // Very long benign input: completes and is unchanged.
        let long = "hello world ".repeat(20_000);
        let (out, changed) = redact_text(&long, false, RedactionMode::Irreversible, None);
        assert!(!changed);
        assert_eq!(out.len(), long.len());
        // PII embedded after multibyte prefix redacts on char boundaries.
        let mixed = "안녕 😀 contact test.user@example.com done";
        let (out, changed) = redact_text(mixed, false, RedactionMode::Irreversible, None);
        assert!(changed);
        assert!(!out.contains("test.user@example.com"), "{out}");
        assert!(out.contains("안녕 😀"));
        // detect_pii_spans spans are always valid UTF-8 boundaries.
        for s in ["", "a", "안녕", "😀😀", "x test.user@example.com y"] {
            for sp in detect_pii_spans(s, false) {
                assert!(sp.start <= sp.end && sp.end <= s.len(), "span {:?}", sp);
                assert!(s.is_char_boundary(sp.start) && s.is_char_boundary(sp.end));
            }
        }
    }

    #[test]
    fn pseudonym_strict_substitute_rejects_redacted_and_unknown() {
        let mut store = PseudonymStore::default();
        let ph = store.placeholder_for(PiiCategory::Email, "a@b.com");
        assert_eq!(store.substitute_strict(&ph).unwrap(), "a@b.com");
        // Irreversible placeholder must be refused for write paths.
        let err = store.substitute_strict("[REDACTED:EMAIL]").unwrap_err();
        assert_eq!(err.code(), "REDACTED_TOKEN_REFUSED");
        // Unknown placeholder refused.
        let err = store.substitute_strict("<EMAIL#zzzzz>").unwrap_err();
        assert_eq!(err.code(), "UNRESOLVED_PSEUDONYM");
        // Empty input round-trips.
        assert_eq!(store.substitute_strict("").unwrap(), "");
        // Mixed known + plain text.
        let mixed = format!("mail {ph} end");
        assert_eq!(store.substitute_strict(&mixed).unwrap(), "mail a@b.com end");
    }

    #[test]
    fn redact_ax_nodes_masks_every_text_bearing_field() {
        use agent_android_protocol::{AxBounds, AxNode};
        let mut nodes = vec![AxNode {
            role: "button".into(),
            label: "Send".into(),
            text: "Send".into(),
            labeled_by: "Email bob@example.com".into(),
            role_desc: "Tab for bob@example.com".into(),
            test_tag: Some("bob@example.com-send".into()),
            target_url: "https://example.invalid/reset?token=bob@example.com&code=1".into(),
            custom_actions: vec!["Call 010-1234-5678".into(), "Mute".into()],
            bounds: AxBounds::new(10, 10, 100, 40),
            ..Default::default()
        }];
        let _ = redact_ax_nodes(&mut nodes, RedactionMode::Irreversible, None);
        let n = &nodes[0];
        assert!(
            !n.labeled_by.contains("bob@example.com"),
            "labeled_by leaked: {}",
            n.labeled_by
        );
        assert!(
            !n.role_desc.contains("bob@example.com"),
            "role_desc leaked: {}",
            n.role_desc
        );
        assert!(
            !n.test_tag
                .as_deref()
                .unwrap_or_default()
                .contains("bob@example.com"),
            "test_tag leaked: {:?}",
            n.test_tag
        );
        assert!(
            !n.target_url.contains('?'),
            "target_url kept its query: {}",
            n.target_url
        );
        assert_eq!(n.target_url, "https://example.invalid/reset");
        assert!(
            !n.custom_actions[0].contains("010-1234-5678"),
            "custom action leaked: {}",
            n.custom_actions[0]
        );
        assert_eq!(n.custom_actions[1], "Mute");
        assert_eq!(n.label, "Send");
    }
}
