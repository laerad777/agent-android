//! Action loop breaker with bounded, always-redacted audit logging.
//!
//! Blocks:
//! - backward timestamps (monotonic timestamp rejection),
//! - runs longer than the configured maximum step count,
//! - consecutive identical actions (`ExactRepeat`),
//! - A-B-A-B alternating oscillation (`AlternatingLoop`).
//!
//! Every observation is appended to a bounded audit ring only after passing
//! through [`mask_sensitive`], which redacts Korean RRNs across all 11
//! separators, credential headers (`Cookie:`, `Cookie=`, `Authorization:`,
//! `Authorization=`, `X-Api-Key:`, `X-Api-Key=`), `api_key=` assignments, URL
//! userinfo, JSON secret fields, card numbers, and phone numbers, while
//! preserving Korean 5-4-4 postal codes on the same line.

use std::collections::VecDeque;

pub const DEFAULT_MAX_STEPS: usize = 64;
pub const DEFAULT_REPEAT_THRESHOLD: usize = 3;
pub const DEFAULT_OSCILLATION_CYCLES: usize = 2;
pub const DEFAULT_AUDIT_CAPACITY: usize = 256;

/// Deterministic 64-bit FNV-1a fingerprint of an action description.
pub fn action_fingerprint(action: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    for byte in action.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Loop breaker configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopBreakerConfig {
    /// Maximum number of executed (allowed) steps. `0` blocks every action.
    pub max_steps: usize,
    /// Consecutive identical actions that trigger a block. Clamped to >= 2.
    pub repeat_threshold: usize,
    /// Alternating A-B cycles that trigger a block. Clamped to >= 2, so the
    /// default `2` blocks on A-B-A-B.
    pub oscillation_cycles: usize,
    /// Retained audit entries. Clamped to >= 1.
    pub audit_capacity: usize,
}

impl Default for LoopBreakerConfig {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            repeat_threshold: DEFAULT_REPEAT_THRESHOLD,
            oscillation_cycles: DEFAULT_OSCILLATION_CYCLES,
            audit_capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }
}

impl LoopBreakerConfig {
    /// Create a config with default audit capacity.
    pub fn new(max_steps: usize, repeat_threshold: usize, oscillation_cycles: usize) -> Self {
        Self {
            max_steps,
            repeat_threshold: repeat_threshold.max(2),
            oscillation_cycles: oscillation_cycles.max(2),
            audit_capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }

    /// Set the bounded audit capacity (clamped to >= 1).
    pub fn with_audit_capacity(mut self, audit_capacity: usize) -> Self {
        self.audit_capacity = audit_capacity.max(1);
        self
    }
}

/// Why an action was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopBreach {
    /// The step budget is exhausted.
    MaxStepsExceeded {
        max_steps: usize,
        attempted_step: usize,
    },
    /// The same action repeated `count` times consecutively.
    ExactRepeat { fingerprint: u64, count: usize },
    /// Two distinct actions alternated for `cycles` A-B cycles.
    AlternatingLoop {
        first: u64,
        second: u64,
        cycles: usize,
    },
    /// The supplied timestamp moved backwards relative to the last accepted
    /// timestamp.
    BackwardTimestamp { previous_ms: u64, current_ms: u64 },
}

impl LoopBreach {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MaxStepsExceeded { .. } => "MAX_STEPS_EXCEEDED",
            Self::ExactRepeat { .. } => "EXACT_REPEAT",
            Self::AlternatingLoop { .. } => "ALTERNATING_LOOP",
            Self::BackwardTimestamp { .. } => "BACKWARD_TIMESTAMP",
        }
    }

    /// Deterministic human-readable description that never contains raw action
    /// text.
    pub fn describe(&self) -> String {
        match self {
            Self::MaxStepsExceeded {
                max_steps,
                attempted_step,
            } => {
                format!("max_steps_exceeded max_steps={max_steps} attempted_step={attempted_step}")
            }
            Self::ExactRepeat { fingerprint, count } => {
                format!("exact_repeat fingerprint={fingerprint:016x} count={count}")
            }
            Self::AlternatingLoop {
                first,
                second,
                cycles,
            } => {
                format!("alternating_loop first={first:016x} second={second:016x} cycles={cycles}")
            }
            Self::BackwardTimestamp {
                previous_ms,
                current_ms,
            } => format!("backward_timestamp previous_ms={previous_ms} current_ms={current_ms}"),
        }
    }
}

/// Result of observing one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopVerdict {
    /// Action is allowed as the given 1-based step.
    Allow { step: usize },
    /// Action is blocked; the breach and the audit sequence number are
    /// included.
    Block { breach: LoopBreach, audit_seq: u64 },
}

impl LoopVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    pub fn is_blocked(&self) -> bool {
        !self.is_allowed()
    }

    pub fn breach(&self) -> Option<&LoopBreach> {
        match self {
            Self::Block { breach, .. } => Some(breach),
            Self::Allow { .. } => None,
        }
    }

    pub fn audit_seq(&self) -> Option<u64> {
        match self {
            Self::Block { audit_seq, .. } => Some(*audit_seq),
            Self::Allow { .. } => None,
        }
    }
}

/// Audit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopAuditOutcome {
    Allowed,
    Blocked,
}

/// One immutable, already-masked audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub step: usize,
    pub outcome: LoopAuditOutcome,
    pub message: String,
    pub redactions: usize,
}

/// Stateful action loop breaker.
#[derive(Debug, Clone)]
pub struct ActionLoopBreaker {
    config: LoopBreakerConfig,
    steps: usize,
    last_timestamp_ms: Option<u64>,
    last_fingerprint: Option<u64>,
    prev_fingerprint: Option<u64>,
    repeat_count: usize,
    alternating_len: usize,
    next_audit_seq: u64,
    audit_capacity: usize,
    dropped: u64,
    audit: VecDeque<LoopAuditEntry>,
    allowed_count: u64,
    blocked_count: u64,
}

impl Default for ActionLoopBreaker {
    fn default() -> Self {
        Self::new(LoopBreakerConfig::default())
    }
}

impl ActionLoopBreaker {
    /// Create a breaker with normalized thresholds and capacity.
    pub fn new(config: LoopBreakerConfig) -> Self {
        let normalized = LoopBreakerConfig {
            max_steps: config.max_steps,
            repeat_threshold: config.repeat_threshold.max(2),
            oscillation_cycles: config.oscillation_cycles.max(2),
            audit_capacity: config.audit_capacity.max(1),
        };
        let audit_capacity = normalized.audit_capacity;
        Self {
            config: normalized,
            steps: 0,
            last_timestamp_ms: None,
            last_fingerprint: None,
            prev_fingerprint: None,
            repeat_count: 0,
            alternating_len: 0,
            next_audit_seq: 1,
            audit_capacity,
            dropped: 0,
            audit: VecDeque::new(),
            allowed_count: 0,
            blocked_count: 0,
        }
    }

    pub fn config(&self) -> &LoopBreakerConfig {
        &self.config
    }

    /// Number of allowed steps consumed so far.
    pub fn steps(&self) -> usize {
        self.steps
    }

    /// Remaining step budget.
    pub fn remaining_steps(&self) -> usize {
        self.config.max_steps.saturating_sub(self.steps)
    }

    pub fn allowed_count(&self) -> u64 {
        self.allowed_count
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count
    }

    pub fn last_timestamp_ms(&self) -> Option<u64> {
        self.last_timestamp_ms
    }

    pub fn audit_capacity(&self) -> usize {
        self.audit_capacity
    }

    pub fn audit_len(&self) -> usize {
        self.audit.len()
    }

    pub fn audit_dropped(&self) -> u64 {
        self.dropped
    }

    pub fn audit_entries(&self) -> impl Iterator<Item = &LoopAuditEntry> {
        self.audit.iter()
    }

    pub fn audit_snapshot(&self) -> Vec<LoopAuditEntry> {
        self.audit.iter().cloned().collect()
    }

    pub fn last_audit(&self) -> Option<&LoopAuditEntry> {
        self.audit.back()
    }

    /// Reset step, loop, and timestamp state. Counters, audit entries, and the
    /// audit sequence watermark are retained so the audit trail stays
    /// monotonic.
    pub fn reset(&mut self) {
        self.steps = 0;
        self.last_timestamp_ms = None;
        self.last_fingerprint = None;
        self.prev_fingerprint = None;
        self.repeat_count = 0;
        self.alternating_len = 0;
    }

    /// Observe an action attempt at monotonic `timestamp_ms`.
    ///
    /// Backward timestamps are rejected without mutating loop or step state.
    /// Allowed actions consume one step. Blocked actions are never counted as
    /// executed steps, but every attempt is recorded in the masked audit ring.
    pub fn observe(&mut self, timestamp_ms: u64, action: &str) -> LoopVerdict {
        if let Some(previous_ms) = self.last_timestamp_ms {
            if timestamp_ms < previous_ms {
                let breach = LoopBreach::BackwardTimestamp {
                    previous_ms,
                    current_ms: timestamp_ms,
                };
                let audit_seq = self.record(
                    timestamp_ms,
                    self.steps,
                    LoopAuditOutcome::Blocked,
                    action,
                    Some(&breach),
                );
                self.blocked_count = self.blocked_count.saturating_add(1);
                return LoopVerdict::Block { breach, audit_seq };
            }
        }
        self.last_timestamp_ms = Some(timestamp_ms);

        if self.steps >= self.config.max_steps {
            let breach = LoopBreach::MaxStepsExceeded {
                max_steps: self.config.max_steps,
                attempted_step: self.steps.saturating_add(1),
            };
            let audit_seq = self.record(
                timestamp_ms,
                self.steps,
                LoopAuditOutcome::Blocked,
                action,
                Some(&breach),
            );
            self.blocked_count = self.blocked_count.saturating_add(1);
            return LoopVerdict::Block { breach, audit_seq };
        }

        let fingerprint = action_fingerprint(action);
        self.update_loop_state(fingerprint);

        if self.repeat_count >= self.config.repeat_threshold {
            let breach = LoopBreach::ExactRepeat {
                fingerprint,
                count: self.repeat_count,
            };
            let audit_seq = self.record(
                timestamp_ms,
                self.steps,
                LoopAuditOutcome::Blocked,
                action,
                Some(&breach),
            );
            self.blocked_count = self.blocked_count.saturating_add(1);
            return LoopVerdict::Block { breach, audit_seq };
        }

        let required_len = self.config.oscillation_cycles.saturating_mul(2);
        if self.alternating_len >= required_len {
            if let (Some(current), Some(previous)) = (self.last_fingerprint, self.prev_fingerprint)
            {
                if current != previous {
                    let breach = LoopBreach::AlternatingLoop {
                        first: previous,
                        second: current,
                        cycles: self.alternating_len / 2,
                    };
                    let audit_seq = self.record(
                        timestamp_ms,
                        self.steps,
                        LoopAuditOutcome::Blocked,
                        action,
                        Some(&breach),
                    );
                    self.blocked_count = self.blocked_count.saturating_add(1);
                    return LoopVerdict::Block { breach, audit_seq };
                }
            }
        }

        self.steps = self.steps.saturating_add(1);
        self.allowed_count = self.allowed_count.saturating_add(1);
        let step = self.steps;
        let _ = self.record(timestamp_ms, step, LoopAuditOutcome::Allowed, action, None);
        LoopVerdict::Allow { step }
    }

    fn update_loop_state(&mut self, fingerprint: u64) {
        match self.last_fingerprint {
            None => {
                self.last_fingerprint = Some(fingerprint);
                self.prev_fingerprint = None;
                self.repeat_count = 1;
                self.alternating_len = 1;
            }
            Some(last) if last == fingerprint => {
                self.repeat_count = self.repeat_count.saturating_add(1);
                self.alternating_len = 1;
                self.prev_fingerprint = Some(last);
            }
            Some(last) => {
                self.repeat_count = 1;
                if self.prev_fingerprint == Some(fingerprint) {
                    self.alternating_len = self.alternating_len.saturating_add(1);
                } else {
                    self.alternating_len = 2;
                }
                self.prev_fingerprint = Some(last);
                self.last_fingerprint = Some(fingerprint);
            }
        }
    }

    fn record(
        &mut self,
        timestamp_ms: u64,
        step: usize,
        outcome: LoopAuditOutcome,
        action: &str,
        breach: Option<&LoopBreach>,
    ) -> u64 {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        let raw = match outcome {
            LoopAuditOutcome::Allowed => format!("ALLOW step={step} action={action}"),
            LoopAuditOutcome::Blocked => {
                let code = breach.map(LoopBreach::code).unwrap_or("BLOCKED");
                let detail = breach
                    .map(LoopBreach::describe)
                    .unwrap_or_else(|| "blocked".to_string());
                format!("BLOCK code={code} step={step} {detail} action={action}")
            }
        };
        let masked = mask_sensitive_with_count(&raw);
        let entry = LoopAuditEntry {
            seq,
            timestamp_ms,
            step,
            outcome,
            message: masked.text,
            redactions: masked.redactions,
        };
        if self.audit.len() >= self.audit_capacity {
            if self.audit.pop_front().is_some() {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
        self.audit.push_back(entry);
        seq
    }
}

/// Result of masking: scrubbed text and the number of merged redaction spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Masked {
    pub text: String,
    pub redactions: usize,
}

/// Mask sensitive data and return the scrubbed text.
pub fn mask_sensitive(input: &str) -> String {
    mask_sensitive_with_count(input).text
}

/// Mask sensitive data and report the number of redacted spans.
pub fn mask_sensitive_with_count(input: &str) -> Masked {
    let chars: Vec<char> = input.chars().collect();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    collect_url_userinfo(&chars, &mut spans);
    collect_json_secrets(&chars, &mut spans);
    collect_header_secrets(&chars, &mut spans);
    collect_key_value_secrets(&chars, &mut spans);
    collect_rrn(&chars, &mut spans);
    collect_contiguous_cards(&chars, &mut spans);
    collect_grouped_cards(&chars, &mut spans);
    collect_phones(&chars, &mut spans);
    render(&chars, spans)
}

const RRN_SEPARATORS: [char; 11] = [
    '-', '\u{2013}', '\u{2014}', '~', '\u{301C}', '\u{FF5E}', '\u{223C}', '\u{02DC}', '.', ' ',
    '\u{00A0}',
];

fn is_key_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_key_boundary(chars: &[char], index: usize) -> bool {
    index == 0 || !is_key_word_char(chars[index - 1])
}

fn is_header_name(name: &str) -> bool {
    matches!(
        name,
        "cookie"
            | "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-auth-token"
    )
}

fn is_sensitive_key(name: &str) -> bool {
    is_header_name(name)
        || matches!(
            name,
            "api_key"
                | "apikey"
                | "api-key"
                | "token"
                | "access_token"
                | "access-token"
                | "refresh_token"
                | "refresh-token"
                | "id_token"
                | "password"
                | "passwd"
                | "passcode"
                | "pwd"
                | "secret"
                | "client_secret"
                | "client-secret"
                | "session"
                | "session_id"
                | "sessionid"
                | "auth"
                | "credential"
                | "credentials"
        )
}

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "passcode"
            | "pwd"
            | "pin"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "apikey"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "secret"
            | "clientsecret"
            | "session"
            | "sessionid"
            | "auth"
            | "credential"
            | "credentials"
            | "rrn"
            | "residentregistrationnumber"
            | "cardnumber"
            | "cardno"
            | "cvc"
            | "cvv"
            | "accountnumber"
            | "phone"
            | "safephone"
            | "email"
    )
}

fn is_5_4_4_postal(chars: &[char]) -> bool {
    if chars.len() != 15 {
        return false;
    }
    for (index, &c) in chars.iter().enumerate() {
        let expect_digit = matches!(index, 0..=4 | 6..=9 | 11..=14);
        if expect_digit {
            if !c.is_ascii_digit() {
                return false;
            }
        } else if c != '-' {
            return false;
        }
    }
    true
}

fn find_trailing_postal(chars: &[char], start: usize, end: usize) -> Option<usize> {
    if end <= start {
        return None;
    }
    let mut token_start = end;
    while token_start > start && !matches!(chars[token_start - 1], ' ' | '\t') {
        token_start -= 1;
    }
    if is_5_4_4_postal(&chars[token_start..end]) {
        Some(token_start)
    } else {
        None
    }
}

fn collect_header_secrets(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if is_key_boundary(chars, i) && (chars[i].is_ascii_alphabetic() || chars[i] == '_') {
            let start = i;
            let mut j = i;
            while j < n && is_key_word_char(chars[j]) {
                j += 1;
            }
            let name: String = chars[start..j]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if is_header_name(&name) {
                let mut k = j;
                while k < n && matches!(chars[k], ' ' | '\t') {
                    k += 1;
                }
                if k < n && matches!(chars[k], ':' | '=') {
                    let mut v = k + 1;
                    while v < n && matches!(chars[v], ' ' | '\t') {
                        v += 1;
                    }
                    let mut line_end = v;
                    while line_end < n && !matches!(chars[line_end], '\n' | '\r') {
                        line_end += 1;
                    }
                    if line_end > v {
                        let mut hide_end = line_end;
                        while hide_end > v && matches!(chars[hide_end - 1], ' ' | '\t') {
                            hide_end -= 1;
                        }
                        if let Some(token_start) = find_trailing_postal(chars, v, hide_end) {
                            if token_start > v && matches!(chars[token_start - 1], ' ' | '\t') {
                                let mut trimmed = token_start;
                                while trimmed > v && matches!(chars[trimmed - 1], ' ' | '\t') {
                                    trimmed -= 1;
                                }
                                if trimmed > v {
                                    hide_end = trimmed;
                                }
                            }
                        }
                        if hide_end > v {
                            spans.push((v, hide_end));
                        }
                    }
                    i = line_end.max(i + 1);
                    continue;
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn collect_key_value_secrets(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if is_key_boundary(chars, i) && (chars[i].is_ascii_alphabetic() || chars[i] == '_') {
            let start = i;
            let mut j = i;
            while j < n && is_key_word_char(chars[j]) {
                j += 1;
            }
            let name: String = chars[start..j]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if is_sensitive_key(&name) {
                let mut k = j;
                while k < n && matches!(chars[k], ' ' | '\t') {
                    k += 1;
                }
                if k < n && matches!(chars[k], ':' | '=') {
                    let mut v = k + 1;
                    while v < n && matches!(chars[v], ' ' | '\t') {
                        v += 1;
                    }
                    if v < n && !matches!(chars[v], '\n' | '\r') {
                        if matches!(chars[v], '"' | '\'') {
                            let quote = chars[v];
                            let mut q = v + 1;
                            while q < n && chars[q] != quote && !matches!(chars[q], '\n' | '\r') {
                                if chars[q] == '\\' && q + 1 < n {
                                    q += 2;
                                } else {
                                    q += 1;
                                }
                            }
                            if q > v + 1 {
                                spans.push((v + 1, q));
                            }
                            i = q.max(j + 1);
                            continue;
                        }
                        let mut end = v;
                        while end < n && !is_value_delimiter(chars[end]) {
                            end += 1;
                        }
                        if end > v {
                            spans.push((v, end));
                            i = end.max(j + 1);
                            continue;
                        }
                    }
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn is_value_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '<' | '>' | '\\'
        )
}

fn find_closing_quote(chars: &[char], open: usize) -> Option<usize> {
    let n = chars.len();
    let mut q = open + 1;
    while q < n {
        match chars[q] {
            '\\' => {
                if q + 1 < n {
                    q += 2;
                } else {
                    return None;
                }
            }
            '"' => return Some(q),
            '\n' | '\r' => return None,
            _ => q += 1,
        }
    }
    None
}

fn find_matching_container(chars: &[char], open: usize) -> Option<usize> {
    let n = chars.len();
    let (open_char, close_char) = match chars[open] {
        '{' => ('{', '}'),
        '[' => ('[', ']'),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut i = open;
    while i < n {
        let c = chars[i];
        if c == '"' {
            if let Some(close) = find_closing_quote(chars, i) {
                i = close + 1;
                continue;
            }
            return None;
        }
        if c == open_char {
            depth += 1;
        } else if c == close_char {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn collect_json_secrets(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '"' {
            let Some(close) = find_closing_quote(chars, i) else {
                i += 1;
                continue;
            };
            if close == i + 1 {
                i = close + 1;
                continue;
            }
            let key: String = chars[i + 1..close].iter().collect();
            if is_sensitive_json_key(&key) {
                let mut c = close + 1;
                while c < n && chars[c].is_whitespace() {
                    c += 1;
                }
                if c < n && chars[c] == ':' {
                    let mut v = c + 1;
                    while v < n && chars[v].is_whitespace() {
                        v += 1;
                    }
                    if v < n {
                        if chars[v] == '"' {
                            if let Some(val_close) = find_closing_quote(chars, v) {
                                if val_close > v + 1 {
                                    spans.push((v + 1, val_close));
                                }
                                i = val_close + 1;
                                continue;
                            }
                        } else if matches!(chars[v], '{' | '[') {
                            if let Some(end_idx) = find_matching_container(chars, v) {
                                if end_idx >= v {
                                    spans.push((v, end_idx + 1));
                                }
                                i = end_idx + 1;
                                continue;
                            }
                        } else {
                            let mut end = v;
                            while end < n && !matches!(chars[end], ',' | '}' | ']' | '\n' | '\r') {
                                end += 1;
                            }
                            let mut trimmed = end;
                            while trimmed > v && chars[trimmed - 1].is_whitespace() {
                                trimmed -= 1;
                            }
                            if trimmed > v {
                                spans.push((v, trimmed));
                            }
                            i = end;
                            continue;
                        }
                    }
                }
            }
            i = close + 1;
        } else {
            i += 1;
        }
    }
}

fn collect_url_userinfo(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i + 2 < n {
        if chars[i] == ':' && chars[i + 1] == '/' && chars[i + 2] == '/' {
            let mut scheme_start = i;
            while scheme_start > 0
                && (chars[scheme_start - 1].is_ascii_alphanumeric()
                    || matches!(chars[scheme_start - 1], '+' | '-' | '.'))
            {
                scheme_start -= 1;
            }
            if scheme_start < i && chars[scheme_start].is_ascii_alphabetic() {
                let auth_start = i + 3;
                let mut auth_end = auth_start;
                while auth_end < n
                    && !chars[auth_end].is_whitespace()
                    && !matches!(
                        chars[auth_end],
                        '/' | '?' | '#' | '\\' | '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ','
                    )
                {
                    auth_end += 1;
                }
                let at_index = chars[auth_start..auth_end]
                    .iter()
                    .rposition(|&c| c == '@')
                    .map(|offset| auth_start + offset);
                if let Some(at) = at_index {
                    if at > auth_start {
                        spans.push((auth_start, at));
                    }
                    i = auth_end.max(i + 3);
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn collect_rrn(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            if i + 14 <= n
                && chars[i..i + 6].iter().all(|c| c.is_ascii_digit())
                && RRN_SEPARATORS.contains(&chars[i + 6])
                && chars[i + 7..i + 14].iter().all(|c| c.is_ascii_digit())
                && (i + 14 == n || !chars[i + 14].is_ascii_digit())
            {
                spans.push((i, i + 14));
                i += 14;
                continue;
            }
        }
        i += 1;
    }
}

fn collect_contiguous_cards(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            let start = i;
            let mut end = i;
            while end < n && chars[end].is_ascii_digit() {
                end += 1;
            }
            let len = end - start;
            if (13..=19).contains(&len) {
                spans.push((start, end));
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

fn collect_grouped_cards(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            let start = i;
            let mut cursor = i;
            let mut groups = 0usize;
            let mut total_digits = 0usize;
            let mut last_end = i;
            loop {
                let group_start = cursor;
                while cursor < n && chars[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let group_len = cursor - group_start;
                if !(3..=6).contains(&group_len) {
                    break;
                }
                if groups == 0 && group_len != 4 {
                    break;
                }
                groups += 1;
                total_digits += group_len;
                last_end = cursor;
                if cursor < n
                    && matches!(chars[cursor], '-' | ' ')
                    && cursor + 1 < n
                    && chars[cursor + 1].is_ascii_digit()
                {
                    cursor += 1;
                    continue;
                }
                break;
            }
            if groups >= 3
                && (13..=19).contains(&total_digits)
                && (last_end == n || !chars[last_end].is_ascii_digit())
            {
                spans.push((start, last_end));
                i = last_end;
                continue;
            }
            let mut run_end = start;
            while run_end < n && chars[run_end].is_ascii_digit() {
                run_end += 1;
            }
            i = run_end;
            continue;
        }
        i += 1;
    }
}

fn collect_phones(chars: &[char], spans: &mut Vec<(usize, usize)>) {
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            let mut j = i;
            while j < n && chars[j].is_ascii_digit() {
                j += 1;
            }
            let first_len = j - i;
            if first_len == 11 {
                let prefix: String = chars[i..i + 3].iter().collect();
                if prefix.starts_with("01") {
                    spans.push((i, j));
                    i = j;
                    continue;
                }
            }
            if (first_len == 2 || first_len == 3) && chars[i] == '0' {
                if j < n && matches!(chars[j], '-' | ' ') {
                    let mid_start = j + 1;
                    let mut mid_end = mid_start;
                    while mid_end < n && chars[mid_end].is_ascii_digit() {
                        mid_end += 1;
                    }
                    let mid_len = mid_end - mid_start;
                    if (mid_len == 3 || mid_len == 4)
                        && mid_end < n
                        && matches!(chars[mid_end], '-' | ' ')
                    {
                        let last_start = mid_end + 1;
                        let mut last_end = last_start;
                        while last_end < n && chars[last_end].is_ascii_digit() {
                            last_end += 1;
                        }
                        let last_len = last_end - last_start;
                        if last_len == 4 && (last_end == n || !chars[last_end].is_ascii_digit()) {
                            spans.push((i, last_end));
                            i = last_end;
                            continue;
                        }
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

fn render(chars: &[char], mut spans: Vec<(usize, usize)>) -> Masked {
    spans.retain(|&(start, end)| start < end && end <= chars.len());
    spans.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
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

    let mut text = String::with_capacity(chars.len());
    let mut cursor = 0usize;
    for &(start, end) in &merged {
        for &c in &chars[cursor..start] {
            text.push(c);
        }
        text.push_str("[REDACTED]");
        cursor = end;
    }
    for &c in &chars[cursor..] {
        text.push(c);
    }
    Masked {
        text,
        redactions: merged.len(),
    }
}
