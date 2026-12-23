//! Cross-platform Accessibility selector DSL (`label~=`, `label%=`, `/regex/`, `role=`, `id=`,
//! `hint=`, `within=`, `below=`, `above=`, `left_of=`, `right_of=`, `index=`, `enabled=`,
//! `focused=`, `selected=`, `checked=`, `clickable=`, `scrollable=`, `long_clickable=`).

use agent_android_protocol::AxNode;
use regex::Regex;
use serde_json::{Value, json};

use crate::error::{CoreError, CoreResult};

/// Normalize Unicode spaces (`\u{00A0}`, `\u{202F}`, `\u{2009}`, `\u{2007}`) and line breaks
/// (`\n`, `\r`) to collapsed single ASCII spaces for reliable cross-OEM selector matching.
pub fn normalize_selector_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        let is_space = matches!(
            ch,
            '\u{00A0}' | '\u{202F}' | '\u{2009}' | '\u{2007}' | '\u{2002}'
                ..='\u{200A}' | '\r' | '\n' | '\t'
        ) || ch.is_whitespace();
        if is_space {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalized Levenshtein similarity in `[0.0, 1.0]` (case-insensitive, space-normalized).
pub fn fuzzy_text_similarity(a: &str, b: &str) -> f64 {
    let na = normalize_selector_text(a).to_lowercase();
    let nb = normalize_selector_text(b).to_lowercase();
    if na.is_empty() && nb.is_empty() {
        return 1.0;
    }
    if na.is_empty() || nb.is_empty() {
        return 0.0;
    }
    if na == nb {
        return 1.0;
    }
    let ca: Vec<char> = na.chars().collect();
    let cb: Vec<char> = nb.chars().collect();
    let max_len = ca.len().max(cb.len());
    let mut prev: Vec<usize> = (0..=cb.len()).collect();
    let mut curr = vec![0usize; cb.len() + 1];
    for (i, &ac) in ca.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in cb.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let dist = prev[cb.len()];
    1.0 - (dist as f64 / max_len as f64)
}

#[derive(Debug, Clone)]
enum TextMatcher {
    Exact(String),
    Contains(String),
    Fuzzy(String, f64),
    Regex(Regex),
}

impl TextMatcher {
    /// The literal needle behind this matcher, when it has one.
    fn needle(&self) -> Option<&str> {
        match self {
            Self::Exact(s) | Self::Contains(s) | Self::Fuzzy(s, _) => Some(s.as_str()),
            Self::Regex(_) => None,
        }
    }

    /// An empty needle must never match: `{"label": ""}` used to contain-match the whole first
    /// screen node, so a tap built from it hit whatever came first in document order.
    fn is_empty_needle(&self) -> bool {
        self.needle()
            .is_some_and(|n| normalize_selector_text(n).is_empty())
    }

    /// Exact tier: the candidate equals the needle (normalized, case-insensitive).
    fn is_exact(&self, candidate: &str) -> bool {
        let Some(needle) = self.needle() else {
            return false;
        };
        let norm_s = normalize_selector_text(needle);
        if norm_s.is_empty() {
            return false;
        }
        normalize_selector_text(candidate).to_lowercase() == norm_s.to_lowercase()
    }

    fn matches(&self, candidate: &str) -> bool {
        if self.is_empty_needle() {
            return false;
        }
        let norm_cand = normalize_selector_text(candidate);
        match self {
            Self::Exact(s) => {
                let norm_s = normalize_selector_text(s);
                norm_cand.eq_ignore_ascii_case(&norm_s)
                    || norm_cand.to_lowercase() == norm_s.to_lowercase()
            }
            Self::Contains(s) => {
                let norm_s = normalize_selector_text(s);
                norm_cand.to_lowercase().contains(&norm_s.to_lowercase())
            }
            Self::Fuzzy(s, min_sim) => {
                let norm_s = normalize_selector_text(s);
                if norm_cand.to_lowercase().contains(&norm_s.to_lowercase()) {
                    return true;
                }
                fuzzy_text_similarity(&norm_cand, &norm_s) >= *min_sim
            }
            Self::Regex(re) => re.is_match(candidate) || re.is_match(&norm_cand),
        }
    }

    fn matches_resource_id(&self, resource_id: &str) -> bool {
        if self.matches(resource_id) {
            return true;
        }
        // Short resource-id exact/contains match (`id=wifi_switch` matches `com.android.settings:id/wifi_switch`)
        if let Some((_, short)) = resource_id.rsplit_once(":id/") {
            if self.matches(short) {
                return true;
            }
        } else if let Some((_, short)) = resource_id.rsplit_once('/') {
            if self.matches(short) {
                return true;
            }
        }
        false
    }

    /// Tier for a resource id: `2` when the full id or its short form matches exactly,
    /// `1` for a substring/fuzzy/regex match, `None` when it does not match at all.
    fn id_tier(&self, resource_id: &str) -> Option<u8> {
        if self.is_empty_needle() {
            return None;
        }
        if self.is_exact(resource_id) {
            return Some(2);
        }
        let short = resource_id
            .rsplit_once(":id/")
            .map(|(_, s)| s)
            .or_else(|| resource_id.rsplit_once('/').map(|(_, s)| s));
        if short.is_some_and(|s| self.is_exact(s)) {
            return Some(2);
        }
        if self.matches_resource_id(resource_id) {
            Some(1)
        } else {
            None
        }
    }

    /// Tier for a set of text candidates: `2` when any candidate equals the needle exactly,
    /// `1` for a substring/fuzzy/regex match, `None` when nothing matches.
    fn text_tier(&self, candidates: &[&str]) -> Option<u8> {
        if self.is_empty_needle() {
            return None;
        }
        if candidates.iter().any(|c| self.is_exact(c)) {
            return Some(2);
        }
        if candidates.iter().any(|c| self.matches(c)) {
            Some(1)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SelectorQuery {
    label: Option<TextMatcher>,
    role: Option<String>,
    id: Option<TextMatcher>,
    hint: Option<TextMatcher>,
    package: Option<TextMatcher>,
    within: Option<String>,
    below: Option<String>,
    above: Option<String>,
    left_of: Option<String>,
    right_of: Option<String>,
    index: Option<usize>,
    enabled: Option<bool>,
    focused: Option<bool>,
    selected: Option<bool>,
    checked: Option<bool>,
    clickable: Option<bool>,
    scrollable: Option<bool>,
    long_clickable: Option<bool>,
    /// Set only when the caller asked for a loose label match explicitly (`label~=`, `label%=`,
    /// `fuzzy: true`). It keeps `index=` addressing that loose candidate set instead of letting the
    /// exact-tier precision guard renumber it.
    label_loose: bool,
}

impl SelectorQuery {
    /// Whether the query carries at least one real predicate. A query with none of these matches
    /// every node on screen, so `find_unique` used to return "the only node" and tap it: `{}` or
    /// `""` must be rejected instead. `{"label": ""}` stays a valid query that matches nothing.
    fn has_condition(&self) -> bool {
        self.label.is_some()
            || self.role.is_some()
            || self.id.is_some()
            || self.hint.is_some()
            || self.package.is_some()
            || self.within.is_some()
            || self.below.is_some()
            || self.above.is_some()
            || self.left_of.is_some()
            || self.right_of.is_some()
            || self.enabled.is_some()
            || self.focused.is_some()
            || self.selected.is_some()
            || self.checked.is_some()
            || self.clickable.is_some()
            || self.scrollable.is_some()
            || self.long_clickable.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DslToken {
    Attr {
        key: String,
        kind: MatchKind,
        value: String,
    },
    Bare(String),
}

fn read_dsl_value(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut in_slash = false;
    while let Some(ch) = chars.next() {
        if let Some(q) = in_quote {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if ch == q {
                in_quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_slash {
            if ch == '\\' {
                cur.push(ch);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(ch);
                if ch == '/' {
                    in_slash = false;
                }
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '/' if cur.is_empty() => {
                in_slash = true;
                cur.push(ch);
            }
            c if c.is_whitespace() => break,
            _ => cur.push(ch),
        }
    }
    cur
}

fn try_split_attr_prefix(rest: &str) -> Option<(String, MatchKind, usize)> {
    let bytes = rest.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut idx = 1usize;
    while idx < bytes.len()
        && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_' || bytes[idx] == b'-')
    {
        idx += 1;
    }
    let key = rest[..idx].to_ascii_lowercase();
    let tail = &rest[idx..];
    if tail.starts_with("~=") {
        Some((key, MatchKind::Contains, idx + 2))
    } else if tail.starts_with("%=") {
        Some((key, MatchKind::Fuzzy, idx + 2))
    } else if tail.starts_with('=') {
        Some((key, MatchKind::Exact, idx + 1))
    } else {
        None
    }
}

fn tokenize_dsl(input: &str) -> Vec<DslToken> {
    let mut tokens = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some((key, kind, val_offset)) = try_split_attr_prefix(rest) {
            let after_op = &rest[val_offset..];
            let mut chars = after_op.chars().peekable();
            let value = read_dsl_value(&mut chars);
            let consumed_tail: String = chars.collect();
            let consumed_len = after_op.len() - consumed_tail.len();
            rest = &after_op[consumed_len..];
            tokens.push(DslToken::Attr { key, kind, value });
        } else {
            let mut chars = rest.chars().peekable();
            let bare = read_dsl_value(&mut chars);
            let remaining: String = chars.collect();
            let consumed_len = rest.len() - remaining.len();
            rest = &rest[consumed_len..];
            if !bare.is_empty() {
                tokens.push(DslToken::Bare(bare));
            }
        }
    }
    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Exact,
    Contains,
    Fuzzy,
}

fn parse_text_matcher_kind(raw: &str, kind: MatchKind) -> CoreResult<TextMatcher> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('/') && trimmed.ends_with('/') {
        let pat = &trimmed[1..trimmed.len() - 1];
        if pat.trim().is_empty() {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                "Empty regex selector // is not allowed.",
            ));
        }
        let re = Regex::new(&format!("(?i){pat}")).map_err(|e| {
            CoreError::coded("INVALID_SELECTOR", format!("Invalid regex /{pat}/: {e}"))
        })?;
        return Ok(TextMatcher::Regex(re));
    }
    match kind {
        MatchKind::Contains => Ok(TextMatcher::Contains(trimmed.to_string())),
        MatchKind::Exact => Ok(TextMatcher::Exact(trimmed.to_string())),
        MatchKind::Fuzzy => Ok(TextMatcher::Fuzzy(trimmed.to_string(), 0.72)),
    }
}

fn parse_text_matcher(raw: &str, contains: bool) -> CoreResult<TextMatcher> {
    parse_text_matcher_kind(
        raw,
        if contains {
            MatchKind::Contains
        } else {
            MatchKind::Exact
        },
    )
}

fn parse_bool(raw: &str) -> CoreResult<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(CoreError::coded(
            "INVALID_SELECTOR",
            format!("Expected boolean value, got '{other}'"),
        )),
    }
}

/// Mask screen text inside diagnostic payloads. An ambiguity or not-found error must not become
/// the place where the raw screen text (emails, phone numbers, account numbers, password values)
/// leaves the device: in privacy mode the candidate labels and near-miss labels are redacted, while
/// matching itself keeps running on the original text. `structural` marks a node `read` would mask
/// as a credential input, whose value is sensitive even when it looks like an ordinary string.
fn mask_diagnostic_text(raw: &str, structural: bool, privacy: bool) -> String {
    if !privacy {
        return raw.to_string();
    }
    crate::privacy::redact_text(
        raw,
        structural,
        crate::privacy::RedactionMode::Irreversible,
        None,
    )
    .0
}

/// The `details` payload of `AMBIGUOUS_SELECTOR`, split out so the privacy gate can be exercised
/// without mutating the process environment. `nodes` is the tree the matches came from, so a
/// candidate can be judged structurally sensitive (a password field) and not only by its text.
fn ambiguity_candidate_details(
    nodes: &[AxNode],
    matches: &[&AxNode],
    count: usize,
    privacy: bool,
) -> Value {
    let candidates: Vec<Value> = matches
        .iter()
        .take(8)
        .map(|m| {
            let structural = nodes
                .iter()
                .position(|n| std::ptr::eq(n, *m))
                .is_some_and(|i| crate::privacy::node_is_structurally_sensitive(nodes, i));
            json!({
                "label": mask_diagnostic_text(&m.label, structural, privacy),
                "role": m.role,
                "resource_id": m.resource_id,
                "bounds": m.bounds,
            })
        })
        .collect();
    json!({ "count": count, "candidates": candidates })
}

impl SelectorQuery {
    /// Parse either a DSL string (`'label~="Wi-Fi" role=toggle'`) or structured JSON object.
    pub fn parse_value(val: &Value) -> CoreResult<Self> {
        if let Some(s) = val.as_str() {
            return Self::parse_str(s);
        }
        let Some(obj) = val.as_object() else {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                "Selector must be a string or JSON object.",
            ));
        };
        let mut q = Self::default();
        let use_fuzzy = obj.get("fuzzy").and_then(Value::as_bool).unwrap_or(false);
        let text_kind = if use_fuzzy {
            MatchKind::Fuzzy
        } else {
            MatchKind::Contains
        };
        if let Some(s) = obj.get("label").and_then(Value::as_str) {
            q.label = Some(parse_text_matcher_kind(s, text_kind)?);
            q.label_loose = use_fuzzy;
        }
        if let Some(s) = obj.get("text").and_then(Value::as_str) {
            q.label = Some(parse_text_matcher_kind(s, text_kind)?);
            q.label_loose = use_fuzzy;
        }
        if let Some(s) = obj.get("role").and_then(Value::as_str) {
            q.role = Some(s.trim().to_ascii_lowercase());
        }
        if let Some(s) = obj
            .get("id")
            .or_else(|| obj.get("identifier"))
            .or_else(|| obj.get("resource_id"))
            .or_else(|| obj.get("resource-id"))
            .and_then(Value::as_str)
        {
            q.id = Some(parse_text_matcher(s, true)?);
        }
        if let Some(s) = obj.get("hint").and_then(Value::as_str) {
            q.hint = Some(parse_text_matcher_kind(s, text_kind)?);
        }
        if let Some(s) = obj.get("package").and_then(Value::as_str) {
            q.package = Some(parse_text_matcher(s, true)?);
        }
        if let Some(s) = obj.get("within").and_then(Value::as_str) {
            q.within = Some(s.trim().to_string());
        }
        if let Some(s) = obj.get("below").and_then(Value::as_str) {
            q.below = Some(s.trim().to_string());
        }
        if let Some(s) = obj.get("above").and_then(Value::as_str) {
            q.above = Some(s.trim().to_string());
        }
        if let Some(s) = obj.get("left_of").and_then(Value::as_str) {
            q.left_of = Some(s.trim().to_string());
        }
        if let Some(s) = obj.get("right_of").and_then(Value::as_str) {
            q.right_of = Some(s.trim().to_string());
        }
        if let Some(i) = obj.get("index").and_then(Value::as_u64) {
            q.index = Some(i as usize);
        }
        q.enabled = obj.get("enabled").and_then(Value::as_bool);
        q.focused = obj.get("focused").and_then(Value::as_bool);
        q.selected = obj.get("selected").and_then(Value::as_bool);
        q.checked = obj.get("checked").and_then(Value::as_bool);
        q.clickable = obj.get("clickable").and_then(Value::as_bool);
        q.scrollable = obj.get("scrollable").and_then(Value::as_bool);
        q.long_clickable = obj
            .get("long_clickable")
            .or_else(|| obj.get("long-clickable"))
            .and_then(Value::as_bool);
        if !q.has_condition() {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                "Selector must carry at least one condition (label, text, role, id, hint, package, a spatial anchor or a state predicate); a condition-less selector matches the whole screen.",
            ));
        }
        Ok(q)
    }

    pub fn parse_str(raw: &str) -> CoreResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                "Selector string cannot be empty.",
            ));
        }
        let tokens = tokenize_dsl(trimmed);
        let mut q = Self::default();
        let mut bare_parts = Vec::new();

        for tok in tokens {
            let (key, val_owned, kind) = match tok {
                DslToken::Attr { key, kind, value } => (key, value, kind),
                DslToken::Bare(b) => {
                    bare_parts.push(b);
                    continue;
                }
            };
            let val = val_owned.as_str();
            match key.as_str() {
                "label" | "text" => {
                    q.label = Some(parse_text_matcher_kind(val, kind)?);
                    q.label_loose = !matches!(kind, MatchKind::Exact);
                }
                "role" => q.role = Some(val.trim().to_ascii_lowercase()),
                "id" | "identifier" | "resource_id" | "resource-id" => {
                    q.id = Some(parse_text_matcher_kind(val, kind)?)
                }
                "hint" => q.hint = Some(parse_text_matcher_kind(val, kind)?),
                "package" | "pkg" => q.package = Some(parse_text_matcher_kind(val, kind)?),
                "within" => q.within = Some(val.trim().to_string()),
                "below" => q.below = Some(val.trim().to_string()),
                "above" => q.above = Some(val.trim().to_string()),
                "left_of" => q.left_of = Some(val.trim().to_string()),
                "right_of" => q.right_of = Some(val.trim().to_string()),
                "index" => {
                    q.index = Some(val.trim().parse::<usize>().map_err(|_| {
                        CoreError::coded("INVALID_SELECTOR", format!("Invalid index '{val}'"))
                    })?);
                }
                "enabled" => q.enabled = Some(parse_bool(val)?),
                "focused" => q.focused = Some(parse_bool(val)?),
                "selected" => q.selected = Some(parse_bool(val)?),
                "checked" => q.checked = Some(parse_bool(val)?),
                "clickable" => q.clickable = Some(parse_bool(val)?),
                "scrollable" => q.scrollable = Some(parse_bool(val)?),
                "long_clickable" | "long-clickable" => q.long_clickable = Some(parse_bool(val)?),
                other => {
                    return Err(CoreError::coded(
                        "INVALID_SELECTOR",
                        format!("Unknown selector attribute '{other}'"),
                    ));
                }
            }
        }

        if !bare_parts.is_empty() && q.label.is_none() {
            let joined = bare_parts.join(" ");
            q.label = Some(parse_text_matcher(&joined, true)?);
        }
        if !q.has_condition() {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                "Selector must carry at least one condition (label, text, role, id, hint, package, a spatial anchor or a state predicate); a condition-less selector matches the whole screen.",
            ));
        }
        Ok(q)
    }

    pub fn matches_node(&self, node: &AxNode, container: Option<&AxNode>) -> bool {
        if let Some(ref m) = self.label {
            let ok =
                m.matches(&node.label) || m.matches(&node.text) || m.matches(&node.content_desc);
            if !ok {
                return false;
            }
        }
        if let Some(ref r) = self.role {
            if !node.role.eq_ignore_ascii_case(r) {
                return false;
            }
        }
        if let Some(ref m) = self.id {
            if !m.matches_resource_id(&node.resource_id) {
                return false;
            }
        }
        if let Some(ref m) = self.hint {
            if !m.matches(&node.hint) {
                return false;
            }
        }
        if let Some(ref m) = self.package {
            if !m.matches(&node.package) {
                return false;
            }
        }
        if let Some(b) = self.enabled {
            if node.enabled != b {
                return false;
            }
        }
        if let Some(b) = self.focused {
            if node.focused != b {
                return false;
            }
        }
        if let Some(b) = self.selected {
            if node.selected != b {
                return false;
            }
        }
        if let Some(b) = self.checked {
            if node.checked != b {
                return false;
            }
        }
        if let Some(b) = self.clickable {
            if node.clickable != b {
                return false;
            }
        }
        if let Some(b) = self.scrollable {
            if node.scrollable != b {
                return false;
            }
        }
        if let Some(b) = self.long_clickable {
            if node.long_clickable != b {
                return false;
            }
        }
        if let Some(c) = container {
            if !c.bounds.contains(&node.bounds, 4) {
                return false;
            }
        }
        true
    }

    /// Match tier for `node`: `None` when it does not match, `Some(2)` when every text and id
    /// predicate matched exactly, `Some(1)` when at least one matched loosely. The tiers let a
    /// selector prefer `Send` over `Resend code` instead of taking whatever came first.
    fn match_tier(&self, node: &AxNode, container: Option<&AxNode>) -> Option<u8> {
        if !self.matches_node(node, container) {
            return None;
        }
        let mut tier = 2u8;
        if let Some(ref m) = self.label {
            tier = tier.min(m.text_tier(&[&node.label, &node.text, &node.content_desc])?);
        }
        if let Some(ref m) = self.id {
            tier = tier.min(m.id_tier(&node.resource_id)?);
        }
        if let Some(ref m) = self.hint {
            tier = tier.min(m.text_tier(&[&node.hint])?);
        }
        Some(tier)
    }

    fn resolve_anchor<'a>(anchor_spec: &str, nodes: &'a [AxNode]) -> Option<&'a AxNode> {
        let needle = normalize_selector_text(anchor_spec).to_lowercase();
        if needle.is_empty() {
            return None;
        }
        nodes
            .iter()
            .find(|n| {
                let lbl = normalize_selector_text(&n.label).to_lowercase();
                let txt = normalize_selector_text(&n.text).to_lowercase();
                let desc = normalize_selector_text(&n.content_desc).to_lowercase();
                let rid = n.resource_id.to_ascii_lowercase();
                let short_rid = rid
                    .rsplit_once(":id/")
                    .map(|(_, s)| s)
                    .unwrap_or(rid.as_str());
                lbl == needle
                    || txt == needle
                    || desc == needle
                    || rid == needle
                    || short_rid == needle
            })
            .or_else(|| {
                nodes.iter().find(|n| {
                    normalize_selector_text(&n.label)
                        .to_lowercase()
                        .contains(&needle)
                        || normalize_selector_text(&n.text)
                            .to_lowercase()
                            .contains(&needle)
                        || normalize_selector_text(&n.content_desc)
                            .to_lowercase()
                            .contains(&needle)
                        || n.resource_id.to_ascii_lowercase().contains(&needle)
                })
            })
    }

    /// Filter `nodes` matching this selector query (applying `within=`, spatial anchors
    /// `below=`/`above=`/`left_of=`/`right_of=`, and `index=`).
    pub fn find_matches<'a>(&self, nodes: &'a [AxNode]) -> Vec<&'a AxNode> {
        let container = match self.within.as_deref() {
            Some(w) => match Self::resolve_anchor(w, nodes) {
                Some(c) => Some(c),
                None => return Vec::new(),
            },
            None => None,
        };
        let below_anchor = match self.below.as_deref() {
            Some(w) => match Self::resolve_anchor(w, nodes) {
                Some(a) => Some(a),
                None => return Vec::new(),
            },
            None => None,
        };
        let above_anchor = match self.above.as_deref() {
            Some(w) => match Self::resolve_anchor(w, nodes) {
                Some(a) => Some(a),
                None => return Vec::new(),
            },
            None => None,
        };
        let left_anchor = match self.left_of.as_deref() {
            Some(w) => match Self::resolve_anchor(w, nodes) {
                Some(a) => Some(a),
                None => return Vec::new(),
            },
            None => None,
        };
        let right_anchor = match self.right_of.as_deref() {
            Some(w) => match Self::resolve_anchor(w, nodes) {
                Some(a) => Some(a),
                None => return Vec::new(),
            },
            None => None,
        };

        let mut tiers: Vec<(u8, &AxNode)> = nodes
            .iter()
            .filter_map(|n| self.match_tier(n, container).map(|t| (t, n)))
            .filter(|(_, n)| {
                let (nx, ny) = n.center();
                if let Some(a) = below_anchor {
                    let (_, ay) = a.center();
                    if std::ptr::eq(*n, a) || ny <= ay || n.bounds.y < a.bounds.y {
                        return false;
                    }
                }
                if let Some(a) = above_anchor {
                    let (_, ay) = a.center();
                    if std::ptr::eq(*n, a)
                        || ny >= ay
                        || n.bounds.y + n.bounds.height > a.bounds.y + a.bounds.height
                    {
                        return false;
                    }
                }
                if let Some(a) = left_anchor {
                    let (ax, _) = a.center();
                    if std::ptr::eq(*n, a)
                        || nx >= ax
                        || n.bounds.x + n.bounds.width > a.bounds.x + a.bounds.width
                    {
                        return false;
                    }
                }
                if let Some(a) = right_anchor {
                    let (ax, _) = a.center();
                    if std::ptr::eq(*n, a) || nx <= ax || n.bounds.x < a.bounds.x {
                        return false;
                    }
                }
                true
            })
            .collect();

        // Precision guard: once any candidate matched every text/id predicate exactly, drop the
        // loose substring/fuzzy candidates. `{"label": "Send"}` must not resolve to "Resend code".
        // It stays OFF only for an explicit loose label (`label~=Send index=1`), where `index=N`
        // addresses the selector's own loose candidate set. A structured id selector keeps the
        // exact tier even with `index=`: `{"id": "send", "index": 0}` must stay on `:id/send`
        // and never renumber `:id/resend_code` back into slot 0.
        let loose_index_set = self.index.is_some() && self.label_loose;
        if !loose_index_set && tiers.iter().any(|(t, _)| *t == 2) {
            tiers.retain(|(t, _)| *t == 2);
        }
        let mut matched: Vec<&AxNode> = tiers.into_iter().map(|(_, n)| n).collect();

        // When spatial anchors are active, order candidates closest-first to the primary anchor.
        if let Some(anchor) = below_anchor
            .or(above_anchor)
            .or(left_anchor)
            .or(right_anchor)
        {
            let (ax, ay) = anchor.center();
            matched.sort_by_key(|n| {
                let (nx, ny) = n.center();
                let dx = i64::from(nx - ax);
                let dy = i64::from(ny - ay);
                dx * dx + dy * dy
            });
        }

        if let Some(idx) = self.index {
            matched.into_iter().nth(idx).into_iter().collect()
        } else {
            matched
        }
    }

    /// Resolve exactly one match, failing closed when the selector is ambiguous. Action paths use
    /// this instead of `find_matches(..).first()`, which silently taps the first node in document
    /// order even when several nodes matched.
    pub fn find_unique<'a>(&self, nodes: &'a [AxNode], what: &str) -> CoreResult<&'a AxNode> {
        // Defense in depth for callers that build a `SelectorQuery` without going through
        // `parse_value`/`parse_str`: a condition-less query matches every node, so acting on its
        // "single" match means tapping whatever happened to be alone on screen.
        if !self.has_condition() {
            return Err(CoreError::coded(
                "INVALID_SELECTOR",
                format!("Selector for {what} carries no condition and would match the whole screen."),
            ));
        }
        let matches = self.find_matches(nodes);
        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(CoreError::with_details(
                "ELEMENT_NOT_FOUND",
                format!("No AX element matched {what}."),
                None,
                self.explain(nodes),
            )),
            n => Err(CoreError::with_details(
                "AMBIGUOUS_SELECTOR",
                format!(
                    "Selector matched {n} elements for {what}; refusing to guess which one to act on."
                ),
                Some(
                    "Narrow the selector with index=N, role=, id= or a more specific label."
                        .to_string(),
                ),
                ambiguity_candidate_details(
                    nodes,
                    &matches,
                    n,
                    crate::privacy::privacy_mode_env_enabled(),
                ),
            )),
        }
    }

    /// Produce near-miss diagnostics and visible-label context when a selector returns no matches.
    pub fn explain(&self, nodes: &[AxNode]) -> Value {
        let privacy = crate::privacy::privacy_mode_env_enabled();
        let mut near_misses: Vec<(usize, Value)> = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            let structural = crate::privacy::node_is_structurally_sensitive(nodes, i);
            let mut score = 0usize;
            let mut matched_preds: Vec<&'static str> = Vec::new();
            let mut failed_preds: Vec<String> = Vec::new();
            if let Some(ref m) = self.label {
                let ok = m.matches(&n.label) || m.matches(&n.text) || m.matches(&n.content_desc);
                if ok {
                    matched_preds.push("label");
                    score += 3;
                } else {
                    failed_preds.push(format!(
                        "label(actual={:?})",
                        mask_diagnostic_text(&n.label, structural, privacy)
                    ));
                }
            }
            if let Some(ref r) = self.role {
                if n.role.eq_ignore_ascii_case(r) {
                    matched_preds.push("role");
                    score += 2;
                } else {
                    failed_preds.push(format!("role(expected={r},actual={})", n.role));
                }
            }
            if let Some(ref m) = self.id {
                if m.matches_resource_id(&n.resource_id) {
                    matched_preds.push("id");
                    score += 3;
                } else {
                    failed_preds.push(format!("id(actual={:?})", n.resource_id));
                }
            }
            if let Some(ref m) = self.hint {
                if m.matches(&n.hint) {
                    matched_preds.push("hint");
                    score += 2;
                } else {
                    failed_preds.push(format!("hint(actual={:?})", n.hint));
                }
            }
            if let Some(ref m) = self.package {
                if m.matches(&n.package) {
                    matched_preds.push("package");
                    score += 2;
                } else {
                    failed_preds.push(format!("package(actual={:?})", n.package));
                }
            }
            if let Some(b) = self.enabled {
                if n.enabled == b {
                    matched_preds.push("enabled");
                    score += 1;
                } else {
                    failed_preds.push(format!("enabled(expected={b},actual={})", n.enabled));
                }
            }
            if let Some(b) = self.focused {
                if n.focused == b {
                    matched_preds.push("focused");
                    score += 1;
                } else {
                    failed_preds.push(format!("focused(expected={b},actual={})", n.focused));
                }
            }
            if let Some(b) = self.selected {
                if n.selected == b {
                    matched_preds.push("selected");
                    score += 1;
                } else {
                    failed_preds.push(format!("selected(expected={b},actual={})", n.selected));
                }
            }
            if let Some(b) = self.clickable {
                if n.clickable == b {
                    matched_preds.push("clickable");
                    score += 1;
                } else {
                    failed_preds.push(format!("clickable(expected={b},actual={})", n.clickable));
                }
            }
            if let Some(b) = self.checked {
                if n.checked == b {
                    matched_preds.push("checked");
                    score += 1;
                } else {
                    failed_preds.push(format!("checked(expected={b},actual={})", n.checked));
                }
            }
            if let Some(b) = self.scrollable {
                if n.scrollable == b {
                    matched_preds.push("scrollable");
                    score += 1;
                } else {
                    failed_preds.push(format!("scrollable(expected={b},actual={})", n.scrollable));
                }
            }
            if let Some(b) = self.long_clickable {
                if n.long_clickable == b {
                    matched_preds.push("long_clickable");
                    score += 1;
                } else {
                    failed_preds.push(format!(
                        "long_clickable(expected={b},actual={})",
                        n.long_clickable
                    ));
                }
            }
            if !matched_preds.is_empty() && !failed_preds.is_empty() {
                near_misses.push((
                    score,
                    json!({
                        "label": mask_diagnostic_text(&n.label, structural, privacy),
                        "role": n.role,
                        "resource_id": n.resource_id,
                        "matched": matched_preds,
                        "failed": failed_preds,
                    }),
                ));
            }
        }
        near_misses.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_misses: Vec<Value> = near_misses.into_iter().take(5).map(|(_, v)| v).collect();

        let mut visible_labels: Vec<String> = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            let structural = crate::privacy::node_is_structurally_sensitive(nodes, i);
            let lbl = mask_diagnostic_text(&normalize_selector_text(&n.label), structural, privacy);
            if !lbl.is_empty() && !visible_labels.contains(&lbl) {
                visible_labels.push(lbl);
                if visible_labels.len() >= 15 {
                    break;
                }
            }
        }

        let mut missing_anchors: Vec<&'static str> = Vec::new();
        if let Some(ref w) = self.within {
            if Self::resolve_anchor(w, nodes).is_none() {
                missing_anchors.push("within");
            }
        }
        if let Some(ref w) = self.below {
            if Self::resolve_anchor(w, nodes).is_none() {
                missing_anchors.push("below");
            }
        }
        if let Some(ref w) = self.above {
            if Self::resolve_anchor(w, nodes).is_none() {
                missing_anchors.push("above");
            }
        }
        if let Some(ref w) = self.left_of {
            if Self::resolve_anchor(w, nodes).is_none() {
                missing_anchors.push("left_of");
            }
        }
        if let Some(ref w) = self.right_of {
            if Self::resolve_anchor(w, nodes).is_none() {
                missing_anchors.push("right_of");
            }
        }

        json!({
            "total_nodes": nodes.len(),
            "missing_anchors": missing_anchors,
            "near_misses": top_misses,
            "visible_labels": visible_labels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_android_protocol::AxBounds;

    #[test]
    fn matches_label_role_checked_and_regex() {
        let n = AxNode {
            element_ref: Some("@e1".into()),
            index: 0,
            package: "com.android.settings".into(),
            class_name: "android.widget.Switch".into(),
            role: "toggle".into(),
            text: "Wi-Fi".into(),
            content_desc: "Wi-Fi toggle".into(),
            label: "Wi-Fi".into(),
            resource_id: "com.android.settings:id/wifi_switch".into(),
            hint: String::new(),
            bounds: AxBounds::new(800, 400, 140, 80),
            clickable: true,
            long_clickable: false,
            enabled: true,
            focused: false,
            selected: false,
            checked: true,
            scrollable: false,
            password: false,
            depth: 2,
            child_count: 0,
            ..Default::default()
        };
        let q = SelectorQuery::parse_str(r#"label~="wi-fi" role=toggle checked=true"#).unwrap();
        assert_eq!(q.find_matches(std::slice::from_ref(&n)).len(), 1);
        let q_re = SelectorQuery::parse_str(r#"id=/wifi_switch$/"#).unwrap();
        assert_eq!(q_re.find_matches(&[n]).len(), 1);
    }

    #[test]
    fn normalizes_unicode_spaces_short_ids_predicates_fuzzy_spatial_and_explain() {
        let header = AxNode {
            label: "Network\u{00A0}&\u{202F}internet".into(),
            text: "Network\u{00A0}&\u{202F}internet".into(),
            role: "text".into(),
            bounds: AxBounds::new(40, 100, 500, 60),
            ..Default::default()
        };
        let wifi = AxNode {
            label: "Wi-Fi\nConnected".into(),
            text: "Wi-Fi\nConnected".into(),
            role: "toggle".into(),
            resource_id: "com.android.settings:id/wifi_switch".into(),
            bounds: AxBounds::new(40, 220, 400, 80),
            scrollable: true,
            long_clickable: true,
            clickable: true,
            checked: true,
            ..Default::default()
        };
        let bt = AxNode {
            label: "Bluetooth".into(),
            text: "Bluetooth".into(),
            role: "button".into(),
            resource_id: "com.android.settings:id/bt_row".into(),
            bounds: AxBounds::new(500, 220, 400, 80),
            clickable: true,
            ..Default::default()
        };
        let nodes = vec![header, wifi, bt];

        // Unicode space & newline normalization
        let q_space = SelectorQuery::parse_str(r#"label="Network & internet""#).unwrap();
        assert_eq!(q_space.find_matches(&nodes).len(), 1);
        let q_nl = SelectorQuery::parse_str(r#"label="Wi-Fi Connected""#).unwrap();
        assert_eq!(q_nl.find_matches(&nodes).len(), 1);

        // Short resource-id exact match + scrollable/long_clickable predicates
        let q_short =
            SelectorQuery::parse_str("id=wifi_switch scrollable=true long_clickable=true").unwrap();
        assert_eq!(q_short.find_matches(&nodes).len(), 1);

        // Fuzzy match (`%=`)
        let q_fuzzy = SelectorQuery::parse_str("label%=Blutooth").unwrap();
        assert_eq!(q_fuzzy.find_matches(&nodes).len(), 1);

        // Spatial anchors (`below=`, `right_of=`)
        let q_below =
            SelectorQuery::parse_str(r#"role=toggle below="Network & internet""#).unwrap();
        assert_eq!(q_below.find_matches(&nodes).len(), 1);
        let q_right =
            SelectorQuery::parse_str(r#"role=button right_of="Wi-Fi Connected""#).unwrap();
        assert_eq!(q_right.find_matches(&nodes).len(), 1);
        assert_eq!(q_right.find_matches(&nodes)[0].label, "Bluetooth");

        // Explain near-miss + visible labels (top near-miss is wifi_switch by weighted id match)
        let q_miss = SelectorQuery::parse_str("id=wifi_switch checked=false").unwrap();
        assert!(q_miss.find_matches(&nodes).is_empty());
        let exp = q_miss.explain(&nodes);
        let misses = exp["near_misses"].as_array().unwrap();
        assert!(!misses.is_empty());
        assert_eq!(
            misses[0]["resource_id"],
            "com.android.settings:id/wifi_switch"
        );
        assert!(!exp["visible_labels"].as_array().unwrap().is_empty());
    }

    #[test]
    fn handles_operators_in_quoted_values_bare_urls_escaped_regex_slashes_and_full_explain() {
        let nodes = vec![
            AxNode {
                label: "100%=done".into(),
                text: "100%=done".into(),
                role: "text".into(),
                package: "com.example.app".into(),
                enabled: false,
                focused: false,
                selected: false,
                bounds: AxBounds::new(0, 0, 200, 50),
                ..Default::default()
            },
            AxNode {
                label: "a~=b".into(),
                text: "a~=b".into(),
                role: "text".into(),
                package: "com.example.app".into(),
                enabled: true,
                focused: true,
                selected: true,
                bounds: AxBounds::new(0, 60, 200, 50),
                ..Default::default()
            },
            AxNode {
                label: "https://example.com?a=1&b=2".into(),
                text: "https://example.com?a=1&b=2".into(),
                role: "text".into(),
                package: "com.example.browser".into(),
                bounds: AxBounds::new(0, 120, 400, 50),
                ..Default::default()
            },
            AxNode {
                label: "foo/bar baz".into(),
                text: "foo/bar baz".into(),
                role: "button".into(),
                package: "com.example.app".into(),
                bounds: AxBounds::new(0, 180, 200, 50),
                ..Default::default()
            },
        ];

        // Operators inside quoted values must not split mid-value
        let q1 = SelectorQuery::parse_str(r#"label="100%=done""#).unwrap();
        assert_eq!(q1.find_matches(&nodes).len(), 1);
        assert_eq!(q1.find_matches(&nodes)[0].label, "100%=done");

        let q2 = SelectorQuery::parse_str(r#"label="a~=b""#).unwrap();
        assert_eq!(q2.find_matches(&nodes).len(), 1);
        assert_eq!(q2.find_matches(&nodes)[0].label, "a~=b");

        // Bare URL with '=' must parse as bare label, not unknown attribute
        let q3 = SelectorQuery::parse_str("https://example.com?a=1&b=2").unwrap();
        assert_eq!(q3.find_matches(&nodes).len(), 1);

        // Escaped slash inside /regex/ must not terminate regex early
        let q4 = SelectorQuery::parse_str(r#"label=/foo\/bar baz/ role=button"#).unwrap();
        assert_eq!(q4.find_matches(&nodes).len(), 1);
        assert_eq!(q4.find_matches(&nodes)[0].label, "foo/bar baz");

        // explain() reports enabled, focused, selected, and package failures
        let q5 = SelectorQuery::parse_str(
            r#"label="100%=done" package=com.other.pkg enabled=true focused=true selected=true"#,
        )
        .unwrap();
        assert!(q5.find_matches(&nodes).is_empty());
        let exp = q5.explain(&nodes);
        let misses = exp["near_misses"].as_array().unwrap();
        assert!(!misses.is_empty());
        let failed: Vec<&str> = misses[0]["failed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(failed.iter().any(|s| s.starts_with("package(")));
        assert!(failed.iter().any(|s| s.starts_with("enabled(")));
        assert!(failed.iter().any(|s| s.starts_with("focused(")));
        assert!(failed.iter().any(|s| s.starts_with("selected(")));
    }

    #[test]
    fn selector_precision_prefers_exact_matches_and_fails_closed_on_ambiguity() {
        let resend = AxNode {
            label: "Resend code".into(),
            text: "Resend code".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/resend_code".into(),
            clickable: true,
            bounds: AxBounds::new(0, 0, 200, 60),
            ..Default::default()
        };
        let send = AxNode {
            label: "Send".into(),
            text: "Send".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/send".into(),
            clickable: true,
            bounds: AxBounds::new(0, 80, 200, 60),
            ..Default::default()
        };
        let nodes = vec![resend, send];

        // `{"id": "send"}` used to partial-match `resend_code` and act on it (document order).
        let q_id = SelectorQuery::parse_value(&json!({ "id": "send" })).unwrap();
        let m = q_id.find_matches(&nodes);
        assert_eq!(m.len(), 1, "id selector must not partial-match a sibling id");
        assert_eq!(m[0].resource_id, "com.example.app:id/send");

        // `{"label": "Send"}` used to contain-match "Resend code" first.
        let q_label = SelectorQuery::parse_value(&json!({ "label": "Send" })).unwrap();
        let m = q_label.find_matches(&nodes);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].label, "Send");

        // An empty selector matches nothing instead of the whole first screen node.
        let q_empty = SelectorQuery::parse_value(&json!({ "label": "" })).unwrap();
        assert!(q_empty.find_matches(&nodes).is_empty());
        assert_eq!(
            q_empty.find_unique(&nodes, "tap target").unwrap_err().code(),
            "ELEMENT_NOT_FOUND"
        );

        // Loose matching still works when nothing matches exactly.
        let q_loose = SelectorQuery::parse_value(&json!({ "label": "end co" })).unwrap();
        assert_eq!(q_loose.find_matches(&nodes).len(), 1);

        // Two equally exact candidates are ambiguous: fail closed instead of tapping the first.
        let twin = AxNode {
            label: "Delete".into(),
            text: "Delete".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/delete_a".into(),
            bounds: AxBounds::new(0, 160, 200, 60),
            ..Default::default()
        };
        let twin2 = AxNode {
            resource_id: "com.example.app:id/delete_b".into(),
            bounds: AxBounds::new(0, 240, 200, 60),
            ..twin.clone()
        };
        let twins = vec![twin, twin2];
        let q_twin = SelectorQuery::parse_value(&json!({ "label": "Delete" })).unwrap();
        assert_eq!(q_twin.find_matches(&twins).len(), 2);
        let err = q_twin.find_unique(&twins, "tap target").unwrap_err();
        assert_eq!(err.code(), "AMBIGUOUS_SELECTOR");
        assert!(q_twin.find_unique(&twins[..1], "tap target").is_ok());
    }

    #[test]
    fn rejects_condition_less_selectors_instead_of_tapping_the_only_node() {
        let only = AxNode {
            label: "Continue".into(),
            text: "Continue".into(),
            role: "button".into(),
            clickable: true,
            bounds: AxBounds::new(100, 100, 200, 80),
            ..Default::default()
        };
        let nodes = vec![only];

        for val in [json!({}), json!({ "index": 0 }), json!({ "fuzzy": true })] {
            let err = SelectorQuery::parse_value(&val).unwrap_err();
            assert_eq!(err.code(), "INVALID_SELECTOR", "selector {val} must be rejected");
        }
        assert_eq!(
            SelectorQuery::parse_str("\"\"").unwrap_err().code(),
            "INVALID_SELECTOR"
        );
        assert_eq!(
            SelectorQuery::parse_str("   ").unwrap_err().code(),
            "INVALID_SELECTOR"
        );

        // A query built without the parser still fails closed at resolution time.
        let err = SelectorQuery::default()
            .find_unique(&nodes, "tap target")
            .unwrap_err();
        assert_eq!(err.code(), "INVALID_SELECTOR");

        // `{"label": ""}` stays a legal selector that matches nothing.
        let q_empty = SelectorQuery::parse_value(&json!({ "label": "" })).unwrap();
        assert!(q_empty.find_matches(&nodes).is_empty());
        assert_eq!(
            q_empty.find_unique(&nodes, "tap target").unwrap_err().code(),
            "ELEMENT_NOT_FOUND"
        );
    }

    #[test]
    fn explicit_index_keeps_the_contains_candidate_set() {
        let send = AxNode {
            label: "Send".into(),
            text: "Send".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/send".into(),
            clickable: true,
            bounds: AxBounds::new(100, 100, 200, 80),
            ..Default::default()
        };
        let send_msg = AxNode {
            label: "Send message".into(),
            text: "Send message".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/send_msg".into(),
            clickable: true,
            bounds: AxBounds::new(100, 300, 200, 80),
            ..Default::default()
        };
        let nodes = vec![send, send_msg];

        // `index=N` addresses the selector's own candidate set: the second contains-match must
        // stay selectable even though the first one matched exactly.
        let q1 = SelectorQuery::parse_str("label~=Send index=1").unwrap();
        let m = q1.find_matches(&nodes);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].label, "Send message");
        let q0 = SelectorQuery::parse_str("label~=Send index=0").unwrap();
        assert_eq!(q0.find_matches(&nodes)[0].label, "Send");

        // Without an index the exact tier still wins.
        let q = SelectorQuery::parse_str("label~=Send").unwrap();
        assert_eq!(q.find_matches(&nodes).len(), 1);
        assert_eq!(q.find_matches(&nodes)[0].label, "Send");
    }

    #[test]
    fn ambiguity_candidates_are_masked_in_privacy_mode() {
        let a = AxNode {
            label: "Owner alice@example.com".into(),
            text: "Owner alice@example.com".into(),
            role: "button".into(),
            bounds: AxBounds::new(0, 0, 400, 80),
            ..Default::default()
        };
        let b = AxNode {
            label: "Owner bob@example.com".into(),
            text: "Owner bob@example.com".into(),
            role: "button".into(),
            bounds: AxBounds::new(0, 120, 400, 80),
            ..Default::default()
        };
        let nodes = vec![a, b];
        let q = SelectorQuery::parse_value(&json!({ "label": "Owner" })).unwrap();
        let matches = q.find_matches(&nodes);
        assert_eq!(matches.len(), 2);
        assert_eq!(
            q.find_unique(&nodes, "tap target").unwrap_err().code(),
            "AMBIGUOUS_SELECTOR"
        );

        // The error still reports two candidates, but the raw screen text is gone.
        let masked = ambiguity_candidate_details(&nodes, &matches, 2, true);
        assert_eq!(masked["count"], 2);
        let text = masked.to_string();
        assert!(!text.contains("alice@example.com"), "leaked: {text}");
        assert!(!text.contains("bob@example.com"), "leaked: {text}");

        // Outside privacy mode the labels stay readable for debugging.
        let plain = ambiguity_candidate_details(&nodes, &matches, 2, false).to_string();
        assert!(plain.contains("alice@example.com"));
    }

    #[test]
    fn ambiguity_candidates_mask_structural_credential_values() {
        // A plain EditText holding a value that looks like no PII at all: only its structure
        // (id/hint/class name a password field) says it must never leave the device.
        let pw_a = AxNode {
            label: "hunter2-trial".into(),
            text: "hunter2-trial".into(),
            role: "input".into(),
            class_name: "android.widget.EditText".into(),
            resource_id: "com.example.app:id/password_entry".into(),
            bounds: AxBounds::new(0, 0, 600, 90),
            ..Default::default()
        };
        let pw_b = AxNode {
            label: "hunter3-trial".into(),
            text: "hunter3-trial".into(),
            role: "input".into(),
            class_name: "android.widget.EditText".into(),
            resource_id: "com.example.app:id/password_confirm".into(),
            bounds: AxBounds::new(0, 120, 600, 90),
            ..Default::default()
        };
        let nodes = vec![pw_a, pw_b];
        assert!(crate::privacy::node_is_structurally_sensitive(&nodes, 0));
        assert!(crate::privacy::node_is_structurally_sensitive(&nodes, 1));

        let q = SelectorQuery::parse_value(&json!({ "role": "input" })).unwrap();
        let matches = q.find_matches(&nodes);
        assert_eq!(matches.len(), 2);
        assert_eq!(
            q.find_unique(&nodes, "tap target").unwrap_err().code(),
            "AMBIGUOUS_SELECTOR"
        );

        let masked = ambiguity_candidate_details(&nodes, &matches, 2, true).to_string();
        assert!(!masked.contains("hunter2-trial"), "leaked: {masked}");
        assert!(!masked.contains("hunter3-trial"), "leaked: {masked}");
        assert!(masked.contains("CREDENTIAL"), "expected a credential mask: {masked}");
    }

    #[test]
    fn structured_id_index_keeps_the_exact_match() {
        let resend = AxNode {
            label: "Resend code".into(),
            text: "Resend code".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/resend_code".into(),
            clickable: true,
            bounds: AxBounds::new(100, 300, 400, 80),
            ..Default::default()
        };
        let send = AxNode {
            label: "Send".into(),
            text: "Send".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/send".into(),
            clickable: true,
            bounds: AxBounds::new(100, 700, 400, 80),
            ..Default::default()
        };
        let nodes = vec![resend, send];

        // `index=0` must not renumber the partial match into slot 0: the exact id wins first.
        let q = SelectorQuery::parse_value(&json!({ "id": "send", "index": 0 })).unwrap();
        let m = q.find_matches(&nodes);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].resource_id, "com.example.app:id/send");
        assert_eq!(m[0].center(), (300, 740));
    }

    #[test]
    fn loose_label_index_still_addresses_the_contains_set() {
        let resend = AxNode {
            label: "Resend code".into(),
            text: "Resend code".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/resend_code".into(),
            clickable: true,
            bounds: AxBounds::new(100, 300, 400, 80),
            ..Default::default()
        };
        let send = AxNode {
            label: "Send".into(),
            text: "Send".into(),
            role: "button".into(),
            resource_id: "com.example.app:id/send".into(),
            clickable: true,
            bounds: AxBounds::new(100, 700, 400, 80),
            ..Default::default()
        };
        let nodes = vec![resend, send];
        let q = SelectorQuery::parse_str("label~=send index=0").unwrap();
        let m = q.find_matches(&nodes);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].resource_id, "com.example.app:id/resend_code");
    }
}
