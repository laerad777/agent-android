//! Zero-dependency UIAutomator XML and AgentHelper JSON Accessibility tree parsers.
//!
//! Enforces defense-in-depth password redaction (`password="true"` -> empty text) and
//! maps idle-state errors to `AX_IDLE_TIMEOUT`.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::error::{ProtocolError, ProtocolResult};
use crate::types::{AxBounds, AxNode, HelperAxDump, normalize_role_with_hints};

fn bounds_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]$")
            .ok()
    })
    .as_ref()
}

/// Parse UIAutomator bounds `"[x1,y1][x2,y2]"` into `AxBounds`.
pub fn parse_bounds(raw: &str) -> ProtocolResult<AxBounds> {
    let caps = bounds_re()
        .and_then(|re| re.captures(raw.trim()))
        .ok_or_else(|| {
        ProtocolError::coded(
            "AX_ERROR",
            format!("Invalid UIAutomator bounds string: {raw:?}"),
        )
    })?;
    let x1: i32 = caps[1].parse().unwrap_or(0);
    let y1: i32 = caps[2].parse().unwrap_or(0);
    let x2: i32 = caps[3].parse().unwrap_or(0);
    let y2: i32 = caps[4].parse().unwrap_or(0);
    Ok(AxBounds::new(
        x1,
        y1,
        x2.saturating_sub(x1).max(0),
        y2.saturating_sub(y1).max(0),
    ))
}

/// Longest entity body accepted by [`unescape_xml`] (`#x0010FFFF` is 10 bytes).
const MAX_XML_ENTITY_BYTES: usize = 10;

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            // A stray `&` must not swallow text up to some later entity's `;`.
            let end = bytes.len().min(i + 2 + MAX_XML_ENTITY_BYTES);
            let semi = bytes[i + 1..end]
                .iter()
                .position(|b| matches!(b, b';' | b'&'))
                .filter(|&at| bytes[i + 1 + at] == b';')
                .map(|at| at + 1);
            if let Some(semi) = semi {
                let ent = &s[i + 1..i + semi];
                match ent {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        if let Some(ch) = u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                        {
                            out.push(ch);
                        }
                    }
                    _ if ent.starts_with('#') => {
                        if let Some(ch) = ent[1..].parse::<u32>().ok().and_then(char::from_u32) {
                            out.push(ch);
                        }
                    }
                    _ => {
                        out.push('&');
                        out.push_str(ent);
                        out.push(';');
                    }
                }
                i += semi + 1;
                continue;
            }
        }
        let Some(ch) = s[i..].chars().next() else { break };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_xml_attributes(tag_body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = tag_body.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    // Skip tag name
    while i < len && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] == b'/' || bytes[i] == b'>' {
            break;
        }
        let key_start = i;
        while i < len && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &tag_body[key_start..i];
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < len && bytes[i] != quote {
            i += 1;
        }
        let raw_val = &tag_body[val_start..i];
        if i < len {
            i += 1;
        }
        map.insert(key.to_string(), unescape_xml(raw_val));
    }
    map
}

fn attr_bool(attrs: &HashMap<String, String>, key: &str, default: bool) -> bool {
    attrs
        .get(key)
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(default)
}

fn attr_bool_any(attrs: &HashMap<String, String>, keys: &[&str], default: bool) -> bool {
    keys.iter()
        .find_map(|k| attrs.get(*k).map(|v| v.eq_ignore_ascii_case("true")))
        .unwrap_or(default)
}

fn attr_bool_opt(attrs: &HashMap<String, String>, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|k| attrs.get(*k)).and_then(|v| {
        match v.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    })
}

fn attr_str_opt(attrs: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| attrs.get(*k))
        .map(|v| normalize_ax_text(v))
        .filter(|v| !v.trim().is_empty())
}

/// Role for a parsed node: class-based, refined by `role_desc` / `web_role`, and a heading
/// flag promotes a bare container/unknown class to `"header"`.
fn resolve_role(class_name: &str, role_desc: &str, web_role: &str, heading: bool) -> String {
    let role = normalize_role_with_hints(class_name, role_desc, web_role);
    if heading && matches!(role.as_str(), "container" | "unknown" | "text") {
        "header".into()
    } else {
        role
    }
}

fn attr_i32(attrs: &HashMap<String, String>, key: &str) -> Option<i32> {
    attrs.get(key).and_then(|v| v.trim().parse::<i32>().ok())
}

/// Known soft-keyboard (IME) package prefixes. A package matches when it equals a prefix or
/// continues it with `.` or `_` (e.g. `com.baidu.input_huawei`).
pub const KNOWN_IME_PACKAGE_PREFIXES: &[&str] = &[
    "com.google.android.inputmethod",
    "com.samsung.android.honeyboard",
    "com.sec.android.inputmethod",
    "com.touchtype.swiftkey",
    "com.baidu.input",
    "com.sohu.inputmethod",
    "com.iflytek.inputmethod",
    "jp.co.omronsoft",
    "com.android.inputmethod",
    "com.navercorp.android.smartboard",
];

/// Return `true` when `package` belongs to a known soft-keyboard (IME) app.
pub fn is_ime_package(package: &str) -> bool {
    let pkg = package.trim();
    if pkg.is_empty() {
        return false;
    }
    KNOWN_IME_PACKAGE_PREFIXES.iter().any(|prefix| {
        pkg.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.') || rest.starts_with('_'))
    })
}

const NARROW_SPACES: [char; 3] = ['\u{00A0}', '\u{202F}', '\u{2009}'];

/// Replace no-break / narrow no-break / thin spaces with an ASCII space so label matching is
/// stable across locales (French/Korean apps frequently emit `U+00A0` and `U+202F`).
pub fn normalize_ax_text(raw: &str) -> String {
    if !raw.contains(NARROW_SPACES) {
        return raw.to_string();
    }
    raw.chars()
        .map(|c| if NARROW_SPACES.contains(&c) { ' ' } else { c })
        .collect()
}

/// Filtering switches shared by the UIAutomator XML and Helper JSON parsers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AxParseOptions {
    /// Keep only visible interactive / tappable nodes.
    pub interactive_only: bool,
    /// Keep unlabeled, non-interactive and zero-area nodes too.
    pub include_empty: bool,
    /// Keep soft-keyboard (IME) nodes instead of folding them into `ime_bounds`.
    pub include_ime: bool,
}

impl AxParseOptions {
    pub fn new(interactive_only: bool, include_empty: bool) -> Self {
        Self {
            interactive_only,
            include_empty,
            include_ime: false,
        }
    }
}

fn derive_label(text: &str, content_desc: &str, hint: &str, password: bool) -> String {
    let candidates: [&str; 3] = if password {
        ["", content_desc, hint]
    } else {
        [text, content_desc, hint]
    };
    candidates
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

/// Parse raw `uiautomator dump` XML into normalized `AxNode`s.
pub fn parse_uiautomator_xml(
    raw_xml: &str,
    interactive_only: bool,
    include_empty: bool,
) -> ProtocolResult<Vec<AxNode>> {
    parse_uiautomator_dump(raw_xml, interactive_only, include_empty).map(|d| d.nodes)
}

/// Parse raw `uiautomator dump` XML into nodes + IME bounds (IME nodes excluded).
pub fn parse_uiautomator_dump(
    raw_xml: &str,
    interactive_only: bool,
    include_empty: bool,
) -> ProtocolResult<HelperAxDump> {
    parse_uiautomator_dump_with_options(
        raw_xml,
        AxParseOptions::new(interactive_only, include_empty),
    )
}

/// Parse raw `uiautomator dump` XML with explicit [`AxParseOptions`].
pub fn parse_uiautomator_dump_with_options(
    raw_xml: &str,
    opts: AxParseOptions,
) -> ProtocolResult<HelperAxDump> {
    let lowered = raw_xml.to_ascii_lowercase();
    if lowered.contains("could not get idle state") {
        return Err(ProtocolError::with_hint(
            "AX_IDLE_TIMEOUT",
            "UIAutomator timed out waiting for idle state (active animations/video).",
            "Use `agent-android-helper.dex` (zero-idle) or `observe --elements ocr`.",
        ));
    }
    if lowered.contains("null root node") {
        return Err(ProtocolError::coded(
            "AX_NULL_ROOT",
            "UIAutomator returned a null root node.",
        ));
    }
    let Some(start) = raw_xml.find("<hierarchy") else {
        return Err(ProtocolError::coded(
            "AX_ERROR",
            "UIAutomator output missing <hierarchy> root.",
        ));
    };
    let xml = &raw_xml[start..];

    // Walk `<node ...>` and `</node>` tags tracking depth and child counts
    let mut raw_nodes: Vec<AxNode> = Vec::new();
    let mut visible_flags: Vec<bool> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let Some(rel_lt) = xml[i..].find('<') else {
            break;
        };
        i += rel_lt;
        // Quotes and tags inside a comment are plain text.
        if let Some(comment) = xml[i..].strip_prefix("<!--") {
            let Some(end) = comment.find("-->") else {
                return Err(ProtocolError::coded(
                    "AX_ERROR",
                    "Malformed UIAutomator XML: unclosed comment.",
                ));
            };
            i += "<!--".len() + end + "-->".len();
            continue;
        }
        // Find matching `>` outside quotes
        let mut j = i + 1;
        let mut in_quote: Option<u8> = None;
        while j < len {
            let b = bytes[j];
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= len {
            return Err(ProtocolError::coded(
                "AX_ERROR",
                "Malformed UIAutomator XML: unclosed tag.",
            ));
        }

        let inner = xml[i + 1..j].trim();
        i = j + 1;

        if let Some(stripped) = inner.strip_prefix('/') {
            if stripped.trim() == "node" {
                stack.pop();
            }
            continue;
        }
        if inner.starts_with('?') || inner.starts_with('!') {
            continue;
        }
        let self_closing = inner.ends_with('/');
        let tag_name = inner
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if tag_name != "node" {
            continue;
        }

        let attrs = parse_xml_attributes(inner);
        let bounds = attrs
            .get("bounds")
            .and_then(|b| parse_bounds(b).ok())
            .unwrap_or(AxBounds::new(0, 0, 0, 0));
        let visible = bounds.area() > 0;
        let password = attr_bool(&attrs, "password", false);
        let get_text =
            |key: &str| normalize_ax_text(attrs.get(key).map(String::as_str).unwrap_or(""));
        let content_desc = get_text("content-desc");
        let hint = get_text("hint");
        let resource_id = attrs.get("resource-id").cloned().unwrap_or_default();
        let class_name = attrs.get("class").cloned().unwrap_or_default();
        let role_desc = attr_str_opt(&attrs, &["role-description", "role-desc", "role_desc"])
            .unwrap_or_default();
        let web_role =
            attr_str_opt(&attrs, &["web-role", "chrome-role", "web_role"]).unwrap_or_default();
        let heading = attr_bool_any(&attrs, &["heading", "is-heading"], false);
        let role = resolve_role(&class_name, &role_desc, &web_role, heading);
        let text = if password {
            String::new()
        } else {
            get_text("text")
        };
        let label = derive_label(&text, &content_desc, &hint, password);

        let depth = stack.len();
        if let Some(&parent_idx) = stack.last() {
            raw_nodes[parent_idx].child_count += 1;
        }

        let node = AxNode {
            index: attr_i32(&attrs, "index").unwrap_or(0),
            package: attrs.get("package").cloned().unwrap_or_default(),
            class_name,
            role,
            text,
            content_desc,
            label,
            resource_id,
            hint,
            bounds,
            clickable: attr_bool(&attrs, "clickable", false),
            long_clickable: attr_bool(&attrs, "long-clickable", false),
            enabled: attr_bool(&attrs, "enabled", true),
            focused: attr_bool(&attrs, "focused", false),
            selected: attr_bool(&attrs, "selected", false),
            checked: attr_bool(&attrs, "checked", false),
            scrollable: attr_bool(&attrs, "scrollable", false),
            password,
            depth,
            checkable: attr_bool(&attrs, "checkable", false),
            state_desc: get_text("state-description"),
            drawing_order: attr_i32(&attrs, "drawing-order"),
            display_id: attr_i32(&attrs, "display-id"),
            window_id: attr_i32(&attrs, "window-id"),
            window_bounds: attrs.get("window-bounds").and_then(|b| parse_bounds(b).ok()),
            role_desc,
            web_role,
            heading,
            test_tag: attr_str_opt(&attrs, &["test-tag", "testtag", "test_tag", "testTag"]),
            focusable: attr_bool_any(&attrs, &["focusable"], false),
            screen_reader_focusable: attr_bool_any(
                &attrs,
                &[
                    "screen-reader-focusable",
                    "screen_reader_focusable",
                    "screenReaderFocusable",
                ],
                false,
            ),
            important_for_a11y: attr_bool_opt(
                &attrs,
                &[
                    "important-for-accessibility",
                    "important",
                    "important_for_a11y",
                    "importantForAccessibility",
                ],
            ),
            tooltip_text: attr_str_opt(&attrs, &["tooltip-text", "tooltip_text", "tooltipText"]),
            pane_title: attr_str_opt(&attrs, &["pane-title", "pane_title", "paneTitle"]),
            unique_id: attr_str_opt(&attrs, &["unique-id", "unique_id", "uniqueId"]),
            action_click: attr_bool_any(
                &attrs,
                &["action-click", "action_click", "actionClick"],
                false,
            ),
            ..AxNode::default()
        };
        let my_idx = raw_nodes.len();
        raw_nodes.push(node);
        visible_flags.push(visible);
        if !self_closing {
            stack.push(my_idx);
        }
    }

    let editable = vec![false; raw_nodes.len()];
    Ok(finalize_dump(
        raw_nodes,
        &visible_flags,
        &editable,
        opts,
        None,
        false,
    ))
}

type JsonMap = serde_json::Map<String, Value>;

fn json_str(obj: &JsonMap, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(normalize_ax_text)
        .unwrap_or_default()
}

fn json_bool(obj: &JsonMap, keys: &[&str], default: bool) -> bool {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn json_opt_str(obj: &JsonMap, keys: &[&str]) -> Option<String> {
    Some(json_str(obj, keys)).filter(|s| !s.trim().is_empty())
}

fn json_opt_bool(obj: &JsonMap, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
}

fn json_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn json_i32(obj: &JsonMap, keys: &[&str]) -> Option<i32> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(json_i64))
        .and_then(|v| i32::try_from(v).ok())
}

fn json_f64(obj: &JsonMap, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|k| {
            let v = obj.get(*k)?;
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        })
        .filter(|f| f.is_finite())
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Accept `{x,y,width,height}`, `{left,top,right,bottom}` or a `"[x1,y1][x2,y2]"` string.
fn json_bounds(value: &Value) -> Option<AxBounds> {
    if let Some(s) = value.as_str() {
        return parse_bounds(s).ok();
    }
    let obj = value.as_object()?;
    let get = |k: &str| obj.get(k).and_then(json_i64);
    if let (Some(l), Some(t), Some(r), Some(b)) =
        (get("left"), get("top"), get("right"), get("bottom"))
    {
        return Some(AxBounds::new(
            clamp_i32(l),
            clamp_i32(t),
            clamp_i32(r.saturating_sub(l)),
            clamp_i32(b.saturating_sub(t)),
        ));
    }
    if ["x", "y", "width", "height"]
        .iter()
        .all(|k| !obj.contains_key(*k))
    {
        return None;
    }
    Some(AxBounds::new(
        clamp_i32(get("x").unwrap_or(0)),
        clamp_i32(get("y").unwrap_or(0)),
        clamp_i32(get("width").unwrap_or(0)),
        clamp_i32(get("height").unwrap_or(0)),
    ))
}

fn json_custom_actions(value: Option<&Value>) -> Vec<String> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| {
                    let obj = item.as_object()?;
                    ["label", "name", "title"]
                        .iter()
                        .find_map(|k| obj.get(*k).and_then(Value::as_str))
                })
                .map(|s| normalize_ax_text(s).trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn json_index_path(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(json_i64)
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("."),
        _ => String::new(),
    }
}

/// Parse JSON returned by `AgentHelper.dex` `dump` into normalized `AxNode`s.
pub fn parse_helper_ax_json(
    payload: &Value,
    interactive_only: bool,
    include_empty: bool,
) -> ProtocolResult<Vec<AxNode>> {
    parse_helper_ax_dump(payload, interactive_only, include_empty).map(|d| d.nodes)
}

/// Parse an `AgentHelper.dex` `dump` payload into nodes, IME bounds and the truncation flag.
///
/// IME (soft keyboard) nodes are excluded; their union bounds become `ime_bounds` unless the
/// helper already reported `ime_bounds`.
pub fn parse_helper_ax_dump(
    payload: &Value,
    interactive_only: bool,
    include_empty: bool,
) -> ProtocolResult<HelperAxDump> {
    parse_helper_ax_dump_with_options(
        payload,
        AxParseOptions::new(interactive_only, include_empty),
    )
}

/// Parse an `AgentHelper.dex` `dump` payload with explicit [`AxParseOptions`].
pub fn parse_helper_ax_dump_with_options(
    payload: &Value,
    opts: AxParseOptions,
) -> ProtocolResult<HelperAxDump> {
    if !payload.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        let code = payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("AX_ERROR");
        let msg = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Helper AX dump failed");
        return Err(ProtocolError::coded(code, msg));
    }

    let raw_items = payload
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ProtocolError::coded("AX_ERROR", "Helper AX payload missing 'nodes' list.")
        })?;

    let mut nodes = Vec::with_capacity(raw_items.len());
    let mut visible_flags = Vec::with_capacity(raw_items.len());
    let mut editable_flags = Vec::with_capacity(raw_items.len());

    for item in raw_items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let bounds = obj.get("bounds").and_then(json_bounds).unwrap_or_default();
        let visible = json_bool(obj, &["visible"], true) && bounds.area() > 0;
        let class_name = json_str(obj, &["class_name"]);
        let role_desc = json_str(obj, &["role_desc", "role_description", "roleDescription"]);
        let web_role = json_str(obj, &["web_role", "chromeRole", "chrome_role"]);
        let heading = json_bool(obj, &["heading", "is_heading", "isHeading"], false);
        let role = resolve_role(&class_name, &role_desc, &web_role, heading);
        let content_desc = json_str(obj, &["content_desc"]);
        let hint = json_str(obj, &["hint"]);
        let password = json_bool(obj, &["password"], false);
        let text = if password {
            String::new()
        } else {
            json_str(obj, &["text"])
        };
        let label = derive_label(&text, &content_desc, &hint, password);
        let range = ["range_info", "range"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_object));
        let range_value = |flat: &str, nested: &str| {
            json_f64(obj, &[flat]).or_else(|| range.and_then(|r| json_f64(r, &[nested])))
        };

        let node = AxNode {
            index: json_i32(obj, &["index"]).unwrap_or(0),
            package: json_str(obj, &["package"]),
            class_name,
            role,
            text,
            content_desc,
            label,
            resource_id: json_str(obj, &["resource_id"]),
            hint,
            bounds,
            clickable: json_bool(obj, &["clickable"], false),
            long_clickable: json_bool(obj, &["long_clickable"], false),
            enabled: json_bool(obj, &["enabled"], true),
            focused: json_bool(obj, &["focused"], false),
            selected: json_bool(obj, &["selected"], false),
            checked: json_bool(obj, &["checked"], false),
            scrollable: json_bool(obj, &["scrollable"], false),
            password,
            depth: obj.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize,
            child_count: obj.get("child_count").and_then(Value::as_u64).unwrap_or(0) as usize,
            checkable: json_bool(obj, &["checkable"], false),
            state_desc: json_str(
                obj,
                &["state_desc", "state_description", "stateDescription"],
            ),
            role_desc,
            drawing_order: json_i32(obj, &["drawing_order", "drawingOrder"]),
            display_id: json_i32(obj, &["display_id", "displayId"]),
            window_id: json_i32(obj, &["window_id", "windowId"]),
            window_layer: json_i32(obj, &["window_layer", "windowLayer"]),
            window_bounds: ["window_bounds", "windowBounds"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(json_bounds)),
            can_scroll_forward: json_bool(obj, &["can_scroll_forward", "canScrollForward"], false),
            can_scroll_backward: json_bool(
                obj,
                &["can_scroll_backward", "canScrollBackward"],
                false,
            ),
            error: json_str(obj, &["error"]),
            range_min: range_value("range_min", "min"),
            range_max: range_value("range_max", "max"),
            range_current: range_value("range_current", "current"),
            labeled_by: json_str(obj, &["labeled_by", "labeledBy"]),
            web_role,
            target_url: json_str(obj, &["target_url", "targetUrl"]),
            custom_actions: json_custom_actions(
                obj.get("custom_actions")
                    .or_else(|| obj.get("customActions")),
            ),
            index_path: json_index_path(obj.get("index_path").or_else(|| obj.get("indexPath"))),
            is_ime: json_bool(obj, &["is_ime", "isIme"], false),
            test_tag: json_opt_str(obj, &["test_tag", "testTag", "testtag"]),
            focusable: json_bool(obj, &["focusable"], false),
            heading,
            screen_reader_focusable: json_bool(
                obj,
                &["screen_reader_focusable", "screenReaderFocusable"],
                false,
            ),
            important_for_a11y: json_opt_bool(
                obj,
                &[
                    "important_for_a11y",
                    "important_for_accessibility",
                    "importantForAccessibility",
                    "importantForA11y",
                ],
            ),
            tooltip_text: json_opt_str(obj, &["tooltip_text", "tooltipText"]),
            pane_title: json_opt_str(obj, &["pane_title", "paneTitle"]),
            unique_id: json_opt_str(obj, &["unique_id", "uniqueId"]),
            action_click: json_bool(obj, &["action_click", "actionClick"], false),
            ..AxNode::default()
        };
        nodes.push(node);
        visible_flags.push(visible);
        editable_flags.push(json_bool(obj, &["editable"], false));
    }

    let provided_ime = payload
        .get("ime_bounds")
        .and_then(json_bounds)
        .filter(|b| b.area() > 0);
    let truncated = payload
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(finalize_dump(
        nodes,
        &visible_flags,
        &editable_flags,
        opts,
        provided_ime,
        truncated,
    ))
}

fn union_ime_bounds(nodes: &[AxNode], visible: &[bool]) -> Option<AxBounds> {
    nodes
        .iter()
        .zip(visible)
        .filter(|(n, vis)| n.is_ime && **vis)
        .map(|(n, _)| n.bounds)
        .reduce(|acc, b| acc.union(&b))
}

fn short_class(class_name: &str) -> &str {
    let short = class_name.trim().rsplit('.').next().unwrap_or("");
    short.rsplit('$').next().unwrap_or(short)
}

fn is_compose_fake_child_class(class_name: &str) -> bool {
    matches!(
        short_class(class_name),
        "Button" | "CheckBox" | "RadioButton" | "Switch"
    )
}

/// Find Compose fake-node pairs in a pre-order (depth-annotated) node list as
/// `(parent_idx, child_idx)`: a clickable plain `android.view.View` whose only direct child is a
/// childless, non-clickable `Button`/`CheckBox`/`RadioButton`/`Switch` lying inside the
/// parent's bounds.
fn compose_fold_pairs(nodes: &[AxNode]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    let mut idx = 0;
    while idx < nodes.len() {
        let parent = &nodes[idx];
        let child_idx = idx + 1;
        let foldable = child_idx < nodes.len()
            && short_class(&parent.class_name) == "View"
            && (parent.clickable || parent.action_click)
            && parent.depth.checked_add(1) == Some(nodes[child_idx].depth)
            && is_compose_fake_child_class(&nodes[child_idx].class_name)
            && !nodes[child_idx].is_click_target()
            && subtree_end(nodes, idx) == child_idx + 1
            && contains_bounds(&parent.bounds, &nodes[child_idx].bounds);
        if foldable {
            pairs.push((idx, child_idx));
            idx = child_idx + 1;
        } else {
            idx += 1;
        }
    }
    pairs
}

fn contains_bounds(outer: &AxBounds, inner: &AxBounds) -> bool {
    outer.x <= inner.x && outer.y <= inner.y && outer.x2() >= inner.x2() && outer.y2() >= inner.y2()
}

fn first_non_empty(a: String, b: &str) -> String {
    if a.trim().is_empty() {
        b.to_string()
    } else {
        a
    }
}

/// Merge a Compose fake child into its clickable parent: the child supplies class / role /
/// text / state, the parent supplies click bounds, ids, depth and tree position.
fn merge_compose_pair(mut parent: AxNode, child: AxNode) -> AxNode {
    parent.class_name = child.class_name;
    parent.role = child.role;
    parent.text = first_non_empty(child.text, &parent.text);
    parent.content_desc = first_non_empty(child.content_desc, &parent.content_desc);
    parent.label = first_non_empty(child.label, &parent.label);
    parent.hint = first_non_empty(child.hint, &parent.hint);
    parent.state_desc = first_non_empty(child.state_desc, &parent.state_desc);
    parent.role_desc = first_non_empty(child.role_desc, &parent.role_desc);
    parent.web_role = first_non_empty(child.web_role, &parent.web_role);
    parent.labeled_by = first_non_empty(child.labeled_by, &parent.labeled_by);
    parent.error = first_non_empty(child.error, &parent.error);
    parent.target_url = first_non_empty(child.target_url, &parent.target_url);
    parent.resource_id = first_non_empty(parent.resource_id.clone(), &child.resource_id);
    parent.test_tag = parent.test_tag.or(child.test_tag);
    parent.unique_id = parent.unique_id.or(child.unique_id);
    parent.tooltip_text = parent.tooltip_text.or(child.tooltip_text);
    parent.pane_title = parent.pane_title.or(child.pane_title);
    parent.important_for_a11y = parent.important_for_a11y.or(child.important_for_a11y);
    parent.range_min = child.range_min.or(parent.range_min);
    parent.range_max = child.range_max.or(parent.range_max);
    parent.range_current = child.range_current.or(parent.range_current);
    for action in child.custom_actions {
        if !parent.custom_actions.contains(&action) {
            parent.custom_actions.push(action);
        }
    }
    parent.checked |= child.checked;
    parent.checkable |= child.checkable;
    parent.selected |= child.selected;
    parent.focused |= child.focused;
    parent.focusable |= child.focusable;
    parent.password |= child.password;
    parent.heading |= child.heading;
    parent.screen_reader_focusable |= child.screen_reader_focusable;
    parent.tappable |= child.tappable;
    parent.enabled = parent.enabled && child.enabled;
    if parent.element_ref.is_none() {
        parent.element_ref = child.element_ref;
    }
    parent.child_count = 0;
    parent
}

/// Fold Compose "fake nodes" into single semantic controls.
///
/// Jetpack Compose exposes `Modifier.clickable(role = ...)` / `toggleable` widgets as a clickable
/// `android.view.View` parent with one childless `Button` / `CheckBox` / `RadioButton` /
/// `Switch` child that carries the text and checked state. Each such pair in the pre-order,
/// depth-annotated `nodes` list becomes one node: the child's class, role, text and state with
/// the parent's click bounds, `test_tag`, ids, depth, `index` and `index_path`. The redundant
/// child is dropped; ordering of all other nodes is preserved and, because the parent had no
/// other children, sibling `index` values and depths stay consistent. Existing `element_ref`s of
/// kept nodes are untouched (the parent's wins).
pub fn fold_compose_fake_nodes(nodes: Vec<AxNode>) -> Vec<AxNode> {
    let pairs = compose_fold_pairs(&nodes);
    if pairs.is_empty() {
        return nodes;
    }
    let mut out = Vec::with_capacity(nodes.len() - pairs.len());
    let mut iter = nodes.into_iter().enumerate();
    let mut pair_iter = pairs.into_iter().peekable();
    while let Some((idx, node)) = iter.next() {
        if let Some(&(parent_idx, _)) = pair_iter.peek() {
            if idx == parent_idx {
                pair_iter.next();
                match iter.next() {
                    Some((_, child)) => {
                        out.push(merge_compose_pair(node, child));
                        continue;
                    }
                    None => {
                        out.push(node);
                        break;
                    }
                }
            }
        }
        out.push(node);
    }
    out
}

fn fold_compose_parallel(
    nodes: Vec<AxNode>,
    visible: &[bool],
    editable: &[bool],
) -> (Vec<AxNode>, Vec<bool>, Vec<bool>) {
    let pairs = compose_fold_pairs(&nodes);
    if pairs.is_empty() {
        return (nodes, visible.to_vec(), editable.to_vec());
    }
    let flag = |flags: &[bool], i: usize| flags.get(i).copied().unwrap_or(false);
    let dropped: Vec<usize> = pairs.iter().map(|&(_, c)| c).collect();
    let mut vis_out = Vec::with_capacity(nodes.len());
    let mut edit_out = Vec::with_capacity(nodes.len());
    for (idx, _) in nodes.iter().enumerate() {
        if dropped.contains(&idx) {
            continue;
        }
        let child = pairs.iter().find(|&&(p, _)| p == idx).map(|&(_, c)| c);
        vis_out.push(flag(visible, idx));
        edit_out.push(flag(editable, idx) || child.is_some_and(|c| flag(editable, c)));
    }
    (fold_compose_fake_nodes(nodes), vis_out, edit_out)
}

fn finalize_dump(
    nodes: Vec<AxNode>,
    visible: &[bool],
    editable: &[bool],
    opts: AxParseOptions,
    provided_ime: Option<AxBounds>,
    truncated: bool,
) -> HelperAxDump {
    let (mut nodes, folded_visible, folded_editable) =
        fold_compose_parallel(nodes, visible, editable);
    let (visible, editable) = (folded_visible.as_slice(), folded_editable.as_slice());
    for node in nodes.iter_mut() {
        if is_ime_package(&node.package) {
            node.is_ime = true;
        }
    }
    let ime_bounds = provided_ime.or_else(|| union_ime_bounds(&nodes, visible));
    enrich_impl(&mut nodes, visible, ime_bounds);

    let mut kept = Vec::with_capacity(nodes.len());
    let mut ref_counter = 0usize;
    for (idx, mut node) in nodes.into_iter().enumerate() {
        let vis = visible.get(idx).copied().unwrap_or(false);
        if node.is_ime && !opts.include_ime {
            continue;
        }
        let is_inter =
            node.is_interactive() || editable.get(idx).copied().unwrap_or(false) || node.tappable;
        let keep = if opts.interactive_only {
            vis && is_inter
        } else if !opts.include_empty {
            // A web page that exposes nothing still says that something unreadable lies there.
            vis && (!node.label.is_empty()
                || !node.resource_id.is_empty()
                || is_inter
                || node.class_name.contains("WebView")
                || node.class_name == "android.widget.ProgressBar")
        } else {
            true
        };
        if !keep {
            continue;
        }
        if vis {
            ref_counter += 1;
            node.element_ref = Some(format!("@e{ref_counter}"));
        }
        kept.push(node);
    }

    HelperAxDump {
        nodes: kept,
        ime_bounds,
        truncated,
    }
}

/// Post-process a pre-order node list in place (see [`enrich_ax_nodes_with_ime`]); IME bounds
/// are derived from the IME nodes present in `nodes`.
pub fn enrich_ax_nodes(nodes: &mut [AxNode]) {
    enrich_ax_nodes_with_ime(nodes, None);
}

/// Post-process a pre-order (depth-annotated) node list in place:
///
/// 1. normalize no-break/thin spaces in `text`/`label`/`content_desc`/`hint`, flag IME nodes;
/// 2. fill missing `index_path` from the depth/index hierarchy;
/// 3. unlabeled nodes adopt `labeled_by`; unlabeled clickable containers borrow the label of
///    their first labeled, non-clickable visible descendant;
/// 4. unlabeled inputs get a synthetic `hint` from the nearest same-row text to their left;
/// 5. compute `tappable` (clickable/checkable/input, or labeled leaf inside a clickable
///    ancestor) and clear it when the center is covered by a higher window or the IME.
///
/// `ime_bounds = None` derives the keyboard area from IME nodes in `nodes`.
pub fn enrich_ax_nodes_with_ime(nodes: &mut [AxNode], ime_bounds: Option<AxBounds>) {
    for node in nodes.iter_mut() {
        if is_ime_package(&node.package) {
            node.is_ime = true;
        }
    }
    let visible: Vec<bool> = nodes.iter().map(|n| n.bounds.area() > 0).collect();
    let ime = ime_bounds.or_else(|| union_ime_bounds(nodes, &visible));
    enrich_impl(nodes, &visible, ime);
}

fn parent_indices(nodes: &[AxNode]) -> Vec<Option<usize>> {
    let mut stack: Vec<usize> = Vec::new();
    let mut parents = Vec::with_capacity(nodes.len());
    for (idx, node) in nodes.iter().enumerate() {
        while let Some(&top) = stack.last() {
            if nodes[top].depth >= node.depth {
                stack.pop();
            } else {
                break;
            }
        }
        parents.push(stack.last().copied());
        stack.push(idx);
    }
    parents
}

fn subtree_end(nodes: &[AxNode], idx: usize) -> usize {
    let depth = nodes[idx].depth;
    nodes[idx + 1..]
        .iter()
        .position(|n| n.depth <= depth)
        .map_or(nodes.len(), |off| idx + 1 + off)
}

fn is_input_node(node: &AxNode) -> bool {
    node.role == "input" || node.class_name.ends_with("EditText")
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn enrich_impl(nodes: &mut [AxNode], visible: &[bool], ime_bounds: Option<AxBounds>) {
    let len = nodes.len();
    let vis = |i: usize| visible.get(i).copied().unwrap_or(false);

    // 1. Text normalization + IME flag.
    for node in nodes.iter_mut() {
        node.text = normalize_ax_text(&node.text);
        node.label = normalize_ax_text(&node.label);
        node.content_desc = normalize_ax_text(&node.content_desc);
        node.hint = normalize_ax_text(&node.hint);
        if is_ime_package(&node.package) {
            node.is_ime = true;
        }
    }

    let parents = parent_indices(nodes);

    // 2. index_path.
    for idx in 0..len {
        if !nodes[idx].index_path.is_empty() {
            continue;
        }
        let own = nodes[idx].index.max(0);
        let path = match parents[idx] {
            Some(p) if !nodes[p].index_path.is_empty() => format!("{}.{own}", nodes[p].index_path),
            _ => own.to_string(),
        };
        nodes[idx].index_path = path;
    }

    // 3a. labeled_by fallback.
    for node in nodes.iter_mut() {
        if node.label.trim().is_empty() && !node.labeled_by.trim().is_empty() {
            node.label = node.labeled_by.trim().to_string();
        }
    }
    // 3b. Clickable container borrows first labeled non-clickable descendant label.
    for idx in 0..len {
        let node = &nodes[idx];
        if !node.is_click_target() || !node.label.trim().is_empty() {
            continue;
        }
        let end = subtree_end(nodes, idx);
        let borrowed = (idx + 1..end).find_map(|j| {
            let child = &nodes[j];
            let usable = vis(j)
                && !child.is_click_target()
                && !child.password
                && !child.label.trim().is_empty();
            usable.then(|| child.label.trim().to_string())
        });
        if let Some(label) = borrowed {
            nodes[idx].label = label;
        }
    }

    // 4. Synthetic hint for unlabeled inputs from same-row text on the left.
    let screen_w = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| vis(*i))
        .map(|(_, n)| n.bounds.x2())
        .max()
        .unwrap_or(0)
        .max(1);
    for idx in 0..len {
        let input = &nodes[idx];
        let unlabeled = input.text.trim().is_empty()
            && input.hint.trim().is_empty()
            && input.content_desc.trim().is_empty()
            && input.label.trim().is_empty();
        if !vis(idx) || !is_input_node(input) || !unlabeled {
            continue;
        }
        let ib = input.bounds;
        let (_, icy) = ib.center();
        let mut best: Option<(i64, usize)> = None;
        for (j, cand) in nodes.iter().enumerate() {
            if j == idx || !vis(j) || is_input_node(cand) || cand.password || cand.is_ime {
                continue;
            }
            if cand.text.trim().is_empty() {
                continue;
            }
            if let (Some(a), Some(b)) = (input.display_id, cand.display_id) {
                if a != b {
                    continue;
                }
            }
            let cb = cand.bounds;
            let (_, ccy) = cb.center();
            let same_row = (ccy >= ib.y && ccy < ib.y2()) || (icy >= cb.y && icy < cb.y2());
            if !same_row || cb.x2() > ib.x {
                continue;
            }
            let gap = i64::from(ib.x) - i64::from(cb.x2());
            if gap * 10 > i64::from(screen_w) * 4 {
                continue;
            }
            if best.is_none_or(|(g, _)| gap < g) {
                best = Some((gap, j));
            }
        }
        if let Some((_, j)) = best {
            let synthetic = truncate_chars(nodes[j].text.trim(), 80);
            nodes[idx].hint = synthetic.clone();
            nodes[idx].label = synthetic;
        }
    }

    // 5. Tappable candidates (+ parent-to-child clickability inheritance).
    let mut candidate = vec![false; len];
    for (idx, node) in nodes.iter().enumerate() {
        candidate[idx] = vis(idx)
            && node.enabled
            && (node.is_click_target() || node.checkable || is_input_node(node));
    }
    for idx in 0..len {
        let node = &nodes[idx];
        if candidate[idx] || !vis(idx) || !node.enabled || node.label.trim().is_empty() {
            continue;
        }
        let is_leaf = idx + 1 >= len || nodes[idx + 1].depth <= node.depth;
        if !is_leaf {
            continue;
        }
        let (cx, cy) = node.center();
        let mut cursor = parents[idx];
        while let Some(p) = cursor {
            let parent = &nodes[p];
            if parent.is_click_target() && parent.enabled && parent.bounds.contains_point(cx, cy) {
                candidate[idx] = true;
                break;
            }
            cursor = parents[p];
        }
    }

    let coverers: Vec<usize> = (0..len)
        .filter(|&j| vis(j) && (nodes[j].clickable || nodes[j].action_click || nodes[j].is_ime))
        .collect();
    let results: Vec<bool> = (0..len)
        .map(|idx| candidate[idx] && hit_test(nodes, idx, &coverers, ime_bounds))
        .collect();
    for (node, tappable) in nodes.iter_mut().zip(results) {
        node.tappable = tappable;
    }
}

fn hit_test(nodes: &[AxNode], idx: usize, coverers: &[usize], ime: Option<AxBounds>) -> bool {
    let node = &nodes[idx];
    let (cx, cy) = node.center();
    if let Some(wb) = node.window_bounds {
        if wb.area() > 0 && !wb.contains_point(cx, cy) {
            return false;
        }
    }
    if !node.is_ime {
        if let Some(ib) = ime {
            if ib.area() > 0 && ib.contains_point(cx, cy) {
                return false;
            }
        }
    }
    !coverers
        .iter()
        .any(|&j| j != idx && covers(nodes, j, idx, cx, cy))
}

fn covers(nodes: &[AxNode], top_idx: usize, idx: usize, cx: i32, cy: i32) -> bool {
    let top = &nodes[top_idx];
    let node = &nodes[idx];
    if !top.bounds.contains_point(cx, cy) {
        return false;
    }
    if let (Some(a), Some(b)) = (node.display_id, top.display_id) {
        if a != b {
            return false;
        }
    }
    if top.is_ime && !node.is_ime {
        return true;
    }
    let different_window = top.is_ime != node.is_ime
        || matches!((node.window_id, top.window_id), (Some(a), Some(b)) if a != b);
    if !different_window {
        return false;
    }
    match (node.window_layer, top.window_layer) {
        (Some(a), Some(b)) if a != b => b > a,
        _ => match (node.drawing_order, top.drawing_order) {
            (Some(a), Some(b)) if a != b => b > a,
            _ => top_idx > idx,
        },
    }
}

/// Detect an active Android runtime permission / package-installer dialog in the AX tree
/// (inspired by `Bongrak/bong-phone-control`, MIT).
///
/// Surfaces the permission prompt message and safe deny button label so an agent never blindly
/// taps "Allow" after accidentally opening a microphone/voice-search/location prompt.
pub fn detect_permission_dialog(nodes: &[AxNode]) -> Option<Value> {
    let perm_nodes: Vec<&AxNode> = nodes
        .iter()
        .filter(|n| {
            let pkg = n.package.to_ascii_lowercase();
            pkg.contains("permissioncontroller") || pkg.contains("packageinstaller")
        })
        .collect();
    if perm_nodes.is_empty() {
        return None;
    }

    let package = perm_nodes[0].package.clone();
    let message = perm_nodes
        .iter()
        .find_map(|n| {
            let t = n.text.trim();
            (t.chars().count() > 12).then(|| t.chars().take(120).collect::<String>())
        })
        .or_else(|| {
            perm_nodes.iter().find_map(|n| {
                let t = n.label.trim();
                (!t.is_empty()).then(|| t.chars().take(120).collect::<String>())
            })
        })
        .unwrap_or_default();

    let deny_label = perm_nodes.iter().find_map(|n| {
        let rid = n.resource_id.to_ascii_lowercase();
        let lbl = n.label.trim();
        if lbl.is_empty() {
            return None;
        }
        let lower = lbl.to_ascii_lowercase();
        if rid.contains("deny")
            || lower == "don't allow"
            || lower == "dont allow"
            || lower == "deny"
            || lbl == "허용 안 함"
            || lbl == "허용 안함"
            || lbl == "허용하지 않음"
            || lbl == "거부"
        {
            Some(lbl.to_string())
        } else {
            None
        }
    });

    Some(serde_json::json!({
        "detected": true,
        "package": package,
        "message": message,
        "deny_label": deny_label,
        "warning": "Runtime permission dialog is visible; do not auto-approve without explicit owner confirmation.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_redacts_password_and_assigns_refs() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="com.android.settings" bounds="[0,0][1080,2400]">
    <node index="0" text="Wi-Fi &amp; Network" resource-id="com.android.settings:id/wifi" class="android.widget.TextView" package="com.android.settings" clickable="true" enabled="true" bounds="[40,200][500,280]" />
    <node index="1" text="SuperSecret123" content-desc="PIN field" password="true" class="android.widget.EditText" package="com.android.settings" clickable="true" enabled="true" bounds="[40,300][500,380]" />
  </node>
</hierarchy>"#;
        let nodes = parse_uiautomator_xml(xml, false, false).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].element_ref.as_deref(), Some("@e1"));
        assert_eq!(nodes[0].label, "Wi-Fi & Network");
        assert!(nodes[1].password);
        assert_eq!(nodes[1].text, "");
        assert_eq!(nodes[1].label, "PIN field");
    }

    #[test]
    fn maps_idle_timeout_error() {
        let err =
            parse_uiautomator_xml("ERROR: could not get idle state.\n", false, false).unwrap_err();
        assert_eq!(err.code(), "AX_IDLE_TIMEOUT");
    }

    #[test]
    fn detects_permissioncontroller_dialog_and_deny_label() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="삼성 키보드에서 오디오를 녹음하도록 허용하시겠습니까?" resource-id="com.google.android.permissioncontroller:id/permission_message" class="android.widget.TextView" package="com.google.android.permissioncontroller" bounds="[80,1100][1000,1300]" />
  <node index="1" text="앱 사용 중에만 허용" resource-id="com.google.android.permissioncontroller:id/permission_allow_foreground_only_button" class="android.widget.Button" package="com.google.android.permissioncontroller" clickable="true" bounds="[80,1400][1000,1520]" />
  <node index="2" text="허용 안 함" resource-id="com.google.android.permissioncontroller:id/permission_deny_button" class="android.widget.Button" package="com.google.android.permissioncontroller" clickable="true" bounds="[80,1560][1000,1680]" />
</hierarchy>"#;
        let nodes = parse_uiautomator_xml(xml, false, false).unwrap();
        let dlg = detect_permission_dialog(&nodes).expect("permission dialog expected");
        assert_eq!(dlg["detected"], true);
        assert_eq!(dlg["package"], "com.google.android.permissioncontroller");
        assert_eq!(dlg["deny_label"], "허용 안 함");
        assert!(dlg["message"].as_str().unwrap().contains("오디오"));
    }

    use serde_json::json;

    fn jnode(extra: Value) -> Value {
        let mut base = json!({
            "class_name": "android.view.View",
            "package": "com.example.app",
            "bounds": {"x": 0, "y": 0, "width": 100, "height": 100},
            "depth": 0,
        });
        if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                b.insert(k.clone(), v.clone());
            }
        }
        base
    }

    #[test]
    fn helper_json_parses_enriched_fields_and_aliases() {
        let payload = json!({
            "ok": true,
            "truncated": true,
            "nodes": [jnode(json!({
                "class_name": "android.widget.SeekBar",
                "text": "Volume\u{00A0}level",
                "checkable": true,
                "state_desc": "50\u{202F}percent",
                "role_desc": "Slider",
                "drawing_order": 3,
                "display_id": 0,
                "window_id": 42,
                "window_layer": 2,
                "window_bounds": {"left": 0, "top": 0, "right": 1080, "bottom": 2400},
                "can_scroll_forward": true,
                "can_scroll_backward": true,
                "error": "Too loud",
                "range_info": {"min": 0.0, "max": 15.0, "current": 7.5},
                "labeled_by": "Media volume",
                "chromeRole": "slider",
                "targetUrl": "https://example.invalid/x",
                "custom_actions": ["Reset", {"label": "Mute"}, ""],
                "index_path": [0, 2, 1],
            }))],
        });
        let dump = parse_helper_ax_dump(&payload, false, false).unwrap();
        assert!(dump.truncated);
        assert_eq!(dump.ime_bounds, None);
        let n = &dump.nodes[0];
        assert_eq!(n.text, "Volume level");
        assert_eq!(n.label, "Volume level");
        assert!(n.checkable);
        assert_eq!(n.state_desc, "50 percent");
        assert_eq!(n.role_desc, "Slider");
        assert_eq!(n.drawing_order, Some(3));
        assert_eq!(n.display_id, Some(0));
        assert_eq!(n.window_id, Some(42));
        assert_eq!(n.window_layer, Some(2));
        assert_eq!(n.window_bounds, Some(AxBounds::new(0, 0, 1080, 2400)));
        assert!(n.can_scroll_forward && n.can_scroll_backward);
        assert_eq!(n.error, "Too loud");
        assert_eq!(
            (n.range_min, n.range_max, n.range_current),
            (Some(0.0), Some(15.0), Some(7.5))
        );
        assert_eq!(n.labeled_by, "Media volume");
        assert_eq!(n.web_role, "slider");
        assert_eq!(n.target_url, "https://example.invalid/x");
        assert_eq!(n.custom_actions, vec!["Reset", "Mute"]);
        assert_eq!(n.index_path, "0.2.1");
        assert!(n.tappable, "checkable node with free center is tappable");
        assert_eq!(n.element_ref.as_deref(), Some("@e1"));

        // Wrapper keeps the old signature/behaviour.
        let nodes = parse_helper_ax_json(&payload, false, false).unwrap();
        assert_eq!(nodes, dump.nodes);

        // Flat range keys + snake_case web/target keys.
        let flat = json!({"ok": true, "nodes": [jnode(json!({
            "text": "x", "range_min": 1, "range_max": "9", "web_role": "link", "target_url": "u",
        }))]});
        let n = &parse_helper_ax_dump(&flat, false, false).unwrap().nodes[0];
        assert_eq!((n.range_min, n.range_max), (Some(1.0), Some(9.0)));
        assert_eq!((n.web_role.as_str(), n.target_url.as_str()), ("link", "u"));
    }

    #[test]
    fn helper_json_failure_payload_maps_error_code() {
        let err = parse_helper_ax_dump(&json!({"ok": false, "error": "AX_BUSY"}), false, false)
            .unwrap_err();
        assert_eq!(err.code(), "AX_BUSY");
        let err = parse_helper_ax_dump(&json!({"ok": true}), false, false).unwrap_err();
        assert_eq!(err.code(), "AX_ERROR");
    }

    #[test]
    fn normalizes_narrow_spaces_and_detects_ime_packages() {
        assert_eq!(normalize_ax_text("a\u{00A0}b\u{202F}c\u{2009}d"), "a b c d");
        assert_eq!(normalize_ax_text("plain"), "plain");
        assert!(is_ime_package("com.samsung.android.honeyboard"));
        assert!(is_ime_package("com.google.android.inputmethod.latin"));
        assert!(is_ime_package("com.baidu.input_huawei"));
        assert!(is_ime_package("com.navercorp.android.smartboard"));
        assert!(!is_ime_package("com.samsung.android.honeyboardx"));
        assert!(!is_ime_package("com.kakao.talk"));
        assert!(!is_ime_package(""));
    }

    #[test]
    fn ime_nodes_excluded_and_union_bounds_captured() {
        let payload = json!({"ok": true, "nodes": [
            jnode(json!({"text": "Send", "clickable": true,
                "bounds": {"x": 800, "y": 1700, "width": 200, "height": 100}})),
            jnode(json!({"text": "Title", "clickable": true,
                "bounds": {"x": 0, "y": 100, "width": 400, "height": 100}})),
            jnode(json!({"package": "com.samsung.android.honeyboard", "text": "q", "clickable": true,
                "bounds": {"x": 0, "y": 1600, "width": 540, "height": 200}})),
            jnode(json!({"package": "com.samsung.android.honeyboard", "text": "p", "clickable": true,
                "bounds": {"x": 540, "y": 1600, "width": 540, "height": 300}})),
        ]});
        let dump = parse_helper_ax_dump(&payload, false, false).unwrap();
        assert_eq!(dump.nodes.len(), 2);
        assert!(dump.nodes.iter().all(|n| !n.is_ime));
        assert_eq!(dump.ime_bounds, Some(AxBounds::new(0, 1600, 1080, 300)));
        let send = dump.nodes.iter().find(|n| n.label == "Send").unwrap();
        assert!(!send.tappable, "covered by the keyboard");
        let title = dump.nodes.iter().find(|n| n.label == "Title").unwrap();
        assert!(title.tappable);

        // Helper-provided ime_bounds wins; include_ime keeps keyboard nodes.
        let mut with_bounds = payload.clone();
        with_bounds["ime_bounds"] = json!({"x": 0, "y": 1500, "width": 1080, "height": 900});
        let opts = AxParseOptions {
            include_ime: true,
            ..AxParseOptions::default()
        };
        let dump = parse_helper_ax_dump_with_options(&with_bounds, opts).unwrap();
        assert_eq!(dump.nodes.len(), 4);
        assert_eq!(dump.ime_bounds, Some(AxBounds::new(0, 1500, 1080, 900)));
        assert!(dump.nodes.iter().filter(|n| n.is_ime).all(|n| n.tappable));
    }

    #[test]
    fn tappable_hit_test_respects_window_layers() {
        let payload = json!({"ok": true, "nodes": [
            jnode(json!({"text": "Under", "clickable": true, "window_id": 1, "window_layer": 1,
                "bounds": {"x": 100, "y": 100, "width": 200, "height": 100}})),
            jnode(json!({"text": "Free", "clickable": true, "window_id": 1, "window_layer": 1,
                "bounds": {"x": 100, "y": 900, "width": 200, "height": 100}})),
            jnode(json!({"text": "Dialog OK", "clickable": true, "window_id": 2, "window_layer": 5,
                "bounds": {"x": 0, "y": 0, "width": 1080, "height": 600}})),
            jnode(json!({"text": "Same window overlay", "clickable": true, "window_id": 1,
                "window_layer": 1, "bounds": {"x": 0, "y": 850, "width": 1080, "height": 300}})),
            jnode(json!({"text": "Clipped", "clickable": true, "window_id": 3,
                "window_bounds": {"x": 0, "y": 0, "width": 50, "height": 50},
                "bounds": {"x": 500, "y": 1500, "width": 100, "height": 100}})),
        ]});
        let dump = parse_helper_ax_dump(&payload, false, false).unwrap();
        let tap = |label: &str| {
            dump.nodes
                .iter()
                .find(|n| n.label == label)
                .unwrap()
                .tappable
        };
        assert!(!tap("Under"), "covered by higher-layer dialog window");
        assert!(tap("Dialog OK"));
        assert!(tap("Free"), "same-window overlap is not occlusion");
        assert!(!tap("Clipped"), "center outside its own window bounds");
    }

    #[test]
    fn label_borrowing_and_child_clickability_inheritance() {
        let payload = json!({"ok": true, "nodes": [
            jnode(json!({"clickable": true, "depth": 0, "index": 0,
                "bounds": {"x": 0, "y": 0, "width": 1080, "height": 200}})),
            jnode(json!({"class_name": "android.widget.ImageView", "depth": 1, "index": 0,
                "bounds": {"x": 0, "y": 0, "width": 100, "height": 200}})),
            jnode(json!({"class_name": "android.widget.TextView", "text": "Bluetooth",
                "depth": 1, "index": 1, "bounds": {"x": 120, "y": 0, "width": 600, "height": 200}})),
            jnode(json!({"class_name": "android.widget.TextView", "text": "Footer",
                "depth": 0, "index": 1, "bounds": {"x": 0, "y": 300, "width": 600, "height": 100}})),
        ]});
        let dump = parse_helper_ax_dump(&payload, false, true).unwrap();
        let row = &dump.nodes[0];
        assert_eq!(row.label, "Bluetooth");
        assert_eq!(row.text, "", "text is never fabricated");
        assert!(row.tappable);
        assert_eq!(dump.nodes[2].index_path, "0.1");
        assert!(
            dump.nodes[2].tappable,
            "labeled leaf inside clickable parent"
        );
        assert!(!dump.nodes[1].tappable, "unlabeled leaf is not inherited");
        assert!(!dump.nodes[3].tappable, "no clickable ancestor");

        // interactive_only keeps inherited tappable leaves.
        let inter = parse_helper_ax_dump(&payload, true, false).unwrap();
        assert!(inter.nodes.iter().any(|n| n.text == "Bluetooth"));
        assert!(!inter.nodes.iter().any(|n| n.text == "Footer"));
    }

    #[test]
    fn unlabeled_input_gets_synthetic_hint_from_same_row_text() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="com.example" bounds="[0,0][1000,2000]">
    <node index="0" text="Far label" class="android.widget.TextView" package="com.example" bounds="[0,400][100,460]" />
    <node index="1" text="Email" class="android.widget.TextView" package="com.example" bounds="[300,400][480,460]" />
    <node index="2" text="" class="android.widget.EditText" package="com.example" clickable="true" checkable="false" drawing-order="2" display-id="0" bounds="[500,390][950,470]" />
    <node index="3" text="Below" class="android.widget.TextView" package="com.example" bounds="[100,600][480,660]" />
    <node index="4" text="" class="android.widget.EditText" package="com.example" clickable="true" bounds="[500,590][950,670]" />
    <node index="5" text="" hint="Search" class="android.widget.EditText" package="com.example" clickable="true" bounds="[500,800][950,880]" />
    <node index="6" text="Way too far" class="android.widget.TextView" package="com.example" bounds="[0,1000][40,1060]" />
    <node index="7" text="" class="android.widget.EditText" package="com.example" clickable="true" bounds="[500,990][950,1070]" />
  </node>
</hierarchy>"#;
        let dump = parse_uiautomator_dump(xml, false, false).unwrap();
        let input = |idx: i32| {
            dump.nodes
                .iter()
                .find(|n| n.role == "input" && n.index == idx)
                .unwrap()
        };
        let email = input(2);
        assert_eq!(email.hint, "Email");
        assert_eq!(email.label, "Email");
        assert_eq!(email.text, "");
        assert_eq!(email.drawing_order, Some(2));
        assert_eq!(email.display_id, Some(0));
        assert_eq!(email.index_path, "0.2");
        assert!(email.tappable);
        assert_eq!(input(4).hint, "Below");
        assert_eq!(input(5).hint, "Search", "real hint untouched");
        assert_eq!(input(7).hint, "", "gap beyond 40% of screen width");
    }

    #[test]
    fn enrich_ax_nodes_public_entry_point() {
        let mut nodes = vec![
            AxNode {
                clickable: true,
                enabled: true,
                bounds: AxBounds::new(0, 0, 500, 100),
                ..AxNode::default()
            },
            AxNode {
                label: "Wi\u{00A0}Fi".into(),
                text: "Wi\u{00A0}Fi".into(),
                enabled: true,
                depth: 1,
                index: 3,
                bounds: AxBounds::new(10, 10, 200, 80),
                ..AxNode::default()
            },
            AxNode {
                package: "com.google.android.inputmethod.latin".into(),
                clickable: true,
                enabled: true,
                bounds: AxBounds::new(0, 1500, 1080, 400),
                ..AxNode::default()
            },
        ];
        enrich_ax_nodes(&mut nodes);
        assert_eq!(nodes[1].text, "Wi Fi");
        assert_eq!(nodes[0].label, "Wi Fi");
        assert_eq!(nodes[1].index_path, "0.3");
        assert!(nodes[0].tappable && nodes[1].tappable);
        assert!(nodes[2].is_ime);

        let mut covered = vec![AxNode {
            clickable: true,
            enabled: true,
            bounds: AxBounds::new(0, 1600, 100, 100),
            ..AxNode::default()
        }];
        enrich_ax_nodes_with_ime(&mut covered, Some(AxBounds::new(0, 1500, 1080, 400)));
        assert!(!covered[0].tappable);
    }

    #[test]
    fn ax_node_serde_skips_defaults_and_roundtrips() {
        let node = AxNode {
            label: "x".into(),
            ..AxNode::default()
        };
        let v = serde_json::to_value(&node).unwrap();
        assert!(v.get("checkable").is_none());
        assert!(v.get("range_min").is_none());
        assert_eq!(v["tappable"], false);
        let back: AxNode = serde_json::from_value(v).unwrap();
        assert_eq!(back, node);
        // Legacy payloads without the new fields still deserialize.
        let legacy = json!({"ref": null, "index": 0, "package": "", "class_name": "", "role": "",
            "text": "", "content_desc": "", "label": "", "resource_id": "", "hint": "",
            "bounds": {"x": 0, "y": 0, "width": 0, "height": 0}, "clickable": false,
            "long_clickable": false, "enabled": true, "focused": false, "selected": false,
            "checked": false, "scrollable": false, "password": false, "depth": 0, "child_count": 0});
        let parsed: AxNode = serde_json::from_value(legacy).unwrap();
        assert!(!parsed.tappable && parsed.custom_actions.is_empty());
    }

    #[test]
    fn helper_json_preserves_cross_framework_fields_and_camel_case_aliases() {
        let payload = json!({
            "ok": true,
            "nodes": [
                {
                    "index": 0,
                    "class_name": "android.view.ViewGroup",
                    "role_desc": "Button",
                    "text": "Submit",
                    "bounds": "[0,0][300,100]",
                    "clickable": false,
                    "action_click": true,
                    "test_tag": "submit-btn",
                    "focusable": true,
                    "heading": false,
                    "screen_reader_focusable": true,
                    "important_for_a11y": true,
                    "tooltip_text": "Submit form",
                    "pane_title": "Form",
                    "unique_id": "u-1"
                },
                {
                    "index": 1,
                    "class_name": "android.view.View",
                    "web_role": "link",
                    "text": "Terms",
                    "bounds": "[0,120][200,180]",
                    "clickable": false,
                    "actionClick": false,
                    "testTag": "terms-link",
                    "focusable": false,
                    "heading": false,
                    "screenReaderFocusable": true,
                    "importantForAccessibility": false,
                    "tooltipText": "Open terms",
                    "paneTitle": "Legal",
                    "uniqueId": "u-2"
                },
                {
                    "index": 2,
                    "class_name": "android.widget.TextView",
                    "text": "Section",
                    "bounds": "[0,200][400,260]",
                    "heading": true
                }
            ]
        });
        let nodes = parse_helper_ax_json(&payload, false, false).unwrap();
        assert_eq!(nodes.len(), 3);

        let a = &nodes[0];
        assert_eq!(a.role, "button");
        assert_eq!(a.test_tag.as_deref(), Some("submit-btn"));
        assert!(a.focusable);
        assert!(!a.heading);
        assert!(a.screen_reader_focusable);
        assert_eq!(a.important_for_a11y, Some(true));
        assert_eq!(a.tooltip_text.as_deref(), Some("Submit form"));
        assert_eq!(a.pane_title.as_deref(), Some("Form"));
        assert_eq!(a.unique_id.as_deref(), Some("u-1"));
        assert!(a.action_click);
        assert!(a.is_interactive());
        assert!(a.tappable);

        let b = &nodes[1];
        assert_eq!(b.role, "link");
        assert_eq!(b.test_tag.as_deref(), Some("terms-link"));
        assert!(b.screen_reader_focusable);
        assert_eq!(b.important_for_a11y, Some(false));
        assert_eq!(b.tooltip_text.as_deref(), Some("Open terms"));
        assert_eq!(b.pane_title.as_deref(), Some("Legal"));
        assert_eq!(b.unique_id.as_deref(), Some("u-2"));
        assert!(!b.action_click);
        assert!(b.is_interactive());

        let c = &nodes[2];
        assert_eq!(c.role, "header");
        assert!(c.heading);

        // interactive_only keeps both action_click and screen_reader_focusable nodes.
        let interactive = parse_helper_ax_json(&payload, true, false).unwrap();
        assert_eq!(interactive.len(), 2);
        assert_eq!(interactive[0].test_tag.as_deref(), Some("submit-btn"));
        assert_eq!(interactive[1].test_tag.as_deref(), Some("terms-link"));
    }

    #[test]
    fn xml_preserves_new_a11y_attributes_and_role_desc() {
        let xml = r#"<hierarchy rotation="0">
  <node index="0" class="android.view.ViewGroup" package="com.rn" role-description="Tab" test-tag="home-tab" focusable="true" heading="false" screen-reader-focusable="true" important-for-accessibility="true" tooltip-text="Home tab" pane-title="Main" unique-id="id-home" action-click="true" clickable="false" text="Home" bounds="[0,0][200,100]" />
  <node index="1" class="android.view.View" package="com.rn" heading="true" text="Feed" bounds="[0,120][400,180]" />
</hierarchy>"#;
        let nodes = parse_uiautomator_xml(xml, false, false).unwrap();
        assert_eq!(nodes.len(), 2);
        let tab = &nodes[0];
        assert_eq!(tab.role, "tab");
        assert_eq!(tab.test_tag.as_deref(), Some("home-tab"));
        assert!(tab.focusable);
        assert!(tab.screen_reader_focusable);
        assert_eq!(tab.important_for_a11y, Some(true));
        assert_eq!(tab.tooltip_text.as_deref(), Some("Home tab"));
        assert_eq!(tab.pane_title.as_deref(), Some("Main"));
        assert_eq!(tab.unique_id.as_deref(), Some("id-home"));
        assert!(tab.action_click);
        assert!(tab.tappable);
        assert_eq!(nodes[1].role, "header");
    }

    #[test]
    fn fold_compose_fake_nodes_merges_controls_and_preserves_non_fake_trees() {
        let nodes = vec![
            AxNode {
                index: 0,
                depth: 0,
                class_name: "android.view.ViewGroup".into(),
                role: "container".into(),
                child_count: 3,
                bounds: AxBounds::new(0, 0, 1080, 1920),
                index_path: "0".into(),
                ..AxNode::default()
            },
            // 1 + 2: Compose fake Button inside clickable View
            AxNode {
                index: 0,
                depth: 1,
                class_name: "android.view.View".into(),
                role: "container".into(),
                clickable: true,
                enabled: true,
                child_count: 1,
                bounds: AxBounds::new(20, 100, 400, 120),
                test_tag: Some("cta-btn".into()),
                resource_id: "cta".into(),
                unique_id: Some("uid-cta".into()),
                index_path: "0.0".into(),
                ..AxNode::default()
            },
            AxNode {
                index: 0,
                depth: 2,
                class_name: "android.widget.Button".into(),
                role: "button".into(),
                text: "Continue".into(),
                label: "Continue".into(),
                enabled: true,
                bounds: AxBounds::new(40, 110, 360, 100),
                index_path: "0.0.0".into(),
                ..AxNode::default()
            },
            // 3 + 4: Compose fake Switch via action_click
            AxNode {
                index: 1,
                depth: 1,
                class_name: "android.view.View".into(),
                role: "container".into(),
                action_click: true,
                enabled: true,
                child_count: 1,
                bounds: AxBounds::new(20, 260, 400, 100),
                test_tag: Some("dark-mode".into()),
                index_path: "0.1".into(),
                ..AxNode::default()
            },
            AxNode {
                index: 0,
                depth: 2,
                class_name: "android.widget.Switch".into(),
                role: "toggle".into(),
                text: "Dark Mode".into(),
                label: "Dark Mode".into(),
                checked: true,
                checkable: true,
                enabled: true,
                bounds: AxBounds::new(300, 270, 100, 80),
                index_path: "0.1.0".into(),
                ..AxNode::default()
            },
            // 5 + 6: Non-fake clickable card containing an independently clickable Button
            AxNode {
                index: 2,
                depth: 1,
                class_name: "android.view.View".into(),
                role: "container".into(),
                clickable: true,
                enabled: true,
                child_count: 1,
                bounds: AxBounds::new(20, 400, 1000, 200),
                index_path: "0.2".into(),
                ..AxNode::default()
            },
            AxNode {
                index: 0,
                depth: 2,
                class_name: "android.widget.Button".into(),
                role: "button".into(),
                clickable: true,
                enabled: true,
                text: "Delete".into(),
                label: "Delete".into(),
                bounds: AxBounds::new(800, 440, 180, 80),
                index_path: "0.2.0".into(),
                ..AxNode::default()
            },
        ];

        let folded = fold_compose_fake_nodes(nodes);
        assert_eq!(folded.len(), 5);

        let btn = &folded[1];
        assert_eq!(btn.class_name, "android.widget.Button");
        assert_eq!(btn.role, "button");
        assert_eq!(btn.text, "Continue");
        assert!(btn.clickable);
        assert_eq!(btn.bounds, AxBounds::new(20, 100, 400, 120));
        assert_eq!(btn.test_tag.as_deref(), Some("cta-btn"));
        assert_eq!(btn.resource_id, "cta");
        assert_eq!(btn.unique_id.as_deref(), Some("uid-cta"));
        assert_eq!(btn.depth, 1);
        assert_eq!(btn.index, 0);
        assert_eq!(btn.index_path, "0.0");
        assert_eq!(btn.child_count, 0);

        let sw = &folded[2];
        assert_eq!(sw.class_name, "android.widget.Switch");
        assert_eq!(sw.role, "toggle");
        assert_eq!(sw.text, "Dark Mode");
        assert!(sw.checked);
        assert!(sw.checkable);
        assert!(sw.action_click);
        assert_eq!(sw.bounds, AxBounds::new(20, 260, 400, 100));
        assert_eq!(sw.test_tag.as_deref(), Some("dark-mode"));
        assert_eq!(sw.index, 1);
        assert_eq!(sw.index_path, "0.1");

        // Card + clickable Button was NOT folded.
        assert_eq!(folded[3].class_name, "android.view.View");
        assert_eq!(folded[4].class_name, "android.widget.Button");
        assert_eq!(folded[4].text, "Delete");

        // Outside-bounds child is NOT folded.
        let out_of_bounds = vec![
            AxNode {
                depth: 0,
                class_name: "android.view.View".into(),
                clickable: true,
                bounds: AxBounds::new(0, 0, 100, 100),
                ..AxNode::default()
            },
            AxNode {
                depth: 1,
                class_name: "android.widget.CheckBox".into(),
                role: "checkbox".into(),
                bounds: AxBounds::new(150, 0, 50, 50),
                ..AxNode::default()
            },
        ];
        assert_eq!(fold_compose_fake_nodes(out_of_bounds).len(), 2);
    }

    #[test]
    fn parse_helper_ax_json_folds_compose_fake_checkbox_and_radio() {
        let payload = json!({
            "ok": true,
            "nodes": [
                {
                    "index": 0, "depth": 0, "child_count": 1,
                    "class_name": "android.view.View",
                    "bounds": "[10,10][500,90]",
                    "clickable": true,
                    "test_tag": "accept-tos",
                    "text": ""
                },
                {
                    "index": 0, "depth": 1, "child_count": 0,
                    "class_name": "android.widget.CheckBox",
                    "bounds": "[20,20][80,80]",
                    "clickable": false,
                    "checkable": true,
                    "checked": true,
                    "text": "Accept Terms"
                },
                {
                    "index": 1, "depth": 0, "child_count": 1,
                    "class_name": "android.view.View",
                    "bounds": "[10,120][500,200]",
                    "clickable": true,
                    "test_tag": "plan-pro"
                },
                {
                    "index": 0, "depth": 1, "child_count": 0,
                    "class_name": "android.widget.RadioButton",
                    "bounds": "[20,130][80,190]",
                    "clickable": false,
                    "checkable": true,
                    "checked": false,
                    "text": "Pro Plan"
                }
            ]
        });
        let nodes = parse_helper_ax_json(&payload, false, false).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].role, "checkbox");
        assert_eq!(nodes[0].label, "Accept Terms");
        assert!(nodes[0].checked && nodes[0].clickable && nodes[0].tappable);
        assert_eq!(nodes[0].test_tag.as_deref(), Some("accept-tos"));
        assert_eq!(nodes[0].element_ref.as_deref(), Some("@e1"));
        assert_eq!(nodes[0].bounds, AxBounds::new(10, 10, 490, 80));

        assert_eq!(nodes[1].role, "radio");
        assert_eq!(nodes[1].label, "Pro Plan");
        assert_eq!(nodes[1].test_tag.as_deref(), Some("plan-pro"));
        assert_eq!(nodes[1].element_ref.as_deref(), Some("@e2"));
    }
}
