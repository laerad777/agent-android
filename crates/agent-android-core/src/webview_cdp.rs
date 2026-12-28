//! Safe read-only Chrome DevTools Protocol (CDP) WebView discovery, policy gate,
//! and redacted Accessibility/DOM element extraction.
//!
//! Security contract (fail-closed):
//! - Read-only inspection only (no script evaluation or mutation helpers).
//! - Refuses `FLAG_SECURE`, blocked financial/payment/auth packages
//!   ([`DEFAULT_BLOCKED_PACKAGE_PREFIXES`]), and sensitive web origins/paths
//!   (login, OAuth, checkout, payment, banking, passkey, 2FA/OTP).
//! - Redacts `<input type="password">` / credential fields AND deterministic PII
//!   (email, phone, card, IBAN, Korean RRN, OTP, tokens) before returning any
//!   [`UiElement`] to callers or LLMs.

use std::collections::BTreeSet;

use agent_android_vision::{BBox, UiElement};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{CoreError, CoreResult};
use crate::policy::{DEFAULT_BLOCKED_PACKAGE_PREFIXES, blocked_packages_from_env};
use crate::privacy::{RedactionMode, is_credential_context, normalize_for_matching, redact_text};

/// URL host/path markers treated as sensitive authentication, payment, or account-critical surfaces.
pub const DEFAULT_SENSITIVE_URL_MARKERS: &[&str] = &[
    "login",
    "log-in",
    "signin",
    "sign-in",
    "oauth",
    "openid",
    "authorize",
    "auth",
    "sso",
    "checkout",
    "payment",
    "pay",
    "bank",
    "wallet",
    "passkey",
    "webauthn",
    "2fa",
    "mfa",
    "otp",
    "billing",
    "password",
    "passwd",
    "credential",
    "transfer",
    "wire",
    "account/delete",
    "delete-account",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevToolsSocketKind {
    WebView,
    Chrome,
    Chromium,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevToolsUnixSocket {
    /// Abstract Unix domain socket name without the leading `@`.
    pub socket_name: String,
    pub kind: DevToolsSocketKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Discover Android WebView / Chromium DevTools abstract sockets from `/proc/net/unix` output.
pub fn parse_devtools_unix_sockets(proc_net_unix: &str) -> Vec<DevToolsUnixSocket> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in proc_net_unix.lines() {
        let Some(raw_token) = line.split_whitespace().last() else {
            continue;
        };
        let name = raw_token.trim_start_matches('@');
        if name.is_empty() || !name.contains("devtools_remote") {
            continue;
        }
        // Only allow clean socket identifier characters.
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            continue;
        }
        if !seen.insert(name.to_string()) {
            continue;
        }
        let (kind, pid) = if let Some(rest) = name.strip_prefix("webview_devtools_remote_") {
            (DevToolsSocketKind::WebView, rest.parse::<u32>().ok())
        } else if name.starts_with("chrome_devtools_remote") {
            let pid = name
                .strip_prefix("chrome_devtools_remote_")
                .and_then(|s| s.parse::<u32>().ok());
            (DevToolsSocketKind::Chrome, pid)
        } else if name.starts_with("chromium_devtools_remote") {
            let pid = name
                .strip_prefix("chromium_devtools_remote_")
                .and_then(|s| s.parse::<u32>().ok());
            (DevToolsSocketKind::Chromium, pid)
        } else {
            (DevToolsSocketKind::Other, None)
        };
        out.push(DevToolsUnixSocket {
            socket_name: name.to_string(),
            kind,
            pid,
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpTarget {
    pub id: String,
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Parse a raw JSON array (or HTTP-framed `/json/list` payload) into [`CdpTarget`]s.
pub fn parse_cdp_targets(raw: &str) -> CoreResult<Vec<CdpTarget>> {
    let trimmed = raw.trim();
    let body = if trimmed.starts_with("HTTP/") {
        if let Some((_, b)) = trimmed.split_once("\r\n\r\n") {
            b.trim()
        } else if let Some((_, b)) = trimmed.split_once("\n\n") {
            b.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    serde_json::from_str::<Vec<CdpTarget>>(body).map_err(|e| {
        CoreError::coded(
            "CDP_PARSE_ERROR",
            format!("Failed to parse CDP /json/list targets: {e}"),
        )
    })
}

/// Runtime context passed to [`WebViewCdpPolicy`] before any CDP read is permitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebViewCdpContext {
    pub package: String,
    pub url: String,
    pub flag_secure: bool,
    /// Optional screen offset `(x, y)` of the enclosing WebView bounds.
    #[serde(default)]
    pub viewport_offset: (i32, i32),
}

/// Fail-closed policy governing read-only WebView CDP inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebViewCdpPolicy {
    pub blocked_package_prefixes: Vec<String>,
    pub sensitive_url_markers: Vec<String>,
    pub redact_pii: bool,
    pub max_elements: usize,
}

impl Default for WebViewCdpPolicy {
    fn default() -> Self {
        let mut blocked_package_prefixes: Vec<String> = DEFAULT_BLOCKED_PACKAGE_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        blocked_package_prefixes.extend(blocked_packages_from_env());
        Self {
            blocked_package_prefixes,
            sensitive_url_markers: DEFAULT_SENSITIVE_URL_MARKERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            redact_pii: true,
            max_elements: 250,
        }
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode_url_for_matching(raw: &str) -> String {
    let once = percent_decode_once(raw);
    let twice = percent_decode_once(&once);
    normalize_for_matching(&twice).to_ascii_lowercase()
}

fn is_sensitive_autocomplete(val: &str) -> bool {
    let lower = normalize_for_matching(val).trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower.split_whitespace().any(|tok| {
        tok.contains("password")
            || tok == "one-time-code"
            || tok.starts_with("cc-")
            || tok == "otp"
            || tok == "pin"
    })
}

fn item_is_contenteditable(item: &Value) -> bool {
    for key in ["contenteditable", "contentEditable"] {
        match item.get(key) {
            Some(Value::Bool(true)) => return true,
            Some(Value::String(s)) => {
                let l = s.trim().to_ascii_lowercase();
                if l.is_empty() || l == "true" || l == "plaintext-only" {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

impl WebViewCdpPolicy {
    /// Returns `true` if `package` matches any blocked financial/payment/auth package prefix.
    pub fn is_blocked_package(&self, package: &str) -> bool {
        let norm = normalize_for_matching(package).trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        self.blocked_package_prefixes.iter().any(|prefix| {
            let p = prefix.to_ascii_lowercase();
            norm == p || norm.starts_with(&format!("{p}.")) || norm.starts_with(&p)
        })
    }

    /// Returns the matched sensitive marker if `url` is empty, uses a non-`http(s)` scheme,
    /// or points at a login/payment/auth/banking page (after percent-decoding and including `#fragment`).
    pub fn matched_sensitive_url_marker(&self, url: &str) -> Option<String> {
        let norm = normalize_for_matching(url).trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Some("empty_url".to_string());
        }
        // Reject non-http(s) schemes (`file://`, `content://`, `data:`, `javascript:`, etc.).
        let without_scheme = if let Some(rest) = norm.strip_prefix("https://") {
            rest
        } else if let Some(rest) = norm.strip_prefix("http://") {
            rest
        } else {
            let scheme = norm
                .split_once(':')
                .map(|(s, _)| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("missing");
            return Some(format!("disallowed_scheme:{scheme}"));
        };

        let decoded_rest = percent_decode_url_for_matching(without_scheme);
        let (host_and_path, fragment) = decoded_rest
            .split_once('#')
            .unwrap_or((decoded_rest.as_str(), ""));
        let (host_path, query) = host_and_path.split_once('?').unwrap_or((host_and_path, ""));

        for marker in &self.sensitive_url_markers {
            let m = marker.to_ascii_lowercase();
            if m.contains('/') {
                if host_path.contains(&m) || fragment.contains(&m) || decoded_rest.contains(&m) {
                    return Some(marker.clone());
                }
                continue;
            }
            // Match on host labels, path segments, query tokens, AND `#fragment` SPA routes so
            // `/#/login`, `/#/checkout`, and `/%6cogin` are always caught.
            let token_match = host_path
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .chain(query.split(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
                .chain(fragment.split(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
                .any(|tok| {
                    if tok.is_empty() {
                        return false;
                    }
                    if tok == m {
                        return true;
                    }
                    // Catch numeric/prefix variants like `oauth2`, `signin2`, `banking`, `payments`, `passkeys`.
                    if m.len() >= 4 && (tok.starts_with(&m) || tok.ends_with(&m)) {
                        return true;
                    }
                    false
                });
            if token_match {
                return Some(marker.clone());
            }
        }
        None
    }

    /// Fail-closed check before reading any CDP data from a WebView.
    pub fn evaluate_context(&self, ctx: &WebViewCdpContext) -> CoreResult<()> {
        if ctx.flag_secure {
            return Err(CoreError::policy(
                "FLAG_SECURE_BLOCKED",
                "Refusing WebView CDP inspection while FLAG_SECURE is active.",
            ));
        }
        if self.is_blocked_package(&ctx.package) {
            return Err(CoreError::policy(
                "BLOCKED_SENSITIVE_APP",
                format!(
                    "Refusing WebView CDP inspection inside blocked sensitive package '{}'.",
                    ctx.package
                ),
            ));
        }
        if ctx.url.trim().is_empty() {
            return Err(CoreError::policy(
                "SENSITIVE_WEBVIEW_ORIGIN",
                "Refusing WebView CDP inspection with empty/unknown URL (fail-closed).",
            ));
        }
        if let Some(marker) = self.matched_sensitive_url_marker(&ctx.url) {
            return Err(CoreError::policy(
                "SENSITIVE_WEBVIEW_ORIGIN",
                format!("Refusing WebView CDP inspection on sensitive URL (matched '{marker}')."),
            ));
        }
        Ok(())
    }

    /// Filter `/json/list` targets, failing closed if the context itself is blocked and omitting
    /// any target whose URL is sensitive or non-page.
    pub fn filter_allowed_targets(
        &self,
        targets: &[CdpTarget],
        ctx: &WebViewCdpContext,
    ) -> CoreResult<Vec<CdpTarget>> {
        self.evaluate_context(ctx)?;
        let mut allowed = Vec::new();
        for t in targets {
            let ttype = t.target_type.to_ascii_lowercase();
            if !ttype.is_empty() && ttype != "page" && ttype != "webview" && ttype != "iframe" {
                continue;
            }
            if self.matched_sensitive_url_marker(&t.url).is_some() {
                continue;
            }
            allowed.push(t.clone());
        }
        Ok(allowed)
    }
}

fn cdp_ax_string(v: Option<&Value>) -> String {
    let Some(v) = v else {
        return String::new();
    };
    if let Some(s) = v.as_str() {
        return s.trim().to_string();
    }
    if let Some(s) = v.get("value").and_then(Value::as_str) {
        return s.trim().to_string();
    }
    String::new()
}

fn cdp_ax_bool_prop(props: &[Value], name: &str) -> bool {
    props.iter().any(|p| {
        p.get("name").and_then(Value::as_str) == Some(name)
            && p.get("value")
                .and_then(|v| v.get("value").or(Some(v)))
                .and_then(Value::as_bool)
                .unwrap_or(false)
    })
}

fn cdp_ax_str_prop(props: &[Value], name: &str) -> Option<String> {
    props.iter().find_map(|p| {
        if p.get("name").and_then(Value::as_str) == Some(name) {
            let s = cdp_ax_string(p.get("value"));
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    })
}

fn is_password_ax_node(role: &str, name: &str, description: &str, props: &[Value]) -> bool {
    let role_l = role.to_ascii_lowercase();
    if role_l.contains("password") {
        return true;
    }
    for key in ["inputType", "type", "autocomplete", "roleDescription"] {
        if let Some(val) = cdp_ax_str_prop(props, key) {
            let vl = val.to_ascii_lowercase();
            if vl.contains("password")
                || vl.contains("current-password")
                || vl.contains("new-password")
                || vl.contains("one-time-code")
                || vl.starts_with("cc-")
            {
                return true;
            }
        }
    }
    if cdp_ax_bool_prop(props, "password") || cdp_ax_bool_prop(props, "isPassword") {
        return true;
    }
    if matches!(
        role_l.as_str(),
        "textbox" | "textfield" | "input" | "searchbox"
    ) && (is_credential_context(name) || is_credential_context(description))
    {
        return true;
    }
    false
}

fn normalize_cdp_role(raw_role: &str) -> String {
    match raw_role.trim().to_ascii_lowercase().as_str() {
        "button" | "togglebutton" | "menubutton" => "button".into(),
        "link" => "link".into(),
        "textbox" | "textfield" | "searchbox" | "combobox" | "spinbutton" | "password" => {
            "input".into()
        }
        "checkbox" => "checkbox".into(),
        "switch" => "switch".into(),
        "radio" | "radiobutton" => "radio".into(),
        "tab" => "tab".into(),
        "menuitem" | "menuitemcheckbox" | "menuitemradio" => "menuitem".into(),
        "heading" => "heading".into(),
        "image" | "img" => "image".into(),
        "statictext" | "inlinetextbox" | "paragraph" => "text".into(),
        other if !other.is_empty() => other.to_string(),
        _ => "element".into(),
    }
}

fn parse_cdp_bounds(node: &Value, offset: (i32, i32)) -> BBox {
    let b = node.get("bounds").or_else(|| node.get("boundingBox"));
    if let Some(obj) = b.and_then(Value::as_object) {
        let x = obj.get("x").and_then(Value::as_f64).unwrap_or(0.0).round() as i32 + offset.0;
        let y = obj.get("y").and_then(Value::as_f64).unwrap_or(0.0).round() as i32 + offset.1;
        let w = obj
            .get("width")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .round()
            .max(0.0) as i32;
        let h = obj
            .get("height")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .round()
            .max(0.0) as i32;
        return BBox {
            x,
            y,
            width: w,
            height: h,
        };
    }
    BBox {
        x: offset.0,
        y: offset.1,
        width: 0,
        height: 0,
    }
}

fn sanitize_cdp_text(raw: &str, is_password: bool, redact_pii: bool) -> String {
    if is_password {
        return "[REDACTED:CREDENTIAL]".to_string();
    }
    if !redact_pii {
        return raw.to_string();
    }
    redact_text(raw, false, RedactionMode::Irreversible, None).0
}

/// Convert CDP `Accessibility.getFullAXTree` JSON into policy-gated, password- and PII-redacted
/// [`UiElement`]s.
pub fn extract_cdp_ax_elements(
    ax_tree_json: &str,
    policy: &WebViewCdpPolicy,
    ctx: &WebViewCdpContext,
) -> CoreResult<Vec<UiElement>> {
    policy.evaluate_context(ctx)?;
    let root: Value = serde_json::from_str(ax_tree_json).map_err(|e| {
        CoreError::coded(
            "CDP_PARSE_ERROR",
            format!("Failed to parse CDP Accessibility.getFullAXTree JSON: {e}"),
        )
    })?;
    let nodes = root
        .get("result")
        .and_then(|r| r.get("nodes"))
        .or_else(|| root.get("nodes"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CoreError::coded("CDP_PARSE_ERROR", "CDP AXTree JSON missing `nodes` array.")
        })?;

    let mut elements = Vec::new();
    let mut seq = 1usize;

    for node in nodes {
        if elements.len() >= policy.max_elements {
            break;
        }
        if node
            .get("ignored")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let raw_role = cdp_ax_string(node.get("role"));
        if matches!(
            raw_role.to_ascii_lowercase().as_str(),
            "" | "none" | "generic" | "rootwebarea" | "webarea" | "ignored"
        ) {
            continue;
        }
        let props = node
            .get("properties")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if cdp_ax_bool_prop(props, "hidden") {
            continue;
        }

        let name = cdp_ax_string(node.get("name"));
        let value = cdp_ax_string(node.get("value"));
        let desc = cdp_ax_string(node.get("description"));
        let is_pw = is_password_ax_node(&raw_role, &name, &desc, props);

        let raw_label = if is_pw {
            // Never return password value; mask completely.
            String::new()
        } else if !name.is_empty() && !value.is_empty() && value != name {
            format!("{name}: {value}")
        } else if !name.is_empty() {
            name
        } else if !value.is_empty() {
            value
        } else {
            desc
        };

        let label = sanitize_cdp_text(&raw_label, is_pw, policy.redact_pii);
        if label.trim().is_empty() {
            continue;
        }

        let role = normalize_cdp_role(&raw_role);
        let clickable = matches!(
            role.as_str(),
            "button" | "link" | "input" | "checkbox" | "switch" | "radio" | "tab" | "menuitem"
        ) || cdp_ax_bool_prop(props, "focusable");
        let disabled = cdp_ax_bool_prop(props, "disabled");
        let focused = cdp_ax_bool_prop(props, "focused");
        let selected = cdp_ax_bool_prop(props, "selected");
        let checked = cdp_ax_bool_prop(props, "checked")
            || cdp_ax_str_prop(props, "checked")
                .map(|s| s.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
        let bounds = parse_cdp_bounds(node, ctx.viewport_offset);
        let center = (bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
        let resource_id = node
            .get("backendDOMNodeId")
            .and_then(Value::as_i64)
            .map(|id| format!("dom:{id}"));

        elements.push(UiElement {
            element_ref: format!("@w{seq}"),
            label,
            role,
            source: "webview_cdp".to_string(),
            bounds,
            center,
            resource_id,
            package: (!ctx.package.is_empty()).then(|| ctx.package.clone()),
            clickable,
            enabled: !disabled,
            confidence: Some(1.0),
            focused,
            selected,
            checked,
        });
        seq += 1;
    }

    Ok(elements)
}

/// Convert a read-only CDP DOM snapshot JSON array (e.g. `[{tag, type, role, label, value, x, y, width, height}]`)
/// into policy-gated, password- and PII-redacted [`UiElement`]s.
pub fn extract_cdp_dom_elements(
    dom_snapshot_json: &str,
    policy: &WebViewCdpPolicy,
    ctx: &WebViewCdpContext,
) -> CoreResult<Vec<UiElement>> {
    policy.evaluate_context(ctx)?;
    let root: Value = serde_json::from_str(dom_snapshot_json).map_err(|e| {
        CoreError::coded(
            "CDP_PARSE_ERROR",
            format!("Failed to parse CDP DOM snapshot JSON: {e}"),
        )
    })?;
    let items = root
        .as_array()
        .or_else(|| root.get("elements").and_then(Value::as_array))
        .or_else(|| {
            root.get("result")
                .and_then(|r| r.get("result"))
                .and_then(|r| r.get("value"))
                .and_then(Value::as_array)
        })
        .ok_or_else(|| {
            CoreError::coded(
                "CDP_PARSE_ERROR",
                "CDP DOM snapshot missing elements array.",
            )
        })?;

    let mut elements = Vec::new();
    let mut seq = 1usize;

    for item in items {
        if elements.len() >= policy.max_elements {
            break;
        }
        let tag = item
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let input_type = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let raw_role = item
            .get("role")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(if tag == "a" {
                "link"
            } else if tag == "button" {
                "button"
            } else if tag == "input" || tag == "textarea" {
                "textbox"
            } else {
                "text"
            });
        let label_raw = item
            .get("label")
            .or_else(|| item.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let val_raw = item
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let is_editable = tag == "input"
            || tag == "textarea"
            || item_is_contenteditable(item)
            || matches!(
                raw_role.to_ascii_lowercase().as_str(),
                "textbox" | "textfield" | "searchbox" | "input"
            );
        let id_raw = item.get("id").and_then(Value::as_str).unwrap_or("").trim();
        let name_raw = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let placeholder_raw = item
            .get("placeholder")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let aria_label_raw = item
            .get("ariaLabel")
            .or_else(|| item.get("aria-label"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let autocomplete_sensitive = item
            .get("autocomplete")
            .and_then(Value::as_str)
            .is_some_and(is_sensitive_autocomplete);
        let is_pw = input_type == "password"
            || autocomplete_sensitive
            || (is_editable
                && (is_credential_context(label_raw)
                    || is_credential_context(id_raw)
                    || is_credential_context(name_raw)
                    || is_credential_context(placeholder_raw)
                    || is_credential_context(aria_label_raw)));

        let combined = if is_pw {
            String::new()
        } else if !label_raw.is_empty() && !val_raw.is_empty() && val_raw != label_raw {
            format!("{label_raw}: {val_raw}")
        } else if !label_raw.is_empty() {
            label_raw.to_string()
        } else {
            val_raw.to_string()
        };

        let label = sanitize_cdp_text(&combined, is_pw, policy.redact_pii);
        if label.trim().is_empty() {
            continue;
        }
        let x = item.get("x").and_then(Value::as_f64).unwrap_or(0.0).round() as i32
            + ctx.viewport_offset.0;
        let y = item.get("y").and_then(Value::as_f64).unwrap_or(0.0).round() as i32
            + ctx.viewport_offset.1;
        let w = item
            .get("width")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .round()
            .max(0.0) as i32;
        let h = item
            .get("height")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .round()
            .max(0.0) as i32;
        let role = normalize_cdp_role(raw_role);
        let disabled = item
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let clickable = matches!(
            role.as_str(),
            "button" | "link" | "input" | "checkbox" | "switch" | "radio" | "tab"
        );

        elements.push(UiElement {
            element_ref: format!("@w{seq}"),
            label,
            role,
            source: "webview_cdp_dom".to_string(),
            bounds: BBox {
                x,
                y,
                width: w,
                height: h,
            },
            center: (x + w / 2, y + h / 2),
            resource_id: item.get("id").and_then(Value::as_str).map(str::to_string),
            package: (!ctx.package.is_empty()).then(|| ctx.package.clone()),
            clickable,
            enabled: !disabled,
            confidence: Some(1.0),
            focused: item
                .get("focused")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            selected: item
                .get("selected")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            checked: item
                .get("checked")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
        seq += 1;
    }

    Ok(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_devtools_abstract_sockets_from_proc_net_unix() {
        let sample = "\
Num       RefCount Protocol Flags    Type St Inode Path
00000000: 00000002 00000000 00010000 0001 01 12345 @webview_devtools_remote_4321
00000001: 00000002 00000000 00010000 0001 01 12346 @webview_devtools_remote_4321
00000002: 00000002 00000000 00010000 0001 01 12347 @chrome_devtools_remote
00000003: 00000002 00000000 00010000 0001 01 12348 @chromium_devtools_remote_9876
00000004: 00000002 00000000 00010000 0001 01 12349 @jdwp-control
00000005: 00000002 00000000 00010000 0001 01 12350 @bad;devtools_remote_1
";
        let sockets = parse_devtools_unix_sockets(sample);
        assert_eq!(sockets.len(), 3);
        assert_eq!(sockets[0].socket_name, "webview_devtools_remote_4321");
        assert_eq!(sockets[0].kind, DevToolsSocketKind::WebView);
        assert_eq!(sockets[0].pid, Some(4321));
        assert_eq!(sockets[1].socket_name, "chrome_devtools_remote");
        assert_eq!(sockets[1].kind, DevToolsSocketKind::Chrome);
        assert_eq!(sockets[1].pid, None);
        assert_eq!(sockets[2].socket_name, "chromium_devtools_remote_9876");
        assert_eq!(sockets[2].kind, DevToolsSocketKind::Chromium);
        assert_eq!(sockets[2].pid, Some(9876));
    }

    #[test]
    fn parses_cdp_targets_and_filters_sensitive_origins() {
        let http_payload = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[\
            {\"id\":\"1\",\"type\":\"page\",\"title\":\"Docs\",\"url\":\"https://docs.example.com/guide\",\"webSocketDebuggerUrl\":\"ws://localhost:9222/devtools/page/1\"},\
            {\"id\":\"2\",\"type\":\"page\",\"title\":\"Sign In\",\"url\":\"https://accounts.example.com/oauth2/signin\",\"webSocketDebuggerUrl\":\"ws://localhost:9222/devtools/page/2\"},\
            {\"id\":\"3\",\"type\":\"page\",\"title\":\"Checkout\",\"url\":\"https://shop.example.com/checkout/pay\",\"webSocketDebuggerUrl\":\"ws://localhost:9222/devtools/page/3\"},\
            {\"id\":\"4\",\"type\":\"service_worker\",\"title\":\"SW\",\"url\":\"https://docs.example.com/sw.js\"}\
        ]";
        let targets = parse_cdp_targets(http_payload).unwrap();
        assert_eq!(targets.len(), 4);

        let policy = WebViewCdpPolicy::default();
        let ctx = WebViewCdpContext {
            package: "com.example.reader".into(),
            url: "https://docs.example.com/guide".into(),
            flag_secure: false,
            viewport_offset: (0, 0),
        };
        let allowed = policy.filter_allowed_targets(&targets, &ctx).unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].id, "1");
    }

    #[test]
    fn policy_fails_closed_on_flag_secure_blocked_packages_and_sensitive_urls() {
        let policy = WebViewCdpPolicy::default();

        // FLAG_SECURE refused
        let err = policy
            .evaluate_context(&WebViewCdpContext {
                package: "com.example.reader".into(),
                url: "https://example.com/article".into(),
                flag_secure: true,
                viewport_offset: (0, 0),
            })
            .unwrap_err();
        assert_eq!(err.code(), "FLAG_SECURE_BLOCKED");

        // Default policy has no hardcoded app blocklist (autonomy by default).
        assert!(policy.blocked_package_prefixes.is_empty());
        policy
            .evaluate_context(&WebViewCdpContext {
                package: "viva.republica.toss".into(),
                url: "https://example.com/help".into(),
                flag_secure: false,
                viewport_offset: (0, 0),
            })
            .unwrap();

        // Explicit user opt-in blocked_package_prefixes still fails closed with BLOCKED_SENSITIVE_APP.
        let opt_in_policy = WebViewCdpPolicy {
            blocked_package_prefixes: vec![
                "viva.republica.toss".into(),
                "com.kakaobank.".into(),
                "com.paypal.".into(),
                "com.google.android.apps.walletnfcrel".into(),
            ],
            ..Default::default()
        };
        for pkg in [
            "viva.republica.toss",
            "com.kakaobank.channel",
            "com.paypal.android.p2pmobile",
            "com.google.android.apps.walletnfcrel",
        ] {
            let err = opt_in_policy
                .evaluate_context(&WebViewCdpContext {
                    package: pkg.into(),
                    url: "https://example.com/help".into(),
                    flag_secure: false,
                    viewport_offset: (0, 0),
                })
                .unwrap_err();
            assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "pkg={pkg}");
        }

        // Sensitive origins/paths refused
        for url in [
            "https://example.com/login",
            "https://auth.example.com/oauth/authorize",
            "https://shop.example.com/checkout",
            "https://pay.example.com/wallet",
            "https://example.com/passkey/verify",
            "https://example.com/settings/2fa",
        ] {
            let err = policy
                .evaluate_context(&WebViewCdpContext {
                    package: "com.example.reader".into(),
                    url: url.into(),
                    flag_secure: false,
                    viewport_offset: (0, 0),
                })
                .unwrap_err();
            assert_eq!(err.code(), "SENSITIVE_WEBVIEW_ORIGIN", "url={url}");
        }

        // Benign page succeeds
        policy
            .evaluate_context(&WebViewCdpContext {
                package: "com.example.reader".into(),
                url: "https://news.example.com/articles/display-settings".into(),
                flag_secure: false,
                viewport_offset: (0, 0),
            })
            .unwrap();
    }

    #[test]
    fn chrome_inline_text_boxes_are_extracted_as_text() {
        let policy = WebViewCdpPolicy::default();
        let ctx = WebViewCdpContext {
            package: "com.example.reader".into(),
            url: "https://example.com/article".into(),
            flag_secure: false,
            viewport_offset: (0, 0),
        };
        // Blink's Accessibility agent emits the internal role name (no `k` enum prefix).
        let nodes = r#"{"result":{"nodes":[{"nodeId":"8","ignored":false,
            "role":{"type":"internalRole","value":"InlineTextBox"},
            "name":{"type":"computedString","value":"Article summary"},
            "bounds":{"x":20,"y":40,"width":200,"height":18}}]}}"#;
        let elements = extract_cdp_ax_elements(nodes, &policy, &ctx).unwrap();
        assert_eq!(elements.len(), 1);
        assert_eq!(elements[0].role, "text");
        assert!(!elements[0].clickable);
    }

    #[test]
    fn extract_cdp_ax_and_dom_redact_passwords_and_pii() {
        let policy = WebViewCdpPolicy::default();
        let ctx = WebViewCdpContext {
            package: "com.example.reader".into(),
            url: "https://example.com/profile".into(),
            flag_secure: false,
            viewport_offset: (0, 120),
        };

        let ax_json = r#"{
            "result": {
                "nodes": [
                    {
                        "nodeId": "1",
                        "ignored": false,
                        "role": {"type": "role", "value": "RootWebArea"},
                        "name": {"type": "computedString", "value": "Profile"}
                    },
                    {
                        "nodeId": "2",
                        "ignored": false,
                        "backendDOMNodeId": 42,
                        "role": {"type": "role", "value": "button"},
                        "name": {"type": "computedString", "value": "Save Settings"},
                        "bounds": {"x": 20, "y": 40, "width": 200, "height": 60},
                        "properties": [{"name": "focusable", "value": {"value": true}}]
                    },
                    {
                        "nodeId": "3",
                        "ignored": false,
                        "role": {"type": "role", "value": "textbox"},
                        "name": {"type": "computedString", "value": "Password"},
                        "value": {"type": "string", "value": "SuperSecretPass99!"},
                        "bounds": {"x": 20, "y": 120, "width": 300, "height": 50},
                        "properties": [{"name": "inputType", "value": {"value": "password"}}]
                    },
                    {
                        "nodeId": "4",
                        "ignored": false,
                        "role": {"type": "role", "value": "StaticText"},
                        "name": {"type": "computedString", "value": "Contact alice@example.com or 010-1234-5678"},
                        "bounds": {"x": 20, "y": 200, "width": 400, "height": 40}
                    }
                ]
            }
        }"#;

        let elems = extract_cdp_ax_elements(ax_json, &policy, &ctx).unwrap();
        assert_eq!(elems.len(), 3);
        assert_eq!(elems[0].element_ref, "@w1");
        assert_eq!(elems[0].role, "button");
        assert_eq!(elems[0].label, "Save Settings");
        assert_eq!(
            elems[0].bounds,
            BBox {
                x: 20,
                y: 160,
                width: 200,
                height: 60
            }
        );
        assert_eq!(elems[0].resource_id.as_deref(), Some("dom:42"));

        // Password field MUST NOT leak value
        assert_eq!(elems[1].role, "input");
        assert_eq!(elems[1].label, "[REDACTED:CREDENTIAL]");
        assert!(!elems[1].label.contains("SuperSecretPass99!"));

        // Email and Korean phone MUST be redacted
        assert!(!elems[2].label.contains("alice@example.com"));
        assert!(!elems[2].label.contains("010-1234-5678"));
        assert!(elems[2].label.contains("[REDACTED:"));

        // DOM snapshot also redacts <input type="password"> and PII
        let dom_json = r#"[
            {"tag":"input","type":"password","label":"PIN","value":"987654","x":10,"y":10,"width":200,"height":40},
            {"tag":"a","label":"Email bob@corp.org","x":10,"y":70,"width":200,"height":40}
        ]"#;
        let dom_elems = extract_cdp_dom_elements(dom_json, &policy, &ctx).unwrap();
        assert_eq!(dom_elems.len(), 2);
        assert_eq!(dom_elems[0].label, "[REDACTED:CREDENTIAL]");
        assert!(!dom_elems[0].label.contains("987654"));
        assert!(!dom_elems[1].label.contains("bob@corp.org"));
    }

    #[test]
    fn policy_blocks_empty_url_non_http_schemes_fragments_and_percent_encoding() {
        let policy = WebViewCdpPolicy::default();
        for bad_url in [
            "",
            "   ",
            "file:///data/local/tmp/secret.html",
            "content://com.android.providers.downloads/1",
            "data:text/html,<script>alert(1)</script>",
            "javascript:alert(1)",
            "https://spa.example.com/#/login",
            "https://spa.example.com/#/checkout/card",
            "https://example.com/%6cogin",
            "https://example.com/%256cogin",
            "https://example.com/app?next=%2Fsignin",
        ] {
            let err = policy
                .evaluate_context(&WebViewCdpContext {
                    package: "com.example.reader".into(),
                    url: bad_url.into(),
                    flag_secure: false,
                    viewport_offset: (0, 0),
                })
                .unwrap_err();
            assert_eq!(
                err.code(),
                "SENSITIVE_WEBVIEW_ORIGIN",
                "expected refusal for url={bad_url:?}"
            );
            assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);
        }
    }

    #[test]
    fn extract_cdp_dom_redacts_id_name_autocomplete_textarea_and_contenteditable() {
        let policy = WebViewCdpPolicy::default();
        let ctx = WebViewCdpContext {
            package: "com.example.reader".into(),
            url: "https://example.com/profile".into(),
            flag_secure: false,
            viewport_offset: (0, 0),
        };
        let dom_json = r#"[
            {"tag":"input","type":"text","id":"user_password","value":"topsecret1","x":0,"y":0,"width":100,"height":40},
            {"tag":"input","type":"text","name":"card_cvv","value":"739","x":0,"y":50,"width":100,"height":40},
            {"tag":"input","type":"text","autocomplete":"one-time-code","value":"884920","x":0,"y":100,"width":100,"height":40},
            {"tag":"input","type":"text","autocomplete":"cc-number","value":"4111222233334444","x":0,"y":150,"width":100,"height":40},
            {"tag":"textarea","name":"api_key","value":"sk-raw-secret","x":0,"y":200,"width":100,"height":40},
            {"tag":"div","contenteditable":"true","id":"passwd_editor","value":"hunter2","x":0,"y":250,"width":100,"height":40}
        ]"#;
        let elems = extract_cdp_dom_elements(dom_json, &policy, &ctx).unwrap();
        assert_eq!(elems.len(), 6);
        for (i, el) in elems.iter().enumerate() {
            assert_eq!(
                el.label, "[REDACTED:CREDENTIAL]",
                "element #{i} was not redacted: {el:?}"
            );
        }
    }
}
