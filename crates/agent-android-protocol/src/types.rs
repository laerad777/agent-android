//! Shared protocol data types for Android ADB, dumpsys, Accessibility trees, and input.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Transport classification for an Android ADB serial.
pub fn classify_transport(serial: &str) -> String {
    let trimmed = serial.trim();
    if trimmed.starts_with("emulator-") {
        return "emulator".into();
    }
    if trimmed.starts_with("usb:") {
        return "usb".into();
    }
    if trimmed.starts_with("transport_id:") {
        return "transport_id".into();
    }
    if trimmed.contains("_adb-tls-") || trimmed.contains("._tcp") {
        return "mdns_wifi".into();
    }
    if trimmed.contains(':') {
        return "wifi".into();
    }
    "usb".into()
}

/// Discovered Android ADB device entry from `adb devices -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
    pub transport: String,
    pub model: Option<String>,
    pub product: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
    pub usb: Option<String>,
    /// Android Virtual Device name for emulator serials (`adb emu avd name`), when known.
    #[serde(default)]
    pub avd_name: Option<String>,
}

impl AdbDevice {
    pub fn is_online(&self) -> bool {
        self.state == "device"
    }
}

/// Discovered Wireless Debugging mDNS service entry from `adb mdns services`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsService {
    pub instance: String,
    pub service_type: String,
    pub endpoint: String,
}

/// Physical screen geometry and density scale.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScreenGeometry {
    pub width: u32,
    pub height: u32,
    pub density_dpi: u32,
    pub point_width: u32,
    pub point_height: u32,
    pub scale: f64,
    pub orientation: Orientation,
    pub rotation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Orientation {
    Portrait,
    Landscape,
}

impl ScreenGeometry {
    pub fn new(width: u32, height: u32, density_dpi: u32, rotation: u32) -> Self {
        let dpi = density_dpi.max(1);
        let scale = f64::from(dpi) / 160.0;
        let point_width = (f64::from(width) / scale).round().max(1.0) as u32;
        let point_height = (f64::from(height) / scale).round().max(1.0) as u32;
        let orientation = if width > height {
            Orientation::Landscape
        } else {
            Orientation::Portrait
        };
        Self {
            width,
            height,
            density_dpi: dpi,
            point_width,
            point_height,
            scale: (scale * 1000.0).round() / 1000.0,
            orientation,
            rotation,
        }
    }
}

/// Installed Android application entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInfo {
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_path: Option<String>,
    pub is_system: bool,
}

/// Axis-aligned pixel bounding box for an Accessibility node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl AxBounds {
    pub fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width: width.max(0),
            height: height.max(0),
        }
    }

    pub fn x2(&self) -> i32 {
        self.x.saturating_add(self.width)
    }

    pub fn y2(&self) -> i32 {
        self.y.saturating_add(self.height)
    }

    pub fn center(&self) -> (i32, i32) {
        (
            self.x.saturating_add(self.width / 2),
            self.y.saturating_add(self.height / 2),
        )
    }

    pub fn area(&self) -> i64 {
        i64::from(self.width.max(0)) * i64::from(self.height.max(0))
    }

    pub fn contains(&self, other: &Self, tolerance: i32) -> bool {
        other.x >= self.x.saturating_sub(tolerance)
            && other.y >= self.y.saturating_sub(tolerance)
            && other.x2() <= self.x2().saturating_add(tolerance)
            && other.y2() <= self.y2().saturating_add(tolerance)
    }

    /// Half-open point containment test (`x <= px < x2`, `y <= py < y2`).
    pub fn contains_point(&self, px: i32, py: i32) -> bool {
        px >= self.x && py >= self.y && px < self.x2() && py < self.y2()
    }

    /// Smallest box covering both `self` and `other`.
    pub fn union(&self, other: &Self) -> Self {
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = self.x2().max(other.x2());
        let y2 = self.y2().max(other.y2());
        Self::new(x1, y1, x2.saturating_sub(x1), y2.saturating_sub(y1))
    }

    pub fn iou(&self, other: &Self) -> f64 {
        let ix1 = self.x.max(other.x);
        let iy1 = self.y.max(other.y);
        let ix2 = self.x2().min(other.x2());
        let iy2 = self.y2().min(other.y2());
        if ix2 <= ix1 || iy2 <= iy1 {
            return 0.0;
        }
        let inter = (i64::from(ix2) - i64::from(ix1)) * (i64::from(iy2) - i64::from(iy1));
        let union = self.area() + other.area() - inter;
        if union > 0 {
            inter as f64 / union as f64
        } else {
            0.0
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Normalized Android UIAutomator / Helper DEX accessibility node.
///
/// Only `PartialEq` is derived (not `Eq`) because the `range_*` fields are `f64`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AxNode {
    /// Not zero when text of the node was hidden from output: a keyed digest of the name it had,
    /// so that nodes which read alike after masking are still told apart. Never serialized.
    #[serde(skip)]
    pub masked_identity: u64,
    /// Set on a hidden node when the screen was a sensitive one before anything was hidden.
    #[serde(skip)]
    pub masked_on_sensitive: bool,
    #[serde(rename = "ref")]
    pub element_ref: Option<String>,
    pub index: i32,
    pub package: String,
    pub class_name: String,
    pub role: String,
    pub text: String,
    pub content_desc: String,
    pub label: String,
    pub resource_id: String,
    pub hint: String,
    pub bounds: AxBounds,
    pub clickable: bool,
    pub long_clickable: bool,
    pub enabled: bool,
    pub focused: bool,
    pub selected: bool,
    pub checked: bool,
    pub scrollable: bool,
    pub password: bool,
    pub depth: usize,
    pub child_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub checkable: bool,
    /// `AccessibilityNodeInfo.getStateDescription()` (e.g. "On", "50 percent").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state_desc: String,
    /// `AccessibilityNodeInfoCompat` role description extra (e.g. "Tab", "Heading").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_desc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drawing_order: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_layer: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_bounds: Option<AxBounds>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_scroll_forward: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_scroll_backward: bool,
    /// Accessibility error text (e.g. form validation message).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_current: Option<f64>,
    /// Label text of the node referenced by `getLabeledBy()`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub labeled_by: String,
    /// Chromium / WebView ARIA role (`chromeRole`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub web_role: String,
    /// WebView link target URL (`targetUrl`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_actions: Vec<String>,
    /// Dot-separated child-index path from the window root (e.g. `0.2.1`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub index_path: String,
    /// Node belongs to an input-method (soft keyboard) window/package.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_ime: bool,
    /// Z-order aware hit-test result: a tap at `center()` is expected to reach this node.
    #[serde(default)]
    pub tappable: bool,
    /// Developer test identifier (React Native `testID`, Compose `testTag`, Flutter `Key`).
    #[serde(default, alias = "testTag", skip_serializing_if = "Option::is_none")]
    pub test_tag: Option<String>,
    /// `AccessibilityNodeInfo.isFocusable()` (input focus, not accessibility focus).
    #[serde(default, skip_serializing_if = "is_false")]
    pub focusable: bool,
    /// `AccessibilityNodeInfo.isHeading()`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heading: bool,
    /// `AccessibilityNodeInfo.isScreenReaderFocusable()`.
    #[serde(
        default,
        alias = "screenReaderFocusable",
        skip_serializing_if = "is_false"
    )]
    pub screen_reader_focusable: bool,
    /// `AccessibilityNodeInfo.isImportantForAccessibility()` when reported.
    #[serde(
        default,
        alias = "importantForAccessibility",
        alias = "importantForA11y",
        alias = "important_for_accessibility",
        skip_serializing_if = "Option::is_none"
    )]
    pub important_for_a11y: Option<bool>,
    /// `AccessibilityNodeInfo.getTooltipText()`.
    #[serde(
        default,
        alias = "tooltipText",
        skip_serializing_if = "Option::is_none"
    )]
    pub tooltip_text: Option<String>,
    /// `AccessibilityNodeInfo.getPaneTitle()` (accessibility pane / window title).
    #[serde(default, alias = "paneTitle", skip_serializing_if = "Option::is_none")]
    pub pane_title: Option<String>,
    /// `AccessibilityNodeInfo.getUniqueId()` (API 33+).
    #[serde(default, alias = "uniqueId", skip_serializing_if = "Option::is_none")]
    pub unique_id: Option<String>,
    /// Node exposes `ACTION_CLICK` (even when `clickable` is not reported).
    #[serde(default, alias = "actionClick", skip_serializing_if = "is_false")]
    pub action_click: bool,
}

impl AxNode {
    /// Node can receive a click or long click (`clickable`, `long_clickable` or `ACTION_CLICK`).
    pub fn is_click_target(&self) -> bool {
        self.clickable || self.long_clickable || self.action_click
    }

    pub fn is_interactive(&self) -> bool {
        self.clickable
            || self.long_clickable
            || self.action_click
            || self.screen_reader_focusable
            || self.checkable
            || self.scrollable
            || self.focused
            || self.checked
            || matches!(
                self.role.as_str(),
                "button"
                    | "input"
                    | "checkbox"
                    | "radio"
                    | "toggle"
                    | "tab"
                    | "slider"
                    | "spinner"
                    | "link"
                    | "menuitem"
                    | "search"
            )
    }

    pub fn center(&self) -> (i32, i32) {
        self.bounds.center()
    }
}

/// Map a role-description / ARIA role string (React Native `accessibilityRole`, Compose
/// `Role`, Chromium `chromeRole`, `roleDescription`) to a normalized role.
///
/// Returns `None` for unrecognized or purely informational values (e.g. `staticText`).
pub fn role_from_hint(hint: &str) -> Option<&'static str> {
    let key: String = hint
        .chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-' | '.'))
        .flat_map(char::to_lowercase)
        .collect();
    Some(match key.as_str() {
        "button" | "imagebutton" | "pushbutton" => "button",
        "link" | "hyperlink" => "link",
        "checkbox" | "checkedtextview" => "checkbox",
        "radio" | "radiobutton" => "radio",
        "switch" | "toggle" | "togglebutton" => "toggle",
        "tab" | "tablist" | "tabbar" => "tab",
        "image" | "img" | "imageview" | "graphic" => "image",
        "header" | "heading" => "header",
        "search" | "searchbox" | "searchfield" => "search",
        "textbox" | "textfield" | "edittext" | "editbox" | "input" | "textinput" => "input",
        "combobox" | "dropdownlist" | "dropdown" | "spinner" | "spinbutton" => "spinner",
        "slider" | "adjustable" | "seekbar" => "slider",
        "progressbar" | "progress" => "progress",
        "menuitem" | "menuitemcheckbox" | "menuitemradio" => "menuitem",
        "list" | "listbox" | "grid" => "list",
        _ => return None,
    })
}

/// Like [`normalize_role`], but a generic class (`View`, `ViewGroup`, `FrameLayout`, plain
/// `TextView`/`ImageView` or an unknown custom class) is refined by the node's `web_role`
/// (Chromium ARIA role) or `role_desc` (React Native `accessibilityRole`, Compose `Role`).
/// Specific widget classes (e.g. `Button`, `EditText`) are never overridden.
pub fn normalize_role_with_hints(class_name: &str, role_desc: &str, web_role: &str) -> String {
    let base = normalize_role(class_name);
    let generic = matches!(base.as_str(), "container" | "unknown" | "text" | "image")
        || !is_known_role(&base);
    if !generic {
        return base;
    }
    [web_role, role_desc]
        .iter()
        .find_map(|h| role_from_hint(h))
        .map_or(base, str::to_string)
}

fn is_known_role(role: &str) -> bool {
    matches!(
        role,
        "button"
            | "input"
            | "checkbox"
            | "radio"
            | "toggle"
            | "text"
            | "image"
            | "webview"
            | "list"
            | "slider"
            | "spinner"
            | "tab"
            | "progress"
            | "container"
            | "unknown"
    )
}

/// Normalize an Android View/Widget class name to a cross-platform role string.
pub fn normalize_role(class_name: &str) -> String {
    let cleaned = class_name.trim();
    if cleaned.is_empty() {
        return "unknown".into();
    }
    let short = cleaned.rsplit('.').next().unwrap_or(cleaned);
    let inner = short.rsplit('$').next().unwrap_or(short);
    match inner {
        "Button"
        | "ImageButton"
        | "AppCompatButton"
        | "AppCompatImageButton"
        | "MaterialButton"
        | "FloatingActionButton"
        | "ExtendedFloatingActionButton" => {
            return "button".into();
        }
        "EditText"
        | "AppCompatEditText"
        | "TextInputEditText"
        | "AutoCompleteTextView"
        | "MultiAutoCompleteTextView" => return "input".into(),
        "CheckBox" | "AppCompatCheckBox" | "MaterialCheckBox" | "CheckedTextView" => {
            return "checkbox".into();
        }
        "RadioButton" | "AppCompatRadioButton" | "MaterialRadioButton" => return "radio".into(),
        "Switch" | "SwitchCompat" | "MaterialSwitch" | "ToggleButton" => return "toggle".into(),
        "TextView" | "AppCompatTextView" | "MaterialTextView" => return "text".into(),
        "ImageView" | "AppCompatImageView" => return "image".into(),
        "WebView" => return "webview".into(),
        "RecyclerView"
        | "ListView"
        | "ScrollView"
        | "HorizontalScrollView"
        | "NestedScrollView"
        | "GridView"
        | "ViewPager"
        | "ViewPager2" => return "list".into(),
        "SeekBar" | "AppCompatSeekBar" | "Slider" | "RangeSlider" => return "slider".into(),
        "Spinner" | "AppCompatSpinner" => return "spinner".into(),
        "TabWidget" | "TabLayout" | "TabView" => return "tab".into(),
        "ProgressBar" => return "progress".into(),
        "FrameLayout" | "LinearLayout" | "RelativeLayout" | "ConstraintLayout"
        | "CoordinatorLayout" | "ViewGroup" | "View" => return "container".into(),
        _ => {}
    }

    if inner.ends_with("EditText") || inner.ends_with("AutoCompleteTextView") {
        "input".into()
    } else if inner.ends_with("CheckBox") {
        "checkbox".into()
    } else if inner.ends_with("RadioButton") {
        "radio".into()
    } else if inner.ends_with("Switch")
        || inner.ends_with("SwitchCompat")
        || inner.ends_with("ToggleButton")
    {
        "toggle".into()
    } else if inner.ends_with("ImageButton") || inner.ends_with("Button") {
        "button".into()
    } else if inner.ends_with("WebView") {
        "webview".into()
    } else if inner.ends_with("RecyclerView")
        || inner.ends_with("ListView")
        || inner.ends_with("ScrollView")
        || inner.ends_with("GridView")
        || inner.ends_with("ViewPager")
        || inner.ends_with("ViewPager2")
    {
        "list".into()
    } else if inner.ends_with("TabWidget") || inner.ends_with("TabView") {
        "tab".into()
    } else if inner.ends_with("ImageView") {
        "image".into()
    } else if inner.ends_with("TextView") {
        "text".into()
    } else if inner.ends_with("SeekBar") || inner.ends_with("Slider") {
        "slider".into()
    } else if inner.ends_with("Spinner") {
        "spinner".into()
    } else {
        inner.to_ascii_lowercase()
    }
}

/// Foreground activity & window state parsed from `dumpsys`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundState {
    pub primary_package: Option<String>,
    pub primary_activity: Option<String>,
    pub visible_packages: Vec<String>,
    pub focused_window: Option<String>,
    pub focused_package: Option<String>,
    pub source: String,
}

/// `FLAG_SECURE` window/layer state parsed from `dumpsys window windows` + `SurfaceFlinger`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSecureState {
    pub flag_secure: bool,
    pub capture_blocked: bool,
    pub secure_windows: Vec<String>,
    pub surfaceflinger_secure: bool,
    pub secure_layers: Vec<String>,
}

/// Keyguard / BiometricPrompt authentication state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthState {
    pub locked: bool,
    pub biometric_prompt: bool,
    pub auth_required: bool,
    pub lock_reasons: Vec<String>,
    pub biometric_reasons: Vec<String>,
    /// Lockscreen credential kind from `dumpsys lock_settings`: `PIN`, `PASSWORD`,
    /// `PATTERN`, or `NONE`.
    #[serde(default)]
    pub credential_type: Option<String>,
}

/// Cellular / VoIP call state across multi-SIM telephony & telecom.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallState {
    pub in_call: bool,
    pub state: String,
    pub ringing: bool,
    pub offhook: bool,
    pub phone_states: BTreeMap<String, i32>,
    pub telecom_calls: Vec<String>,
    pub is_voip: bool,
}

/// Heads-up notification banner & shade state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BannerState {
    pub has_banner: bool,
    pub has_pinned_heads_up: bool,
    pub shade_expanded: bool,
    pub banner_windows: Vec<String>,
    pub reasons: Vec<String>,
}

/// Display resolution, override size, density, and rotation parsed from `wm` & `dumpsys display`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayState {
    pub physical_width: Option<u32>,
    pub physical_height: Option<u32>,
    pub override_width: Option<u32>,
    pub override_height: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub physical_density: Option<u32>,
    pub override_density: Option<u32>,
    pub density: Option<u32>,
    pub rotation: u32,
    pub rotation_degrees: u32,
    pub orientation: String,
}

/// Active external Android `UiAutomation` holder (if any).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiAutomationOwner {
    pub active: bool,
    pub package: Option<String>,
    pub component: Option<String>,
    pub source: String,
}

impl UiAutomationOwner {
    pub fn label(&self) -> &str {
        self.component
            .as_deref()
            .or(self.package.as_deref())
            .unwrap_or("another UiAutomation process")
    }
}

/// Captured screen PNG payload + geometry + `FLAG_SECURE` metadata.
#[derive(Debug, Clone)]
pub struct ScreenCapture {
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub capture_format: String,
    pub geometry: ScreenGeometry,
    pub flag_secure: bool,
    pub capture_blocked: bool,
    pub foreground_package: Option<String>,
    pub secure_windows: Vec<String>,
}

/// Parsed Accessibility tree dump snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxDumpResult {
    pub nodes: Vec<AxNode>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_xml: Option<String>,
    pub foreground_package: Option<String>,
    pub flag_secure: bool,
    /// Union bounds of the visible soft keyboard (IME) window, if any.
    #[serde(default)]
    pub ime_bounds: Option<AxBounds>,
    /// The helper stopped walking the tree early (node/time budget exhausted).
    #[serde(default)]
    pub truncated: bool,
}

/// Parsed Accessibility dump: filtered nodes + IME bounds + truncation flag.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HelperAxDump {
    pub nodes: Vec<AxNode>,
    pub ime_bounds: Option<AxBounds>,
    pub truncated: bool,
}

/// Physical display known to SurfaceFlinger, joined with its logical `DisplayManager` id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceFlingerDisplay {
    /// 64-bit SurfaceFlinger physical display id (kept as a decimal string).
    pub sf_id: String,
    pub logical_id: Option<u32>,
    pub name: String,
    pub is_internal: bool,
    pub active: bool,
}

/// Posted status-bar notification parsed from `dumpsys notification --noredact`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEntry {
    pub package: String,
    pub key: String,
    pub title: String,
    pub text: String,
    pub posted_at_ms: Option<i64>,
    pub ongoing: bool,
    pub category: String,
}

/// Result of pulling a remote file to a local `0600` path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullResult {
    pub remote_path: String,
    pub local_path: String,
    pub size_bytes: u64,
    pub mode: String,
}

/// Complete live Android device status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub serial: String,
    pub physical_serial: Option<String>,
    pub transport: String,
    pub state: String,
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub android_version: Option<String>,
    pub api_level: Option<u32>,
    pub locked: bool,
    pub biometric_prompt: bool,
    pub auth_required: bool,
    pub flag_secure: bool,
    pub capture_blocked: bool,
    pub foreground_package: Option<String>,
    pub visible_packages: Vec<String>,
    pub in_call: bool,
    pub has_banner: bool,
    /// `dumpsys power` reports `mWakefulness=Awake` (screen interactive).
    #[serde(default)]
    pub awake: bool,
    pub geometry: ScreenGeometry,
    pub foreground: ForegroundState,
    pub flag_secure_details: FlagSecureState,
    pub auth: AuthState,
    pub call: CallState,
    pub banner: BannerState,
}

/// Parsed Android keystroke / modifier combination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStroke {
    pub keycode: i32,
    pub metastate: i32,
    pub modifier_keycodes: Vec<i32>,
    pub canonical: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_role_with_hints_handles_cross_framework_roles() {
        // React Native <Pressable accessibilityRole="button"> on ViewGroup
        assert_eq!(
            normalize_role_with_hints("android.view.ViewGroup", "Button", ""),
            "button"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.ViewGroup", "button", ""),
            "button"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.View", "link", ""),
            "link"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.ViewGroup", "Check Box", ""),
            "checkbox"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.ViewGroup", "switch", ""),
            "toggle"
        );
        assert_eq!(
            normalize_role_with_hints("android.widget.LinearLayout", "Tab", ""),
            "tab"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.View", "image", ""),
            "image"
        );
        assert_eq!(
            normalize_role_with_hints("android.widget.TextView", "header", ""),
            "header"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.ViewGroup", "search", ""),
            "search"
        );
        assert_eq!(
            normalize_role_with_hints("android.view.View", "", "searchbox"),
            "search"
        );
        // Specific native widgets are not overridden by hint text.
        assert_eq!(
            normalize_role_with_hints("android.widget.Button", "link", ""),
            "button"
        );
        assert_eq!(
            normalize_role_with_hints("android.widget.EditText", "search", ""),
            "input"
        );
    }

    #[test]
    fn ax_node_interactivity_counts_action_click_and_screen_reader_focusable() {
        let base = AxNode::default();
        assert!(!base.is_interactive());
        assert!(!base.is_click_target());

        let action_click = AxNode {
            action_click: true,
            ..AxNode::default()
        };
        assert!(action_click.is_interactive());
        assert!(action_click.is_click_target());

        let sr_focusable = AxNode {
            screen_reader_focusable: true,
            ..AxNode::default()
        };
        assert!(sr_focusable.is_interactive());
        assert!(!sr_focusable.is_click_target());

        for role in ["link", "menuitem", "search"] {
            let n = AxNode {
                role: role.into(),
                ..AxNode::default()
            };
            assert!(n.is_interactive(), "role {role} should be interactive");
        }
    }

    #[test]
    fn ax_node_new_fields_serde_defaults_and_camel_case_aliases() {
        let json = serde_json::json!({
            "ref": null, "index": 0, "package": "com.app", "class_name": "android.view.View",
            "role": "button", "text": "Go", "content_desc": "", "label": "Go",
            "resource_id": "", "hint": "", "bounds": {"x": 0, "y": 0, "width": 10, "height": 10},
            "clickable": false, "long_clickable": false, "enabled": true,
            "focused": false, "selected": false, "checked": false,
            "scrollable": false, "password": false, "depth": 0, "child_count": 0,
            "testTag": "go-btn",
            "focusable": true,
            "heading": true,
            "screenReaderFocusable": true,
            "importantForAccessibility": false,
            "tooltipText": "Proceed",
            "paneTitle": "Checkout",
            "uniqueId": "uid-42",
            "actionClick": true
        });
        let node: AxNode = serde_json::from_value(json).unwrap();
        assert_eq!(node.test_tag.as_deref(), Some("go-btn"));
        assert!(node.focusable);
        assert!(node.heading);
        assert!(node.screen_reader_focusable);
        assert_eq!(node.important_for_a11y, Some(false));
        assert_eq!(node.tooltip_text.as_deref(), Some("Proceed"));
        assert_eq!(node.pane_title.as_deref(), Some("Checkout"));
        assert_eq!(node.unique_id.as_deref(), Some("uid-42"));
        assert!(node.action_click);
    }

    #[test]
    fn classify_transport_handles_usb_bus_addr_and_transport_id() {
        assert_eq!(classify_transport("usb:1:4"), "usb");
        assert_eq!(classify_transport("usb:1-2.3:12"), "usb");
        assert_eq!(classify_transport("transport_id:7"), "transport_id");
        assert_eq!(classify_transport("192.168.1.50:5555"), "wifi");
        assert_eq!(classify_transport("emulator-5554"), "emulator");
        assert_eq!(
            classify_transport("adb-R3CW1234-_adb-tls-connect._tcp"),
            "mdns_wifi"
        );
        assert_eq!(classify_transport("R3CW1234567"), "usb");
    }
}
