//! Cross-platform `DeviceDriver` abstraction (parity with `agent-iphone-core/src/driver.rs`).
//!
//! The trait is intentionally *payload-neutral*: `observe` / `act` / `status` exchange
//! `serde_json::Value` documents so the same MCP / CLI / daemon layer can drive an Android phone,
//! an Android emulator, an iPhone or the iOS Simulator behind one object-safe boundary.
//!
//! [`AndroidDriver`] wraps [`AndroidClient`] and therefore inherits every safety gate of the
//! Android stack (read-only by default, `CONTROL_DISABLED`, blocked sensitive packages, control
//! lock / epoch fencing, taint journal). The driver layer adds **no** bypass: mutating
//! [`DeviceDriver::act`] requests still travel through [`AndroidClient::act`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use agent_android_vision::InlineImageBlock;

use crate::error::{CoreError, CoreResult};
use crate::service::{AndroidAction, AndroidClient, ObserveOptions};

/// Physical / virtual device family behind a [`DeviceDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    /// Physical Android phone / tablet (USB, Wireless ADB, AOA OTG).
    Android,
    /// Android Virtual Device / emulator (`emulator-5554`, ...).
    AndroidEmulator,
    /// Physical iPhone / iPad.
    Ios,
    /// Xcode iOS Simulator.
    IosSimulator,
}

impl DevicePlatform {
    pub const ALL: [DevicePlatform; 4] = [
        DevicePlatform::Android,
        DevicePlatform::AndroidEmulator,
        DevicePlatform::Ios,
        DevicePlatform::IosSimulator,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::AndroidEmulator => "android_emulator",
            Self::Ios => "ios",
            Self::IosSimulator => "ios_simulator",
        }
    }

    /// Parse a platform name (`android`, `android-emulator`, `iOS`, `ios_simulator`, ...).
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match norm.as_str() {
            "android" => Some(Self::Android),
            "android_emulator" | "emulator" | "avd" => Some(Self::AndroidEmulator),
            "ios" | "iphone" | "ipad" => Some(Self::Ios),
            "ios_simulator" | "simulator" | "ios_sim" => Some(Self::IosSimulator),
            _ => None,
        }
    }

    pub const fn is_android(self) -> bool {
        matches!(self, Self::Android | Self::AndroidEmulator)
    }

    pub const fn is_ios(self) -> bool {
        matches!(self, Self::Ios | Self::IosSimulator)
    }

    /// `true` for emulators / simulators (no real personal device attached).
    pub const fn is_virtual(self) -> bool {
        matches!(self, Self::AndroidEmulator | Self::IosSimulator)
    }

    /// Classify an ADB serial: `emulator-NNNN` is an emulator, everything else a physical device.
    pub fn from_android_serial(serial: Option<&str>) -> Self {
        match serial {
            Some(s) if s.trim().to_ascii_lowercase().starts_with("emulator-") => {
                Self::AndroidEmulator
            }
            _ => Self::Android,
        }
    }
}

impl fmt::Display for DevicePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static, sync description of what a driver can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverCapabilities {
    pub platform: DevicePlatform,
    pub observe: bool,
    pub act: bool,
    pub accessibility_tree: bool,
    pub screenshot: bool,
    pub video_stream: bool,
    pub usb_hid_otg: bool,
    /// Mutating actions require an explicit opt-in (`--allow-control`).
    pub control_opt_in_required: bool,
    /// Supported normalized `act` action names.
    pub actions: Vec<String>,
}

impl DriverCapabilities {
    pub fn supports_action(&self, action: &str) -> bool {
        let wanted = action.trim().to_ascii_lowercase();
        self.actions.contains(&wanted)
    }
}

/// Result of [`DeviceDriver::observe`].
#[derive(Debug, Clone)]
pub struct DriverObservation {
    pub payload: Value,
    pub image: Option<InlineImageBlock>,
}

/// Cross-platform device driver boundary.
#[async_trait]
pub trait DeviceDriver: Send + Sync {
    fn platform(&self) -> DevicePlatform;

    /// Stable device identifier (ADB serial / UDID); `None` when auto-selected.
    fn serial(&self) -> Option<&str>;

    fn capabilities(&self) -> DriverCapabilities;

    /// Live device status document.
    async fn status(&self) -> CoreResult<Value>;

    /// Observe the screen. `params` is a platform-defined JSON object (Android:
    /// [`ObserveOptions`]); `null` means defaults.
    async fn observe(&self, params: &Value) -> CoreResult<DriverObservation>;

    /// Perform an action. `params` is a platform-defined JSON object (Android:
    /// [`AndroidAction`]). Implementations MUST fail closed on policy refusal.
    async fn act(&self, params: &Value) -> CoreResult<Value>;
}

/// Normalized action names supported by [`AndroidDriver`] (mirrors `AndroidClient::act`).
pub const ANDROID_DRIVER_ACTIONS: &[&str] = &[
    "tap",
    "double_tap",
    "long_press",
    "fill",
    "swipe",
    "drag",
    "pinch",
    "scroll",
    "type_text",
    "press_key",
    "press_button",
    "home",
    "back",
    "rotate",
    "launch_app",
    "terminate_app",
    "push_file",
    "open_notifications",
];

/// [`DeviceDriver`] over the safety-gated [`AndroidClient`] (physical, emulator or `--mock`).
pub struct AndroidDriver {
    client: Arc<AndroidClient>,
    platform: DevicePlatform,
    serial: Option<String>,
}

impl AndroidDriver {
    /// Wrap a client; platform is derived from the configured serial (`emulator-*`).
    pub fn new(client: Arc<AndroidClient>) -> Self {
        let serial = client.configured_serial().map(ToString::to_string);
        let platform = DevicePlatform::from_android_serial(serial.as_deref());
        Self {
            client,
            platform,
            serial,
        }
    }

    /// Wrap a client, overriding the platform classification.
    pub fn with_platform(mut self, platform: DevicePlatform) -> CoreResult<Self> {
        if !platform.is_android() {
            return Err(CoreError::coded(
                "UNSUPPORTED_PLATFORM",
                format!("AndroidDriver cannot represent platform '{platform}'."),
            ));
        }
        self.platform = platform;
        Ok(self)
    }

    pub fn client(&self) -> &Arc<AndroidClient> {
        &self.client
    }
}

#[async_trait]
impl DeviceDriver for AndroidDriver {
    fn platform(&self) -> DevicePlatform {
        self.platform
    }

    fn serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            platform: self.platform,
            observe: true,
            act: true,
            accessibility_tree: true,
            screenshot: true,
            video_stream: true,
            usb_hid_otg: self.platform == DevicePlatform::Android,
            control_opt_in_required: true,
            actions: ANDROID_DRIVER_ACTIONS
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }

    async fn status(&self) -> CoreResult<Value> {
        self.client.status(self.serial.as_deref(), None).await
    }

    async fn observe(&self, params: &Value) -> CoreResult<DriverObservation> {
        let mut opts: ObserveOptions = if params.is_null() {
            ObserveOptions::default()
        } else {
            serde_json::from_value(params.clone())?
        };
        if opts.serial.is_none() {
            opts.serial = self.serial.clone();
        }
        let (payload, image) = self.client.observe(&opts).await?;
        Ok(DriverObservation { payload, image })
    }

    async fn act(&self, params: &Value) -> CoreResult<Value> {
        let mut req: AndroidAction = serde_json::from_value(params.clone())?;
        if req.action.trim().is_empty() {
            return Err(CoreError::coded(
                "INVALID_ARGS",
                "DeviceDriver::act requires a non-empty `action`.",
            ));
        }
        if req.serial.is_none() {
            req.serial = self.serial.clone();
        }
        self.client.act(&req).await
    }
}

/// Registry of attached drivers keyed by `(platform, serial)`.
#[derive(Default, Clone)]
pub struct DriverRegistry {
    drivers: Vec<Arc<dyn DeviceDriver>>,
}

impl DriverRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.drivers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.drivers.is_empty()
    }

    fn key_of(driver: &dyn DeviceDriver) -> (DevicePlatform, String) {
        (
            driver.platform(),
            driver.serial().unwrap_or_default().to_string(),
        )
    }

    /// Register a driver; duplicate `(platform, serial)` pairs are rejected (`DUPLICATE_DEVICE`).
    pub fn register(&mut self, driver: Arc<dyn DeviceDriver>) -> CoreResult<()> {
        let key = Self::key_of(driver.as_ref());
        if self.drivers.iter().any(|d| Self::key_of(d.as_ref()) == key) {
            return Err(CoreError::coded(
                "DUPLICATE_DEVICE",
                format!(
                    "A {} driver with serial '{}' is already registered.",
                    key.0, key.1
                ),
            ));
        }
        self.drivers.push(driver);
        Ok(())
    }

    /// Remove and return the driver for `(platform, serial)`.
    pub fn unregister(
        &mut self,
        platform: DevicePlatform,
        serial: Option<&str>,
    ) -> Option<Arc<dyn DeviceDriver>> {
        let want = (platform, serial.unwrap_or_default().to_string());
        let idx = self
            .drivers
            .iter()
            .position(|d| Self::key_of(d.as_ref()) == want)?;
        Some(self.drivers.remove(idx))
    }

    pub fn list(&self) -> &[Arc<dyn DeviceDriver>] {
        &self.drivers
    }

    pub fn by_platform(&self, platform: DevicePlatform) -> Vec<Arc<dyn DeviceDriver>> {
        self.drivers
            .iter()
            .filter(|d| d.platform() == platform)
            .cloned()
            .collect()
    }

    /// Resolve a driver. With a `serial`, it must match exactly one registered device. Without
    /// one, exactly one driver must be registered (`MULTIPLE_DEVICES` otherwise) — mirroring the
    /// "pass explicit serial" rule of the USB / ADB transports.
    pub fn resolve(&self, serial: Option<&str>) -> CoreResult<Arc<dyn DeviceDriver>> {
        let target = serial.map(str::trim).filter(|s| !s.is_empty());
        let matches: Vec<&Arc<dyn DeviceDriver>> = self
            .drivers
            .iter()
            .filter(|d| match target {
                Some(t) => d.serial() == Some(t),
                None => true,
            })
            .collect();
        match matches.len() {
            0 => Err(CoreError::coded(
                "DEVICE_NOT_FOUND",
                match target {
                    Some(t) => format!("No registered device driver with serial '{t}'."),
                    None => "No device drivers are registered.".to_string(),
                },
            )),
            1 => Ok(Arc::clone(matches[0])),
            n => Err(CoreError::coded(
                "MULTIPLE_DEVICES",
                format!("{n} device drivers match; pass an explicit serial."),
            )),
        }
    }

    /// Capability matrix of every registered driver, grouped by platform name.
    pub fn capability_matrix(&self) -> BTreeMap<String, Vec<DriverCapabilities>> {
        let mut out: BTreeMap<String, Vec<DriverCapabilities>> = BTreeMap::new();
        for d in &self.drivers {
            out.entry(d.platform().as_str().to_string())
                .or_default()
                .push(d.capabilities());
        }
        out
    }

    /// JSON device inventory (`platform`, `serial`) for `devices`-style listings.
    pub fn inventory_json(&self) -> Value {
        Value::Array(
            self.drivers
                .iter()
                .map(|d| json!({ "platform": d.platform().as_str(), "serial": d.serial() }))
                .collect(),
        )
    }
}

impl fmt::Debug for DriverRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriverRegistry")
            .field("devices", &self.inventory_json())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal non-Android driver proving the trait is genuinely multi-platform.
    struct FakeIosDriver {
        platform: DevicePlatform,
        udid: String,
    }

    #[async_trait]
    impl DeviceDriver for FakeIosDriver {
        fn platform(&self) -> DevicePlatform {
            self.platform
        }
        fn serial(&self) -> Option<&str> {
            Some(&self.udid)
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities {
                platform: self.platform,
                observe: true,
                act: false,
                accessibility_tree: true,
                screenshot: true,
                video_stream: false,
                usb_hid_otg: false,
                control_opt_in_required: true,
                actions: vec!["tap".into()],
            }
        }
        async fn status(&self) -> CoreResult<Value> {
            Ok(json!({"platform": self.platform.as_str(), "udid": self.udid}))
        }
        async fn observe(&self, _params: &Value) -> CoreResult<DriverObservation> {
            Ok(DriverObservation {
                payload: json!({"ok": true}),
                image: None,
            })
        }
        async fn act(&self, _params: &Value) -> CoreResult<Value> {
            Err(CoreError::policy("CONTROL_DISABLED", "read-only fake"))
        }
    }

    fn mock_client(allow_control: bool) -> (tempfile::TempDir, Arc<AndroidClient>) {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            allow_control,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        (tmp, client)
    }

    #[test]
    fn platform_parse_display_and_classification() {
        assert_eq!(
            DevicePlatform::parse("Android"),
            Some(DevicePlatform::Android)
        );
        assert_eq!(
            DevicePlatform::parse("android-emulator"),
            Some(DevicePlatform::AndroidEmulator)
        );
        assert_eq!(DevicePlatform::parse("iPhone"), Some(DevicePlatform::Ios));
        assert_eq!(
            DevicePlatform::parse("ios simulator"),
            Some(DevicePlatform::IosSimulator)
        );
        assert_eq!(DevicePlatform::parse("symbian"), None);
        for p in DevicePlatform::ALL {
            assert_eq!(DevicePlatform::parse(p.as_str()), Some(p));
            assert_eq!(p.to_string(), p.as_str());
            assert_ne!(p.is_android(), p.is_ios());
        }
        assert!(DevicePlatform::IosSimulator.is_virtual());
        assert!(DevicePlatform::AndroidEmulator.is_virtual());
        assert!(!DevicePlatform::Android.is_virtual());
        assert_eq!(
            DevicePlatform::from_android_serial(Some("emulator-5554")),
            DevicePlatform::AndroidEmulator
        );
        assert_eq!(
            DevicePlatform::from_android_serial(Some("R58M123ABC")),
            DevicePlatform::Android
        );
        assert_eq!(
            DevicePlatform::from_android_serial(None),
            DevicePlatform::Android
        );
        assert_eq!(
            serde_json::to_value(DevicePlatform::IosSimulator).unwrap(),
            json!("ios_simulator")
        );
    }

    #[tokio::test]
    async fn android_driver_status_and_observe_on_mock() {
        let (_tmp, client) = mock_client(false);
        let driver = AndroidDriver::new(client);
        assert_eq!(driver.platform(), DevicePlatform::Android);
        let caps = driver.capabilities();
        assert!(caps.control_opt_in_required);
        assert!(caps.supports_action("TAP"));
        assert!(caps.usb_hid_otg);
        assert!(!caps.supports_action("format_sdcard"));

        let status = driver.status().await.unwrap();
        assert!(status.is_object());

        let obs = driver
            .observe(&json!({"elements_mode": "ax"}))
            .await
            .unwrap();
        assert!(obs.payload.is_object());
        let obs_default = driver.observe(&Value::Null).await.unwrap();
        assert!(obs_default.payload.is_object());
    }

    #[tokio::test]
    async fn android_driver_act_fails_closed_without_allow_control() {
        let (_tmp, client) = mock_client(false);
        let driver = AndroidDriver::new(client);
        let err = driver
            .act(&json!({"action": "tap", "x": 10.0, "y": 10.0}))
            .await
            .unwrap_err();
        match err {
            CoreError::Coded {
                code, is_policy, ..
            } => {
                assert_eq!(code, "CONTROL_DISABLED");
                assert!(is_policy);
            }
            other => panic!("expected CONTROL_DISABLED, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn android_driver_act_runs_when_control_enabled_on_mock() {
        let (_tmp, client) = mock_client(true);
        let driver = AndroidDriver::new(client);
        let out = driver
            .act(&json!({"action": "press_button", "button": "home"}))
            .await
            .unwrap();
        assert_eq!(out["ok"], true);
    }

    #[tokio::test]
    async fn android_driver_rejects_empty_action_and_bad_json() {
        let (_tmp, client) = mock_client(true);
        let driver = AndroidDriver::new(client);
        let err = driver.act(&json!({"action": "  "})).await.unwrap_err();
        assert!(matches!(err, CoreError::Coded { ref code, .. } if code == "INVALID_ARGS"));
        let err = driver.act(&json!({"x": "not-a-number"})).await.unwrap_err();
        assert!(matches!(err, CoreError::Json(_)));
    }

    #[test]
    fn with_platform_rejects_ios_and_accepts_emulator() {
        let (_tmp, client) = mock_client(false);
        let driver = AndroidDriver::new(client.clone());
        assert!(driver.with_platform(DevicePlatform::Ios).is_err());
        let driver = AndroidDriver::new(client)
            .with_platform(DevicePlatform::AndroidEmulator)
            .unwrap();
        assert_eq!(driver.platform(), DevicePlatform::AndroidEmulator);
        assert!(!driver.capabilities().usb_hid_otg);
    }

    #[tokio::test]
    async fn registry_registers_resolves_and_rejects_duplicates() {
        let (_tmp, client) = mock_client(false);
        let android: Arc<dyn DeviceDriver> = Arc::new(AndroidDriver::new(client));
        let ios: Arc<dyn DeviceDriver> = Arc::new(FakeIosDriver {
            platform: DevicePlatform::IosSimulator,
            udid: "SIM-UDID-1".into(),
        });

        let mut reg = DriverRegistry::new();
        assert!(reg.is_empty());
        assert_eq!(
            reg.resolve(None).err().map(|e| e.to_string()),
            Some("No device drivers are registered.".to_string())
        );

        reg.register(android.clone()).unwrap();
        // A single device resolves without a serial.
        assert_eq!(
            reg.resolve(None).unwrap().platform(),
            DevicePlatform::Android
        );
        let dup = reg.register(android.clone()).unwrap_err();
        assert!(matches!(dup, CoreError::Coded { ref code, .. } if code == "DUPLICATE_DEVICE"));

        reg.register(ios).unwrap();
        assert_eq!(reg.len(), 2);
        let multi = reg.resolve(None).err().unwrap();
        assert!(matches!(multi, CoreError::Coded { ref code, .. } if code == "MULTIPLE_DEVICES"));

        let sim = reg.resolve(Some("SIM-UDID-1")).unwrap();
        assert_eq!(sim.platform(), DevicePlatform::IosSimulator);
        assert_eq!(sim.status().await.unwrap()["udid"], "SIM-UDID-1");
        assert!(matches!(
            sim.act(&Value::Null).await.unwrap_err(),
            CoreError::Coded {
                is_policy: true,
                ..
            }
        ));
        let missing = reg.resolve(Some("nope")).err().unwrap();
        assert!(matches!(missing, CoreError::Coded { ref code, .. } if code == "DEVICE_NOT_FOUND"));

        assert_eq!(reg.by_platform(DevicePlatform::Android).len(), 1);
        assert_eq!(reg.by_platform(DevicePlatform::Ios).len(), 0);

        let matrix = reg.capability_matrix();
        assert_eq!(matrix.len(), 2);
        assert!(matrix.contains_key("android") && matrix.contains_key("ios_simulator"));
        assert_eq!(reg.inventory_json().as_array().unwrap().len(), 2);

        assert!(
            reg.unregister(DevicePlatform::IosSimulator, Some("SIM-UDID-1"))
                .is_some()
        );
        assert!(
            reg.unregister(DevicePlatform::IosSimulator, Some("SIM-UDID-1"))
                .is_none()
        );
        assert_eq!(reg.len(), 1);
    }
}
