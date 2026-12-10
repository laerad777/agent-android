//! Pure-Rust Android Open Accessory v2 (AOAv2) USB OTG HID transport.
//!
//! Works even when **USB Debugging (ADB) is OFF** by speaking the USB Accessory control-transfer
//! protocol directly over [`nusb`] (`0x40` / `0xC0` vendor control requests):
//! - `ACCESSORY_GET_PROTOCOL` (`51`) — negotiate AOAv2 (`version >= 2` required for HID)
//! - `ACCESSORY_SEND_STRING` (`52`) & `ACCESSORY_START` (`53`) — optional accessory mode switch
//! - `ACCESSORY_REGISTER_HID` (`54`) — register a virtual HID device ID and descriptor length
//! - `ACCESSORY_UNREGISTER_HID` (`55`) — unregister on explicit close or [`Drop`]
//! - `ACCESSORY_SET_HID_REPORT_DESC` (`56`) — upload report descriptor in safe chunks
//! - `ACCESSORY_SEND_HID_EVENT` (`57`) — deliver keyboard, mouse, or absolute touch reports
//!
//! All tests run 100% offline against [`MockAoaTransport`].

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use nusb::MaybeFuture;
use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};

use crate::error::{ProtocolError, ProtocolResult};

/// AOAv2 USB vendor control request codes (`bmRequestType` = Vendor / Device).
pub const ACCESSORY_GET_PROTOCOL: u8 = 51;
pub const ACCESSORY_SEND_STRING: u8 = 52;
pub const ACCESSORY_START: u8 = 53;
pub const ACCESSORY_REGISTER_HID: u8 = 54;
pub const ACCESSORY_UNREGISTER_HID: u8 = 55;
pub const ACCESSORY_SET_HID_REPORT_DESC: u8 = 56;
pub const ACCESSORY_SEND_HID_EVENT: u8 = 57;

/// AOAv2 `ACCESSORY_SEND_STRING` index constants.
pub const ACCESSORY_STRING_MANUFACTURER: u16 = 0;
pub const ACCESSORY_STRING_MODEL: u16 = 1;
pub const ACCESSORY_STRING_DESCRIPTION: u16 = 2;
pub const ACCESSORY_STRING_VERSION: u16 = 3;
pub const ACCESSORY_STRING_URI: u16 = 4;
pub const ACCESSORY_STRING_SERIAL: u16 = 5;

/// Minimum AOAv2 protocol version required for USB HID (`54..=57`).
pub const AOA_MIN_HID_PROTOCOL_VERSION: u16 = 2;

/// Google USB Vendor ID assigned to Android devices switched into Accessory mode.
pub const AOA_USB_VENDOR_ID: u16 = 0x18D1;

/// USB Product IDs exposed by Android in Open Accessory mode (`0x2D00..=0x2D05`).
pub const AOA_USB_PRODUCT_IDS: &[u16] = &[0x2D00, 0x2D01, 0x2D02, 0x2D03, 0x2D04, 0x2D05];

/// Maximum bytes per `ACCESSORY_SET_HID_REPORT_DESC` control transfer.
///
/// Linux `usbfs` caps a single control URB payload at `16384` bytes; chunking at `<= 16384`
/// prevents `EINVAL` / `E2BIG` failures on large descriptors while preserving exact `wIndex` offsets.
pub const AOA_MAX_CONTROL_TRANSFER_BYTES: usize = 16_384;

/// Maximum HID report descriptor length representable in AOAv2 16-bit `wIndex` / `wLength`.
pub const AOA_MAX_HID_DESC_LEN: usize = u16::MAX as usize;

/// Default USB control transfer timeout.
pub const DEFAULT_AOA_CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

/// Standard 63-byte USB HID Boot Keyboard report descriptor (`8`-byte input report:
/// `[modifiers, reserved, key0, key1, key2, key3, key4, key5]`).
pub const HID_KEYBOARD_REPORT_DESC: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x06, // Usage (Keyboard)
    0xA1, 0x01, // Collection (Application)
    0x05, 0x07, //   Usage Page (Key Codes)
    0x19, 0xE0, //   Usage Minimum (224 = Left Control)
    0x29, 0xE7, //   Usage Maximum (231 = Right GUI)
    0x15, 0x00, //   Logical Minimum (0)
    0x25, 0x01, //   Logical Maximum (1)
    0x75, 0x01, //   Report Size (1)
    0x95, 0x08, //   Report Count (8)
    0x81, 0x02, //   Input (Data, Variable, Absolute) ; Modifier byte
    0x95, 0x01, //   Report Count (1)
    0x75, 0x08, //   Report Size (8)
    0x81, 0x01, //   Input (Constant)                 ; Reserved byte
    0x95, 0x05, //   Report Count (5)
    0x75, 0x01, //   Report Size (1)
    0x05, 0x08, //   Usage Page (LEDs)
    0x19, 0x01, //   Usage Minimum (1)
    0x29, 0x05, //   Usage Maximum (5)
    0x91, 0x02, //   Output (Data, Variable, Absolute) ; LED report
    0x95, 0x01, //   Report Count (1)
    0x75, 0x03, //   Report Size (3)
    0x91, 0x01, //   Output (Constant)                 ; LED padding
    0x95, 0x06, //   Report Count (6)
    0x75, 0x08, //   Report Size (8)
    0x15, 0x00, //   Logical Minimum (0)
    0x25, 0x65, //   Logical Maximum (101)
    0x05, 0x07, //   Usage Page (Key Codes)
    0x19, 0x00, //   Usage Minimum (0)
    0x29, 0x65, //   Usage Maximum (101)
    0x81, 0x00, //   Input (Data, Array)              ; Key array (6 keys)
    0xC0, // End Collection
];

/// Standard 5-byte relative USB HID Mouse report descriptor:
/// `[buttons_bitmask, dx_i8, dy_i8, wheel_i8, ac_pan_i8]`.
pub const HID_MOUSE_REPORT_DESC: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xA1, 0x00, //   Collection (Physical)
    0x05, 0x09, //     Usage Page (Button)
    0x19, 0x01, //     Usage Minimum (Button 1)
    0x29, 0x05, //     Usage Maximum (Button 5)
    0x15, 0x00, //     Logical Minimum (0)
    0x25, 0x01, //     Logical Maximum (1)
    0x95, 0x05, //     Report Count (5)
    0x75, 0x01, //     Report Size (1)
    0x81, 0x02, //     Input (Data, Variable, Absolute)
    0x95, 0x01, //     Report Count (1)
    0x75, 0x03, //     Report Size (3)
    0x81, 0x01, //     Input (Constant) ; padding
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x09, 0x30, //     Usage (X)
    0x09, 0x31, //     Usage (Y)
    0x09, 0x38, //     Usage (Wheel)
    0x15, 0x81, //     Logical Minimum (-127)
    0x25, 0x7F, //     Logical Maximum (127)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x03, //     Report Count (3)
    0x81, 0x06, //     Input (Data, Variable, Relative)
    0x05, 0x0C, //     Usage Page (Consumer)
    0x0A, 0x38, 0x02, // Usage (AC Pan)
    0x15, 0x81, //     Logical Minimum (-127)
    0x25, 0x7F, //     Logical Maximum (127)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x01, //     Report Count (1)
    0x81, 0x06, //     Input (Data, Variable, Relative)
    0xC0, //   End Collection
    0xC0, // End Collection
];

/// Standard 5-byte single-finger absolute touchscreen USB HID report descriptor:
/// `[tip_switch_bit0, x_le_lo, x_le_hi, y_le_lo, y_le_hi]` with `0..=32767` normalized range.
pub const HID_ABS_TOUCH_REPORT_DESC: &[u8] = &[
    0x05, 0x0D, // Usage Page (Digitizers)
    0x09, 0x04, // Usage (Touch Screen)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x22, //   Usage (Finger)
    0xA1, 0x02, //   Collection (Logical)
    0x09, 0x42, //     Usage (Tip Switch)
    0x15, 0x00, //     Logical Minimum (0)
    0x25, 0x01, //     Logical Maximum (1)
    0x75, 0x01, //     Report Size (1)
    0x95, 0x01, //     Report Count (1)
    0x81, 0x02, //     Input (Data, Variable, Absolute)
    0x75, 0x01, //     Report Size (1)
    0x95, 0x07, //     Report Count (7)
    0x81, 0x01, //     Input (Constant) ; padding
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x09, 0x30, //     Usage (X)
    0x09, 0x31, //     Usage (Y)
    0x15, 0x00, //     Logical Minimum (0)
    0x26, 0xFF, 0x7F, // Logical Maximum (32767)
    0x75, 0x10, //     Report Size (16)
    0x95, 0x02, //     Report Count (2)
    0x81, 0x02, //     Input (Data, Variable, Absolute)
    0xC0, //   End Collection
    0xC0, // End Collection
];

/// Common Android USB vendor IDs used when scanning attached devices before AOA handoff.
pub const KNOWN_ANDROID_VENDOR_IDS: &[u16] = &[
    0x18D1, // Google / Nexus / Pixel / AOA
    0x04E8, // Samsung
    0x22B8, // Motorola
    0x0BB4, // HTC
    0x12D1, // Huawei
    0x2717, // Xiaomi
    0x2A70, // OnePlus
    0x22D9, // Oppo / Realme
    0x2D95, // Vivo
    0x0FCE, // Sony
    0x1004, // LG
    0x0B05, // Asus
    0x17EF, // Lenovo
    0x05C6, // Qualcomm
    0x0E8D, // MediaTek
];

/// Returns `true` when `(vendor_id, product_id)` identifies an Android device already in
/// Open Accessory mode.
pub fn is_aoa_usb_device(vendor_id: u16, product_id: u16) -> bool {
    vendor_id == AOA_USB_VENDOR_ID && AOA_USB_PRODUCT_IDS.contains(&product_id)
}

/// Returns `true` when `(vendor_id, product_id)` is already in AOA mode or belongs to a
/// recognized Android vendor ID.
pub fn is_candidate_android_usb_device(vendor_id: u16, product_id: u16) -> bool {
    is_aoa_usb_device(vendor_id, product_id) || KNOWN_ANDROID_VENDOR_IDS.contains(&vendor_id)
}

/// Discovered USB device metadata returned by [`discover_usb_aoa_devices`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbAoaDeviceInfo {
    pub bus_id: String,
    pub device_address: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub in_accessory_mode: bool,
}

/// Direction of a recorded USB vendor control transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlDirection {
    In,
    Out,
}

/// Recorded control transfer request used by [`MockAoaTransport`] in unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedControlTransfer {
    pub direction: ControlDirection,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub data: Vec<u8>,
    pub length: u16,
}

/// USB control-transfer transport abstraction for AOAv2.
pub trait AoaControlTransport: Send + Sync {
    /// Execute a host-to-device (`0x40`) vendor control transfer.
    fn control_out(&self, request: u8, value: u16, index: u16, data: &[u8]) -> ProtocolResult<()>;

    /// Execute a device-to-host (`0xC0`) vendor control transfer requesting up to `length` bytes.
    fn control_in(
        &self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> ProtocolResult<Vec<u8>>;
}

/// Offline mock [`AoaControlTransport`] recording every control transfer in order.
#[derive(Debug, Default)]
pub struct MockAoaTransport {
    protocol_version: std::sync::Mutex<u16>,
    transfers: std::sync::Mutex<Vec<RecordedControlTransfer>>,
    fail_on_request: std::sync::Mutex<Option<u8>>,
}

impl MockAoaTransport {
    /// Create a mock transport advertising `protocol_version` (use `2` for AOAv2 HID).
    pub fn new(protocol_version: u16) -> Self {
        Self {
            protocol_version: std::sync::Mutex::new(protocol_version),
            transfers: std::sync::Mutex::new(Vec::new()),
            fail_on_request: std::sync::Mutex::new(None),
        }
    }

    pub fn set_protocol_version(&self, version: u16) {
        *self.protocol_version.lock().unwrap_or_else(|e| e.into_inner()) = version;
    }

    pub fn set_fail_on_request(&self, request: Option<u8>) {
        *self.fail_on_request.lock().unwrap_or_else(|e| e.into_inner()) = request;
    }

    pub fn recorded(&self) -> Vec<RecordedControlTransfer> {
        self.transfers.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clear_recorded(&self) {
        self.transfers.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl AoaControlTransport for MockAoaTransport {
    fn control_out(&self, request: u8, value: u16, index: u16, data: &[u8]) -> ProtocolResult<()> {
        if *self.fail_on_request.lock().unwrap_or_else(|e| e.into_inner()) == Some(request) {
            return Err(ProtocolError::coded(
                "AOA_USB_TRANSFER_ERROR",
                format!("Injected mock failure on OUT request {request}."),
            ));
        }
        self.transfers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedControlTransfer {
                direction: ControlDirection::Out,
                request,
                value,
                index,
                data: data.to_vec(),
                length: data.len() as u16,
            });
        Ok(())
    }

    fn control_in(
        &self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> ProtocolResult<Vec<u8>> {
        if *self.fail_on_request.lock().unwrap_or_else(|e| e.into_inner()) == Some(request) {
            return Err(ProtocolError::coded(
                "AOA_USB_TRANSFER_ERROR",
                format!("Injected mock failure on IN request {request}."),
            ));
        }
        let response = if request == ACCESSORY_GET_PROTOCOL {
            let ver = *self.protocol_version.lock().unwrap_or_else(|e| e.into_inner());
            ver.to_le_bytes().to_vec()
        } else {
            vec![0u8; length as usize]
        };
        self.transfers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedControlTransfer {
                direction: ControlDirection::In,
                request,
                value,
                index,
                data: response.clone(),
                length,
            });
        Ok(response)
    }
}

/// Pure-Rust [`nusb`] implementation of [`AoaControlTransport`] over USB EP0 control transfers.
pub struct NusbAoaTransport {
    device: nusb::Device,
    timeout: Duration,
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_arch = "wasm32"
    )))]
    control_interface: std::sync::Mutex<Option<nusb::Interface>>,
}

impl NusbAoaTransport {
    /// Wrap an already-opened [`nusb::Device`].
    pub fn from_device(device: nusb::Device, timeout: Duration) -> Self {
        Self {
            device,
            timeout,
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "android",
                target_arch = "wasm32"
            )))]
            control_interface: std::sync::Mutex::new(None),
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_arch = "wasm32"
    )))]
    fn ensure_control_interface(&self) -> ProtocolResult<nusb::Interface> {
        let mut guard = self
            .control_interface
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(iface) = guard.as_ref() {
            return Ok(iface.clone());
        }

        let mut candidates: Vec<u8> = self
            .device
            .active_configuration()
            .ok()
            .into_iter()
            .flat_map(|cfg| cfg.interfaces().map(|iface| iface.interface_number()))
            .collect();
        if candidates.is_empty() {
            candidates.push(0);
        }

        let mut last_err = None;
        for iface_num in candidates {
            match self.device.claim_interface(iface_num).wait() {
                Ok(iface) => {
                    *guard = Some(iface.clone());
                    return Ok(iface);
                }
                Err(e) => {
                    last_err = Some((iface_num, e));
                }
            }
        }

        let detail = match last_err {
            Some((iface_num, err)) => format!(
                "Failed to claim USB interface {iface_num} for EP0 control transfer on this OS: {err}"
            ),
            None => "No USB interface available for EP0 control transfer on this OS.".to_string(),
        };
        Err(ProtocolError::with_hint(
            "AOA_USB_ERROR",
            detail,
            "On Windows, nusb requires a WinUSB-bound interface to submit EP0 control transfers.",
        ))
    }

    /// Discover and open the matching (or sole) USB Android / AOA device via pure-Rust [`nusb`].
    ///
    /// Uses EP0 vendor control transfers directly without claiming interface `0` (avoiding `EBUSY`
    /// when MTP or ADB owns interface `0`). Set `aoa_only = true` to require the device to already
    /// be in AOA mode (`0x18D1:0x2D00..=0x2D05`).
    pub fn open(serial: Option<&str>, aoa_only: bool, timeout: Duration) -> ProtocolResult<Self> {
        let devices = nusb::list_devices().wait().map_err(|e| {
            ProtocolError::coded("AOA_USB_ERROR", format!("USB enumerate failed: {e}"))
        })?;
        let target_serial = serial.map(str::trim).filter(|s| !s.is_empty());

        let mut matches = Vec::new();
        for dev in devices {
            let vid = dev.vendor_id();
            let pid = dev.product_id();
            let ok_vid_pid = if aoa_only {
                is_aoa_usb_device(vid, pid)
            } else {
                is_candidate_android_usb_device(vid, pid)
            };
            if !ok_vid_pid {
                continue;
            }
            if let Some(wanted) = target_serial {
                if dev.serial_number() != Some(wanted) {
                    continue;
                }
            }
            matches.push(dev);
        }

        let dev_info = match matches.len() {
            0 => {
                return Err(ProtocolError::coded(
                    "DEVICE_NOT_FOUND",
                    "No matching Android / AOA USB device found via nusb.",
                ));
            }
            1 => matches.remove(0),
            _ => {
                return Err(ProtocolError::coded(
                    "MULTIPLE_DEVICES",
                    "Multiple Android / AOA USB devices detected; pass explicit serial.",
                ));
            }
        };

        let device = dev_info
            .open()
            .wait()
            .map_err(|e| ProtocolError::coded("AOA_USB_ERROR", format!("USB open failed: {e}")))?;
        Ok(Self::from_device(device, timeout))
    }

    pub fn device(&self) -> &nusb::Device {
        &self.device
    }
}

impl AoaControlTransport for NusbAoaTransport {
    fn control_out(&self, request: u8, value: u16, index: u16, data: &[u8]) -> ProtocolResult<()> {
        let req = ControlOut {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request,
            value,
            index,
            data,
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            target_arch = "wasm32"
        ))]
        let res = self.device.control_out(req, self.timeout).wait();
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            target_arch = "wasm32"
        )))]
        let res = {
            let iface = self.ensure_control_interface()?;
            iface.control_out(req, self.timeout).wait()
        };
        res.map_err(|e| {
            ProtocolError::coded(
                "AOA_USB_TRANSFER_ERROR",
                format!("USB control OUT request {request} failed: {e}"),
            )
        })
    }

    fn control_in(
        &self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> ProtocolResult<Vec<u8>> {
        let req = ControlIn {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request,
            value,
            index,
            length,
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            target_arch = "wasm32"
        ))]
        let res = self.device.control_in(req, self.timeout).wait();
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            target_arch = "wasm32"
        )))]
        let res = {
            let iface = self.ensure_control_interface()?;
            iface.control_in(req, self.timeout).wait()
        };
        res.map_err(|e| {
            ProtocolError::coded(
                "AOA_USB_TRANSFER_ERROR",
                format!("USB control IN request {request} failed: {e}"),
            )
        })
    }
}

/// Enumerate attached USB devices that match AOA or known Android vendor IDs via [`nusb`].
pub fn discover_usb_aoa_devices() -> ProtocolResult<Vec<UsbAoaDeviceInfo>> {
    let devices = nusb::list_devices()
        .wait()
        .map_err(|e| ProtocolError::coded("AOA_USB_ERROR", format!("USB enumerate failed: {e}")))?;
    let mut found = Vec::new();
    for dev in devices {
        let vid = dev.vendor_id();
        let pid = dev.product_id();
        if !is_candidate_android_usb_device(vid, pid) {
            continue;
        }
        found.push(UsbAoaDeviceInfo {
            bus_id: dev.bus_id().to_string(),
            device_address: dev.device_address(),
            vendor_id: vid,
            product_id: pid,
            serial_number: dev.serial_number().map(ToString::to_string),
            manufacturer: dev.manufacturer_string().map(ToString::to_string),
            product: dev.product_string().map(ToString::to_string),
            in_accessory_mode: is_aoa_usb_device(vid, pid),
        });
    }
    Ok(found)
}

/// Accessory identification strings sent when switching an Android device into AOA mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AoaAccessoryIdentity {
    pub manufacturer: String,
    pub model: String,
    pub description: String,
    pub version: String,
    pub uri: String,
    pub serial: String,
}

impl Default for AoaAccessoryIdentity {
    fn default() -> Self {
        Self {
            manufacturer: "agent-android".to_string(),
            model: "AOAv2 HID Bridge".to_string(),
            description: "Pure-Rust USB OTG HID Controller".to_string(),
            version: "2.0".to_string(),
            uri: "https://github.com/minpeter/agent-android".to_string(),
            serial: "0001".to_string(),
        }
    }
}

/// Switch a standard Android device into Open Accessory mode (`ACCESSORY_GET_PROTOCOL` ->
/// `ACCESSORY_SEND_STRING` x6 -> `ACCESSORY_START`). Returns the negotiated AOA version.
///
/// After [`ACCESSORY_START`], the Android USB gadget re-enumerates with VID `0x18D1` and
/// PID `0x2D00..=0x2D05`.
pub fn start_accessory_mode<T: AoaControlTransport>(
    transport: &T,
    identity: &AoaAccessoryIdentity,
) -> ProtocolResult<u16> {
    let version = probe_raw_protocol_version(transport)?;
    if version < AOA_MIN_HID_PROTOCOL_VERSION {
        return Err(ProtocolError::with_hint(
            "AOA_UNSUPPORTED_VERSION",
            format!(
                "Device reported AOA protocol v{version}, but AOAv2 (>= 2) is required for HID."
            ),
            "Connect an Android device supporting Android Open Accessory v2 (Android 4.1+).",
        ));
    }

    let strings = [
        (
            ACCESSORY_STRING_MANUFACTURER,
            identity.manufacturer.as_str(),
        ),
        (ACCESSORY_STRING_MODEL, identity.model.as_str()),
        (ACCESSORY_STRING_DESCRIPTION, identity.description.as_str()),
        (ACCESSORY_STRING_VERSION, identity.version.as_str()),
        (ACCESSORY_STRING_URI, identity.uri.as_str()),
        (ACCESSORY_STRING_SERIAL, identity.serial.as_str()),
    ];
    for (idx, val) in strings {
        let mut payload = val.as_bytes().to_vec();
        if payload.last() != Some(&0) {
            payload.push(0);
        }
        transport.control_out(ACCESSORY_SEND_STRING, 0, idx, &payload)?;
    }
    transport.control_out(ACCESSORY_START, 0, 0, &[])?;
    Ok(version)
}

/// Raw `ACCESSORY_GET_PROTOCOL` (51) probe returning the `u16` little-endian version.
pub fn probe_raw_protocol_version<T: AoaControlTransport>(transport: &T) -> ProtocolResult<u16> {
    let bytes = transport.control_in(ACCESSORY_GET_PROTOCOL, 0, 0, 2)?;
    if bytes.len() < 2 {
        return Err(ProtocolError::coded(
            "AOA_PROTOCOL_ERROR",
            format!(
                "ACCESSORY_GET_PROTOCOL expected 2 bytes, received {} bytes.",
                bytes.len()
            ),
        ));
    }
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// Build an 8-byte boot keyboard HID report (`[modifiers, 0, k0..k5]`).
pub fn encode_aoa_keyboard_report(modifiers: u8, keycodes: &[u8]) -> [u8; 8] {
    let mut report = [0u8; 8];
    report[0] = modifiers;
    if keycodes.len() > 6 {
        // USB HID boot keyboard rollover error (0x01 = ErrorRollOver).
        report[2..8].fill(0x01);
    } else {
        for (slot, &code) in report[2..8].iter_mut().zip(keycodes.iter()) {
            *slot = code;
        }
    }
    report
}

/// Build a 5-byte relative mouse HID report (`[buttons, dx, dy, wheel, pan]`).
pub fn encode_aoa_mouse_report(buttons: u8, dx: i8, dy: i8, wheel: i8, pan: i8) -> [u8; 5] {
    [buttons & 0x1F, dx as u8, dy as u8, wheel as u8, pan as u8]
}

/// Build a 5-byte absolute touch HID report for [`HID_ABS_TOUCH_REPORT_DESC`].
///
/// `x` and `y` use the `0..=32767` normalized HID digitizer coordinate space.
pub fn encode_aoa_abs_touch_report(pressed: bool, x: u16, y: u16) -> [u8; 5] {
    let cx = x.min(32_767).to_le_bytes();
    let cy = y.min(32_767).to_le_bytes();
    [u8::from(pressed), cx[0], cx[1], cy[0], cy[1]]
}

/// Stateful AOAv2 HID session managing registered virtual HID devices and automatic cleanup.
///
/// Dropping [`AoaHidSession`] unregisters any remaining HID device IDs via
/// `ACCESSORY_UNREGISTER_HID` (`55`) so the Android kernel does not leak dangling `/dev/hidraw*`
/// inputs across disconnects or errors.
pub struct AoaHidSession<T: AoaControlTransport> {
    transport: T,
    registered_ids: BTreeSet<u16>,
    max_desc_chunk_size: usize,
    protocol_version: Option<u16>,
}

impl<T: AoaControlTransport> AoaHidSession<T> {
    /// Create a new AOAv2 HID session over `transport` with the default `16384`-byte chunk limit.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            registered_ids: BTreeSet::new(),
            max_desc_chunk_size: AOA_MAX_CONTROL_TRANSFER_BYTES,
            protocol_version: None,
        }
    }

    /// Override the maximum descriptor chunk size (clamped to `1..=AOA_MAX_CONTROL_TRANSFER_BYTES`).
    pub fn with_max_desc_chunk_size(mut self, chunk_size: usize) -> ProtocolResult<Self> {
        if chunk_size == 0 || chunk_size > AOA_MAX_CONTROL_TRANSFER_BYTES {
            return Err(ProtocolError::coded(
                "AOA_INVALID_CHUNK_SIZE",
                format!(
                    "Descriptor chunk size must be in 1..={AOA_MAX_CONTROL_TRANSFER_BYTES}, got {chunk_size}."
                ),
            ));
        }
        self.max_desc_chunk_size = chunk_size;
        Ok(self)
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn registered_ids(&self) -> &BTreeSet<u16> {
        &self.registered_ids
    }

    pub fn cached_protocol_version(&self) -> Option<u16> {
        self.protocol_version
    }

    /// Probe AOAv2 protocol version (`ACCESSORY_GET_PROTOCOL = 51`) and reject versions `< 2`.
    pub fn probe_protocol_version(&mut self) -> ProtocolResult<u16> {
        let ver = probe_raw_protocol_version(&self.transport)?;
        if ver < AOA_MIN_HID_PROTOCOL_VERSION {
            return Err(ProtocolError::with_hint(
                "AOA_UNSUPPORTED_VERSION",
                format!(
                    "Device reported AOA protocol v{ver}, which does not support AOAv2 HID (requires >= 2)."
                ),
                "AOAv2 USB HID requires Android Open Accessory protocol version 2 or higher.",
            ));
        }
        self.protocol_version = Some(ver);
        Ok(ver)
    }

    /// Register a custom HID device (`ACCESSORY_REGISTER_HID = 54`) and upload its report
    /// descriptor (`ACCESSORY_SET_HID_REPORT_DESC = 56`) in safe `<= max_desc_chunk_size` chunks.
    pub fn register_hid(&mut self, id: u16, report_desc: &[u8]) -> ProtocolResult<()> {
        if report_desc.is_empty() || report_desc.len() > AOA_MAX_HID_DESC_LEN {
            return Err(ProtocolError::coded(
                "AOA_INVALID_DESCRIPTOR",
                format!(
                    "HID report descriptor length {} must be within 1..={AOA_MAX_HID_DESC_LEN}.",
                    report_desc.len()
                ),
            ));
        }
        if self.registered_ids.contains(&id) {
            return Err(ProtocolError::coded(
                "AOA_DUPLICATE_HID_ID",
                format!("AOA HID device id {id} is already registered."),
            ));
        }

        let total_len = report_desc.len() as u16;
        self.transport
            .control_out(ACCESSORY_REGISTER_HID, id, total_len, &[])?;

        let mut offset = 0usize;
        for chunk in report_desc.chunks(self.max_desc_chunk_size) {
            if let Err(err) =
                self.transport
                    .control_out(ACCESSORY_SET_HID_REPORT_DESC, id, offset as u16, chunk)
            {
                // Best-effort cleanup of half-registered HID id.
                let _ = self
                    .transport
                    .control_out(ACCESSORY_UNREGISTER_HID, id, 0, &[]);
                return Err(err);
            }
            offset += chunk.len();
        }

        self.registered_ids.insert(id);
        Ok(())
    }

    /// Register a standard 8-byte boot keyboard (`HID_KEYBOARD_REPORT_DESC`).
    pub fn register_keyboard(&mut self, id: u16) -> ProtocolResult<()> {
        self.register_hid(id, HID_KEYBOARD_REPORT_DESC)
    }

    /// Register a standard 5-byte relative mouse (`HID_MOUSE_REPORT_DESC`).
    pub fn register_mouse(&mut self, id: u16) -> ProtocolResult<()> {
        self.register_hid(id, HID_MOUSE_REPORT_DESC)
    }

    /// Register a standard 5-byte absolute touch digitizer (`HID_ABS_TOUCH_REPORT_DESC`).
    pub fn register_abs_touch(&mut self, id: u16) -> ProtocolResult<()> {
        self.register_hid(id, HID_ABS_TOUCH_REPORT_DESC)
    }

    /// Send an arbitrary HID report (`ACCESSORY_SEND_HID_EVENT = 57`) for a registered `id`.
    pub fn send_hid_event(&self, id: u16, report: &[u8]) -> ProtocolResult<()> {
        if !self.registered_ids.contains(&id) {
            return Err(ProtocolError::coded(
                "AOA_HID_NOT_REGISTERED",
                format!("AOA HID device id {id} is not registered."),
            ));
        }
        if report.is_empty() || report.len() > AOA_MAX_CONTROL_TRANSFER_BYTES {
            return Err(ProtocolError::coded(
                "AOA_INVALID_REPORT",
                format!(
                    "HID event report length {} must be within 1..={AOA_MAX_CONTROL_TRANSFER_BYTES}.",
                    report.len()
                ),
            ));
        }
        self.transport
            .control_out(ACCESSORY_SEND_HID_EVENT, id, 0, report)
    }

    /// Deliver an 8-byte keyboard report (`[modifiers, reserved, k0..k5]`).
    pub fn send_keyboard_report(&self, id: u16, report: &[u8; 8]) -> ProtocolResult<()> {
        self.send_hid_event(id, report)
    }

    /// Deliver a 5-byte relative mouse report (`[buttons, dx, dy, wheel, pan]`).
    pub fn send_mouse_report(&self, id: u16, report: &[u8; 5]) -> ProtocolResult<()> {
        self.send_hid_event(id, report)
    }

    /// Deliver a 5-byte absolute touch report (`[tip_switch, x_lo, x_hi, y_lo, y_hi]`).
    pub fn send_abs_touch_report(&self, id: u16, report: &[u8; 5]) -> ProtocolResult<()> {
        self.send_hid_event(id, report)
    }

    /// Unregister a single HID device (`ACCESSORY_UNREGISTER_HID = 55`).
    pub fn unregister_hid(&mut self, id: u16) -> ProtocolResult<()> {
        self.registered_ids.remove(&id);
        self.transport
            .control_out(ACCESSORY_UNREGISTER_HID, id, 0, &[])
    }

    /// Explicitly unregister every active HID device in deterministic order.
    pub fn close(&mut self) -> ProtocolResult<()> {
        let ids: Vec<u16> = self.registered_ids.iter().copied().collect();
        let mut first_err: Option<ProtocolError> = None;
        for id in ids {
            if let Err(err) = self.unregister_hid(id) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl<T: AoaControlTransport> Drop for AoaHidSession<T> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// HID device id used for the pooled absolute-touch digitizer.
pub const AOA_POOL_TOUCH_HID_ID: u16 = 1;
/// HID device id used for the pooled boot keyboard.
pub const AOA_POOL_KEYBOARD_HID_ID: u16 = 2;
/// Default idle window after which pooled HID devices are unregistered.
pub const DEFAULT_AOA_POOL_IDLE: Duration = Duration::from_secs(60);

/// Counters for an [`AoaHidSessionPool`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AoaPoolStats {
    /// Whether the touch + keyboard HID descriptors are currently registered on the device.
    pub session_active: bool,
    /// Times the HID descriptors were (re-)registered. Stays `1` across repeated taps.
    pub registrations: u64,
    /// HID input reports delivered.
    pub events_sent: u64,
    /// Times the idle timer unregistered the HID devices.
    pub idle_expiries: u64,
    /// Sends that failed and invalidated the registration (never auto-retried).
    pub send_failures: u64,
    pub protocol_version: Option<u16>,
}

/// Persistent AOAv2 HID session pool.
///
/// Registering a HID device makes Android enumerate a fresh virtual input device (kernel
/// `uhid`/`hidraw` node + report-descriptor upload), which costs tens of milliseconds and churns
/// input-device add/remove notifications. The pool registers the absolute-touch digitizer and
/// the boot keyboard **once**, keeps them alive across repeated OTG taps / key presses, unregisters
/// them after an idle window, and cleanly unregisters everything on [`Self::close`] / drop.
///
/// Failed sends invalidate the registration (so the next call re-registers a clean device) but are
/// **never retried automatically**: an input report that errored may or may not have landed, and
/// repeating a tap could double-fire (`outcome: unknown` -> observe first).
pub struct AoaHidSessionPool<T: AoaControlTransport> {
    session: AoaHidSession<T>,
    idle_timeout: Duration,
    last_used: Option<Instant>,
    stats: AoaPoolStats,
}

impl<T: AoaControlTransport> AoaHidSessionPool<T> {
    /// Create a pool over a transport that is already in accessory mode (VID `0x18D1`,
    /// PID `0x2D00..=0x2D05`). Nothing is registered until the first use.
    pub fn new(transport: T, idle_timeout: Duration) -> Self {
        Self {
            session: AoaHidSession::new(transport),
            idle_timeout,
            last_used: None,
            stats: AoaPoolStats::default(),
        }
    }

    pub fn session(&self) -> &AoaHidSession<T> {
        &self.session
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn stats(&self) -> AoaPoolStats {
        let mut s = self.stats.clone();
        s.session_active = self.is_active();
        s
    }

    /// `true` while both pooled HID devices are registered.
    pub fn is_active(&self) -> bool {
        let ids = self.session.registered_ids();
        ids.contains(&AOA_POOL_TOUCH_HID_ID) && ids.contains(&AOA_POOL_KEYBOARD_HID_ID)
    }

    /// Probe AOAv2 and register the touch + keyboard descriptors if not already registered.
    /// Idempotent: calling it again on a live session performs **zero** USB transfers.
    pub fn start_accessory_session(&mut self) -> ProtocolResult<u16> {
        self.start_accessory_session_at(Instant::now())
    }

    /// [`Self::start_accessory_session`] with an explicit clock (deterministic idle tests).
    pub fn start_accessory_session_at(&mut self, now: Instant) -> ProtocolResult<u16> {
        if self.is_active() {
            self.last_used = Some(now);
            return Ok(self
                .stats
                .protocol_version
                .unwrap_or(AOA_MIN_HID_PROTOCOL_VERSION));
        }
        let version = match self.session.cached_protocol_version() {
            Some(v) => v,
            None => self.session.probe_protocol_version()?,
        };
        // Drop any half-registered remnant before registering a clean pair.
        let _ = self.session.close();
        self.session.register_abs_touch(AOA_POOL_TOUCH_HID_ID)?;
        if let Err(err) = self.session.register_keyboard(AOA_POOL_KEYBOARD_HID_ID) {
            let _ = self.session.close();
            return Err(err);
        }
        self.stats.registrations += 1;
        self.stats.protocol_version = Some(version);
        self.last_used = Some(now);
        Ok(version)
    }

    fn send(&mut self, id: u16, report: &[u8], now: Instant) -> ProtocolResult<()> {
        self.start_accessory_session_at(now)?;
        match self.session.send_hid_event(id, report) {
            Ok(()) => {
                self.stats.events_sent += 1;
                self.last_used = Some(now);
                Ok(())
            }
            Err(err) => {
                self.stats.send_failures += 1;
                let _ = self.session.close();
                self.last_used = None;
                Err(err)
            }
        }
    }

    /// Send one absolute-touch report on the persistent digitizer (registering it on first use).
    pub fn send_abs_touch_persistent(
        &mut self,
        pressed: bool,
        x: u16,
        y: u16,
    ) -> ProtocolResult<()> {
        self.send_abs_touch_persistent_at(pressed, x, y, Instant::now())
    }

    pub fn send_abs_touch_persistent_at(
        &mut self,
        pressed: bool,
        x: u16,
        y: u16,
        now: Instant,
    ) -> ProtocolResult<()> {
        let report = encode_aoa_abs_touch_report(pressed, x, y);
        self.send(AOA_POOL_TOUCH_HID_ID, &report, now)
    }

    /// Tap = pressed report followed by a released report at the same point.
    pub fn tap_persistent(&mut self, x: u16, y: u16) -> ProtocolResult<()> {
        self.send_abs_touch_persistent(true, x, y)?;
        self.send_abs_touch_persistent(false, x, y)
    }

    /// Press then release a single HID usage (`keycode`, with optional `modifiers`) on the
    /// persistent keyboard.
    pub fn send_key_persistent(&mut self, modifiers: u8, keycode: u8) -> ProtocolResult<()> {
        self.send_key_persistent_at(modifiers, keycode, Instant::now())
    }

    pub fn send_key_persistent_at(
        &mut self,
        modifiers: u8,
        keycode: u8,
        now: Instant,
    ) -> ProtocolResult<()> {
        let press = encode_aoa_keyboard_report(modifiers, &[keycode]);
        self.send(AOA_POOL_KEYBOARD_HID_ID, &press, now)?;
        let release = encode_aoa_keyboard_report(0, &[]);
        self.send(AOA_POOL_KEYBOARD_HID_ID, &release, now)
    }

    /// Unregister the pooled HID devices when idle for at least `idle_timeout`.
    /// Returns `true` when an expiry happened.
    pub fn expire_idle(&mut self) -> bool {
        self.expire_idle_at(Instant::now())
    }

    pub fn expire_idle_at(&mut self, now: Instant) -> bool {
        let Some(last) = self.last_used else {
            return false;
        };
        if self.session.registered_ids().is_empty()
            || now.saturating_duration_since(last) < self.idle_timeout
        {
            return false;
        }
        let _ = self.session.close();
        self.last_used = None;
        self.stats.idle_expiries += 1;
        true
    }

    /// Cleanly unregister every pooled HID device now (`ACCESSORY_UNREGISTER_HID`).
    pub fn close(&mut self) -> ProtocolResult<()> {
        self.last_used = None;
        self.session.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aoa_constants_and_vid_pid_helpers_match_spec() {
        assert_eq!(ACCESSORY_GET_PROTOCOL, 51);
        assert_eq!(ACCESSORY_SEND_STRING, 52);
        assert_eq!(ACCESSORY_START, 53);
        assert_eq!(ACCESSORY_REGISTER_HID, 54);
        assert_eq!(ACCESSORY_UNREGISTER_HID, 55);
        assert_eq!(ACCESSORY_SET_HID_REPORT_DESC, 56);
        assert_eq!(ACCESSORY_SEND_HID_EVENT, 57);

        assert!(is_aoa_usb_device(0x18D1, 0x2D00));
        assert!(is_aoa_usb_device(0x18D1, 0x2D01));
        assert!(is_aoa_usb_device(0x18D1, 0x2D05));
        assert!(!is_aoa_usb_device(0x18D1, 0x4EE7));
        assert!(is_candidate_android_usb_device(0x04E8, 0x6860));
        assert!(!is_candidate_android_usb_device(0x1234, 0x5678));
    }

    #[test]
    fn probe_protocol_accepts_v2_and_rejects_below_v2() {
        let mut v2 = AoaHidSession::new(MockAoaTransport::new(2));
        assert_eq!(v2.probe_protocol_version().unwrap(), 2);
        assert_eq!(v2.cached_protocol_version(), Some(2));
        let reqs = v2.transport().recorded();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].direction, ControlDirection::In);
        assert_eq!(reqs[0].request, ACCESSORY_GET_PROTOCOL);
        assert_eq!(reqs[0].value, 0);
        assert_eq!(reqs[0].index, 0);
        assert_eq!(reqs[0].length, 2);

        for bad_ver in [0u16, 1u16] {
            let mut old = AoaHidSession::new(MockAoaTransport::new(bad_ver));
            let err = old.probe_protocol_version().unwrap_err();
            assert_eq!(err.code(), "AOA_UNSUPPORTED_VERSION");
            assert_eq!(old.cached_protocol_version(), None);
        }
    }

    #[test]
    fn register_keyboard_mouse_and_reports_exact_framing() {
        let mock = MockAoaTransport::new(2);
        let mut session = AoaHidSession::new(mock);
        session.probe_protocol_version().unwrap();
        session.register_keyboard(1).unwrap();
        session.register_mouse(2).unwrap();
        session.register_abs_touch(3).unwrap();

        let kbd = encode_aoa_keyboard_report(0x02, &[0x04, 0x05]);
        assert_eq!(kbd, [0x02, 0x00, 0x04, 0x05, 0, 0, 0, 0]);
        session.send_keyboard_report(1, &kbd).unwrap();

        let mouse = encode_aoa_mouse_report(0x01, -12, 24, -1, 3);
        assert_eq!(mouse, [0x01, (-12i8) as u8, 24, (-1i8) as u8, 3]);
        session.send_mouse_report(2, &mouse).unwrap();

        let touch = encode_aoa_abs_touch_report(true, 16_384, 32_767);
        assert_eq!(touch[0], 1);
        assert_eq!(u16::from_le_bytes([touch[1], touch[2]]), 16_384);
        assert_eq!(u16::from_le_bytes([touch[3], touch[4]]), 32_767);
        session.send_abs_touch_report(3, &touch).unwrap();

        let recorded = session.transport().recorded();
        // 1 probe + 3*(register + set_desc) + 3 sends = 10 transfers
        assert_eq!(recorded.len(), 10);

        // Keyboard REGISTER_HID + SET_HID_REPORT_DESC
        assert_eq!(recorded[1].request, ACCESSORY_REGISTER_HID);
        assert_eq!(recorded[1].value, 1);
        assert_eq!(recorded[1].index, HID_KEYBOARD_REPORT_DESC.len() as u16);
        assert!(recorded[1].data.is_empty());

        assert_eq!(recorded[2].request, ACCESSORY_SET_HID_REPORT_DESC);
        assert_eq!(recorded[2].value, 1);
        assert_eq!(recorded[2].index, 0);
        assert_eq!(recorded[2].data, HID_KEYBOARD_REPORT_DESC);

        // Mouse REGISTER_HID + SET_HID_REPORT_DESC
        assert_eq!(recorded[3].request, ACCESSORY_REGISTER_HID);
        assert_eq!(recorded[3].value, 2);
        assert_eq!(recorded[3].index, HID_MOUSE_REPORT_DESC.len() as u16);
        assert_eq!(recorded[4].request, ACCESSORY_SET_HID_REPORT_DESC);
        assert_eq!(recorded[4].value, 2);
        assert_eq!(recorded[4].data, HID_MOUSE_REPORT_DESC);

        // Touch REGISTER_HID + SET_HID_REPORT_DESC
        assert_eq!(recorded[5].request, ACCESSORY_REGISTER_HID);
        assert_eq!(recorded[5].value, 3);
        assert_eq!(recorded[5].index, HID_ABS_TOUCH_REPORT_DESC.len() as u16);
        assert_eq!(recorded[6].data, HID_ABS_TOUCH_REPORT_DESC);

        // Reports
        assert_eq!(recorded[7].request, ACCESSORY_SEND_HID_EVENT);
        assert_eq!(recorded[7].value, 1);
        assert_eq!(recorded[7].index, 0);
        assert_eq!(recorded[7].data, kbd);

        assert_eq!(recorded[8].request, ACCESSORY_SEND_HID_EVENT);
        assert_eq!(recorded[8].value, 2);
        assert_eq!(recorded[8].data, mouse);

        assert_eq!(recorded[9].request, ACCESSORY_SEND_HID_EVENT);
        assert_eq!(recorded[9].value, 3);
        assert_eq!(recorded[9].data, touch);

        session.unregister_hid(2).unwrap();
        assert!(!session.registered_ids().contains(&2));
        session.close().unwrap();
        assert!(session.registered_ids().is_empty());

        let after_close = session.transport().recorded();
        let unreg_ids: Vec<u16> = after_close
            .iter()
            .filter(|t| t.request == ACCESSORY_UNREGISTER_HID)
            .map(|t| t.value)
            .collect();
        assert_eq!(unreg_ids, vec![2, 1, 3]);
    }

    #[test]
    fn drop_automatically_unregisters_active_hids() {
        let mut session = AoaHidSession::new(MockAoaTransport::new(2));
        session.register_keyboard(7).unwrap();
        session.register_mouse(9).unwrap();

        // Inspect through explicit close via Drop simulation using Arc? Use a wrapper mock!
        struct SharedMock(std::sync::Arc<MockAoaTransport>);
        impl AoaControlTransport for SharedMock {
            fn control_out(&self, r: u8, v: u16, i: u16, d: &[u8]) -> ProtocolResult<()> {
                self.0.control_out(r, v, i, d)
            }
            fn control_in(&self, r: u8, v: u16, i: u16, l: u16) -> ProtocolResult<Vec<u8>> {
                self.0.control_in(r, v, i, l)
            }
        }

        drop(session);
        let shared = std::sync::Arc::new(MockAoaTransport::new(2));
        {
            let mut s = AoaHidSession::new(SharedMock(shared.clone()));
            s.register_keyboard(11).unwrap();
            s.register_mouse(12).unwrap();
        }
        let unreg: Vec<u16> = shared
            .recorded()
            .iter()
            .filter(|t| t.request == ACCESSORY_UNREGISTER_HID)
            .map(|t| t.value)
            .collect();
        assert_eq!(unreg, vec![11, 12]);
    }

    #[test]
    fn large_descriptor_over_16384_is_chunked_with_exact_windex_offsets() {
        let large_desc: Vec<u8> = (0..20_000usize).map(|i| (i & 0xFF) as u8).collect();
        let mut session = AoaHidSession::new(MockAoaTransport::new(2));
        session.register_hid(42, &large_desc).unwrap();

        let rec = session.transport().recorded();
        assert_eq!(rec.len(), 3);
        assert_eq!(rec[0].request, ACCESSORY_REGISTER_HID);
        assert_eq!(rec[0].value, 42);
        assert_eq!(rec[0].index, 20_000);

        assert_eq!(rec[1].request, ACCESSORY_SET_HID_REPORT_DESC);
        assert_eq!(rec[1].value, 42);
        assert_eq!(rec[1].index, 0);
        assert_eq!(rec[1].data.len(), 16_384);
        assert_eq!(rec[1].data, large_desc[..16_384]);

        assert_eq!(rec[2].request, ACCESSORY_SET_HID_REPORT_DESC);
        assert_eq!(rec[2].value, 42);
        assert_eq!(rec[2].index, 16_384);
        assert_eq!(rec[2].data.len(), 3_616);
        assert_eq!(rec[2].data, large_desc[16_384..]);
    }

    #[test]
    fn custom_small_descriptor_chunks_and_safety_rejections() {
        let mut session = AoaHidSession::new(MockAoaTransport::new(2))
            .with_max_desc_chunk_size(16)
            .unwrap();
        session.register_mouse(5).unwrap();
        let recorded = session.transport().recorded();
        let chunks: Vec<&RecordedControlTransfer> = recorded
            .iter()
            .filter(|t| t.request == ACCESSORY_SET_HID_REPORT_DESC)
            .collect();
        let expected_chunks = HID_MOUSE_REPORT_DESC.len().div_ceil(16);
        assert_eq!(chunks.len(), expected_chunks);
        let mut reassembled = Vec::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.index, (idx * 16) as u16);
            reassembled.extend_from_slice(&chunk.data);
        }
        assert_eq!(reassembled, HID_MOUSE_REPORT_DESC);

        // Reject empty and >65535 descriptors
        assert_eq!(
            session.register_hid(6, &[]).unwrap_err().code(),
            "AOA_INVALID_DESCRIPTOR"
        );
        let too_big = vec![0u8; 65_536];
        assert_eq!(
            session.register_hid(6, &too_big).unwrap_err().code(),
            "AOA_INVALID_DESCRIPTOR"
        );
        // Reject duplicate id
        assert_eq!(
            session.register_mouse(5).unwrap_err().code(),
            "AOA_DUPLICATE_HID_ID"
        );
        // Reject send on unregistered id
        assert_eq!(
            session
                .send_keyboard_report(99, &[0; 8])
                .unwrap_err()
                .code(),
            "AOA_HID_NOT_REGISTERED"
        );
        // Reject invalid chunk sizes
        assert!(
            AoaHidSession::new(MockAoaTransport::new(2))
                .with_max_desc_chunk_size(0)
                .is_err()
        );
        assert!(
            AoaHidSession::new(MockAoaTransport::new(2))
                .with_max_desc_chunk_size(16_385)
                .is_err()
        );
    }

    #[test]
    fn start_accessory_mode_and_rollover_and_failure_cleanup() {
        let mock = MockAoaTransport::new(2);
        let ver = start_accessory_mode(&mock, &AoaAccessoryIdentity::default()).unwrap();
        assert_eq!(ver, 2);
        let rec = mock.recorded();
        assert_eq!(rec.len(), 8);
        assert_eq!(rec[0].request, ACCESSORY_GET_PROTOCOL);
        for i in 0..6 {
            assert_eq!(rec[1 + i].request, ACCESSORY_SEND_STRING);
            assert_eq!(rec[1 + i].index, i as u16);
            assert_eq!(rec[1 + i].data.last(), Some(&0u8));
        }
        assert_eq!(rec[7].request, ACCESSORY_START);

        // Keyboard rollover (>6 keys fills with 0x01)
        let rollover = encode_aoa_keyboard_report(0, &[4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(rollover, [0, 0, 1, 1, 1, 1, 1, 1]);

        // Descriptor upload failure rolls back with ACCESSORY_UNREGISTER_HID
        let fail_mock = MockAoaTransport::new(2);
        fail_mock.set_fail_on_request(Some(ACCESSORY_SET_HID_REPORT_DESC));
        let mut fail_session = AoaHidSession::new(fail_mock);
        let err = fail_session.register_keyboard(3).unwrap_err();
        assert_eq!(err.code(), "AOA_USB_TRANSFER_ERROR");
        assert!(!fail_session.registered_ids().contains(&3));
        assert!(
            fail_session
                .transport()
                .recorded()
                .iter()
                .any(|t| t.request == ACCESSORY_UNREGISTER_HID && t.value == 3)
        );
    }

    fn count(t: &MockAoaTransport, req: u8) -> usize {
        t.recorded().iter().filter(|r| r.request == req).count()
    }

    #[test]
    fn pool_registers_once_across_repeated_taps_and_keys() {
        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), DEFAULT_AOA_POOL_IDLE);
        assert!(!pool.is_active());
        assert_eq!(pool.start_accessory_session().unwrap(), 2);
        assert!(pool.is_active());
        let t = pool.session().transport();
        assert_eq!(count(t, ACCESSORY_REGISTER_HID), 2);
        assert_eq!(count(t, ACCESSORY_GET_PROTOCOL), 1);
        let before = t.recorded().len();
        // Idempotent restart performs no USB transfers.
        pool.start_accessory_session().unwrap();
        assert_eq!(pool.session().transport().recorded().len(), before);

        for i in 0..10u16 {
            pool.tap_persistent(100 + i, 200).unwrap();
        }
        pool.send_key_persistent(0, 0x04).unwrap();
        let t = pool.session().transport();
        assert_eq!(
            count(t, ACCESSORY_REGISTER_HID),
            2,
            "descriptors never re-enumerated"
        );
        assert_eq!(count(t, ACCESSORY_SET_HID_REPORT_DESC), 2);
        assert_eq!(count(t, ACCESSORY_SEND_HID_EVENT), 22);
        let st = pool.stats();
        assert!(st.session_active);
        assert_eq!(
            (st.registrations, st.events_sent, st.send_failures),
            (1, 22, 0)
        );
        assert_eq!(st.protocol_version, Some(2));
    }

    #[test]
    fn pool_lazy_starts_on_first_send_and_encodes_reports() {
        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), DEFAULT_AOA_POOL_IDLE);
        pool.send_abs_touch_persistent(true, 0x1234, 0x0456)
            .unwrap();
        let rec = pool.session().transport().recorded();
        let ev = rec
            .iter()
            .rev()
            .find(|r| r.request == ACCESSORY_SEND_HID_EVENT)
            .unwrap();
        assert_eq!(ev.value, AOA_POOL_TOUCH_HID_ID);
        assert_eq!(ev.data, encode_aoa_abs_touch_report(true, 0x1234, 0x0456));
        pool.send_key_persistent(0x02, 0x05).unwrap();
        let events: Vec<_> = pool
            .session()
            .transport()
            .recorded()
            .into_iter()
            .filter(|r| {
                r.request == ACCESSORY_SEND_HID_EVENT && r.value == AOA_POOL_KEYBOARD_HID_ID
            })
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data, encode_aoa_keyboard_report(0x02, &[0x05]));
        assert_eq!(events[1].data, encode_aoa_keyboard_report(0, &[]));
    }

    #[test]
    fn pool_idle_expiry_unregisters_then_reregisters_on_next_use() {
        let t0 = Instant::now();
        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), Duration::from_secs(30));
        assert!(
            !pool.expire_idle_at(t0),
            "nothing to expire before first use"
        );
        pool.send_abs_touch_persistent_at(true, 1, 1, t0).unwrap();
        assert!(!pool.expire_idle_at(t0 + Duration::from_secs(29)));
        assert!(pool.is_active());
        assert!(pool.expire_idle_at(t0 + Duration::from_secs(30)));
        assert!(!pool.is_active());
        assert_eq!(
            count(pool.session().transport(), ACCESSORY_UNREGISTER_HID),
            2
        );
        assert!(
            !pool.expire_idle_at(t0 + Duration::from_secs(99)),
            "already expired"
        );

        let t1 = t0 + Duration::from_secs(100);
        pool.send_abs_touch_persistent_at(false, 1, 1, t1).unwrap();
        assert!(pool.is_active());
        let st = pool.stats();
        assert_eq!((st.registrations, st.idle_expiries), (2, 1));
        assert_eq!(count(pool.session().transport(), ACCESSORY_REGISTER_HID), 4);
        // Activity refreshes the idle clock.
        pool.send_abs_touch_persistent_at(true, 1, 1, t1 + Duration::from_secs(25))
            .unwrap();
        assert!(!pool.expire_idle_at(t1 + Duration::from_secs(50)));
        assert!(pool.expire_idle_at(t1 + Duration::from_secs(56)));
    }

    #[test]
    fn pool_send_failure_invalidates_without_auto_retry_and_recovers() {
        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), DEFAULT_AOA_POOL_IDLE);
        pool.start_accessory_session().unwrap();
        pool.session()
            .transport()
            .set_fail_on_request(Some(ACCESSORY_SEND_HID_EVENT));
        let sent_before = count(pool.session().transport(), ACCESSORY_SEND_HID_EVENT);
        assert!(pool.send_abs_touch_persistent(true, 5, 5).is_err());
        assert_eq!(
            count(pool.session().transport(), ACCESSORY_SEND_HID_EVENT),
            sent_before,
            "failed sends are recorded as failed, not repeated"
        );
        assert!(
            !pool.is_active(),
            "registration invalidated after a failed send"
        );
        assert_eq!(pool.stats().send_failures, 1);

        pool.session().transport().set_fail_on_request(None);
        pool.send_abs_touch_persistent(true, 5, 5).unwrap();
        assert!(pool.is_active());
        assert_eq!(pool.stats().registrations, 2);
    }

    #[test]
    fn pool_rejects_aoa_v1_and_cleans_up_half_registration() {
        let mut v1 = AoaHidSessionPool::new(MockAoaTransport::new(1), DEFAULT_AOA_POOL_IDLE);
        assert_eq!(
            v1.start_accessory_session().unwrap_err().code(),
            "AOA_UNSUPPORTED_VERSION"
        );
        assert!(!v1.is_active());
        assert_eq!(count(v1.session().transport(), ACCESSORY_REGISTER_HID), 0);

        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), DEFAULT_AOA_POOL_IDLE);
        pool.session()
            .transport()
            .set_fail_on_request(Some(ACCESSORY_SET_HID_REPORT_DESC));
        assert!(pool.start_accessory_session().is_err());
        assert!(!pool.is_active());
        assert!(pool.session().registered_ids().is_empty());
    }

    #[test]
    fn pool_close_and_drop_unregister_everything() {
        let mut pool = AoaHidSessionPool::new(MockAoaTransport::new(2), DEFAULT_AOA_POOL_IDLE);
        pool.start_accessory_session().unwrap();
        pool.close().unwrap();
        assert!(!pool.is_active());
        let t = pool.session().transport();
        let unregistered: Vec<u16> = t
            .recorded()
            .iter()
            .filter(|r| r.request == ACCESSORY_UNREGISTER_HID)
            .map(|r| r.value)
            .collect();
        assert_eq!(
            unregistered,
            vec![AOA_POOL_TOUCH_HID_ID, AOA_POOL_KEYBOARD_HID_ID]
        );
        assert!(pool.close().is_ok());
    }
}
