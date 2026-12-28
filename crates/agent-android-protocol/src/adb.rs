//! Pure-Rust async ADB transport (`adb` CLI + direct TCP 5037 smart-socket RPC).
//!
//! Includes fast USB raw RGBA `exec-out screencap` ({12,16,20}-byte header auto-detection),
//! Wireless `-p` PNG fallback, native `sync:` push/pull (`0600`), Wireless Debugging
//! `host:pair` / `host:connect` (pairing code never reaches `/proc/<pid>/cmdline`), strict
//! smart-socket framing, and settings helpers.
//!
//! Safety contract for device-facing commands:
//! * The CLI fallback is only taken when the TCP-5037 request provably never reached the
//!   device (connection refused / service refused). `ADB_TIMEOUT`, mid-stream failures, and
//!   authorization/offline errors are returned as-is so mutating commands are never replayed.
//! * The CLI fallback passes one POSIX-quoted command string to `adb shell`, never raw argv.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::{ColorType, ImageEncoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::adb_sync::{SyncStat, sync_quit, sync_recv, sync_send, sync_stat};
use crate::direct_adb::{
    AdbKeyPair, DirectAdbConnection, direct_adb_env_enabled, pair_direct_host_port,
};
use crate::dumpsys::{parse_surfaceflinger_display_ids, resolve_sf_display_id};
use crate::error::{ProtocolError, ProtocolResult};
use crate::process::background_command;
use crate::stream::BoxedAdbStream;
use crate::types::{AdbDevice, AppInfo, MdnsService, SurfaceFlingerDisplay, classify_transport};

pub const ADB_PATH_ENV: &str = "AGENT_ANDROID_ADB_PATH";
pub const SERIAL_ENV: &str = "AGENT_ANDROID_SERIAL";
/// Standard ADB env var naming the ADB server host (honored by `adb` itself).
pub const ADB_SERVER_HOST_ENV: &str = "ANDROID_ADB_SERVER_HOST";
/// Legacy/alternate ADB server address env var.
pub const ADB_SERVER_ADDRESS_ENV: &str = "ANDROID_ADB_SERVER_ADDRESS";
/// Standard ADB env var naming the ADB server port.
pub const ADB_SERVER_PORT_ENV: &str = "ANDROID_ADB_SERVER_PORT";
pub const DEFAULT_ADB_SERVER_HOST: &str = "127.0.0.1";
pub const DEFAULT_ADB_SERVER_PORT: u16 = 5037;
/// Maximum smart-socket request length (4 hex digits).
pub const ADB_MAX_FRAME_LEN: usize = 0xFFFF;
/// Upper bound on bytes buffered from a single ADB smart-socket stream (`shell`, `exec`, `abb_exec`).
/// Large enough for 4K raw RGBA screencaps (~33 MiB) while defending against runaway OOM streams.
pub const MAX_ADB_STREAM_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PUSH_BYTES: u64 = 512 * 1024 * 1024;
pub const SAFE_REMOTE_PREFIXES: &[&str] = &[
    "/data/local/tmp/",
    "/sdcard/Download/",
    "/storage/emulated/0/Download/",
    "/sdcard/Pictures/",
    "/storage/emulated/0/Pictures/",
];
/// Shared-storage prefixes for which a MediaStore scan makes sense after `push`.
pub const MEDIA_SCAN_PREFIXES: &[&str] = &[
    "/sdcard/Download/",
    "/storage/emulated/0/Download/",
    "/sdcard/Pictures/",
    "/storage/emulated/0/Pictures/",
];
/// Marker appended to legacy `shell:` (v1) commands to recover the exit status.
pub const SHELL_V1_RC_MARKER: &str = "__AGENT_ANDROID_RC=";

/// Validate a remote Android path for `push` (blocks traversal and system partitions).
pub fn validate_remote_push_path(remote_path: &str) -> ProtocolResult<String> {
    let cleaned = remote_path.trim();
    if cleaned.is_empty()
        || cleaned.contains('\0')
        || cleaned.contains("..")
        || !cleaned.starts_with('/')
    {
        return Err(ProtocolError::coded(
            "UNSAFE_REMOTE_PATH",
            format!("Invalid or unsafe remote push path: {remote_path:?}"),
        ));
    }
    if !SAFE_REMOTE_PREFIXES
        .iter()
        .any(|prefix| cleaned.starts_with(prefix))
    {
        return Err(ProtocolError::coded(
            "UNSAFE_REMOTE_PATH",
            format!(
                "Remote push path must be under /data/local/tmp/, /sdcard/Download/, or /sdcard/Pictures/: {remote_path:?}"
            ),
        ));
    }
    Ok(cleaned.to_string())
}

/// Validate a remote Android path for read-only `pull`.
pub fn validate_remote_pull_path(remote_path: &str) -> ProtocolResult<String> {
    let cleaned = remote_path.trim();
    if cleaned.is_empty()
        || cleaned.contains('\0')
        || cleaned.contains("..")
        || !cleaned.starts_with('/')
    {
        return Err(ProtocolError::coded(
            "UNSAFE_REMOTE_PATH",
            format!("Invalid remote pull path: {remote_path:?}"),
        ));
    }
    Ok(cleaned.to_string())
}

/// Returns `true` when `remote_path` lives on shared storage indexed by MediaStore.
pub fn is_media_scan_path(remote_path: &str) -> bool {
    MEDIA_SCAN_PREFIXES
        .iter()
        .any(|prefix| remote_path.starts_with(prefix))
}

/// Known ADB connection states used for right-to-left parsing of `adb devices -l`
/// (tolerates spaces in serial numbers and platform-varying USB devpaths).
const ADB_CONNECTION_STATES: &[&str] = &[
    "device",
    "offline",
    "unauthorized",
    "authorizing",
    "connecting",
    "bootloader",
    "recovery",
    "sideload",
    "rescue",
    "detached",
    "no", // "no permissions"
    "host",
];

/// Returns `true` for a bare Linux sysfs USB devpath token such as `1-5` or `3-1.4.2`.
fn is_bare_usb_devpath(tok: &str) -> bool {
    let Some((bus, port)) = tok.split_once('-') else {
        return false;
    };
    !bus.is_empty()
        && bus.bytes().all(|b| b.is_ascii_digit())
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && port.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && port.bytes().last().is_some_and(|b| b.is_ascii_digit())
}

/// Parse `adb devices -l` output right-to-left into `AdbDevice` entries.
pub fn parse_adb_devices(output: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("List of devices")
            || trimmed.starts_with('*')
            || trimmed.starts_with("adb server ")
            || trimmed.starts_with("adb: ")
            || trimmed.starts_with("error:")
        {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        // Scan right-to-left: trailing `key:value` metadata (and bare Linux devpaths) precede
        // the state token, and everything to the left of the state token is the serial.
        let mut model = None;
        let mut product = None;
        let mut device = None;
        let mut transport_id = None;
        let mut usb = None;

        let mut idx = tokens.len();
        while idx > 1 {
            let tok = tokens[idx - 1];
            if let Some((k, v)) = tok.split_once(':') {
                if matches!(k, "model" | "product" | "device" | "transport_id" | "usb") {
                    match k {
                        "model" => model = Some(v.to_string()),
                        "product" => product = Some(v.to_string()),
                        "device" => device = Some(v.to_string()),
                        "transport_id" => transport_id = Some(v.to_string()),
                        "usb" => usb = Some(v.to_string()),
                        _ => {}
                    }
                    idx -= 1;
                    continue;
                }
            }
            if idx > 2
                && is_bare_usb_devpath(tok)
                && ADB_CONNECTION_STATES.contains(&tokens[idx - 2])
            {
                usb.get_or_insert_with(|| tok.to_string());
                idx -= 1;
                continue;
            }
            break;
        }
        // Locate known state token scanning backward from `idx - 1`.
        let mut state_pos = None;
        for pos in (1..idx).rev() {
            if ADB_CONNECTION_STATES.contains(&tokens[pos]) {
                state_pos = Some(pos);
                break;
            }
        }
        let state_idx = state_pos.unwrap_or(1);
        let serial = tokens[..state_idx].join(" ");
        if serial.is_empty() {
            continue;
        }
        let state = if tokens[state_idx] == "no"
            && state_idx + 1 < tokens.len()
            && tokens[state_idx + 1].starts_with("permissions")
        {
            "no permissions".to_string()
        } else {
            tokens[state_idx].to_string()
        };
        devices.push(AdbDevice {
            transport: classify_transport(&serial),
            serial,
            state,
            model,
            product,
            device,
            transport_id,
            usb,
            avd_name: None,
        });
    }
    devices
}

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Strip any warning text preceding the PNG signature `\x89PNG\r\n\x1a\n`
/// (e.g., Android multi-display `screencap -p` notices).
pub fn trim_png_prefix(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() < 24 {
        return None;
    }
    if &raw[..8] == PNG_SIG {
        return Some(raw);
    }
    raw.windows(8)
        .position(|w| w == PNG_SIG)
        .map(|pos| &raw[pos..])
        .filter(|slice| slice.len() >= 24)
}

/// Like [`trim_png_prefix`], but fails with `SCREENCAP_TRUNCATED` unless the PNG runs from `IHDR`
/// through `IEND`. `Ok(None)` means `raw` holds no PNG signature at all.
///
/// An `exec:` stream cut mid-transfer ends in a plain EOF, so only the PNG itself shows the loss.
/// Walks chunk headers only (no inflate, no CRC); bytes after `IEND` are kept.
pub fn complete_png(raw: &[u8]) -> ProtocolResult<Option<&[u8]>> {
    let Some(start) = raw.windows(8).position(|w| w == PNG_SIG) else {
        return Ok(None);
    };
    let png = &raw[start..];
    if png.get(12..16).is_some_and(|kind| kind == b"IHDR") {
        let mut pos = PNG_SIG.len();
        while let Some(&[l0, l1, l2, l3, ref kind @ ..]) = png.get(pos..pos + 8) {
            // length + type + data + CRC
            let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
            pos = pos.saturating_add(12).saturating_add(len);
            if pos > png.len() {
                break;
            }
            if kind == b"IEND" {
                return Ok(Some(png));
            }
        }
    }
    Err(ProtocolError::coded(
        "SCREENCAP_TRUNCATED",
        format!(
            "Screen capture PNG is incomplete: {} bytes received without reaching IEND.",
            png.len()
        ),
    ))
}

/// POSIX single-quote shell argument escaping for `adb shell` / `shell,v2,raw:` commands.
pub fn shell_quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=' | b'@')
        })
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\"'\"'"))
}

/// Join `adb shell` argv into one device-shell command string.
///
/// A single element is treated as a pre-built shell command (so callers can pass pipelines);
/// multiple elements are each POSIX-quoted so no argument can inject shell syntax.
pub fn join_shell_args(args: &[&str]) -> String {
    if args.len() == 1 {
        args[0].to_string()
    } else {
        args.iter()
            .map(|a| shell_quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Parse `adb mdns services` output into `MdnsService` entries.
///
/// Columns are tab-separated (instance names may contain spaces); trailing DNS-SD `.` is
/// stripped from the service type, and bare `host` endpoints are normalized to `host:5555`
/// except for `_adb-tls-connect` (whose port is always explicit and randomized).
pub fn parse_mdns_services(output: &str) -> Vec<MdnsService> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("List of discovered")
            || trimmed.starts_with("ERROR:")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let tab_parts: Vec<&str> = trimmed
            .split('\t')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let parts: Vec<&str> = if tab_parts.len() >= 3 {
            tab_parts
        } else {
            trimmed.split_whitespace().collect()
        };
        if parts.len() < 3 {
            continue;
        }
        let n = parts.len();
        let instance = parts[..n - 2].join(" ");
        let service_type = parts[n - 2].trim_end_matches('.').to_string();
        let mut endpoint = parts[n - 1].trim_end_matches('.').to_string();
        let has_port = endpoint.rsplit_once(':').is_some_and(|(h, p)| {
            !h.is_empty()
                && !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && !h.ends_with(':')
        });
        if !has_port && !service_type.contains("_adb-tls-connect") {
            endpoint = format!("{endpoint}:5555");
        }
        out.push(MdnsService {
            instance,
            service_type,
            endpoint,
        });
    }
    out
}

/// Pick the raw `screencap` header length for `payload_len` bytes of `expected` pixel bytes.
///
/// Exact matches win (`16`: API 28+ with color space, `20`: some OEM/API 34 builds,
/// `12`: legacy); otherwise the first header that leaves enough room is used.
pub fn raw_screencap_header_len(payload_len: usize, expected: usize) -> Option<usize> {
    for h in [16usize, 20, 12] {
        if payload_len == h + expected {
            return Some(h);
        }
    }
    [16usize, 12, 20]
        .into_iter()
        .find(|h| payload_len >= h + expected)
}

/// Decode raw RGBA `adb exec-out screencap` payload ({12,16,20}-byte header)
/// into `(png_bytes, width, height)` using fast lossless PNG compression.
pub fn decode_raw_screencap_to_png(raw: &[u8]) -> ProtocolResult<(Vec<u8>, u32, u32)> {
    if raw.len() < 16 {
        return Err(ProtocolError::coded(
            "SCREENCAP_ERROR",
            format!("Raw screencap payload too small ({} bytes).", raw.len()),
        ));
    }
    let width = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let height = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let format = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err(ProtocolError::coded(
            "SCREENCAP_ERROR",
            format!("Invalid raw screencap dimensions {width}x{height}."),
        ));
    }
    if format != 1 {
        return Err(ProtocolError::coded(
            "SCREENCAP_ERROR",
            format!("Unsupported raw screencap pixel format {format} (expected RGBA_8888=1)."),
        ));
    }
    let expected = (width as usize) * (height as usize) * 4;
    let Some(header) = raw_screencap_header_len(raw.len(), expected) else {
        return Err(ProtocolError::coded(
            "SCREENCAP_ERROR",
            format!(
                "Truncated raw screencap: got {} bytes for {width}x{height} RGBA.",
                raw.len()
            ),
        ));
    };
    let pixels = &raw[header..header + expected];

    let mut png = Vec::with_capacity(expected / 4);
    {
        let encoder = PngEncoder::new_with_quality(
            Cursor::new(&mut png),
            CompressionType::Fast,
            PngFilter::Adaptive,
        );
        encoder
            .write_image(pixels, width, height, ColorType::Rgba8.into())
            .map_err(|e| ProtocolError::coded("PNG_ENCODE_ERROR", e.to_string()))?;
    }
    Ok((png, width, height))
}

/// AOSP `shell,v2` packet IDs (AOSP `shell_protocol.h`).
pub const SHELL_V2_ID_STDIN: u8 = 0;
pub const SHELL_V2_ID_STDOUT: u8 = 1;
pub const SHELL_V2_ID_STDERR: u8 = 2;
pub const SHELL_V2_ID_EXIT: u8 = 3;
pub const SHELL_V2_ID_CLOSE_STDIN: u8 = 4;

/// POSIX file-type bitmask (`S_IFMT`) for ADB `sync:` `STAT`/`LIST` entries.
pub const SYNC_S_IFMT: u32 = 0o170_000;
pub const SYNC_S_IFDIR: u32 = 0o040_000;

/// Returns `true` when an ADB `sync:` mode word represents a directory (properly masking `S_IFMT`).
pub fn sync_mode_is_dir(mode: u32) -> bool {
    (mode & SYNC_S_IFMT) == SYNC_S_IFDIR
}

/// Decoded `shell,v2` output (`stdout`, `stderr`, unsigned `u8` exit status `0..=255`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShellV2Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Exit status (`0` when no well-formed `ID_EXIT` packet arrived; see `exit_received`).
    pub exit_code: u8,
    /// `true` once a well-formed 1-byte `ID_EXIT` packet was decoded.
    pub exit_received: bool,
    /// `true` when the stream ended mid-packet or carried a malformed `ID_EXIT`.
    pub truncated: bool,
}

impl ShellV2Output {
    /// Lossy UTF-8 `stdout`.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    /// Lossy UTF-8 `stdout` followed by `stderr` (merged view for exit-0 diagnostics).
    pub fn merged_text(&self) -> String {
        let mut merged = String::from_utf8_lossy(&self.stdout).to_string();
        if !self.stderr.is_empty() {
            if !merged.is_empty() && !merged.ends_with('\n') {
                merged.push('\n');
            }
            merged.push_str(&String::from_utf8_lossy(&self.stderr));
        }
        merged
    }
}

/// Encode one `shell,v2` packet `[id:u8][len:u32 LE][payload]`.
pub fn encode_shell_v2_packet(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(id);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a `shell,v2` binary packet stream (`[id:u8][len:u32 LE][payload]`) leniently,
/// flagging `truncated` / `exit_received` instead of failing.
pub fn decode_shell_v2_stream(raw: &[u8]) -> ShellV2Output {
    let mut out = ShellV2Output::default();
    let mut pos = 0usize;
    while pos < raw.len() {
        if pos + 5 > raw.len() {
            out.truncated = true;
            break;
        }
        let id = raw[pos];
        let len =
            u32::from_le_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + len > raw.len() {
            out.truncated = true;
            break;
        }
        let payload = &raw[pos..pos + len];
        pos += len;
        match id {
            SHELL_V2_ID_STDOUT => out.stdout.extend_from_slice(payload),
            SHELL_V2_ID_STDERR => out.stderr.extend_from_slice(payload),
            SHELL_V2_ID_EXIT => {
                if payload.len() == 1 {
                    // Unsigned u8 (`0..=255`), never sign-extended!
                    out.exit_code = payload[0];
                    out.exit_received = true;
                } else {
                    out.truncated = true;
                }
            }
            _ => {}
        }
    }
    out
}

/// Strictly decode a complete `shell,v2` stream, failing with `ADB_STREAM_TRUNCATED` when the
/// stream ends mid-packet or without a well-formed `ID_EXIT` (outcome must be treated as
/// unknown: the command may or may not have completed).
pub fn try_decode_shell_v2_stream(raw: &[u8]) -> ProtocolResult<ShellV2Output> {
    let out = decode_shell_v2_stream(raw);
    if out.truncated || !out.exit_received {
        return Err(ProtocolError::with_hint(
            "ADB_STREAM_TRUNCATED",
            format!(
                "shell,v2 stream ended without a valid exit status ({} bytes, {} stdout, {} stderr).",
                raw.len(),
                out.stdout.len(),
                out.stderr.len()
            ),
            "Outcome unknown: observe device state before retrying.",
        ));
    }
    Ok(out)
}

/// Wrap a legacy `shell:` (v1) command so its exit status is printed after its output.
pub fn wrap_shell_v1_with_rc(cmd: &str) -> String {
    format!("{cmd}; printf '\\n{SHELL_V1_RC_MARKER}%d\\n' \"$?\"")
}

/// Split a legacy `shell:` (v1) output produced by [`wrap_shell_v1_with_rc`] into
/// `(output, exit_status)`; `exit_status` is `None` when the marker is missing (truncated).
pub fn parse_shell_v1_rc(raw: &[u8]) -> (Vec<u8>, Option<u8>) {
    let marker = format!("\n{SHELL_V1_RC_MARKER}");
    let needle = marker.as_bytes();
    let Some(pos) = raw.windows(needle.len()).rposition(|w| w == needle) else {
        return (raw.to_vec(), None);
    };
    let tail = &raw[pos + needle.len()..];
    let digits: String = tail
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .map(|&b| b as char)
        .collect();
    let rc = digits.parse::<u16>().ok().map(|v| v.min(255) as u8);
    (raw[..pos].to_vec(), rc)
}

/// Classify ADB server / CLI error text into a structured error (device-state aware).
pub fn classify_adb_error_text(text: &str) -> Option<ProtocolError> {
    let lower = text.to_ascii_lowercase();
    let trimmed = text.trim().to_string();
    if lower.contains("unauthorized") {
        return Some(ProtocolError::with_hint(
            "DEVICE_UNAUTHORIZED",
            trimmed,
            "Unlock the Android device and accept the 'Allow USB debugging' prompt.",
        ));
    }
    if lower.contains("still authorizing") || lower.contains("authorizing") {
        return Some(ProtocolError::with_hint(
            "DEVICE_AUTHORIZING",
            trimmed,
            "The device is still authorizing this host; wait a moment and retry.",
        ));
    }
    if lower.contains("no permissions") || lower.contains("insufficient permissions") {
        return Some(ProtocolError::with_hint(
            "DEVICE_NO_PERMISSIONS",
            trimmed,
            "Fix USB permissions (udev rules / plugdev group) and run `adb kill-server`.",
        ));
    }
    if lower.contains("device offline") || (lower.contains("offline") && lower.contains("device")) {
        return Some(ProtocolError::coded("DEVICE_OFFLINE", trimmed));
    }
    if lower.contains("more than one device") || lower.contains("more than one emulator") {
        return Some(ProtocolError::with_hint(
            "MULTIPLE_DEVICES",
            trimmed,
            "Pass `--serial <SERIAL>` or set AGENT_ANDROID_SERIAL.",
        ));
    }
    if (lower.contains("not found") && lower.contains("device")) || lower.contains("no devices") {
        return Some(ProtocolError::coded("DEVICE_NOT_FOUND", trimmed));
    }
    if lower.contains("server version")
        && (lower.contains("doesn't match") || lower.contains("mismatch"))
    {
        return Some(ProtocolError::with_hint(
            "ADB_SERVER_VERSION_MISMATCH",
            trimmed,
            "Multiple adb versions are fighting over port 5037; use one Platform-Tools install.",
        ));
    }
    if lower.contains("protocol fault") {
        return Some(ProtocolError::with_hint(
            "ADB_PROTOCOL_FAULT",
            trimmed,
            "The ADB connection broke mid-request; reconnect the device and retry.",
        ));
    }
    None
}

/// Map a `FAIL` reply from the ADB server into a structured error. Device-state failures keep
/// their `DEVICE_*` codes; anything else (e.g. `closed`, unknown service) is `ADB_RPC_FAILED`,
/// which means the service never started on the device.
pub fn classify_adb_rpc_failure(message: &str) -> ProtocolError {
    classify_adb_error_text(message)
        .unwrap_or_else(|| ProtocolError::coded("ADB_RPC_FAILED", message.trim().to_string()))
}

/// Returns `true` only when a TCP-5037 failure proves the request never reached the device,
/// so retrying through the `adb` CLI cannot double-execute a mutating command.
pub fn rpc_error_allows_cli_fallback(err: &ProtocolError) -> bool {
    match err {
        // Raw I/O errors only surface before the service request is acknowledged
        // (connect refused, server reset during `host:transport`).
        ProtocolError::Io(_) => true,
        ProtocolError::Coded { code, .. } => matches!(code.as_str(), "ADB_RPC_FAILED"),
        ProtocolError::Json(_) => false,
    }
}

/// Classify `adb connect` / `host:connect` output (exit code 0 even on failure).
pub fn classify_adb_connect_output(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    let failed = [
        "cannot",
        "refused",
        "error",
        "failed",
        "unable to connect",
        "no route",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if failed || !lower.contains("connected to") {
        return Err(text.trim().to_string());
    }
    Ok(())
}

/// Returns `true` when `adb pair` output reports success on a line start.
pub fn adb_pair_succeeded(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim_start().starts_with("Successfully paired to "))
}

/// Parse `ps -A` / `ps` output and return PIDs whose process name equals `package`.
pub fn parse_ps_pids(ps_out: &str, package: &str) -> Vec<u32> {
    let mut lines = ps_out.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let cols: Vec<&str> = header.split_whitespace().collect();
    let pid_idx = cols.iter().position(|c| c.eq_ignore_ascii_case("PID"));
    let mut pids = Vec::new();
    for line in lines {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(name) = toks.last() else {
            continue;
        };
        if *name != package {
            continue;
        }
        let pid = pid_idx
            .and_then(|i| toks.get(i))
            .and_then(|t| t.parse::<u32>().ok())
            .or_else(|| toks.iter().find_map(|t| t.parse::<u32>().ok()));
        if let Some(pid) = pid {
            if !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    pids
}

/// Build a structured "no online device" error from the per-state device list.
pub fn diagnose_no_online_device(devices: &[AdbDevice]) -> ProtocolError {
    let has = |state: &str| devices.iter().any(|d| d.state == state);
    let names = |state: &str| {
        devices
            .iter()
            .filter(|d| d.state == state)
            .map(|d| d.serial.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if has("unauthorized") {
        return ProtocolError::with_hint(
            "DEVICE_UNAUTHORIZED",
            format!(
                "Android device(s) not authorized: {}.",
                names("unauthorized")
            ),
            "Unlock the Android device and accept the 'Allow USB debugging' prompt.",
        );
    }
    if has("authorizing") {
        return ProtocolError::with_hint(
            "DEVICE_AUTHORIZING",
            format!(
                "Android device(s) still authorizing: {}.",
                names("authorizing")
            ),
            "Wait for the device to finish authorizing this host, then retry.",
        );
    }
    if has("no permissions") {
        return ProtocolError::with_hint(
            "DEVICE_NO_PERMISSIONS",
            format!("No USB permissions for: {}.", names("no permissions")),
            "Fix USB permissions (udev rules / plugdev group) and run `adb kill-server`.",
        );
    }
    if has("offline") {
        return ProtocolError::with_hint(
            "DEVICE_OFFLINE",
            format!("Android device(s) offline: {}.", names("offline")),
            "Replug the cable or run `adb reconnect offline`.",
        );
    }
    if has("connecting") {
        return ProtocolError::with_hint(
            "DEVICE_CONNECTING",
            format!(
                "Android device(s) still connecting: {}.",
                names("connecting")
            ),
            "Wait a moment for the transport to come online, then retry.",
        );
    }
    ProtocolError::with_hint(
        "DEVICE_NOT_FOUND",
        "No online Android devices found via ADB.",
        "Connect a USB device with USB Debugging enabled or run `agent-android connect`.",
    )
}

/// Collapse duplicate transports of the same physical phone (same `ro.serialno`), preferring
/// USB over Wi-Fi/mDNS. Entries without a physical serial are kept as-is.
pub fn prefer_usb_duplicates(entries: &[(AdbDevice, Option<String>)]) -> Vec<AdbDevice> {
    let mut out: Vec<(AdbDevice, Option<String>)> = Vec::new();
    for (dev, phys) in entries {
        let phys_norm = phys
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
            .map(str::to_string);
        if let Some(ref p) = phys_norm {
            if let Some(existing) = out.iter_mut().find(|(_, ep)| ep.as_deref() == Some(p)) {
                if existing.0.transport != "usb" && dev.transport == "usb" {
                    existing.0 = dev.clone();
                }
                continue;
            }
        }
        out.push((dev.clone(), phys_norm));
    }
    out.into_iter().map(|(d, _)| d).collect()
}

/// Lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// Parse `stat -c '%s %a'` output into `(size_bytes, octal_mode)` (e.g. `(10240, "400")`).
pub fn parse_stat_size_mode(out: &str) -> Option<(u64, String)> {
    let line = out.lines().map(str::trim).find(|l| !l.is_empty())?;
    let mut it = line.split_whitespace();
    let size = it.next()?.parse::<u64>().ok()?;
    let mode = it.next()?;
    if mode.is_empty() || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let trimmed = mode.trim_start_matches('0');
    Some((
        size,
        if trimmed.is_empty() {
            "0".into()
        } else {
            trimmed.to_string()
        },
    ))
}

/// Parse the first 64-hex-digit token of `sha256sum <file>` output.
pub fn parse_sha256sum_output(out: &str) -> Option<String> {
    let tok = out.split_whitespace().next()?;
    (tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| tok.to_ascii_lowercase())
}

/// Returns `true` when the remote read-only copy matches size, `0400` mode, and SHA-256.
pub fn readonly_copy_is_current(
    local_size: u64,
    local_sha256: &str,
    remote_stat: Option<&(u64, String)>,
    remote_sha256: Option<&str>,
) -> bool {
    match (remote_stat, remote_sha256) {
        (Some((size, mode)), Some(sha)) => {
            *size == local_size && mode == "400" && sha.eq_ignore_ascii_case(local_sha256)
        }
        _ => false,
    }
}

/// `transport_id:<N>` serial selector -> numeric transport id.
pub fn parse_transport_id_selector(serial: &str) -> Option<&str> {
    serial
        .trim()
        .strip_prefix("transport_id:")
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

// ---------------------------------------------------------------------------------------------
// Smart-socket framing
// ---------------------------------------------------------------------------------------------

/// Encode a smart-socket request `<4 hex len><cmd>`, rejecting requests over 64 KiB.
pub fn encode_adb_frame(cmd: &str) -> ProtocolResult<Vec<u8>> {
    if cmd.len() > ADB_MAX_FRAME_LEN {
        return Err(ProtocolError::coded(
            "ADB_PROTOCOL_ERROR",
            format!(
                "ADB request too long ({} bytes > {ADB_MAX_FRAME_LEN}).",
                cmd.len()
            ),
        ));
    }
    Ok(format!("{:04x}{cmd}", cmd.len()).into_bytes())
}

/// Strictly parse a 4-hex-digit smart-socket length prefix.
pub fn parse_adb_hex_len(raw: &[u8; 4]) -> ProtocolResult<usize> {
    let ok = raw.iter().all(|b| b.is_ascii_hexdigit());
    let text = std::str::from_utf8(raw).unwrap_or("");
    if !ok {
        return Err(ProtocolError::coded(
            "ADB_PROTOCOL_ERROR",
            format!(
                "Invalid ADB hex length prefix {:?}.",
                String::from_utf8_lossy(raw)
            ),
        ));
    }
    usize::from_str_radix(text, 16).map_err(|_| {
        ProtocolError::coded(
            "ADB_PROTOCOL_ERROR",
            format!("Invalid ADB hex length prefix {text:?}."),
        )
    })
}

/// Write one smart-socket request frame.
pub async fn send_adb_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    cmd: &str,
) -> ProtocolResult<()> {
    let wire = encode_adb_frame(cmd)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
}

/// Read a 4-hex-length-prefixed payload.
pub async fn read_adb_hex_payload<S: AsyncRead + Unpin>(stream: &mut S) -> ProtocolResult<String> {
    let mut len_hex = [0u8; 4];
    stream.read_exact(&mut len_hex).await?;
    let payload_len = parse_adb_hex_len(&len_hex)?;
    let mut buf = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut buf).await?;
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// Read an `OKAY` / `FAIL <hex payload>` status, rejecting any other tag.
pub async fn read_adb_status<S: AsyncRead + Unpin>(stream: &mut S) -> ProtocolResult<()> {
    let mut status = [0u8; 4];
    stream.read_exact(&mut status).await?;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let body = read_adb_hex_payload(stream).await?;
            Err(classify_adb_rpc_failure(&body))
        }
        other => Err(ProtocolError::coded(
            "ADB_PROTOCOL_ERROR",
            format!(
                "Unexpected ADB status tag {:?}.",
                String::from_utf8_lossy(other)
            ),
        )),
    }
}

fn stream_error(err: ProtocolError, what: &str) -> ProtocolError {
    match err {
        ProtocolError::Io(io) => ProtocolError::with_hint(
            "ADB_STREAM_ERROR",
            format!("ADB {what} stream failed after the request was sent: {io}"),
            "Outcome unknown: observe device state before retrying.",
        ),
        other => other,
    }
}

fn apply_keepalive(stream: &TcpStream) {
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(10));
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    let ka = ka.with_interval(Duration::from_secs(10)).with_retries(3);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
}

fn is_reset_error(err: &ProtocolError) -> bool {
    matches!(err, ProtocolError::Io(io) if matches!(
        io.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    ))
}

/// Returns `true` for read-only `host:*` queries that are safe to retry once after a reset.
pub fn is_idempotent_host_query(cmd: &str) -> bool {
    let is_host = cmd.starts_with("host:")
        || cmd.starts_with("host-serial:")
        || cmd.starts_with("host-transport-id:");
    let mutating = [
        ":pair:",
        ":connect:",
        ":disconnect:",
        "forward:",
        "killforward",
        "reconnect",
        "kill",
    ];
    is_host && !mutating.iter().any(|m| cmd.contains(m))
}

/// Direct TCP 5037 ADB server smart-socket client (zero subprocess fork, `TCP_NODELAY`,
/// 10s/10s/3 TCP keepalive).
#[derive(Debug, Clone)]
pub struct AdbServerRpc {
    pub host: String,
    pub port: u16,
}

impl Default for AdbServerRpc {
    fn default() -> Self {
        let host = [ADB_SERVER_HOST_ENV, ADB_SERVER_ADDRESS_ENV]
            .iter()
            .find_map(|k| {
                std::env::var(k)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| DEFAULT_ADB_SERVER_HOST.into());
        let port = std::env::var(ADB_SERVER_PORT_ENV)
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(DEFAULT_ADB_SERVER_PORT);
        Self { host, port }
    }
}

impl AdbServerRpc {
    /// Construct an RPC client for an explicit server endpoint.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Returns `true` when this client targets the default local `127.0.0.1:5037` server.
    pub fn is_default_endpoint(&self) -> bool {
        matches!(self.host.as_str(), "127.0.0.1" | "localhost" | "::1")
            && self.port == DEFAULT_ADB_SERVER_PORT
    }

    /// `adb -H/-P` CLI args mirroring a non-default server endpoint.
    pub fn cli_server_args(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !matches!(self.host.as_str(), "127.0.0.1" | "localhost" | "::1") {
            out.push("-H".to_string());
            out.push(self.host.clone());
        }
        if self.port != DEFAULT_ADB_SERVER_PORT {
            out.push("-P".to_string());
            out.push(self.port.to_string());
        }
        out
    }

    async fn connect(&self) -> ProtocolResult<TcpStream> {
        let addr = format!("{}:{}", self.host, self.port);
        let stream = TcpStream::connect(&addr).await?;
        let _ = stream.set_nodelay(true);
        apply_keepalive(&stream);
        Ok(stream)
    }

    /// Run `fut` bounded by `timeout`; a genuine deadline expiry maps to
    /// `timeout_code`, but any non-timeout error (notably raw `Io` connect
    /// failures such as refused/reset before any byte reached the device) is
    /// preserved verbatim so [`rpc_error_allows_cli_fallback`] can classify
    /// the real cause. Without this, nested timeouts (e.g. `shell_v2` wrapping
    /// `open_device_stream` wrapping `connect`) would mask a refused connect
    /// behind a synthesized `ADB_TIMEOUT` and wrongly suppress CLI fallback.
    async fn within<F, T>(&self, fut: F, timeout: Duration, timeout_msg: &'static str) -> ProtocolResult<T>
    where
        F: std::future::Future<Output = ProtocolResult<T>>,
    {
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(ProtocolError::coded("ADB_TIMEOUT", timeout_msg)),
        }
    }

    async fn connect_within(&self, timeout: Duration) -> ProtocolResult<TcpStream> {
        match tokio::time::timeout(timeout, self.connect()).await {
            Ok(res) => res,
            Err(_) => Err(ProtocolError::coded(
                "ADB_TIMEOUT",
                "ADB TCP 5037 connect timed out.",
            )),
        }
    }

    /// `host:transport:<serial>` or `host:transport-id:<id>` selector request.
    pub fn transport_request(serial: &str) -> String {
        match parse_transport_id_selector(serial) {
            Some(id) => format!("host:transport-id:{id}"),
            None => format!("host:transport:{serial}"),
        }
    }

    /// `host-serial:<serial>` or `host-transport-id:<id>` prefix for device-scoped host services.
    pub fn host_prefix(serial: &str) -> String {
        match parse_transport_id_selector(serial) {
            Some(id) => format!("host-transport-id:{id}"),
            None => format!("host-serial:{serial}"),
        }
    }

    /// Check whether a local ADB daemon is listening on TCP 5037.
    pub async fn is_available(&self) -> bool {
        self.query("host:version", Duration::from_millis(400))
            .await
            .is_ok()
    }

    async fn query_once(&self, cmd: &str, timeout: Duration) -> ProtocolResult<String> {
        let mut stream = self.connect_within(timeout).await?;
        send_adb_frame(&mut stream, cmd).await?;
        read_adb_status(&mut stream).await?;
        read_adb_hex_payload(&mut stream).await
    }

    /// Issue a `host:*` smart-socket query returning a 4-hex-length framed payload
    /// (idempotent queries are retried once after a connection reset).
    pub async fn query(&self, cmd: &str, timeout: Duration) -> ProtocolResult<String> {
        let fut = async {
            match self.query_once(cmd, timeout).await {
                Err(err) if is_reset_error(&err) && is_idempotent_host_query(cmd) => {
                    self.query_once(cmd, timeout).await
                }
                other => other,
            }
        };
        self.within(fut, timeout, "ADB TCP 5037 RPC timed out.").await
    }

    /// Open a raw device-bound service stream (`shell,v2,raw:`, `exec:`, `localabstract:`, `tcp:`, `sync:`).
    ///
    /// Transient `DEVICE_OFFLINE` (and transient `DEVICE_NOT_FOUND` on emulator/TCP transports)
    /// during the pre-transmission `host:transport` handshake are retried up to twice with short
    /// backoff because zero service bytes have been transmitted (`outcome: not_sent`).
    /// I/O failures after the service request was written are reported as `ADB_STREAM_ERROR`
    /// (outcome unknown) so callers never replay a possibly-started command.
    pub async fn open_device_stream(
        &self,
        serial: &str,
        service: &str,
        timeout: Duration,
    ) -> ProtocolResult<TcpStream> {
        let transport_req = Self::transport_request(serial);
        let is_transient_transport =
            serial.starts_with("emulator-") || serial.contains(':') || serial.contains("._adb");
        let fut = async {
            let mut stream = {
                let mut attempt = 0u8;
                loop {
                    let mut s = self.connect_within(timeout).await?;
                    send_adb_frame(&mut s, &transport_req).await?;
                    match read_adb_status(&mut s).await {
                        Ok(()) => break s,
                        Err(err)
                            if attempt < 2
                                && (err.code() == "DEVICE_OFFLINE"
                                    || (is_transient_transport
                                        && err.code() == "DEVICE_NOT_FOUND")) =>
                        {
                            attempt += 1;
                            let backoff_ms = 250 * u64::from(attempt);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        }
                        Err(err) => return Err(err),
                    }
                }
            };
            send_adb_frame(&mut stream, service).await?;
            read_adb_status(&mut stream)
                .await
                .map_err(|e| stream_error(e, "service open"))?;
            Ok::<TcpStream, ProtocolError>(stream)
        };
        self.within(fut, timeout, "ADB device stream open timed out.").await
    }

    /// List devices via `host:devices-l` (zero subprocess fork).
    pub async fn devices(&self, timeout: Duration) -> ProtocolResult<Vec<AdbDevice>> {
        let body = self.query("host:devices-l", timeout).await?;
        Ok(parse_adb_devices(&body))
    }

    /// List Wireless Debugging mDNS services via `host:mdns:services` (rejects `ERROR:` body).
    pub async fn mdns_services(&self, timeout: Duration) -> ProtocolResult<Vec<MdnsService>> {
        let body = self.query("host:mdns:services", timeout).await?;
        if body.trim_start().starts_with("ERROR:") {
            return Err(ProtocolError::coded("ADB_MDNS_ERROR", body.trim()));
        }
        Ok(parse_mdns_services(&body))
    }

    /// Query the device transport feature list (`shell_v2`, `cmd`, `abb_exec`, `stat_v2`, ...).
    pub async fn features(&self, serial: &str, timeout: Duration) -> ProtocolResult<Vec<String>> {
        let body = self
            .query(&format!("{}:features", Self::host_prefix(serial)), timeout)
            .await?;
        Ok(body
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect())
    }

    async fn read_to_end_bounded<R: AsyncRead + Unpin>(
        stream: &mut R,
        max_bytes: usize,
        op: &str,
    ) -> ProtocolResult<Vec<u8>> {
        let mut raw = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| stream_error(e.into(), op))?;
            if n == 0 {
                return Ok(raw);
            }
            if raw.len().saturating_add(n) > max_bytes {
                return Err(ProtocolError::coded(
                    "ADB_OUTPUT_TOO_LARGE",
                    format!("ADB {op} stream exceeded {max_bytes}-byte safety ceiling."),
                ));
            }
            raw.extend_from_slice(&buf[..n]);
        }
    }

    /// Execute a command via `shell,v2,raw:<cmd>` over TCP 5037 (zero subprocess fork, exact
    /// exit code). Sends `CLOSE_STDIN` immediately so stdin-reading commands never hang, and
    /// fails with `ADB_STREAM_TRUNCATED` when no well-formed exit packet arrives.
    pub async fn shell_v2(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        let fut = async {
            let mut stream = self
                .open_device_stream(serial, &format!("shell,v2,raw:{cmd}"), timeout)
                .await?;
            stream
                .write_all(&encode_shell_v2_packet(SHELL_V2_ID_CLOSE_STDIN, &[]))
                .await
                .map_err(|e| stream_error(e.into(), "shell,v2"))?;
            stream
                .flush()
                .await
                .map_err(|e| stream_error(e.into(), "shell,v2"))?;
            let raw =
                Self::read_to_end_bounded(&mut stream, MAX_ADB_STREAM_BYTES, "shell,v2").await?;
            try_decode_shell_v2_stream(&raw)
        };
        self.within(fut, timeout, "ADB shell_v2 timed out.").await
    }

    /// Execute a command via legacy `shell:` (v1, no exit status in the protocol), recovering
    /// the status through [`wrap_shell_v1_with_rc`]. stdout and stderr arrive merged.
    pub async fn shell_v1(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        let fut = async {
            let mut stream = self
                .open_device_stream(
                    serial,
                    &format!("shell:{}", wrap_shell_v1_with_rc(cmd)),
                    timeout,
                )
                .await?;
            let raw =
                Self::read_to_end_bounded(&mut stream, MAX_ADB_STREAM_BYTES, "shell").await?;
            let (stdout, rc) = parse_shell_v1_rc(&raw);
            let Some(rc) = rc else {
                return Err(ProtocolError::with_hint(
                    "ADB_STREAM_TRUNCATED",
                    "shell: stream ended without an exit status marker.",
                    "Outcome unknown: observe device state before retrying.",
                ));
            };
            Ok::<ShellV2Output, ProtocolError>(ShellV2Output {
                stdout,
                stderr: Vec::new(),
                exit_code: rc,
                exit_received: true,
                truncated: false,
            })
        };
        self.within(fut, timeout, "ADB shell timed out.").await
    }

    /// Execute a raw binary `exec:<cmd>` service over TCP 5037 (zero PTY newline mangling).
    pub async fn exec_raw(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<Vec<u8>> {
        let fut = async {
            let mut stream = self
                .open_device_stream(serial, &format!("exec:{cmd}"), timeout)
                .await?;
            Self::read_to_end_bounded(&mut stream, MAX_ADB_STREAM_BYTES, "exec").await
        };
        self.within(fut, timeout, "ADB exec_raw timed out.").await
    }

    /// Execute an Android Binder Bridge command via `abb_exec:` (args NUL-separated).
    pub async fn abb_exec(
        &self,
        serial: &str,
        args: &[&str],
        timeout: Duration,
    ) -> ProtocolResult<Vec<u8>> {
        let fut = async {
            let mut stream = self
                .open_device_stream(serial, &format!("abb_exec:{}", args.join("\0")), timeout)
                .await?;
            Self::read_to_end_bounded(&mut stream, MAX_ADB_STREAM_BYTES, "abb_exec").await
        };
        self.within(fut, timeout, "ADB abb_exec timed out.").await
    }

    /// Allocate an ephemeral host loopback forward `tcp:0 -> <remote_spec>` over TCP 5037.
    ///
    /// Accepts both the single-`OKAY` (older servers) and double-`OKAY` (server ack + device
    /// ack) reply layouts before the forwarded port payload.
    pub async fn forward_tcp(
        &self,
        serial: &str,
        remote_spec: &str,
        timeout: Duration,
    ) -> ProtocolResult<u16> {
        let fut = async {
            let mut stream = self.connect().await?;
            let cmd = format!("{}:forward:tcp:0;{remote_spec}", Self::host_prefix(serial));
            send_adb_frame(&mut stream, &cmd).await?;
            read_adb_status(&mut stream).await?;
            let port_str = read_forward_port_payload(&mut stream).await?;
            parse_forward_port(&port_str)
        };
        self.within(fut, timeout, "ADB TCP forward timed out.").await
    }

    /// Remove a host loopback forward `tcp:<local_port>` over TCP 5037.
    pub async fn remove_forward(
        &self,
        serial: &str,
        local_port: u16,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        let fut = async {
            let mut stream = self.connect().await?;
            let cmd = format!("{}:killforward:tcp:{local_port}", Self::host_prefix(serial));
            send_adb_frame(&mut stream, &cmd).await?;
            read_adb_status(&mut stream).await?;
            let _ = read_adb_status(&mut stream).await;
            Ok::<(), ProtocolError>(())
        };
        self.within(fut, timeout, "ADB killforward timed out.").await
    }

    /// Wireless Debugging pairing via `host:pair:<code>:<host:port>` (the pairing code stays
    /// inside the loopback socket instead of a world-readable process command line).
    pub async fn pair(
        &self,
        host_port: &str,
        pairing_code: &str,
        timeout: Duration,
    ) -> ProtocolResult<String> {
        let body = self
            .query(&format!("host:pair:{pairing_code}:{host_port}"), timeout)
            .await?;
        let redacted = body.replace(pairing_code, "<REDACTED>");
        if adb_pair_succeeded(&redacted) {
            Ok(redacted.trim().to_string())
        } else {
            Err(ProtocolError::coded(
                "ADB_PAIR_FAILED",
                redacted.trim().to_string(),
            ))
        }
    }

    /// `host:connect:<endpoint>` with strict success classification.
    pub async fn connect_device(
        &self,
        endpoint: &str,
        timeout: Duration,
    ) -> ProtocolResult<String> {
        let body = self
            .query(&format!("host:connect:{endpoint}"), timeout)
            .await?;
        classify_adb_connect_output(&body)
            .map(|_| body.trim().to_string())
            .map_err(|msg| ProtocolError::coded("ADB_CONNECT_FAILED", msg))
    }

    /// `host:disconnect:<endpoint>` (empty endpoint disconnects every TCP device).
    pub async fn disconnect_device(
        &self,
        endpoint: &str,
        timeout: Duration,
    ) -> ProtocolResult<String> {
        let body = self
            .query(&format!("host:disconnect:{endpoint}"), timeout)
            .await?;
        if body.to_ascii_lowercase().contains("error") {
            return Err(ProtocolError::coded(
                "ADB_DISCONNECT_FAILED",
                body.trim().to_string(),
            ));
        }
        Ok(body.trim().to_string())
    }

    /// `host:reconnect-offline` (ask the server to reconnect every offline transport).
    pub async fn reconnect_offline(&self, timeout: Duration) -> ProtocolResult<String> {
        let fut = async {
            let mut stream = self.connect().await?;
            send_adb_frame(&mut stream, "host:reconnect-offline").await?;
            read_adb_status(&mut stream).await?;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            Ok::<String, ProtocolError>(String::from_utf8_lossy(&rest).trim().to_string())
        };
        self.within(fut, timeout, "ADB reconnect-offline timed out.").await
    }

    /// Block (server-side, event-driven) until `serial` (or any device) reaches `state`
    /// using `wait-for-<transport>-<state>` (`transport`: `any`|`usb`|`local`).
    pub async fn wait_for(
        &self,
        serial: Option<&str>,
        transport: &str,
        state: &str,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        let prefix = match serial {
            Some(s) => Self::host_prefix(s),
            None => "host".to_string(),
        };
        let cmd = format!("{prefix}:wait-for-{transport}-{state}");
        let fut = async {
            let mut stream = self.connect().await?;
            send_adb_frame(&mut stream, &cmd).await?;
            read_adb_status(&mut stream).await?;
            read_adb_status(&mut stream).await?;
            Ok::<(), ProtocolError>(())
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            ProtocolError::coded(
                "WAIT_TIMEOUT",
                format!("Timed out waiting for device state `{state}`."),
            )
        })?
    }

    /// Open an event-driven `host:track-devices-l` stream; read updates with
    /// [`read_track_devices_update`].
    pub async fn open_track_devices(&self, timeout: Duration) -> ProtocolResult<TcpStream> {
        let fut = async {
            let mut stream = self.connect().await?;
            send_adb_frame(&mut stream, "host:track-devices-l").await?;
            read_adb_status(&mut stream).await?;
            Ok::<TcpStream, ProtocolError>(stream)
        };
        self.within(fut, timeout, "ADB track-devices timed out.").await
    }

    /// Open a `sync:` file-transfer session on `serial`.
    pub async fn open_sync(&self, serial: &str, timeout: Duration) -> ProtocolResult<TcpStream> {
        self.open_device_stream(serial, "sync:", timeout).await
    }

    /// `STAT` a remote path over `sync:`.
    pub async fn stat_file(
        &self,
        serial: &str,
        remote_path: &str,
        timeout: Duration,
    ) -> ProtocolResult<SyncStat> {
        let fut = async {
            let mut s = self.open_sync(serial, timeout).await?;
            let st = sync_stat(&mut s, remote_path).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<SyncStat, ProtocolError>(st)
        };
        self.within(fut, timeout, "ADB sync STAT timed out.").await
    }

    /// Upload `data` to `remote_path` with POSIX `mode` over `sync:` `SEND`.
    pub async fn push_bytes(
        &self,
        serial: &str,
        remote_path: &str,
        data: &[u8],
        mode: u32,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        let mtime = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let fut = async {
            let mut s = self.open_sync(serial, timeout).await?;
            sync_send(&mut s, remote_path, mode, data, mtime).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<(), ProtocolError>(())
        };
        self.within(fut, timeout, "ADB sync SEND timed out.").await
    }

    /// Download `remote_path` over `sync:` `RECV` into memory (capped at `max_bytes`).
    pub async fn pull_bytes(
        &self,
        serial: &str,
        remote_path: &str,
        max_bytes: u64,
        timeout: Duration,
    ) -> ProtocolResult<Vec<u8>> {
        let fut = async {
            let mut s = self.open_sync(serial, timeout).await?;
            let mut sink = Vec::new();
            sync_recv(&mut s, remote_path, &mut sink, max_bytes).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<Vec<u8>, ProtocolError>(sink)
        };
        self.within(fut, timeout, "ADB sync RECV timed out.").await
    }
}

/// Read the forwarded-port payload after the first `OKAY`, tolerating an optional second
/// `OKAY` (device ack) and surfacing a late `FAIL`.
pub async fn read_forward_port_payload<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> ProtocolResult<String> {
    let mut tag = [0u8; 4];
    stream.read_exact(&mut tag).await?;
    match &tag {
        b"OKAY" => read_adb_hex_payload(stream).await,
        b"FAIL" => {
            let body = read_adb_hex_payload(stream).await?;
            Err(ProtocolError::coded(
                "ADB_FORWARD_ERROR",
                body.trim().to_string(),
            ))
        }
        _ => {
            let len = parse_adb_hex_len(&tag)?;
            let mut buf = vec![0u8; len];
            if len > 0 {
                stream.read_exact(&mut buf).await?;
            }
            Ok(String::from_utf8_lossy(&buf).to_string())
        }
    }
}

fn parse_forward_port(port_str: &str) -> ProtocolResult<u16> {
    port_str
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| {
            ProtocolError::coded(
                "ADB_FORWARD_ERROR",
                format!("Invalid forwarded port from ADB server: {port_str:?}"),
            )
        })
}

/// Read one `host:track-devices` update frame and parse it into devices.
pub async fn read_track_devices_update<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> ProtocolResult<Vec<AdbDevice>> {
    let body = read_adb_hex_payload(stream).await?;
    Ok(parse_adb_devices(&body))
}

/// Options for [`AdbClient::push_file_with_options`].
#[derive(Debug, Clone)]
pub struct PushOptions {
    /// Allow replacing an existing remote file (otherwise `FILE_EXISTS`).
    pub overwrite: bool,
    /// Verify the remote size after upload (`PUSH_VERIFY_FAILED` on mismatch).
    pub verify_size: bool,
    /// Trigger a MediaStore scan for shared-storage paths (`/sdcard/Pictures/`, `Download/`).
    pub media_scan: bool,
    /// POSIX permission bits for the uploaded file.
    pub mode: u32,
}

impl Default for PushOptions {
    fn default() -> Self {
        Self {
            overwrite: true,
            verify_size: true,
            media_scan: false,
            mode: 0o644,
        }
    }
}

/// Result of [`AdbClient::push_file_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReport {
    pub remote_path: String,
    pub size_bytes: u64,
    pub verified: bool,
    pub media_scanned: bool,
    /// `"sync"` (native TCP-5037) or `"cli"` (`adb push` fallback).
    pub method: String,
}

fn is_executable_file(p: &Path) -> bool {
    p.is_file()
        && {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(p)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
}

/// Ordered `adb` discovery candidates after PATH: `/opt/homebrew/bin/adb` >
/// `/usr/local/bin/adb` > SDK platform-tools (`ANDROID_HOME`/`ANDROID_SDK_ROOT`, per-user defaults).
/// Bare-PATH shells (LaunchAgents/CI) miss shell-rc PATH, so absolute Homebrew paths win early.
/// Invariant: discovery is pure path probing; host server commands are never auto-run.
pub fn adb_discovery_candidates() -> Vec<PathBuf> {
    let exe = if cfg!(windows) { "adb.exe" } else { "adb" };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    push(PathBuf::from("/opt/homebrew/bin/adb"));
    push(PathBuf::from("/usr/local/bin/adb"));
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(root) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            push(PathBuf::from(root).join("platform-tools").join(exe));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        push(
            PathBuf::from(local)
                .join("Android")
                .join("Sdk")
                .join("platform-tools")
                .join("adb.exe"),
        );
    }
    if let Some(home) = dirs::home_dir() {
        push(home.join("Library/Android/sdk/platform-tools/adb"));
        push(home.join("Android/Sdk/platform-tools/adb"));
        push(home.join("AppData/Local/Android/Sdk/platform-tools/adb.exe"));
    }
    push(PathBuf::from("/usr/bin/adb"));
    push(PathBuf::from("/opt/android-sdk/platform-tools/adb"));
    out
}

fn discover_adb_binary() -> Option<PathBuf> {
    static CACHE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some(ref p) = *guard {
            if p.is_file() {
                return Some(p.clone());
            }
        }
    }
    let found = find_in_path(if cfg!(windows) { "adb.exe" } else { "adb" }).or_else(|| {
        adb_discovery_candidates()
            .into_iter()
            .find(|c| is_executable_file(c))
    });
    if let (Some(p), Ok(mut guard)) = (found.as_ref(), cache.lock()) {
        *guard = Some(p.clone());
    }
    found
}

/// Per-serial cached device metadata (transport features, emulator AVD names, SF displays).
#[derive(Debug, Default)]
struct DeviceMetaCache {
    features: HashMap<String, Vec<String>>,
    avd_names: HashMap<String, Option<String>>,
    sf_displays: HashMap<String, (std::time::Instant, Vec<SurfaceFlingerDisplay>)>,
}

/// How long a SurfaceFlinger display map stays cached (foldables switch active panels).
const SF_DISPLAY_CACHE_TTL: Duration = Duration::from_secs(15);

/// Pick the `screencap -d` argument for a logical `display_id` given the parsed SurfaceFlinger
/// display map: explicit ids map logical -> 64-bit SF id (falling back to the raw number, e.g.
/// for virtual displays); `None` only passes `-d` when several physical panels exist
/// (foldables), selecting the active internal one.
pub fn screencap_display_arg(
    displays: &[SurfaceFlingerDisplay],
    display_id: Option<u32>,
) -> Option<String> {
    match display_id {
        Some(id) => resolve_sf_display_id(displays, Some(id)).or_else(|| Some(id.to_string())),
        None => {
            let physical = displays.iter().filter(|d| !d.sf_id.is_empty()).count();
            if physical > 1 {
                resolve_sf_display_id(displays, None)
            } else {
                None
            }
        }
    }
}

/// Async ADB transport: fast pure-Rust TCP-5037 smart-socket RPC first, `adb` CLI fallback only
/// when the RPC request provably never reached the device, and serverless [`DirectAdbConnection`]
/// for direct `ip:port` Wireless ADB targets when `direct_mode` is set (`AGENT_ANDROID_DIRECT_ADB=1`)
/// or when both TCP-5037 and the `adb` CLI binary are unavailable.
#[derive(Debug, Clone)]
pub struct AdbClient {
    explicit_path: Option<PathBuf>,
    rpc: AdbServerRpc,
    meta: Arc<Mutex<DeviceMetaCache>>,
    /// Prefer direct serverless ADB transport for `ip:port` targets (`AGENT_ANDROID_DIRECT_ADB=1`).
    pub direct_mode: bool,
    direct_key_pair: Arc<Mutex<Option<AdbKeyPair>>>,
    direct_conns: Arc<tokio::sync::Mutex<HashMap<String, Arc<DirectAdbConnection>>>>,
    direct_connect_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl Default for AdbClient {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AdbClient {
    pub fn new(explicit_path: Option<PathBuf>) -> Self {
        Self::with_rpc(explicit_path, AdbServerRpc::default())
    }

    /// Construct a client bound to an explicit ADB server endpoint (tests / remote servers).
    pub fn with_rpc(explicit_path: Option<PathBuf>, rpc: AdbServerRpc) -> Self {
        Self {
            explicit_path,
            rpc,
            meta: Arc::new(Mutex::new(DeviceMetaCache::default())),
            direct_mode: direct_adb_env_enabled(),
            direct_key_pair: Arc::new(Mutex::new(None)),
            direct_conns: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            direct_connect_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Enable or disable direct serverless ADB transport (`AGENT_ANDROID_DIRECT_ADB=1`).
    pub fn with_direct_mode(mut self, enabled: bool) -> Self {
        self.direct_mode = enabled;
        self
    }

    /// Provide an explicit RSA-2048 ADB keypair (avoids touching `~/.android/adbkey` in tests).
    pub fn with_direct_key_pair(self, key_pair: AdbKeyPair) -> Self {
        if let Ok(mut guard) = self.direct_key_pair.lock() {
            *guard = Some(key_pair);
        }
        self
    }

    /// Returns `true` when `serial` is a direct `host:port` / `ip:port` TCP ADB endpoint.
    pub fn is_direct_tcp_target(serial: &str) -> bool {
        let s = serial.trim();
        !s.is_empty()
            && !s.starts_with("emulator-")
            && !s.contains("_adb-tls-")
            && !s.contains("._tcp")
            && classify_transport(s) == "wifi"
    }

    /// Returns `true` when `serial` identifies a physical USB ADB device (non-empty, not an
    /// `ip:port` TCP endpoint, not an emulator, not a `transport_id:*`, and not an mDNS name).
    pub fn is_direct_usb_target(serial: &str) -> bool {
        let s = serial.trim();
        !s.is_empty()
            && !Self::is_direct_tcp_target(s)
            && !s.starts_with("emulator-")
            && !s.starts_with("transport_id:")
            && !s.contains("_adb-tls-")
            && !s.contains("._tcp")
    }

    fn direct_connect_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .direct_connect_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn resolve_direct_key_pair(&self) -> ProtocolResult<AdbKeyPair> {
        if let Ok(guard) = self.direct_key_pair.lock() {
            if let Some(ref kp) = *guard {
                return Ok(kp.clone());
            }
        }
        let kp = tokio::task::spawn_blocking(AdbKeyPair::load_or_create_default)
            .await
            .map_err(|e| {
                ProtocolError::coded("ADB_KEY_ERROR", format!("ADB key loader task failed: {e}"))
            })??;
        if let Ok(mut guard) = self.direct_key_pair.lock() {
            if let Some(ref existing) = *guard {
                return Ok(existing.clone());
            }
            *guard = Some(kp.clone());
        }
        Ok(kp)
    }

    /// Connect to (or reuse) a direct serverless [`DirectAdbConnection`] for `host:port`
    /// (or a USB serial when `direct_mode` is enabled).
    pub async fn direct_connection(
        &self,
        target: &str,
        timeout: Duration,
    ) -> ProtocolResult<Arc<DirectAdbConnection>> {
        let trimmed = target.trim();
        if Self::is_direct_tcp_target(trimmed) {
            {
                let guard = self.direct_conns.lock().await;
                if let Some(conn) = guard.get(trimmed) {
                    if !conn.is_closed() {
                        return Ok(Arc::clone(conn));
                    }
                }
            }
            let connect_lock = self.direct_connect_lock(trimmed);
            let _connect_guard = connect_lock.lock().await;
            {
                let guard = self.direct_conns.lock().await;
                if let Some(conn) = guard.get(trimmed) {
                    if !conn.is_closed() {
                        return Ok(Arc::clone(conn));
                    }
                }
            }
            let kp = self.resolve_direct_key_pair().await?;
            let conn =
                Arc::new(DirectAdbConnection::connect_host_port(trimmed, kp, timeout).await?);
            let prev = {
                let mut guard = self.direct_conns.lock().await;
                guard.insert(trimmed.to_string(), Arc::clone(&conn))
            };
            if let Some(old) = prev {
                old.close().await;
            }
            return Ok(conn);
        }
        if self.direct_mode && Self::is_direct_usb_target(trimmed) {
            return self.direct_usb_connection(trimmed, timeout).await;
        }
        Err(ProtocolError::coded(
            "INVALID_PARAMS",
            format!(
                "Direct ADB requires `<ip>:<port>` or USB serial in direct mode, got `{trimmed}`."
            ),
        ))
    }

    /// Connect to (or reuse) a direct serverless pure-Rust `nusb` [`DirectAdbConnection`]
    /// for a USB ADB device serial.
    pub async fn direct_usb_connection(
        &self,
        serial: &str,
        timeout: Duration,
    ) -> ProtocolResult<Arc<DirectAdbConnection>> {
        let target = serial.trim();
        if !Self::is_direct_usb_target(target) {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                format!("Direct USB ADB requires a USB device serial, got `{target}`."),
            ));
        }
        let cache_key = format!("usb:{target}");
        {
            let guard = self.direct_conns.lock().await;
            if let Some(conn) = guard.get(&cache_key) {
                if !conn.is_closed() {
                    return Ok(Arc::clone(conn));
                }
            }
        }
        let connect_lock = self.direct_connect_lock(&cache_key);
        let _connect_guard = connect_lock.lock().await;
        {
            let guard = self.direct_conns.lock().await;
            if let Some(conn) = guard.get(&cache_key) {
                if !conn.is_closed() {
                    return Ok(Arc::clone(conn));
                }
            }
        }
        let kp = self.resolve_direct_key_pair().await?;
        let conn = Arc::new(DirectAdbConnection::connect_usb(Some(target), kp, timeout).await?);
        let prev = {
            let mut guard = self.direct_conns.lock().await;
            guard.insert(cache_key, Arc::clone(&conn))
        };
        if let Some(old) = prev {
            old.close().await;
        }
        Ok(conn)
    }

    async fn direct_shell(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
        if conn.has_feature("shell_v2") || conn.features().is_empty() {
            match conn.shell_v2(cmd, timeout).await {
                Err(err) if err.code() == "ADB_RPC_FAILED" => {}
                other => return other,
            }
        }
        conn.shell_v1(cmd, timeout).await
    }

    /// Open a raw bidirectional device service stream (`localabstract:<name>`, `tcp:<port>`,
    /// `shell:<cmd>`, `exec:<cmd>`, ...) as a transport-agnostic [`BoxedAdbStream`].
    ///
    /// With `direct_mode` (`--direct-adb` / `AGENT_ANDROID_DIRECT_ADB=1`), `ip:port` targets
    /// use TCP [`DirectAdbConnection`] and USB serials use pure-Rust `nusb`
    /// [`DirectAdbConnection::connect_usb`] with ZERO `adb` binary or ADB-server involvement;
    /// otherwise it uses the TCP-5037 smart socket and falls back to the direct TCP transport
    /// when no ADB server is reachable.
    pub async fn open_service_stream(
        &self,
        serial: &str,
        service: &str,
        timeout: Duration,
    ) -> ProtocolResult<BoxedAdbStream> {
        if self.direct_mode {
            if Self::is_direct_tcp_target(serial) {
                let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
                return Ok(BoxedAdbStream::new(
                    conn.open_service(service, timeout).await?,
                ));
            }
            if Self::is_direct_usb_target(serial) {
                let conn = Box::pin(self.direct_usb_connection(serial, timeout)).await?;
                return Ok(BoxedAdbStream::new(
                    conn.open_service(service, timeout).await?,
                ));
            }
        }
        match self.rpc.open_device_stream(serial, service, timeout).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                Ok(BoxedAdbStream::new(stream))
            }
            Err(err)
                if rpc_error_allows_cli_fallback(&err) && Self::is_direct_tcp_target(serial) =>
            {
                let Ok(conn) = Box::pin(self.direct_connection(serial, timeout)).await else {
                    return Err(err);
                };
                Ok(BoxedAdbStream::new(
                    conn.open_service(service, timeout).await?,
                ))
            }
            Err(err) => Err(err),
        }
    }

    /// `true` when this client + `serial` will use the serverless direct ADB transport.
    pub fn uses_direct_transport(&self, serial: &str) -> bool {
        self.direct_mode
            && (Self::is_direct_tcp_target(serial) || Self::is_direct_usb_target(serial))
    }

    /// Access the direct TCP-5037 smart-socket client.
    pub fn rpc(&self) -> &AdbServerRpc {
        &self.rpc
    }

    /// Returns `true` when the local ADB server TCP-5037 RPC socket is reachable.
    pub async fn rpc_available(&self) -> bool {
        self.rpc.is_available().await
    }

    pub fn resolve_adb_path(&self) -> ProtocolResult<PathBuf> {
        if let Some(ref p) = self.explicit_path {
            if p.is_file() {
                return Ok(p.clone());
            }
            return Err(ProtocolError::with_hint(
                "ADB_NOT_FOUND",
                format!("Configured adb binary not found at {}", p.display()),
                "Install Android Platform-Tools or update AGENT_ANDROID_ADB_PATH.",
            ));
        }
        if let Ok(env_path) = std::env::var(ADB_PATH_ENV) {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_file() {
                    return Ok(p);
                }
                return Err(ProtocolError::with_hint(
                    "ADB_NOT_FOUND",
                    format!("{ADB_PATH_ENV} points to missing binary: {}", p.display()),
                    "Install Android Platform-Tools or fix AGENT_ANDROID_ADB_PATH.",
                ));
            }
        }
        if let Some(found) = discover_adb_binary() {
            return Ok(found);
        }
        Err(ProtocolError::with_hint(
            "ADB_NOT_FOUND",
            "Android Platform-Tools `adb` binary was not found on PATH, ANDROID_HOME, or ANDROID_SDK_ROOT.",
            "Install Android Platform-Tools or set AGENT_ANDROID_ADB_PATH.",
        ))
    }

    /// CLI device selector args (`-t <id>` for `transport_id:<id>`, else `-s <serial>`).
    pub fn cli_target_args(serial: &str) -> Vec<String> {
        match parse_transport_id_selector(serial) {
            Some(id) => vec!["-t".into(), id.into()],
            None => vec!["-s".into(), serial.into()],
        }
    }

    /// Build a background `adb` command honoring `-H`/`-P` for non-default servers.
    pub fn adb_command(&self) -> ProtocolResult<tokio::process::Command> {
        let adb = self.resolve_adb_path()?;
        let mut cmd = background_command(&adb);
        cmd.args(self.rpc.cli_server_args());
        Ok(cmd)
    }

    pub async fn run_bytes<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        timeout: Duration,
    ) -> ProtocolResult<(Vec<u8>, String, i32)> {
        let mut cmd = self.adb_command()?;
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let output = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "ADB_TIMEOUT",
                    format!("adb command timed out after {:.1}s", timeout.as_secs_f64()),
                )
            })?
            .map_err(ProtocolError::Io)?;

        let code = output.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        Ok((output.stdout, stderr, code))
    }

    fn map_adb_failure<S: AsRef<str>>(args: &[S], code: i32, stderr: &str) -> ProtocolError {
        if let Some(classified) = classify_adb_error_text(stderr) {
            return classified;
        }
        // Redact pairing codes if present
        let parts: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
        let redacted = match parts.iter().position(|a| *a == "pair") {
            Some(i) => {
                let mut kept: Vec<&str> = parts[..=i].to_vec();
                if let Some(hp) = parts.get(i + 1) {
                    kept.push(hp);
                }
                kept.push("<REDACTED>");
                kept.join(" ")
            }
            None => parts.join(" "),
        };
        let detail = if stderr.trim().is_empty() {
            format!("adb command failed with exit code {code}: {redacted}")
        } else {
            format!(
                "adb command failed with exit code {code}: {} ({redacted})",
                stderr.trim()
            )
        };
        ProtocolError::coded("ADB_COMMAND_FAILED", detail)
    }

    pub async fn adb_version(&self) -> ProtocolResult<String> {
        let (out, err, code) = self.run_bytes(&["version"], Duration::from_secs(5)).await?;
        if code != 0 {
            return Err(Self::map_adb_failure(&["version"], code, &err));
        }
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    async fn devices_via_rpc_or_cli(&self) -> ProtocolResult<Vec<AdbDevice>> {
        match self.rpc.devices(Duration::from_secs(4)).await {
            Ok(devs) => Ok(devs),
            Err(_) => {
                let (out, err, code) = self
                    .run_bytes(&["devices", "-l"], Duration::from_secs(8))
                    .await?;
                if code != 0 {
                    return Err(Self::map_adb_failure(&["devices", "-l"], code, &err));
                }
                Ok(parse_adb_devices(&String::from_utf8_lossy(&out)))
            }
        }
    }

    async fn devices_with_usb_discovery<F, Fut>(
        &self,
        discover_usb: F,
    ) -> ProtocolResult<Vec<AdbDevice>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ProtocolResult<Vec<crate::direct_adb::UsbAdbDeviceInfo>>>,
    {
        let mut devs = if self.direct_mode {
            match discover_usb().await {
                Ok(usb_devs) if !usb_devs.is_empty() => {
                    return Ok(usb_adb_infos_to_devices(usb_devs));
                }
                Ok(_) => self.devices_via_rpc_or_cli().await.unwrap_or_default(),
                Err(usb_err) => match self.devices_via_rpc_or_cli().await {
                    Ok(devs) => devs,
                    Err(cli_err) if cli_err.code() == "ADB_COMMAND_FAILED" => return Err(cli_err),
                    Err(_) => return Err(usb_err),
                },
            }
        } else {
            self.devices_via_rpc_or_cli().await?
        };
        for d in devs
            .iter_mut()
            .filter(|d| d.serial.starts_with("emulator-") && d.is_online())
        {
            d.avd_name = self.emulator_avd_name(&d.serial).await;
        }
        Ok(devs)
    }

    pub async fn devices(&self) -> ProtocolResult<Vec<AdbDevice>> {
        self.devices_with_usb_discovery(crate::direct_adb::discover_usb_adb_devices)
            .await
    }

    /// Emulator AVD name (`ro.boot.qemu.avd_name`, legacy `ro.kernel.qemu.avd_name`), cached.
    pub async fn emulator_avd_name(&self, serial: &str) -> Option<String> {
        if let Ok(meta) = self.meta.lock() {
            if let Some(v) = meta.avd_names.get(serial) {
                return v.clone();
            }
        }
        let mut found = None;
        for prop in ["ro.boot.qemu.avd_name", "ro.kernel.qemu.avd_name"] {
            if let Ok(out) = self
                .shell(serial, &["getprop", prop], Duration::from_millis(1500))
                .await
            {
                let v = out.trim();
                if !v.is_empty() {
                    found = Some(v.to_string());
                    break;
                }
            }
        }
        if let Ok(mut meta) = self.meta.lock() {
            meta.avd_names.insert(serial.to_string(), found.clone());
        }
        found
    }

    /// Parsed SurfaceFlinger physical display map (cached for 15s per serial).
    pub async fn surfaceflinger_displays(&self, serial: &str) -> Vec<SurfaceFlingerDisplay> {
        if let Ok(meta) = self.meta.lock() {
            if let Some((at, displays)) = meta.sf_displays.get(serial) {
                if at.elapsed() < SF_DISPLAY_CACHE_TTL {
                    return displays.clone();
                }
            }
        }
        let t = Duration::from_secs(4);
        let sf = self
            .shell(serial, &["dumpsys", "SurfaceFlinger", "--display-id"], t)
            .await
            .unwrap_or_default();
        let cmd = self
            .shell(serial, &["cmd", "display", "get-displays"], t)
            .await
            .unwrap_or_default();
        let mut displays = parse_surfaceflinger_display_ids(&sf, &cmd, "");
        if displays.iter().any(|d| d.logical_id.is_none()) || displays.is_empty() {
            let dd = self
                .shell(serial, &["dumpsys", "display"], Duration::from_secs(6))
                .await
                .unwrap_or_default();
            displays = parse_surfaceflinger_display_ids(&sf, &cmd, &dd);
        }
        if let Ok(mut meta) = self.meta.lock() {
            meta.sf_displays.insert(
                serial.to_string(),
                (std::time::Instant::now(), displays.clone()),
            );
        }
        displays
    }

    pub async fn mdns_services(&self) -> ProtocolResult<Vec<MdnsService>> {
        if let Ok(svcs) = self.rpc.mdns_services(Duration::from_secs(4)).await {
            return Ok(svcs);
        }
        let (out, _err, code) = self
            .run_bytes(&["mdns", "services"], Duration::from_secs(6))
            .await?;
        if code != 0 {
            return Ok(Vec::new());
        }
        Ok(parse_mdns_services(&String::from_utf8_lossy(&out)))
    }

    pub async fn resolve_serial(&self, explicit: Option<&str>) -> ProtocolResult<String> {
        if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(s.to_string());
        }
        if let Ok(env_ser) = std::env::var(SERIAL_ENV) {
            let trimmed = env_ser.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        let devs = self.devices().await?;
        let online: Vec<&AdbDevice> = devs.iter().filter(|d| d.is_online()).collect();
        if online.len() == 1 {
            return Ok(online[0].serial.clone());
        }
        if online.is_empty() {
            return Err(diagnose_no_online_device(&devs));
        }
        // Same physical phone over USB + Wi-Fi: collapse by `ro.serialno`, preferring USB.
        let mut entries = Vec::with_capacity(online.len());
        for d in &online {
            let phys = self
                .shell(
                    &d.serial,
                    &["getprop", "ro.serialno"],
                    Duration::from_secs(2),
                )
                .await
                .ok()
                .map(|s| s.trim().to_string());
            entries.push(((*d).clone(), phys));
        }
        let unique = prefer_usb_duplicates(&entries);
        if unique.len() == 1 {
            return Ok(unique[0].serial.clone());
        }
        let list: Vec<&str> = online.iter().map(|d| d.serial.as_str()).collect();
        Err(ProtocolError::with_hint(
            "MULTIPLE_DEVICES",
            format!(
                "Multiple online Android devices detected ({}).",
                list.join(", ")
            ),
            "Pass `--serial <SERIAL>` or set AGENT_ANDROID_SERIAL.",
        ))
    }

    /// Cached `host-serial:<serial>:features` list (queried once per serial).
    pub async fn device_features(&self, serial: &str) -> Option<Vec<String>> {
        self.device_features_result(serial).await.ok()
    }

    /// Cached `host-serial:<serial>:features` list; the raw probe error is
    /// preserved (unlike [`Self::device_features`]) so callers can apply
    /// [`rpc_error_allows_cli_fallback`] to the real cause.
    pub async fn device_features_result(
        &self,
        serial: &str,
    ) -> ProtocolResult<Vec<String>> {
        if let Ok(meta) = self.meta.lock() {
            if let Some(f) = meta.features.get(serial) {
                return Ok(f.clone());
            }
        }
        let feats = self.rpc.features(serial, Duration::from_secs(3)).await?;
        if let Ok(mut meta) = self.meta.lock() {
            meta.features.insert(serial.to_string(), feats.clone());
        }
        Ok(feats)
    }

    /// Returns `true` when the device advertises `feature` (unknown -> `false`).
    pub async fn has_feature(&self, serial: &str, feature: &str) -> bool {
        self.device_features(serial)
            .await
            .is_some_and(|f| f.iter().any(|x| x == feature))
    }

    async fn rpc_shell(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        // Cached features probe. On a cache miss the probe error must
        // propagate verbatim when it proves the request never reached the
        // device (server unreachable): returning it here enables CLI
        // fallback in `shell_output_once`, instead of re-attempting
        // shell_v2/shell_v1 against a proven-dead server and masking the
        // cause behind a synthesized ADB_TIMEOUT.
        let v2_supported = match self.device_features_result(serial).await {
            Ok(feats) => feats.iter().any(|x| x == "shell_v2"),
            Err(err) if rpc_error_allows_cli_fallback(&err) => return Err(err),
            Err(_) => true,
        };
        if v2_supported {
            match self.rpc.shell_v2(serial, cmd, timeout).await {
                // `FAIL` on the service request: shell,v2 unsupported -> try legacy `shell:`.
                Err(err) if err.code() == "ADB_RPC_FAILED" => {}
                other => return other,
            }
        }
        self.rpc.shell_v1(serial, cmd, timeout).await
    }

    async fn cli_shell(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        let mut argv = Self::cli_target_args(serial);
        argv.push("shell".into());
        argv.push(cmd.to_string());
        let (out, err, code) = self.run_bytes(&argv, timeout).await?;
        if !(0..=255).contains(&code) {
            return Err(Self::map_adb_failure(&argv, code, &err));
        }
        Ok(ShellV2Output {
            stdout: out,
            stderr: err.into_bytes(),
            exit_code: code as u8,
            exit_received: true,
            truncated: false,
        })
    }

    async fn shell_output_once(
        &self,
        serial: &str,
        cmd: &str,
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        if self.uses_direct_transport(serial) {
            return Box::pin(self.direct_shell(serial, cmd, timeout)).await;
        }
        match Box::pin(self.rpc_shell(serial, cmd, timeout)).await {
            Ok(out) => Ok(out),
            Err(err) if rpc_error_allows_cli_fallback(&err) => {
                match Box::pin(self.cli_shell(serial, cmd, timeout)).await {
                    Ok(out) => Ok(out),
                    Err(cli_err)
                        if cli_err.code() == "ADB_NOT_FOUND"
                            && Self::is_direct_tcp_target(serial) =>
                    {
                        Box::pin(self.direct_shell(serial, cmd, timeout)).await
                    }
                    Err(cli_err) => Err(cli_err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Run a device shell command and return the full `stdout`/`stderr`/exit status.
    ///
    /// Never replays after `ADB_TIMEOUT`/stream errors; reconnects a Wi-Fi `ip:port` transport
    /// once (`host:connect`) on `DEVICE_NOT_FOUND` before retrying (nothing was sent).
    pub async fn shell_output(
        &self,
        serial: &str,
        args: &[&str],
        timeout: Duration,
    ) -> ProtocolResult<ShellV2Output> {
        let joined = join_shell_args(args);
        match self.shell_output_once(serial, &joined, timeout).await {
            Err(err)
                if err.code() == "DEVICE_NOT_FOUND"
                    && classify_transport(serial) == "wifi"
                    && !self.direct_mode =>
            {
                if self
                    .rpc
                    .connect_device(serial, Duration::from_secs(5))
                    .await
                    .is_ok()
                {
                    return self.shell_output_once(serial, &joined, timeout).await;
                }
                Err(err)
            }
            other => other,
        }
    }

    fn shell_failure(serial: &str, args: &[&str], out: &ShellV2Output) -> ProtocolError {
        let err_text = if !out.stderr.is_empty() {
            String::from_utf8_lossy(&out.stderr).to_string()
        } else {
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 3);
        full.push("-s");
        full.push(serial);
        full.push("shell");
        full.extend_from_slice(args);
        Self::map_adb_failure(&full, i32::from(out.exit_code), &err_text)
    }

    pub async fn shell(
        &self,
        serial: &str,
        args: &[&str],
        timeout: Duration,
    ) -> ProtocolResult<String> {
        let out = self.shell_output(serial, args, timeout).await?;
        if out.exit_code == 0 {
            return Ok(out.stdout_text());
        }
        Err(Self::shell_failure(serial, args, &out))
    }

    /// Like [`Self::shell`] but returns `stdout` + `stderr` merged on exit 0, so exit-0
    /// diagnostics such as `Error: Unknown command` (old `input motionevent`) stay visible.
    pub async fn shell_merged(
        &self,
        serial: &str,
        args: &[&str],
        timeout: Duration,
    ) -> ProtocolResult<String> {
        let out = self.shell_output(serial, args, timeout).await?;
        if out.exit_code == 0 {
            return Ok(out.merged_text());
        }
        Err(Self::shell_failure(serial, args, &out))
    }

    pub async fn exec_out(
        &self,
        serial: &str,
        args: &[&str],
        timeout: Duration,
    ) -> ProtocolResult<Vec<u8>> {
        let joined = join_shell_args(args);
        if self.uses_direct_transport(serial) {
            let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
            return conn.exec(&joined, timeout).await;
        }
        match Box::pin(self.rpc.exec_raw(serial, &joined, timeout)).await {
            Ok(raw) => return Ok(raw),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => return Err(err),
            Err(_) => {}
        }
        let mut full = Self::cli_target_args(serial);
        full.push("exec-out".into());
        full.push(joined.clone());
        match Box::pin(self.run_bytes(&full, timeout)).await {
            Ok((out, err, code)) => {
                if code != 0 {
                    return Err(Self::map_adb_failure(&full, code, &err));
                }
                Ok(out)
            }
            Err(err) if err.code() == "ADB_NOT_FOUND" && Self::is_direct_tcp_target(serial) => {
                let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
                conn.exec(&joined, timeout).await
            }
            Err(err) => Err(err),
        }
    }

    /// Capture a PNG frame via fast USB raw RGBA `exec:screencap` (zero-fork TCP-5037) with `-p` PNG fallback.
    pub async fn screencap_png(
        &self,
        serial: &str,
        prefer_raw: bool,
        timeout: Duration,
    ) -> ProtocolResult<(Vec<u8>, u32, u32, String)> {
        self.screencap_png_display(serial, None, prefer_raw, timeout)
            .await
    }

    /// Capture a PNG frame from logical display `display_id` (or default display when `None`).
    ///
    /// Logical ids are mapped to 64-bit SurfaceFlinger display ids (`screencap -d` expects the
    /// physical id on Android 10+); with `None` on foldables the active internal panel is used.
    pub async fn screencap_png_display(
        &self,
        serial: &str,
        display_id: Option<u32>,
        prefer_raw: bool,
        timeout: Duration,
    ) -> ProtocolResult<(Vec<u8>, u32, u32, String)> {
        let sf_id = self.screencap_display_id(serial, display_id).await;
        self.screencap_png_sf(serial, sf_id.as_deref(), prefer_raw, timeout)
            .await
    }

    /// Resolve the `screencap -d` argument for a logical display (see [`screencap_display_arg`]).
    pub async fn screencap_display_id(
        &self,
        serial: &str,
        display_id: Option<u32>,
    ) -> Option<String> {
        let displays = self.surfaceflinger_displays(serial).await;
        screencap_display_arg(&displays, display_id)
    }

    /// Capture a PNG frame from a SurfaceFlinger display id (`screencap -d <id>`, 64-bit ids
    /// passed verbatim as strings), with raw RGBA -> `-p` PNG -> on-device file fallbacks.
    pub async fn screencap_png_sf(
        &self,
        serial: &str,
        sf_display_id: Option<&str>,
        prefer_raw: bool,
        timeout: Duration,
    ) -> ProtocolResult<(Vec<u8>, u32, u32, String)> {
        if let Some(id) = sf_display_id {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ProtocolError::coded(
                    "INVALID_PARAMS",
                    format!("Invalid SurfaceFlinger display id {id:?}."),
                ));
            }
        }
        let mut base: Vec<&str> = vec!["screencap"];
        if let Some(id) = sf_display_id {
            base.push("-d");
            base.push(id);
        }
        if prefer_raw {
            if let Ok(raw) = self.exec_out(serial, &base, timeout).await {
                if let Ok((png, w, h)) = decode_raw_screencap_to_png(&raw) {
                    return Ok((png, w, h, "raw_rgba".into()));
                }
            }
        }
        let mut png_args = base.clone();
        png_args.push("-p");
        // A cut PNG is a failed transfer, so it takes the same file fallback as any other.
        let shot = self.exec_out(serial, &png_args, timeout).await;
        let png_raw = match shot.and_then(|raw| {
            complete_png(&raw)?;
            Ok(raw)
        }) {
            Ok(raw) => raw,
            Err(err) => {
                if let Some(found) = self.screencap_via_tmp_file(serial, &base, timeout).await {
                    found
                } else {
                    return Err(err);
                }
            }
        };
        let Some(png_slice) = complete_png(&png_raw)? else {
            return Err(ProtocolError::coded(
                "SCREENCAP_BLOCKED",
                "Device returned empty or invalid PNG screencap (possible FLAG_SECURE window).",
            ));
        };
        Ok(png_dims_tuple(png_slice, "png"))
    }

    /// Pre-API-24 fallback: `screencap -p /data/local/tmp/<file>` + `sync:` RECV + `rm`.
    async fn screencap_via_tmp_file(
        &self,
        serial: &str,
        base: &[&str],
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        let remote = format!(
            "/data/local/tmp/agent-android-screencap-{}.png",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let mut args: Vec<&str> = base.to_vec();
        args.push("-p");
        args.push(&remote);
        let shot = self.shell(serial, &args, timeout).await;
        let bytes = if shot.is_ok() {
            tokio::time::timeout(timeout, async {
                let mut stream = self.open_service_stream(serial, "sync:", timeout).await?;
                let mut sink = Vec::new();
                sync_recv(&mut stream, &remote, &mut sink, 64 * 1024 * 1024).await?;
                let _ = sync_quit(&mut stream).await;
                Ok::<Vec<u8>, ProtocolError>(sink)
            })
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        };
        let _ = self
            .shell(serial, &["rm", "-f", &remote], Duration::from_secs(4))
            .await;
        bytes.filter(|b| trim_png_prefix(b).is_some())
    }

    pub async fn get_setting(
        &self,
        serial: &str,
        namespace: &str,
        key: &str,
    ) -> ProtocolResult<Option<String>> {
        let out = self
            .shell(
                serial,
                &["settings", "get", namespace, key],
                Duration::from_secs(5),
            )
            .await?;
        let trimmed = out.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_string()))
        }
    }

    pub async fn put_setting(
        &self,
        serial: &str,
        namespace: &str,
        key: &str,
        value: &str,
    ) -> ProtocolResult<()> {
        self.shell(
            serial,
            &["settings", "put", namespace, key, value],
            Duration::from_secs(5),
        )
        .await?;
        Ok(())
    }

    pub async fn delete_setting(
        &self,
        serial: &str,
        namespace: &str,
        key: &str,
    ) -> ProtocolResult<()> {
        let _ = self
            .shell(
                serial,
                &["settings", "delete", namespace, key],
                Duration::from_secs(5),
            )
            .await;
        Ok(())
    }

    pub async fn list_apps(
        &self,
        serial: &str,
        query: Option<&str>,
        include_system: bool,
    ) -> ProtocolResult<Vec<AppInfo>> {
        let args: &[&str] = if include_system {
            &["pm", "list", "packages", "-f"]
        } else {
            &["pm", "list", "packages", "-f", "-3"]
        };
        let out = self.shell(serial, args, Duration::from_secs(12)).await?;
        let q = query.map(|s| s.trim().to_ascii_lowercase());
        let mut apps = Vec::new();
        for line in out.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix("package:") else {
                continue;
            };
            let (apk_path, pkg) = match rest.rsplit_once('=') {
                Some((p, name)) => (Some(p.to_string()), name.trim().to_string()),
                None => (None, rest.trim().to_string()),
            };
            if let Some(ref needle) = q {
                if !needle.is_empty() && !pkg.to_ascii_lowercase().contains(needle) {
                    continue;
                }
            }
            let is_system = apk_path
                .as_deref()
                .map(|p| {
                    p.starts_with("/system/")
                        || p.starts_with("/product/")
                        || p.starts_with("/vendor/")
                        || p.starts_with("/apex/")
                })
                .unwrap_or(false);
            apps.push(AppInfo {
                package: pkg,
                apk_path,
                is_system,
            });
        }
        apps.sort_by(|a, b| a.package.cmp(&b.package));
        Ok(apps)
    }

    pub async fn forward_tcp(&self, serial: &str, remote_spec: &str) -> ProtocolResult<u16> {
        match self
            .rpc
            .forward_tcp(serial, remote_spec, Duration::from_secs(5))
            .await
        {
            Ok(port) => return Ok(port),
            Err(err) if err.code().starts_with("DEVICE_") || err.code() == "MULTIPLE_DEVICES" => {
                return Err(err);
            }
            Err(_) => {}
        }
        let mut argv = Self::cli_target_args(serial);
        argv.extend([
            "forward".to_string(),
            "tcp:0".to_string(),
            remote_spec.to_string(),
        ]);
        let (out, err, code) = self.run_bytes(&argv, Duration::from_secs(8)).await?;
        if code != 0 {
            return Err(Self::map_adb_failure(&argv, code, &err));
        }
        parse_forward_port(&String::from_utf8_lossy(&out))
    }

    pub async fn remove_forward(&self, serial: &str, local_port: u16) -> ProtocolResult<()> {
        if self
            .rpc
            .remove_forward(serial, local_port, Duration::from_secs(4))
            .await
            .is_ok()
        {
            return Ok(());
        }
        let mut argv = Self::cli_target_args(serial);
        argv.extend([
            "forward".to_string(),
            "--remove".to_string(),
            format!("tcp:{local_port}"),
        ]);
        let _ = self.run_bytes(&argv, Duration::from_secs(5)).await;
        Ok(())
    }

    /// Remote file size via native `sync:` STAT, falling back to `stat -c %s`.
    pub async fn remote_file_size(&self, serial: &str, remote_path: &str) -> Option<u64> {
        let timeout = Duration::from_secs(4);
        let stat_res = tokio::time::timeout(timeout, async {
            let mut stream = self.open_service_stream(serial, "sync:", timeout).await?;
            let st = sync_stat(&mut stream, remote_path).await?;
            let _ = sync_quit(&mut stream).await;
            Ok::<SyncStat, ProtocolError>(st)
        })
        .await;
        if let Ok(Ok(st)) = stat_res {
            return st.exists().then_some(u64::from(st.size));
        }
        self.shell(
            serial,
            &["stat", "-c", "%s", remote_path],
            Duration::from_secs(4),
        )
        .await
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    }

    pub async fn push_file(
        &self,
        serial: &str,
        local_path: &Path,
        remote_path: &str,
        timeout: Duration,
    ) -> ProtocolResult<u64> {
        let opts = PushOptions {
            media_scan: is_media_scan_path(remote_path.trim()),
            ..PushOptions::default()
        };
        let report = self
            .push_file_with_options(serial, local_path, remote_path, &opts, timeout)
            .await?;
        Ok(report.size_bytes)
    }

    /// Push a local file with overwrite control, size verification, and optional MediaStore
    /// scan. Prefers native `sync:` SEND; falls back to `adb push`.
    pub async fn push_file_with_options(
        &self,
        serial: &str,
        local_path: &Path,
        remote_path: &str,
        opts: &PushOptions,
        timeout: Duration,
    ) -> ProtocolResult<PushReport> {
        let remote = validate_remote_push_path(remote_path)?;
        let meta = std::fs::metadata(local_path).map_err(|e| {
            ProtocolError::coded(
                "LOCAL_FILE_NOT_FOUND",
                format!("{}: {e}", local_path.display()),
            )
        })?;
        if !meta.is_file() {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                format!("Local path is not a regular file: {}", local_path.display()),
            ));
        }
        if meta.len() > MAX_PUSH_BYTES {
            return Err(ProtocolError::coded(
                "FILE_TOO_LARGE",
                format!("Push file exceeds 512 MiB limit ({} bytes).", meta.len()),
            ));
        }
        if !opts.overwrite && self.remote_file_size(serial, &remote).await.is_some() {
            return Err(ProtocolError::coded(
                "FILE_EXISTS",
                format!("Remote file already exists: {remote}"),
            ));
        }
        if let Some(parent) = Path::new(&remote).parent().and_then(Path::to_str) {
            if parent != "/" && !parent.is_empty() {
                let _ = self
                    .shell(serial, &["mkdir", "-p", parent], Duration::from_secs(5))
                    .await;
            }
        }

        let data = tokio::fs::read(local_path).await?;
        let method = if self.uses_direct_transport(serial) {
            let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
            conn.sync_send(&remote, opts.mode, &data, timeout).await?;
            "direct_sync"
        } else {
            match self
                .rpc
                .push_bytes(serial, &remote, &data, opts.mode, timeout)
                .await
            {
                Ok(()) => "sync",
                Err(err) if err.code().starts_with("DEVICE_") || err.code() == "ADB_TIMEOUT" => {
                    return Err(err);
                }
                Err(_) => {
                    let local_str = local_path.to_string_lossy().to_string();
                    let mut argv = Self::cli_target_args(serial);
                    argv.extend(["push".to_string(), local_str, remote.clone()]);
                    match self.run_bytes(&argv, timeout).await {
                        Ok((_, err, code)) => {
                            if code != 0 {
                                return Err(Self::map_adb_failure(&argv, code, &err));
                            }
                            "cli"
                        }
                        Err(err)
                            if err.code() == "ADB_NOT_FOUND"
                                && Self::is_direct_tcp_target(serial) =>
                        {
                            let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
                            conn.sync_send(&remote, opts.mode, &data, timeout).await?;
                            "direct_sync"
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        };

        let mut verified = false;
        if opts.verify_size {
            match self.remote_file_size(serial, &remote).await {
                Some(sz) if sz == meta.len() => verified = true,
                // `sync:` STAT v1 reports u32 sizes; files >4 GiB can't be verified this way.
                Some(sz)
                    if meta.len() > u64::from(u32::MAX) && sz == (meta.len() & 0xFFFF_FFFF) =>
                {
                    verified = true
                }
                Some(sz) => {
                    return Err(ProtocolError::coded(
                        "PUSH_VERIFY_FAILED",
                        format!(
                            "Remote size {sz} != local size {} for {remote}.",
                            meta.len()
                        ),
                    ));
                }
                None => {}
            }
        }
        let mut media_scanned = false;
        if opts.media_scan && is_media_scan_path(&remote) {
            let uri = format!("file://{remote}");
            media_scanned = self
                .shell(
                    serial,
                    &[
                        "am",
                        "broadcast",
                        "-a",
                        "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
                        "-d",
                        &uri,
                    ],
                    Duration::from_secs(6),
                )
                .await
                .is_ok();
        }
        Ok(PushReport {
            remote_path: remote,
            size_bytes: meta.len(),
            verified,
            media_scanned,
            method: method.to_string(),
        })
    }

    /// Push `local_path` to `remote_path` as an owner-read-only (`0400`) executable payload
    /// (helper DEX / `scrcpy-server.jar`), skipping the upload when an identical `0400` copy is
    /// already present and otherwise removing the stale read-only file first (a plain re-push
    /// onto a `0400` file fails with `EACCES`). Returns `true` when a fresh copy was uploaded.
    pub async fn push_file_readonly(
        &self,
        serial: &str,
        local_path: &Path,
        remote_path: &str,
        timeout: Duration,
    ) -> ProtocolResult<bool> {
        let remote = validate_remote_push_path(remote_path)?;
        let bytes = tokio::fs::read(local_path).await.map_err(|e| {
            ProtocolError::coded(
                "LOCAL_FILE_NOT_FOUND",
                format!("{}: {e}", local_path.display()),
            )
        })?;
        let local_size = bytes.len() as u64;
        let local_sha = sha256_hex(&bytes);

        let remote_stat = self
            .shell(
                serial,
                &["stat", "-c", "%s %a", &remote],
                Duration::from_secs(4),
            )
            .await
            .ok()
            .and_then(|out| parse_stat_size_mode(&out));
        let stat_matches = remote_stat
            .as_ref()
            .is_some_and(|(size, mode)| *size == local_size && mode == "400");
        if stat_matches {
            let remote_sha = self
                .shell(serial, &["sha256sum", &remote], Duration::from_secs(6))
                .await
                .ok()
                .and_then(|out| parse_sha256sum_output(&out));
            if readonly_copy_is_current(
                local_size,
                &local_sha,
                remote_stat.as_ref(),
                remote_sha.as_deref(),
            ) {
                return Ok(false);
            }
        }
        if remote_stat.is_some() {
            let _ = self
                .shell(serial, &["rm", "-rf", &remote], Duration::from_secs(4))
                .await;
        }
        let opts = PushOptions {
            mode: 0o400,
            ..PushOptions::default()
        };
        self.push_file_with_options(serial, local_path, &remote, &opts, timeout)
            .await?;
        let _ = self
            .shell(serial, &["chmod", "400", &remote], Duration::from_secs(4))
            .await;
        Ok(true)
    }

    pub async fn pull_file(
        &self,
        serial: &str,
        remote_path: &str,
        local_path: &Path,
        overwrite: bool,
        timeout: Duration,
    ) -> ProtocolResult<u64> {
        let remote = validate_remote_pull_path(remote_path)?;
        if local_path.exists() && !overwrite {
            return Err(ProtocolError::coded(
                "FILE_EXISTS",
                format!("Destination file already exists: {}", local_path.display()),
            ));
        }
        if let Some(parent) = local_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        if self.uses_direct_transport(serial) {
            let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
            let bytes = conn.sync_recv(&remote, MAX_PUSH_BYTES, timeout).await?;
            write_private_file(local_path, &bytes)?;
            return Ok(bytes.len() as u64);
        }

        // Native `sync:` RECV straight into a private `0600` temp file, then atomic rename.
        match self
            .rpc
            .pull_bytes(serial, &remote, MAX_PUSH_BYTES, timeout)
            .await
        {
            Ok(bytes) => {
                write_private_file(local_path, &bytes)?;
                return Ok(bytes.len() as u64);
            }
            Err(err)
                if err.code().starts_with("DEVICE_")
                    || err.code() == "ADB_TIMEOUT"
                    || err.code() == "ADB_SYNC_FAILED"
                    || err.code() == "FILE_TOO_LARGE" =>
            {
                return Err(err);
            }
            Err(_) => {}
        }

        // Pull into a private `0700` temp directory on the same filesystem, apply `0600`,
        // then atomically rename so no world-readable (`0644`) copy ever exists at `local_path`.
        let parent_dir = local_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stage_dir = parent_dir.join(format!(
            ".agent-android-pull-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        std::fs::create_dir(&stage_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700))
            {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(e.into());
            }
        }
        let staged_file = stage_dir.join("pulled");
        let staged_str = staged_file.to_string_lossy().to_string();
        let mut argv = Self::cli_target_args(serial);
        argv.extend(["pull".to_string(), remote.clone(), staged_str]);
        let pull_res = self.run_bytes(&argv, timeout).await;
        match pull_res {
            Ok((_, err, code)) => {
                if code != 0 {
                    let _ = std::fs::remove_dir_all(&stage_dir);
                    return Err(Self::map_adb_failure(&argv, code, &err));
                }
            }
            Err(err) if err.code() == "ADB_NOT_FOUND" && Self::is_direct_tcp_target(serial) => {
                let _ = std::fs::remove_dir_all(&stage_dir);
                let conn = Box::pin(self.direct_connection(serial, timeout)).await?;
                let bytes = conn.sync_recv(&remote, MAX_PUSH_BYTES, timeout).await?;
                write_private_file(local_path, &bytes)?;
                return Ok(bytes.len() as u64);
            }
            Err(err) => {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(err);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&staged_file, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(e.into());
            }
        }
        if let Err(e) = std::fs::rename(&staged_file, local_path) {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(e.into());
        }
        let _ = std::fs::remove_dir_all(&stage_dir);
        let size = tokio::fs::metadata(local_path).await?.len();
        Ok(size)
    }

    pub async fn pair_wifi(&self, host_port: &str, pairing_code: &str) -> ProtocolResult<String> {
        let hp = host_port.trim();
        let pc = pairing_code.trim();
        if hp.is_empty() || !hp.contains(':') || pc.is_empty() || pc.contains(char::is_whitespace) {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                "pair-wifi requires `<ip>:<port>` and `<pairing_code>`.",
            ));
        }
        if self.direct_mode {
            let kp = self.resolve_direct_key_pair().await?;
            let res = pair_direct_host_port(hp, pc, Some(&kp), Duration::from_secs(20)).await?;
            return Ok(format!(
                "Successfully paired to {hp} (direct TLS/SPAKE2, guid={})",
                res.peer_guid.as_deref().unwrap_or("unknown")
            ));
        }
        // Native `host:pair` keeps the pairing code off `/proc/<pid>/cmdline`.
        match self.rpc.pair(hp, pc, Duration::from_secs(20)).await {
            Ok(msg) => return Ok(msg),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => return Err(err),
            Err(_) => {}
        }
        let (out, err, code) = match self
            .run_bytes(&["pair", hp, pc], Duration::from_secs(20))
            .await
        {
            Ok(res) => res,
            Err(err) if err.code() == "ADB_NOT_FOUND" => {
                let kp = self.resolve_direct_key_pair().await?;
                let res = pair_direct_host_port(hp, pc, Some(&kp), Duration::from_secs(20)).await?;
                return Ok(format!(
                    "Successfully paired to {hp} (direct TLS/SPAKE2, guid={})",
                    res.peer_guid.as_deref().unwrap_or("unknown")
                ));
            }
            Err(err) => return Err(err),
        };
        let text = String::from_utf8_lossy(&out)
            .replace(pc, "<REDACTED>")
            .trim()
            .to_string();
        if code != 0 || !adb_pair_succeeded(&text) {
            let detail = if err.trim().is_empty() {
                text.clone()
            } else {
                err.replace(pc, "<REDACTED>")
            };
            return Err(Self::map_adb_failure(
                &["pair", hp, "<REDACTED>"],
                code,
                &detail,
            ));
        }
        Ok(text)
    }

    pub async fn connect_wifi(&self, endpoint: &str) -> ProtocolResult<String> {
        let ep = endpoint.trim();
        if ep.is_empty() {
            return Err(ProtocolError::coded(
                "INVALID_PARAMS",
                "connect requires an endpoint.",
            ));
        }
        if self.direct_mode && Self::is_direct_tcp_target(ep) {
            let _ = self.direct_connection(ep, Duration::from_secs(15)).await?;
            return Ok(format!("connected to {ep} (direct)"));
        }
        match self.rpc.connect_device(ep, Duration::from_secs(15)).await {
            Ok(msg) => return Ok(msg),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => return Err(err),
            Err(_) => {}
        }
        let (out, err, code) = match self
            .run_bytes(&["connect", ep], Duration::from_secs(15))
            .await
        {
            Ok(res) => res,
            Err(err) if err.code() == "ADB_NOT_FOUND" && Self::is_direct_tcp_target(ep) => {
                let _ = self.direct_connection(ep, Duration::from_secs(15)).await?;
                return Ok(format!("connected to {ep} (direct)"));
            }
            Err(err) => return Err(err),
        };
        let text = String::from_utf8_lossy(&out).trim().to_string();
        let combined = if text.is_empty() {
            err.trim().to_string()
        } else {
            text.clone()
        };
        if code != 0 {
            return Err(ProtocolError::coded("ADB_CONNECT_FAILED", combined));
        }
        classify_adb_connect_output(&combined)
            .map_err(|msg| ProtocolError::coded("ADB_CONNECT_FAILED", msg))?;
        Ok(text)
    }

    pub async fn disconnect_wifi(&self, endpoint: &str) -> ProtocolResult<String> {
        let ep = endpoint.trim();
        let evicted: Vec<Arc<DirectAdbConnection>> = {
            let mut guard = self.direct_conns.lock().await;
            if ep.is_empty() {
                guard.drain().map(|(_, c)| c).collect()
            } else {
                let mut removed = Vec::new();
                if let Some(c) = guard.remove(ep) {
                    removed.push(c);
                }
                if let Some(c) = guard.remove(&format!("usb:{ep}")) {
                    removed.push(c);
                }
                removed
            }
        };
        let evicted_any = !evicted.is_empty();
        for conn in evicted {
            conn.close().await;
        }
        if self.direct_mode && (ep.is_empty() || Self::is_direct_tcp_target(ep)) {
            return Ok(if ep.is_empty() {
                "disconnected everything (direct)".to_string()
            } else if evicted_any {
                format!("disconnected {ep} (direct)")
            } else {
                format!("no direct connection for {ep}")
            });
        }
        match self
            .rpc
            .disconnect_device(ep, Duration::from_secs(10))
            .await
        {
            Ok(msg) => return Ok(msg),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => return Err(err),
            Err(_) => {}
        }
        let (out, err, code) = match self
            .run_bytes(&["disconnect", ep], Duration::from_secs(10))
            .await
        {
            Ok(res) => res,
            Err(err) if err.code() == "ADB_NOT_FOUND" && evicted_any => {
                return Ok(if ep.is_empty() {
                    "disconnected everything (direct)".to_string()
                } else {
                    format!("disconnected {ep} (direct)")
                });
            }
            Err(err) => return Err(err),
        };
        if code != 0 {
            return Err(Self::map_adb_failure(&["disconnect", ep], code, &err));
        }
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    /// Ask the ADB server to reconnect offline transports (`host:reconnect-offline`).
    pub async fn reconnect_offline(&self) -> ProtocolResult<String> {
        match self.rpc.reconnect_offline(Duration::from_secs(10)).await {
            Ok(msg) => Ok(msg),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => Err(err),
            Err(_) => {
                let (out, err, code) = self
                    .run_bytes(&["reconnect", "offline"], Duration::from_secs(10))
                    .await?;
                if code != 0 {
                    return Err(Self::map_adb_failure(&["reconnect", "offline"], code, &err));
                }
                Ok(String::from_utf8_lossy(&out).trim().to_string())
            }
        }
    }

    /// Event-driven wait until `serial` is online (`wait-for-any-device`), CLI fallback.
    pub async fn wait_for_device(
        &self,
        serial: Option<&str>,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        match self.rpc.wait_for(serial, "any", "device", timeout).await {
            Ok(()) => Ok(()),
            Err(err) if !rpc_error_allows_cli_fallback(&err) => Err(err),
            Err(_) => {
                let mut argv = serial.map(Self::cli_target_args).unwrap_or_default();
                argv.push("wait-for-device".into());
                let (_, err, code) = self.run_bytes(&argv, timeout).await.map_err(|e| {
                    if e.code() == "ADB_TIMEOUT" {
                        ProtocolError::coded("WAIT_TIMEOUT", "Timed out waiting for device.")
                    } else {
                        e
                    }
                })?;
                if code != 0 {
                    return Err(Self::map_adb_failure(&argv, code, &err));
                }
                Ok(())
            }
        }
    }

    pub async fn pidof(&self, serial: &str, package: &str) -> ProtocolResult<Vec<u32>> {
        let out = self
            .shell(serial, &["pidof", package], Duration::from_secs(4))
            .await
            .unwrap_or_default();
        let pids: Vec<u32> = out
            .split_whitespace()
            .filter_map(|t| t.parse::<u32>().ok())
            .collect();
        if !pids.is_empty() {
            return Ok(pids);
        }
        // Older toybox/toolbox builds lack `pidof`; scan `ps -A` (fallback: plain `ps`).
        for args in [&["ps", "-A"][..], &["ps"][..]] {
            if let Ok(ps) = self.shell(serial, args, Duration::from_secs(5)).await {
                let found = parse_ps_pids(&ps, package);
                if !found.is_empty() {
                    return Ok(found);
                }
            }
        }
        Ok(Vec::new())
    }
}

fn png_dims_tuple(png_slice: &[u8], format: &str) -> (Vec<u8>, u32, u32, String) {
    let w = u32::from_be_bytes([png_slice[16], png_slice[17], png_slice[18], png_slice[19]]);
    let h = u32::from_be_bytes([png_slice[20], png_slice[21], png_slice[22], png_slice[23]]);
    (png_slice.to_vec(), w, h, format.into())
}

/// Atomically write `bytes` to `path` with owner-only `0600` permissions.
fn write_private_file(path: &Path, bytes: &[u8]) -> ProtocolResult<()> {
    let tmp = path.with_extension(format!(
        "tmp-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let try_exe = cfg!(windows) && !binary.to_ascii_lowercase().ends_with(".exe");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        if try_exe {
            let exe_candidate = dir.join(format!("{binary}.exe"));
            if is_executable_file(&exe_candidate) {
                return Some(exe_candidate);
            }
        }
    }
    None
}

/// Map pure-Rust `nusb` [`crate::direct_adb::UsbAdbDeviceInfo`] entries to [`AdbDevice`] records.
pub(crate) fn usb_adb_infos_to_devices(
    infos: Vec<crate::direct_adb::UsbAdbDeviceInfo>,
) -> Vec<AdbDevice> {
    infos
        .into_iter()
        .map(|info| AdbDevice {
            serial: info
                .serial_number
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("usb:{}:{}", info.bus_id, info.device_address)),
            state: "device".to_string(),
            transport: "usb".to_string(),
            model: info.product,
            product: None,
            device: None,
            transport_id: None,
            usb: Some(format!("{}:{}", info.bus_id, info.device_address)),
            avd_name: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_adb_devices_and_classifies_transports() {
        let out = "List of devices attached\nFAKEUSB123 device usb:1-2 product:p model:Pixel_9 device:tokay transport_id:1\nemulator-5554 device product:sdk model:sdk_gphone64\n192.0.2.10:5555 offline\n";
        let devs = parse_adb_devices(out);
        assert_eq!(devs.len(), 3);
        assert_eq!(devs[0].transport, "usb");
        assert_eq!(devs[0].model.as_deref(), Some("Pixel_9"));
        assert_eq!(devs[1].transport, "emulator");
        assert_eq!(devs[2].transport, "wifi");
        assert!(!devs[2].is_online());
    }

    #[test]
    fn parses_detached_banner_bare_devpath_and_no_permissions() {
        let out = "* daemon not running; starting now at tcp:5037\nadb server version (41) doesn't match this client (39); killing...\nList of devices attached\nR5CT1 detached\nABC123 device 1-5 product:p model:SM_S928N device:e3q transport_id:7\nXYZ no permissions (user in plugdev group; are your udev rules wrong?); see [http://developer.android.com/tools/device.html] usb:3-1\n";
        let devs = parse_adb_devices(out);
        assert_eq!(devs.len(), 3);
        assert_eq!(devs[0].state, "detached");
        assert_eq!(devs[1].serial, "ABC123");
        assert_eq!(devs[1].usb.as_deref(), Some("1-5"));
        assert_eq!(devs[1].transport_id.as_deref(), Some("7"));
        assert_eq!(devs[2].state, "no permissions");
        assert_eq!(devs[2].serial, "XYZ");
        assert!(is_bare_usb_devpath("3-1.4.2"));
        assert!(!is_bare_usb_devpath("emulator-5554"));
        assert!(!is_bare_usb_devpath("1-"));
    }

    #[test]
    fn parses_mdns_tab_separated_and_normalizes_ports() {
        let out = "List of discovered mdns services\nadb-R5CT1-abc Pixel 9\t_adb-tls-connect._tcp.\t192.168.0.7:37115\nlegacy-tv\t_adb._tcp.\t192.168.0.9\nadb-x\t_adb-tls-connect._tcp\t192.168.0.8\n";
        let svcs = parse_mdns_services(out);
        assert_eq!(svcs.len(), 3);
        assert_eq!(svcs[0].instance, "adb-R5CT1-abc Pixel 9");
        assert_eq!(svcs[0].service_type, "_adb-tls-connect._tcp");
        assert_eq!(svcs[0].endpoint, "192.168.0.7:37115");
        assert_eq!(svcs[1].endpoint, "192.168.0.9:5555");
        assert_eq!(svcs[2].endpoint, "192.168.0.8");
    }

    #[test]
    fn decodes_16byte_12byte_and_20byte_raw_rgba_screencap() {
        let mk = |hdr_len: usize| {
            let mut raw = Vec::new();
            raw.extend_from_slice(&2u32.to_le_bytes());
            raw.extend_from_slice(&2u32.to_le_bytes());
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.resize(hdr_len, 0);
            raw.extend_from_slice(&[200u8; 16]);
            raw
        };
        for h in [12usize, 16, 20] {
            let raw = mk(h);
            assert_eq!(raw_screencap_header_len(raw.len(), 16), Some(h));
            let (png, w, hgt) = decode_raw_screencap_to_png(&raw).unwrap();
            assert_eq!((w, hgt), (2, 2));
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        }
        // Trailing junk: falls back to first header that fits (16).
        assert_eq!(raw_screencap_header_len(16 + 16 + 3, 16), Some(16));
        assert_eq!(raw_screencap_header_len(10, 16), None);
    }

    #[test]
    fn remote_push_path_validation_blocks_system_and_traversal() {
        assert!(validate_remote_push_path("/data/local/tmp/a.txt").is_ok());
        assert!(validate_remote_push_path("/sdcard/Download/b.txt").is_ok());
        assert!(validate_remote_push_path("/sdcard/Pictures/c.png").is_ok());
        assert!(validate_remote_push_path("/system/bin/evil").is_err());
        assert!(validate_remote_push_path("/data/local/tmp/../etc/passwd").is_err());
        assert!(is_media_scan_path("/sdcard/Pictures/c.png"));
        assert!(!is_media_scan_path("/data/local/tmp/c.png"));
    }

    #[test]
    fn decodes_shell_v2_unsigned_exit_code_and_trims_png_prefix_and_sync_dir_mask() {
        let mut raw = Vec::new();
        raw.extend(encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"ok\n"));
        raw.extend(encode_shell_v2_packet(SHELL_V2_ID_STDERR, b"warn"));
        raw.extend(encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[137u8]));
        let parsed = try_decode_shell_v2_stream(&raw).unwrap();
        assert_eq!(parsed.stdout, b"ok\n");
        assert_eq!(parsed.stderr, b"warn");
        assert_eq!(parsed.exit_code, 137);
        assert!(parsed.exit_received);
        assert_eq!(parsed.merged_text(), "ok\nwarn");

        let mut noisy = b"[Warning] multiple displays found\n".to_vec();
        noisy.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        noisy.extend_from_slice(&[0u8; 20]);
        let trimmed = trim_png_prefix(&noisy).unwrap();
        assert_eq!(&trimmed[..8], b"\x89PNG\r\n\x1a\n");

        assert!(sync_mode_is_dir(0o040_755));
        assert!(!sync_mode_is_dir(0o140_755));
        assert!(!sync_mode_is_dir(0o060_660));
        assert!(!sync_mode_is_dir(0o100_644));
    }

    #[test]
    fn shell_v2_truncation_and_missing_exit_are_errors_not_exit_zero() {
        // Missing ID_EXIT entirely.
        let only_stdout = encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"partial");
        let lenient = decode_shell_v2_stream(&only_stdout);
        assert!(!lenient.exit_received);
        assert_eq!(
            try_decode_shell_v2_stream(&only_stdout).unwrap_err().code(),
            "ADB_STREAM_TRUNCATED"
        );
        // Truncated mid-packet.
        let mut cut = encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"hello world");
        cut.truncate(9);
        assert!(decode_shell_v2_stream(&cut).truncated);
        assert_eq!(
            try_decode_shell_v2_stream(&cut).unwrap_err().code(),
            "ADB_STREAM_TRUNCATED"
        );
        // Malformed (empty) exit packet.
        let bad_exit = encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[]);
        assert!(try_decode_shell_v2_stream(&bad_exit).is_err());
        // Trailing partial header after a valid exit.
        let mut trailing = encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[0]);
        trailing.extend_from_slice(&[1, 2]);
        assert!(try_decode_shell_v2_stream(&trailing).is_err());
    }

    #[test]
    fn shell_v1_rc_marker_roundtrip() {
        let wrapped = wrap_shell_v1_with_rc("ls /sdcard");
        assert!(wrapped.starts_with("ls /sdcard; printf"));
        let raw = format!("a\nb\n\n{SHELL_V1_RC_MARKER}3\n");
        let (out, rc) = parse_shell_v1_rc(raw.as_bytes());
        assert_eq!(out, b"a\nb\n");
        assert_eq!(rc, Some(3));
        let (out2, rc2) = parse_shell_v1_rc(b"no marker");
        assert_eq!(out2, b"no marker");
        assert_eq!(rc2, None);
    }

    #[test]
    fn quoting_joins_multi_args_safely_and_fallback_policy_never_replays() {
        assert_eq!(join_shell_args(&["ls -la | head"]), "ls -la | head");
        assert_eq!(
            join_shell_args(&["input", "text", "a;rm -rf /"]),
            "input text 'a;rm -rf /'"
        );
        assert_eq!(join_shell_args(&["echo", "it's"]), "echo 'it'\"'\"'s'");
        let io = ProtocolError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(rpc_error_allows_cli_fallback(&io));
        assert!(rpc_error_allows_cli_fallback(&ProtocolError::coded(
            "ADB_RPC_FAILED",
            "closed"
        )));
        for code in [
            "ADB_TIMEOUT",
            "ADB_STREAM_ERROR",
            "ADB_STREAM_TRUNCATED",
            "DEVICE_UNAUTHORIZED",
            "DEVICE_OFFLINE",
            "ADB_PROTOCOL_ERROR",
        ] {
            assert!(
                !rpc_error_allows_cli_fallback(&ProtocolError::coded(code, "x")),
                "{code} must not fall back"
            );
        }
    }

    #[test]
    fn classifies_rpc_failures_connect_output_and_pairing() {
        assert_eq!(
            classify_adb_rpc_failure(
                "device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is not set"
            )
            .code(),
            "DEVICE_UNAUTHORIZED"
        );
        assert_eq!(
            classify_adb_rpc_failure("device offline").code(),
            "DEVICE_OFFLINE"
        );
        assert_eq!(
            classify_adb_rpc_failure("device 'X' not found").code(),
            "DEVICE_NOT_FOUND"
        );
        assert_eq!(classify_adb_rpc_failure("closed").code(), "ADB_RPC_FAILED");
        assert_eq!(
            classify_adb_error_text("adb: device still authorizing")
                .unwrap()
                .code(),
            "DEVICE_AUTHORIZING"
        );
        assert_eq!(
            classify_adb_error_text("adb server version (41) doesn't match this client (39)")
                .unwrap()
                .code(),
            "ADB_SERVER_VERSION_MISMATCH"
        );
        assert_eq!(
            classify_adb_error_text("error: protocol fault (couldn't read status)")
                .unwrap()
                .code(),
            "ADB_PROTOCOL_FAULT"
        );

        assert!(classify_adb_connect_output("connected to 192.0.2.4:5555").is_ok());
        assert!(classify_adb_connect_output("already connected to 192.0.2.4:5555").is_ok());
        for bad in [
            "cannot connect to 192.0.2.4:5555: Connection refused (111)",
            "failed to connect to '192.0.2.4:5555': No route to host",
            "unable to connect to 192.0.2.4:5555",
            "error: no devices",
            "",
        ] {
            assert!(classify_adb_connect_output(bad).is_err(), "{bad}");
        }
        assert!(adb_pair_succeeded(
            "Successfully paired to 192.0.2.4:37000 [guid=adb-x]"
        ));
        assert!(!adb_pair_succeeded(
            "Failed: Wrong password or connection was dropped. Successfully paired to nothing"
        ));
    }

    #[test]
    fn diagnoses_per_state_non_ready_devices_and_dedups_usb() {
        let mk = |serial: &str, state: &str| AdbDevice {
            serial: serial.into(),
            state: state.into(),
            transport: classify_transport(serial),
            model: None,
            product: None,
            device: None,
            transport_id: None,
            usb: None,
            avd_name: None,
        };
        assert_eq!(
            diagnose_no_online_device(&[mk("A", "offline"), mk("B", "unauthorized")]).code(),
            "DEVICE_UNAUTHORIZED"
        );
        assert_eq!(
            diagnose_no_online_device(&[mk("A", "no permissions")]).code(),
            "DEVICE_NO_PERMISSIONS"
        );
        assert_eq!(
            diagnose_no_online_device(&[mk("A", "offline")]).code(),
            "DEVICE_OFFLINE"
        );
        assert_eq!(
            diagnose_no_online_device(&[mk("A", "connecting")]).code(),
            "DEVICE_CONNECTING"
        );
        assert_eq!(diagnose_no_online_device(&[]).code(), "DEVICE_NOT_FOUND");

        let wifi = mk("192.0.2.4:5555", "device");
        let usb = mk("R5CT1", "device");
        let other = mk("EMU", "device");
        let unique = prefer_usb_duplicates(&[
            (wifi, Some("R5CT1".into())),
            (usb, Some("R5CT1".into())),
            (other, None),
        ]);
        assert_eq!(unique.len(), 2);
        assert_eq!(unique[0].serial, "R5CT1");
        assert_eq!(unique[1].serial, "EMU");

        assert_eq!(parse_transport_id_selector("transport_id:12"), Some("12"));
        assert_eq!(parse_transport_id_selector("transport_id:x"), None);
        assert_eq!(
            AdbServerRpc::transport_request("transport_id:3"),
            "host:transport-id:3"
        );
        assert_eq!(AdbServerRpc::transport_request("ABC"), "host:transport:ABC");
        assert_eq!(
            AdbServerRpc::host_prefix("transport_id:3"),
            "host-transport-id:3"
        );
        assert_eq!(
            AdbClient::cli_target_args("transport_id:3"),
            vec!["-t", "3"]
        );
        assert_eq!(AdbClient::cli_target_args("ABC"), vec!["-s", "ABC"]);
    }

    #[test]
    fn readonly_guard_and_stat_parsers() {
        assert_eq!(
            parse_stat_size_mode("10240 400\n"),
            Some((10240, "400".into()))
        );
        assert_eq!(
            parse_stat_size_mode("10240 0644"),
            Some((10240, "644".into()))
        );
        assert_eq!(parse_stat_size_mode("stat: No such file"), None);
        let sha = sha256_hex(b"dex\n");
        let out = format!("{sha}  /data/local/tmp/agent-android-helper.dex\n");
        assert_eq!(parse_sha256sum_output(&out), Some(sha.clone()));
        assert!(readonly_copy_is_current(
            4,
            &sha,
            Some(&(4, "400".into())),
            Some(&sha)
        ));
        assert!(!readonly_copy_is_current(
            4,
            &sha,
            Some(&(4, "644".into())),
            Some(&sha)
        ));
        assert!(!readonly_copy_is_current(
            4,
            &sha,
            Some(&(5, "400".into())),
            Some(&sha)
        ));
        assert!(!readonly_copy_is_current(
            4,
            &sha,
            Some(&(4, "400".into())),
            Some("00")
        ));
        assert!(!readonly_copy_is_current(4, &sha, None, None));
    }

    #[test]
    fn smart_socket_framing_is_strict() {
        assert_eq!(
            encode_adb_frame("host:version").unwrap(),
            b"000chost:version"
        );
        let long = "x".repeat(ADB_MAX_FRAME_LEN + 1);
        assert_eq!(
            encode_adb_frame(&long).unwrap_err().code(),
            "ADB_PROTOCOL_ERROR"
        );
        assert_eq!(parse_adb_hex_len(b"001f").unwrap(), 31);
        assert_eq!(
            parse_adb_hex_len(b"zz12").unwrap_err().code(),
            "ADB_PROTOCOL_ERROR"
        );
        assert!(is_idempotent_host_query("host:devices-l"));
        assert!(is_idempotent_host_query("host-serial:X:features"));
        assert!(!is_idempotent_host_query("host:pair:123456:1.2.3.4:5"));
        assert!(!is_idempotent_host_query(
            "host-serial:X:forward:tcp:0;tcp:1"
        ));
        assert!(!is_idempotent_host_query("shell,v2,raw:ls"));
        let ps = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nu0_a1 4242 1 0 0 0 0 S com.example.app\nu0_a2 4343 1 0 0 0 0 S com.example.app:remote\n";
        assert_eq!(parse_ps_pids(ps, "com.example.app"), vec![4242]);
        let rpc = AdbServerRpc::new("10.0.0.2", 5038);
        assert_eq!(rpc.cli_server_args(), vec!["-H", "10.0.0.2", "-P", "5038"]);
        assert!(
            AdbServerRpc::new("127.0.0.1", 5037)
                .cli_server_args()
                .is_empty()
        );
        assert!(AdbServerRpc::new("127.0.0.1", 5037).is_default_endpoint());
    }

    #[tokio::test]
    async fn status_reader_rejects_corrupt_tags_and_bad_hex() {
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(b"WHAT").await.unwrap();
        assert_eq!(
            read_adb_status(&mut a).await.unwrap_err().code(),
            "ADB_PROTOCOL_ERROR"
        );
        b.write_all(b"FAILxyz!").await.unwrap();
        assert_eq!(
            read_adb_status(&mut a).await.unwrap_err().code(),
            "ADB_PROTOCOL_ERROR"
        );
        b.write_all(b"FAIL000edevice offline").await.unwrap();
        assert_eq!(
            read_adb_status(&mut a).await.unwrap_err().code(),
            "DEVICE_OFFLINE"
        );
    }

    #[tokio::test]
    async fn open_device_stream_retries_transient_offline_before_service_only() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let mut hdr = [0u8; 4];
                if sock.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let len = usize::from_str_radix(std::str::from_utf8(&hdr).unwrap(), 16).unwrap();
                let mut req = vec![0u8; len];
                sock.read_exact(&mut req).await.unwrap();
                if n == 0 {
                    sock.write_all(b"FAIL000edevice offline").await.unwrap();
                    continue;
                }
                sock.write_all(b"OKAY").await.unwrap();
                let mut shdr = [0u8; 4];
                sock.read_exact(&mut shdr).await.unwrap();
                let slen = usize::from_str_radix(std::str::from_utf8(&shdr).unwrap(), 16).unwrap();
                let mut sreq = vec![0u8; slen];
                sock.read_exact(&mut sreq).await.unwrap();
                sock.write_all(b"OKAY").await.unwrap();
                break;
            }
        });

        let rpc = AdbServerRpc::new("127.0.0.1", port);
        let stream = rpc
            .open_device_stream("emulator-5554", "exec:echo ok", Duration::from_secs(3))
            .await
            .unwrap();
        drop(stream);
        srv.await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn forward_port_payload_accepts_single_and_double_okay() {
        let (mut a, mut b) = tokio::io::duplex(256);
        b.write_all(b"OKAY000541234").await.unwrap();
        assert_eq!(read_forward_port_payload(&mut a).await.unwrap(), "41234");
        b.write_all(b"000541235").await.unwrap();
        assert_eq!(read_forward_port_payload(&mut a).await.unwrap(), "41235");
        b.write_all(b"FAIL0009cannot do").await.unwrap();
        assert_eq!(
            read_forward_port_payload(&mut a).await.unwrap_err().code(),
            "ADB_FORWARD_ERROR"
        );
        assert!(parse_forward_port("0").is_err());
        assert_eq!(parse_forward_port("41236\n").unwrap(), 41236);
    }

    /// Scripted fake ADB server: `handler(request_frames) -> response bytes` per connection.
    async fn spawn_fake_adb_server<F>(handler: F) -> (u16, Arc<Mutex<Vec<Vec<String>>>>)
    where
        F: for<'a> Fn(
                &'a [String],
                &'a mut TcpStream,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log_srv = Arc::clone(&log);
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                let log_srv = Arc::clone(&log_srv);
                tokio::spawn(async move {
                    let mut frames: Vec<String> = Vec::new();
                    loop {
                        let mut len = [0u8; 4];
                        if s.read_exact(&mut len).await.is_err() {
                            break;
                        }
                        let n = parse_adb_hex_len(&len).unwrap();
                        let mut body = vec![0u8; n];
                        s.read_exact(&mut body).await.unwrap();
                        frames.push(String::from_utf8_lossy(&body).to_string());
                        log_srv.lock().unwrap().push(frames.clone());
                        if !handler(&frames, &mut s).await {
                            break;
                        }
                    }
                });
            }
        });
        (port, log)
    }

    fn hex_payload(s: &str) -> Vec<u8> {
        format!("{:04x}{s}", s.len()).into_bytes()
    }

    #[tokio::test]
    async fn rpc_shell_v2_sends_close_stdin_and_decodes_exit() {
        let saw_close = Arc::new(Mutex::new(false));
        let saw = Arc::clone(&saw_close);
        let (port, log) = spawn_fake_adb_server(move |frames, s| {
            let saw = Arc::clone(&saw);
            let frames = frames.to_vec();
            Box::pin(async move {
                let last = frames.last().unwrap().clone();
                if last.ends_with(":features") {
                    let mut out = b"OKAY".to_vec();
                    out.extend(hex_payload("shell_v2,cmd,stat_v2"));
                    s.write_all(&out).await.unwrap();
                    return false;
                }
                if last.starts_with("host:transport:") {
                    s.write_all(b"OKAY").await.unwrap();
                    return true;
                }
                if last.starts_with("shell,v2,raw:") {
                    s.write_all(b"OKAY").await.unwrap();
                    let mut pkt = [0u8; 5];
                    s.read_exact(&mut pkt).await.unwrap();
                    if pkt[0] == SHELL_V2_ID_CLOSE_STDIN {
                        *saw.lock().unwrap() = true;
                    }
                    let mut resp = encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"hi\n");
                    resp.extend(encode_shell_v2_packet(
                        SHELL_V2_ID_STDERR,
                        b"Error: Unknown command",
                    ));
                    resp.extend(encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[0]));
                    s.write_all(&resp).await.unwrap();
                    return false;
                }
                false
            })
        })
        .await;
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb")),
            AdbServerRpc::new("127.0.0.1", port),
        );
        let out = adb
            .shell("SER1", &["input", "text", "a b"], Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(out, "hi\n");
        let merged = adb
            .shell_merged(
                "SER1",
                &["input", "motionevent", "DOWN"],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert!(merged.contains("Unknown command"));
        assert!(*saw_close.lock().unwrap());
        let log = log.lock().unwrap();
        assert!(
            log.iter()
                .any(|f| f.last().unwrap() == "shell,v2,raw:input text 'a b'")
        );
        // Features cached: queried exactly once.
        assert_eq!(
            log.iter()
                .filter(|f| f.last().unwrap().ends_with(":features"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn rpc_timeout_and_truncation_are_never_replayed_via_cli() {
        // Server acknowledges the shell service then hangs forever.
        let (port, _log) = spawn_fake_adb_server(|frames, s| {
            let last = frames.last().unwrap().clone();
            Box::pin(async move {
                if last.ends_with(":features") {
                    s.write_all(b"OKAY").await.unwrap();
                    s.write_all(&hex_payload("shell_v2")).await.unwrap();
                    return false;
                }
                if last.starts_with("host:transport:") {
                    s.write_all(b"OKAY").await.unwrap();
                    return true;
                }
                if last.contains("hang") {
                    s.write_all(b"OKAY").await.unwrap();
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return false;
                }
                // Truncated: stdout packet only, then EOF (no ID_EXIT).
                s.write_all(b"OKAY").await.unwrap();
                let mut close = [0u8; 5];
                s.read_exact(&mut close).await.unwrap();
                s.write_all(&encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"half"))
                    .await
                    .unwrap();
                false
            })
        })
        .await;
        // A missing CLI binary proves no CLI replay happened (would yield ADB_NOT_FOUND).
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb")),
            AdbServerRpc::new("127.0.0.1", port),
        );
        let err = adb
            .shell(
                "SER1",
                &["input", "tap", "1", "2", "hang"],
                Duration::from_millis(600),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_TIMEOUT");
        let err = adb
            .shell("SER1", &["input", "tap", "1", "2"], Duration::from_secs(3))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_STREAM_TRUNCATED");
    }

    #[tokio::test]
    async fn rpc_refused_falls_back_to_cli_and_forward_handles_both_layouts() {
        // Nothing listens on this port -> connection refused -> CLI fallback -> ADB_NOT_FOUND.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = probe.local_addr().unwrap().port();
        drop(probe);
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb")),
            AdbServerRpc::new("127.0.0.1", dead_port),
        );
        let err = adb
            .shell("SER1", &["true"], Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_NOT_FOUND");

        for double in [false, true] {
            let (port, _log) = spawn_fake_adb_server(move |_frames, s| {
                Box::pin(async move {
                    let mut out = b"OKAY".to_vec();
                    if double {
                        out.extend_from_slice(b"OKAY");
                    }
                    out.extend(hex_payload("40123"));
                    s.write_all(&out).await.unwrap();
                    false
                })
            })
            .await;
            let rpc = AdbServerRpc::new("127.0.0.1", port);
            let p = rpc
                .forward_tcp("SER1", "localabstract:x", Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(p, 40123);
        }
    }

    #[tokio::test]
    async fn rpc_pair_connect_and_shell_v1_fallback() {
        let (port, log) = spawn_fake_adb_server(|frames, s| {
            let last = frames.last().unwrap().clone();
            Box::pin(async move {
                if last.starts_with("host:pair:") {
                    s.write_all(b"OKAY").await.unwrap();
                    s.write_all(&hex_payload(
                        "Successfully paired to 192.0.2.4:37000 [guid=adb-x]",
                    ))
                    .await
                    .unwrap();
                    return false;
                }
                if last.starts_with("host:connect:") {
                    s.write_all(b"OKAY").await.unwrap();
                    s.write_all(&hex_payload(
                        "cannot connect to 192.0.2.4:5555: Connection refused",
                    ))
                    .await
                    .unwrap();
                    return false;
                }
                if last.ends_with(":features") {
                    s.write_all(b"OKAY").await.unwrap();
                    s.write_all(&hex_payload("cmd,stat_v2")).await.unwrap();
                    return false;
                }
                if last.starts_with("host:transport:") {
                    s.write_all(b"OKAY").await.unwrap();
                    return true;
                }
                if last.starts_with("shell:") {
                    s.write_all(b"OKAY").await.unwrap();
                    let body = format!("legacy out\n\n{SHELL_V1_RC_MARKER}0\n");
                    s.write_all(body.as_bytes()).await.unwrap();
                    return false;
                }
                false
            })
        })
        .await;
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb")),
            AdbServerRpc::new("127.0.0.1", port),
        );
        let msg = adb.pair_wifi("192.0.2.4:37000", "123456").await.unwrap();
        assert!(msg.starts_with("Successfully paired to"));
        let err = adb.connect_wifi("192.0.2.4:5555").await.unwrap_err();
        assert_eq!(err.code(), "ADB_CONNECT_FAILED");
        // Device lacks shell_v2 -> legacy `shell:` with exit marker.
        let out = adb
            .shell(
                "OLD1",
                &["getprop", "ro.build.version.sdk"],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert_eq!(out, "legacy out\n");
        let log = log.lock().unwrap();
        assert!(log.iter().any(|f| {
            f.last()
                .unwrap()
                .starts_with("host:pair:123456:192.0.2.4:37000")
        }));
        assert!(
            !log.iter()
                .any(|f| f.last().unwrap().starts_with("shell,v2"))
        );
    }

    #[test]
    fn screencap_display_arg_maps_logical_to_64bit_sf_ids() {
        let mk =
            |sf: &str, logical: Option<u32>, internal: bool, active: bool| SurfaceFlingerDisplay {
                sf_id: sf.into(),
                logical_id: logical,
                name: String::new(),
                is_internal: internal,
                active,
            };
        let single = vec![mk("4619827259835644672", Some(0), true, true)];
        assert_eq!(screencap_display_arg(&single, None), None);
        assert_eq!(
            screencap_display_arg(&single, Some(0)).as_deref(),
            Some("4619827259835644672")
        );
        // Unknown/virtual logical display -> raw number.
        assert_eq!(
            screencap_display_arg(&single, Some(7)).as_deref(),
            Some("7")
        );
        // Foldable: inner panel off, outer cover panel active.
        let fold = vec![
            mk("4619827259835644672", Some(0), true, false),
            mk("4619827259835644673", Some(1), true, true),
        ];
        assert_eq!(
            screencap_display_arg(&fold, None).as_deref(),
            Some("4619827259835644673")
        );
        assert_eq!(screencap_display_arg(&[], Some(0)).as_deref(), Some("0"));
    }

    #[test]
    fn private_file_writer_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pulled.bin");
        write_private_file(&p, b"abc").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!adb_discovery_candidates().is_empty());
    }

    #[tokio::test]
    async fn adb_client_auto_falls_back_to_direct_adb_when_5037_and_cli_unavailable() {
        use crate::direct_adb::{A_CNXN, A_MAXDATA, A_OKAY, A_OPEN, A_VERSION, A_WRTE, AdbMessage};

        let dead_5037 = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dev_addr = dev_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = dev_listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::features=shell_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            AdbMessage::new(A_OKAY, 11, open.arg0, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            let mut v2 = encode_shell_v2_packet(SHELL_V2_ID_STDOUT, b"serverless_fallback\n");
            v2.extend_from_slice(&encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[0]));
            AdbMessage::new(A_WRTE, 11, open.arg0, v2)
                .write_to(&mut sock)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
        });

        let kp = AdbKeyPair::generate().unwrap();
        let client = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", dead_5037),
        )
        .with_direct_key_pair(kp);
        assert!(!client.direct_mode);

        let serial = dev_addr.to_string();
        let out = client
            .shell(
                &serial,
                &["echo", "serverless_fallback"],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert_eq!(out, "serverless_fallback\n");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn adb_client_direct_mode_opens_localabstract_service_without_adb_binary() {
        use crate::direct_adb::{
            A_CLSE, A_CNXN, A_MAXDATA, A_OKAY, A_OPEN, A_VERSION, A_WRTE, AdbMessage,
        };

        let dead_5037 = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dev_addr = dev_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = dev_listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::features=shell_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            assert_eq!(open.payload, b"localabstract:helper_v5_sock\0");
            AdbMessage::new(A_OKAY, 21, open.arg0, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            let wrte = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(wrte.command, A_WRTE);
            assert_eq!(wrte.payload, b"ping\n");
            AdbMessage::new(A_OKAY, 21, open.arg0, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            AdbMessage::new(A_WRTE, 21, open.arg0, b"{\"ok\":true}\n".to_vec())
                .write_to(&mut sock)
                .await
                .unwrap();
            let mut saw_clse = false;
            for _ in 0..4 {
                let msg = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                    .await
                    .unwrap();
                if msg.command == A_CLSE {
                    saw_clse = true;
                    break;
                }
                assert_eq!(msg.command, A_OKAY);
            }
            assert!(saw_clse);
        });

        let kp = AdbKeyPair::generate().unwrap();
        let client = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", dead_5037),
        )
        .with_direct_mode(true)
        .with_direct_key_pair(kp);
        let serial = dev_addr.to_string();
        assert!(client.uses_direct_transport(&serial));

        let mut stream = client
            .open_service_stream(
                &serial,
                "localabstract:helper_v5_sock",
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        stream.write_all(b"ping\n").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 12];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"{\"ok\":true}\n");
        drop(stream);
        srv.await.unwrap();
    }

    #[test]
    fn direct_mode_classifies_usb_and_maps_nusb_devices() {
        assert!(AdbClient::is_direct_usb_target("RF8M12345"));
        assert!(AdbClient::is_direct_usb_target("0123456789ABCDEF"));
        assert!(!AdbClient::is_direct_usb_target("127.0.0.1:5555"));
        assert!(!AdbClient::is_direct_usb_target("emulator-5554"));
        assert!(!AdbClient::is_direct_usb_target(""));

        let direct = AdbClient::new(None).with_direct_mode(true);
        assert!(direct.uses_direct_transport("127.0.0.1:5555"));
        assert!(direct.uses_direct_transport("RF8M12345"));
        assert!(!direct.uses_direct_transport("emulator-5554"));

        let non_direct = AdbClient::new(None).with_direct_mode(false);
        assert!(!non_direct.uses_direct_transport("127.0.0.1:5555"));
        assert!(!non_direct.uses_direct_transport("RF8M12345"));

        let mapped = usb_adb_infos_to_devices(vec![
            crate::direct_adb::UsbAdbDeviceInfo {
                bus_id: "1".into(),
                device_address: 4,
                vendor_id: 0x18D1,
                product_id: 0x4EE7,
                serial_number: Some("PIXEL9USB".into()),
                manufacturer: Some("Google".into()),
                product: Some("Pixel 9".into()),
                interface_number: 1,
            },
            crate::direct_adb::UsbAdbDeviceInfo {
                bus_id: "2".into(),
                device_address: 7,
                vendor_id: 0x04E8,
                product_id: 0x6860,
                serial_number: None,
                manufacturer: None,
                product: None,
                interface_number: 0,
            },
        ]);
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped[0].serial, "PIXEL9USB");
        assert!(mapped[0].is_online());
        assert_eq!(mapped[0].transport, "usb");
        assert_eq!(mapped[0].model.as_deref(), Some("Pixel 9"));
        assert_eq!(mapped[0].usb.as_deref(), Some("1:4"));
        assert_eq!(mapped[1].serial, "usb:2:7");
    }

    #[tokio::test]
    async fn direct_mode_usb_open_service_stream_never_routes_through_tcp5037() {
        use tokio::io::AsyncReadExt;

        let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let rpc_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rpc_hits_srv = Arc::clone(&rpc_hits);
        let rpc_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = rpc_listener.accept().await {
                rpc_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
            }
        });

        let client = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", rpc_addr.port()),
        )
        .with_direct_mode(true)
        .with_direct_key_pair(AdbKeyPair::generate().unwrap());

        // USB serial in direct_mode must NOT silently hit TCP-5037 RPC.
        let err = client
            .open_service_stream(
                "FAKE_DIRECT_USB_SERIAL_NOT_ATTACHED",
                "shell:id",
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_ne!(
            rpc_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "direct_mode USB open_service_stream must not route through TCP-5037"
        );
        assert!(
            matches!(err.code(), "DEVICE_NOT_FOUND" | "ADB_USB_ERROR"),
            "unexpected error code: {}",
            err.code()
        );
        rpc_srv.abort();
    }

    #[tokio::test]
    async fn direct_mode_remote_file_size_and_screencap_tmp_file_use_direct_sync() {
        use crate::direct_adb::{
            A_CLSE, A_CNXN, A_MAXDATA, A_OKAY, A_OPEN, A_VERSION, A_WRTE, AdbMessage,
        };

        let dead_5037 = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dev_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dev_addr = dev_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = dev_listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::features=shell_v2,stat_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            // 1. sync: STAT for remote_file_size
            let open_sync = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open_sync.command, A_OPEN);
            assert_eq!(open_sync.payload, b"sync:\0");
            let local_id = open_sync.arg0;
            AdbMessage::new(A_OKAY, 10, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            let stat_req = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(stat_req.command, A_WRTE);
            assert_eq!(&stat_req.payload[..4], b"STAT");
            AdbMessage::new(A_OKAY, 10, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            // STAT response: "STAT" + mode(u32 LE) + size(u32 LE) + mtime(u32 LE)
            let mut stat_resp = Vec::with_capacity(16);
            stat_resp.extend_from_slice(b"STAT");
            stat_resp.extend_from_slice(&0o100644u32.to_le_bytes());
            stat_resp.extend_from_slice(&4242u32.to_le_bytes());
            stat_resp.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            AdbMessage::new(A_WRTE, 10, local_id, stat_resp)
                .write_to(&mut sock)
                .await
                .unwrap();

            // Consume QUIT / OKAY / CLSE
            for _ in 0..4 {
                let msg = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                    .await
                    .unwrap();
                if msg.command == A_WRTE {
                    AdbMessage::new(A_OKAY, 10, local_id, [])
                        .write_to(&mut sock)
                        .await
                        .unwrap();
                } else if msg.command == A_CLSE {
                    AdbMessage::new(A_CLSE, 10, local_id, [])
                        .write_to(&mut sock)
                        .await
                        .unwrap();
                    break;
                }
            }
        });

        let client = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", dead_5037),
        )
        .with_direct_mode(true)
        .with_direct_key_pair(AdbKeyPair::generate().unwrap());
        let serial = dev_addr.to_string();

        let sz = client
            .remote_file_size(&serial, "/data/local/tmp/sample.bin")
            .await;
        assert_eq!(sz, Some(4242));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn direct_mode_devices_prefers_usb_discovery_without_hitting_tcp5037() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let rpc_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rpc_hits_srv = Arc::clone(&rpc_hits);
        let rpc_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = rpc_listener.accept().await else {
                    break;
                };
                rpc_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let len_str = std::str::from_utf8(&len_buf).unwrap_or("0000");
                let len = usize::from_str_radix(len_str, 16).unwrap_or(0);
                let mut cmd = vec![0u8; len];
                let _ = sock.read_exact(&mut cmd).await;
                let payload = b"TCP5037DEV\tdevice product:p model:Fallback device:d\n";
                let resp = format!("OKAY{:04x}", payload.len());
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(payload).await;
                let _ = sock.flush().await;
            }
        });

        let client = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb-missing")),
            AdbServerRpc::new("127.0.0.1", rpc_addr.port()),
        )
        .with_direct_mode(true);

        // 1. direct_mode with discovered USB devices returns immediately without touching TCP-5037.
        let usb_sample = vec![crate::direct_adb::UsbAdbDeviceInfo {
            bus_id: "1".into(),
            device_address: 5,
            vendor_id: 0x18D1,
            product_id: 0x4EE7,
            serial_number: Some("DIRECTUSB99".into()),
            manufacturer: Some("Google".into()),
            product: Some("Pixel 9 Pro".into()),
            interface_number: 1,
        }];
        let devs = client
            .devices_with_usb_discovery(|| async { Ok(usb_sample) })
            .await
            .unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].serial, "DIRECTUSB99");
        assert_eq!(devs[0].transport, "usb");
        assert_eq!(
            rpc_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "direct_mode must NOT hit TCP-5037 when USB devices are found"
        );

        // 2. Empty USB discovery falls back to TCP-5037.
        let fallback_empty = client
            .devices_with_usb_discovery(|| async { Ok(Vec::new()) })
            .await
            .unwrap();
        assert_eq!(fallback_empty.len(), 1);
        assert_eq!(fallback_empty[0].serial, "TCP5037DEV");
        assert_eq!(rpc_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3. USB discovery error falls back to TCP-5037.
        let fallback_err = client
            .devices_with_usb_discovery(|| async {
                Err(ProtocolError::coded("ADB_USB_ERROR", "usb unavailable"))
            })
            .await
            .unwrap();
        assert_eq!(fallback_err.len(), 1);
        assert_eq!(fallback_err[0].serial, "TCP5037DEV");
        assert_eq!(rpc_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 4. Non-direct mode skips USB discovery and queries TCP-5037 directly.
        let non_direct = client.with_direct_mode(false);
        let usb_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let usb_called_flag = Arc::clone(&usb_called);
        let non_direct_devs = non_direct
            .devices_with_usb_discovery(|| async move {
                usb_called_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(Vec::new())
            })
            .await
            .unwrap();
        assert!(!usb_called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(non_direct_devs[0].serial, "TCP5037DEV");
        assert_eq!(rpc_hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        rpc_srv.abort();
    }

    #[test]
    fn direct_target_classification_handles_usb_fallback_and_transport_id() {
        assert!(!AdbClient::is_direct_tcp_target("usb:1:4"));
        assert!(AdbClient::is_direct_usb_target("usb:1:4"));
        assert!(!AdbClient::is_direct_tcp_target("transport_id:7"));
        assert!(!AdbClient::is_direct_usb_target("transport_id:7"));
        assert!(AdbClient::is_direct_tcp_target("127.0.0.1:5555"));
        assert!(!AdbClient::is_direct_usb_target("127.0.0.1:5555"));
    }

    #[tokio::test]
    async fn disconnect_wifi_evicts_and_closes_pooled_direct_connection() {
        use crate::direct_adb::{A_CNXN, A_MAXDATA, A_VERSION, AdbKeyPair, AdbMessage};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = addr.to_string();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, b"device::features=shell_v2\0")
                .write_to(&mut sock)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let kp = AdbKeyPair::generate().unwrap();
        let client = AdbClient::new(None)
            .with_direct_mode(true)
            .with_direct_key_pair(kp);
        let conn = client
            .direct_connection(&target, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!conn.is_closed());

        let msg = client.disconnect_wifi(&target).await.unwrap();
        assert!(msg.contains("disconnected"), "got: {msg}");
        assert!(conn.is_closed(), "pooled direct conn must be closed");
        assert!(client.direct_conns.lock().await.is_empty());
        srv.abort();
    }

    /// Fake ADB server whose `exec:screencap … -p` stream ends after `exec` (`None`: service
    /// refused) and whose on-device screencap file holds `file` (`None`: screencap fails).
    async fn spawn_screencap_server(
        exec: Option<&[u8]>,
        file: Option<&[u8]>,
    ) -> (AdbClient, Arc<Mutex<Vec<Vec<String>>>>) {
        let exec = exec.map(<[u8]>::to_vec);
        let file = file.map(<[u8]>::to_vec);
        let (port, log) = spawn_fake_adb_server(move |frames, s| {
            let last = frames.last().unwrap().clone();
            let (exec, file) = (exec.clone(), file.clone());
            Box::pin(async move {
                let mut out = b"OKAY".to_vec();
                if last.ends_with(":features") {
                    out.extend(hex_payload("shell_v2"));
                } else if last.starts_with("exec:") {
                    match exec {
                        Some(body) => out.extend(body),
                        None => {
                            out = b"FAIL".to_vec();
                            out.extend(hex_payload("closed"));
                        }
                    }
                } else if last.starts_with("shell,v2") {
                    let failed = last.contains("screencap -p") && file.is_none();
                    // Closing with the client's CLOSE_STDIN unread resets the connection.
                    s.write_all(&out).await.unwrap();
                    let mut close_stdin = [0u8; 5];
                    s.read_exact(&mut close_stdin).await.unwrap();
                    out = encode_shell_v2_packet(SHELL_V2_ID_EXIT, &[u8::from(failed)]);
                } else if last == "sync:" {
                    s.write_all(&out).await.unwrap();
                    let mut hdr = [0u8; 8];
                    s.read_exact(&mut hdr).await.unwrap();
                    let (_, len) = crate::adb_sync::decode_sync_header(&hdr);
                    let mut path = vec![0u8; len as usize];
                    s.read_exact(&mut path).await.unwrap();
                    out = crate::adb_sync::encode_sync_request(*b"DATA", &file.unwrap());
                    out.extend(crate::adb_sync::encode_sync_request(*b"DONE", &[]));
                }
                s.write_all(&out).await.unwrap();
                last.starts_with("host:transport:")
            })
        })
        .await;
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent/adb")),
            AdbServerRpc::new("127.0.0.1", port),
        );
        (adb, log)
    }

    fn sample_png() -> Vec<u8> {
        let mut raw = Vec::new();
        for word in [2u32, 2, 1, 0] {
            raw.extend_from_slice(&word.to_le_bytes());
        }
        raw.extend_from_slice(&[200u8; 16]);
        decode_raw_screencap_to_png(&raw).unwrap().0
    }

    #[tokio::test]
    async fn screencap_cut_at_any_byte_is_reported_as_truncated() {
        let png = sample_png();
        for cut in (8..png.len()).rev() {
            let mut body = b"[Warning] multiple displays found\n".to_vec();
            body.extend_from_slice(&png[..cut]);
            let (adb, log) = spawn_screencap_server(Some(&body), None).await;
            let res = adb
                .screencap_png_sf("SER1", None, false, Duration::from_secs(3))
                .await;
            let err = res.expect_err(&format!("{cut} of {} bytes accepted", png.len()));
            assert_eq!(err.code(), "SCREENCAP_TRUNCATED", "cut at {cut}");
            // Same single on-device file attempt as any other failed `-p` transfer.
            let log = log.lock().unwrap();
            let shots = log
                .iter()
                .filter(|f| f.last().unwrap().contains("screencap"))
                .filter(|f| !f.last().unwrap().contains("rm -f"))
                .count();
            assert_eq!(shots, 2, "cut at {cut}");
        }
    }

    #[tokio::test]
    async fn whole_screencap_keeps_warning_prefix_and_trailing_byte_tolerance() {
        let mut tail = sample_png();
        tail.extend_from_slice(b"\r\ntrailing");
        let mut body = b"[Warning] multiple displays found\n".to_vec();
        body.extend_from_slice(&tail);
        let (adb, _log) = spawn_screencap_server(Some(&body), None).await;
        let got = adb
            .screencap_png_sf("SER1", None, false, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(got, (tail, 2, 2, "png".to_string()));
    }

    #[tokio::test]
    async fn screencap_without_png_stays_blocked_and_is_not_retaken() {
        for body in [&b""[..], b"screencap: capture refused by policy\n"] {
            let png = sample_png();
            let (adb, log) = spawn_screencap_server(Some(body), Some(&png)).await;
            let err = adb
                .screencap_png_sf("SER1", None, false, Duration::from_secs(3))
                .await
                .unwrap_err();
            assert_eq!(err.code(), "SCREENCAP_BLOCKED");
            assert!(
                !log.lock()
                    .unwrap()
                    .iter()
                    .any(|f| f.last().unwrap().starts_with("shell"))
            );
        }
    }

    #[tokio::test]
    async fn screencap_tmp_file_recovers_a_cut_stream_but_must_be_whole_too() {
        let png = sample_png();
        let cut = &png[..png.len() - 12];
        let t = Duration::from_secs(3);

        let (adb, _log) = spawn_screencap_server(Some(cut), Some(&png)).await;
        let got = adb.screencap_png_sf("SER1", None, false, t).await.unwrap();
        assert_eq!(got.0, png);

        for exec in [None, Some(cut)] {
            let (adb, _log) = spawn_screencap_server(exec, Some(cut)).await;
            let err = adb
                .screencap_png_sf("SER1", None, false, t)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "SCREENCAP_TRUNCATED");
        }
    }

    #[tokio::test]
    async fn w5_read_to_end_bounded_enforces_byte_cap() {
        assert_eq!(MAX_ADB_STREAM_BYTES, 64 * 1024 * 1024);
        let mut ok_stream: &[u8] = b"hello-adb-stream";
        let got = AdbServerRpc::read_to_end_bounded(&mut ok_stream, 16, "test")
            .await
            .unwrap();
        assert_eq!(got, b"hello-adb-stream");

        let mut oversized: &[u8] = b"12345678901234567";
        let err = AdbServerRpc::read_to_end_bounded(&mut oversized, 16, "test")
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_OUTPUT_TOO_LARGE");
    }
}
