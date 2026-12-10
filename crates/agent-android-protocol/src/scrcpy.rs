//! Clean-room MIT `Genymobile/scrcpy` v4/v5 wire protocol codecs, demuxer, multi-touch
//! `PointersState`, and optional host `ffmpeg` pipe.
//!
//! Zero GPL/LGPL libraries: video decoding uses the host `ffmpeg` binary over stdio
//! with FFmpeg 6/7/8-safe low-delay probing flags.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::adb::{AdbClient, find_in_path};
use crate::error::{ProtocolError, ProtocolResult};
use crate::media_codecs::{
    CameraStreamOptions, DecoderBackendSelection, HardwareDecoderPreference, VideoCodec,
    build_scrcpy_camera_args, ffmpeg_rawvideo_output_args, inspect_av1_obu, inspect_h265_annexb,
    select_decoder_backend_with_preference,
};
use crate::mpa_pipe::{
    EncodedVideoUnit, MPA_CHANNEL_VIDEO, MpaChannel, MpaCodec, MpaPipeHub, MpaPipeMetrics,
    MpaSubscriber, extract_codec_config,
};
use crate::process::{
    DEFAULT_PIPE_TAIL_BYTES, PipeTail, background_command, format_pipe_tails, spawn_pipe_drain,
};
use crate::stream::BoxedAdbStream;
use crate::video_decode::{
    RawRgbStreamFramer, RgbVideoFrame, VideoDecodeWorker, inspect_annex_b, rgb24_to_png,
};

pub const SCRCPY_SERVER_VERSION: &str = "3.3.4";
pub const SCRCPY_SERVER_ENV: &str = "AGENT_ANDROID_SCRCPY_SERVER";
pub const SCRCPY_REMOTE_SERVER_JAR: &str = "/data/local/tmp/agent-android-scrcpy-server.jar";
pub const SCRCPY_MAX_POINTERS: usize = 10;

// Scrcpy 4-byte codec metadata identifiers (big-endian u32)
pub const SCRCPY_CODEC_ID_H264: u32 = 0x6832_3634;
pub const SCRCPY_CODEC_ID_H265: u32 = 0x6832_3635;
pub const SCRCPY_CODEC_ID_AV1: u32 = 0x0061_7631;
/// Codec-id sentinel sent by the server when the video stream is disabled.
pub const SCRCPY_CODEC_ID_DISABLED: u32 = 0;
/// Codec-id sentinel sent by the server when the encoder failed to start.
pub const SCRCPY_CODEC_ID_ERROR: u32 = 1;

/// Maximum UTF-8 payload accepted by the server in a `SET_CLIPBOARD` message
/// (256 KiB control message cap minus the 14-byte header).
pub const SCRCPY_CLIPBOARD_TEXT_MAX: usize = 262_130;

/// Process name given to the on-device `app_process` (`--nice-name`) so it is easy to
/// identify (and never confused with an unrelated `scrcpy` session) in `ps` output.
pub const SCRCPY_NICE_NAME: &str = "agent-android-scrcpy";

/// Default H.264 Baseline profile + Level 4.0 codec options (`profile=1` -> `AVCProfileBaseline`,
/// `level=2048` -> `AVCLevel4`, supporting up to 2048x1080@30fps) so the pure-Rust
/// `rusty_h264-decoder` receives decodable Baseline streams without triggering Android `ACodec`'s
/// implicit `Level1` fallback crash on Exynos/MediaCodec encoders when `profile` is set without `level`.
pub const SCRCPY_BASELINE_CODEC_OPTIONS: &str = "profile:int=1,level:int=2048";

/// Suggested low-latency `video_codec_options` (Baseline profile + Level 4.0, all-intra GOP, no
/// repeat, no B-frames). Opt in via [`ScrcpyStreamOptions::with_low_latency_codec_options`].
pub const SCRCPY_LOW_LATENCY_CODEC_OPTIONS: &str =
    "profile:int=1,level:int=2048,i-frame-interval=0,repeat-previous-frame-after=0,max-bframes=0";

/// Full-scale scroll delta: `INJECT_SCROLL_EVENT` values are divided by this before
/// being mapped onto the signed 16-bit fixed-point range.
pub const SCRCPY_SCROLL_FULL_SCALE: f32 = 16.0;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_SCRCPY_PACKET_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on device -> host `CLIPBOARD` payload bytes (prevents OOM on malformed frames).
const MAX_DEVICE_CLIPBOARD_BYTES: usize = 1024 * 1024;
const SCRCPY_CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

// Control message types (scrcpy v4/v5 protocol)
pub const TYPE_INJECT_KEYCODE: u8 = 0;
pub const TYPE_INJECT_TEXT: u8 = 1;
pub const TYPE_INJECT_TOUCH_EVENT: u8 = 2;
pub const TYPE_INJECT_SCROLL_EVENT: u8 = 3;
pub const TYPE_BACK_OR_SCREEN_ON: u8 = 4;
pub const TYPE_EXPAND_NOTIFICATION_PANEL: u8 = 5;
pub const TYPE_EXPAND_SETTINGS_PANEL: u8 = 6;
pub const TYPE_COLLAPSE_PANELS: u8 = 7;
pub const TYPE_GET_CLIPBOARD: u8 = 8;
pub const TYPE_SET_CLIPBOARD: u8 = 9;
pub const TYPE_SET_DISPLAY_POWER: u8 = 10;
pub const TYPE_ROTATE_DEVICE: u8 = 11;
pub const TYPE_UHID_CREATE: u8 = 12;
pub const TYPE_UHID_INPUT: u8 = 13;
pub const TYPE_UHID_DESTROY: u8 = 14;
pub const TYPE_RESET_VIDEO: u8 = 17;
pub const TYPE_RESIZE_DISPLAY: u8 = 21;

// Device -> host message types
pub const DEVICE_MSG_CLIPBOARD: u8 = 0;
pub const DEVICE_MSG_ACK_CLIPBOARD: u8 = 1;
pub const DEVICE_MSG_UHID_OUTPUT: u8 = 2;

// Android MotionEvent action constants
pub const ACTION_DOWN: u8 = 0;
pub const ACTION_UP: u8 = 1;
pub const ACTION_MOVE: u8 = 2;
pub const ACTION_POINTER_DOWN_BASE: u32 = 5;
pub const ACTION_POINTER_UP_BASE: u32 = 6;

/// Decoded scrcpy v4/v5 12-byte big-endian frame/session metadata header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrcpyFrameHeader {
    /// Session metadata packet (`bit 63 == 1`): new stream dimensions & resize origin.
    Session {
        is_client_resize: bool,
        width: u32,
        height: u32,
    },
    /// Media / codec-config packet (`bit 63 == 0`).
    Media {
        is_config: bool,
        is_keyframe: bool,
        pts_us: u64,
        size: u32,
    },
}

/// Parse a 12-byte big-endian scrcpy v4/v5 packet header.
///
/// Crucially, `is_client_resize` is bit 0 of the 32-bit BE word `bytes[0..4]` (i.e. `header[3] & 1`),
/// matching `Genymobile/scrcpy` `Streamer.java` & `demuxer.c`.
pub fn parse_scrcpy_frame_header(header: &[u8; 12]) -> ScrcpyFrameHeader {
    let is_session = (header[0] & 0x80) != 0;
    if is_session {
        let flags_word = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let width = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let height = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        ScrcpyFrameHeader::Session {
            is_client_resize: (flags_word & 1) != 0,
            width,
            height,
        }
    } else {
        let pts_and_flags = u64::from_be_bytes([
            header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
        ]);
        let is_config = (pts_and_flags & (1u64 << 62)) != 0;
        let is_keyframe = (pts_and_flags & (1u64 << 61)) != 0;
        let pts_us = pts_and_flags & ((1u64 << 61) - 1);
        let size = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        ScrcpyFrameHeader::Media {
            is_config,
            is_keyframe,
            pts_us,
            size,
        }
    }
}

/// Parse a 12-byte big-endian scrcpy v2/v3 packet header (used by official `scrcpy-server` v3.3.4):
/// `bit 63 = CONFIG`, `bit 62 = KEY_FRAME`, lower 62 bits = PTS, and `size` payload bytes ALWAYS follow.
pub fn parse_scrcpy_v3_frame_header(header: &[u8; 12]) -> ScrcpyFrameHeader {
    let pts_and_flags = u64::from_be_bytes([
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
    ]);
    let is_config = (pts_and_flags & (1u64 << 63)) != 0;
    let is_keyframe = (pts_and_flags & (1u64 << 62)) != 0;
    let pts_us = pts_and_flags & ((1u64 << 62) - 1);
    let size = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    ScrcpyFrameHeader::Media {
        is_config,
        is_keyframe,
        pts_us,
        size,
    }
}

/// Parse a 12-byte big-endian scrcpy frame header according to the negotiated framing mode
/// (`v5_framing = true` for v4/v5 session-header streams, `false` for v2/v3 76-byte streams).
pub fn parse_scrcpy_frame_header_versioned(
    header: &[u8; 12],
    v5_framing: bool,
) -> ScrcpyFrameHeader {
    if v5_framing {
        parse_scrcpy_frame_header(header)
    } else {
        parse_scrcpy_v3_frame_header(header)
    }
}

/// Decoded scrcpy device -> client control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrcpyDeviceMessage {
    Clipboard(String),
    AckClipboard(u64),
    UhidOutput { id: u16, data: Vec<u8> },
}

/// Parse one device -> client message from a byte slice, returning `(message, bytes_consumed)`.
pub fn parse_device_message(buf: &[u8]) -> ProtocolResult<(ScrcpyDeviceMessage, usize)> {
    if buf.is_empty() {
        return Err(ProtocolError::coded(
            "SCRCPY_TRUNCATED",
            "Empty scrcpy device message buffer.",
        ));
    }
    match buf[0] {
        DEVICE_MSG_CLIPBOARD => {
            if buf.len() < 5 {
                return Err(ProtocolError::coded(
                    "SCRCPY_TRUNCATED",
                    "Truncated CLIPBOARD header.",
                ));
            }
            let raw_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
            let Ok(len) = usize::try_from(raw_len) else {
                return Err(ProtocolError::coded(
                    "SCRCPY_INVALID_MESSAGE",
                    format!("CLIPBOARD payload length {raw_len} overflows usize."),
                ));
            };
            if len > MAX_DEVICE_CLIPBOARD_BYTES {
                return Err(ProtocolError::coded(
                    "SCRCPY_INVALID_MESSAGE",
                    format!(
                        "CLIPBOARD payload length {len} exceeds cap ({MAX_DEVICE_CLIPBOARD_BYTES})."
                    ),
                ));
            }
            let Some(end) = 5usize.checked_add(len) else {
                return Err(ProtocolError::coded(
                    "SCRCPY_INVALID_MESSAGE",
                    "CLIPBOARD frame length overflow.",
                ));
            };
            if buf.len() < end {
                return Err(ProtocolError::coded(
                    "SCRCPY_TRUNCATED",
                    "Truncated CLIPBOARD body.",
                ));
            }
            let text = String::from_utf8_lossy(&buf[5..end]).to_string();
            Ok((ScrcpyDeviceMessage::Clipboard(text), end))
        }
        DEVICE_MSG_ACK_CLIPBOARD => {
            if buf.len() < 9 {
                return Err(ProtocolError::coded(
                    "SCRCPY_TRUNCATED",
                    "Truncated ACK_CLIPBOARD message.",
                ));
            }
            let seq = u64::from_be_bytes([
                buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8],
            ]);
            Ok((ScrcpyDeviceMessage::AckClipboard(seq), 9))
        }
        DEVICE_MSG_UHID_OUTPUT => {
            if buf.len() < 5 {
                return Err(ProtocolError::coded(
                    "SCRCPY_TRUNCATED",
                    "Truncated UHID_OUTPUT header.",
                ));
            }
            let id = u16::from_be_bytes([buf[1], buf[2]]);
            let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let Some(end) = 5usize.checked_add(len) else {
                return Err(ProtocolError::coded(
                    "SCRCPY_INVALID_MESSAGE",
                    "UHID_OUTPUT frame length overflow.",
                ));
            };
            if buf.len() < end {
                return Err(ProtocolError::coded(
                    "SCRCPY_TRUNCATED",
                    "Truncated UHID_OUTPUT body.",
                ));
            }
            Ok((
                ScrcpyDeviceMessage::UhidOutput {
                    id,
                    data: buf[5..end].to_vec(),
                },
                end,
            ))
        }
        other => Err(ProtocolError::coded(
            "SCRCPY_UNKNOWN_MSG",
            format!("Unknown scrcpy device message type {other}."),
        )),
    }
}

/// Multi-touch pointer state tracker (up to 10 concurrent pointers, matching scrcpy `PointersState`).
#[derive(Debug, Default, Clone)]
pub struct PointersState {
    active: Vec<i64>,
}

impl PointersState {
    pub fn count(&self) -> usize {
        self.active.len()
    }

    /// Register a pointer down and return the encoded Android `MotionEvent` action
    /// (`ACTION_DOWN` for first pointer, `ACTION_POINTER_DOWN | (idx << 8)` for subsequent pointers).
    pub fn pointer_down(&mut self, pointer_id: i64) -> ProtocolResult<u32> {
        if let Some(idx) = self.active.iter().position(|&id| id == pointer_id) {
            return Ok(if self.active.len() == 1 {
                u32::from(ACTION_DOWN)
            } else {
                ACTION_POINTER_DOWN_BASE | ((idx as u32) << 8)
            });
        }
        if self.active.len() >= SCRCPY_MAX_POINTERS {
            return Err(ProtocolError::coded(
                "TOO_MANY_POINTERS",
                format!("Exceeded max {SCRCPY_MAX_POINTERS} concurrent touch pointers."),
            ));
        }
        self.active.push(pointer_id);
        let idx = self.active.len() - 1;
        if self.active.len() == 1 {
            Ok(u32::from(ACTION_DOWN))
        } else {
            Ok(ACTION_POINTER_DOWN_BASE | ((idx as u32) << 8))
        }
    }

    /// Lift a pointer and return the encoded Android `MotionEvent` action
    /// (`ACTION_UP` for last pointer, `ACTION_POINTER_UP | (idx << 8)` while others remain down).
    pub fn pointer_up(&mut self, pointer_id: i64) -> Option<u32> {
        let idx = self.active.iter().position(|&id| id == pointer_id)?;
        let action = if self.active.len() == 1 {
            u32::from(ACTION_UP)
        } else {
            ACTION_POINTER_UP_BASE | ((idx as u32) << 8)
        };
        self.active.remove(idx);
        Some(action)
    }

    pub fn clear(&mut self) {
        self.active.clear();
    }
}

/// Locate an optional `scrcpy-server` jar on the host.
pub fn find_scrcpy_server_jar() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(SCRCPY_SERVER_ENV) {
        let p = PathBuf::from(raw.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    for candidate in [
        "/usr/share/scrcpy/scrcpy-server",
        "/usr/local/share/scrcpy/scrcpy-server",
        "/opt/homebrew/share/scrcpy/scrcpy-server",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Locate an optional host `ffmpeg` binary on `PATH`.
pub fn find_ffmpeg_bin() -> Option<PathBuf> {
    find_in_path(if cfg!(windows) {
        "ffmpeg.exe"
    } else {
        "ffmpeg"
    })
}

/// Encode a scrcpy `INJECT_KEYCODE` wire packet (14 bytes).
pub fn encode_inject_keycode(action: u8, keycode: i32, repeat: i32, metastate: i32) -> [u8; 14] {
    let mut buf = [0u8; 14];
    buf[0] = TYPE_INJECT_KEYCODE;
    buf[1] = action;
    buf[2..6].copy_from_slice(&keycode.to_be_bytes());
    buf[6..10].copy_from_slice(&repeat.to_be_bytes());
    buf[10..14].copy_from_slice(&metastate.to_be_bytes());
    buf
}

/// Encode a scrcpy `INJECT_TOUCH_EVENT` wire packet (32 bytes, supports multi-touch pointer IDs).
#[allow(clippy::too_many_arguments)]
pub fn encode_inject_touch(
    action: u8,
    pointer_id: i64,
    x: i32,
    y: i32,
    screen_width: u16,
    screen_height: u16,
    pressure: f32,
    action_button: i32,
    buttons: i32,
) -> [u8; 32] {
    let pressure_u16 = (pressure.clamp(0.0, 1.0) * 65535.0).round() as u16;
    let mut buf = [0u8; 32];
    buf[0] = TYPE_INJECT_TOUCH_EVENT;
    buf[1] = action;
    buf[2..10].copy_from_slice(&pointer_id.to_be_bytes());
    buf[10..14].copy_from_slice(&x.to_be_bytes());
    buf[14..18].copy_from_slice(&y.to_be_bytes());
    buf[18..20].copy_from_slice(&screen_width.to_be_bytes());
    buf[20..22].copy_from_slice(&screen_height.to_be_bytes());
    buf[22..24].copy_from_slice(&pressure_u16.to_be_bytes());
    buf[24..28].copy_from_slice(&action_button.to_be_bytes());
    buf[28..32].copy_from_slice(&buttons.to_be_bytes());
    buf
}

/// Map a scroll delta (in units where [`SCRCPY_SCROLL_FULL_SCALE`] = 16 is one full-scale
/// step) onto the signed 16-bit fixed-point value carried by `INJECT_SCROLL_EVENT`.
///
/// `((v / 16).clamp(-1, 1) * 32768).clamp(-32768, 32767)`; non-finite input maps to `0`.
pub fn scrcpy_scroll_to_i16(value: f32) -> i16 {
    if value.is_nan() {
        return 0;
    }
    ((value / SCRCPY_SCROLL_FULL_SCALE).clamp(-1.0, 1.0) * 32768.0).clamp(-32768.0, 32767.0) as i16
}

/// Encode a scrcpy `INJECT_SCROLL_EVENT` wire packet (21 bytes).
///
/// `hscroll` / `vscroll` are normalized through [`scrcpy_scroll_to_i16`] (divided by 16).
pub fn encode_inject_scroll(
    x: i32,
    y: i32,
    screen_width: u16,
    screen_height: u16,
    hscroll: f32,
    vscroll: f32,
    buttons: i32,
) -> [u8; 21] {
    let h16 = scrcpy_scroll_to_i16(hscroll);
    let v16 = scrcpy_scroll_to_i16(vscroll);
    let mut buf = [0u8; 21];
    buf[0] = TYPE_INJECT_SCROLL_EVENT;
    buf[1..5].copy_from_slice(&x.to_be_bytes());
    buf[5..9].copy_from_slice(&y.to_be_bytes());
    buf[9..11].copy_from_slice(&screen_width.to_be_bytes());
    buf[11..13].copy_from_slice(&screen_height.to_be_bytes());
    buf[13..15].copy_from_slice(&h16.to_be_bytes());
    buf[15..17].copy_from_slice(&v16.to_be_bytes());
    buf[17..21].copy_from_slice(&buttons.to_be_bytes());
    buf
}

/// Truncate `text` to at most `max_bytes` bytes without splitting a UTF-8 character.
pub fn truncate_utf8_to_boundary(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Encode a scrcpy `SET_CLIPBOARD` packet (`sequence`, `paste`, UTF-8 text).
///
/// The text is truncated to [`SCRCPY_CLIPBOARD_TEXT_MAX`] bytes on a UTF-8 character
/// boundary so the server never rejects (or disconnects on) an oversized message.
pub fn encode_set_clipboard(sequence: u64, paste: bool, text: &str) -> Vec<u8> {
    let raw = truncate_utf8_to_boundary(text, SCRCPY_CLIPBOARD_TEXT_MAX).as_bytes();
    let mut buf = Vec::with_capacity(14 + raw.len());
    buf.push(TYPE_SET_CLIPBOARD);
    buf.extend_from_slice(&sequence.to_be_bytes());
    buf.push(u8::from(paste));
    buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    buf.extend_from_slice(raw);
    buf
}

/// Encode a scrcpy `GET_CLIPBOARD` packet (2 bytes; copy_key: 0=none, 1=copy, 2=cut).
pub fn encode_get_clipboard(copy_key: u8) -> [u8; 2] {
    [TYPE_GET_CLIPBOARD, copy_key]
}

/// Encode a scrcpy `SET_DISPLAY_POWER` packet (2 bytes).
pub fn encode_set_display_power(on: bool) -> [u8; 2] {
    [TYPE_SET_DISPLAY_POWER, u8::from(on)]
}

/// Encode a scrcpy `RESET_VIDEO` packet (1 byte): asks the server to restart the encoder,
/// which forces a fresh codec-config + keyframe (useful as a post-action frame barrier).
pub fn encode_reset_video() -> [u8; 1] {
    [TYPE_RESET_VIDEO]
}

/// Encode a scrcpy v5 `RESIZE_DISPLAY` packet (5 bytes).
pub fn encode_resize_display(width: u16, height: u16) -> [u8; 5] {
    let mut buf = [0u8; 5];
    buf[0] = TYPE_RESIZE_DISPLAY;
    buf[1..3].copy_from_slice(&width.to_be_bytes());
    buf[3..5].copy_from_slice(&height.to_be_bytes());
    buf
}

/// Generate a complete 2-finger pinch scrcpy packet stream from `(f1x, f1y, f2x, f2y, t)` waypoints.
pub fn encode_pinch_packets(
    waypoints: &[(i32, i32, i32, i32, f64)],
    screen_width: u16,
    screen_height: u16,
) -> Vec<[u8; 32]> {
    if waypoints.is_empty() {
        return Vec::new();
    }
    let mut packets = Vec::with_capacity(waypoints.len() * 2 + 2);
    let first = waypoints[0];
    packets.push(encode_inject_touch(
        ACTION_DOWN,
        1,
        first.0,
        first.1,
        screen_width,
        screen_height,
        1.0,
        0,
        0,
    ));
    packets.push(encode_inject_touch(
        ACTION_DOWN,
        2,
        first.2,
        first.3,
        screen_width,
        screen_height,
        1.0,
        0,
        0,
    ));
    for &(f1x, f1y, f2x, f2y, _) in waypoints.iter().skip(1) {
        packets.push(encode_inject_touch(
            ACTION_MOVE,
            1,
            f1x,
            f1y,
            screen_width,
            screen_height,
            1.0,
            0,
            0,
        ));
        packets.push(encode_inject_touch(
            ACTION_MOVE,
            2,
            f2x,
            f2y,
            screen_width,
            screen_height,
            1.0,
            0,
            0,
        ));
    }
    let Some(&last) = waypoints.last() else {
        return packets;
    };
    packets.push(encode_inject_touch(
        ACTION_UP,
        2,
        last.2,
        last.3,
        screen_width,
        screen_height,
        0.0,
        0,
        0,
    ));
    packets.push(encode_inject_touch(
        ACTION_UP,
        1,
        last.0,
        last.1,
        screen_width,
        screen_height,
        0.0,
        0,
        0,
    ));
    packets
}

/// Recommended host `ffmpeg` args for low-delay Annex-B H.264/HEVC decoding (FFmpeg 6/7/8 safe).
pub fn ffmpeg_low_delay_decode_args(codec: &str) -> Vec<String> {
    let fmt = match codec.to_ascii_lowercase().as_str() {
        "h265" | "hevc" => "hevc",
        "av1" => "av1",
        _ => "h264",
    };
    vec![
        "-loglevel".into(),
        "error".into(),
        "-probesize".into(),
        "32768".into(),
        "-analyzeduration".into(),
        "0".into(),
        "-flags".into(),
        "low_delay".into(),
        "-f".into(),
        fmt.into(),
        "-i".into(),
        "pipe:0".into(),
        "-fps_mode".into(),
        "passthrough".into(),
        "-f".into(),
        "image2pipe".into(),
        "-vcodec".into(),
        "png".into(),
        "pipe:1".into(),
    ]
}

/// Convert a scrcpy 4-byte big-endian codec ID into a canonical codec name (`h264`, `h265`, `av1`).
pub fn codec_name_from_id(codec_id: u32) -> String {
    match codec_id {
        SCRCPY_CODEC_ID_H264 | 0x4832_3634 => "h264".to_string(),
        SCRCPY_CODEC_ID_H265 | 0x4832_3635 => "h265".to_string(),
        SCRCPY_CODEC_ID_AV1 | 0x6176_3031 | 0x4156_3031 | 0x0041_5631 | 0x6176_3100 => {
            "av1".to_string()
        }
        other => {
            let bytes = other.to_be_bytes();
            let printable: String = bytes
                .iter()
                .filter(|&&b| b != 0 && b.is_ascii_alphanumeric())
                .map(|&b| (b as char).to_ascii_lowercase())
                .collect();
            if printable.is_empty() {
                format!("0x{other:08x}")
            } else {
                printable
            }
        }
    }
}

/// Launch options for [`ScrcpyStreamClient::start`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScrcpyStreamOptions {
    pub server_version: String,
    pub max_size: u32,
    pub video_bit_rate: u32,
    pub max_fps: u32,
    pub video_codec: String,
    #[serde(default)]
    pub codec: VideoCodec,
    #[serde(default)]
    pub decoder_preference: HardwareDecoderPreference,
    #[serde(default)]
    pub camera: Option<CameraStreamOptions>,
    pub display_id: Option<u32>,
    pub scid: Option<u32>,
    pub connect_timeout: Duration,
    /// Turn the device screen on at server start (`power_on=`). Default `false` so a
    /// read-only observation session never wakes the phone.
    pub power_on: bool,
    /// Open the control socket (`control=`). When `false`, only the video socket is opened
    /// and every control method fails with `SCRCPY_CONTROL_DISABLED`.
    pub control: bool,
    /// Let the server mirror the device clipboard automatically (`clipboard_autosync=`).
    /// Default `false` so clipboard contents never leave the device implicitly.
    pub clipboard_autosync: bool,
    /// Optional MediaCodec `video_codec_options=` (e.g. [`SCRCPY_LOW_LATENCY_CODEC_OPTIONS`]).
    pub video_codec_options: Option<String>,
    /// Zero-PNG host decode: ask `ffmpeg` for `-f rawvideo -pix_fmt rgb24` frames (no per-frame
    /// PNG encode/decode). PNG is then encoded lazily only for consumers that request it, and the
    /// classic `image2pipe` PNG path remains the automatic fallback. Default `false`.
    pub zero_png: bool,
}

impl Default for ScrcpyStreamOptions {
    fn default() -> Self {
        Self {
            server_version: SCRCPY_SERVER_VERSION.to_string(),
            max_size: 1280,
            video_bit_rate: 8_000_000,
            max_fps: 30,
            video_codec: "h264".to_string(),
            codec: VideoCodec::H264,
            decoder_preference: HardwareDecoderPreference::Auto,
            camera: None,
            display_id: None,
            scid: None,
            connect_timeout: Duration::from_secs(8),
            power_on: false,
            control: true,
            clipboard_autosync: false,
            video_codec_options: Some(SCRCPY_BASELINE_CODEC_OPTIONS.to_string()),
            zero_png: false,
        }
    }
}

impl ScrcpyStreamOptions {
    /// Return a copy with [`SCRCPY_LOW_LATENCY_CODEC_OPTIONS`] set as `video_codec_options`.
    pub fn with_low_latency_codec_options(mut self) -> Self {
        self.video_codec_options = Some(SCRCPY_LOW_LATENCY_CODEC_OPTIONS.to_string());
        self
    }

    /// Resolve the effective [`VideoCodec`], honoring `codec` when non-default or parsing
    /// legacy `video_codec` string otherwise.
    pub fn effective_codec(&self) -> VideoCodec {
        if self.codec != VideoCodec::H264 {
            self.codec
        } else {
            VideoCodec::parse_name(&self.video_codec).unwrap_or(self.codec)
        }
    }
}

/// Validate a `video_codec_options` value for safe inclusion in the remote shell command
/// line (only `[A-Za-z0-9._:=,-]`); returns `None` for empty or unsafe values.
pub fn sanitize_scrcpy_codec_options(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'=' | b',' | b'-')
        })
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validate `opts.server_version` for safe inclusion in the remote shell command line
/// (only `[A-Za-z0-9._-]+`); falls back to [`SCRCPY_SERVER_VERSION`] on empty or unsafe values.
pub fn sanitize_scrcpy_server_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return SCRCPY_SERVER_VERSION.to_string();
    }
    trimmed.to_string()
}

/// Negotiated scrcpy video socket handshake metadata (64B device name + 12B codec metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrcpyHandshakeMeta {
    pub device_name: String,
    pub codec_id: u32,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    /// `true` when the server sent a v4/v5 12-byte session header (`bit 31 == 1` in flags),
    /// `false` for legacy v2/v3 76-byte handshakes (like official `scrcpy-server` v3.3.4).
    #[serde(default)]
    pub v5_framing: bool,
}

/// Latest decoded PNG frame produced by the live scrcpy -> ffmpeg decode pipeline.
#[derive(Debug, Clone)]
pub struct ScrcpyFrame {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub frame_seq: u64,
    pub pts_us: u64,
    pub captured_at_ms: u64,
}

/// Live packet, resize, and decode counters for a running [`ScrcpyStreamClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrcpyStreamStats {
    pub device_name: String,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub packets_received: u64,
    pub keyframes_received: u64,
    pub config_packets_received: u64,
    pub session_resizes: u64,
    pub frames_decoded: u64,
    #[serde(default)]
    pub decode_errors: u64,
    #[serde(default)]
    pub frames_dropped: u64,
    #[serde(default)]
    pub decoder_resets: u64,
    #[serde(default)]
    pub needs_keyframe: bool,
    pub bytes_received: u64,
    pub last_pts_us: u64,
    pub ffmpeg_active: bool,
    #[serde(default)]
    pub builtin_decoder_active: bool,
    #[serde(default)]
    pub vps_packets_received: u64,
    #[serde(default)]
    pub sps_packets_received: u64,
    #[serde(default)]
    pub pps_packets_received: u64,
    #[serde(default)]
    pub sequence_headers_received: u64,
    #[serde(default)]
    pub hwaccel: Option<String>,
}

/// Reject the scrcpy codec-id sentinels ([`SCRCPY_CODEC_ID_DISABLED`] /
/// [`SCRCPY_CODEC_ID_ERROR`]) with `SCRCPY_BAD_HANDSHAKE`.
pub fn validate_scrcpy_codec_id(codec_id: u32) -> ProtocolResult<u32> {
    match codec_id {
        SCRCPY_CODEC_ID_DISABLED => Err(ProtocolError::coded(
            "SCRCPY_BAD_HANDSHAKE",
            "scrcpy-server reported the video stream as disabled (codec id 0).",
        )),
        SCRCPY_CODEC_ID_ERROR => Err(ProtocolError::coded(
            "SCRCPY_BAD_HANDSHAKE",
            "scrcpy-server reported a video encoder error (codec id 1).",
        )),
        other => Ok(other),
    }
}

fn validate_scrcpy_dimensions(width: u32, height: u32) -> ProtocolResult<()> {
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err(ProtocolError::coded(
            "SCRCPY_BAD_HANDSHAKE",
            format!("Invalid scrcpy video dimensions in handshake: {width}x{height}."),
        ));
    }
    Ok(())
}

fn decode_scrcpy_device_name(raw: &[u8]) -> String {
    let name_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..name_end]).trim().to_string()
}

fn be_u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

const SCRCPY_NAME_LEN: usize = 64;
const SCRCPY_HANDSHAKE_CODEC_END: usize = SCRCPY_NAME_LEN + 4;
const SCRCPY_HANDSHAKE_LEGACY_LEN: usize = SCRCPY_HANDSHAKE_CODEC_END + 8;
const SCRCPY_HANDSHAKE_V5_LEN: usize = SCRCPY_HANDSHAKE_CODEC_END + 12;

/// Incrementally parse a scrcpy video handshake body (everything after the optional dummy
/// byte): `64B NUL-padded device name + 4B codec id`, followed by either
///
/// * a v5 12-byte session header (`flags u32` with bit 31 set, `width u32`, `height u32`), or
/// * a legacy v2/v3 8-byte `width u32, height u32` pair.
///
/// Returns `Ok(None)` while more bytes are needed and `Ok(Some((meta, consumed)))` once the
/// handshake is complete. Codec sentinels `0`/`1` fail as soon as the codec id is available.
pub fn parse_scrcpy_handshake_stream(
    buf: &[u8],
) -> ProtocolResult<Option<(ScrcpyHandshakeMeta, usize)>> {
    if buf.len() < SCRCPY_HANDSHAKE_CODEC_END {
        return Ok(None);
    }
    let codec_id = validate_scrcpy_codec_id(be_u32_at(buf, SCRCPY_NAME_LEN))?;
    if buf.len() < SCRCPY_HANDSHAKE_LEGACY_LEN {
        return Ok(None);
    }
    let at = SCRCPY_HANDSHAKE_CODEC_END;
    let (width, height, consumed, v5_framing) = if buf[at] & 0x80 != 0 {
        if buf.len() < SCRCPY_HANDSHAKE_V5_LEN {
            return Ok(None);
        }
        (
            be_u32_at(buf, at + 4),
            be_u32_at(buf, at + 8),
            SCRCPY_HANDSHAKE_V5_LEN,
            true,
        )
    } else {
        (
            be_u32_at(buf, at),
            be_u32_at(buf, at + 4),
            SCRCPY_HANDSHAKE_LEGACY_LEN,
            false,
        )
    };
    validate_scrcpy_dimensions(width, height)?;
    Ok(Some((
        ScrcpyHandshakeMeta {
            device_name: decode_scrcpy_device_name(&buf[..SCRCPY_NAME_LEN]),
            codec_id,
            codec: codec_name_from_id(codec_id),
            width,
            height,
            v5_framing,
        },
        consumed,
    )))
}

/// Read and parse a scrcpy video handshake body (after the dummy byte) from `reader`,
/// accepting both the v5 session-header layout and the legacy 8-byte size layout.
pub async fn read_scrcpy_handshake<R>(
    reader: &mut R,
    timeout: Duration,
) -> ProtocolResult<ScrcpyHandshakeMeta>
where
    R: AsyncRead + Unpin,
{
    let fut = async {
        let mut buf: Vec<u8> = Vec::with_capacity(SCRCPY_HANDSHAKE_V5_LEN);
        for target in [
            SCRCPY_HANDSHAKE_CODEC_END,
            SCRCPY_HANDSHAKE_LEGACY_LEN,
            SCRCPY_HANDSHAKE_V5_LEN,
        ] {
            let start = buf.len();
            buf.resize(target, 0);
            reader.read_exact(&mut buf[start..]).await?;
            if let Some((meta, _)) = parse_scrcpy_handshake_stream(&buf)? {
                return Ok(meta);
            }
        }
        Err(ProtocolError::coded(
            "SCRCPY_BAD_HANDSHAKE",
            "Incomplete scrcpy video handshake.",
        ))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        ProtocolError::coded(
            "SCRCPY_HANDSHAKE_TIMEOUT",
            "Timed out reading scrcpy device/codec/session metadata.",
        )
    })?
}

/// Parse the 76-byte scrcpy video handshake body (64B NUL-padded device name + 12B codec meta).
pub fn parse_scrcpy_handshake_body(body: &[u8; 76]) -> ProtocolResult<ScrcpyHandshakeMeta> {
    let device_name = decode_scrcpy_device_name(&body[..SCRCPY_NAME_LEN]);
    let codec_id = validate_scrcpy_codec_id(be_u32_at(body, 64))?;
    let width = be_u32_at(body, 68);
    let height = be_u32_at(body, 72);
    validate_scrcpy_dimensions(width, height)?;
    Ok(ScrcpyHandshakeMeta {
        device_name,
        codec_id,
        codec: codec_name_from_id(codec_id),
        width,
        height,
        v5_framing: false,
    })
}

/// Parse a full 77-byte scrcpy video handshake (`1B dummy + 64B device name + 12B codec meta`).
pub fn parse_scrcpy_video_handshake(buf: &[u8; 77]) -> ProtocolResult<ScrcpyHandshakeMeta> {
    let mut body = [0u8; 76];
    body.copy_from_slice(&buf[1..77]);
    parse_scrcpy_handshake_body(&body)
}

/// Build the remote `app_process` shell command line for `com.genymobile.scrcpy.Server`.
pub fn build_scrcpy_server_shell_cmd(scid: u32, opts: &ScrcpyStreamOptions) -> String {
    let mut parts = vec![
        format!("CLASSPATH={SCRCPY_REMOTE_SERVER_JAR}"),
        "app_process".to_string(),
        // AOSP `app_main` treats `-...` args before the parent dir as VM options, so
        // `--nice-name=` must follow `/`.
        "/".to_string(),
        format!("--nice-name={SCRCPY_NICE_NAME}"),
        "com.genymobile.scrcpy.Server".to_string(),
        sanitize_scrcpy_server_version(&opts.server_version),
        format!("scid={scid:08x}"),
        "tunnel_forward=true".to_string(),
        "audio=false".to_string(),
        format!("control={}", opts.control),
        "video=true".to_string(),
        "raw_stream=false".to_string(),
        "send_device_meta=true".to_string(),
        "send_codec_meta=true".to_string(),
        "send_frame_meta=true".to_string(),
        "send_dummy_byte=true".to_string(),
        format!("power_on={}", opts.power_on),
        format!("clipboard_autosync={}", opts.clipboard_autosync),
        format!("video_codec={}", opts.effective_codec().as_scrcpy_arg()),
    ];
    if let Some(codec_opts) = opts
        .video_codec_options
        .as_deref()
        .and_then(sanitize_scrcpy_codec_options)
    {
        // Do not apply the default H.264 AVC Baseline profile/level options to non-H.264 codecs.
        let is_default_h264_only = opts.effective_codec() != VideoCodec::H264
            && codec_opts == SCRCPY_BASELINE_CODEC_OPTIONS;
        if !is_default_h264_only {
            parts.push(format!("video_codec_options={codec_opts}"));
        }
    }
    if opts.max_size > 0 {
        parts.push(format!("max_size={}", opts.max_size));
    }
    if opts.video_bit_rate > 0 {
        parts.push(format!("video_bit_rate={}", opts.video_bit_rate));
    }
    if opts.max_fps > 0 {
        parts.push(format!("max_fps={}", opts.max_fps));
    }
    if let Some(display_id) = opts.display_id {
        parts.push(format!("display_id={display_id}"));
    }
    if let Some(ref camera) = opts.camera {
        parts.extend(build_scrcpy_camera_args(camera));
    }
    parts.join(" ")
}

/// Exact byte-boundary PNG stream framer for `ffmpeg -f image2pipe -vcodec png pipe:1`.
#[derive(Debug, Default)]
pub struct PngStreamFramer {
    buf: Vec<u8>,
}

impl PngStreamFramer {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Extract all complete PNG frames currently buffered, returning `(png_bytes, width, height)`.
    pub fn drain_frames(&mut self) -> Vec<(Vec<u8>, u32, u32)> {
        let mut frames = Vec::new();
        loop {
            let Some(start) = self
                .buf
                .windows(PNG_MAGIC.len())
                .position(|w| w == PNG_MAGIC)
            else {
                // Keep up to 7 trailing bytes in case the 8-byte PNG signature spans reads.
                if self.buf.len() >= PNG_MAGIC.len() {
                    let keep = PNG_MAGIC.len() - 1;
                    let drop_n = self.buf.len() - keep;
                    self.buf.drain(..drop_n);
                }
                break;
            };
            if start > 0 {
                self.buf.drain(..start);
            }

            let mut offset = PNG_MAGIC.len();
            let mut width = 0u32;
            let mut height = 0u32;
            let mut complete_end = None;
            let mut corrupted = false;

            while offset + 8 <= self.buf.len() {
                let len = u32::from_be_bytes([
                    self.buf[offset],
                    self.buf[offset + 1],
                    self.buf[offset + 2],
                    self.buf[offset + 3],
                ]) as usize;
                if len > MAX_SCRCPY_PACKET_BYTES {
                    corrupted = true;
                    break;
                }
                let chunk_type = [
                    self.buf[offset + 4],
                    self.buf[offset + 5],
                    self.buf[offset + 6],
                    self.buf[offset + 7],
                ];
                let Some(next_offset) = offset.checked_add(12).and_then(|v| v.checked_add(len))
                else {
                    corrupted = true;
                    break;
                };
                if next_offset > self.buf.len() {
                    break;
                }
                if chunk_type == *b"IHDR" && len >= 8 {
                    width = u32::from_be_bytes([
                        self.buf[offset + 8],
                        self.buf[offset + 9],
                        self.buf[offset + 10],
                        self.buf[offset + 11],
                    ]);
                    height = u32::from_be_bytes([
                        self.buf[offset + 12],
                        self.buf[offset + 13],
                        self.buf[offset + 14],
                        self.buf[offset + 15],
                    ]);
                }
                offset = next_offset;
                if chunk_type == *b"IEND" {
                    complete_end = Some(offset);
                    break;
                }
            }

            if corrupted {
                self.buf.drain(..PNG_MAGIC.len());
                continue;
            }
            let Some(end) = complete_end else {
                break;
            };
            let png = self.buf.drain(..end).collect();
            frames.push((png, width, height));
        }
        frames
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_scid() -> u32 {
    let bytes = *Uuid::new_v4().as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7FFF_FFFF
}

/// Format the device-side `localabstract:` service name for scrcpy session `scid`.
pub fn scrcpy_socket_service(scid: u32) -> String {
    format!("localabstract:scrcpy_{scid:08x}")
}

const SCRCPY_SOCKET_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);
const SCRCPY_DRAIN_SETTLE_TIMEOUT: Duration = Duration::from_millis(300);

/// Owned on-device server state: the `adb shell app_process` child, its bounded stdout /
/// stderr drains, and the optional fallback host forward (`None` = direct TCP-5037 tunnel,
/// or a forward that was already removed after both sockets were accepted).
struct ScrcpyServerCleanup {
    adb: AdbClient,
    serial: String,
    local_port: Option<u16>,
    child: Option<Child>,
    shell_writer: Option<WriteHalf<BoxedAdbStream>>,
    stdout_tail: PipeTail,
    stderr_tail: PipeTail,
    drain_tasks: Vec<JoinHandle<()>>,
}

impl ScrcpyServerCleanup {
    fn tails(&self) -> String {
        format_pipe_tails(Some(&self.stdout_tail), Some(&self.stderr_tail))
    }

    async fn kill_server(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
        }
        if let Some(mut writer) = self.shell_writer.take() {
            let _ = writer.shutdown().await;
        }
    }

    fn try_server_exited(&mut self) -> Option<String> {
        if let Some(ref mut child) = self.child {
            if let Ok(Some(status)) = child.try_wait() {
                return Some(format!("status {status}"));
            }
        } else if self.drain_tasks.iter().all(|h| h.is_finished()) {
            return Some("direct shell stream closed".to_string());
        }
        None
    }

    /// Open one device socket: direct ADB service stream (either `--direct-adb` serverless
    /// or TCP-5037 smart socket) when no forward is active, otherwise loopback forwarded port.
    async fn open_socket(
        &self,
        service: &str,
        timeout: Duration,
    ) -> ProtocolResult<BoxedAdbStream> {
        match self.local_port {
            Some(port) => {
                let stream = tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", port)))
                    .await
                    .map_err(|_| {
                        ProtocolError::coded(
                            "SCRCPY_CONNECT_TIMEOUT",
                            format!("Timed out connecting to forwarded scrcpy port {port}."),
                        )
                    })??;
                let _ = stream.set_nodelay(true);
                Ok(BoxedAdbStream::new(stream))
            }
            None => {
                self.adb
                    .open_service_stream(&self.serial, service, timeout)
                    .await
            }
        }
    }

    async fn remove_forward(&mut self) {
        if let Some(port) = self.local_port.take() {
            let _ = self.adb.remove_forward(&self.serial, port).await;
        }
    }

    async fn settle_drains(&mut self) {
        for mut task in self.drain_tasks.drain(..) {
            if tokio::time::timeout(SCRCPY_DRAIN_SETTLE_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    }

    fn abort_drains(&mut self) {
        for task in self.drain_tasks.drain(..) {
            task.abort();
        }
    }

    /// Tear down a failed startup (kill server, let drains capture the final output, remove
    /// any forward) and attach the bounded stdout/stderr tails to `err`.
    async fn fail(mut self, err: ProtocolError) -> ProtocolError {
        self.kill_server().await;
        self.settle_drains().await;
        self.remove_forward().await;
        let tails = self.tails();
        match err {
            ProtocolError::Coded {
                code,
                message,
                hint,
            } => ProtocolError::Coded {
                code,
                message: format!("{message}{tails}"),
                hint,
            },
            other => ProtocolError::coded("SCRCPY_START_FAILED", format!("{other}{tails}")),
        }
    }
}

impl Drop for ScrcpyServerCleanup {
    fn drop(&mut self) {
        self.abort_drains();
        self.shell_writer = None;
    }
}

fn drain_child_pipe<R>(pipe: Option<R>, tasks: &mut Vec<JoinHandle<()>>) -> PipeTail
where
    R: AsyncRead + Unpin + Send + 'static,
{
    match pipe {
        Some(reader) => {
            let (tail, handle) = spawn_pipe_drain(reader, DEFAULT_PIPE_TAIL_BYTES);
            tasks.push(handle);
            tail
        }
        None => PipeTail::new(DEFAULT_PIPE_TAIL_BYTES),
    }
}

async fn connect_tcp_with_timeout(
    addr: SocketAddr,
    timeout: Duration,
    label: &str,
) -> ProtocolResult<TcpStream> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "SCRCPY_CONNECT_TIMEOUT",
                format!("Timed out connecting to scrcpy {label} socket {addr}."),
            )
        })??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn read_dummy_byte<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> ProtocolResult<()> {
    let mut dummy = [0u8; 1];
    tokio::time::timeout(timeout, stream.read_exact(&mut dummy))
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "SCRCPY_HANDSHAKE_TIMEOUT",
                "Timed out reading the scrcpy dummy byte.",
            )
        })??;
    Ok(())
}

async fn publish_frame(
    slot: &RwLock<Option<ScrcpyFrame>>,
    seq_tx: &watch::Sender<u64>,
    frame: ScrcpyFrame,
) {
    let seq = frame.frame_seq;
    *slot.write().await = Some(frame);
    seq_tx.send_replace(seq);
}

/// Live end-to-end async scrcpy v4/v5 video + control client with optional host `ffmpeg` decode pipe.
pub struct ScrcpyStreamClient {
    meta: ScrcpyHandshakeMeta,
    latest_frame: Arc<RwLock<Option<ScrcpyFrame>>>,
    latest_rgb: Arc<RwLock<Option<RgbVideoFrame>>>,
    mpa_hub: MpaPipeHub,
    mpa_video: Arc<MpaChannel>,
    frame_seq_tx: Arc<watch::Sender<u64>>,
    stats: Arc<RwLock<ScrcpyStreamStats>>,
    control_writer: Option<Arc<Mutex<WriteHalf<BoxedAdbStream>>>>,
    last_clipboard: Arc<RwLock<Option<String>>>,
    last_ack_clipboard: Arc<RwLock<Option<u64>>>,
    clipboard_seq: Arc<AtomicU64>,
    video_task: JoinHandle<()>,
    decode_task: Arc<StdMutex<Option<JoinHandle<()>>>>,
    builtin_worker: Option<Arc<StdMutex<Option<VideoDecodeWorker>>>>,
    control_reader_task: Option<JoinHandle<()>>,
    idr_task: Option<JoinHandle<()>>,
    ffmpeg_child: Arc<StdMutex<Option<Child>>>,
    ffmpeg_stderr_tail: Arc<StdMutex<Option<PipeTail>>>,
    server_cleanup: Option<ScrcpyServerCleanup>,
}

async fn write_control_packet_timed(
    control_writer: &Arc<Mutex<WriteHalf<BoxedAdbStream>>>,
    packet: &[u8],
) -> ProtocolResult<()> {
    tokio::time::timeout(SCRCPY_CONTROL_WRITE_TIMEOUT, async {
        let mut writer = control_writer.lock().await;
        writer.write_all(packet).await?;
        writer.flush().await?;
        Ok::<(), ProtocolError>(())
    })
    .await
    .map_err(|_| {
        ProtocolError::coded(
            "SCRCPY_CONTROL_TIMEOUT",
            "Timed out writing scrcpy control packet.",
        )
    })?
}

async fn encode_builtin_raw_png(
    raw: crate::video_decode::RawVideoFrame,
    cache: Option<crate::video_decode::VideoPngCacheHandle>,
) -> Option<ScrcpyFrame> {
    if let Some(ref handle) = cache
        && let Some(cached) = handle.cached_png(&raw)
    {
        return Some(ScrcpyFrame {
            png: cached.png.as_ref().clone(),
            width: cached.width,
            height: cached.height,
            frame_seq: cached.seq,
            pts_us: cached.pts_us,
            captured_at_ms: cached.captured_at_ms,
        });
    }
    tokio::task::spawn_blocking(move || {
        if let Some(handle) = cache {
            let encoded = handle.encode_png(&raw).ok()?;
            return Some(ScrcpyFrame {
                png: encoded.png.as_ref().clone(),
                width: encoded.width,
                height: encoded.height,
                frame_seq: encoded.seq,
                pts_us: encoded.pts_us,
                captured_at_ms: encoded.captured_at_ms,
            });
        }
        let width = raw.width();
        let height = raw.height();
        let rgb = raw.to_rgb24().ok()?;
        let png = rgb24_to_png(&rgb, width, height).ok()?;
        Some(ScrcpyFrame {
            png,
            width,
            height,
            frame_seq: raw.seq,
            pts_us: raw.pts_us,
            captured_at_ms: raw.captured_at_ms,
        })
    })
    .await
    .ok()
    .flatten()
}

/// Destination for zero-PNG `ffmpeg -f rawvideo -pix_fmt rgb24` frames.
#[derive(Clone)]
struct RawRgbSink {
    slot: Arc<RwLock<Option<RgbVideoFrame>>>,
    width: u32,
    height: u32,
}

struct FfmpegPipeHandle {
    child: Child,
    stdin: tokio::process::ChildStdin,
    stderr_tail: PipeTail,
    decode_task: JoinHandle<()>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_ffmpeg_pipe(
    bin: &std::path::Path,
    args: &[String],
    latest_frame: Arc<RwLock<Option<ScrcpyFrame>>>,
    frame_seq_tx: Arc<watch::Sender<u64>>,
    frame_seq_counter: Arc<AtomicU64>,
    stats: Arc<RwLock<ScrcpyStreamStats>>,
    latest_pts: Arc<AtomicU64>,
    fallback_w: u32,
    fallback_h: u32,
    raw_sink: Option<RawRgbSink>,
) -> Option<FfmpegPipeHandle> {
    let mut child = background_command(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()?;

    let err_pipe = child.stderr.take()?;
    let (stderr_tail, _err_handle) = spawn_pipe_drain(err_pipe, DEFAULT_PIPE_TAIL_BYTES);
    let stdin = child.stdin.take()?;
    let mut out_pipe = child.stdout.take()?;

    if let Some(sink) = raw_sink {
        let mut framer = RawRgbStreamFramer::new(sink.width, sink.height).ok()?;
        let decode_task = tokio::spawn(async move {
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                match out_pipe.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        framer.push(&chunk[..n]);
                        // Latest-wins: only the newest complete frame is published.
                        let frames = framer.drain_frames();
                        let count = frames.len() as u64;
                        let Some(rgb) = frames.into_iter().next_back() else {
                            continue;
                        };
                        let frame_seq =
                            frame_seq_counter.fetch_add(count, Ordering::AcqRel) + count;
                        *sink.slot.write().await = Some(RgbVideoFrame {
                            rgb,
                            width: sink.width,
                            height: sink.height,
                            seq: frame_seq,
                            pts_us: latest_pts.load(Ordering::Relaxed),
                            captured_at_ms: now_epoch_ms(),
                        });
                        frame_seq_tx.send_replace(frame_seq);
                        stats.write().await.frames_decoded = frame_seq;
                    }
                }
            }
            stats.write().await.ffmpeg_active = false;
        });
        return Some(FfmpegPipeHandle {
            child,
            stdin,
            stderr_tail,
            decode_task,
        });
    }

    let decode_task = tokio::spawn(async move {
        let mut framer = PngStreamFramer::default();
        let mut chunk = vec![0u8; 32 * 1024];
        loop {
            match out_pipe.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    framer.push(&chunk[..n]);
                    for (png, w, h) in framer.drain_frames() {
                        let frame_seq = frame_seq_counter.fetch_add(1, Ordering::AcqRel) + 1;
                        let width = if w > 0 { w } else { fallback_w };
                        let height = if h > 0 { h } else { fallback_h };
                        let frame = ScrcpyFrame {
                            png,
                            width,
                            height,
                            frame_seq,
                            pts_us: latest_pts.load(Ordering::Relaxed),
                            captured_at_ms: now_epoch_ms(),
                        };
                        publish_frame(&latest_frame, &frame_seq_tx, frame).await;
                        let mut st = stats.write().await;
                        st.frames_decoded = frame_seq;
                    }
                }
            }
        }
        stats.write().await.ffmpeg_active = false;
    });

    Some(FfmpegPipeHandle {
        child,
        stdin,
        stderr_tail,
        decode_task,
    })
}

impl ScrcpyStreamClient {
    /// Connect to an existing scrcpy video + control TCP socket pair (ideal for forwarded sockets
    /// and offline loopback tests). Auto-detects host `ffmpeg` if present, with graceful fallback.
    pub async fn connect_sockets(
        video_addr: SocketAddr,
        control_addr: SocketAddr,
    ) -> ProtocolResult<Self> {
        Self::connect_sockets_with_ffmpeg(
            video_addr,
            control_addr,
            find_ffmpeg_bin(),
            Duration::from_secs(5),
        )
        .await
    }

    /// Connect to an existing scrcpy video + control TCP socket pair with explicit `ffmpeg_bin`
    /// (`None` disables spawning `ffmpeg` and runs in packet/stats-only fallback mode).
    ///
    /// Accepts both the v5 (`dummy + name + codec + 12B session header`) and the legacy
    /// 77-byte (`dummy + name + codec + width + height`) handshake layouts.
    pub async fn connect_sockets_with_ffmpeg(
        video_addr: SocketAddr,
        control_addr: SocketAddr,
        ffmpeg_bin: Option<PathBuf>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let video_stream =
            BoxedAdbStream::new(connect_tcp_with_timeout(video_addr, timeout, "video").await?);
        let control_stream =
            BoxedAdbStream::new(connect_tcp_with_timeout(control_addr, timeout, "control").await?);
        Self::connect_streams_with_ffmpeg(video_stream, Some(control_stream), ffmpeg_bin, timeout)
            .await
    }

    /// Connect to an existing video-only scrcpy socket (server launched with `control=false`).
    /// Every control method on the returned client fails with `SCRCPY_CONTROL_DISABLED`.
    pub async fn connect_video_only_with_ffmpeg(
        video_addr: SocketAddr,
        ffmpeg_bin: Option<PathBuf>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let video_stream =
            BoxedAdbStream::new(connect_tcp_with_timeout(video_addr, timeout, "video").await?);
        Self::connect_streams_with_ffmpeg(video_stream, None, ffmpeg_bin, timeout).await
    }

    /// Attach to an already-opened [`BoxedAdbStream`] video (+ optional control) stream pair
    /// (for example opened via [`crate::DirectAdbConnection::open_service`]).
    pub async fn connect_streams_with_ffmpeg(
        mut video_stream: BoxedAdbStream,
        control_stream: Option<BoxedAdbStream>,
        ffmpeg_bin: Option<PathBuf>,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        read_dummy_byte(&mut video_stream, timeout).await?;
        let meta = read_scrcpy_handshake(&mut video_stream, timeout).await?;
        Ok(Self::from_connected_with_decoder(
            video_stream,
            control_stream,
            meta,
            ffmpeg_bin,
            None,
            None,
            false,
        ))
    }

    /// Attach to an already-opened [`BoxedAdbStream`] pair using [`ScrcpyStreamOptions`] codec
    /// and [`HardwareDecoderPreference`] decoder selection.
    pub async fn connect_streams_with_options(
        mut video_stream: BoxedAdbStream,
        control_stream: Option<BoxedAdbStream>,
        ffmpeg_bin: Option<PathBuf>,
        opts: &ScrcpyStreamOptions,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let requested_codec = opts.effective_codec();
        let _ = select_decoder_backend_with_preference(
            requested_codec,
            opts.decoder_preference,
            ffmpeg_bin.is_some(),
            std::env::consts::OS,
        )?;
        read_dummy_byte(&mut video_stream, timeout).await?;
        let meta = read_scrcpy_handshake(&mut video_stream, timeout).await?;
        let actual_codec = VideoCodec::parse_codec_id(meta.codec_id).unwrap_or(requested_codec);
        let selection = select_decoder_backend_with_preference(
            actual_codec,
            opts.decoder_preference,
            ffmpeg_bin.is_some(),
            std::env::consts::OS,
        )?;
        Ok(Self::from_connected_with_decoder(
            video_stream,
            control_stream,
            meta,
            ffmpeg_bin,
            Some(selection),
            None,
            opts.zero_png,
        ))
    }

    /// Push `scrcpy-server` to `/data/local/tmp/agent-android-scrcpy-server.jar` (`0400`,
    /// skipped when an identical read-only copy exists), launch `com.genymobile.scrcpy.Server`
    /// via `app_process / --nice-name=agent-android-scrcpy`, open the video (+ control unless
    /// `opts.control == false`) sockets, and start background demux + optional `ffmpeg` decode.
    ///
    /// Sockets are opened through a direct ADB TCP-5037 `localabstract:` stream (no host port);
    /// an `adb forward` is used only when the ADB server RPC is unreachable, and is removed as
    /// soon as both sockets are accepted.
    pub async fn start(
        adb: AdbClient,
        serial: &str,
        server_jar_path: &Path,
        ffmpeg_bin: Option<PathBuf>,
        opts: ScrcpyStreamOptions,
    ) -> ProtocolResult<Self> {
        let requested_codec = opts.effective_codec();
        let _ = select_decoder_backend_with_preference(
            requested_codec,
            opts.decoder_preference,
            ffmpeg_bin.is_some(),
            std::env::consts::OS,
        )?;

        adb.push_file_readonly(
            serial,
            server_jar_path,
            SCRCPY_REMOTE_SERVER_JAR,
            Duration::from_secs(20),
        )
        .await?;

        let scid = opts.scid.unwrap_or_else(random_scid) & 0x7FFF_FFFF;
        let service = scrcpy_socket_service(scid);
        let shell_cmd = build_scrcpy_server_shell_cmd(scid, &opts);
        let direct_first = adb.uses_direct_transport(serial);
        let local_port = if direct_first || adb.rpc_available().await {
            None
        } else {
            Some(adb.forward_tcp(serial, &service).await?)
        };

        let mut drain_tasks = Vec::new();
        let (child, shell_writer, stdout_tail, stderr_tail) = if direct_first {
            let shell_stream = adb
                .open_service_stream(serial, &format!("shell:{shell_cmd}"), opts.connect_timeout)
                .await?;
            let (shell_read, shell_write) = tokio::io::split(shell_stream);
            let (out_tail, h) = spawn_pipe_drain(shell_read, DEFAULT_PIPE_TAIL_BYTES);
            drain_tasks.push(h);
            (
                None,
                Some(shell_write),
                out_tail,
                PipeTail::new(DEFAULT_PIPE_TAIL_BYTES),
            )
        } else {
            let spawned = adb.resolve_adb_path().and_then(|adb_bin| {
                background_command(&adb_bin)
                    .args(["-s", serial, "shell", &shell_cmd])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(ProtocolError::from)
            });
            match spawned {
                Ok(mut child) => {
                    let stdout_tail = drain_child_pipe(child.stdout.take(), &mut drain_tasks);
                    let stderr_tail = drain_child_pipe(child.stderr.take(), &mut drain_tasks);
                    (Some(child), None, stdout_tail, stderr_tail)
                }
                Err(err)
                    if err.code() == "ADB_NOT_FOUND" && AdbClient::is_direct_tcp_target(serial) =>
                {
                    let shell_stream = adb
                        .open_service_stream(
                            serial,
                            &format!("shell:{shell_cmd}"),
                            opts.connect_timeout,
                        )
                        .await?;
                    let (shell_read, shell_write) = tokio::io::split(shell_stream);
                    let (out_tail, h) = spawn_pipe_drain(shell_read, DEFAULT_PIPE_TAIL_BYTES);
                    drain_tasks.push(h);
                    (
                        None,
                        Some(shell_write),
                        out_tail,
                        PipeTail::new(DEFAULT_PIPE_TAIL_BYTES),
                    )
                }
                Err(err) => {
                    if let Some(port) = local_port {
                        let _ = adb.remove_forward(serial, port).await;
                    }
                    return Err(err);
                }
            }
        };

        let mut launch = ScrcpyServerCleanup {
            adb,
            serial: serial.to_string(),
            local_port,
            child,
            shell_writer,
            stdout_tail,
            stderr_tail,
            drain_tasks,
        };

        let deadline = tokio::time::Instant::now() + opts.connect_timeout;
        let mut connected_video: Option<BoxedAdbStream> = None;
        while tokio::time::Instant::now() < deadline {
            if let Some(reason) = launch.try_server_exited() {
                let err = ProtocolError::coded(
                    "SCRCPY_SERVER_EXITED",
                    format!("scrcpy-server exited early ({reason})."),
                );
                return Err(launch.fail(err).await);
            }
            match launch
                .open_socket(&service, SCRCPY_SOCKET_ATTEMPT_TIMEOUT)
                .await
            {
                Ok(mut stream) => {
                    // With `send_dummy_byte=true` the server writes one byte on the first accepted
                    // socket, distinguishing a real accept from a tunnel opened too early.
                    if read_dummy_byte(&mut stream, SCRCPY_SOCKET_ATTEMPT_TIMEOUT)
                        .await
                        .is_ok()
                    {
                        connected_video = Some(stream);
                        break;
                    }
                }
                Err(ProtocolError::Io(_))
                    if launch.local_port.is_none()
                        && !launch.adb.uses_direct_transport(&launch.serial)
                        && !launch.adb.rpc_available().await =>
                {
                    // The ADB server TCP-5037 RPC became unreachable: fall back to a forward.
                    match launch.adb.forward_tcp(&launch.serial, &service).await {
                        Ok(port) => launch.local_port = Some(port),
                        Err(err) => return Err(launch.fail(err).await),
                    }
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }

        let Some(mut video_stream) = connected_video else {
            let err = ProtocolError::coded(
                "SCRCPY_START_TIMEOUT",
                "Timed out waiting for scrcpy-server video handshake.",
            );
            return Err(launch.fail(err).await);
        };

        let control_stream = if opts.control {
            let control_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut last_err = String::from("timeout");
            let mut opened = None;
            while opened.is_none() && tokio::time::Instant::now() < control_deadline {
                match launch
                    .open_socket(&service, SCRCPY_SOCKET_ATTEMPT_TIMEOUT)
                    .await
                {
                    Ok(stream) => opened = Some(stream),
                    Err(err) => {
                        last_err = err.to_string();
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            match opened {
                Some(stream) => Some(stream),
                None => {
                    let err = ProtocolError::coded(
                        "SCRCPY_CONTROL_CONNECT_FAILED",
                        format!("Failed to connect scrcpy control socket: {last_err}"),
                    );
                    return Err(launch.fail(err).await);
                }
            }
        } else {
            None
        };

        // Both sockets are accepted; the server has closed its listener, so a fallback forward
        // is no longer needed and must not linger as an open host port.
        launch.remove_forward().await;

        let meta = match read_scrcpy_handshake(&mut video_stream, Duration::from_secs(4)).await {
            Ok(meta) => meta,
            Err(err) => return Err(launch.fail(err).await),
        };
        let actual_codec = VideoCodec::parse_codec_id(meta.codec_id).unwrap_or(requested_codec);
        let decoder_selection = match select_decoder_backend_with_preference(
            actual_codec,
            opts.decoder_preference,
            ffmpeg_bin.is_some(),
            std::env::consts::OS,
        ) {
            Ok(sel) => sel,
            Err(err) => return Err(launch.fail(err).await),
        };

        Ok(Self::from_connected_with_decoder(
            video_stream,
            control_stream,
            meta,
            ffmpeg_bin,
            Some(decoder_selection),
            Some(launch),
            opts.zero_png,
        ))
    }

    fn from_connected_with_decoder(
        video_stream: BoxedAdbStream,
        control_stream: Option<BoxedAdbStream>,
        meta: ScrcpyHandshakeMeta,
        ffmpeg_bin: Option<PathBuf>,
        decoder_selection: Option<DecoderBackendSelection>,
        server_cleanup: Option<ScrcpyServerCleanup>,
        zero_png: bool,
    ) -> Self {
        let latest_frame = Arc::new(RwLock::new(None));
        let latest_rgb: Arc<RwLock<Option<RgbVideoFrame>>> = Arc::new(RwLock::new(None));
        let mpa_hub = MpaPipeHub::new();
        let mpa_video = mpa_hub.channel(MPA_CHANNEL_VIDEO);
        let mpa_codec = VideoCodec::parse_codec_id(meta.codec_id)
            .or_else(|| VideoCodec::parse_name(&meta.codec))
            .map_or(MpaCodec::H264, MpaCodec::from);
        let (seq_tx, _seq_rx) = watch::channel(0u64);
        let frame_seq_tx = Arc::new(seq_tx);
        let frame_seq_counter = Arc::new(AtomicU64::new(0));
        let last_clipboard = Arc::new(RwLock::new(None));
        let last_ack_clipboard = Arc::new(RwLock::new(None));
        let clipboard_seq = Arc::new(AtomicU64::new(0));
        let latest_pts = Arc::new(AtomicU64::new(0));

        // Attempt to start host `ffmpeg` decode pipe when selected; fall back cleanly to software
        // `ffmpeg` (without `-hwaccel`) if HW decode fails at spawn or exits mid-stream.
        let ffmpeg_child_slot: Arc<StdMutex<Option<Child>>> = Arc::new(StdMutex::new(None));
        let ffmpeg_stderr_slot: Arc<StdMutex<Option<PipeTail>>> = Arc::new(StdMutex::new(None));
        let decode_task_slot: Arc<StdMutex<Option<JoinHandle<()>>>> = Arc::new(StdMutex::new(None));
        let mut ffmpeg_stdin = None;
        let mut ffmpeg_active = false;

        let selected_hwaccel = decoder_selection
            .as_ref()
            .and_then(|sel| sel.hwaccel.clone());
        let stats = Arc::new(RwLock::new(ScrcpyStreamStats {
            device_name: meta.device_name.clone(),
            codec: meta.codec.clone(),
            width: meta.width,
            height: meta.height,
            packets_received: 0,
            keyframes_received: 0,
            config_packets_received: 0,
            session_resizes: 0,
            frames_decoded: 0,
            decode_errors: 0,
            frames_dropped: 0,
            decoder_resets: 0,
            needs_keyframe: false,
            bytes_received: 0,
            last_pts_us: 0,
            ffmpeg_active: false,
            builtin_decoder_active: false,
            vps_packets_received: 0,
            sps_packets_received: 0,
            pps_packets_received: 0,
            sequence_headers_received: 0,
            hwaccel: selected_hwaccel.clone(),
        }));

        let (use_ffmpeg, ffmpeg_args) = match decoder_selection {
            Some(sel) if sel.uses_ffmpeg => (ffmpeg_bin, sel.ffmpeg_args),
            Some(_) => (None, Vec::new()),
            None => (ffmpeg_bin, ffmpeg_low_delay_decode_args(&meta.codec)),
        };

        // Zero-PNG: pin rawvideo geometry to the handshake size; any failure falls back to PNG.
        let raw_args = if zero_png && meta.width > 0 && meta.height > 0 {
            ffmpeg_rawvideo_output_args(&ffmpeg_args, meta.width, meta.height)
        } else {
            None
        };
        let raw_sink = raw_args.as_ref().map(|_| RawRgbSink {
            slot: Arc::clone(&latest_rgb),
            width: meta.width,
            height: meta.height,
        });
        let mut hw_fallback_bin: Option<std::path::PathBuf> = None;
        if let Some(bin) = use_ffmpeg {
            let sw_args = ffmpeg_low_delay_decode_args(&meta.codec);
            let sw_raw_args = if raw_sink.is_some() {
                ffmpeg_rawvideo_output_args(&sw_args, meta.width, meta.height)
            } else {
                None
            };
            let spawn = |args: &[String], sink: Option<RawRgbSink>| {
                spawn_ffmpeg_pipe(
                    &bin,
                    args,
                    Arc::clone(&latest_frame),
                    Arc::clone(&frame_seq_tx),
                    Arc::clone(&frame_seq_counter),
                    Arc::clone(&stats),
                    Arc::clone(&latest_pts),
                    meta.width,
                    meta.height,
                    sink,
                )
            };
            // Preferred attempt (raw when requested), then the PNG pipe as a clean fallback.
            let mut started = match (&raw_args, &raw_sink) {
                (Some(a), Some(sink)) => spawn(a, Some(sink.clone())),
                _ => spawn(&ffmpeg_args, None),
            };
            if started.is_none() && raw_sink.is_some() {
                started = spawn(&ffmpeg_args, None);
            }
            let handle = match started {
                Some(h) => {
                    if selected_hwaccel.is_some() {
                        hw_fallback_bin = Some(bin.clone());
                    }
                    Some(h)
                }
                None if selected_hwaccel.is_some() => {
                    if let Ok(mut st) = stats.try_write() {
                        st.hwaccel = None;
                        st.decoder_resets += 1;
                    }
                    match (&sw_raw_args, &raw_sink) {
                        (Some(a), Some(sink)) => {
                            spawn(a, Some(sink.clone())).or_else(|| spawn(&sw_args, None))
                        }
                        _ => spawn(&sw_args, None),
                    }
                }
                None => None,
            };
            if let Some(h) = handle {
                ffmpeg_active = true;
                ffmpeg_stdin = Some(h.stdin);
                if let Ok(mut guard) = ffmpeg_child_slot.lock() {
                    *guard = Some(h.child);
                }
                if let Ok(mut guard) = ffmpeg_stderr_slot.lock() {
                    *guard = Some(h.stderr_tail);
                }
                if let Ok(mut guard) = decode_task_slot.lock() {
                    *guard = Some(h.decode_task);
                }
            }
        }

        if ffmpeg_active {
            if let Ok(mut st) = stats.try_write() {
                st.ffmpeg_active = true;
            }
        }

        let builtin_worker = if !ffmpeg_active {
            VideoDecodeWorker::spawn(&meta.codec, Some(Arc::clone(&frame_seq_tx)))
                .ok()
                .map(|w| Arc::new(StdMutex::new(Some(w))))
        } else {
            None
        };
        if builtin_worker.is_some() {
            if let Ok(mut st) = stats.try_write() {
                st.builtin_decoder_active = true;
            }
        }

        // Control channel (optional): set up before video_task so both IDR demand requests and
        // HW->SW ffmpeg restarts can trigger `RESET_VIDEO` immediately.
        let (control_writer, control_reader_task) = match control_stream {
            Some(stream) => {
                let (control_read, control_write) = tokio::io::split(stream);
                let reader_task = Self::spawn_control_reader(
                    control_read,
                    Arc::clone(&last_clipboard),
                    Arc::clone(&last_ack_clipboard),
                );
                (Some(Arc::new(Mutex::new(control_write))), Some(reader_task))
            }
            None => (None, None),
        };

        // Dedicated IDR demand watcher: sends `RESET_VIDEO` whenever `mpa_video` raises
        // `needs_idr` (new subscriber, late joiner, slow-subscriber overflow, or explicit
        // `request_idr()`), even when the screen is completely static.
        let idr_task = control_writer.as_ref().map(|writer| {
            let writer = Arc::clone(writer);
            let mpa = Arc::clone(&mpa_video);
            let notify = mpa.idr_notify();
            tokio::spawn(async move {
                loop {
                    notify.notified().await;
                    if mpa.metrics().closed {
                        break;
                    }
                    if mpa.take_needs_idr() {
                        let _ = write_control_packet_timed(&writer, &encode_reset_video()).await;
                    }
                }
            })
        });

        // Video reader task: demuxes 12-byte BE scrcpy frame headers and feeds Annex-B payloads
        // to host `ffmpeg` when active, or pushes onto the bounded queue of the dedicated
        // pure-Rust `VideoDecodeWorker` `std::thread` (zero decoding/PNG work on tokio).
        let stats_vid = Arc::clone(&stats);
        let pts_vid = Arc::clone(&latest_pts);
        let worker_vid = builtin_worker.clone();
        let codec_id = meta.codec_id;
        let v5_framing = meta.v5_framing;
        let codec_name_vid = meta.codec.clone();
        let fallback_w_vid = meta.width;
        let fallback_h_vid = meta.height;
        let latest_frame_vid = Arc::clone(&latest_frame);
        let raw_sink_vid = raw_sink.clone();
        let mpa_video_vid = Arc::clone(&mpa_video);
        let frame_seq_vid = Arc::clone(&frame_seq_tx);
        let frame_seq_counter_vid = Arc::clone(&frame_seq_counter);
        let ff_child_vid = Arc::clone(&ffmpeg_child_slot);
        let ff_stderr_vid = Arc::clone(&ffmpeg_stderr_slot);
        let ff_decode_vid = Arc::clone(&decode_task_slot);
        let control_writer_vid = control_writer.clone();
        let video_task = tokio::spawn(async move {
            let mut reader = video_stream;
            let mut ff_in = ffmpeg_stdin;
            let mut hw_fallback = hw_fallback_bin;
            let mut recent_config_packets: Vec<Vec<u8>> = Vec::new();
            let mut hdr = [0u8; 12];
            let codec_kind = VideoCodec::parse_codec_id(codec_id);
            loop {
                if reader.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                match parse_scrcpy_frame_header_versioned(&hdr, v5_framing) {
                    ScrcpyFrameHeader::Session { width, height, .. } => {
                        {
                            let mut st = stats_vid.write().await;
                            st.session_resizes += 1;
                            if width > 0 && height > 0 {
                                st.width = width;
                                st.height = height;
                            }
                        }
                        if let Some(ref w_arc) = worker_vid {
                            if let Ok(guard) = w_arc.lock() {
                                if let Some(ref worker) = *guard {
                                    worker.reset();
                                }
                            }
                        }
                    }
                    ScrcpyFrameHeader::Media {
                        is_config,
                        is_keyframe,
                        pts_us,
                        size,
                    } => {
                        let pkt_len = size as usize;
                        if pkt_len > MAX_SCRCPY_PACKET_BYTES {
                            break;
                        }
                        let mut payload = vec![0u8; pkt_len];
                        if pkt_len > 0 && reader.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        pts_vid.store(pts_us, Ordering::Relaxed);
                        let (
                            detected_config,
                            detected_keyframe,
                            saw_vps,
                            saw_sps,
                            saw_pps,
                            saw_seq_hdr,
                        ) = match codec_kind {
                            Some(VideoCodec::H265) => {
                                let info = inspect_h265_annexb(&payload);
                                (
                                    info.has_sequence_header,
                                    info.has_keyframe,
                                    info.has_vps,
                                    info.has_sps,
                                    info.has_pps,
                                    info.has_sequence_header,
                                )
                            }
                            Some(VideoCodec::Av1) => {
                                let info = inspect_av1_obu(&payload);
                                (
                                    info.has_sequence_header,
                                    info.has_keyframe,
                                    false,
                                    false,
                                    false,
                                    info.has_sequence_header,
                                )
                            }
                            Some(VideoCodec::H264) | None => {
                                let info = inspect_annex_b(&payload);
                                (
                                    info.has_sps || info.has_pps,
                                    info.has_idr,
                                    false,
                                    info.has_sps,
                                    info.has_pps,
                                    info.has_sps || info.has_pps,
                                )
                            }
                        };
                        {
                            let mut st = stats_vid.write().await;
                            st.packets_received += 1;
                            st.bytes_received += pkt_len as u64;
                            st.last_pts_us = pts_us;
                            if is_config || detected_config {
                                st.config_packets_received += 1;
                            }
                            if is_keyframe || detected_keyframe {
                                st.keyframes_received += 1;
                            }
                            if saw_vps {
                                st.vps_packets_received += 1;
                            }
                            if saw_sps {
                                st.sps_packets_received += 1;
                            }
                            if saw_pps {
                                st.pps_packets_received += 1;
                            }
                            if saw_seq_hdr {
                                st.sequence_headers_received += 1;
                            }
                        }
                        // Demand-driven NALU fan-out: copy the payload into shared `Bytes` only when
                        // someone is subscribed or the packet refreshes the late-join config cache.
                        if mpa_video_vid.wants_frames()
                            || is_config
                            || detected_config
                            || is_keyframe
                            || detected_keyframe
                        {
                            let unit = EncodedVideoUnit::classify(
                                mpa_codec,
                                pts_us,
                                Bytes::copy_from_slice(&payload),
                                is_config,
                                is_keyframe,
                            );
                            mpa_video_vid.publish(unit);
                        }
                        // Keep only pure codec parameter-set bytes (never full keyframes) for
                        // HW->SW ffmpeg restart replay.
                        let cfg_only_for_replay = is_config && !is_keyframe && !detected_keyframe;
                        if cfg_only_for_replay {
                            if recent_config_packets.len() >= 4 {
                                recent_config_packets.remove(0);
                            }
                            recent_config_packets.push(payload.clone());
                        } else if detected_config
                            && let Some(extracted) = extract_codec_config(mpa_codec, &payload)
                        {
                            recent_config_packets = vec![extracted.to_vec()];
                        }
                        if let Some(ref mut stdin) = ff_in {
                            let still_active = stats_vid.read().await.ffmpeg_active;
                            let write_ok = still_active
                                && stdin.write_all(&payload).await.is_ok()
                                && stdin.flush().await.is_ok();
                            if !write_ok {
                                if let Some(bin) = hw_fallback.take() {
                                    if let Ok(mut g) = ff_decode_vid.lock() {
                                        if let Some(t) = g.take() {
                                            t.abort();
                                        }
                                    }
                                    if let Ok(mut g) = ff_child_vid.lock() {
                                        if let Some(mut c) = g.take() {
                                            let _ = c.start_kill();
                                        }
                                    }
                                    let sw_args = ffmpeg_low_delay_decode_args(&codec_name_vid);
                                    let (sw_args, sw_sink) =
                                        match raw_sink_vid.as_ref().and_then(|sink| {
                                            ffmpeg_rawvideo_output_args(
                                                &sw_args,
                                                sink.width,
                                                sink.height,
                                            )
                                            .map(|a| (a, sink.clone()))
                                        }) {
                                            Some((a, sink)) => (a, Some(sink)),
                                            None => (sw_args, None),
                                        };
                                    if let Some(mut sw_handle) = spawn_ffmpeg_pipe(
                                        &bin,
                                        &sw_args,
                                        Arc::clone(&latest_frame_vid),
                                        Arc::clone(&frame_seq_vid),
                                        Arc::clone(&frame_seq_counter_vid),
                                        Arc::clone(&stats_vid),
                                        Arc::clone(&pts_vid),
                                        fallback_w_vid,
                                        fallback_h_vid,
                                        sw_sink,
                                    ) {
                                        let mut replayed_ok = true;
                                        let replay_slice = if cfg_only_for_replay {
                                            &recent_config_packets
                                                [..recent_config_packets.len().saturating_sub(1)]
                                        } else {
                                            &recent_config_packets[..]
                                        };
                                        for cfg in replay_slice {
                                            if sw_handle.stdin.write_all(cfg).await.is_err() {
                                                replayed_ok = false;
                                                break;
                                            }
                                        }
                                        if replayed_ok {
                                            replayed_ok =
                                                sw_handle.stdin.write_all(&payload).await.is_ok()
                                                    && sw_handle.stdin.flush().await.is_ok();
                                        }
                                        if replayed_ok {
                                            if let Ok(mut g) = ff_child_vid.lock() {
                                                *g = Some(sw_handle.child);
                                            }
                                            if let Ok(mut g) = ff_stderr_vid.lock() {
                                                *g = Some(sw_handle.stderr_tail);
                                            }
                                            if let Ok(mut g) = ff_decode_vid.lock() {
                                                *g = Some(sw_handle.decode_task);
                                            }
                                            {
                                                let mut st = stats_vid.write().await;
                                                st.hwaccel = None;
                                                st.ffmpeg_active = true;
                                                st.decoder_resets += 1;
                                            }
                                            ff_in = Some(sw_handle.stdin);
                                            // Request a fresh IDR so SW ffmpeg immediately locks on.
                                            if let Some(ref cw) = control_writer_vid {
                                                let _ = write_control_packet_timed(
                                                    cw,
                                                    &encode_reset_video(),
                                                )
                                                .await;
                                            }
                                        } else {
                                            sw_handle.decode_task.abort();
                                            let _ = sw_handle.child.start_kill();
                                            ff_in = None;
                                            let mut st = stats_vid.write().await;
                                            st.hwaccel = None;
                                            st.ffmpeg_active = false;
                                        }
                                    } else {
                                        ff_in = None;
                                        let mut st = stats_vid.write().await;
                                        st.hwaccel = None;
                                        st.ffmpeg_active = false;
                                    }
                                } else {
                                    ff_in = None;
                                    stats_vid.write().await.ffmpeg_active = false;
                                }
                            }
                        } else if let Some(ref w_arc) = worker_vid {
                            if let Ok(guard) = w_arc.lock() {
                                if let Some(ref worker) = *guard {
                                    worker.submit(pts_us, payload);
                                }
                            }
                        }
                    }
                }
            }
            drop(ff_in);
            mpa_video_vid.close();
            // Wake any `latest_frame_after` / `latest_frame_rgb_after` waiters immediately
            // so callers fail fast on closed streams instead of waiting out their full timeout.
            frame_seq_vid.send_modify(|_| {});
        });

        Self {
            meta,
            latest_frame,
            latest_rgb,
            mpa_hub,
            mpa_video,
            frame_seq_tx,
            stats,
            control_writer,
            last_clipboard,
            last_ack_clipboard,
            clipboard_seq,
            video_task,
            decode_task: decode_task_slot,
            builtin_worker,
            control_reader_task,
            idr_task,
            ffmpeg_child: ffmpeg_child_slot,
            ffmpeg_stderr_tail: ffmpeg_stderr_slot,
            server_cleanup,
        }
    }

    fn spawn_control_reader(
        mut reader: ReadHalf<BoxedAdbStream>,
        last_clipboard: Arc<RwLock<Option<String>>>,
        last_ack_clipboard: Arc<RwLock<Option<u64>>>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            loop {
                match reader.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > MAX_DEVICE_CLIPBOARD_BYTES + 16 {
                            return;
                        }
                        loop {
                            if buf.is_empty() {
                                break;
                            }
                            match parse_device_message(&buf) {
                                Ok((msg, consumed)) => {
                                    buf.drain(..consumed);
                                    match msg {
                                        ScrcpyDeviceMessage::Clipboard(text) => {
                                            *last_clipboard.write().await = Some(text);
                                        }
                                        ScrcpyDeviceMessage::AckClipboard(seq) => {
                                            *last_ack_clipboard.write().await = Some(seq);
                                        }
                                        ScrcpyDeviceMessage::UhidOutput { .. } => {}
                                    }
                                }
                                Err(err) if err.code() == "SCRCPY_TRUNCATED" => break,
                                Err(_) => return,
                            }
                        }
                    }
                }
            }
        })
    }

    /// Handshake metadata negotiated when the stream opened.
    pub fn meta(&self) -> &ScrcpyHandshakeMeta {
        &self.meta
    }

    /// Whether a control socket is attached (`false` when started with `control=false`).
    pub fn control_enabled(&self) -> bool {
        self.control_writer.is_some()
    }

    /// Bounded (4 KiB) stdout/stderr tails of the owned scrcpy-server and `ffmpeg` children,
    /// for diagnostics. Empty when nothing was captured.
    pub fn diagnostic_tails(&self) -> String {
        let mut parts = Vec::new();
        if let Some(cleanup) = self.server_cleanup.as_ref() {
            let tails = cleanup.tails();
            if !tails.is_empty() {
                parts.push(format!("scrcpy-server{tails}"));
            }
        }
        if let Ok(guard) = self.ffmpeg_stderr_tail.lock() {
            if let Some(tail) = guard.as_ref() {
                let tails = format_pipe_tails(None, Some(tail));
                if !tails.is_empty() {
                    parts.push(format!("ffmpeg{tails}"));
                }
            }
        }
        parts.join("; ")
    }

    /// Snapshot of current stream counters, dimensions, and decoder status.
    pub async fn stats(&self) -> ScrcpyStreamStats {
        let mut st = self.stats.read().await.clone();
        if let Some(ref w_arc) = self.builtin_worker {
            if let Ok(guard) = w_arc.lock() {
                if let Some(ref worker) = *guard {
                    let ws = worker.stats();
                    st.frames_decoded = ws.frames_decoded;
                    st.decode_errors = ws.decode_errors;
                    st.frames_dropped = ws.frames_dropped;
                    st.decoder_resets = ws.decoder_resets;
                    st.needs_keyframe = ws.needs_keyframe;
                    if ws.width > 0 && ws.height > 0 {
                        st.width = ws.width;
                        st.height = ws.height;
                    }
                }
            }
        }
        st
    }

    /// Return the most recently decoded PNG frame (encoded lazily from the raw YUV slot when
    /// using the built-in pure-Rust H.264 decoder, hitting the per-sequence PNG cache on repeats).
    pub async fn latest_frame_png(&self) -> Option<ScrcpyFrame> {
        if let Some(png) = self.png_from_latest_rgb(0).await {
            return Some(png);
        }
        if let Some(ref w_arc) = self.builtin_worker {
            let maybe_raw = w_arc.lock().ok().and_then(|g| {
                g.as_ref()
                    .and_then(|w| w.latest_frame().map(|f| (f, w.png_cache_handle())))
            });
            if let Some((raw, cache)) = maybe_raw {
                if let Some(frame) = encode_builtin_raw_png(raw, Some(cache)).await {
                    return Some(frame);
                }
            }
        }
        self.latest_frame.read().await.clone()
    }

    /// Return the most recently decoded frame as tightly packed RGB24 (built-in decoder path).
    pub async fn latest_frame_rgb(&self) -> Option<RgbVideoFrame> {
        if let Some(frame) = self.latest_rgb.read().await.clone() {
            return Some(frame);
        }
        let w_arc = self.builtin_worker.as_ref()?;
        let guard = w_arc.lock().ok()?;
        guard.as_ref().and_then(|w| w.latest_frame_rgb())
    }

    /// Lazily PNG-encode the zero-PNG rawvideo slot (`None` when the slot is empty or its
    /// `seq <= min_seq`). Encoding runs on the blocking pool, never on the async reactor.
    async fn png_from_latest_rgb(&self, min_seq: u64) -> Option<ScrcpyFrame> {
        let frame = self
            .latest_rgb
            .read()
            .await
            .as_ref()
            .filter(|f| f.seq > min_seq)
            .cloned()?;
        let (w, h) = (frame.width, frame.height);
        let rgb = frame.rgb;
        let png = tokio::task::spawn_blocking(move || rgb24_to_png(&rgb, w, h))
            .await
            .ok()?
            .ok()?;
        Some(ScrcpyFrame {
            png,
            width: frame.width,
            height: frame.height,
            frame_seq: frame.seq,
            pts_us: frame.pts_us,
            captured_at_ms: frame.captured_at_ms,
        })
    }

    /// Wait up to `timeout` for a zero-PNG RGB24 frame with `seq > min_frame_seq` (no PNG
    /// encode, no pipe round trip). Works with both the rawvideo `ffmpeg` path and the built-in
    /// pure-Rust decoder.
    pub async fn latest_frame_rgb_after(
        &self,
        min_frame_seq: u64,
        timeout: Duration,
    ) -> Option<RgbVideoFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut seq_rx = self.frame_seq_tx.subscribe();
        loop {
            if let Some(f) = self.latest_rgb.read().await.as_ref() {
                if f.seq > min_frame_seq {
                    return Some(f.clone());
                }
            }
            if let Some(ref w_arc) = self.builtin_worker {
                let f = w_arc
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|w| w.latest_frame_rgb()))
                    .filter(|f| f.seq > min_frame_seq);
                if f.is_some() {
                    return f;
                }
            }
            if self.mpa_video.metrics().closed {
                let st = self.stats.read().await;
                if st.packets_received == 0 || (!st.ffmpeg_active && !st.builtin_decoder_active) {
                    return None;
                }
            }
            match tokio::time::timeout_at(deadline, seq_rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return None,
            }
        }
    }

    /// Whether the zero-PNG rawvideo decode path is the one currently producing frames.
    pub async fn zero_png_active(&self) -> bool {
        self.latest_rgb.read().await.is_some()
    }

    /// The pub/sub hub carrying live encoded access units (`video` channel) for fan-out to
    /// WebCodecs mirrors, RTP packetizers and local recorders.
    pub fn mpa_hub(&self) -> &MpaPipeHub {
        &self.mpa_hub
    }

    /// Subscribe to live Annex-B H.264 / H.265 (or AV1 OBU) access units, zero-copy.
    ///
    /// The first subscriber raises demand (`needs_idr`); when control is attached a scrcpy
    /// `RESET_VIDEO` is sent so the encoder emits a fresh IDR immediately. Cached `SPS`/`PPS`/
    /// `VPS` (or AV1 sequence header) is replayed before the first keyframe, and a slow consumer
    /// only ever drops its own oldest units.
    pub fn subscribe_nalus(&self) -> MpaSubscriber {
        // `MpaChannel::subscribe()` raises `needs_idr` and notifies `idr_task`, which sends a
        // timed `RESET_VIDEO` on the control channel (including for late joiners & overflows).
        self.mpa_video.subscribe()
    }

    /// Live NALU fan-out metrics (`subscribers`, `frames_published`, `frames_dropped`,
    /// `bytes_published`, `fps_estimate`, `bitrate_kbps`, `active`, ...).
    pub fn nalu_metrics(&self) -> MpaPipeMetrics {
        self.mpa_video.metrics()
    }

    /// Sequence number of the most recently decoded frame (`0` before the first frame).
    /// Capture it before an action and pass it to [`Self::latest_frame_after`] as a barrier.
    pub fn latest_frame_seq(&self) -> u64 {
        *self.frame_seq_tx.borrow()
    }

    /// Wait up to `timeout` for a decoded frame with `frame_seq > min_frame_seq` (a post-action
    /// frame barrier) and return it as a PNG frame, or `None` on timeout.
    pub async fn latest_frame_after(
        &self,
        min_frame_seq: u64,
        timeout: Duration,
    ) -> Option<ScrcpyFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut seq_rx = self.frame_seq_tx.subscribe();
        loop {
            if let Some(frame) = self.latest_frame.read().await.as_ref() {
                if frame.frame_seq > min_frame_seq {
                    return Some(frame.clone());
                }
            }
            if let Some(png) = self.png_from_latest_rgb(min_frame_seq).await {
                if png.frame_seq > min_frame_seq {
                    return Some(png);
                }
            }
            if let Some(ref w_arc) = self.builtin_worker {
                let maybe_raw = w_arc.lock().ok().and_then(|g| {
                    g.as_ref().and_then(|w| {
                        w.latest_frame()
                            .filter(|f| f.seq > min_frame_seq)
                            .map(|f| (f, w.png_cache_handle()))
                    })
                });
                if let Some((raw, cache)) = maybe_raw {
                    if let Some(frame) = encode_builtin_raw_png(raw, Some(cache)).await {
                        return Some(frame);
                    }
                }
            }
            if self.mpa_video.metrics().closed {
                let st = self.stats.read().await;
                if st.packets_received == 0 || (!st.ffmpeg_active && !st.builtin_decoder_active) {
                    return None;
                }
            }
            match tokio::time::timeout_at(deadline, seq_rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return None,
            }
        }
    }

    /// Return the latest device clipboard text received via `DEVICE_MSG_CLIPBOARD`.
    pub async fn latest_clipboard(&self) -> Option<String> {
        self.last_clipboard.read().await.clone()
    }

    /// Return the latest `DEVICE_MSG_ACK_CLIPBOARD` sequence number received from the device.
    pub async fn last_ack_clipboard(&self) -> Option<u64> {
        *self.last_ack_clipboard.read().await
    }

    /// Write raw encoded control packet bytes to the live scrcpy control socket
    /// (`SCRCPY_CONTROL_DISABLED` when the stream was opened with `control=false`).
    pub async fn send_control(&self, packet: &[u8]) -> ProtocolResult<()> {
        let Some(control_writer) = self.control_writer.as_ref() else {
            return Err(ProtocolError::coded(
                "SCRCPY_CONTROL_DISABLED",
                "scrcpy stream was opened with control=false; control messages are unavailable.",
            ));
        };
        write_control_packet_timed(control_writer, packet).await
    }

    /// Send a scrcpy `INJECT_TOUCH_EVENT` packet using current stream dimensions.
    pub async fn send_touch(
        &self,
        action: u8,
        pointer_id: i64,
        x: i32,
        y: i32,
        pressure: f32,
    ) -> ProtocolResult<()> {
        let (w, h) = self.current_u16_dimensions().await;
        let pkt = encode_inject_touch(action, pointer_id, x, y, w, h, pressure, 0, 0);
        self.send_control(&pkt).await
    }

    /// Send a scrcpy `INJECT_KEYCODE` packet.
    pub async fn send_keycode(
        &self,
        action: u8,
        keycode: i32,
        repeat: i32,
        metastate: i32,
    ) -> ProtocolResult<()> {
        let pkt = encode_inject_keycode(action, keycode, repeat, metastate);
        self.send_control(&pkt).await
    }

    /// Stream a 2-finger pinch gesture over the live scrcpy control socket.
    pub async fn send_pinch(
        &self,
        waypoints: &[(i32, i32, i32, i32, f64)],
        step_delay: Duration,
    ) -> ProtocolResult<()> {
        if waypoints.is_empty() {
            return Ok(());
        }
        let (w, h) = self.current_u16_dimensions().await;
        let packets = encode_pinch_packets(waypoints, w, h);
        let pair_count = packets.len() / 2;
        for pair_idx in 0..pair_count {
            let base = pair_idx * 2;
            let mut batch = [0u8; 64];
            batch[..32].copy_from_slice(&packets[base]);
            batch[32..64].copy_from_slice(&packets[base + 1]);
            self.send_control(&batch).await?;
            if !step_delay.is_zero() && pair_idx + 1 < pair_count {
                tokio::time::sleep(step_delay).await;
            }
        }
        Ok(())
    }

    /// Send a scrcpy `INJECT_SCROLL_EVENT` packet at `(x, y)` using current stream dimensions
    /// (`hscroll` / `vscroll` in units where 16 = one full-scale step).
    pub async fn send_scroll(
        &self,
        x: i32,
        y: i32,
        hscroll: f32,
        vscroll: f32,
        buttons: i32,
    ) -> ProtocolResult<()> {
        let (w, h) = self.current_u16_dimensions().await;
        let pkt = encode_inject_scroll(x, y, w, h, hscroll, vscroll, buttons);
        self.send_control(&pkt).await
    }

    /// Send a scrcpy `SET_CLIPBOARD` control packet (with monotonically increasing sequence number).
    pub async fn set_clipboard(&self, text: &str, paste: bool) -> ProtocolResult<()> {
        let seq = self.clipboard_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let pkt = encode_set_clipboard(seq, paste, text);
        self.send_control(&pkt).await
    }

    /// Send a scrcpy v5 `RESIZE_DISPLAY` control packet.
    pub async fn resize_display(&self, width: u16, height: u16) -> ProtocolResult<()> {
        let pkt = encode_resize_display(width, height);
        self.send_control(&pkt).await
    }

    /// Send a scrcpy `SET_DISPLAY_POWER` control packet.
    pub async fn set_display_power(&self, on: bool) -> ProtocolResult<()> {
        let pkt = encode_set_display_power(on);
        self.send_control(&pkt).await
    }

    /// Send a scrcpy `RESET_VIDEO` control packet (forces a fresh config + keyframe).
    pub async fn reset_video(&self) -> ProtocolResult<()> {
        self.send_control(&encode_reset_video()).await
    }

    async fn current_u16_dimensions(&self) -> (u16, u16) {
        let st = self.stats.read().await;
        (
            st.width.min(u32::from(u16::MAX)) as u16,
            st.height.min(u32::from(u16::MAX)) as u16,
        )
    }

    /// Shut down background video/control/ffmpeg tasks, kill scrcpy-server if owned, and clean up port forwards.
    pub async fn close(mut self) {
        self.mpa_hub.close_all();
        self.video_task.abort();
        if let Some(task) = self.idr_task.take() {
            task.abort();
        }
        if let Some(task) = self.control_reader_task.take() {
            task.abort();
        }
        if let Ok(mut guard) = self.decode_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
        let child = self
            .ffmpeg_child
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut ff) = child {
            let _ = ff.kill().await;
        }
        if let Some(w_arc) = self.builtin_worker.take() {
            if let Ok(mut guard) = w_arc.lock() {
                if let Some(mut worker) = guard.take() {
                    worker.stop();
                }
            }
        }
        if let Some(mut cleanup) = self.server_cleanup.take() {
            cleanup.kill_server().await;
            cleanup.settle_drains().await;
            cleanup.remove_forward().await;
        }
    }
}

impl Drop for ScrcpyStreamClient {
    fn drop(&mut self) {
        self.mpa_hub.close_all();
        self.video_task.abort();
        if let Some(ref task) = self.idr_task {
            task.abort();
        }
        if let Some(ref task) = self.control_reader_task {
            task.abort();
        }
        if let Ok(guard) = self.decode_task.lock() {
            if let Some(ref task) = *guard {
                task.abort();
            }
        }
        if let Some(ref w_arc) = self.builtin_worker {
            if let Ok(mut guard) = w_arc.lock() {
                if let Some(mut worker) = guard.take() {
                    worker.stop();
                }
            }
        }
        // Children are `kill_on_drop`; abort shell drains immediately so DirectAdbStream sends
        // A_CLSE, and remove any lingering fallback forward best-effort.
        if let Some(cleanup) = self.server_cleanup.as_mut() {
            cleanup.abort_drains();
            cleanup.shell_writer = None;
            if let Some(port) = cleanup.local_port.take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let adb = cleanup.adb.clone();
                    let serial = cleanup.serial.clone();
                    handle.spawn(async move {
                        let _ = adb.remove_forward(&serial, port).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_scrcpy_control_packets_with_exact_wire_lengths() {
        let key = encode_inject_keycode(ACTION_DOWN, 66, 0, 0);
        assert_eq!(key.len(), 14);
        assert_eq!(key[0], TYPE_INJECT_KEYCODE);
        assert_eq!(i32::from_be_bytes([key[2], key[3], key[4], key[5]]), 66);

        let touch = encode_inject_touch(ACTION_DOWN, 1, 540, 1200, 1080, 2400, 1.0, 0, 0);
        assert_eq!(touch.len(), 32);
        assert_eq!(touch[0], TYPE_INJECT_TOUCH_EVENT);

        let scroll = encode_inject_scroll(540, 1200, 1080, 2400, 0.0, -0.5, 0);
        assert_eq!(scroll.len(), 21);
        assert_eq!(scroll[0], TYPE_INJECT_SCROLL_EVENT);

        let resize = encode_resize_display(1080, 2400);
        assert_eq!(resize, [TYPE_RESIZE_DISPLAY, 0x04, 0x38, 0x09, 0x60]);

        let clip = encode_set_clipboard(42, true, "안녕하세요");
        assert_eq!(clip[0], TYPE_SET_CLIPBOARD);
        assert_eq!(clip[9], 1);
        assert_eq!(clip.len(), 14 + "안녕하세요".len());
    }

    #[test]
    fn parses_scrcpy_v5_session_and_media_headers_accurately() {
        // Session packet with isClientResize=true in header[3] & 1 (BE word 0x80000001)
        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(&0x8000_0001u32.to_be_bytes());
        hdr[4..8].copy_from_slice(&1080u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&2400u32.to_be_bytes());
        assert_eq!(
            parse_scrcpy_frame_header(&hdr),
            ScrcpyFrameHeader::Session {
                is_client_resize: true,
                width: 1080,
                height: 2400,
            }
        );

        // Media keyframe packet
        let mut mhdr = [0u8; 12];
        let pts_flags = (1u64 << 61) | 123_456u64;
        mhdr[0..8].copy_from_slice(&pts_flags.to_be_bytes());
        mhdr[8..12].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(
            parse_scrcpy_frame_header(&mhdr),
            ScrcpyFrameHeader::Media {
                is_config: false,
                is_keyframe: true,
                pts_us: 123_456,
                size: 4096,
            }
        );
    }

    #[test]
    fn pointers_state_encodes_multitouch_indices_cleanly() {
        let mut ps = PointersState::default();
        assert_eq!(ps.pointer_down(10).unwrap(), u32::from(ACTION_DOWN));
        assert_eq!(
            ps.pointer_down(20).unwrap(),
            ACTION_POINTER_DOWN_BASE | (1 << 8)
        );
        assert_eq!(
            ps.pointer_up(20).unwrap(),
            ACTION_POINTER_UP_BASE | (1 << 8)
        );
        assert_eq!(ps.pointer_up(10).unwrap(), u32::from(ACTION_UP));
        assert_eq!(ps.count(), 0);
    }

    #[test]
    fn parses_scrcpy_device_messages_clipboard_and_ack() {
        let mut msg = vec![DEVICE_MSG_CLIPBOARD];
        let text = "한글테스트";
        msg.extend_from_slice(&(text.len() as u32).to_be_bytes());
        msg.extend_from_slice(text.as_bytes());
        let (parsed, used) = parse_device_message(&msg).unwrap();
        assert_eq!(used, msg.len());
        assert_eq!(parsed, ScrcpyDeviceMessage::Clipboard(text.into()));

        let mut ack = vec![DEVICE_MSG_ACK_CLIPBOARD];
        ack.extend_from_slice(&99u64.to_be_bytes());
        let (parsed_ack, used_ack) = parse_device_message(&ack).unwrap();
        assert_eq!(used_ack, 9);
        assert_eq!(parsed_ack, ScrcpyDeviceMessage::AckClipboard(99));
    }

    #[test]
    fn parses_scrcpy_handshake_codecs_and_builds_server_cmd() {
        let mut hs = [0u8; 77];
        hs[0] = 0x00;
        let name = b"Galaxy S25 Ultra";
        hs[1..1 + name.len()].copy_from_slice(name);
        hs[65..69].copy_from_slice(&SCRCPY_CODEC_ID_H265.to_be_bytes());
        hs[69..73].copy_from_slice(&1440u32.to_be_bytes());
        hs[73..77].copy_from_slice(&3120u32.to_be_bytes());

        let meta = parse_scrcpy_video_handshake(&hs).unwrap();
        assert_eq!(meta.device_name, "Galaxy S25 Ultra");
        assert_eq!(meta.codec_id, SCRCPY_CODEC_ID_H265);
        assert_eq!(meta.codec, "h265");
        assert_eq!(meta.width, 1440);
        assert_eq!(meta.height, 3120);
        assert_eq!(codec_name_from_id(SCRCPY_CODEC_ID_AV1), "av1");

        let opts = ScrcpyStreamOptions {
            max_size: 1280,
            display_id: Some(2),
            ..Default::default()
        };
        let cmd = build_scrcpy_server_shell_cmd(0x0123_4567, &opts);
        assert!(cmd.contains(SCRCPY_REMOTE_SERVER_JAR));
        assert!(cmd.contains("com.genymobile.scrcpy.Server 3.3.4"));
        assert!(cmd.contains("scid=01234567"));
        assert!(cmd.contains("tunnel_forward=true"));
        assert!(cmd.contains("audio=false"));
        assert!(cmd.contains("control=true"));
        assert!(cmd.contains("video=true"));
        assert!(cmd.contains("raw_stream=false"));
        assert!(cmd.contains("max_size=1280"));
        assert!(cmd.contains("display_id=2"));
    }

    #[test]
    fn png_stream_framer_splits_concatenated_pngs_across_arbitrary_chunks() {
        let mut png1 = Vec::new();
        {
            let img = image::RgbaImage::from_pixel(4, 3, image::Rgba([255, 0, 0, 255]));
            image::DynamicImage::ImageRgba8(img)
                .write_to(
                    &mut std::io::Cursor::new(&mut png1),
                    image::ImageFormat::Png,
                )
                .unwrap();
        }
        let mut png2 = Vec::new();
        {
            let img = image::RgbaImage::from_pixel(6, 5, image::Rgba([0, 255, 0, 255]));
            image::DynamicImage::ImageRgba8(img)
                .write_to(
                    &mut std::io::Cursor::new(&mut png2),
                    image::ImageFormat::Png,
                )
                .unwrap();
        }

        let mut combined = Vec::new();
        combined.extend_from_slice(&png1);
        combined.extend_from_slice(&png2);

        let mut framer = PngStreamFramer::default();
        let mut out = Vec::new();
        for piece in combined.chunks(13) {
            framer.push(piece);
            out.extend(framer.drain_frames());
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], (png1, 4, 3));
        assert_eq!(out[1], (png2, 6, 5));
    }

    fn build_mock_handshake(name: &str, codec_id: u32, w: u32, h: u32) -> [u8; 77] {
        let mut buf = [0u8; 77];
        buf[0] = 0x00;
        let bytes = name.as_bytes();
        let n = bytes.len().min(64);
        buf[1..1 + n].copy_from_slice(&bytes[..n]);
        buf[65..69].copy_from_slice(&codec_id.to_be_bytes());
        buf[69..73].copy_from_slice(&w.to_be_bytes());
        buf[73..77].copy_from_slice(&h.to_be_bytes());
        buf
    }

    #[tokio::test]
    async fn scrcpy_stream_client_loopback_handshake_frames_and_control_roundtrip() {
        use tokio::net::TcpListener;

        let video_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();
        let control_addr = control_listener.local_addr().unwrap();

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let mut hs = vec![0u8];
            hs.extend_from_slice(&build_v5_handshake_body(
                "MockPixel9",
                SCRCPY_CODEC_ID_H264,
                0,
                1080,
                2400,
            ));
            sock.write_all(&hs).await.unwrap();

            // 1. Codec config packet (bit 62 set)
            let cfg_payload = b"\x00\x00\x00\x01\x67\x42\x00\x1e";
            let mut cfg_hdr = [0u8; 12];
            cfg_hdr[0..8].copy_from_slice(&(1u64 << 62).to_be_bytes());
            cfg_hdr[8..12].copy_from_slice(&(cfg_payload.len() as u32).to_be_bytes());
            sock.write_all(&cfg_hdr).await.unwrap();
            sock.write_all(cfg_payload).await.unwrap();

            // 2. Session resize packet (bit 63 set, is_client_resize=1, 720x1600)
            let mut ses_hdr = [0u8; 12];
            ses_hdr[0..4].copy_from_slice(&0x8000_0001u32.to_be_bytes());
            ses_hdr[4..8].copy_from_slice(&720u32.to_be_bytes());
            ses_hdr[8..12].copy_from_slice(&1600u32.to_be_bytes());
            sock.write_all(&ses_hdr).await.unwrap();

            // 3. Keyframe media packet (bit 61 set, pts=42_000)
            let kf_payload = b"\x00\x00\x00\x01\x65\x88\x84\x00\x11\x22";
            let mut kf_hdr = [0u8; 12];
            kf_hdr[0..8].copy_from_slice(&((1u64 << 61) | 42_000u64).to_be_bytes());
            kf_hdr[8..12].copy_from_slice(&(kf_payload.len() as u32).to_be_bytes());
            sock.write_all(&kf_hdr).await.unwrap();
            sock.write_all(kf_payload).await.unwrap();
            sock.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let control_srv = tokio::spawn(async move {
            let (mut sock, _) = control_listener.accept().await.unwrap();

            // Send device -> host CLIPBOARD and ACK_CLIPBOARD messages
            let clip_text = "한글클립보드";
            let mut dev_msgs = Vec::new();
            dev_msgs.push(DEVICE_MSG_CLIPBOARD);
            dev_msgs.extend_from_slice(&(clip_text.len() as u32).to_be_bytes());
            dev_msgs.extend_from_slice(clip_text.as_bytes());
            dev_msgs.push(DEVICE_MSG_ACK_CLIPBOARD);
            dev_msgs.extend_from_slice(&1u64.to_be_bytes());
            sock.write_all(&dev_msgs).await.unwrap();
            sock.flush().await.unwrap();

            // Read exact control packets sent by client:
            // 1) scroll (21B)
            let mut scroll_buf = [0u8; 21];
            sock.read_exact(&mut scroll_buf).await.unwrap();
            assert_eq!(scroll_buf[0], TYPE_INJECT_SCROLL_EVENT);
            assert_eq!(u16::from_be_bytes([scroll_buf[9], scroll_buf[10]]), 720);
            assert_eq!(u16::from_be_bytes([scroll_buf[11], scroll_buf[12]]), 1600);

            // 2) pinch with 2 waypoints -> 6 touch packets * 32B = 192B
            let mut pinch_buf = [0u8; 192];
            sock.read_exact(&mut pinch_buf).await.unwrap();
            assert_eq!(pinch_buf[0], TYPE_INJECT_TOUCH_EVENT);
            assert_eq!(pinch_buf[1], ACTION_DOWN);
            assert_eq!(pinch_buf[160], TYPE_INJECT_TOUCH_EVENT);
            assert_eq!(pinch_buf[161], ACTION_UP);

            // 3) set_clipboard("안녕하세요", paste=true) -> 14 + 15 = 29B
            let mut clip_hdr = [0u8; 14];
            sock.read_exact(&mut clip_hdr).await.unwrap();
            assert_eq!(clip_hdr[0], TYPE_SET_CLIPBOARD);
            assert_eq!(u64::from_be_bytes(clip_hdr[1..9].try_into().unwrap()), 1);
            assert_eq!(clip_hdr[9], 1);
            let clip_len =
                u32::from_be_bytes([clip_hdr[10], clip_hdr[11], clip_hdr[12], clip_hdr[13]])
                    as usize;
            let mut clip_body = vec![0u8; clip_len];
            sock.read_exact(&mut clip_body).await.unwrap();
            assert_eq!(String::from_utf8(clip_body).unwrap(), "안녕하세요");

            // 4) set_display_power(true) -> 2B
            let mut pwr = [0u8; 2];
            sock.read_exact(&mut pwr).await.unwrap();
            assert_eq!(pwr, [TYPE_SET_DISPLAY_POWER, 1]);
        });

        let client = ScrcpyStreamClient::connect_sockets_with_ffmpeg(
            video_addr,
            control_addr,
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        assert_eq!(client.meta().device_name, "MockPixel9");
        assert_eq!(client.meta().codec, "h264");
        assert_eq!(client.meta().width, 1080);
        assert_eq!(client.meta().height, 2400);

        // Wait briefly for background video & control reader tasks to ingest mock messages
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let st = client.stats().await;
            if st.packets_received >= 2
                && st.session_resizes >= 1
                && client.last_ack_clipboard().await == Some(1)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Timed out waiting for scrcpy stats: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let st = client.stats().await;
        assert_eq!(st.packets_received, 2);
        assert_eq!(st.config_packets_received, 1);
        assert_eq!(st.keyframes_received, 1);
        assert_eq!(st.session_resizes, 1);
        assert_eq!(st.width, 720);
        assert_eq!(st.height, 1600);
        assert_eq!(st.last_pts_us, 42_000);
        assert!(!st.ffmpeg_active);
        assert!(client.latest_frame_png().await.is_none());
        assert_eq!(
            client.latest_clipboard().await.as_deref(),
            Some("한글클립보드")
        );
        assert_eq!(client.last_ack_clipboard().await, Some(1));

        // Send control commands and verify mock control server receives every byte cleanly
        client.send_scroll(360, 800, 0.0, -0.5, 0).await.unwrap();
        client
            .send_pinch(
                &[(300, 800, 420, 800, 0.0), (200, 800, 520, 800, 1.0)],
                Duration::ZERO,
            )
            .await
            .unwrap();
        client.set_clipboard("안녕하세요", true).await.unwrap();
        client.set_display_power(true).await.unwrap();

        control_srv.await.unwrap();
        client.close().await;
        video_srv.await.unwrap();
    }

    fn build_v5_handshake_body(name: &str, codec_id: u32, flags: u32, w: u32, h: u32) -> Vec<u8> {
        let mut body = vec![0u8; 64];
        let bytes = name.as_bytes();
        body[..bytes.len().min(64)].copy_from_slice(&bytes[..bytes.len().min(64)]);
        body.extend_from_slice(&codec_id.to_be_bytes());
        body.extend_from_slice(&(0x8000_0000u32 | flags).to_be_bytes());
        body.extend_from_slice(&w.to_be_bytes());
        body.extend_from_slice(&h.to_be_bytes());
        body
    }

    fn build_legacy_handshake_body(name: &str, codec_id: u32, w: u32, h: u32) -> Vec<u8> {
        build_mock_handshake(name, codec_id, w, h)[1..].to_vec()
    }

    #[test]
    fn parses_v5_and_legacy_handshake_layouts_incrementally() {
        let v5 = build_v5_handshake_body("Pixel V5", SCRCPY_CODEC_ID_H265, 1, 1080, 2400);
        assert_eq!(v5.len(), 80);
        for cut in 0..v5.len() {
            assert!(parse_scrcpy_handshake_stream(&v5[..cut]).unwrap().is_none());
        }
        let (meta, used) = parse_scrcpy_handshake_stream(&v5).unwrap().unwrap();
        assert_eq!(used, 80);
        assert_eq!(meta.device_name, "Pixel V5");
        assert_eq!(meta.codec, "h265");
        assert_eq!((meta.width, meta.height), (1080, 2400));

        let mut legacy = build_legacy_handshake_body("Legacy", SCRCPY_CODEC_ID_H264, 720, 1600);
        assert_eq!(legacy.len(), 76);
        let (meta, used) = parse_scrcpy_handshake_stream(&legacy).unwrap().unwrap();
        assert_eq!(used, 76);
        assert_eq!(meta.device_name, "Legacy");
        assert_eq!((meta.width, meta.height), (720, 1600));
        // Trailing stream bytes after a legacy handshake are not consumed.
        legacy.extend_from_slice(&[0xAA; 12]);
        assert_eq!(
            parse_scrcpy_handshake_stream(&legacy).unwrap().unwrap().1,
            76
        );

        // Bad dimensions in a v5 header are rejected.
        let bad = build_v5_handshake_body("x", SCRCPY_CODEC_ID_H264, 0, 0, 2400);
        assert_eq!(
            parse_scrcpy_handshake_stream(&bad).unwrap_err().code(),
            "SCRCPY_BAD_HANDSHAKE"
        );
    }

    #[test]
    fn rejects_disabled_and_error_codec_sentinels() {
        for sentinel in [SCRCPY_CODEC_ID_DISABLED, SCRCPY_CODEC_ID_ERROR] {
            // Fails as soon as the codec id is available (68 bytes), before any size bytes.
            let mut prefix = vec![0u8; 64];
            prefix.extend_from_slice(&sentinel.to_be_bytes());
            let err = parse_scrcpy_handshake_stream(&prefix).unwrap_err();
            assert_eq!(err.code(), "SCRCPY_BAD_HANDSHAKE");
            assert_eq!(
                validate_scrcpy_codec_id(sentinel).unwrap_err().code(),
                "SCRCPY_BAD_HANDSHAKE"
            );

            let mut body = [0u8; 76];
            body[64..68].copy_from_slice(&sentinel.to_be_bytes());
            body[68..72].copy_from_slice(&1080u32.to_be_bytes());
            body[72..76].copy_from_slice(&2400u32.to_be_bytes());
            assert_eq!(
                parse_scrcpy_handshake_body(&body).unwrap_err().code(),
                "SCRCPY_BAD_HANDSHAKE"
            );
        }
        assert_eq!(
            validate_scrcpy_codec_id(SCRCPY_CODEC_ID_AV1).unwrap(),
            SCRCPY_CODEC_ID_AV1
        );
    }

    #[tokio::test]
    async fn read_scrcpy_handshake_streams_both_layouts_and_sentinel_eof() {
        for (body, expect) in [
            (
                build_v5_handshake_body("V5Dev", SCRCPY_CODEC_ID_H264, 0, 640, 480),
                (640u32, 480u32),
            ),
            (
                build_legacy_handshake_body("OldDev", SCRCPY_CODEC_ID_H264, 320, 240),
                (320, 240),
            ),
        ] {
            let (mut tx, mut rx) = tokio::io::duplex(256);
            let mut payload = body.clone();
            payload.extend_from_slice(&[0x11; 12]); // first media header bytes follow
            let writer = tokio::spawn(async move {
                for piece in payload.chunks(7) {
                    tx.write_all(piece).await.unwrap();
                }
                tx
            });
            let meta = read_scrcpy_handshake(&mut rx, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!((meta.width, meta.height), expect);
            let _tx = writer.await.unwrap();
            // The reader must not over-consume: the next 12 bytes are still available.
            let mut next = [0u8; 12];
            rx.read_exact(&mut next).await.unwrap();
            assert_eq!(next, [0x11; 12]);
        }

        // Server sends only name + error sentinel then closes: reported as a bad handshake.
        let (mut tx, mut rx) = tokio::io::duplex(256);
        let mut prefix = vec![0u8; 64];
        prefix.extend_from_slice(&SCRCPY_CODEC_ID_ERROR.to_be_bytes());
        tx.write_all(&prefix).await.unwrap();
        drop(tx);
        let err = read_scrcpy_handshake(&mut rx, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SCRCPY_BAD_HANDSHAKE");

        // A silent server times out with SCRCPY_HANDSHAKE_TIMEOUT.
        let (_tx, mut rx) = tokio::io::duplex(256);
        let err = read_scrcpy_handshake(&mut rx, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SCRCPY_HANDSHAKE_TIMEOUT");
    }

    #[test]
    fn scroll_values_are_divided_by_16_and_clamped() {
        assert_eq!(scrcpy_scroll_to_i16(0.0), 0);
        assert_eq!(scrcpy_scroll_to_i16(8.0), 16384);
        assert_eq!(scrcpy_scroll_to_i16(-8.0), -16384);
        assert_eq!(scrcpy_scroll_to_i16(1.0), 2048);
        assert_eq!(scrcpy_scroll_to_i16(16.0), 32767);
        assert_eq!(scrcpy_scroll_to_i16(-16.0), -32768);
        assert_eq!(scrcpy_scroll_to_i16(1000.0), 32767);
        assert_eq!(scrcpy_scroll_to_i16(-1000.0), -32768);
        assert_eq!(scrcpy_scroll_to_i16(f32::INFINITY), 32767);
        assert_eq!(scrcpy_scroll_to_i16(f32::NEG_INFINITY), -32768);
        assert_eq!(scrcpy_scroll_to_i16(f32::NAN), 0);

        let pkt = encode_inject_scroll(1, 2, 1080, 2400, -4.0, 32.0, 0);
        assert_eq!(i16::from_be_bytes([pkt[13], pkt[14]]), -8192);
        assert_eq!(i16::from_be_bytes([pkt[15], pkt[16]]), 32767);
    }

    #[test]
    fn server_cmd_carries_nice_name_stream_meta_and_new_options() {
        let defaults = ScrcpyStreamOptions::default();
        assert!(!defaults.power_on);
        assert!(defaults.control);
        assert!(!defaults.clipboard_autosync);
        assert_eq!(defaults.max_size, 1280);
        assert_eq!(
            defaults.video_codec_options.as_deref(),
            Some(SCRCPY_BASELINE_CODEC_OPTIONS)
        );

        let cmd = build_scrcpy_server_shell_cmd(0x42, &defaults);
        assert!(cmd.contains(
            "app_process / --nice-name=agent-android-scrcpy com.genymobile.scrcpy.Server 3.3.4"
        ));
        assert!(cmd.contains("scid=00000042"));
        assert!(!cmd.contains("send_stream_meta"));
        assert!(cmd.contains("power_on=false"));
        assert!(cmd.contains("control=true"));
        assert!(cmd.contains("clipboard_autosync=false"));
        assert!(cmd.contains("max_size=1280"));
        assert!(cmd.contains("video_codec_options=profile:int=1,level:int=2048"));

        // Non-H.264 streams must not inherit default H.264 Baseline profile/level options.
        let hevc_defaults = ScrcpyStreamOptions {
            codec: VideoCodec::H265,
            ..Default::default()
        };
        assert!(!build_scrcpy_server_shell_cmd(0x42, &hevc_defaults).contains("profile:int=1"));

        let tuned = ScrcpyStreamOptions {
            power_on: true,
            control: false,
            clipboard_autosync: true,
            ..Default::default()
        }
        .with_low_latency_codec_options();
        let cmd = build_scrcpy_server_shell_cmd(0x42, &tuned);
        assert!(cmd.contains("power_on=true"));
        assert!(cmd.contains("control=false"));
        assert!(cmd.contains("clipboard_autosync=true"));
        assert!(cmd.contains(&format!(
            "video_codec_options={SCRCPY_LOW_LATENCY_CODEC_OPTIONS}"
        )));

        // Unsafe codec options are dropped rather than injected into the remote shell.
        let unsafe_opts = ScrcpyStreamOptions {
            video_codec_options: Some("profile=1; reboot".into()),
            ..Default::default()
        };
        assert!(!build_scrcpy_server_shell_cmd(1, &unsafe_opts).contains("video_codec_options"));
        assert_eq!(sanitize_scrcpy_codec_options("  "), None);
        assert_eq!(
            sanitize_scrcpy_codec_options("profile:int=1,level=4096").as_deref(),
            Some("profile:int=1,level=4096")
        );
        assert_eq!(
            scrcpy_socket_service(0x1234_abcd),
            "localabstract:scrcpy_1234abcd"
        );
    }

    #[test]
    fn reset_video_and_clipboard_truncation_encoders() {
        assert_eq!(TYPE_RESET_VIDEO, 17);
        assert_eq!(encode_reset_video(), [17]);

        // Short text is untouched.
        assert_eq!(truncate_utf8_to_boundary("abc", 10), "abc");
        // 3-byte Hangul: truncating at 4 bytes must back off to the 3-byte boundary.
        assert_eq!(truncate_utf8_to_boundary("한글", 4), "한");
        assert_eq!(truncate_utf8_to_boundary("한글", 2), "");

        let ascii = "a".repeat(SCRCPY_CLIPBOARD_TEXT_MAX + 100);
        let pkt = encode_set_clipboard(1, false, &ascii);
        assert_eq!(pkt.len(), 14 + SCRCPY_CLIPBOARD_TEXT_MAX);
        assert_eq!(
            u32::from_be_bytes([pkt[10], pkt[11], pkt[12], pkt[13]]) as usize,
            SCRCPY_CLIPBOARD_TEXT_MAX
        );

        // 262_130 is not a multiple of 3, so a long Hangul string must end on a char boundary.
        let hangul = "가".repeat(SCRCPY_CLIPBOARD_TEXT_MAX / 3 + 10);
        let pkt = encode_set_clipboard(2, true, &hangul);
        let len = u32::from_be_bytes([pkt[10], pkt[11], pkt[12], pkt[13]]) as usize;
        assert!(len <= SCRCPY_CLIPBOARD_TEXT_MAX);
        assert_eq!(len.rem_euclid(3), 0);
        assert_eq!(
            len,
            SCRCPY_CLIPBOARD_TEXT_MAX - SCRCPY_CLIPBOARD_TEXT_MAX.rem_euclid(3)
        );
        assert!(std::str::from_utf8(&pkt[14..]).is_ok());
        assert_eq!(pkt.len(), 14 + len);
    }

    async fn loopback_pair() -> (
        tokio::net::TcpListener,
        tokio::net::TcpListener,
        SocketAddr,
        SocketAddr,
    ) {
        let video = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let va = video.local_addr().unwrap();
        let ca = control.local_addr().unwrap();
        (video, control, va, ca)
    }

    #[tokio::test]
    async fn video_only_v5_stream_fails_closed_on_control_and_tracks_session() {
        let video_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();
        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            sock.write_all(&[0u8]).await.unwrap(); // dummy byte
            let body = build_v5_handshake_body("V5Only", SCRCPY_CODEC_ID_H264, 0, 1080, 2340);
            sock.write_all(&body).await.unwrap();
            let payload = b"\x00\x00\x00\x01\x65\x88";
            let mut hdr = [0u8; 12];
            hdr[0..8].copy_from_slice(&((1u64 << 61) | 7_000u64).to_be_bytes());
            hdr[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(payload).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });

        let client = ScrcpyStreamClient::connect_video_only_with_ffmpeg(
            video_addr,
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(client.meta().device_name, "V5Only");
        assert_eq!((client.meta().width, client.meta().height), (1080, 2340));
        assert!(!client.control_enabled());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while client.stats().await.packets_received < 1 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(client.stats().await.last_pts_us, 7_000);

        for err in [
            client.reset_video().await.unwrap_err(),
            client
                .send_touch(ACTION_DOWN, 1, 1, 1, 1.0)
                .await
                .unwrap_err(),
            client.set_clipboard("x", false).await.unwrap_err(),
            client.send_scroll(1, 1, 0.0, 1.0, 0).await.unwrap_err(),
        ] {
            assert_eq!(err.code(), "SCRCPY_CONTROL_DISABLED");
        }
        assert!(client.diagnostic_tails().is_empty());
        client.close().await;
        video_srv.await.unwrap();
    }

    #[tokio::test]
    async fn reset_video_roundtrip_and_latest_frame_after_barrier() {
        let (video_listener, control_listener, video_addr, control_addr) = loopback_pair().await;
        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            sock.write_all(&[0u8]).await.unwrap();
            let body = build_v5_handshake_body("Barrier", SCRCPY_CODEC_ID_H264, 0, 64, 64);
            sock.write_all(&body).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let control_srv = tokio::spawn(async move {
            let (mut sock, _) = control_listener.accept().await.unwrap();
            let mut buf = [0u8; 1];
            sock.read_exact(&mut buf).await.unwrap();
            buf
        });

        let client = Arc::new(
            ScrcpyStreamClient::connect_sockets_with_ffmpeg(
                video_addr,
                control_addr,
                None,
                Duration::from_secs(3),
            )
            .await
            .unwrap(),
        );
        client.reset_video().await.unwrap();
        assert_eq!(control_srv.await.unwrap(), [TYPE_RESET_VIDEO]);

        // No frames yet: the barrier wait times out.
        assert_eq!(client.latest_frame_seq(), 0);
        assert!(
            client
                .latest_frame_after(0, Duration::from_millis(50))
                .await
                .is_none()
        );

        let make_frame = |seq: u64| ScrcpyFrame {
            png: vec![seq as u8],
            width: 64,
            height: 64,
            frame_seq: seq,
            pts_us: seq * 1000,
            captured_at_ms: now_epoch_ms(),
        };
        publish_frame(&client.latest_frame, &client.frame_seq_tx, make_frame(1)).await;
        let barrier = client.latest_frame_seq();
        assert_eq!(barrier, 1);
        // An already-satisfied barrier returns immediately.
        assert_eq!(
            client
                .latest_frame_after(0, Duration::from_millis(10))
                .await
                .unwrap()
                .frame_seq,
            1
        );

        // Frames published after the barrier wake the waiter.
        let publisher = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                publish_frame(&client.latest_frame, &client.frame_seq_tx, make_frame(2)).await;
            })
        };
        let started = tokio::time::Instant::now();
        let frame = client
            .latest_frame_after(barrier, Duration::from_secs(2))
            .await
            .expect("post-barrier frame");
        assert_eq!(frame.frame_seq, 2);
        assert_eq!(frame.pts_us, 2000);
        assert!(started.elapsed() < Duration::from_secs(1));
        publisher.await.unwrap();

        video_srv.abort();
        if let Ok(client) = Arc::try_unwrap(client) {
            client.close().await;
        }
    }

    #[tokio::test]
    async fn scrcpy_stream_client_decodes_real_h264_into_png_when_ffmpeg_present() {
        let Some(ffmpeg) = find_ffmpeg_bin() else {
            return;
        };
        // Generate a tiny 2-frame offline Annex-B H.264 stream (zero device, zero network)
        let enc = background_command(&ffmpeg)
            .args([
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=64x64:rate=10",
                "-frames:v",
                "3",
                "-c:v",
                "libx264",
                "-tune",
                "zerolatency",
                "-pix_fmt",
                "yuv420p",
                "-f",
                "h264",
                "pipe:1",
            ])
            .output()
            .await;
        let Ok(out) = enc else {
            return;
        };
        if !out.status.success() || out.stdout.is_empty() {
            return;
        }
        let h264_bytes = out.stdout;

        use tokio::net::TcpListener;
        let video_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();
        let control_addr = control_listener.local_addr().unwrap();

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let hs = build_mock_handshake("FfmpegLiveTest", SCRCPY_CODEC_ID_H264, 64, 64);
            sock.write_all(&hs).await.unwrap();

            let mut hdr = [0u8; 12];
            hdr[0..8].copy_from_slice(&((1u64 << 62) | 100_000u64).to_be_bytes());
            hdr[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&h264_bytes).await.unwrap();
            sock.flush().await.unwrap();
            // Close video socket to flush ffmpeg decoder pipe cleanly
        });

        let control_srv = tokio::spawn(async move {
            let (_sock, _) = control_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let client = ScrcpyStreamClient::connect_sockets_with_ffmpeg(
            video_addr,
            control_addr,
            Some(ffmpeg),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let frame = loop {
            if let Some(f) = client.latest_frame_png().await {
                break f;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Timed out waiting for decoded PNG frame; stats={:?}",
                client.stats().await
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        assert!(frame.png.starts_with(&PNG_MAGIC));
        assert_eq!(frame.width, 64);
        assert_eq!(frame.height, 64);
        assert!(frame.frame_seq >= 1);
        assert_eq!(frame.pts_us, 100_000);

        client.close().await;
        control_srv.abort();
        video_srv.await.unwrap();
    }

    #[tokio::test]
    async fn scrcpy_stream_zero_png_rawvideo_ffmpeg_decodes_rgb_and_lazily_encodes_png() {
        let Some(ffmpeg) = find_ffmpeg_bin() else {
            return;
        };
        let enc = background_command(&ffmpeg)
            .args([
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=64x48:rate=10",
                "-frames:v",
                "3",
                "-c:v",
                "libx264",
                "-tune",
                "zerolatency",
                "-pix_fmt",
                "yuv420p",
                "-f",
                "h264",
                "pipe:1",
            ])
            .output()
            .await;
        let Ok(out) = enc else {
            return;
        };
        if !out.status.success() || out.stdout.is_empty() {
            return;
        }
        let h264_bytes = out.stdout;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hs = build_mock_handshake("ZeroPng", SCRCPY_CODEC_ID_H264, 64, 48);
            sock.write_all(&hs).await.unwrap();
            let mut hdr = [0u8; 12];
            hdr[0..8].copy_from_slice(&((1u64 << 62) | 7_000u64).to_be_bytes());
            hdr[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&h264_bytes).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        });

        let stream = BoxedAdbStream::new(TcpStream::connect(addr).await.unwrap());
        let client = ScrcpyStreamClient::connect_streams_with_options(
            stream,
            None,
            Some(ffmpeg),
            &ScrcpyStreamOptions {
                decoder_preference: HardwareDecoderPreference::FfmpegSoftware,
                zero_png: true,
                ..Default::default()
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let rgb = client
            .latest_frame_rgb_after(0, Duration::from_secs(8))
            .await
            .unwrap_or_else(|| panic!("no rawvideo frame; tails={}", client.diagnostic_tails()));
        assert_eq!((rgb.width, rgb.height), (64, 48));
        assert_eq!(rgb.rgb.len(), 64 * 48 * 3);
        assert!(
            rgb.rgb.iter().any(|b| *b != 0),
            "decoded testsrc is not black"
        );
        assert_eq!(rgb.pts_us, 7_000);
        assert!(client.zero_png_active().await);
        let img = rgb.clone().into_rgb_image().expect("RgbImage");
        assert_eq!(img.dimensions(), (64, 48));

        // PNG is produced lazily from the raw slot, never by the ffmpeg pipe.
        let png = client
            .latest_frame_after(0, Duration::from_secs(2))
            .await
            .expect("lazy PNG");
        assert!(png.png.starts_with(&PNG_MAGIC));
        assert_eq!((png.width, png.height), (64, 48));
        let decoded = image::load_from_memory(&png.png).unwrap().to_rgb8();
        assert_eq!(decoded.dimensions(), (64, 48));
        assert!(client.latest_frame_png().await.is_some());
        client.close().await;
        srv.abort();
    }

    #[tokio::test]
    async fn scrcpy_stream_subscribe_nalus_fans_out_with_cached_config_replay() {
        use rusty_h264_common::YuvFrame;
        use rusty_h264_encoder::{Encoder, EncoderConfig};

        let mut enc = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
        let h264_bytes = enc.encode(&YuvFrame::black(48, 32));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let bytes = h264_bytes.clone();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hs = build_mock_handshake("NaluFanout", SCRCPY_CODEC_ID_H264, 48, 32);
            sock.write_all(&hs).await.unwrap();
            let header = |pts: u64, len: usize| {
                let mut hdr = [0u8; 12];
                hdr[0..8].copy_from_slice(&pts.to_be_bytes());
                hdr[8..12].copy_from_slice(&(len as u32).to_be_bytes());
                hdr
            };
            // First packet while nobody subscribes: refreshes only the late-join config cache.
            sock.write_all(&header(1_000, bytes.len())).await.unwrap();
            sock.write_all(&bytes).await.unwrap();
            sock.flush().await.unwrap();
            let _ = go_rx.await;
            sock.write_all(&header(2_000, bytes.len())).await.unwrap();
            sock.write_all(&bytes).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let stream = BoxedAdbStream::new(TcpStream::connect(addr).await.unwrap());
        let client = ScrcpyStreamClient::connect_streams_with_options(
            stream,
            None,
            None,
            &ScrcpyStreamOptions::default(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let chan = client.mpa_hub().channel(MPA_CHANNEL_VIDEO);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while chan.cached_config().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "config never cached"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(client.nalu_metrics().subscribers, 0);
        assert!(!client.nalu_metrics().active);

        let sub = client.subscribe_nalus();
        assert_eq!(client.nalu_metrics().subscribers, 1);
        assert!(client.nalu_metrics().active);
        let cfg = sub.recv_timeout(Duration::from_secs(1)).await.unwrap();
        assert!(cfg.is_config && !cfg.is_keyframe);
        assert_eq!(cfg.codec, MpaCodec::H264);
        assert!(inspect_annex_b(&cfg.data).has_sps);

        go_tx.send(()).unwrap();
        let key = sub.recv_timeout(Duration::from_secs(2)).await.unwrap();
        assert!(key.is_keyframe && !key.is_config);
        assert_eq!(key.pts_us, 2_000);
        assert_eq!(&key.data[..], &h264_bytes[..]);
        let m = client.nalu_metrics();
        assert_eq!(m.frames_published, 1);
        assert_eq!(m.bytes_published, h264_bytes.len() as u64);
        drop(sub);
        assert!(!client.nalu_metrics().active);
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn scrcpy_stream_uses_builtin_pure_rust_decoder_without_ffmpeg() {
        use rusty_h264_common::YuvFrame;
        use rusty_h264_encoder::{Encoder, EncoderConfig};

        let cfg = EncoderConfig::baseline(48, 32);
        let mut enc = Encoder::new(cfg).unwrap();
        let src = YuvFrame::black(48, 32);
        let h264_bytes = enc.encode(&src);

        let video_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let mut hs = Vec::new();
            hs.push(0u8);
            let mut name = [0u8; 64];
            name[..9].copy_from_slice(b"MockBuilt");
            hs.extend_from_slice(&name);
            hs.extend_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hs.extend_from_slice(&48u32.to_be_bytes());
            hs.extend_from_slice(&32u32.to_be_bytes());
            sock.write_all(&hs).await.unwrap();

            let mut hdr = [0u8; 12];
            hdr[0..8].copy_from_slice(&((1u64 << 62) | 77_000u64).to_be_bytes());
            hdr[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&h264_bytes).await.unwrap();
            sock.flush().await.unwrap();
        });

        let client = ScrcpyStreamClient::connect_video_only_with_ffmpeg(
            video_addr,
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        let frame = client
            .latest_frame_after(0, Duration::from_secs(3))
            .await
            .expect("built-in pure-Rust decoder should emit PNG frame without ffmpeg");
        assert!(frame.png.starts_with(&PNG_MAGIC));
        assert_eq!(frame.width, 48);
        assert_eq!(frame.height, 32);
        assert_eq!(frame.pts_us, 77_000);
        let st = client.stats().await;
        assert!(!st.ffmpeg_active);
        assert!(st.builtin_decoder_active);
        assert_eq!(st.frames_decoded, 1);

        client.close().await;
        video_srv.await.unwrap();
    }

    #[test]
    fn options_wire_codec_camera_and_serde_defaults() {
        use crate::media_codecs::CameraFacing;

        let empty_json: ScrcpyStreamOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(empty_json.codec, VideoCodec::H264);
        assert_eq!(
            empty_json.decoder_preference,
            HardwareDecoderPreference::Auto
        );
        assert_eq!(empty_json.camera, None);
        assert_eq!(empty_json.effective_codec(), VideoCodec::H264);

        let opts = ScrcpyStreamOptions {
            codec: VideoCodec::H265,
            decoder_preference: HardwareDecoderPreference::FfmpegVaapi,
            camera: Some(CameraStreamOptions {
                facing: Some(CameraFacing::Back),
                camera_id: Some("0".into()),
                size: Some("1920x1080".into()),
                fps: Some(60),
                aspect_ratio: None,
            }),
            ..Default::default()
        };
        let cmd = build_scrcpy_server_shell_cmd(0x99, &opts);
        assert!(cmd.contains("video_codec=h265"));
        assert!(cmd.contains("video_source=camera"));
        assert!(cmd.contains("camera_facing=back"));
        assert!(cmd.contains("camera_id=0"));
        assert!(cmd.contains("camera_size=1920x1080"));
        assert!(cmd.contains("camera_fps=60"));

        let av1_opts = ScrcpyStreamOptions {
            codec: VideoCodec::Av1,
            ..Default::default()
        };
        assert!(build_scrcpy_server_shell_cmd(0x11, &av1_opts).contains("video_codec=av1"));
    }

    #[tokio::test]
    async fn scrcpy_demux_inspects_h265_and_av1_packets_and_enforces_decoder_policy() {
        use tokio::net::TcpListener;

        // 1. H.265 / AV1 without ffmpeg fail closed with FFMPEG_UNAVAILABLE, PureRustH264 rejects H.265.
        let (a_stream, _b_stream) = tokio::io::duplex(64);
        let err = ScrcpyStreamClient::connect_streams_with_options(
            BoxedAdbStream::new(a_stream),
            None,
            None,
            &ScrcpyStreamOptions {
                codec: VideoCodec::H265,
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.code(), "FFMPEG_UNAVAILABLE");

        let (a_stream2, _b_stream2) = tokio::io::duplex(64);
        let err2 = ScrcpyStreamClient::connect_streams_with_options(
            BoxedAdbStream::new(a_stream2),
            None,
            Some(PathBuf::from("/usr/bin/ffmpeg")),
            &ScrcpyStreamOptions {
                codec: VideoCodec::H265,
                decoder_preference: HardwareDecoderPreference::PureRustH264,
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err2.code(), "UNSUPPORTED_CODEC");

        // 2. H.264 with Auto + fake ffmpeg path selects pure-Rust built-in decoder (no ffmpeg spawn).
        {
            use rusty_h264_common::YuvFrame;
            use rusty_h264_encoder::{Encoder, EncoderConfig};
            let mut enc = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
            let h264_bytes = enc.encode(&YuvFrame::black(48, 32));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let hs = build_mock_handshake("AutoPureRust", SCRCPY_CODEC_ID_H264, 48, 32);
                sock.write_all(&hs).await.unwrap();
                let mut hdr = [0u8; 12];
                hdr[0..8].copy_from_slice(&5_000u64.to_be_bytes());
                hdr[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
                sock.write_all(&hdr).await.unwrap();
                sock.write_all(&h264_bytes).await.unwrap();
                sock.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
            let stream = BoxedAdbStream::new(TcpStream::connect(addr).await.unwrap());
            let client = ScrcpyStreamClient::connect_streams_with_options(
                stream,
                None,
                Some(PathBuf::from("/nonexistent/ffmpeg")),
                &ScrcpyStreamOptions::default(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let frame = client
                .latest_frame_after(0, Duration::from_secs(2))
                .await
                .expect("Auto H264 uses pure-Rust decoder");
            assert_eq!((frame.width, frame.height), (48, 32));
            let st = client.stats().await;
            assert!(st.builtin_decoder_active);
            assert!(!st.ffmpeg_active);
            assert!(st.config_packets_received >= 1);
            assert!(st.keyframes_received >= 1);
            client.close().await;
            srv.await.unwrap();
        }

        // 3. H.265 demux inspects VPS(32)/SPS(33)/PPS(34) and IDR(19) even without header bits.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let hs = build_mock_handshake("HevcPhone", SCRCPY_CODEC_ID_H265, 1080, 2400);
                sock.write_all(&hs).await.unwrap();

                // VPS(32 -> 0x40), SPS(33 -> 0x42), PPS(34 -> 0x44)
                let cfg = [
                    0u8, 0, 0, 1, 0x40, 0x01, 0x0C, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 0, 1, 0x44,
                    0x01, 0xC0,
                ];
                let mut hdr1 = [0u8; 12];
                hdr1[0..8].copy_from_slice(&1_000u64.to_be_bytes()); // note: header bits 62/61 unset!
                hdr1[8..12].copy_from_slice(&(cfg.len() as u32).to_be_bytes());
                sock.write_all(&hdr1).await.unwrap();
                sock.write_all(&cfg).await.unwrap();

                // IDR_W_RADL (19 -> 0x26)
                let idr = [0u8, 0, 0, 1, 0x26, 0x01, 0xAF];
                let mut hdr2 = [0u8; 12];
                hdr2[0..8].copy_from_slice(&2_000u64.to_be_bytes());
                hdr2[8..12].copy_from_slice(&(idr.len() as u32).to_be_bytes());
                sock.write_all(&hdr2).await.unwrap();
                sock.write_all(&idr).await.unwrap();
                sock.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
            let stream = BoxedAdbStream::new(TcpStream::connect(addr).await.unwrap());
            let client = ScrcpyStreamClient::connect_streams_with_ffmpeg(
                stream,
                None,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let st = client.stats().await;
                if st.packets_received >= 2 {
                    assert_eq!(st.codec, "h265");
                    assert_eq!(st.config_packets_received, 1);
                    assert_eq!(st.keyframes_received, 1);
                    assert_eq!(st.vps_packets_received, 1);
                    assert_eq!(st.sps_packets_received, 1);
                    assert_eq!(st.pps_packets_received, 1);
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            client.close().await;
            srv.await.unwrap();
        }

        // 4. AV1 demux inspects OBU_SEQUENCE_HEADER (1) and KEY_FRAME OBU_FRAME (6) without header bits.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let hs = build_mock_handshake("Av1Phone", SCRCPY_CODEC_ID_AV1, 1080, 2400);
                sock.write_all(&hs).await.unwrap();

                // OBU_SEQUENCE_HEADER: (1 << 3) | 0x02 = 0x0A, size = 2, payload = [0x01, 0x02]
                // OBU_FRAME (6 -> (6 << 3) | 0x02 = 0x32), size = 2, payload = [0x00 (KEY_FRAME), 0x55]
                let pkt1 = [0x0Au8, 0x02, 0x01, 0x02, 0x32, 0x02, 0x00, 0x55];
                let mut hdr1 = [0u8; 12];
                hdr1[0..8].copy_from_slice(&10_000u64.to_be_bytes());
                hdr1[8..12].copy_from_slice(&(pkt1.len() as u32).to_be_bytes());
                sock.write_all(&hdr1).await.unwrap();
                sock.write_all(&pkt1).await.unwrap();

                // Non-keyframe INTER_FRAME: OBU_FRAME 0x32, size = 2, payload = [0x20 (frame_type=1), 0x11]
                let pkt2 = [0x32u8, 0x02, 0x20, 0x11];
                let mut hdr2 = [0u8; 12];
                hdr2[0..8].copy_from_slice(&20_000u64.to_be_bytes());
                hdr2[8..12].copy_from_slice(&(pkt2.len() as u32).to_be_bytes());
                sock.write_all(&hdr2).await.unwrap();
                sock.write_all(&pkt2).await.unwrap();
                sock.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            });
            let stream = BoxedAdbStream::new(TcpStream::connect(addr).await.unwrap());
            let client = ScrcpyStreamClient::connect_streams_with_ffmpeg(
                stream,
                None,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let st = client.stats().await;
                if st.packets_received >= 2 {
                    assert_eq!(st.codec, "av1");
                    assert_eq!(st.config_packets_received, 1);
                    assert_eq!(st.sequence_headers_received, 1);
                    assert_eq!(st.keyframes_received, 1);
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            client.close().await;
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn scrcpy_v3_legacy_handshake_decodes_v3_config_bit63_and_keyframe_bit62() {
        use tokio::net::TcpListener;

        let video_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = video_listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            // Official scrcpy v3.3.4 sends the 77-byte legacy handshake (v5_framing = false).
            let hs = build_mock_handshake("ScrcpyV3", SCRCPY_CODEC_ID_H264, 1080, 2400);
            sock.write_all(&hs).await.unwrap();

            // Packet #1: v3 CONFIG flag is bit 63 (0x8000_0000_0000_0000) WITH payload bytes!
            let sps_pps = b"\x00\x00\x00\x01\x67\x42\x00\x1e\x00\x00\x00\x01\x68\xce\x06\xe2";
            let mut h1 = [0u8; 12];
            h1[0..8].copy_from_slice(&(1u64 << 63).to_be_bytes());
            h1[8..12].copy_from_slice(&(sps_pps.len() as u32).to_be_bytes());
            sock.write_all(&h1).await.unwrap();
            sock.write_all(sps_pps).await.unwrap();

            // Packet #2: v3 KEY_FRAME flag is bit 62 (0x4000_0000_0000_0000 | pts).
            let idr = b"\x00\x00\x00\x01\x65\x88\x84\x00\x11";
            let mut h2 = [0u8; 12];
            h2[0..8].copy_from_slice(&((1u64 << 62) | 12_345u64).to_be_bytes());
            h2[8..12].copy_from_slice(&(idr.len() as u32).to_be_bytes());
            sock.write_all(&h2).await.unwrap();
            sock.write_all(idr).await.unwrap();

            // Packet #3: inline SPS/PPS + P-slice (must NOT be misclassified as config-only).
            let mixed_p = b"\x00\x00\x00\x01\x67\x42\x00\x1e\x00\x00\x00\x01\x41\x9a\x00\x10";
            let mut h3 = [0u8; 12];
            h3[0..8].copy_from_slice(&24_690u64.to_be_bytes());
            h3[8..12].copy_from_slice(&(mixed_p.len() as u32).to_be_bytes());
            sock.write_all(&h3).await.unwrap();
            sock.write_all(mixed_p).await.unwrap();
            sock.flush().await.unwrap();
            // Close socket to verify mpa_video closes on EOF.
        });

        let client =
            ScrcpyStreamClient::connect_video_only_with_ffmpeg(addr, None, Duration::from_secs(2))
                .await
                .unwrap();
        assert!(!client.meta().v5_framing);
        let sub = client.subscribe_nalus();

        // Wait for EOF to close the MPA channel cleanly without hanging.
        let mut units = Vec::new();
        while let Some(u) = sub.recv_timeout(Duration::from_secs(2)).await {
            units.push(u);
        }
        assert!(
            client.nalu_metrics().closed,
            "mpa_video must close when video_task reaches EOF"
        );
        let st = client.stats().await;
        assert_eq!(
            st.session_resizes, 0,
            "v3 CONFIG packet must not parse as v5 Session"
        );
        assert_eq!(st.packets_received, 3);
        assert_eq!(st.keyframes_received, 1);
        assert_eq!(st.last_pts_us, 24_690);
        // Verify mixed SPS+P packet is never classified as config-only.
        for u in &units {
            if u.pts_us == 24_690 {
                assert!(!u.is_config);
                assert!(!u.is_keyframe);
            }
        }
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn scrcpy_mpa_demand_idr_triggers_reset_video_on_static_screen_and_close_ends_sub() {
        use tokio::net::TcpListener;

        let video_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();
        let control_addr = control_listener.local_addr().unwrap();

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let hs = build_mock_handshake("StaticScreen", SCRCPY_CODEC_ID_H264, 720, 1280);
            sock.write_all(&hs).await.unwrap();
            sock.flush().await.unwrap();
            // Hold open without sending any video frames (completely static screen).
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let control_srv = tokio::spawn(async move {
            let (mut sock, _) = control_listener.accept().await.unwrap();
            let mut b1 = [0u8; 1];
            sock.read_exact(&mut b1).await.unwrap();
            let mut b2 = [0u8; 1];
            sock.read_exact(&mut b2).await.unwrap();
            (b1[0], b2[0])
        });

        let client = ScrcpyStreamClient::connect_sockets_with_ffmpeg(
            video_addr,
            control_addr,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        // 1. Subscribing directly on the MPA channel (like MpaVideoBridge does) triggers RESET_VIDEO.
        let ch = client.mpa_hub().channel(MPA_CHANNEL_VIDEO);
        let sub = ch.subscribe();
        // 2. Explicit request_idr() triggers a second RESET_VIDEO even with zero frames arriving.
        tokio::time::sleep(Duration::from_millis(40)).await;
        ch.request_idr();

        let (pkt1, pkt2) = tokio::time::timeout(Duration::from_secs(2), control_srv)
            .await
            .expect("RESET_VIDEO packets should arrive promptly")
            .unwrap();
        assert_eq!(pkt1, TYPE_RESET_VIDEO);
        assert_eq!(pkt2, TYPE_RESET_VIDEO);

        // Closing the client must close all MPA channels so subscribers wake with None.
        client.close().await;
        assert!(sub.recv_timeout(Duration::from_secs(1)).await.is_none());
        video_srv.abort();
    }

    #[test]
    fn parse_device_message_rejects_oversized_clipboard_and_server_version_is_sanitized() {
        let mut huge = vec![DEVICE_MSG_CLIPBOARD];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = parse_device_message(&huge).unwrap_err();
        assert_eq!(err.code(), "SCRCPY_INVALID_MESSAGE");

        let mut over_cap = vec![DEVICE_MSG_CLIPBOARD];
        over_cap.extend_from_slice(&((MAX_DEVICE_CLIPBOARD_BYTES as u32) + 1).to_be_bytes());
        let err2 = parse_device_message(&over_cap).unwrap_err();
        assert_eq!(err2.code(), "SCRCPY_INVALID_MESSAGE");

        assert_eq!(sanitize_scrcpy_server_version("3.3.4"), "3.3.4");
        assert_eq!(
            sanitize_scrcpy_server_version("3.3.4; id"),
            SCRCPY_SERVER_VERSION
        );
        assert_eq!(sanitize_scrcpy_server_version(""), SCRCPY_SERVER_VERSION);
        let opts = ScrcpyStreamOptions {
            server_version: "3.3.4$(reboot)".into(),
            ..ScrcpyStreamOptions::default()
        };
        let cmd = build_scrcpy_server_shell_cmd(1, &opts);
        assert!(!cmd.contains("reboot"));
        assert!(cmd.contains(SCRCPY_SERVER_VERSION));
    }

    #[tokio::test]
    async fn latest_frame_after_fails_fast_when_stream_closes() {
        let video_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();

        // Mock server sends a valid legacy 77B handshake and immediately closes the video socket
        // (simulating an OEM MediaCodec configure crash right after handshake).
        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let mut hs = [0u8; 77];
            hs[1..10].copy_from_slice(b"MockPhone");
            hs[65..69].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hs[69..73].copy_from_slice(&720u32.to_be_bytes());
            hs[73..77].copy_from_slice(&1280u32.to_be_bytes());
            sock.write_all(&hs).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client = ScrcpyStreamClient::connect_video_only_with_ffmpeg(
            video_addr,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let started = std::time::Instant::now();
        let frame = client.latest_frame_after(0, Duration::from_secs(5)).await;
        let elapsed = started.elapsed();
        assert!(frame.is_none());
        assert!(
            elapsed < Duration::from_millis(500),
            "expected fail-fast on closed stream, waited {:?}",
            elapsed
        );
        assert!(client.nalu_metrics().closed);

        let started_rgb = std::time::Instant::now();
        let rgb = client
            .latest_frame_rgb_after(0, Duration::from_secs(5))
            .await;
        assert!(rgb.is_none());
        assert!(started_rgb.elapsed() < Duration::from_millis(200));

        client.close().await;
        video_srv.await.unwrap();
    }
}
