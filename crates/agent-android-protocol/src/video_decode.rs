//! 100% Pure-Rust built-in H.264 Annex-B video decoder, YUV420p -> RGB24 -> PNG converter,
//! and NAL splitter (zero external `ffmpeg` binary, zero C/C++ libraries).
//!
//! Uses `rusty_h264-decoder` (`#![forbid(unsafe_code)]`, BSD-2-Clause) + `image` PNG encoding
//! so live `ScrcpyStreamClient` video frame decoding works out of the box even when `ffmpeg`
//! is not installed on the host.

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::Duration;

use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::{ColorType, ImageEncoder};
use rusty_h264_common::YuvFrame;
use rusty_h264_decoder::Decoder as H264Decoder;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::error::{ProtocolError, ProtocolResult};

/// H.264 Annex-B NAL unit classification (byte 0 `& 0x1F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NalUnitKind {
    NonIdrSlice,
    IdrSlice,
    Sei,
    Sps,
    Pps,
    Aud,
    Other(u8),
}

impl NalUnitKind {
    pub fn from_nal_header(byte0: u8) -> Self {
        match byte0 & 0x1F {
            1 => Self::NonIdrSlice,
            5 => Self::IdrSlice,
            6 => Self::Sei,
            7 => Self::Sps,
            8 => Self::Pps,
            9 => Self::Aud,
            other => Self::Other(other),
        }
    }
}

/// Borrowed slice of a single Annex-B NAL unit (without the leading start code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnexBNal<'a> {
    pub kind: NalUnitKind,
    pub start_code_len: usize,
    pub payload: &'a [u8],
}

/// Summary flags detected in an Annex-B byte buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnnexBInfo {
    pub nal_count: usize,
    pub has_sps: bool,
    pub has_pps: bool,
    pub has_idr: bool,
    pub has_non_idr: bool,
}

/// Split an H.264 Annex-B byte stream into individual NAL units, handling both 3-byte
/// (`00 00 01`) and 4-byte (`00 00 00 01`) start codes.
pub fn split_annex_b_nals(data: &[u8]) -> Vec<AnnexBNal<'_>> {
    let mut nals = Vec::new();
    let mut i = 0usize;
    let mut cur_start: Option<(usize, usize)> = None;

    while i < data.len() {
        let sc_len = if i + 4 <= data.len() && data[i..i + 4] == [0, 0, 0, 1] {
            4
        } else if i + 3 <= data.len() && data[i..i + 3] == [0, 0, 1] {
            3
        } else {
            0
        };

        if sc_len > 0 {
            if let Some((nal_start, prev_sc_len)) = cur_start {
                let payload = trim_trailing_zero_bytes(&data[nal_start..i]);
                if !payload.is_empty() {
                    nals.push(AnnexBNal {
                        kind: NalUnitKind::from_nal_header(payload[0]),
                        start_code_len: prev_sc_len,
                        payload,
                    });
                }
            }
            cur_start = Some((i + sc_len, sc_len));
            i += sc_len;
        } else {
            i += 1;
        }
    }

    if let Some((nal_start, prev_sc_len)) = cur_start {
        if nal_start < data.len() {
            let payload = &data[nal_start..];
            if !payload.is_empty() {
                nals.push(AnnexBNal {
                    kind: NalUnitKind::from_nal_header(payload[0]),
                    start_code_len: prev_sc_len,
                    payload,
                });
            }
        }
    }
    nals
}

fn trim_trailing_zero_bytes(mut s: &[u8]) -> &[u8] {
    while s.last() == Some(&0) {
        s = &s[..s.len() - 1];
    }
    s
}

/// Inspect an Annex-B packet for SPS / PPS / IDR / P-slice NAL units.
pub fn inspect_annex_b(data: &[u8]) -> AnnexBInfo {
    let nals = split_annex_b_nals(data);
    let mut info = AnnexBInfo {
        nal_count: nals.len(),
        ..AnnexBInfo::default()
    };
    for nal in nals {
        match nal.kind {
            NalUnitKind::Sps => info.has_sps = true,
            NalUnitKind::Pps => info.has_pps = true,
            NalUnitKind::IdrSlice => info.has_idr = true,
            NalUnitKind::NonIdrSlice => info.has_non_idr = true,
            _ => {}
        }
    }
    info
}

/// Convert planar YUV420p (`I420`) into tightly packed RGB24 using BT.601 studio-swing math.
pub fn yuv420p_to_rgb24(
    y: &[u8],
    u: &[u8],
    v: &[u8],
    width: u32,
    height: u32,
    y_stride: usize,
    uv_stride: usize,
) -> ProtocolResult<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 {
        return Err(ProtocolError::coded(
            "VIDEO_DECODE_ERROR",
            "Cannot convert zero-sized YUV420p frame.",
        ));
    }
    if y_stride < w || uv_stride < w.div_ceil(2) {
        return Err(ProtocolError::coded(
            "VIDEO_DECODE_ERROR",
            "YUV420p stride smaller than frame width.",
        ));
    }
    let req_y = (h - 1) * y_stride + w;
    let cw = w.div_ceil(2);
    let ch = h.div_ceil(2);
    let req_uv = (ch - 1) * uv_stride + cw;
    if y.len() < req_y || u.len() < req_uv || v.len() < req_uv {
        return Err(ProtocolError::coded(
            "VIDEO_DECODE_ERROR",
            "YUV420p plane buffer smaller than declared geometry.",
        ));
    }

    let mut rgb = vec![0u8; w * h * 3];
    for row in 0..h {
        let y_row = &y[row * y_stride..row * y_stride + w];
        let uv_row = (row / 2) * uv_stride;
        let u_row = &u[uv_row..uv_row + cw];
        let v_row = &v[uv_row..uv_row + cw];
        let dst_row = &mut rgb[row * w * 3..(row + 1) * w * 3];

        for col in 0..w {
            let c = i32::from(y_row[col]) - 16;
            let d = i32::from(u_row[col / 2]) - 128;
            let e = i32::from(v_row[col / 2]) - 128;
            let r = ((298 * c + 409 * e + 128) >> 8).clamp(0, 255) as u8;
            let g = ((298 * c - 100 * d - 208 * e + 128) >> 8).clamp(0, 255) as u8;
            let b = ((298 * c + 516 * d + 128) >> 8).clamp(0, 255) as u8;
            let base = col * 3;
            dst_row[base] = r;
            dst_row[base + 1] = g;
            dst_row[base + 2] = b;
        }
    }
    Ok(rgb)
}

/// Convert planar YUV420p (`I420`) directly into a fast-encoded PNG byte buffer.
pub fn yuv420p_to_png(
    y: &[u8],
    u: &[u8],
    v: &[u8],
    width: u32,
    height: u32,
    y_stride: usize,
    uv_stride: usize,
) -> ProtocolResult<Vec<u8>> {
    let rgb = yuv420p_to_rgb24(y, u, v, width, height, y_stride, uv_stride)?;
    rgb24_to_png(&rgb, width, height)
}

/// Fast-encode tightly packed RGB24 into PNG (lazy fallback for consumers that still need PNG).
pub fn rgb24_to_png(rgb: &[u8], width: u32, height: u32) -> ProtocolResult<Vec<u8>> {
    if rgb.len() != width as usize * height as usize * 3 {
        return Err(ProtocolError::coded(
            "PNG_ENCODE_ERROR",
            "RGB24 buffer length does not match width*height*3.",
        ));
    }
    let mut png = Vec::with_capacity((width as usize * height as usize) / 2);
    let encoder =
        PngEncoder::new_with_quality(Cursor::new(&mut png), CompressionType::Fast, PngFilter::Sub);
    encoder
        .write_image(rgb, width, height, ColorType::Rgb8.into())
        .map_err(|e| ProtocolError::coded("PNG_ENCODE_ERROR", format!("PNG encode failed: {e}")))?;
    Ok(png)
}

fn encode_yuv_frame_png(frame: &YuvFrame) -> ProtocolResult<DecodedVideoFrame> {
    let width = frame.width as u32;
    let height = frame.height as u32;
    let y_stride = frame.width;
    let uv_stride = frame.width.div_ceil(2);
    let png = yuv420p_to_png(
        &frame.y, &frame.u, &frame.v, width, height, y_stride, uv_stride,
    )?;
    Ok(DecodedVideoFrame { png, width, height })
}

/// Decoded video frame produced by [`BuiltInVideoDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVideoFrame {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Pure-Rust built-in Annex-B video decoder (H.264 via `rusty_h264-decoder`) requiring zero
/// external `ffmpeg` binary or C/C++ libraries.
///
/// Hardened for real Android streams:
/// * a changed SPS (resolution / profile / session change) resets the decoder and drops
///   every slice until the next IDR keyframe;
/// * a decode error (or decoder panic) resets the decoder and waits for the next IDR instead
///   of emitting corrupted P-frames;
/// * everything dropped while waiting is counted (`dropped_waiting_idr`), never silent.
pub struct BuiltInVideoDecoder {
    codec: String,
    decoder: H264Decoder,
    sps_pps_prefix: Vec<u8>,
    sps_raw: Vec<u8>,
    awaiting_idr: bool,
    dropped_waiting_idr: u64,
    resets: u64,
}

impl BuiltInVideoDecoder {
    /// Create a pure-Rust decoder for `codec` (currently `"h264"`).
    pub fn new(codec: &str) -> ProtocolResult<Self> {
        let normalized = codec.trim().to_ascii_lowercase();
        if normalized != "h264" {
            return Err(ProtocolError::with_hint(
                "VIDEO_CODEC_UNSUPPORTED",
                format!(
                    "Built-in pure-Rust decoder supports `h264`; codec `{codec}` requires host `ffmpeg`."
                ),
                "Use `video_codec = \"h264\"` (default) or install `ffmpeg` on PATH.",
            ));
        }
        Ok(Self {
            codec: normalized,
            decoder: H264Decoder::new(),
            sps_pps_prefix: Vec::new(),
            sps_raw: Vec::new(),
            awaiting_idr: false,
            dropped_waiting_idr: 0,
            resets: 0,
        })
    }

    pub fn codec(&self) -> &str {
        &self.codec
    }

    /// Returns `true` when the built-in pure-Rust decoder supports `codec`.
    pub fn supports_codec(codec: &str) -> bool {
        codec.trim().eq_ignore_ascii_case("h264")
    }

    /// `true` while slices are being discarded until the next IDR keyframe.
    pub fn awaiting_idr(&self) -> bool {
        self.awaiting_idr
    }

    /// Number of slice packets discarded while waiting for an IDR keyframe.
    pub fn dropped_waiting_idr(&self) -> u64 {
        self.dropped_waiting_idr
    }

    /// Number of decoder resets (SPS change, decode error, explicit [`Self::reset`]).
    pub fn resets(&self) -> u64 {
        self.resets
    }

    /// Reset the underlying decoder (fresh reference state), re-prime it with the cached
    /// SPS/PPS and wait for the next IDR keyframe before emitting frames again.
    pub fn reset(&mut self) {
        self.decoder = H264Decoder::new();
        self.awaiting_idr = true;
        self.resets += 1;
        if !self.sps_pps_prefix.is_empty() {
            let prefix = self.sps_pps_prefix.clone();
            let _ = self.decode_guarded(&prefix);
        }
    }

    fn decode_guarded(&mut self, data: &[u8]) -> ProtocolResult<Option<YuvFrame>> {
        let decoder = &mut self.decoder;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decoder.decode(data))) {
            Ok(Ok(frame)) => Ok(frame),
            Ok(Err(err)) => Err(ProtocolError::coded(
                "VIDEO_DECODE_ERROR",
                format!("Pure-Rust H.264 decode error: {err:?}"),
            )),
            Err(_) => Err(ProtocolError::coded(
                "VIDEO_DECODE_ERROR",
                "Pure-Rust H.264 decoder panicked on a malformed packet.",
            )),
        }
    }

    /// Feed one scrcpy Annex-B config or media packet and return any decoded PNG frames.
    pub fn push_packet(&mut self, annex_b: &[u8]) -> ProtocolResult<Vec<DecodedVideoFrame>> {
        self.push_packet_raw(annex_b)?
            .iter()
            .map(encode_yuv_frame_png)
            .collect()
    }

    /// Feed one Annex-B packet and return raw decoded YUV420p frames (no PNG encoding).
    pub fn push_packet_raw(&mut self, annex_b: &[u8]) -> ProtocolResult<Vec<YuvFrame>> {
        if annex_b.is_empty() {
            return Ok(Vec::new());
        }

        let nals = split_annex_b_nals(annex_b);
        if nals.is_empty() {
            return Ok(Vec::new());
        }

        // Cache latest SPS/PPS so config-only packets prime the decoder and IDR packets
        // always have valid parameter sets even after a decoder reset.
        let mut new_config = Vec::new();
        let mut new_sps: Option<&[u8]> = None;
        let mut has_slice = false;
        for nal in &nals {
            match nal.kind {
                NalUnitKind::Sps | NalUnitKind::Pps => {
                    new_config.extend_from_slice(&[0, 0, 0, 1]);
                    new_config.extend_from_slice(nal.payload);
                    if nal.kind == NalUnitKind::Sps {
                        new_sps = Some(nal.payload);
                    }
                }
                NalUnitKind::IdrSlice | NalUnitKind::NonIdrSlice => {
                    has_slice = true;
                }
                _ => {}
            }
        }
        if let Some(sps) = new_sps {
            if !self.sps_raw.is_empty() && self.sps_raw != sps {
                // Resolution / profile / session change: drop reference state and wait for IDR.
                self.decoder = H264Decoder::new();
                self.awaiting_idr = true;
                self.resets += 1;
            }
            self.sps_raw = sps.to_vec();
        }
        if !new_config.is_empty() {
            self.sps_pps_prefix = new_config;
        }

        if !has_slice {
            // Feed parameter sets so Decoder registers SPS/PPS internally; ignore None frame.
            let _ = self.decode_guarded(annex_b);
            return Ok(Vec::new());
        }

        let info = inspect_annex_b(annex_b);
        if self.awaiting_idr {
            if !info.has_idr {
                self.dropped_waiting_idr += 1;
                return Ok(Vec::new());
            }
            self.awaiting_idr = false;
        }
        let needs_prefix = (!info.has_sps || !info.has_pps) && !self.sps_pps_prefix.is_empty();
        let decoded = if needs_prefix && info.has_idr {
            let mut combined = Vec::with_capacity(self.sps_pps_prefix.len() + annex_b.len());
            combined.extend_from_slice(&self.sps_pps_prefix);
            combined.extend_from_slice(annex_b);
            self.decode_guarded(&combined)
        } else {
            self.decode_guarded(annex_b)
        };

        match decoded {
            Ok(Some(yuv)) => Ok(vec![yuv]),
            Ok(None) => Ok(Vec::new()),
            Err(err) => {
                self.reset();
                Err(err)
            }
        }
    }
}

/// Maximum queued packets between the demux loop and the decode thread.
pub const VIDEO_DECODE_QUEUE_DEPTH: usize = 8;

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Raw (not yet PNG-encoded) latest decoded frame held in the latest-wins slot.
#[derive(Debug, Clone)]
pub struct RawVideoFrame {
    pub seq: u64,
    pub pts_us: u64,
    pub captured_at_ms: u64,
    pub yuv: Arc<YuvFrame>,
}

impl RawVideoFrame {
    pub fn width(&self) -> u32 {
        self.yuv.width as u32
    }

    pub fn height(&self) -> u32 {
        self.yuv.height as u32
    }

    /// Convert to tightly packed RGB24.
    pub fn to_rgb24(&self) -> ProtocolResult<Vec<u8>> {
        yuv420p_to_rgb24(
            &self.yuv.y,
            &self.yuv.u,
            &self.yuv.v,
            self.width(),
            self.height(),
            self.yuv.width,
            self.yuv.width.div_ceil(2),
        )
    }
}

/// Lazily PNG-encoded frame returned by [`VideoDecodeWorker::latest_frame_png`].
#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub png: Arc<Vec<u8>>,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub pts_us: u64,
    pub captured_at_ms: u64,
}

/// RGB24 frame returned by [`VideoDecodeWorker::latest_frame_rgb`].
#[derive(Debug, Clone)]
pub struct RgbVideoFrame {
    pub rgb: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub pts_us: u64,
    pub captured_at_ms: u64,
}

/// Snapshot of decode-thread counters (explicit error accounting, never silent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoDecodeStats {
    pub frames_decoded: u64,
    pub decode_errors: u64,
    pub frames_dropped: u64,
    pub decoder_resets: u64,
    pub awaiting_idr: bool,
    pub needs_keyframe: bool,
    pub width: u32,
    pub height: u32,
    pub last_error: Option<String>,
}

enum DecodeItem {
    Packet { pts_us: u64, data: Vec<u8> },
    Reset,
    Gap,
}

struct DecodeQueue {
    items: VecDeque<DecodeItem>,
    stopped: bool,
}

struct DecodeShared {
    queue: StdMutex<DecodeQueue>,
    cv: Condvar,
    slot: StdMutex<Option<RawVideoFrame>>,
    png_cache: StdMutex<Option<(u64, Arc<Vec<u8>>)>>,
    frames_decoded: AtomicU64,
    decode_errors: AtomicU64,
    frames_dropped: AtomicU64,
    resets: AtomicU64,
    awaiting_idr: AtomicBool,
    needs_keyframe: AtomicBool,
    width: AtomicU32,
    height: AtomicU32,
    last_error: StdMutex<Option<String>>,
    seq_tx: Arc<watch::Sender<u64>>,
}

/// Cloneable handle into a [`VideoDecodeWorker`]'s per-sequence lazy PNG cache so async callers
/// can run first-time PNG encoding on `spawn_blocking` without holding the worker mutex while
/// still hitting the cache in O(1) on subsequent reads of the same frame sequence.
#[derive(Clone)]
pub struct VideoPngCacheHandle {
    shared: Arc<DecodeShared>,
}

impl VideoPngCacheHandle {
    /// Return the cached PNG for `frame.seq` if already encoded (zero CPU), otherwise encode once
    /// and populate the cache.
    pub fn encode_png(&self, frame: &RawVideoFrame) -> ProtocolResult<EncodedVideoFrame> {
        encode_raw_frame_png(&self.shared, frame)
    }

    /// Return the cached PNG for `frame` without encoding (`None` on cache miss).
    pub fn cached_png(&self, frame: &RawVideoFrame) -> Option<EncodedVideoFrame> {
        let guard = self
            .shared
            .png_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let png = guard
            .as_ref()
            .filter(|(seq, _)| *seq == frame.seq)
            .map(|(_, png)| Arc::clone(png))?;
        Some(EncodedVideoFrame {
            png,
            width: frame.width(),
            height: frame.height(),
            seq: frame.seq,
            pts_us: frame.pts_us,
            captured_at_ms: frame.captured_at_ms,
        })
    }
}

/// H.264 decode running on a dedicated `std::thread` (never on the tokio demux loop) with a
/// bounded packet queue, a latest-wins raw frame slot and **lazy** PNG encoding (a PNG is
/// encoded only when a caller asks for [`Self::latest_frame_png`]).
pub struct VideoDecodeWorker {
    shared: Arc<DecodeShared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl VideoDecodeWorker {
    /// Spawn the decode thread for `codec`. `seq_tx` (optional) is notified with the frame
    /// sequence number on every decoded frame so async callers can await post-action frames.
    pub fn spawn(codec: &str, seq_tx: Option<Arc<watch::Sender<u64>>>) -> ProtocolResult<Self> {
        let decoder = BuiltInVideoDecoder::new(codec)?;
        let seq_tx = seq_tx.unwrap_or_else(|| Arc::new(watch::channel(0u64).0));
        let shared = Arc::new(DecodeShared {
            queue: StdMutex::new(DecodeQueue {
                items: VecDeque::new(),
                stopped: false,
            }),
            cv: Condvar::new(),
            slot: StdMutex::new(None),
            png_cache: StdMutex::new(None),
            frames_decoded: AtomicU64::new(0),
            decode_errors: AtomicU64::new(0),
            frames_dropped: AtomicU64::new(0),
            resets: AtomicU64::new(0),
            awaiting_idr: AtomicBool::new(false),
            needs_keyframe: AtomicBool::new(false),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            last_error: StdMutex::new(None),
            seq_tx,
        });
        let thread_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("agent-android-h264".into())
            .spawn(move || decode_thread_main(thread_shared, decoder))
            .map_err(ProtocolError::from)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// Queue one Annex-B packet (non-blocking). When the bounded queue is full the stale
    /// slice packets are discarded (counted in `frames_dropped`) and a gap marker forces the
    /// decoder to reset and wait for an IDR keyframe.
    pub fn submit(&self, pts_us: u64, data: Vec<u8>) {
        let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.stopped {
            return;
        }
        if q.items.len() >= VIDEO_DECODE_QUEUE_DEPTH {
            let before = q.items.len();
            q.items.retain(|item| match item {
                DecodeItem::Packet { data, .. } => {
                    let info = inspect_annex_b(data);
                    info.has_sps || info.has_pps
                }
                _ => false,
            });
            let dropped = before - q.items.len();
            self.shared
                .frames_dropped
                .fetch_add(dropped as u64, Ordering::Relaxed);
            q.items.push_back(DecodeItem::Gap);
            self.shared.needs_keyframe.store(true, Ordering::Relaxed);
        }
        q.items.push_back(DecodeItem::Packet { pts_us, data });
        drop(q);
        self.shared.cv.notify_one();
    }

    /// Reset the decoder (session / resolution change) and wait for the next IDR keyframe.
    pub fn reset(&self) {
        let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.stopped {
            return;
        }
        q.items.push_back(DecodeItem::Reset);
        drop(q);
        self.shared.needs_keyframe.store(true, Ordering::Relaxed);
        self.shared.cv.notify_one();
    }

    /// `true` while the decoder is waiting for an IDR keyframe (callers should then request a
    /// sync frame from the encoder, e.g. scrcpy `reset_video` / helper `request_sync`).
    pub fn needs_keyframe(&self) -> bool {
        self.shared.needs_keyframe.load(Ordering::Relaxed)
    }

    /// Sequence number of the latest decoded frame (`0` before the first frame).
    pub fn frame_seq(&self) -> u64 {
        *self.shared.seq_tx.borrow()
    }

    /// Subscribe to frame sequence notifications.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.shared.seq_tx.subscribe()
    }

    /// Latest raw frame (cheap `Arc` clone; no conversion).
    pub fn latest_frame(&self) -> Option<RawVideoFrame> {
        self.shared
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Wait up to `timeout` for a frame with `seq > min_seq`.
    pub async fn wait_for_frame_after(
        &self,
        min_seq: u64,
        timeout: Duration,
    ) -> Option<RawVideoFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = self.shared.seq_tx.subscribe();
        loop {
            if let Some(frame) = self.latest_frame() {
                if frame.seq > min_seq {
                    return Some(frame);
                }
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return None,
            }
        }
    }

    /// Latest frame as PNG — encoded **lazily** here (and cached per frame sequence), never
    /// on the decode thread.
    pub fn latest_frame_png(&self) -> Option<EncodedVideoFrame> {
        let frame = self.latest_frame()?;
        encode_raw_frame_png(&self.shared, &frame).ok()
    }

    /// PNG-encode a specific raw frame using the shared per-sequence cache.
    pub fn encode_png(&self, frame: &RawVideoFrame) -> ProtocolResult<EncodedVideoFrame> {
        encode_raw_frame_png(&self.shared, frame)
    }

    /// Cheap cloneable handle for off-thread (`spawn_blocking`) cached PNG encoding.
    pub fn png_cache_handle(&self) -> VideoPngCacheHandle {
        VideoPngCacheHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Latest frame as tightly packed RGB24.
    pub fn latest_frame_rgb(&self) -> Option<RgbVideoFrame> {
        let frame = self.latest_frame()?;
        let rgb = frame.to_rgb24().ok()?;
        Some(RgbVideoFrame {
            rgb,
            width: frame.width(),
            height: frame.height(),
            seq: frame.seq,
            pts_us: frame.pts_us,
            captured_at_ms: frame.captured_at_ms,
        })
    }

    /// Counter snapshot.
    pub fn stats(&self) -> VideoDecodeStats {
        let s = &self.shared;
        VideoDecodeStats {
            frames_decoded: s.frames_decoded.load(Ordering::Relaxed),
            decode_errors: s.decode_errors.load(Ordering::Relaxed),
            frames_dropped: s.frames_dropped.load(Ordering::Relaxed),
            decoder_resets: s.resets.load(Ordering::Relaxed),
            awaiting_idr: s.awaiting_idr.load(Ordering::Relaxed),
            needs_keyframe: s.needs_keyframe.load(Ordering::Relaxed),
            width: s.width.load(Ordering::Relaxed),
            height: s.height.load(Ordering::Relaxed),
            last_error: s
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    /// Stop the decode thread and wait for it to exit.
    pub fn stop(&mut self) {
        {
            let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.stopped = true;
            q.items.clear();
        }
        self.shared.cv.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for VideoDecodeWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

impl std::fmt::Debug for VideoDecodeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VideoDecodeWorker")
            .field("stats", &self.stats())
            .finish()
    }
}

fn encode_raw_frame_png(
    shared: &DecodeShared,
    frame: &RawVideoFrame,
) -> ProtocolResult<EncodedVideoFrame> {
    let cached = {
        let guard = shared.png_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|(seq, _)| *seq == frame.seq)
            .map(|(_, png)| Arc::clone(png))
    };
    let png = match cached {
        Some(png) => png,
        None => {
            let encoded = Arc::new(encode_yuv_frame_png(&frame.yuv)?.png);
            *shared.png_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((frame.seq, Arc::clone(&encoded)));
            encoded
        }
    };
    Ok(EncodedVideoFrame {
        png,
        width: frame.width(),
        height: frame.height(),
        seq: frame.seq,
        pts_us: frame.pts_us,
        captured_at_ms: frame.captured_at_ms,
    })
}

fn decode_thread_main(shared: Arc<DecodeShared>, mut decoder: BuiltInVideoDecoder) {
    let mut seq = 0u64;
    let mut seen_resets = 0u64;
    let mut seen_dropped_idr = 0u64;
    loop {
        let item = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if q.stopped {
                    return;
                }
                if let Some(item) = q.items.pop_front() {
                    break item;
                }
                q = shared.cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        match item {
            DecodeItem::Reset | DecodeItem::Gap => decoder.reset(),
            DecodeItem::Packet { pts_us, data } => match decoder.push_packet_raw(&data) {
                Ok(frames) => {
                    for yuv in frames {
                        seq += 1;
                        shared.width.store(yuv.width as u32, Ordering::Relaxed);
                        shared.height.store(yuv.height as u32, Ordering::Relaxed);
                        let frame = RawVideoFrame {
                            seq,
                            pts_us,
                            captured_at_ms: now_epoch_ms(),
                            yuv: Arc::new(yuv),
                        };
                        *shared.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(frame);
                        shared.frames_decoded.store(seq, Ordering::Relaxed);
                        shared.needs_keyframe.store(false, Ordering::Relaxed);
                        shared.seq_tx.send_replace(seq);
                    }
                }
                Err(err) => {
                    shared.decode_errors.fetch_add(1, Ordering::Relaxed);
                    *shared.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(err.to_string());
                    shared.needs_keyframe.store(true, Ordering::Relaxed);
                }
            },
        }
        let dropped_idr = decoder.dropped_waiting_idr();
        if dropped_idr > seen_dropped_idr {
            shared
                .frames_dropped
                .fetch_add(dropped_idr - seen_dropped_idr, Ordering::Relaxed);
            seen_dropped_idr = dropped_idr;
        }
        if decoder.resets() > seen_resets {
            shared
                .resets
                .fetch_add(decoder.resets() - seen_resets, Ordering::Relaxed);
            seen_resets = decoder.resets();
        }
        shared
            .awaiting_idr
            .store(decoder.awaiting_idr(), Ordering::Relaxed);
        if decoder.awaiting_idr() {
            shared.needs_keyframe.store(true, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Zero-PNG rawvideo (`ffmpeg -f rawvideo -pix_fmt rgb24`) framing
// ---------------------------------------------------------------------------------------------

/// Upper bound for one raw RGB24 frame (guards `w*h*3` against absurd geometry).
pub const MAX_RAW_RGB_FRAME_BYTES: usize = 256 * 1024 * 1024;

/// Exact fixed-size framer for `ffmpeg -f rawvideo -pix_fmt rgb24 pipe:1` output: no per-frame
/// PNG encode/decode, no signature scanning, just `width * height * 3` byte slices.
#[derive(Debug)]
pub struct RawRgbStreamFramer {
    width: u32,
    height: u32,
    frame_len: usize,
    buf: Vec<u8>,
}

impl RawRgbStreamFramer {
    pub fn new(width: u32, height: u32) -> ProtocolResult<Self> {
        let frame_len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(3))
            .filter(|n| *n > 0 && *n <= MAX_RAW_RGB_FRAME_BYTES)
            .ok_or_else(|| {
                ProtocolError::coded(
                    "VIDEO_DECODE_ERROR",
                    format!("Invalid rawvideo geometry {width}x{height}."),
                )
            })?;
        Ok(Self {
            width,
            height,
            frame_len,
            buf: Vec::with_capacity(frame_len.min(8 * 1024 * 1024)),
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn frame_len(&self) -> usize {
        self.frame_len
    }

    /// Bytes buffered toward the next (incomplete) frame.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Extract every complete RGB24 frame currently buffered.
    pub fn drain_frames(&mut self) -> Vec<Vec<u8>> {
        let n = self.buf.len() / self.frame_len;
        let frames: Vec<Vec<u8>> = (0..n)
            .map(|i| self.buf[i * self.frame_len..(i + 1) * self.frame_len].to_vec())
            .collect();
        if n > 0 {
            self.buf.drain(..n * self.frame_len);
        }
        frames
    }
}

impl RgbVideoFrame {
    /// Borrow-free conversion into an [`image::RgbImage`] (`None` when the buffer is malformed).
    pub fn into_rgb_image(self) -> Option<image::RgbImage> {
        image::RgbImage::from_raw(self.width, self.height, self.rgb)
    }

    /// Clone into an [`image::RgbImage`].
    pub fn to_rgb_image(&self) -> Option<image::RgbImage> {
        image::RgbImage::from_raw(self.width, self.height, self.rgb.clone())
    }
}

// ---------------------------------------------------------------------------------------------
// YUV4MPEG2 (Y4M) writer
// ---------------------------------------------------------------------------------------------

/// Byte length of a tightly packed I420 frame (`Y + U + V`, chroma rounded up for odd sizes).
pub fn i420_frame_len(width: u32, height: u32) -> usize {
    let (w, h) = (width as usize, height as usize);
    w * h + 2 * w.div_ceil(2) * h.div_ceil(2)
}

/// Convert tightly packed RGB24 into tightly packed I420 using BT.601 studio-swing math (the
/// exact inverse family of [`yuv420p_to_rgb24`]) with 2x2 chroma averaging.
pub fn rgb24_to_i420(rgb: &[u8], width: u32, height: u32) -> ProtocolResult<Vec<u8>> {
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 {
        return Err(ProtocolError::coded(
            "VIDEO_ENCODE_ERROR",
            "Cannot convert zero-sized RGB24 frame.",
        ));
    }
    if rgb.len() != w * h * 3 {
        return Err(ProtocolError::coded(
            "VIDEO_ENCODE_ERROR",
            format!(
                "RGB24 buffer length {} does not match {w}x{h}x3.",
                rgb.len()
            ),
        ));
    }
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let mut out = vec![0u8; i420_frame_len(width, height)];
    let (y_plane, chroma) = out.split_at_mut(w * h);
    let (u_plane, v_plane) = chroma.split_at_mut(cw * ch);

    for row in 0..h {
        for col in 0..w {
            let i = (row * w + col) * 3;
            let (r, g, b) = (
                i32::from(rgb[i]),
                i32::from(rgb[i + 1]),
                i32::from(rgb[i + 2]),
            );
            y_plane[row * w + col] =
                (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8;
        }
    }
    for crow in 0..ch {
        for ccol in 0..cw {
            let (mut sr, mut sg, mut sb, mut n) = (0i32, 0i32, 0i32, 0i32);
            for dy in 0..2 {
                for dx in 0..2 {
                    let (row, col) = (crow * 2 + dy, ccol * 2 + dx);
                    if row < h && col < w {
                        let i = (row * w + col) * 3;
                        sr += i32::from(rgb[i]);
                        sg += i32::from(rgb[i + 1]);
                        sb += i32::from(rgb[i + 2]);
                        n += 1;
                    }
                }
            }
            let (r, g, b) = ((sr + n / 2) / n, (sg + n / 2) / n, (sb + n / 2) / n);
            u_plane[crow * cw + ccol] =
                (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
            v_plane[crow * cw + ccol] =
                (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
        }
    }
    Ok(out)
}

/// Parsed `YUV4MPEG2` stream header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Y4mHeader {
    pub width: u32,
    pub height: u32,
    pub fps_num: u32,
    pub fps_den: u32,
    pub colorspace: String,
}

/// Parse a `YUV4MPEG2 ...\n` header line (without or with trailing newline).
pub fn parse_y4m_header(line: &[u8]) -> Option<Y4mHeader> {
    let text = std::str::from_utf8(line).ok()?.trim_end_matches('\n');
    let mut parts = text.split(' ');
    if parts.next()? != "YUV4MPEG2" {
        return None;
    }
    let (mut w, mut h, mut fps, mut cs) = (None, None, (30u32, 1u32), "420jpeg".to_string());
    for tok in parts {
        let (tag, rest) = tok.split_at(tok.chars().next()?.len_utf8());
        match tag {
            "W" => w = rest.parse().ok(),
            "H" => h = rest.parse().ok(),
            "F" => {
                let (n, d) = rest.split_once(':')?;
                fps = (n.parse().ok()?, d.parse().ok()?);
            }
            "C" => cs = rest.to_string(),
            _ => {}
        }
    }
    Some(Y4mHeader {
        width: w?,
        height: h?,
        fps_num: fps.0,
        fps_den: fps.1,
        colorspace: cs,
    })
}

/// Streaming YUV4MPEG2 writer for pipe / V4L2-loopback / `ffmpeg -f yuv4mpegpipe` interop.
///
/// Emits `YUV4MPEG2 W.. H.. F..:.. Ip A1:1 C420jpeg XCOLORRANGE=LIMITED\n` once, then
/// `FRAME\n` + tightly packed I420 per frame. Pure Rust, no GPL tooling involved.
#[derive(Debug)]
pub struct Y4mWriter<W: std::io::Write> {
    inner: W,
    width: u32,
    height: u32,
    fps_num: u32,
    fps_den: u32,
    header_written: bool,
    frames: u64,
}

impl<W: std::io::Write> Y4mWriter<W> {
    pub fn new(
        inner: W,
        width: u32,
        height: u32,
        fps_num: u32,
        fps_den: u32,
    ) -> ProtocolResult<Self> {
        if width == 0 || height == 0 || fps_num == 0 || fps_den == 0 {
            return Err(ProtocolError::coded(
                "Y4M_INVALID_PARAMS",
                "Y4M width, height and frame rate must be non-zero.",
            ));
        }
        Ok(Self {
            inner,
            width,
            height,
            fps_num,
            fps_den,
            header_written: false,
            frames: 0,
        })
    }

    /// The stream header line (including trailing newline).
    pub fn header_bytes(&self) -> Vec<u8> {
        format!(
            "YUV4MPEG2 W{} H{} F{}:{} Ip A1:1 C420jpeg XCOLORRANGE=LIMITED\n",
            self.width, self.height, self.fps_num, self.fps_den
        )
        .into_bytes()
    }

    fn ensure_header(&mut self) -> ProtocolResult<()> {
        if !self.header_written {
            let header = self.header_bytes();
            self.inner.write_all(&header).map_err(ProtocolError::from)?;
            self.header_written = true;
        }
        Ok(())
    }

    /// Write the header now (otherwise it is written lazily before the first frame).
    pub fn write_header(&mut self) -> ProtocolResult<()> {
        self.ensure_header()
    }

    pub fn write_frame_i420(&mut self, i420: &[u8]) -> ProtocolResult<()> {
        let expected = i420_frame_len(self.width, self.height);
        if i420.len() != expected {
            return Err(ProtocolError::coded(
                "Y4M_INVALID_FRAME",
                format!("I420 frame length {} != expected {expected}.", i420.len()),
            ));
        }
        self.ensure_header()?;
        self.inner
            .write_all(b"FRAME\n")
            .and_then(|()| self.inner.write_all(i420))
            .map_err(ProtocolError::from)?;
        self.frames += 1;
        Ok(())
    }

    pub fn write_frame_rgb24(&mut self, rgb: &[u8]) -> ProtocolResult<()> {
        let i420 = rgb24_to_i420(rgb, self.width, self.height)?;
        self.write_frame_i420(&i420)
    }

    pub fn frames_written(&self) -> u64 {
        self.frames
    }

    pub fn flush(&mut self) -> ProtocolResult<()> {
        self.inner.flush().map_err(ProtocolError::from)
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_b_splitter_handles_3_and_4_byte_start_codes() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x1E]); // SPS
        stream.extend_from_slice(&[0, 0, 1, 0x68, 0xCE, 0x3C, 0x80]); // PPS (3-byte SC)
        stream.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84]); // IDR
        stream.extend_from_slice(&[0, 0, 1, 0x41, 0x9A]); // Non-IDR

        let nals = split_annex_b_nals(&stream);
        assert_eq!(nals.len(), 4);
        assert_eq!(nals[0].kind, NalUnitKind::Sps);
        assert_eq!(nals[0].start_code_len, 4);
        assert_eq!(nals[1].kind, NalUnitKind::Pps);
        assert_eq!(nals[1].start_code_len, 3);
        assert_eq!(nals[2].kind, NalUnitKind::IdrSlice);
        assert_eq!(nals[3].kind, NalUnitKind::NonIdrSlice);

        let info = inspect_annex_b(&stream);
        assert!(info.has_sps);
        assert!(info.has_pps);
        assert!(info.has_idr);
        assert!(info.has_non_idr);
    }

    #[test]
    fn yuv420p_to_rgb24_and_png_decodes_clean_image() {
        let w = 16usize;
        let h = 16usize;
        // Studio neutral bright grey/white (Y=235, U=128, V=128) -> ~255 RGB.
        let y = vec![235u8; w * h];
        let u = vec![128u8; (w / 2) * (h / 2)];
        let v = vec![128u8; (w / 2) * (h / 2)];
        let rgb = yuv420p_to_rgb24(&y, &u, &v, w as u32, h as u32, w, w / 2).unwrap();
        assert_eq!(rgb.len(), w * h * 3);
        assert!(rgb.iter().all(|&c| c >= 253));

        let png = yuv420p_to_png(&y, &u, &v, w as u32, h as u32, w, w / 2).unwrap();
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let img = image::load_from_memory(&png).unwrap();
        assert_eq!(img.width(), 16);
        assert_eq!(img.height(), 16);
    }

    #[test]
    fn built_in_h264_decoder_decodes_synthetic_annex_b_stream_to_png() {
        use rusty_h264_common::YuvFrame;
        use rusty_h264_encoder::{Encoder, EncoderConfig};

        let cfg = EncoderConfig::baseline(32, 32);
        let mut enc = Encoder::new(cfg).unwrap();
        let mut src = YuvFrame::black(32, 32);
        for (idx, px) in src.y.iter_mut().enumerate() {
            *px = ((idx * 7).rem_euclid(200) + 20) as u8;
        }
        let bitstream = enc.encode(&src);

        let mut dec = BuiltInVideoDecoder::new("h264").unwrap();
        let frames = dec.push_packet(&bitstream).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].width, 32);
        assert_eq!(frames[0].height, 32);
        assert_eq!(
            &frames[0].png[..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );
        let decoded_img = image::load_from_memory(&frames[0].png).unwrap();
        assert_eq!(decoded_img.width(), 32);
        assert_eq!(decoded_img.height(), 32);

        let unsupported = BuiltInVideoDecoder::new("av1");
        assert!(unsupported.is_err());
    }

    #[tokio::test]
    async fn video_decode_worker_lazy_png_sps_reset_and_error_accounting() {
        use rusty_h264_common::YuvFrame;
        use rusty_h264_encoder::{Encoder, EncoderConfig};

        let worker = VideoDecodeWorker::spawn("h264", None).unwrap();

        // 1. Encode 32x32 frame and submit
        let mut enc1 = Encoder::new(EncoderConfig::baseline(32, 32)).unwrap();
        let bs1 = enc1.encode(&YuvFrame::black(32, 32));
        worker.submit(1_000, bs1);
        let f1 = worker
            .wait_for_frame_after(0, Duration::from_secs(2))
            .await
            .expect("first decoded raw frame");
        assert_eq!((f1.width(), f1.height()), (32, 32));
        assert_eq!(worker.stats().frames_decoded, 1);

        // Lazy PNG encoding encodes and caches by sequence number
        let png1 = worker.latest_frame_png().unwrap();
        assert_eq!(png1.seq, f1.seq);
        assert_eq!(
            &png1.png[..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );

        // 2. Corrupted slice triggers explicit decode_errors accounting and needs_keyframe
        worker.submit(2_000, vec![0, 0, 0, 1, 0x65, 0xFF, 0xFF, 0xFF]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while worker.stats().decode_errors == 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = worker.stats();
        assert!(st.decode_errors >= 1);
        assert!(st.needs_keyframe);
        assert!(st.last_error.is_some());

        // 3. Non-IDR slice while awaiting IDR is dropped & counted in frames_dropped
        let before_drop = st.frames_dropped;
        worker.submit(2_500, vec![0, 0, 0, 1, 0x41, 0x9A, 0x00]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while worker.stats().frames_dropped <= before_drop {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // 4. New resolution (SPS change) IDR recovers cleanly and clears needs_keyframe
        let mut enc2 = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
        let bs2 = enc2.encode(&YuvFrame::black(48, 32));
        worker.submit(3_000, bs2);
        let f2 = worker
            .wait_for_frame_after(f1.seq, Duration::from_secs(2))
            .await
            .expect("recovered 48x32 frame");
        assert_eq!((f2.width(), f2.height()), (48, 32));
        let st2 = worker.stats();
        assert!(!st2.needs_keyframe);
        assert_eq!(st2.frames_decoded, 2);
    }
}

#[cfg(test)]
mod rawvideo_y4m_tests {
    use super::*;

    fn gradient(w: u32, h: u32) -> Vec<u8> {
        let mut v = Vec::new();
        for y in 0..h {
            for x in 0..w {
                v.extend_from_slice(&[(x * 8) as u8, (y * 8) as u8, ((x + y) * 4) as u8]);
            }
        }
        v
    }

    #[test]
    fn raw_rgb_framer_handles_split_reads_and_exact_frames() {
        let (w, h) = (4u32, 3u32);
        let f1 = gradient(w, h);
        let f2: Vec<u8> = f1.iter().map(|b| b.wrapping_add(1)).collect();
        let stream = [f1.clone(), f2.clone()].concat();
        let mut framer = RawRgbStreamFramer::new(w, h).unwrap();
        assert_eq!(framer.frame_len(), 36);
        let mut out = Vec::new();
        for piece in stream.chunks(7) {
            framer.push(piece);
            out.extend(framer.drain_frames());
        }
        assert_eq!(out, vec![f1, f2]);
        assert_eq!(framer.buffered(), 0);
        framer.push(&[1, 2, 3]);
        assert!(framer.drain_frames().is_empty());
        assert_eq!(framer.buffered(), 3);
        assert!(RawRgbStreamFramer::new(0, 5).is_err());
        assert!(RawRgbStreamFramer::new(u32::MAX, u32::MAX).is_err());
    }

    #[test]
    fn rgb_frame_converts_to_image_and_png_without_pipe() {
        let rgb = gradient(4, 4);
        let frame = RgbVideoFrame {
            rgb: rgb.clone(),
            width: 4,
            height: 4,
            seq: 1,
            pts_us: 0,
            captured_at_ms: 0,
        };
        let img = frame.to_rgb_image().unwrap();
        assert_eq!(img.as_raw(), &rgb);
        let png = rgb24_to_png(&rgb, 4, 4).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let back = image::load_from_memory(&png).unwrap().to_rgb8();
        assert_eq!(back.as_raw(), &rgb);
        assert!(rgb24_to_png(&rgb[..5], 4, 4).is_err());
        assert!(
            RgbVideoFrame {
                rgb: vec![0; 3],
                ..frame
            }
            .into_rgb_image()
            .is_none()
        );
    }

    #[test]
    fn rgb_to_i420_round_trips_flat_colors_within_rounding() {
        for color in [
            [255u8, 0, 0],
            [0, 255, 0],
            [0, 0, 255],
            [128, 128, 128],
            [0, 0, 0],
        ] {
            let rgb: Vec<u8> = (0..16).flat_map(|_| color).collect();
            let i420 = rgb24_to_i420(&rgb, 4, 4).unwrap();
            assert_eq!(i420.len(), i420_frame_len(4, 4));
            let (y, rest) = i420.split_at(16);
            let (u, v) = rest.split_at(4);
            let back = yuv420p_to_rgb24(y, u, v, 4, 4, 4, 2).unwrap();
            for (a, b) in back.iter().zip(rgb.iter()) {
                assert!(a.abs_diff(*b) <= 3, "{color:?}: {a} vs {b}");
            }
        }
        assert_eq!(i420_frame_len(5, 3), 15 + 2 * 3 * 2);
        let odd = rgb24_to_i420(&gradient(5, 3), 5, 3).unwrap();
        assert_eq!(odd.len(), i420_frame_len(5, 3));
        assert!(rgb24_to_i420(&[0; 5], 2, 2).is_err());
        assert!(rgb24_to_i420(&[], 0, 2).is_err());
    }

    #[test]
    fn y4m_writer_emits_header_and_framed_i420() {
        let mut w = Y4mWriter::new(Vec::new(), 4, 2, 30, 1).unwrap();
        w.write_frame_rgb24(&gradient(4, 2)).unwrap();
        w.write_frame_rgb24(&gradient(4, 2)).unwrap();
        assert_eq!(w.frames_written(), 2);
        let out = w.into_inner();
        let nl = out.iter().position(|b| *b == b'\n').unwrap();
        let hdr = parse_y4m_header(&out[..=nl]).unwrap();
        assert_eq!(
            hdr,
            Y4mHeader {
                width: 4,
                height: 2,
                fps_num: 30,
                fps_den: 1,
                colorspace: "420jpeg".into()
            }
        );
        let frame_total = 6 + i420_frame_len(4, 2);
        assert_eq!(out.len(), nl + 1 + 2 * frame_total);
        assert_eq!(&out[nl + 1..nl + 7], b"FRAME\n");
        assert_eq!(
            &out[nl + 1 + frame_total..nl + 1 + frame_total + 6],
            b"FRAME\n"
        );
        assert!(String::from_utf8_lossy(&out[..nl]).contains("XCOLORRANGE=LIMITED"));
    }

    #[test]
    fn y4m_writer_validates_inputs_and_header_parser_rejects_garbage() {
        assert!(Y4mWriter::new(Vec::new(), 0, 2, 30, 1).is_err());
        assert!(Y4mWriter::new(Vec::new(), 2, 2, 30, 0).is_err());
        let mut w = Y4mWriter::new(Vec::new(), 2, 2, 24000, 1001).unwrap();
        assert_eq!(
            w.write_frame_i420(&[0; 3]).unwrap_err().code(),
            "Y4M_INVALID_FRAME"
        );
        assert_eq!(
            w.write_frame_rgb24(&[0; 3]).unwrap_err().code(),
            "VIDEO_ENCODE_ERROR"
        );
        assert_eq!(w.frames_written(), 0);
        w.write_header().unwrap();
        w.write_header().unwrap();
        assert_eq!(w.into_inner(), w_header(2, 2, 24000, 1001));
        assert!(parse_y4m_header(b"NOTY4M W2 H2\n").is_none());
        assert!(parse_y4m_header(b"YUV4MPEG2 W2\n").is_none());
    }

    fn w_header(w: u32, h: u32, n: u32, d: u32) -> Vec<u8> {
        format!("YUV4MPEG2 W{w} H{h} F{n}:{d} Ip A1:1 C420jpeg XCOLORRANGE=LIMITED\n").into_bytes()
    }
}
