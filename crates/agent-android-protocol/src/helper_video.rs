//! Native Helper Channel B H.264 video stream client (`localabstract:<socket>_video`).
//!
//! Connects to the zero-APK helper's binary video channel, sends the 32-byte raw secret
//! handshake, reads the 12-byte stream header (`codec_id: u32 BE`, `width: u32 BE`,
//! `height: u32 BE`) and scrcpy-compatible 12-byte packet framing (`pts_flags: u64 BE` +
//! `size: u32 BE` + Annex-B payload), and feeds the hardened [`VideoDecodeWorker`] thread
//! with lazy PNG encoding (`latest_frame_png()`) and raw RGB access (`latest_frame_rgb()`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::adb::AdbClient;
use crate::error::{ProtocolError, ProtocolResult};
use crate::helper_dex::HelperDexClient;
use crate::mpa_pipe::{
    EncodedVideoUnit, MPA_CHANNEL_VIDEO, MpaChannel, MpaCodec, MpaPipeHub, MpaPipeMetrics,
    MpaSubscriber,
};
use crate::scrcpy::{SCRCPY_CODEC_ID_H264, codec_name_from_id};
use crate::stream::BoxedAdbStream;
use crate::video_decode::{EncodedVideoFrame, RgbVideoFrame, VideoDecodeWorker};

/// Expected raw secret length sent first on the helper video channel.
pub const HELPER_VIDEO_SECRET_LEN: usize = 32;
/// 12-byte helper video stream header length (`codec_id`, `width`, `height`, all `u32 BE`).
pub const HELPER_VIDEO_HEADER_LEN: usize = 12;
/// Bit 63 in `pts_flags` marks a codec config packet (SPS/PPS).
pub const HELPER_VIDEO_FLAG_CONFIG: u64 = 1u64 << 63;
/// Bit 62 in `pts_flags` marks an IDR keyframe packet.
pub const HELPER_VIDEO_FLAG_KEYFRAME: u64 = 1u64 << 62;
/// Sentinel `pts_flags` value indicating an in-band 12-byte rotation/resize header packet
/// (`codec_id u32 BE`, `new_width u32 BE`, `new_height u32 BE`).
pub const HELPER_VIDEO_RESIZE_SENTINEL: u64 = 0xC000_0000_0000_0001;
/// Maximum allowed Annex-B payload length in a single helper video packet.
pub const MAX_HELPER_VIDEO_PACKET_BYTES: usize = 32 * 1024 * 1024;

/// Parsed 12-byte header received after the 32-byte secret handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperVideoHeader {
    pub codec_id: u32,
    pub codec: String,
    pub width: u32,
    pub height: u32,
}

/// Parsed 12-byte per-packet frame header (`pts_flags: u64 BE`, `size: u32 BE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperVideoPacketHeader {
    pub is_config: bool,
    pub is_keyframe: bool,
    pub pts_us: u64,
    pub size: u32,
}

/// Parse the 12-byte helper video stream header.
pub fn parse_helper_video_header(
    header: &[u8; HELPER_VIDEO_HEADER_LEN],
) -> ProtocolResult<HelperVideoHeader> {
    let codec_id = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let width = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let height = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    if codec_id != SCRCPY_CODEC_ID_H264 {
        return Err(ProtocolError::coded(
            "HELPER_VIDEO_UNSUPPORTED_CODEC",
            format!(
                "Unsupported helper video codec id 0x{codec_id:08x} ({}); expected H.264.",
                codec_name_from_id(codec_id)
            ),
        ));
    }
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err(ProtocolError::coded(
            "HELPER_VIDEO_BAD_HEADER",
            format!("Invalid helper video header dimensions: {width}x{height}."),
        ));
    }
    Ok(HelperVideoHeader {
        codec_id,
        codec: codec_name_from_id(codec_id),
        width,
        height,
    })
}

/// Parse a 12-byte helper video packet header (`pts_flags: u64 BE`, `size: u32 BE`).
pub fn parse_helper_video_packet_header(header: &[u8; 12]) -> HelperVideoPacketHeader {
    let pts_flags = u64::from_be_bytes([
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
    ]);
    let is_config = (pts_flags & HELPER_VIDEO_FLAG_CONFIG) != 0;
    let is_keyframe = (pts_flags & HELPER_VIDEO_FLAG_KEYFRAME) != 0;
    let pts_us = pts_flags & !(HELPER_VIDEO_FLAG_CONFIG | HELPER_VIDEO_FLAG_KEYFRAME);
    let size = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    HelperVideoPacketHeader {
        is_config,
        is_keyframe,
        pts_us,
        size,
    }
}

/// Live counters and decode status for [`HelperVideoClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperVideoStats {
    pub codec_id: u32,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub packets_received: u64,
    pub config_packets_received: u64,
    pub keyframes_received: u64,
    pub bytes_received: u64,
    pub last_pts_us: u64,
    pub frames_decoded: u64,
    pub decode_errors: u64,
    pub frames_dropped: u64,
    pub decoder_resets: u64,
    pub needs_keyframe: bool,
    pub running: bool,
    pub last_error: Option<String>,
}

struct SharedCounters {
    width: AtomicU32,
    height: AtomicU32,
    last_synced_seq: AtomicU64,
    packets_received: AtomicU64,
    config_packets_received: AtomicU64,
    keyframes_received: AtomicU64,
    bytes_received: AtomicU64,
    last_pts_us: AtomicU64,
    running: AtomicBool,
    stream_error: StdMutex<Option<String>>,
}

fn sync_dimensions_from_worker(counters: &SharedCounters, worker: &VideoDecodeWorker) {
    if let Some(frame) = worker.latest_frame() {
        let last_synced = counters.last_synced_seq.load(Ordering::Acquire);
        if frame.seq > last_synced {
            let w = frame.width();
            let h = frame.height();
            if w > 0 && h > 0 {
                counters.width.store(w, Ordering::Release);
                counters.height.store(h, Ordering::Release);
                counters.last_synced_seq.store(frame.seq, Ordering::Release);
            }
        }
        return;
    }
    if counters.last_synced_seq.load(Ordering::Acquire) == 0 {
        let ws = worker.stats();
        if ws.width > 0 && ws.height > 0 && ws.frames_decoded > 0 {
            counters.width.store(ws.width, Ordering::Release);
            counters.height.store(ws.height, Ordering::Release);
        }
    }
}

/// Client for the helper's Channel B H.264 stream (`localabstract:<socket>_video`).
///
/// Decodes on a dedicated `std::thread` ([`VideoDecodeWorker`]) with bounded latest-wins raw
/// YUV storage and lazy PNG encoding (PNG compression runs only on [`Self::latest_frame_png`]
/// or [`Self::latest_frame_after`]).
pub struct HelperVideoClient {
    header: HelperVideoHeader,
    counters: Arc<SharedCounters>,
    worker: Arc<StdMutex<Option<VideoDecodeWorker>>>,
    control: Option<HelperDexClient>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    idr_task: StdMutex<Option<JoinHandle<()>>>,
    mpa_hub: MpaPipeHub,
    mpa_video: Arc<MpaChannel>,
}

impl std::fmt::Debug for HelperVideoClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperVideoClient")
            .field("header", &self.header)
            .field("running", &self.counters.running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl HelperVideoClient {
    /// Perform the 32-byte secret handshake and 12-byte header read on `stream`, then spawn
    /// the demux task + dedicated H.264 decode thread.
    pub async fn from_stream(
        mut stream: BoxedAdbStream,
        secret: &[u8; HELPER_VIDEO_SECRET_LEN],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        tokio::time::timeout(timeout, async {
            stream.write_all(secret).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "HELPER_VIDEO_TIMEOUT",
                "Timed out sending helper video auth secret.",
            )
        })?
        .map_err(|e| {
            ProtocolError::coded(
                "HELPER_VIDEO_HANDSHAKE_FAILED",
                format!("Helper video auth write failed: {e}"),
            )
        })?;

        let mut hdr_buf = [0u8; HELPER_VIDEO_HEADER_LEN];
        tokio::time::timeout(timeout, stream.read_exact(&mut hdr_buf))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "HELPER_VIDEO_TIMEOUT",
                    "Timed out reading helper video stream header.",
                )
            })?
            .map_err(|e| {
                ProtocolError::coded(
                    "HELPER_VIDEO_HANDSHAKE_FAILED",
                    format!("Helper video header read failed (auth rejected or EOF): {e}"),
                )
            })?;

        let header = parse_helper_video_header(&hdr_buf)?;
        let worker = VideoDecodeWorker::spawn(&header.codec, None)?;
        let worker_arc = Arc::new(StdMutex::new(Some(worker)));

        let counters = Arc::new(SharedCounters {
            width: AtomicU32::new(header.width),
            height: AtomicU32::new(header.height),
            last_synced_seq: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            config_packets_received: AtomicU64::new(0),
            keyframes_received: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            last_pts_us: AtomicU64::new(0),
            running: AtomicBool::new(true),
            stream_error: StdMutex::new(None),
        });

        let mpa_hub = MpaPipeHub::new();
        let mpa_video = mpa_hub.channel(MPA_CHANNEL_VIDEO);
        let mpa_codec = if header.codec.eq_ignore_ascii_case("h265")
            || header.codec.eq_ignore_ascii_case("hevc")
        {
            MpaCodec::H265
        } else if header.codec.eq_ignore_ascii_case("av1") {
            MpaCodec::Av1
        } else {
            MpaCodec::H264
        };
        let task_mpa = Arc::clone(&mpa_video);
        let task_counters = Arc::clone(&counters);
        let task_worker = Arc::clone(&worker_arc);
        let reader_task = tokio::spawn(async move {
            let mut hdr = [0u8; 12];
            loop {
                match stream.read_exact(&mut hdr).await {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(err) => {
                        *task_counters
                            .stream_error
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(err.to_string());
                        break;
                    }
                }
                let raw_pts_flags = u64::from_be_bytes([
                    hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
                ]);
                let pkt = parse_helper_video_packet_header(&hdr);
                let len = pkt.size as usize;
                if len > MAX_HELPER_VIDEO_PACKET_BYTES {
                    *task_counters
                        .stream_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("helper video packet too large: {len} bytes"));
                    break;
                }
                let mut payload = vec![0u8; len];
                if len > 0 {
                    if let Err(err) = stream.read_exact(&mut payload).await {
                        *task_counters
                            .stream_error
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(err.to_string());
                        break;
                    }
                }
                task_counters
                    .packets_received
                    .fetch_add(1, Ordering::Relaxed);
                task_counters
                    .bytes_received
                    .fetch_add(len as u64, Ordering::Relaxed);

                if raw_pts_flags == HELPER_VIDEO_RESIZE_SENTINEL
                    && pkt.size == HELPER_VIDEO_HEADER_LEN as u32
                {
                    let resize_buf: [u8; HELPER_VIDEO_HEADER_LEN] = match payload.try_into() {
                        Ok(arr) => arr,
                        Err(_) => {
                            *task_counters
                                .stream_error
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some(format!(
                                "helper video resize payload size {} != header len {}",
                                pkt.size,
                                HELPER_VIDEO_HEADER_LEN
                            ));
                            continue;
                        }
                    };
                    match parse_helper_video_header(&resize_buf) {
                        Ok(new_hdr) => {
                            if let Ok(guard) = task_worker.lock() {
                                if let Some(ref w) = *guard {
                                    // Record current frame seq before updating dimensions so any
                                    // pre-rotation frame in the worker slot cannot overwrite them.
                                    task_counters
                                        .last_synced_seq
                                        .store(w.frame_seq(), Ordering::Release);
                                    task_counters.width.store(new_hdr.width, Ordering::Release);
                                    task_counters
                                        .height
                                        .store(new_hdr.height, Ordering::Release);
                                    w.reset();
                                    task_mpa.request_idr();
                                } else {
                                    task_counters.width.store(new_hdr.width, Ordering::Release);
                                    task_counters
                                        .height
                                        .store(new_hdr.height, Ordering::Release);
                                }
                            } else {
                                task_counters.width.store(new_hdr.width, Ordering::Release);
                                task_counters
                                    .height
                                    .store(new_hdr.height, Ordering::Release);
                            }
                            continue;
                        }
                        Err(err) => {
                            *task_counters
                                .stream_error
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some(err.to_string());
                            break;
                        }
                    }
                }

                task_counters
                    .last_pts_us
                    .store(pkt.pts_us, Ordering::Relaxed);
                if pkt.is_config {
                    task_counters
                        .config_packets_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                if pkt.is_keyframe {
                    task_counters
                        .keyframes_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                // Demand-driven zero-copy NALU fan-out (config always refreshes the cache).
                if task_mpa.wants_frames() || pkt.is_config || pkt.is_keyframe {
                    task_mpa.publish(EncodedVideoUnit::classify(
                        mpa_codec,
                        pkt.pts_us,
                        Bytes::copy_from_slice(&payload),
                        pkt.is_config,
                        pkt.is_keyframe,
                    ));
                }
                if let Ok(guard) = task_worker.lock() {
                    if let Some(ref w) = *guard {
                        w.submit(pkt.pts_us, payload);
                        sync_dimensions_from_worker(&task_counters, w);
                    }
                }
            }
            if let Ok(guard) = task_worker.lock() {
                if let Some(ref w) = *guard {
                    sync_dimensions_from_worker(&task_counters, w);
                }
            }
            task_counters.running.store(false, Ordering::SeqCst);
            task_mpa.close();
        });

        Ok(Self {
            header,
            counters,
            worker: worker_arc,
            control: None,
            reader_task: Mutex::new(Some(reader_task)),
            idr_task: StdMutex::new(None),
            mpa_hub,
            mpa_video,
        })
    }

    /// Connect to a loopback/forwarded helper video TCP socket (tests / `adb forward`).
    pub async fn connect_tcp(
        addr: SocketAddr,
        secret: &[u8; HELPER_VIDEO_SECRET_LEN],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "HELPER_VIDEO_TIMEOUT",
                    format!("Timed out connecting to helper video socket {addr}."),
                )
            })??;
        let _ = tcp.set_nodelay(true);
        Self::from_stream(BoxedAdbStream::new(tcp), secret, timeout).await
    }

    /// Connect to `localabstract:<socket_name>` via [`AdbClient::open_service_stream`]
    /// (works identically over `--direct-adb` serverless transport and TCP-5037 smart socket).
    pub async fn connect_localabstract(
        adb: &AdbClient,
        serial: &str,
        socket_name: &str,
        secret: &[u8; HELPER_VIDEO_SECRET_LEN],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let service = if socket_name.starts_with("localabstract:") {
            socket_name.to_string()
        } else {
            format!("localabstract:{socket_name}")
        };
        let stream = adb.open_service_stream(serial, &service, timeout).await?;
        Self::from_stream(stream, secret, timeout).await
    }

    /// Attach a [`HelperDexClient`] control channel so [`Self::request_sync`] and MPA demand /
    /// slow-subscriber overflow / resize events automatically trigger IDR sync frames.
    pub fn with_control(mut self, control: HelperDexClient) -> Self {
        if let Ok(mut guard) = self.idr_task.lock() {
            if let Some(prev) = guard.take() {
                prev.abort();
            }
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let ctl = control.clone();
                let mpa = Arc::clone(&self.mpa_video);
                let notify = mpa.idr_notify();
                *guard = Some(handle.spawn(async move {
                    if !mpa.metrics().closed && mpa.take_needs_idr() {
                        let _ = ctl.video_stream_request_sync(Duration::from_secs(3)).await;
                    }
                    loop {
                        notify.notified().await;
                        if mpa.metrics().closed {
                            break;
                        }
                        if mpa.take_needs_idr() {
                            let _ = ctl.video_stream_request_sync(Duration::from_secs(3)).await;
                        }
                    }
                }));
            }
        }
        self.control = Some(control);
        self
    }

    /// Live stream header reflecting current `(width, height)`.
    pub fn header(&self) -> HelperVideoHeader {
        let (width, height) = self.current_dimensions();
        HelperVideoHeader {
            codec_id: self.header.codec_id,
            codec: self.header.codec.clone(),
            width,
            height,
        }
    }

    /// Current video `(width, height)` tracked dynamically from decoded [`crate::video_decode::RawVideoFrame`]
    /// dimensions (updates automatically on mid-stream rotation, falling back to the initial
    /// stream header before the first decoded frame).
    pub fn current_dimensions(&self) -> (u32, u32) {
        if let Ok(guard) = self.worker.lock() {
            if let Some(ref w) = *guard {
                sync_dimensions_from_worker(&self.counters, w);
            }
        }
        (
            self.counters.width.load(Ordering::Relaxed),
            self.counters.height.load(Ordering::Relaxed),
        )
    }

    /// Latest decoded frame encoded lazily to PNG (cached per frame sequence).
    pub fn latest_frame_png(&self) -> Option<EncodedVideoFrame> {
        let guard = self.worker.lock().ok()?;
        let w = guard.as_ref()?;
        sync_dimensions_from_worker(&self.counters, w);
        w.latest_frame_png()
    }

    /// Latest decoded frame converted to tightly packed RGB24.
    pub fn latest_frame_rgb(&self) -> Option<RgbVideoFrame> {
        let guard = self.worker.lock().ok()?;
        let w = guard.as_ref()?;
        sync_dimensions_from_worker(&self.counters, w);
        w.latest_frame_rgb()
    }

    /// Sequence number of the latest decoded frame (`0` before first frame).
    pub fn latest_frame_seq(&self) -> u64 {
        self.worker
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|w| w.frame_seq()))
            .unwrap_or(0)
    }

    /// Wait up to `timeout` for a frame with `seq > min_seq`, then lazily PNG-encode it.
    pub async fn latest_frame_after(
        &self,
        min_seq: u64,
        timeout: Duration,
    ) -> Option<EncodedVideoFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = {
            let guard = self.worker.lock().ok()?;
            guard.as_ref()?.subscribe()
        };
        loop {
            if let Some(frame) = self.latest_frame_png() {
                if frame.seq > min_seq {
                    return Some(frame);
                }
            }
            if self.nalu_metrics().closed
                && self.counters.packets_received.load(Ordering::Relaxed) == 0
            {
                return None;
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return None,
            }
        }
    }

    /// Wait up to `timeout` for a frame with `seq > min_seq` and convert directly to RGB24
    /// (zero PNG encode/decode overhead for fast JPEG screenshot paths).
    pub async fn latest_frame_rgb_after(
        &self,
        min_seq: u64,
        timeout: Duration,
    ) -> Option<RgbVideoFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = {
            let guard = self.worker.lock().ok()?;
            guard.as_ref()?.subscribe()
        };
        loop {
            if let Some(frame) = self.latest_frame_rgb() {
                if frame.seq > min_seq {
                    return Some(frame);
                }
            }
            if self.nalu_metrics().closed
                && self.counters.packets_received.load(Ordering::Relaxed) == 0
            {
                return None;
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return None,
            }
        }
    }

    /// Snapshot of packet and decode counters.
    pub fn stats(&self) -> HelperVideoStats {
        let ws = self
            .worker
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|w| {
                    sync_dimensions_from_worker(&self.counters, w);
                    w.stats()
                })
            })
            .unwrap_or_default();
        let stream_err = self
            .counters
            .stream_error
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let width = self.counters.width.load(Ordering::Acquire);
        let height = self.counters.height.load(Ordering::Acquire);
        HelperVideoStats {
            codec_id: self.header.codec_id,
            codec: self.header.codec.clone(),
            width,
            height,
            packets_received: self.counters.packets_received.load(Ordering::Relaxed),
            config_packets_received: self
                .counters
                .config_packets_received
                .load(Ordering::Relaxed),
            keyframes_received: self.counters.keyframes_received.load(Ordering::Relaxed),
            bytes_received: self.counters.bytes_received.load(Ordering::Relaxed),
            last_pts_us: self.counters.last_pts_us.load(Ordering::Relaxed),
            frames_decoded: ws.frames_decoded,
            decode_errors: ws.decode_errors,
            frames_dropped: ws.frames_dropped,
            decoder_resets: ws.decoder_resets,
            needs_keyframe: ws.needs_keyframe,
            running: self.counters.running.load(Ordering::SeqCst),
            last_error: ws.last_error.or(stream_err),
        }
    }

    /// Request an immediate IDR sync frame on the attached [`HelperDexClient`] control channel.
    pub async fn request_sync(&self, timeout: Duration) -> ProtocolResult<()> {
        let Some(ref ctl) = self.control else {
            return Err(ProtocolError::coded(
                "HELPER_VIDEO_NO_CONTROL",
                "HelperVideoClient has no attached HelperDexClient control channel.",
            ));
        };
        self.request_sync_with(ctl, timeout).await
    }

    /// Request an immediate IDR sync frame via an explicit [`HelperDexClient`] control channel.
    pub async fn request_sync_with(
        &self,
        control: &HelperDexClient,
        timeout: Duration,
    ) -> ProtocolResult<()> {
        control.video_stream_request_sync(timeout).await?;
        Ok(())
    }

    /// Pub/sub hub carrying live encoded access units (`video` channel).
    pub fn mpa_hub(&self) -> &MpaPipeHub {
        &self.mpa_hub
    }

    /// Subscribe to live Annex-B access units (zero-copy). Cached `SPS`/`PPS` is replayed first;
    /// delta units are withheld until the next IDR. See [`Self::subscribe_nalus_synced`] to also
    /// request that IDR from the helper.
    pub fn subscribe_nalus(&self) -> MpaSubscriber {
        self.mpa_video.subscribe()
    }

    /// [`Self::subscribe_nalus`] plus a best-effort IDR sync request on the attached control
    /// channel when this subscription raised demand (`needs_idr`).
    pub async fn subscribe_nalus_synced(&self, timeout: Duration) -> MpaSubscriber {
        let sub = self.mpa_video.subscribe();
        if self.mpa_video.needs_idr() && self.control.is_some() {
            let _ = self.request_sync(timeout).await;
        }
        sub
    }

    /// Live NALU fan-out metrics snapshot.
    pub fn nalu_metrics(&self) -> MpaPipeMetrics {
        self.mpa_video.metrics()
    }

    /// Abort the reader task and stop the dedicated decode thread.
    pub async fn close(&self) {
        self.mpa_hub.close_all();
        if let Ok(mut guard) = self.idr_task.lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        if let Some(h) = self.reader_task.lock().await.take() {
            h.abort();
        }
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(mut w) = guard.take() {
                sync_dimensions_from_worker(&self.counters, &w);
                w.stop();
            }
        }
        self.counters.running.store(false, Ordering::SeqCst);
    }
}

impl Drop for HelperVideoClient {
    fn drop(&mut self) {
        self.mpa_hub.close_all();
        if let Ok(mut guard) = self.idr_task.lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(mut w) = guard.take() {
                w.stop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_h264_common::YuvFrame;
    use rusty_h264_encoder::{Encoder, EncoderConfig};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    fn make_packet(pts_us: u64, is_config: bool, is_keyframe: bool, payload: &[u8]) -> Vec<u8> {
        let mut flags = pts_us;
        if is_config {
            flags |= HELPER_VIDEO_FLAG_CONFIG;
        }
        if is_keyframe {
            flags |= HELPER_VIDEO_FLAG_KEYFRAME;
        }
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parses_helper_video_headers_and_rejects_bad_codec_or_dims() {
        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
        hdr[4..8].copy_from_slice(&720u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&1280u32.to_be_bytes());
        let parsed = parse_helper_video_header(&hdr).unwrap();
        assert_eq!(parsed.codec, "h264");
        assert_eq!((parsed.width, parsed.height), (720, 1280));

        let mut bad_codec = hdr;
        bad_codec[0..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert_eq!(
            parse_helper_video_header(&bad_codec).unwrap_err().code(),
            "HELPER_VIDEO_UNSUPPORTED_CODEC"
        );

        let mut bad_dims = hdr;
        bad_dims[4..8].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            parse_helper_video_header(&bad_dims).unwrap_err().code(),
            "HELPER_VIDEO_BAD_HEADER"
        );

        let pkt_bytes = make_packet(98_765, true, true, &[1, 2, 3, 4]);
        let ph = parse_helper_video_packet_header(&pkt_bytes[..12].try_into().unwrap());
        assert!(ph.is_config);
        assert!(ph.is_keyframe);
        assert_eq!(ph.pts_us, 98_765);
        assert_eq!(ph.size, 4);
    }

    #[tokio::test]
    async fn helper_video_subscribe_nalus_replays_config_and_gates_on_idr() {
        let secret = [0x11u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut enc = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
        let bitstream = enc.encode(&YuvFrame::black(48, 32));
        let mut config = Vec::new();
        let mut idr = Vec::new();
        for nal in crate::video_decode::split_annex_b_nals(&bitstream) {
            let dst = match nal.kind {
                crate::video_decode::NalUnitKind::Sps | crate::video_decode::NalUnitKind::Pps => {
                    &mut config
                }
                _ => &mut idr,
            };
            dst.extend_from_slice(&[0, 0, 0, 1]);
            dst.extend_from_slice(nal.payload);
        }
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let (cfg2, idr2) = (config.clone(), idr.clone());
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 32];
            tokio::io::AsyncReadExt::read_exact(&mut sock, &mut got)
                .await
                .unwrap();
            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&48u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&32u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&make_packet(0, true, false, &cfg2))
                .await
                .unwrap();
            sock.write_all(&make_packet(10, false, true, &idr2))
                .await
                .unwrap();
            let _ = go_rx.await;
            sock.write_all(&make_packet(20, false, true, &idr2))
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        let client = HelperVideoClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        let chan = client.mpa_hub().channel(MPA_CHANNEL_VIDEO);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while client.nalu_metrics().frames_skipped_idle < 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "idle publish missing"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!chan.cached_config().is_empty());
        // No control attached: subscribe_nalus_synced must not fail, just skip the sync request.
        let sub = client
            .subscribe_nalus_synced(Duration::from_millis(50))
            .await;
        let first = sub.recv_timeout(Duration::from_secs(1)).await.unwrap();
        assert!(first.is_config);
        go_tx.send(()).unwrap();
        let key = sub.recv_timeout(Duration::from_secs(2)).await.unwrap();
        assert!(key.is_keyframe);
        assert_eq!(key.pts_us, 20);
        assert_eq!(client.nalu_metrics().subscribers, 1);
        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_video_loopback_handshake_decode_png_rgb_and_request_sync() {
        let secret = [0x5Au8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_addr = ctl_listener.local_addr().unwrap();

        let mut enc = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
        let mut src = YuvFrame::black(48, 32);
        for (i, px) in src.y.iter_mut().enumerate() {
            *px = ((i * 5) % 200 + 20) as u8;
        }
        let bitstream = enc.encode(&src);
        let nals = crate::video_decode::split_annex_b_nals(&bitstream);
        let mut config_pkt = Vec::new();
        let mut idr_pkt = Vec::new();
        for nal in nals {
            match nal.kind {
                crate::video_decode::NalUnitKind::Sps | crate::video_decode::NalUnitKind::Pps => {
                    config_pkt.extend_from_slice(&[0, 0, 0, 1]);
                    config_pkt.extend_from_slice(nal.payload);
                }
                _ => {
                    idr_pkt.extend_from_slice(&[0, 0, 0, 1]);
                    idr_pkt.extend_from_slice(nal.payload);
                }
            }
        }

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_secret = [0u8; 32];
            sock.read_exact(&mut got_secret).await.unwrap();
            assert_eq!(got_secret, secret);

            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&48u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&32u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();

            sock.write_all(&make_packet(0, true, false, &config_pkt))
                .await
                .unwrap();
            sock.write_all(&make_packet(33_000, false, true, &idr_pkt))
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        });

        let ctl_srv = tokio::spawn(async move {
            let (stream, _) = ctl_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0);
            assert!(line.starts_with("video_request_sync"));
            reader
                .get_mut()
                .write_all(b"{\"ok\":true,\"sync\":true}\n")
                .await
                .unwrap();
            reader.get_mut().flush().await.unwrap();
        });

        let ctl = HelperDexClient::connect_socket(ctl_addr, Duration::from_secs(2))
            .await
            .unwrap();
        let client = HelperVideoClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap()
            .with_control(ctl);

        assert_eq!(client.header().codec, "h264");
        assert_eq!((client.header().width, client.header().height), (48, 32));

        let frame = client
            .latest_frame_after(0, Duration::from_secs(3))
            .await
            .expect("decoded frame from HelperVideoClient");
        assert_eq!((frame.width, frame.height), (48, 32));
        assert_eq!(frame.pts_us, 33_000);
        assert_eq!(
            &frame.png[..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );

        let rgb = client.latest_frame_rgb().expect("rgb frame");
        assert_eq!(rgb.rgb.len(), 48 * 32 * 3);
        assert_eq!(rgb.seq, frame.seq);

        let st = client.stats();
        assert_eq!(st.packets_received, 2);
        assert_eq!(st.config_packets_received, 1);
        assert_eq!(st.keyframes_received, 1);
        assert_eq!(st.frames_decoded, 1);
        assert_eq!(st.decode_errors, 0);
        assert_eq!(st.last_pts_us, 33_000);

        client.request_sync(Duration::from_secs(2)).await.unwrap();
        client.close().await;
        ctl_srv.await.unwrap();
        video_srv.await.unwrap();
    }

    fn split_config_and_idr(bitstream: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let nals = crate::video_decode::split_annex_b_nals(bitstream);
        let mut config_pkt = Vec::new();
        let mut idr_pkt = Vec::new();
        for nal in nals {
            match nal.kind {
                crate::video_decode::NalUnitKind::Sps | crate::video_decode::NalUnitKind::Pps => {
                    config_pkt.extend_from_slice(&[0, 0, 0, 1]);
                    config_pkt.extend_from_slice(nal.payload);
                }
                _ => {
                    idr_pkt.extend_from_slice(&[0, 0, 0, 1]);
                    idr_pkt.extend_from_slice(nal.payload);
                }
            }
        }
        (config_pkt, idr_pkt)
    }

    #[tokio::test]
    async fn helper_video_tracks_midstream_rotation_dimensions() {
        let secret = [0x3Cu8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut enc_portrait = Encoder::new(EncoderConfig::baseline(48, 32)).unwrap();
        let src_portrait = YuvFrame::black(48, 32);
        let (cfg1, idr1) = split_config_and_idr(&enc_portrait.encode(&src_portrait));

        let mut enc_rotated = Encoder::new(EncoderConfig::baseline(32, 64)).unwrap();
        let src_rotated = YuvFrame::black(32, 64);
        let (cfg2, idr2) = split_config_and_idr(&enc_rotated.encode(&src_rotated));

        let (rot_tx, rot_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_secret = [0u8; 32];
            sock.read_exact(&mut got_secret).await.unwrap();

            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&48u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&32u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();

            sock.write_all(&make_packet(0, true, false, &cfg1))
                .await
                .unwrap();
            sock.write_all(&make_packet(10_000, false, true, &idr1))
                .await
                .unwrap();
            sock.flush().await.unwrap();

            let _ = rot_rx.await;
            // Mid-stream rotation: MediaCodec restarts with new SPS/PPS + IDR, NO new 12-byte header.
            sock.write_all(&make_packet(20_000, true, false, &cfg2))
                .await
                .unwrap();
            sock.write_all(&make_packet(30_000, false, true, &idr2))
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });

        let client = HelperVideoClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(client.current_dimensions(), (48, 32));

        let f1 = client
            .latest_frame_after(0, Duration::from_secs(3))
            .await
            .expect("initial 48x32 frame");
        assert_eq!((f1.width, f1.height), (48, 32));
        assert_eq!(client.current_dimensions(), (48, 32));
        assert_eq!((client.stats().width, client.stats().height), (48, 32));

        let _ = rot_tx.send(());
        let f2 = client
            .latest_frame_after(f1.seq, Duration::from_secs(3))
            .await
            .expect("rotated 32x64 frame");
        assert_eq!((f2.width, f2.height), (32, 64));
        assert_eq!(client.current_dimensions(), (32, 64));
        let st = client.stats();
        assert_eq!((st.width, st.height), (32, 64));
        assert_eq!(st.decoder_resets, 1);

        // Even after close(), tracked dimensions remain 32x64 (not stale 48x32 header).
        client.close().await;
        assert_eq!(client.current_dimensions(), (32, 64));
        let st_closed = client.stats();
        assert_eq!((st_closed.width, st_closed.height), (32, 64));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_video_handles_inband_resize_sentinel_header() {
        let secret = [0x4Du8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (send_resize_tx, send_resize_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_secret = [0u8; 32];
            sock.read_exact(&mut got_secret).await.unwrap();
            assert_eq!(got_secret, secret);

            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&1080u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&1920u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.flush().await.unwrap();

            let _ = send_resize_rx.await;
            let mut resize_payload = [0u8; 12];
            resize_payload[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            resize_payload[4..8].copy_from_slice(&1920u32.to_be_bytes());
            resize_payload[8..12].copy_from_slice(&1080u32.to_be_bytes());

            let mut resize_pkt = Vec::with_capacity(24);
            resize_pkt.extend_from_slice(&HELPER_VIDEO_RESIZE_SENTINEL.to_be_bytes());
            resize_pkt.extend_from_slice(&(resize_payload.len() as u32).to_be_bytes());
            resize_pkt.extend_from_slice(&resize_payload);
            sock.write_all(&resize_pkt).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let client = HelperVideoClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(client.current_dimensions(), (1080, 1920));
        assert_eq!(
            (client.header().width, client.header().height),
            (1080, 1920)
        );

        let _ = send_resize_tx.send(());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while client.current_dimensions() != (1920, 1080) && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert_eq!(client.current_dimensions(), (1920, 1080));
        let live_hdr = client.header();
        assert_eq!(live_hdr.codec_id, SCRCPY_CODEC_ID_H264);
        assert_eq!(live_hdr.codec, "h264");
        assert_eq!((live_hdr.width, live_hdr.height), (1920, 1080));

        // Give decode thread a moment to process Reset and verify zero decode errors.
        let reset_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while client.stats().decoder_resets == 0 && tokio::time::Instant::now() < reset_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = client.stats();
        assert_eq!((st.width, st.height), (1920, 1080));
        assert_eq!(st.decode_errors, 0);
        assert!(st.decoder_resets >= 1);
        assert_eq!(st.config_packets_received, 0);
        assert_eq!(st.keyframes_received, 0);

        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_video_resize_sentinel_after_decoded_frame_does_not_revert_to_stale_frame_dims()
    {
        let secret = [0x7Eu8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut enc1 = Encoder::new(EncoderConfig::baseline(32, 48)).unwrap();
        let (cfg1, idr1) = split_config_and_idr(&enc1.encode(&YuvFrame::black(32, 48)));

        let mut enc2 = Encoder::new(EncoderConfig::baseline(64, 32)).unwrap();
        let (cfg2, idr2) = split_config_and_idr(&enc2.encode(&YuvFrame::black(64, 32)));

        let (step1_tx, step1_rx) = tokio::sync::oneshot::channel::<()>();
        let (step2_tx, step2_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_secret = [0u8; 32];
            sock.read_exact(&mut got_secret).await.unwrap();

            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&32u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&48u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.write_all(&make_packet(0, true, false, &cfg1))
                .await
                .unwrap();
            sock.write_all(&make_packet(10_000, false, true, &idr1))
                .await
                .unwrap();
            sock.flush().await.unwrap();

            let _ = step1_rx.await;
            let mut resize_pkt = Vec::with_capacity(24);
            resize_pkt.extend_from_slice(&HELPER_VIDEO_RESIZE_SENTINEL.to_be_bytes());
            resize_pkt.extend_from_slice(&12u32.to_be_bytes());
            resize_pkt.extend_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            resize_pkt.extend_from_slice(&64u32.to_be_bytes());
            resize_pkt.extend_from_slice(&32u32.to_be_bytes());
            sock.write_all(&resize_pkt).await.unwrap();
            sock.flush().await.unwrap();

            let _ = step2_rx.await;
            sock.write_all(&make_packet(20_000, true, false, &cfg2))
                .await
                .unwrap();
            sock.write_all(&make_packet(30_000, false, true, &idr2))
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let client = HelperVideoClient::connect_tcp(addr, &secret, Duration::from_secs(2))
            .await
            .unwrap();
        let f1 = client
            .latest_frame_after(0, Duration::from_secs(3))
            .await
            .expect("initial 32x48 frame");
        assert_eq!((f1.width, f1.height), (32, 48));

        let _ = step1_tx.send(());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while client.current_dimensions() != (64, 32) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(client.current_dimensions(), (64, 32));
        assert_eq!((client.header().width, client.header().height), (64, 32));

        let _ = step2_tx.send(());
        let f2 = client
            .latest_frame_after(f1.seq, Duration::from_secs(3))
            .await
            .expect("post-sentinel 64x32 frame");
        assert_eq!((f2.width, f2.height), (64, 32));
        let st = client.stats();
        assert_eq!(st.decode_errors, 0);
        assert_eq!((st.width, st.height), (64, 32));

        client.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn helper_video_closes_mpa_channel_on_eof_and_triggers_sync_on_demand() {
        let video_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let video_addr = video_listener.local_addr().unwrap();
        let ctl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctl_addr = ctl_listener.local_addr().unwrap();
        let secret = [0x33u8; HELPER_VIDEO_SECRET_LEN];
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();

        let video_srv = tokio::spawn(async move {
            let (mut sock, _) = video_listener.accept().await.unwrap();
            let mut got = [0u8; HELPER_VIDEO_SECRET_LEN];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(got, secret);
            let mut hdr = Vec::with_capacity(12);
            hdr.extend_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr.extend_from_slice(&32u32.to_be_bytes());
            hdr.extend_from_slice(&32u32.to_be_bytes());
            sock.write_all(&hdr).await.unwrap();
            sock.flush().await.unwrap();
            let _ = eof_rx.await;
            // Drop socket -> EOF must close MPA channel.
        });

        let ctl_srv = tokio::spawn(async move {
            let (sock, _) = ctl_listener.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0);
            assert_eq!(line.trim(), "video_request_sync");
            reader
                .get_mut()
                .write_all(b"{\"ok\":true}\n")
                .await
                .unwrap();
            reader.get_mut().flush().await.unwrap();
        });

        let ctl = HelperDexClient::connect_socket(ctl_addr, Duration::from_secs(2))
            .await
            .unwrap();
        let client = HelperVideoClient::connect_tcp(video_addr, &secret, Duration::from_secs(2))
            .await
            .unwrap()
            .with_control(ctl);

        // Subscribing on MPA channel triggers video_request_sync even on static screen.
        let sub = client.mpa_hub().channel(MPA_CHANNEL_VIDEO).subscribe();
        tokio::time::timeout(Duration::from_secs(2), ctl_srv)
            .await
            .expect("MPA demand should trigger video_request_sync")
            .unwrap();

        // Trigger EOF on video stream -> sub.recv() must return None promptly.
        let _ = eof_tx.send(());
        assert!(sub.recv_timeout(Duration::from_secs(2)).await.is_none());
        assert!(client.nalu_metrics().closed);
        client.close().await;
        video_srv.await.unwrap();
    }
}
