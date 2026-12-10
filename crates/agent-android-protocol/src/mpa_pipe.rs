//! Demand-driven, zero-copy media pipe hub inspired by the ModalAI VOXL MPA
//! (`voxl-camera-server` / `voxl-streamer` / `voxl-uvc-server`) publish/subscribe model.
//!
//! A [`MpaPipeHub`] owns named channels (`video`, `camera`, `audio`). Every channel is a
//! single-producer / multi-consumer fan-out of reference-counted [`EncodedVideoUnit`]s
//! (`Arc<EncodedVideoUnit>` over a shared [`Bytes`] buffer, so fan-out never copies payloads):
//!
//! - **Demand-driven lifecycle**: the capture/encoder side asks [`MpaChannel::wants_frames`] (or
//!   registers a demand callback). `subscribers: 0 -> 1` raises [`MpaDemandEvent::Start`] /
//!   [`MpaDemandEvent::Resume`] and sets `needs_idr`; `1 -> 0` raises [`MpaDemandEvent::Idle`] so
//!   no encoder cycles are burned while nobody watches. Publishing into an idle channel is a
//!   cheap no-op (only the codec config cache is refreshed).
//! - **Bounded drop-oldest backpressure**: each subscriber owns a small ring. A slow consumer
//!   loses its *oldest* units (and, for keyframe-gated video, the now-undecodable delta units
//!   that followed) instead of ever blocking the publisher.
//! - **Late-join config replay**: the latest codec config (`SPS`/`PPS`/`VPS`, or the AV1
//!   sequence-header OBU) is cached and replayed to every new subscriber before its first IDR;
//!   delta units are withheld from a new video subscriber until a keyframe arrives.
//! - **Live metrics**: [`MpaPipeMetrics`] snapshots subscribers, publish/drop counters, byte
//!   totals, a sliding-window fps estimate and bitrate.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::Serialize;
use tokio::sync::Notify;

use crate::media_codecs::{VideoCodec, inspect_av1_obu, inspect_h265_annexb};
use crate::video_decode::{NalUnitKind, inspect_annex_b, split_annex_b_nals};

/// Canonical channel name for the screen-mirror video stream.
pub const MPA_CHANNEL_VIDEO: &str = "video";
/// Canonical channel name for a device camera stream.
pub const MPA_CHANNEL_CAMERA: &str = "camera";
/// Canonical channel name for device audio.
pub const MPA_CHANNEL_AUDIO: &str = "audio";

/// Default per-subscriber ring depth (units).
pub const DEFAULT_MPA_SUBSCRIBER_DEPTH: usize = 32;
/// Smallest allowed per-subscriber ring depth.
pub const MIN_MPA_SUBSCRIBER_DEPTH: usize = 4;
/// Sliding window (ms) used for the fps / bitrate estimate.
pub const MPA_RATE_WINDOW_MS: u64 = 2_000;
/// Maximum number of distinct cached config units replayed to late joiners.
const MAX_CACHED_CONFIG_UNITS: usize = 8;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Payload codec carried by a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MpaCodec {
    H264,
    H265,
    Av1,
    Pcm,
    Opus,
}

impl MpaCodec {
    pub fn is_video(self) -> bool {
        matches!(self, Self::H264 | Self::H265 | Self::Av1)
    }
}

impl From<VideoCodec> for MpaCodec {
    fn from(value: VideoCodec) -> Self {
        match value {
            VideoCodec::H264 => Self::H264,
            VideoCodec::H265 => Self::H265,
            VideoCodec::Av1 => Self::Av1,
        }
    }
}

/// Kind of a named channel (selects keyframe-gating behaviour).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MpaChannelKind {
    Video,
    Camera,
    Audio,
}

impl MpaChannelKind {
    /// Infer the kind from a channel name; unknown names behave like `video`.
    pub fn from_name(name: &str) -> Self {
        match name {
            MPA_CHANNEL_CAMERA => Self::Camera,
            MPA_CHANNEL_AUDIO => Self::Audio,
            _ => Self::Video,
        }
    }

    /// Whether subscribers must wait for a keyframe before receiving delta units.
    pub fn requires_keyframe(self) -> bool {
        !matches!(self, Self::Audio)
    }
}

/// One encoded access unit (Annex-B H.264/H.265, AV1 OBU temporal unit, or an audio packet).
///
/// Shared as `Arc<EncodedVideoUnit>` with a reference-counted [`Bytes`] payload: fan-out to any
/// number of subscribers clones pointers, never frame data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedVideoUnit {
    /// Per-channel monotonically increasing sequence assigned on publish (`0` before publish).
    pub seq: u64,
    pub codec: MpaCodec,
    pub pts_us: u64,
    /// Random-access point (IDR / IRAP / AV1 key frame). Always `true` for audio.
    pub is_keyframe: bool,
    /// Pure codec config (parameter sets / sequence header only, no picture data).
    pub is_config: bool,
    pub data: Bytes,
}

impl EncodedVideoUnit {
    pub fn new(
        codec: MpaCodec,
        pts_us: u64,
        data: impl Into<Bytes>,
        is_config: bool,
        is_keyframe: bool,
    ) -> Self {
        Self {
            seq: 0,
            codec,
            pts_us,
            is_keyframe,
            is_config,
            data: data.into(),
        }
    }

    /// Build a unit from a raw packet, combining caller hints (e.g. scrcpy header flags) with
    /// bitstream inspection. A packet is *pure config* when it has parameter sets but no slices.
    pub fn classify(
        codec: MpaCodec,
        pts_us: u64,
        data: impl Into<Bytes>,
        hint_config: bool,
        hint_keyframe: bool,
    ) -> Self {
        let data: Bytes = data.into();
        let (config, key) = match codec {
            MpaCodec::H264 => {
                let i = inspect_annex_b(&data);
                (
                    (i.has_sps || i.has_pps) && !i.has_idr && !i.has_non_idr,
                    i.has_idr,
                )
            }
            MpaCodec::H265 => {
                let i = inspect_h265_annexb(&data);
                (
                    i.has_sequence_header && !i.has_keyframe && !i.has_non_keyframe,
                    i.has_keyframe,
                )
            }
            MpaCodec::Av1 => {
                let i = inspect_av1_obu(&data);
                (
                    i.has_sequence_header && !i.has_keyframe && !i.has_non_keyframe,
                    i.has_keyframe,
                )
            }
            MpaCodec::Pcm | MpaCodec::Opus => (false, true),
        };
        let is_config = hint_config || config;
        Self {
            seq: 0,
            codec,
            pts_us,
            is_keyframe: !is_config && (hint_keyframe || key),
            is_config,
            data,
        }
    }
}

/// Collect parameter-set NAL units (`SPS`/`PPS`, plus `VPS` for HEVC) of an Annex-B access unit
/// into a standalone 4-byte-start-code config buffer, or the AV1 sequence-header OBU.
pub fn extract_codec_config(codec: MpaCodec, data: &[u8]) -> Option<Bytes> {
    let mut out = Vec::new();
    match codec {
        MpaCodec::H264 => {
            for nal in split_annex_b_nals(data) {
                if matches!(nal.kind, NalUnitKind::Sps | NalUnitKind::Pps) {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(nal.payload);
                }
            }
        }
        MpaCodec::H265 => {
            for nal in split_annex_b_nals(data) {
                let t = (nal.payload[0] >> 1) & 0x3F;
                if (32..=34).contains(&t) {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(nal.payload);
                }
            }
        }
        MpaCodec::Av1 => {
            let mut pos = 0usize;
            while pos < data.len() {
                let start = pos;
                let header = data[pos];
                if header & 0x80 != 0 {
                    break;
                }
                let obu_type = (header >> 3) & 0x0F;
                let ext = header & 0x04 != 0;
                let sized = header & 0x02 != 0;
                pos += 1 + usize::from(ext);
                if pos > data.len() {
                    break;
                }
                let len = if sized {
                    let mut v = 0u64;
                    let mut n = 0usize;
                    let mut ok = false;
                    for (i, &b) in data[pos..].iter().take(8).enumerate() {
                        v |= u64::from(b & 0x7F) << (i * 7);
                        n = i + 1;
                        if b & 0x80 == 0 {
                            ok = true;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                    let Ok(len) = usize::try_from(v) else {
                        break;
                    };
                    pos += n;
                    len
                } else {
                    data.len() - pos
                };
                let Some(end) = pos.checked_add(len).filter(|e| *e <= data.len()) else {
                    break;
                };
                if obu_type == 1 {
                    out.extend_from_slice(&data[start..end]);
                }
                pos = end;
            }
        }
        MpaCodec::Pcm | MpaCodec::Opus => {}
    }
    if out.is_empty() {
        None
    } else {
        Some(Bytes::from(out))
    }
}

/// Lifecycle edge raised when channel demand changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MpaDemandEvent {
    /// First subscriber ever: start capture/encoder.
    Start,
    /// First subscriber after an idle period: resume capture/encoder (request an IDR).
    Resume,
    /// Last subscriber left: pause capture/encoder.
    Idle,
}

/// Coarse channel state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MpaPipeState {
    Idle,
    Active,
}

/// Live snapshot of a channel.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MpaPipeMetrics {
    pub channel: String,
    pub kind: MpaChannelKind,
    pub state: MpaPipeState,
    pub active: bool,
    pub subscribers: usize,
    pub frames_published: u64,
    /// Units evicted from subscriber rings (summed over all subscribers).
    pub frames_dropped: u64,
    /// Units published while nobody was subscribed (never queued).
    pub frames_skipped_idle: u64,
    pub bytes_published: u64,
    pub keyframes_published: u64,
    pub fps_estimate: f64,
    pub bitrate_kbps: f64,
    pub needs_idr: bool,
    pub config_cached: bool,
    pub config_units: usize,
    pub demand_starts: u64,
    pub demand_idles: u64,
    pub last_pts_us: u64,
    pub closed: bool,
}

/// Result of [`MpaChannel::publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpaPublishOutcome {
    /// Nobody is subscribed; the unit was not queued.
    Idle,
    /// Queued to this many subscribers (some may have withheld it until their first keyframe).
    Delivered(usize),
    /// Channel closed.
    Closed,
}

#[derive(Debug)]
struct SubQueue {
    items: VecDeque<Arc<EncodedVideoUnit>>,
    waiting_keyframe: bool,
    depth: usize,
}

fn config_parameter_mask(codec: MpaCodec, data: &[u8]) -> u8 {
    let mut mask = 0u8;
    match codec {
        MpaCodec::H264 => {
            for nal in split_annex_b_nals(data) {
                match nal.kind {
                    NalUnitKind::Sps => mask |= 0b001,
                    NalUnitKind::Pps => mask |= 0b010,
                    _ => {}
                }
            }
        }
        MpaCodec::H265 => {
            for nal in split_annex_b_nals(data) {
                let t = (nal.payload[0] >> 1) & 0x3F;
                match t {
                    32 => mask |= 0b001,
                    33 => mask |= 0b010,
                    34 => mask |= 0b100,
                    _ => {}
                }
            }
        }
        MpaCodec::Av1 => {
            if inspect_av1_obu(data).has_sequence_header {
                mask |= 0b001;
            }
        }
        MpaCodec::Pcm | MpaCodec::Opus => {}
    }
    mask
}

impl SubQueue {
    /// Push `unit`, enforcing the ring bound by dropping the oldest data.
    /// Returns the number of evicted units.
    fn push(&mut self, unit: Arc<EncodedVideoUnit>, gate: bool) -> u64 {
        self.items.push_back(unit);
        let mut dropped = 0u64;
        let mut overflowed = false;
        while self.items.len() > self.depth {
            // Prefer evicting the oldest non-config unit *before* the newly pushed tail;
            // if only config units precede the tail, evict the oldest config unit (index 0)
            // so a fresh IDR or frame is never evicted by stale cached configs.
            let search_len = self.items.len().saturating_sub(1);
            let idx = self
                .items
                .iter()
                .take(search_len)
                .position(|u| !u.is_config)
                .unwrap_or(0);
            self.items.remove(idx);
            dropped += 1;
            overflowed = true;
        }
        if overflowed && gate {
            // The new queue head starts mid-GOP: discard undecodable leading deltas.
            while let Some(idx) = self.items.iter().position(|u| !u.is_config) {
                if self.items[idx].is_keyframe {
                    break;
                }
                self.items.remove(idx);
                dropped += 1;
            }
            if !self.items.iter().any(|u| !u.is_config && u.is_keyframe) {
                self.waiting_keyframe = true;
            }
        }
        dropped
    }
}

#[derive(Debug)]
struct SubShared {
    id: u64,
    queue: Mutex<SubQueue>,
    notify: Notify,
    dropped: AtomicU64,
    skipped: AtomicU64,
}

#[derive(Debug, Default)]
struct ChannelState {
    subs: Vec<Arc<SubShared>>,
    config: Vec<Arc<EncodedVideoUnit>>,
    config_epoch_complete: bool,
    started_once: bool,
    seq: u64,
    frames_published: u64,
    frames_dropped: u64,
    frames_skipped_idle: u64,
    bytes_published: u64,
    keyframes_published: u64,
    demand_starts: u64,
    demand_idles: u64,
    last_pts_us: u64,
    window: VecDeque<(u64, usize)>,
}

type DemandCallback = Arc<dyn Fn(MpaDemandEvent) + Send + Sync>;

/// One named pub/sub channel. Created through [`MpaPipeHub::channel`].
pub struct MpaChannel {
    name: String,
    kind: MpaChannelKind,
    depth: usize,
    state: Mutex<ChannelState>,
    needs_idr: AtomicBool,
    idr_notify: Arc<Notify>,
    closed: AtomicBool,
    callback: Mutex<Option<DemandCallback>>,
    next_sub_id: AtomicU64,
    epoch: Instant,
}

impl std::fmt::Debug for MpaChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MpaChannel")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl MpaChannel {
    fn new(name: &str, depth: usize) -> Self {
        Self {
            name: name.to_string(),
            kind: MpaChannelKind::from_name(name),
            depth: depth.max(MIN_MPA_SUBSCRIBER_DEPTH),
            state: Mutex::new(ChannelState::default()),
            needs_idr: AtomicBool::new(false),
            idr_notify: Arc::new(Notify::new()),
            closed: AtomicBool::new(false),
            callback: Mutex::new(None),
            next_sub_id: AtomicU64::new(1),
            epoch: Instant::now(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> MpaChannelKind {
        self.kind
    }

    pub fn subscriber_count(&self) -> usize {
        lock(&self.state).subs.len()
    }

    /// `true` while at least one subscriber exists: the capture/encoder loop should run.
    pub fn wants_frames(&self) -> bool {
        self.subscriber_count() > 0 && !self.closed.load(Ordering::Acquire)
    }

    /// Whether the encoder should produce an IDR / key frame as soon as possible.
    pub fn needs_idr(&self) -> bool {
        self.needs_idr.load(Ordering::Acquire)
    }

    /// Consume the `needs_idr` flag (returns the previous value).
    pub fn take_needs_idr(&self) -> bool {
        self.needs_idr.swap(false, Ordering::AcqRel)
    }

    /// Explicitly request an IDR (e.g. after a decoder reset).
    pub fn request_idr(&self) {
        self.needs_idr.store(true, Ordering::Release);
        self.idr_notify.notify_one();
    }

    /// Wakeup signal notified whenever `needs_idr` transitions to `true` (on new subscriber,
    /// slow-subscriber overflow, or explicit [`Self::request_idr`]) and on [`Self::close`].
    pub fn idr_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.idr_notify)
    }

    /// Currently cached codec config units (replayed to late joiners).
    pub fn cached_config(&self) -> Vec<Arc<EncodedVideoUnit>> {
        lock(&self.state).config.clone()
    }

    /// Register a callback invoked (outside any internal lock) on demand edges.
    pub fn set_demand_callback(&self, cb: impl Fn(MpaDemandEvent) + Send + Sync + 'static) {
        *lock(&self.callback) = Some(Arc::new(cb));
    }

    fn fire(&self, event: MpaDemandEvent) {
        let cb = lock(&self.callback).clone();
        if let Some(cb) = cb {
            cb(event);
        }
    }

    /// Subscribe. The returned queue is pre-filled with the cached codec config.
    pub fn subscribe(self: &Arc<Self>) -> MpaSubscriber {
        let gate = self.kind.requires_keyframe();
        let (shared, event, notify_idr) = {
            let mut st = lock(&self.state);
            let max_prefill = self.depth.saturating_sub(1);
            let skip = st.config.len().saturating_sub(max_prefill);
            let shared = Arc::new(SubShared {
                id: self.next_sub_id.fetch_add(1, Ordering::Relaxed),
                queue: Mutex::new(SubQueue {
                    items: st.config.iter().skip(skip).cloned().collect(),
                    waiting_keyframe: gate,
                    depth: self.depth,
                }),
                notify: Notify::new(),
                dropped: AtomicU64::new(0),
                skipped: AtomicU64::new(0),
            });
            st.subs.push(Arc::clone(&shared));
            let mut event = None;
            let mut notify_idr = false;
            if st.subs.len() == 1 {
                event = Some(if st.started_once {
                    MpaDemandEvent::Resume
                } else {
                    MpaDemandEvent::Start
                });
                st.started_once = true;
                st.demand_starts += 1;
                self.needs_idr.store(true, Ordering::Release);
                notify_idr = true;
            } else if gate {
                // A late joiner cannot decode until an IDR: ask the encoder for one.
                self.needs_idr.store(true, Ordering::Release);
                notify_idr = true;
            }
            (shared, event, notify_idr)
        };
        if notify_idr {
            self.idr_notify.notify_one();
        }
        if shared_has_items(&shared) {
            shared.notify.notify_one();
        }
        if let Some(event) = event {
            self.fire(event);
        }
        MpaSubscriber {
            channel: Arc::clone(self),
            shared,
        }
    }

    fn unsubscribe(&self, id: u64) {
        let idle = {
            let mut st = lock(&self.state);
            let before = st.subs.len();
            st.subs.retain(|s| s.id != id);
            if before > 0 && st.subs.is_empty() {
                st.demand_idles += 1;
                self.needs_idr.store(false, Ordering::Release);
                true
            } else {
                false
            }
        };
        if idle {
            self.fire(MpaDemandEvent::Idle);
        }
    }

    /// Publish a unit using the channel's monotonic clock.
    pub fn publish(&self, unit: EncodedVideoUnit) -> MpaPublishOutcome {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        self.publish_at(unit, now_ms)
    }

    /// Publish with an explicit clock reading (deterministic rate estimates for tests/replay).
    pub fn publish_at(&self, mut unit: EncodedVideoUnit, now_ms: u64) -> MpaPublishOutcome {
        if self.closed.load(Ordering::Acquire) {
            return MpaPublishOutcome::Closed;
        }
        let gate = self.kind.requires_keyframe();
        let mut st = lock(&self.state);
        st.seq += 1;
        unit.seq = st.seq;
        let len = unit.data.len();
        let is_key = unit.is_keyframe;
        let is_config = unit.is_config;
        let inline_cfg = if !is_config && is_key && unit.codec.is_video() {
            extract_codec_config(unit.codec, &unit.data)
        } else {
            None
        };
        let pts = unit.pts_us;
        let codec = unit.codec;
        let unit = Arc::new(unit);

        // Keep the late-join config cache fresh even while idle.
        // Cap cached configs strictly below `self.depth` so pre-filling a subscriber queue
        // always leaves room for an incoming IDR, and supersede stale configs on rotation/resize.
        let max_cached_configs = MAX_CACHED_CONFIG_UNITS
            .min(self.depth.saturating_sub(1))
            .max(1);
        if is_config {
            if st.config_epoch_complete {
                st.config.clear();
                st.config_epoch_complete = false;
            } else {
                let incoming_mask = config_parameter_mask(unit.codec, &unit.data);
                st.config.retain(|c| {
                    if c.data == unit.data {
                        return false;
                    }
                    if incoming_mask != 0
                        && (config_parameter_mask(c.codec, &c.data) & incoming_mask) != 0
                    {
                        return false;
                    }
                    true
                });
            }
            while st.config.len() >= max_cached_configs {
                st.config.remove(0);
            }
            st.config.push(Arc::clone(&unit));
        } else {
            st.config_epoch_complete = true;
            if let Some(cfg) = inline_cfg {
                let same = st.config.len() == 1 && st.config[0].data == cfg;
                if !same {
                    st.config = vec![Arc::new(EncodedVideoUnit {
                        seq: unit.seq,
                        codec,
                        pts_us: pts,
                        is_keyframe: false,
                        is_config: true,
                        data: cfg,
                    })];
                }
            }
        }

        if st.subs.is_empty() {
            st.frames_skipped_idle += 1;
            return MpaPublishOutcome::Idle;
        }

        st.frames_published += 1;
        st.bytes_published += len as u64;
        st.last_pts_us = pts;
        if is_key && !is_config {
            st.keyframes_published += 1;
            self.needs_idr.store(false, Ordering::Release);
        }
        if !is_config {
            st.window.push_back((now_ms, len));
        }
        while st
            .window
            .front()
            .is_some_and(|(t, _)| now_ms.saturating_sub(*t) > MPA_RATE_WINDOW_MS)
        {
            st.window.pop_front();
        }

        let mut evicted = 0u64;
        let mut any_resync = false;
        for sub in &st.subs {
            let mut q = lock(&sub.queue);
            if gate && q.waiting_keyframe && !is_key && !is_config {
                sub.skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if is_key && !is_config {
                q.waiting_keyframe = false;
            }
            let dropped = q.push(Arc::clone(&unit), gate);
            let needs_resync = gate && q.waiting_keyframe;
            drop(q);
            if dropped > 0 {
                sub.dropped.fetch_add(dropped, Ordering::Relaxed);
                evicted += dropped;
            }
            if needs_resync {
                self.needs_idr.store(true, Ordering::Release);
                any_resync = true;
            }
            sub.notify.notify_one();
        }
        st.frames_dropped += evicted;
        let delivered = st.subs.len();
        drop(st);
        if any_resync {
            self.idr_notify.notify_one();
        }
        MpaPublishOutcome::Delivered(delivered)
    }

    /// Metrics at the channel's monotonic clock.
    pub fn metrics(&self) -> MpaPipeMetrics {
        self.metrics_at(self.epoch.elapsed().as_millis() as u64)
    }

    /// Metrics evaluated at an explicit clock reading.
    pub fn metrics_at(&self, now_ms: u64) -> MpaPipeMetrics {
        let st = lock(&self.state);
        let live: Vec<&(u64, usize)> = st
            .window
            .iter()
            .filter(|(t, _)| now_ms.saturating_sub(*t) <= MPA_RATE_WINDOW_MS)
            .collect();
        let (fps, kbps) = if live.len() >= 2 {
            let first = live[0].0;
            let last = live[live.len() - 1].0;
            let span_ms = last.saturating_sub(first).max(1) as f64;
            let bytes: usize = live.iter().skip(1).map(|(_, b)| *b).sum();
            (
                (live.len() - 1) as f64 * 1000.0 / span_ms,
                bytes as f64 * 8.0 / span_ms,
            )
        } else {
            (0.0, 0.0)
        };
        let subscribers = st.subs.len();
        let closed = self.closed.load(Ordering::Acquire);
        MpaPipeMetrics {
            channel: self.name.clone(),
            kind: self.kind,
            state: if subscribers > 0 && !closed {
                MpaPipeState::Active
            } else {
                MpaPipeState::Idle
            },
            active: subscribers > 0 && !closed,
            subscribers,
            frames_published: st.frames_published,
            frames_dropped: st.frames_dropped,
            frames_skipped_idle: st.frames_skipped_idle,
            bytes_published: st.bytes_published,
            keyframes_published: st.keyframes_published,
            fps_estimate: fps,
            bitrate_kbps: kbps,
            needs_idr: self.needs_idr.load(Ordering::Acquire),
            config_cached: !st.config.is_empty(),
            config_units: st.config.len(),
            demand_starts: st.demand_starts,
            demand_idles: st.demand_idles,
            last_pts_us: st.last_pts_us,
            closed,
        }
    }

    /// Close the channel: further publishes are refused and blocked receivers drain then end.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for sub in &lock(&self.state).subs {
            sub.notify.notify_one();
        }
        self.idr_notify.notify_waiters();
    }
}

fn shared_has_items(shared: &SubShared) -> bool {
    !lock(&shared.queue).items.is_empty()
}

/// Bounded drop-oldest consumer handle. Dropping it unsubscribes (and may raise `Idle`).
pub struct MpaSubscriber {
    channel: Arc<MpaChannel>,
    shared: Arc<SubShared>,
}

impl std::fmt::Debug for MpaSubscriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MpaSubscriber")
            .field("channel", &self.channel.name)
            .field("id", &self.shared.id)
            .finish()
    }
}

impl MpaSubscriber {
    pub fn id(&self) -> u64 {
        self.shared.id
    }

    pub fn try_recv(&self) -> Option<Arc<EncodedVideoUnit>> {
        lock(&self.shared.queue).items.pop_front()
    }

    /// Take everything currently queued.
    pub fn drain(&self) -> Vec<Arc<EncodedVideoUnit>> {
        lock(&self.shared.queue).items.drain(..).collect()
    }

    pub fn pending(&self) -> usize {
        lock(&self.shared.queue).items.len()
    }

    /// Units evicted from this subscriber's ring by backpressure.
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Delta units withheld because no keyframe had arrived yet.
    pub fn skipped_until_keyframe(&self) -> u64 {
        self.shared.skipped.load(Ordering::Relaxed)
    }

    pub fn is_waiting_keyframe(&self) -> bool {
        lock(&self.shared.queue).waiting_keyframe
    }

    /// Await the next unit; `None` once the channel is closed and drained.
    pub async fn recv(&self) -> Option<Arc<EncodedVideoUnit>> {
        loop {
            if let Some(u) = self.try_recv() {
                return Some(u);
            }
            if self.channel.closed.load(Ordering::Acquire) {
                return self.try_recv();
            }
            self.shared.notify.notified().await;
        }
    }

    /// Like [`Self::recv`] but gives up after `timeout` (`None`).
    pub async fn recv_timeout(&self, timeout: Duration) -> Option<Arc<EncodedVideoUnit>> {
        tokio::time::timeout(timeout, self.recv()).await.ok()?
    }
}

impl Drop for MpaSubscriber {
    fn drop(&mut self) {
        self.channel.unsubscribe(self.shared.id);
    }
}

/// Hub of named channels.
#[derive(Clone)]
pub struct MpaPipeHub {
    channels: Arc<Mutex<BTreeMap<String, Arc<MpaChannel>>>>,
    depth: usize,
}

impl Default for MpaPipeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MpaPipeHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MpaPipeHub")
            .field("channels", &lock(&self.channels).keys().collect::<Vec<_>>())
            .finish()
    }
}

impl MpaPipeHub {
    pub fn new() -> Self {
        Self::with_subscriber_depth(DEFAULT_MPA_SUBSCRIBER_DEPTH)
    }

    pub fn with_subscriber_depth(depth: usize) -> Self {
        Self {
            channels: Arc::new(Mutex::new(BTreeMap::new())),
            depth,
        }
    }

    /// Get (or lazily create) a channel by name (`video`, `camera`, `audio`, or custom).
    pub fn channel(&self, name: &str) -> Arc<MpaChannel> {
        let key = name.trim().to_ascii_lowercase();
        let key = if key.is_empty() {
            MPA_CHANNEL_VIDEO.to_string()
        } else {
            key
        };
        let mut map = lock(&self.channels);
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(MpaChannel::new(&key, self.depth))),
        )
    }

    pub fn subscribe(&self, name: &str) -> MpaSubscriber {
        self.channel(name).subscribe()
    }

    pub fn publish(&self, name: &str, unit: EncodedVideoUnit) -> MpaPublishOutcome {
        self.channel(name).publish(unit)
    }

    pub fn metrics(&self, name: &str) -> Option<MpaPipeMetrics> {
        let key = name.trim().to_ascii_lowercase();
        lock(&self.channels).get(&key).map(|c| c.metrics())
    }

    pub fn all_metrics(&self) -> Vec<MpaPipeMetrics> {
        lock(&self.channels).values().map(|c| c.metrics()).collect()
    }

    /// Close every channel (end of session).
    pub fn close_all(&self) {
        for c in lock(&self.channels).values() {
            c.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    const SPS: &[u8] = &[0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e];
    const PPS: &[u8] = &[0, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2];
    const IDR: &[u8] = &[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00];
    const P: &[u8] = &[0, 0, 0, 1, 0x41, 0x9a, 0x00, 0x10];

    fn h264(data: &[u8], pts: u64) -> EncodedVideoUnit {
        EncodedVideoUnit::classify(MpaCodec::H264, pts, data.to_vec(), false, false)
    }

    fn cfg_bytes() -> Vec<u8> {
        [SPS, PPS].concat()
    }

    #[test]
    fn classify_detects_config_keyframe_and_delta() {
        let c = h264(&cfg_bytes(), 0);
        assert!(c.is_config && !c.is_keyframe);
        let k = h264(IDR, 1);
        assert!(k.is_keyframe && !k.is_config);
        let d = h264(P, 2);
        assert!(!d.is_keyframe && !d.is_config);
        let mixed = h264(&[SPS, PPS, IDR].concat(), 3);
        assert!(mixed.is_keyframe && !mixed.is_config);
        let scrcpy_cfg = EncodedVideoUnit::classify(MpaCodec::H264, 0, P.to_vec(), true, false);
        assert!(scrcpy_cfg.is_config && !scrcpy_cfg.is_keyframe);
        let a = EncodedVideoUnit::classify(MpaCodec::Pcm, 0, vec![0u8; 8], false, false);
        assert!(a.is_keyframe && !a.is_config);
    }

    #[test]
    fn extract_codec_config_h264_h265_av1() {
        let cfg = extract_codec_config(MpaCodec::H264, &[SPS, PPS, IDR].concat()).unwrap();
        assert_eq!(&cfg[..], &cfg_bytes()[..]);
        assert!(extract_codec_config(MpaCodec::H264, P).is_none());

        let vps = [0u8, 0, 0, 1, 0x40, 0x01, 0x0c];
        let sps = [0u8, 0, 0, 1, 0x42, 0x01, 0x01];
        let pps = [0u8, 0, 0, 1, 0x44, 0x01, 0xc0];
        let idr = [0u8, 0, 0, 1, 0x26, 0x01, 0xaf];
        let h265 =
            extract_codec_config(MpaCodec::H265, &[&vps[..], &sps, &pps, &idr].concat()).unwrap();
        assert_eq!(&h265[..], &[&vps[..], &sps, &pps].concat()[..]);

        // seq header OBU (type 1, has_size, size 2) + frame OBU (type 6).
        let seq = [0x0au8, 0x02, 0xaa, 0xbb];
        let frame = [0x32u8, 0x01, 0x10];
        let av1 = extract_codec_config(MpaCodec::Av1, &[&seq[..], &frame].concat()).unwrap();
        assert_eq!(&av1[..], &seq[..]);
        assert!(extract_codec_config(MpaCodec::Opus, b"x").is_none());
    }

    #[test]
    fn demand_lifecycle_start_idle_resume_and_needs_idr() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let events = Arc::new(StdMutex::new(Vec::new()));
        let ev = Arc::clone(&events);
        ch.set_demand_callback(move |e| ev.lock().unwrap().push(e));

        assert!(!ch.wants_frames());
        assert_eq!(ch.publish(h264(IDR, 0)), MpaPublishOutcome::Idle);
        assert_eq!(ch.metrics().frames_skipped_idle, 1);
        assert_eq!(ch.metrics().state, MpaPipeState::Idle);
        assert!(!ch.needs_idr());

        let s1 = ch.subscribe();
        assert!(ch.wants_frames());
        assert!(ch.needs_idr());
        assert!(ch.take_needs_idr());
        assert!(!ch.needs_idr());
        assert_eq!(ch.metrics().state, MpaPipeState::Active);

        let s2 = ch.subscribe();
        assert_eq!(ch.subscriber_count(), 2);
        drop(s1);
        assert_eq!(&*events.lock().unwrap(), &[MpaDemandEvent::Start]);
        drop(s2);
        assert_eq!(ch.subscriber_count(), 0);
        assert_eq!(
            &*events.lock().unwrap(),
            &[MpaDemandEvent::Start, MpaDemandEvent::Idle]
        );

        let _s3 = ch.subscribe();
        assert!(ch.needs_idr());
        let m = ch.metrics();
        assert_eq!((m.demand_starts, m.demand_idles), (2, 1));
        assert_eq!(events.lock().unwrap().last(), Some(&MpaDemandEvent::Resume));
    }

    #[test]
    fn late_joiner_gets_cached_config_then_waits_for_idr() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let early = ch.subscribe();
        ch.publish(h264(&cfg_bytes(), 0));
        ch.publish(h264(IDR, 10));
        ch.publish(h264(P, 20));
        assert_eq!(early.pending(), 3);

        let late = ch.subscribe();
        assert!(late.is_waiting_keyframe());
        assert!(ch.needs_idr());
        // Config replayed immediately.
        assert_eq!(late.pending(), 1);
        ch.publish(h264(P, 30));
        assert_eq!(late.pending(), 1);
        assert_eq!(late.skipped_until_keyframe(), 1);
        ch.publish(h264(IDR, 40));
        ch.publish(h264(P, 50));
        let got = late.drain();
        assert_eq!(
            got.iter()
                .map(|u| (u.is_config, u.is_keyframe))
                .collect::<Vec<_>>(),
            vec![(true, false), (false, true), (false, false)]
        );
        assert_eq!(&got[0].data[..], &cfg_bytes()[..]);
        assert!(!ch.needs_idr());
    }

    #[test]
    fn inline_parameter_sets_are_cached_for_late_joiners() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("camera");
        let _s = ch.subscribe();
        ch.publish(h264(&[SPS, PPS, IDR].concat(), 0));
        let cached = ch.cached_config();
        assert_eq!(cached.len(), 1);
        assert_eq!(&cached[0].data[..], &cfg_bytes()[..]);
        assert_eq!(ch.kind(), MpaChannelKind::Camera);
    }

    #[test]
    fn slow_subscriber_drops_oldest_and_never_blocks_publisher() {
        let hub = MpaPipeHub::with_subscriber_depth(4);
        let ch = hub.channel("video");
        let slow = ch.subscribe();
        let fast = ch.subscribe();
        ch.publish(h264(&cfg_bytes(), 0));
        for i in 0..40u64 {
            let unit = if i % 10 == 0 {
                h264(IDR, i)
            } else {
                h264(P, i)
            };
            assert!(matches!(ch.publish(unit), MpaPublishOutcome::Delivered(2)));
            // `fast` keeps up.
            while fast.try_recv().is_some() {}
        }
        assert!(slow.pending() <= 4);
        assert!(slow.dropped() > 0);
        assert_eq!(fast.dropped(), 0);
        let m = ch.metrics();
        assert_eq!(m.frames_published, 41);
        assert_eq!(m.frames_dropped, slow.dropped());
        // Queue head (after config) must be decodable: a keyframe, or the subscriber resyncs.
        let items = slow.drain();
        let first_pic = items.iter().find(|u| !u.is_config);
        assert!(first_pic.is_none_or(|u| u.is_keyframe));
        if first_pic.is_none() {
            assert!(slow.is_waiting_keyframe());
        }
    }

    #[test]
    fn overflow_without_keyframe_forces_resync_and_idr_request() {
        let hub = MpaPipeHub::with_subscriber_depth(4);
        let ch = hub.channel("video");
        let s = ch.subscribe();
        ch.publish(h264(IDR, 0));
        ch.take_needs_idr();
        for i in 1..=6u64 {
            ch.publish(h264(P, i));
        }
        assert!(s.is_waiting_keyframe());
        assert!(ch.needs_idr());
        ch.publish(h264(IDR, 100));
        assert!(!s.is_waiting_keyframe());
        assert!(s.drain().iter().any(|u| u.is_keyframe && u.pts_us == 100));
    }

    #[test]
    fn metrics_fps_bitrate_and_counters() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let s = ch.subscribe();
        // 30 fps, 1000-byte units for ~1s.
        for i in 0..31u64 {
            let mut u = EncodedVideoUnit::new(MpaCodec::H264, i, vec![1u8; 1000], false, i == 0);
            u.is_keyframe = i == 0;
            ch.publish_at(u, i * 1000 / 30);
            let _ = s.try_recv();
        }
        let m = ch.metrics_at(1000);
        assert_eq!(m.frames_published, 31);
        assert_eq!(m.bytes_published, 31_000);
        assert_eq!(m.keyframes_published, 1);
        assert!(
            (m.fps_estimate - 30.0).abs() < 0.6,
            "fps {}",
            m.fps_estimate
        );
        assert!(
            (m.bitrate_kbps - 240.0).abs() < 8.0,
            "kbps {}",
            m.bitrate_kbps
        );
        assert!(m.active && m.subscribers == 1);
        // Stalled stream decays to zero.
        let m = ch.metrics_at(10_000);
        assert_eq!((m.fps_estimate, m.bitrate_kbps), (0.0, 0.0));
        assert!(
            serde_json::to_string(&m)
                .unwrap()
                .contains("\"fps_estimate\"")
        );
    }

    #[test]
    fn audio_channel_is_not_keyframe_gated() {
        let hub = MpaPipeHub::new();
        let s = hub.subscribe("audio");
        assert!(!s.is_waiting_keyframe());
        let a = EncodedVideoUnit::classify(MpaCodec::Pcm, 7, vec![0u8; 320], false, false);
        hub.publish("audio", a);
        assert_eq!(s.try_recv().unwrap().pts_us, 7);
        assert_eq!(hub.all_metrics().len(), 1);
        assert_eq!(hub.metrics("AUDIO").unwrap().kind, MpaChannelKind::Audio);
        assert!(hub.metrics("nope").is_none());
    }

    #[test]
    fn zero_copy_fanout_shares_one_allocation() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let a = ch.subscribe();
        let b = ch.subscribe();
        ch.publish(h264(IDR, 1));
        let ua = a.try_recv().unwrap();
        let ub = b.try_recv().unwrap();
        assert!(Arc::ptr_eq(&ua, &ub));
        assert_eq!(ua.data.as_ptr(), ub.data.as_ptr());
    }

    #[tokio::test]
    async fn async_recv_wakes_on_publish_and_ends_on_close() {
        let hub = MpaPipeHub::new();
        let ch = hub.channel("video");
        let s = ch.subscribe();
        let ch2 = Arc::clone(&ch);
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ch2.publish(h264(IDR, 5));
            tokio::time::sleep(Duration::from_millis(20)).await;
            ch2.close();
        });
        let u = s.recv_timeout(Duration::from_secs(2)).await.unwrap();
        assert_eq!(u.pts_us, 5);
        assert!(s.recv_timeout(Duration::from_secs(2)).await.is_none());
        task.await.unwrap();
        assert_eq!(ch.publish(h264(P, 6)), MpaPublishOutcome::Closed);
        assert!(s.recv_timeout(Duration::from_millis(30)).await.is_none());
    }

    #[test]
    fn config_cache_rotate_back_evicts_stale_config_and_caps_below_depth() {
        let hub = MpaPipeHub::with_subscriber_depth(MIN_MPA_SUBSCRIBER_DEPTH);
        let ch = hub.channel("video");

        let portrait_cfg = [
            &[0u8, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e][..],
            &[0u8, 0, 0, 1, 0x68, 0xce, 0x06, 0xe2][..],
        ]
        .concat();
        let landscape_cfg = [
            &[0u8, 0, 0, 1, 0x67, 0x42, 0x00, 0x28][..],
            &[0u8, 0, 0, 1, 0x68, 0xce, 0x06, 0xe3][..],
        ]
        .concat();

        // Rotate Portrait -> Landscape -> Portrait.
        ch.publish(h264(&portrait_cfg, 1));
        ch.publish(h264(IDR, 2));
        ch.publish(h264(&landscape_cfg, 3));
        ch.publish(h264(IDR, 4));
        ch.publish(h264(&portrait_cfg, 5));
        ch.publish(h264(IDR, 6));

        let cached = ch.cached_config();
        assert_eq!(cached.len(), 1);
        assert_eq!(&cached[0].data[..], &portrait_cfg[..]);

        // Even with 10 distinct opaque config packets on depth=4, cache stays < depth and never evicts a new IDR.
        let sub = ch.subscribe();
        for i in 0..10u8 {
            ch.publish(EncodedVideoUnit::new(
                MpaCodec::H264,
                100 + u64::from(i),
                vec![0, 0, 0, 1, 0x06, i],
                true,
                false,
            ));
        }
        assert!(ch.cached_config().len() < MIN_MPA_SUBSCRIBER_DEPTH);
        ch.publish(h264(IDR, 500));
        let got = sub.drain();
        assert!(
            got.iter().any(|u| u.is_keyframe && u.pts_us == 500),
            "fresh IDR must never be evicted by cached configs"
        );
    }

    #[test]
    fn extract_codec_config_av1_leb128_handles_multibyte_without_overflow() {
        // OBU_SEQUENCE_HEADER (type 1, has_size=1) with 6-byte LEB128 encoding size=2.
        // On 32-bit targets `usize << 35` would overflow if not accumulated in u64.
        let obu = [
            0x0Au8, // header: type=1, has_size=1
            0x82, 0x80, 0x80, 0x80, 0x80, 0x00, // 6-byte LEB128 = 2
            0xAA, 0xBB, // payload (2 bytes)
        ];
        let cfg = extract_codec_config(MpaCodec::Av1, &obu).expect("valid 6-byte LEB128 OBU");
        assert_eq!(&cfg[..], &obu[..]);
    }
}
