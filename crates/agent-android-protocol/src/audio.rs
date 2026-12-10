//! Pure-Rust audio perception for the zero-APK helper's audio channel.
//!
//! * [`AudioFormat`] — sample rate / channel count of 16-bit little-endian PCM.
//! * [`AudioRingBuffer`] — bounded, latest-wins, frame-aligned PCM ring buffer.
//! * Level meters: [`compute_rms_dbfs`], [`compute_peak_dbfs`], [`speech_detected`],
//!   [`analyze_pcm16`] → [`AudioLevels`].
//! * [`encode_wav_pcm16`] / [`parse_wav_header`] — hand-written 44-byte RIFF/WAVE container.
//! * [`HelperAudioClient`] — connects to the helper's `localabstract:<socket>_audio` channel,
//!   performs the 32-byte secret handshake, reads the 12-byte header and framed PCM16LE chunks
//!   (`len: u32 BE` + `len` bytes) into a shared ring buffer.
//!
//! Audio is only ever held in memory; nothing here writes to disk. The handshake secret is
//! sent once and is never stored, formatted or logged.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use crate::adb::AdbClient;
use crate::error::{ProtocolError, ProtocolResult};
use crate::stream::BoxedAdbStream;

/// Default PCM sample rate (Hz) used by the helper audio channel.
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
/// Default channel count (stereo).
pub const AUDIO_CHANNELS: u16 = 2;
/// Bytes per 16-bit sample.
pub const AUDIO_BYTES_PER_SAMPLE: usize = 2;
/// Helper codec id for raw PCM16 (`'raw '`).
pub const AUDIO_CODEC_RAW: u32 = 0x7261_7720;
/// Alternate codec id also accepted as plain PCM16.
pub const AUDIO_CODEC_PCM: u32 = 0;
/// Length of the auth secret sent first on the audio channel.
pub const AUDIO_SECRET_LEN: usize = 32;
/// Length of the helper's reply header (`codec u32 BE`, `sample_rate u32 BE`, `channels u32 BE`).
pub const AUDIO_HEADER_LEN: usize = 12;
/// Maximum allowed byte length of a single framed audio chunk (`len: u32 BE` + payload).
pub const MAX_AUDIO_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Default silence gate in dBFS.
pub const DEFAULT_SILENCE_GATE_DB: f64 = -50.0;
/// dBFS floor returned for silence / empty input.
pub const AUDIO_DBFS_FLOOR: f64 = -120.0;
/// Default ring buffer retention used by [`HelperAudioClient`] (30 s).
pub const DEFAULT_AUDIO_RING_MS: u32 = 30_000;
/// Size of a canonical PCM WAV header.
pub const WAV_HEADER_LEN: usize = 44;

const FULL_SCALE: f64 = 32768.0;
/// Speech-ish zero-crossing-rate window (crossings per second of the DC-free mono signal).
const VAD_MIN_ZCR_PER_SEC: f64 = 150.0;
const VAD_MAX_ZCR_PER_SEC: f64 = 6000.0;
/// Minimum clip length (ms) before the VAD gives any verdict.
const VAD_MIN_DURATION_MS: u64 = 10;

/// PCM stream format (always signed 16-bit little-endian, interleaved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFormat {
    pub sample_rate: u32,
    pub channels: u16,
}

impl Default for AudioFormat {
    fn default() -> Self {
        Self {
            sample_rate: AUDIO_SAMPLE_RATE,
            channels: AUDIO_CHANNELS,
        }
    }
}

impl AudioFormat {
    /// Bytes per interleaved frame (`channels * 2`, at least one channel).
    pub fn frame_bytes(&self) -> usize {
        usize::from(self.channels.max(1)) * AUDIO_BYTES_PER_SAMPLE
    }

    /// Bytes of PCM per second.
    pub fn bytes_per_second(&self) -> u64 {
        u64::from(self.sample_rate) * self.frame_bytes() as u64
    }

    /// Duration in milliseconds of `bytes` of PCM (whole frames only).
    pub fn duration_ms_for_bytes(&self, bytes: usize) -> u64 {
        let rate = u64::from(self.sample_rate);
        if rate == 0 {
            return 0;
        }
        let frames = (bytes / self.frame_bytes()) as u64;
        frames * 1000 / rate
    }

    /// Bytes (frame aligned) covering `ms` milliseconds.
    pub fn bytes_for_ms(&self, ms: u64) -> usize {
        let frames = u64::from(self.sample_rate) * ms / 1000;
        usize::try_from(frames.saturating_mul(self.frame_bytes() as u64)).unwrap_or(usize::MAX)
    }
}

// ---------------------------------------------------------------------------------------
// Ring buffer
// ---------------------------------------------------------------------------------------

/// Bounded, frame-aligned PCM16 ring buffer. New audio overwrites the oldest audio.
#[derive(Debug, Clone)]
pub struct AudioRingBuffer {
    format: AudioFormat,
    buf: Vec<u8>,
    start: usize,
    len: usize,
    /// Bytes of an incomplete trailing frame, carried to the next push.
    carry: Vec<u8>,
    total_written: u64,
    overruns: u64,
    dropped_bytes: u64,
}

impl AudioRingBuffer {
    /// Create a ring holding up to `capacity_ms` of audio (at least one frame).
    pub fn new(format: AudioFormat, capacity_ms: u32) -> Self {
        let frame = format.frame_bytes();
        let cap = format.bytes_for_ms(u64::from(capacity_ms)).max(frame);
        Self {
            format,
            buf: vec![0; cap],
            start: 0,
            len: 0,
            carry: Vec::with_capacity(frame),
            total_written: 0,
            overruns: 0,
            dropped_bytes: 0,
        }
    }

    pub fn format(&self) -> AudioFormat {
        self.format
    }

    /// Capacity in bytes (a whole number of frames).
    pub fn capacity_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Append raw PCM16 LE bytes. A trailing partial frame (e.g. an odd byte) is carried over
    /// and completed by the next push. Oldest audio is overwritten when full.
    pub fn push_pcm(&mut self, data: &[u8]) {
        self.total_written = self.total_written.saturating_add(data.len() as u64);
        let frame = self.format.frame_bytes();
        let cap = self.buf.len();

        let mut owned;
        let input: &[u8] = if self.carry.is_empty() {
            data
        } else {
            owned = std::mem::take(&mut self.carry);
            owned.extend_from_slice(data);
            &owned
        };
        let aligned_len = input.len() - input.len() % frame;
        self.carry = input[aligned_len..].to_vec();
        let mut aligned = &input[..aligned_len];
        if aligned.is_empty() {
            return;
        }

        let mut dropped = 0usize;
        if aligned.len() > cap {
            dropped += aligned.len() - cap;
            aligned = &aligned[aligned.len() - cap..];
        }
        let free = cap - self.len;
        if aligned.len() > free {
            let evict = aligned.len() - free;
            self.start = (self.start + evict) % cap;
            self.len -= evict;
            dropped += evict;
        }
        if dropped > 0 {
            self.overruns += 1;
            self.dropped_bytes = self.dropped_bytes.saturating_add(dropped as u64);
        }

        let write_at = (self.start + self.len) % cap;
        let first = aligned.len().min(cap - write_at);
        self.buf[write_at..write_at + first].copy_from_slice(&aligned[..first]);
        let rest = aligned.len() - first;
        if rest > 0 {
            self.buf[..rest].copy_from_slice(&aligned[first..]);
        }
        self.len += aligned.len();
    }

    /// Copy the most recent `last_ms` of audio (or everything buffered when `None`).
    pub fn snapshot(&self, last_ms: Option<u32>) -> Vec<u8> {
        let want = match last_ms {
            Some(ms) => self.format.bytes_for_ms(u64::from(ms)).min(self.len),
            None => self.len,
        };
        let cap = self.buf.len();
        let from = (self.start + self.len - want) % cap;
        let first = want.min(cap - from);
        let mut out = Vec::with_capacity(want);
        out.extend_from_slice(&self.buf[from..from + first]);
        out.extend_from_slice(&self.buf[..want - first]);
        out
    }

    /// Buffered bytes.
    pub fn len_bytes(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Buffered audio duration in milliseconds.
    pub fn duration_ms(&self) -> u64 {
        self.format.duration_ms_for_bytes(self.len)
    }

    /// Total bytes ever pushed (including any carried / overwritten bytes).
    pub fn total_bytes_written(&self) -> u64 {
        self.total_written
    }

    /// Number of pushes that discarded older audio.
    pub fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Total bytes of audio discarded by overwrite.
    pub fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }

    /// Drop all buffered audio and any carried partial frame. Counters are preserved.
    pub fn clear(&mut self) {
        self.start = 0;
        self.len = 0;
        self.carry.clear();
    }
}

// ---------------------------------------------------------------------------------------
// Level meters / simple VAD
// ---------------------------------------------------------------------------------------

fn samples(pcm: &[u8]) -> impl Iterator<Item = i16> + '_ {
    pcm.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| i16::from_le_bytes(c))
}

fn to_dbfs(linear: f64) -> f64 {
    if linear <= 0.0 || !linear.is_finite() {
        return AUDIO_DBFS_FLOOR;
    }
    (20.0 * (linear / FULL_SCALE).log10()).max(AUDIO_DBFS_FLOOR)
}

/// RMS level of 16-bit LE PCM in dBFS (full scale = 32768). Empty / silent → `-120.0`.
pub fn compute_rms_dbfs(pcm: &[u8]) -> f64 {
    let mut sum = 0.0f64;
    let mut n = 0u64;
    for s in samples(pcm) {
        let v = f64::from(s);
        sum += v * v;
        n += 1;
    }
    if n == 0 {
        return AUDIO_DBFS_FLOOR;
    }
    to_dbfs((sum / n as f64).sqrt())
}

/// Peak level of 16-bit LE PCM in dBFS (full scale = 32768). Empty / silent → `-120.0`.
pub fn compute_peak_dbfs(pcm: &[u8]) -> f64 {
    let peak = samples(pcm).map(|s| i32::from(s).unsigned_abs()).max();
    to_dbfs(f64::from(peak.unwrap_or(0)))
}

/// Mix interleaved PCM down to mono `f64` samples.
fn mono_samples(pcm: &[u8], format: AudioFormat) -> Vec<f64> {
    let ch = usize::from(format.channels.max(1));
    let all: Vec<i16> = samples(pcm).collect();
    all.chunks_exact(ch)
        .map(|f| f.iter().map(|&s| f64::from(s)).sum::<f64>() / ch as f64)
        .collect()
}

/// Simple speech detector.
///
/// Heuristic (deliberately cheap, no model):
/// 1. the raw RMS must exceed `gate_db` (default [`DEFAULT_SILENCE_GATE_DB`]);
/// 2. the clip must be at least 10 ms long;
/// 3. after mixing to mono and removing the mean (DC offset), the remaining RMS must still
///    exceed the gate — a constant DC offset is not speech;
/// 4. the zero-crossing rate of the DC-free signal must lie in a speech-ish range
///    (150–6000 crossings/s, roughly 75 Hz–3 kHz dominant frequency). That rejects
///    sub-100 Hz mains hum / rumble and broadband hiss (white noise ≈ `sample_rate/2`).
///
/// It cannot distinguish speech from a loud mid-frequency tone or music; callers should
/// treat the result as "something voice-like is audible".
pub fn speech_detected(pcm: &[u8], format: AudioFormat, gate_db: f64) -> bool {
    if compute_rms_dbfs(pcm) <= gate_db {
        return false;
    }
    let mono = mono_samples(pcm, format);
    let n = mono.len();
    let rate = u64::from(format.sample_rate);
    if n < 2 || rate == 0 || (n as u64) * 1000 / rate < VAD_MIN_DURATION_MS {
        return false;
    }
    let mean = mono.iter().sum::<f64>() / n as f64;
    let mut energy = 0.0f64;
    let mut crossings = 0u64;
    let mut prev = mono[0] - mean;
    energy += prev * prev;
    for &s in &mono[1..] {
        let v = s - mean;
        energy += v * v;
        if (prev < 0.0) != (v < 0.0) && (prev != 0.0 || v != 0.0) {
            crossings += 1;
        }
        prev = v;
    }
    if to_dbfs((energy / n as f64).sqrt()) <= gate_db {
        return false;
    }
    let seconds = n as f64 / rate as f64;
    let zcr = crossings as f64 / seconds;
    (VAD_MIN_ZCR_PER_SEC..=VAD_MAX_ZCR_PER_SEC).contains(&zcr)
}

/// Level summary of a PCM clip.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioLevels {
    pub rms_dbfs: f64,
    pub peak_dbfs: f64,
    pub speech: bool,
    pub duration_ms: u64,
}

/// Compute RMS / peak / speech flag / duration for 16-bit LE PCM.
pub fn analyze_pcm16(pcm: &[u8], format: AudioFormat, gate_db: f64) -> AudioLevels {
    AudioLevels {
        rms_dbfs: compute_rms_dbfs(pcm),
        peak_dbfs: compute_peak_dbfs(pcm),
        speech: speech_detected(pcm, format, gate_db),
        duration_ms: format.duration_ms_for_bytes(pcm.len()),
    }
}

// ---------------------------------------------------------------------------------------
// WAV
// ---------------------------------------------------------------------------------------

/// Encode 16-bit LE PCM as a canonical 44-byte-header WAV file. Trailing partial frames are
/// dropped and the data length is capped so the RIFF sizes fit in `u32`.
pub fn encode_wav_pcm16(pcm: &[u8], format: AudioFormat) -> Vec<u8> {
    let channels = format.channels.max(1);
    let block_align = channels.saturating_mul(2);
    let byte_rate =
        u32::try_from(u64::from(format.sample_rate) * u64::from(block_align)).unwrap_or(u32::MAX);
    let max_data = (u32::MAX as usize - 36) / usize::from(block_align) * usize::from(block_align);
    let mut data_len = pcm.len().min(max_data);
    data_len -= data_len % usize::from(block_align);
    let data_len32 = data_len as u32;

    let mut out = Vec::with_capacity(WAV_HEADER_LEN + data_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len32).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&format.sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len32.to_le_bytes());
    out.extend_from_slice(&pcm[..data_len]);
    out
}

/// Parse a PCM16 WAV header; returns the format and the data length (clamped to the bytes
/// actually present). `None` for anything that is not 16-bit PCM RIFF/WAVE.
pub fn parse_wav_header(wav: &[u8]) -> Option<(AudioFormat, usize)> {
    if wav.len() < 12 || &wav[0..4] != b"RIFF" || &wav[8..12] != b"WAVE" {
        return None;
    }
    let u16_at = |o: usize| wav.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| {
        wav.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut pos = 12usize;
    let mut format: Option<AudioFormat> = None;
    while pos + 8 <= wav.len() {
        let id = &wav[pos..pos + 4];
        let size = u32_at(pos + 4)? as usize;
        let body = pos + 8;
        if id == b"fmt " {
            if size < 16 || u16_at(body)? != 1 || u16_at(body + 14)? != 16 {
                return None;
            }
            format = Some(AudioFormat {
                sample_rate: u32_at(body + 4)?,
                channels: u16_at(body + 2)?,
            });
        } else if id == b"data" {
            let available = wav.len() - body;
            return Some((format?, size.min(available)));
        }
        pos = body.checked_add(size)?.checked_add(size & 1)?;
    }
    None
}

// ---------------------------------------------------------------------------------------
// Secret helper
// ---------------------------------------------------------------------------------------

/// Parse a 64-hex-character secret (surrounding whitespace ignored) into 32 raw bytes.
pub fn parse_secret_hex(hex: &str) -> Option<[u8; AUDIO_SECRET_LEN]> {
    let hex = hex.trim().as_bytes();
    if hex.len() != AUDIO_SECRET_LEN * 2 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; AUDIO_SECRET_LEN];
    for (i, &pair) in hex.as_chunks::<2>().0.iter().enumerate() {
        out[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------
// Packet framing (PCM / Opus), jitter ring and bidirectional mic-inject helpers
// ---------------------------------------------------------------------------------------

/// Wire magic opening every framed audio packet.
pub const AUDIO_PACKET_MAGIC: [u8; 4] = *b"AAF1";
/// Fixed framed-packet header length.
pub const AUDIO_PACKET_HEADER_LEN: usize = 28;
/// Default packetization interval (ms).
pub const DEFAULT_AUDIO_PACKET_MS: u32 = 20;
/// Default depth (packets) of an [`AudioPacketRing`] (~1.28 s at 20 ms).
pub const DEFAULT_AUDIO_PACKET_RING: usize = 64;
/// Minimum Android API level for device audio capture / injection.
pub const AUDIO_MIN_API_LEVEL: u32 = 30;

/// Payload codec of a framed audio packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioPacketCodec {
    /// Interleaved signed 16-bit little-endian PCM.
    Pcm16,
    /// One Opus packet per frame (opaque to this layer).
    Opus,
}

impl AudioPacketCodec {
    fn id(self) -> u8 {
        match self {
            Self::Pcm16 => 0,
            Self::Opus => 1,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Pcm16),
            1 => Some(Self::Opus),
            _ => None,
        }
    }
}

/// Direction of an audio packet relative to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioDirection {
    /// Device -> host capture (`audio_listen`).
    Capture,
    /// Host -> device microphone injection.
    MicInject,
}

impl AudioDirection {
    fn id(self) -> u8 {
        match self {
            Self::Capture => 0,
            Self::MicInject => 1,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Capture),
            1 => Some(Self::MicInject),
            _ => None,
        }
    }
}

/// Honest capability gate shared by capture and mic-inject: `AUDIO_UNSUPPORTED` on API < 30.
/// An unknown API level (`0`) is allowed through so the helper can report the real error.
pub fn ensure_audio_api_supported(api_level: u32) -> ProtocolResult<()> {
    if api_level > 0 && api_level < AUDIO_MIN_API_LEVEL {
        return Err(ProtocolError::coded(
            "AUDIO_UNSUPPORTED",
            format!(
                "Device audio capture requires Android 11+ (API {AUDIO_MIN_API_LEVEL}+), found API {api_level}."
            ),
        ));
    }
    Ok(())
}

/// One framed audio packet (PCM or Opus) with sequence + presentation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioPacket {
    pub codec: AudioPacketCodec,
    pub direction: AudioDirection,
    pub format: AudioFormat,
    pub seq: u32,
    pub pts_us: u64,
    pub payload: Vec<u8>,
}

impl AudioPacket {
    /// Duration in ms (PCM only; Opus packets report `0` because their duration is in-band).
    pub fn duration_ms(&self) -> u64 {
        match self.codec {
            AudioPacketCodec::Pcm16 => self.format.duration_ms_for_bytes(self.payload.len()),
            AudioPacketCodec::Opus => 0,
        }
    }

    /// Wrap as a shared unit for the demand-driven [`crate::MpaPipeHub`] `audio` channel.
    pub fn into_mpa_unit(self) -> crate::mpa_pipe::EncodedVideoUnit {
        let codec = match self.codec {
            AudioPacketCodec::Pcm16 => crate::mpa_pipe::MpaCodec::Pcm,
            AudioPacketCodec::Opus => crate::mpa_pipe::MpaCodec::Opus,
        };
        crate::mpa_pipe::EncodedVideoUnit::new(codec, self.pts_us, self.payload, false, true)
    }
}

/// Serialize an [`AudioPacket`]: `AAF1 | codec u8 | dir u8 | channels u16 | rate u32 | seq u32 |
/// pts_us u64 | len u32` (all little-endian) followed by the payload.
pub fn encode_audio_packet(packet: &AudioPacket) -> ProtocolResult<Vec<u8>> {
    if packet.payload.len() > MAX_AUDIO_CHUNK_BYTES {
        return Err(ProtocolError::coded(
            "AUDIO_PACKET_TOO_LARGE",
            format!(
                "Audio packet payload {} exceeds {MAX_AUDIO_CHUNK_BYTES} bytes.",
                packet.payload.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(AUDIO_PACKET_HEADER_LEN + packet.payload.len());
    out.extend_from_slice(&AUDIO_PACKET_MAGIC);
    out.push(packet.codec.id());
    out.push(packet.direction.id());
    out.extend_from_slice(&packet.format.channels.to_le_bytes());
    out.extend_from_slice(&packet.format.sample_rate.to_le_bytes());
    out.extend_from_slice(&packet.seq.to_le_bytes());
    out.extend_from_slice(&packet.pts_us.to_le_bytes());
    out.extend_from_slice(&(packet.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&packet.payload);
    Ok(out)
}

/// Incremental decoder for a byte stream of framed packets. Resynchronizes on the next magic
/// after garbage / corrupt headers (counted in [`Self::resyncs`]), never panics, and bounds
/// every payload by [`MAX_AUDIO_CHUNK_BYTES`].
#[derive(Debug, Default)]
pub struct AudioPacketDecoder {
    buf: Vec<u8>,
    resyncs: u64,
}

impl AudioPacketDecoder {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Number of times a corrupt/garbage region had to be skipped.
    pub fn resyncs(&self) -> u64 {
        self.resyncs
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Extract all complete packets currently buffered.
    pub fn drain_packets(&mut self) -> Vec<AudioPacket> {
        let mut out = Vec::new();
        loop {
            let Some(pos) = self
                .buf
                .windows(AUDIO_PACKET_MAGIC.len())
                .position(|w| w == AUDIO_PACKET_MAGIC)
            else {
                // Keep a possible partial magic at the tail.
                let keep = AUDIO_PACKET_MAGIC.len() - 1;
                if self.buf.len() > keep {
                    let drop_n = self.buf.len() - keep;
                    self.buf.drain(..drop_n);
                    self.resyncs += 1;
                }
                break;
            };
            if pos > 0 {
                self.buf.drain(..pos);
                self.resyncs += 1;
            }
            if self.buf.len() < AUDIO_PACKET_HEADER_LEN {
                break;
            }
            let h = &self.buf;
            let codec = AudioPacketCodec::from_id(h[4]);
            let direction = AudioDirection::from_id(h[5]);
            let channels = u16::from_le_bytes([h[6], h[7]]);
            let rate = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            let seq = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
            let pts_us =
                u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
            let len = u32::from_le_bytes([h[24], h[25], h[26], h[27]]) as usize;
            let (Some(codec), Some(direction)) = (codec, direction) else {
                self.buf.drain(..AUDIO_PACKET_MAGIC.len());
                self.resyncs += 1;
                continue;
            };
            if len > MAX_AUDIO_CHUNK_BYTES || channels == 0 || rate == 0 {
                self.buf.drain(..AUDIO_PACKET_MAGIC.len());
                self.resyncs += 1;
                continue;
            }
            if self.buf.len() < AUDIO_PACKET_HEADER_LEN + len {
                break;
            }
            let payload = self.buf[AUDIO_PACKET_HEADER_LEN..AUDIO_PACKET_HEADER_LEN + len].to_vec();
            self.buf.drain(..AUDIO_PACKET_HEADER_LEN + len);
            out.push(AudioPacket {
                codec,
                direction,
                format: AudioFormat {
                    sample_rate: rate,
                    channels,
                },
                seq,
                pts_us,
                payload,
            });
        }
        out
    }
}

/// Splits a continuous PCM16 byte stream into fixed-duration, frame-aligned [`AudioPacket`]s with
/// monotonically increasing sequence numbers and sample-accurate presentation timestamps.
#[derive(Debug, Clone)]
pub struct AudioPacketizer {
    format: AudioFormat,
    direction: AudioDirection,
    packet_bytes: usize,
    carry: Vec<u8>,
    seq: u32,
    frames_emitted: u64,
}

impl AudioPacketizer {
    pub fn new(format: AudioFormat, direction: AudioDirection, packet_ms: u32) -> Self {
        let packet_bytes = format
            .bytes_for_ms(u64::from(packet_ms.max(1)))
            .max(format.frame_bytes());
        Self {
            format,
            direction,
            packet_bytes,
            carry: Vec::new(),
            seq: 0,
            frames_emitted: 0,
        }
    }

    pub fn packet_bytes(&self) -> usize {
        self.packet_bytes
    }

    /// PCM bytes buffered toward the next packet.
    pub fn pending_bytes(&self) -> usize {
        self.carry.len()
    }

    fn make(&mut self, payload: Vec<u8>) -> AudioPacket {
        let frames = (payload.len() / self.format.frame_bytes()) as u64;
        let rate = u64::from(self.format.sample_rate.max(1));
        let pkt = AudioPacket {
            codec: AudioPacketCodec::Pcm16,
            direction: self.direction,
            format: self.format,
            seq: self.seq,
            pts_us: self.frames_emitted * 1_000_000 / rate,
            payload,
        };
        self.seq = self.seq.wrapping_add(1);
        self.frames_emitted += frames;
        pkt
    }

    /// Feed PCM bytes; returns every full packet now available.
    pub fn push_pcm(&mut self, pcm: &[u8]) -> Vec<AudioPacket> {
        self.carry.extend_from_slice(pcm);
        let mut out = Vec::new();
        while self.carry.len() >= self.packet_bytes {
            let rest = self.carry.split_off(self.packet_bytes);
            let payload = std::mem::replace(&mut self.carry, rest);
            out.push(self.make(payload));
        }
        out
    }

    /// Emit the trailing partial packet (frame-aligned; a dangling partial frame is discarded).
    pub fn flush(&mut self) -> Option<AudioPacket> {
        let aligned = self.carry.len() - self.carry.len() % self.format.frame_bytes();
        let mut payload = std::mem::take(&mut self.carry);
        payload.truncate(aligned);
        if payload.is_empty() {
            None
        } else {
            Some(self.make(payload))
        }
    }
}

/// Bounded drop-oldest ring of framed packets with explicit sequence-gap accounting.
#[derive(Debug, Clone)]
pub struct AudioPacketRing {
    depth: usize,
    items: std::collections::VecDeque<AudioPacket>,
    overruns: u64,
    gaps: u64,
    last_seq: Option<u32>,
}

impl AudioPacketRing {
    pub fn new(depth: usize) -> Self {
        Self {
            depth: depth.max(1),
            items: std::collections::VecDeque::new(),
            overruns: 0,
            gaps: 0,
            last_seq: None,
        }
    }

    /// Push a packet; evicts the oldest on overflow and counts missing sequence numbers.
    pub fn push(&mut self, packet: AudioPacket) {
        if let Some(prev) = self.last_seq {
            let missing = packet.seq.wrapping_sub(prev).wrapping_sub(1);
            if missing != 0 && missing < u32::MAX / 2 {
                self.gaps += u64::from(missing);
            }
        }
        self.last_seq = Some(packet.seq);
        self.items.push_back(packet);
        while self.items.len() > self.depth {
            self.items.pop_front();
            self.overruns += 1;
        }
    }

    pub fn pop(&mut self) -> Option<AudioPacket> {
        self.items.pop_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Packets evicted by backpressure.
    pub fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Packets that never arrived (sequence discontinuities).
    pub fn gaps(&self) -> u64 {
        self.gaps
    }

    /// Concatenate queued PCM16 payloads of the same format (Opus packets are skipped).
    pub fn drain_pcm(&mut self) -> Vec<u8> {
        self.items
            .drain(..)
            .filter(|p| p.codec == AudioPacketCodec::Pcm16)
            .flat_map(|p| p.payload)
            .collect()
    }
}

/// Convert interleaved PCM16 between channel counts (`1 <-> 2`, others by averaging /
/// duplicating) so host microphone audio can match the device's expected capture format.
pub fn convert_pcm16_channels(pcm: &[u8], from: u16, to: u16) -> Vec<u8> {
    let (from, to) = (usize::from(from.max(1)), usize::from(to.max(1)));
    if from == to {
        return pcm[..pcm.len() - pcm.len() % (from * 2)].to_vec();
    }
    let frames = pcm.len() / (from * 2);
    let mut out = Vec::with_capacity(frames * to * 2);
    for f in 0..frames {
        let base = f * from * 2;
        let sample = |c: usize| i16::from_le_bytes([pcm[base + c * 2], pcm[base + c * 2 + 1]]);
        let mono = (0..from).map(|c| i32::from(sample(c))).sum::<i32>() / from as i32;
        for c in 0..to {
            let v = if from > 1 && to > 1 && c < from {
                sample(c)
            } else {
                mono as i16
            };
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}

/// Frames host PCM16 microphone audio into [`AudioDirection::MicInject`] packets for injection
/// into the device. Honest `AUDIO_UNSUPPORTED` on API < 30 is enforced at construction.
#[derive(Debug, Clone)]
pub struct MicInjectFramer {
    target: AudioFormat,
    packetizer: AudioPacketizer,
    source_channels: u16,
    source_carry: Vec<u8>,
}

impl MicInjectFramer {
    pub fn new(
        api_level: u32,
        source_channels: u16,
        target: AudioFormat,
        packet_ms: u32,
    ) -> ProtocolResult<Self> {
        ensure_audio_api_supported(api_level)?;
        if source_channels == 0 || target.channels == 0 || target.sample_rate == 0 {
            return Err(ProtocolError::coded(
                "AUDIO_INVALID_FORMAT",
                "Mic-inject format needs non-zero channels and sample rate.",
            ));
        }
        Ok(Self {
            target,
            packetizer: AudioPacketizer::new(target, AudioDirection::MicInject, packet_ms),
            source_channels,
            source_carry: Vec::new(),
        })
    }

    pub fn target_format(&self) -> AudioFormat {
        self.target
    }

    /// Feed host microphone PCM16 (already at the target sample rate) and receive framed,
    /// wire-ready packets (`encode_audio_packet`) for every complete interval.
    ///
    /// Partial source PCM16 frames (trailing bytes not aligned to `source_channels * 2`) are
    /// carried across calls so sample alignment is never corrupted.
    pub fn push_mic_pcm(&mut self, pcm: &[u8]) -> ProtocolResult<Vec<Vec<u8>>> {
        let src_frame_bytes = usize::from(self.source_channels.max(1)) * 2;
        let converted = if self.source_carry.is_empty() && pcm.len().is_multiple_of(src_frame_bytes)
        {
            convert_pcm16_channels(pcm, self.source_channels, self.target.channels)
        } else {
            self.source_carry.extend_from_slice(pcm);
            let complete = self.source_carry.len() - (self.source_carry.len() % src_frame_bytes);
            if complete == 0 {
                return Ok(Vec::new());
            }
            let conv = convert_pcm16_channels(
                &self.source_carry[..complete],
                self.source_channels,
                self.target.channels,
            );
            self.source_carry.drain(..complete);
            conv
        };
        self.packetizer
            .push_pcm(&converted)
            .iter()
            .map(encode_audio_packet)
            .collect()
    }
}

// ---------------------------------------------------------------------------------------
// Helper audio client
// ---------------------------------------------------------------------------------------

/// Snapshot of [`HelperAudioClient`] counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioStats {
    /// Total PCM bytes received from the helper (after the 12-byte header).
    pub bytes_received: u64,
    /// Number of reads that overwrote older audio in the ring buffer.
    pub overruns: u64,
    /// Whether the reader task is still streaming.
    pub running: bool,
    /// Currently buffered bytes / milliseconds.
    pub buffered_bytes: usize,
    pub buffered_ms: u64,
    /// Why the stream ended, if it ended with an I/O error (`None` on clean EOF / running).
    pub last_error: Option<String>,
}

struct Shared {
    ring: Mutex<AudioRingBuffer>,
    running: AtomicBool,
    last_error: Mutex<Option<String>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Client for the helper's audio channel. Streams PCM into an in-memory ring buffer on a
/// background tokio task; dropping / [`close`](Self::close)-ing aborts the task.
pub struct HelperAudioClient {
    format: AudioFormat,
    shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for HelperAudioClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperAudioClient")
            .field("format", &self.format)
            .field("running", &self.shared.running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn handshake_failed(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::with_hint(
        "AUDIO_HANDSHAKE_FAILED",
        msg,
        "check the helper is running with audio enabled and the secret matches",
    )
}

fn audio_timeout(what: &str, timeout: Duration) -> ProtocolError {
    ProtocolError::coded(
        "AUDIO_TIMEOUT",
        format!("audio channel timed out after {timeout:?} while {what}"),
    )
}

async fn read_chunk_len<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> std::io::Result<Option<usize>> {
    let mut len_buf = [0u8; 4];
    let mut off = 0;
    while off < 4 {
        let n = stream.read(&mut len_buf[off..]).await?;
        if n == 0 {
            return if off == 0 {
                Ok(None)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated audio chunk length",
                ))
            };
        }
        off += n;
    }
    Ok(Some(u32::from_be_bytes(len_buf) as usize))
}

impl HelperAudioClient {
    /// Handshake over an already-open stream with the default 30 s ring buffer.
    pub async fn from_stream(
        stream: BoxedAdbStream,
        secret: &[u8; AUDIO_SECRET_LEN],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        Self::from_stream_with_capacity(stream, secret, timeout, DEFAULT_AUDIO_RING_MS).await
    }

    /// Like [`from_stream`](Self::from_stream) with an explicit ring capacity in ms.
    ///
    /// Sends the raw 32-byte secret, reads the 12-byte header (`codec`, `sample_rate`,
    /// `channels`, all `u32` big-endian), validates it and spawns the framed PCM reader task
    /// (repeating `len: u32 BE` + `len` bytes of PCM16LE until EOF).
    pub async fn from_stream_with_capacity(
        mut stream: BoxedAdbStream,
        secret: &[u8; AUDIO_SECRET_LEN],
        timeout: Duration,
        capacity_ms: u32,
    ) -> ProtocolResult<Self> {
        let send = async {
            stream.write_all(secret).await?;
            stream.flush().await
        };
        match tokio::time::timeout(timeout, send).await {
            Err(_) => return Err(audio_timeout("sending the auth secret", timeout)),
            Ok(Err(e)) => return Err(handshake_failed(format!("sending auth secret failed: {e}"))),
            Ok(Ok(())) => {}
        }

        let mut header = [0u8; AUDIO_HEADER_LEN];
        match tokio::time::timeout(timeout, stream.read_exact(&mut header)).await {
            Err(_) => return Err(audio_timeout("waiting for the audio header", timeout)),
            Ok(Err(e)) => {
                return Err(handshake_failed(format!(
                    "audio header not received (auth rejected or stream closed): {e}"
                )));
            }
            Ok(Ok(_)) => {}
        }
        let codec = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let sample_rate = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let channels = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        if codec != AUDIO_CODEC_RAW && codec != AUDIO_CODEC_PCM {
            return Err(ProtocolError::coded(
                "AUDIO_UNSUPPORTED_CODEC",
                format!("unsupported audio codec id 0x{codec:08x}; only raw PCM16 is supported"),
            ));
        }
        if !(8_000..=384_000).contains(&sample_rate) || !(1..=8).contains(&channels) {
            return Err(handshake_failed(format!(
                "implausible audio format: {sample_rate} Hz, {channels} channels"
            )));
        }
        let format = AudioFormat {
            sample_rate,
            channels: channels as u16,
        };

        let shared = Arc::new(Shared {
            ring: Mutex::new(AudioRingBuffer::new(format, capacity_ms)),
            running: AtomicBool::new(true),
            last_error: Mutex::new(None),
        });
        let task_shared = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut buf = Vec::new();
            loop {
                let len = match read_chunk_len(&mut stream).await {
                    Ok(Some(len)) => len,
                    Ok(None) => break,
                    Err(e) => {
                        *lock(&task_shared.last_error) = Some(e.to_string());
                        break;
                    }
                };
                if len > MAX_AUDIO_CHUNK_BYTES {
                    *lock(&task_shared.last_error) = Some(format!(
                        "audio chunk length {len} exceeds max {MAX_AUDIO_CHUNK_BYTES}"
                    ));
                    break;
                }
                if len == 0 {
                    continue;
                }
                buf.resize(len, 0);
                match stream.read_exact(&mut buf).await {
                    Ok(_) => lock(&task_shared.ring).push_pcm(&buf),
                    Err(e) => {
                        *lock(&task_shared.last_error) = Some(e.to_string());
                        break;
                    }
                }
            }
            task_shared.running.store(false, Ordering::SeqCst);
        });

        Ok(Self {
            format,
            shared,
            task: Mutex::new(Some(task)),
        })
    }

    /// Connect over loopback TCP (tests / `adb forward`) and handshake.
    pub async fn connect_tcp(
        addr: SocketAddr,
        secret: &[u8; AUDIO_SECRET_LEN],
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let tcp = match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
            Err(_) => return Err(audio_timeout("connecting", timeout)),
            Ok(Err(e)) => return Err(handshake_failed(format!("connect to {addr} failed: {e}"))),
            Ok(Ok(s)) => s,
        };
        let _ = tcp.set_nodelay(true);
        Self::from_stream(BoxedAdbStream::new(tcp), secret, timeout).await
    }

    /// Connect to the helper's `localabstract:<socket_name>` audio channel via [`AdbClient::open_service_stream`]
    /// (works identically over `--direct-adb` serverless transport and TCP-5037 smart socket).
    pub async fn connect_localabstract(
        adb: &AdbClient,
        serial: &str,
        socket_name: &str,
        secret: &[u8; AUDIO_SECRET_LEN],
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

    /// Format announced by the helper.
    pub fn format(&self) -> AudioFormat {
        self.format
    }

    /// Most recent `last_ms` of raw PCM16 LE (everything buffered when `None`).
    pub fn snapshot_pcm(&self, last_ms: Option<u32>) -> Vec<u8> {
        lock(&self.shared.ring).snapshot(last_ms)
    }

    /// Most recent `last_ms` as an in-memory WAV file.
    pub fn snapshot_wav(&self, last_ms: Option<u32>) -> Vec<u8> {
        encode_wav_pcm16(&self.snapshot_pcm(last_ms), self.format)
    }

    /// Levels of the most recent `last_ms` using [`DEFAULT_SILENCE_GATE_DB`].
    pub fn levels(&self, last_ms: Option<u32>) -> AudioLevels {
        self.levels_with_gate(last_ms, DEFAULT_SILENCE_GATE_DB)
    }

    /// Levels of the most recent `last_ms` with an explicit silence gate.
    pub fn levels_with_gate(&self, last_ms: Option<u32>, gate_db: f64) -> AudioLevels {
        analyze_pcm16(&self.snapshot_pcm(last_ms), self.format, gate_db)
    }

    /// Current counters.
    pub fn stats(&self) -> AudioStats {
        let ring = lock(&self.shared.ring);
        AudioStats {
            bytes_received: ring.total_bytes_written(),
            overruns: ring.overruns(),
            running: self.shared.running.load(Ordering::SeqCst),
            buffered_bytes: ring.len_bytes(),
            buffered_ms: ring.duration_ms(),
            last_error: lock(&self.shared.last_error).clone(),
        }
    }

    /// Stop streaming (aborts the reader task, dropping the stream). Idempotent.
    pub fn close(&self) {
        if let Some(task) = lock(&self.task).take() {
            task.abort();
        }
        self.shared.running.store(false, Ordering::SeqCst);
    }
}

impl Drop for HelperAudioClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const FMT: AudioFormat = AudioFormat {
        sample_rate: 48_000,
        channels: 2,
    };

    fn sine(freq: f64, amp: f64, ms: u32, format: AudioFormat) -> Vec<u8> {
        let frames = (u64::from(format.sample_rate) * u64::from(ms) / 1000) as usize;
        let mut out = Vec::new();
        for i in 0..frames {
            let t = i as f64 / f64::from(format.sample_rate);
            let v = (amp * (2.0 * std::f64::consts::PI * freq * t).sin()).round() as i16;
            for _ in 0..format.channels {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        out
    }

    #[test]
    fn format_defaults_and_rates() {
        let f = AudioFormat::default();
        assert_eq!(f.sample_rate, 48_000);
        assert_eq!(f.channels, 2);
        assert_eq!(f.bytes_per_second(), 192_000);
        assert_eq!(f.frame_bytes(), 4);
        assert_eq!(f.duration_ms_for_bytes(192_000), 1000);
    }

    #[test]
    fn silence_and_empty_hit_floor() {
        assert_eq!(compute_rms_dbfs(&[]), -120.0);
        assert_eq!(compute_peak_dbfs(&[]), -120.0);
        let silence = vec![0u8; 9600];
        assert_eq!(compute_rms_dbfs(&silence), -120.0);
        let l = analyze_pcm16(&silence, FMT, DEFAULT_SILENCE_GATE_DB);
        assert!(!l.speech);
        assert_eq!(l.duration_ms, 50);
        assert_eq!(l.peak_dbfs, -120.0);
    }

    #[test]
    fn full_scale_sine_is_about_minus_three_dbfs() {
        let pcm = sine(440.0, 32767.0, 200, FMT);
        let rms = compute_rms_dbfs(&pcm);
        assert!((rms - -3.01).abs() < 0.1, "rms {rms}");
        let peak = compute_peak_dbfs(&pcm);
        assert!(peak > -0.1 && peak <= 0.0, "peak {peak}");
        let l = analyze_pcm16(&pcm, FMT, DEFAULT_SILENCE_GATE_DB);
        assert!(l.speech);
        assert_eq!(l.duration_ms, 200);
        let json = serde_json::to_value(&l).unwrap();
        assert_eq!(json["speech"], true);
        assert!(json["rms_dbfs"].is_number());
    }

    #[test]
    fn peak_of_min_sample_is_zero_dbfs() {
        let pcm = i16::MIN.to_le_bytes();
        assert_eq!(compute_peak_dbfs(&pcm), 0.0);
    }

    #[test]
    fn quiet_sine_below_gate_is_not_speech() {
        // amplitude 30 => ≈ -63 dBFS RMS
        let pcm = sine(440.0, 30.0, 200, FMT);
        assert!(compute_rms_dbfs(&pcm) < DEFAULT_SILENCE_GATE_DB);
        assert!(!speech_detected(&pcm, FMT, DEFAULT_SILENCE_GATE_DB));
        // but a permissive gate lets it through
        assert!(speech_detected(&pcm, FMT, -80.0));
    }

    #[test]
    fn dc_hum_noise_and_short_clips_are_not_speech() {
        // Loud constant DC offset.
        let mut dc = Vec::new();
        for _ in 0..9600 {
            for _ in 0..2 {
                dc.extend_from_slice(&10_000i16.to_le_bytes());
            }
        }
        assert!(compute_rms_dbfs(&dc) > DEFAULT_SILENCE_GATE_DB);
        assert!(!speech_detected(&dc, FMT, DEFAULT_SILENCE_GATE_DB));
        // 50 Hz mains hum.
        assert!(!speech_detected(
            &sine(50.0, 20_000.0, 400, FMT),
            FMT,
            DEFAULT_SILENCE_GATE_DB
        ));
        // Near-Nyquist hiss-like tone.
        assert!(!speech_detected(
            &sine(20_000.0, 20_000.0, 100, FMT),
            FMT,
            DEFAULT_SILENCE_GATE_DB
        ));
        // 2 ms clip is too short for a verdict.
        assert!(!speech_detected(
            &sine(440.0, 20_000.0, 2, FMT),
            FMT,
            DEFAULT_SILENCE_GATE_DB
        ));
    }

    #[test]
    fn mono_format_levels() {
        let mono = AudioFormat {
            sample_rate: 16_000,
            channels: 1,
        };
        let pcm = sine(300.0, 16_000.0, 500, mono);
        let l = analyze_pcm16(&pcm, mono, DEFAULT_SILENCE_GATE_DB);
        assert_eq!(l.duration_ms, 500);
        assert!(l.speech);
    }

    #[test]
    fn ring_overwrites_oldest_and_counts_overruns() {
        let fmt = AudioFormat {
            sample_rate: 1000,
            channels: 1,
        };
        // 10 ms => 10 frames => 20 bytes
        let mut ring = AudioRingBuffer::new(fmt, 10);
        assert_eq!(ring.capacity_bytes(), 20);
        let a: Vec<u8> = (0..16).collect();
        ring.push_pcm(&a);
        assert_eq!(ring.len_bytes(), 16);
        assert_eq!(ring.overruns(), 0);
        let b: Vec<u8> = (16..28).collect();
        ring.push_pcm(&b); // 28 total, 8 evicted
        assert_eq!(ring.len_bytes(), 20);
        assert_eq!(ring.overruns(), 1);
        assert_eq!(ring.dropped_bytes(), 8);
        assert_eq!(ring.total_bytes_written(), 28);
        assert_eq!(ring.snapshot(None), (8..28).collect::<Vec<u8>>());
        // last 4 ms = 4 frames = 8 bytes
        assert_eq!(ring.snapshot(Some(4)), (20..28).collect::<Vec<u8>>());
        assert_eq!(ring.duration_ms(), 10);
        // oversized single push keeps only the tail
        let big: Vec<u8> = (0..100).collect();
        ring.push_pcm(&big);
        assert_eq!(ring.snapshot(None), (80..100).collect::<Vec<u8>>());
        ring.clear();
        assert!(ring.is_empty());
        assert_eq!(ring.snapshot(None), Vec::<u8>::new());
        assert_eq!(ring.total_bytes_written(), 128);
    }

    #[test]
    fn ring_carries_odd_trailing_byte_and_stays_frame_aligned() {
        let mut ring = AudioRingBuffer::new(FMT, 1000);
        ring.push_pcm(&[1, 2, 3]); // < 1 stereo frame
        assert_eq!(ring.len_bytes(), 0);
        ring.push_pcm(&[4, 5, 6]);
        assert_eq!(ring.snapshot(None), vec![1, 2, 3, 4]);
        assert_eq!(ring.len_bytes(), 4);
        ring.push_pcm(&[7, 8]);
        assert_eq!(ring.snapshot(None), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(ring.len_bytes() % 4, 0);
    }

    #[test]
    fn ring_wraparound_snapshot_is_contiguous() {
        let fmt = AudioFormat {
            sample_rate: 1000,
            channels: 1,
        };
        let mut ring = AudioRingBuffer::new(fmt, 5); // 10 bytes
        for chunk in (0u8..30).collect::<Vec<_>>().chunks(6) {
            ring.push_pcm(chunk);
        }
        assert_eq!(ring.snapshot(None), (20..30).collect::<Vec<u8>>());
        assert_eq!(ring.snapshot(Some(2)), (26..30).collect::<Vec<u8>>());
    }

    #[test]
    fn wav_header_bytes_and_parse_roundtrip() {
        let pcm = sine(440.0, 10_000.0, 10, FMT);
        let wav = encode_wav_pcm16(&pcm, FMT);
        assert_eq!(wav.len(), 44 + pcm.len());
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(
            u32::from_le_bytes(wav[4..8].try_into().unwrap()) as usize,
            36 + pcm.len()
        );
        assert_eq!(&wav[8..16], b"WAVEfmt ");
        assert_eq!(u32::from_le_bytes(wav[16..20].try_into().unwrap()), 16);
        assert_eq!(u16::from_le_bytes(wav[20..22].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(wav[22..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 48_000);
        assert_eq!(u32::from_le_bytes(wav[28..32].try_into().unwrap()), 192_000);
        assert_eq!(u16::from_le_bytes(wav[32..34].try_into().unwrap()), 4);
        assert_eq!(u16::from_le_bytes(wav[34..36].try_into().unwrap()), 16);
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(
            u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize,
            pcm.len()
        );
        assert_eq!(&wav[44..], &pcm[..]);
        assert_eq!(parse_wav_header(&wav), Some((FMT, pcm.len())));
    }

    #[test]
    fn wav_drops_partial_frame_and_rejects_garbage() {
        let wav = encode_wav_pcm16(&[1, 2, 3, 4, 5, 6], FMT);
        assert_eq!(parse_wav_header(&wav), Some((FMT, 4)));
        assert_eq!(wav.len(), 48);
        let empty = encode_wav_pcm16(&[], FMT);
        assert_eq!(empty.len(), 44);
        assert_eq!(parse_wav_header(&empty), Some((FMT, 0)));
        assert_eq!(parse_wav_header(b"not a wav"), None);
        assert_eq!(parse_wav_header(&[]), None);
        let mut bad = encode_wav_pcm16(&[0; 4], FMT);
        bad[20] = 3; // float format
        assert_eq!(parse_wav_header(&bad), None);
    }

    #[test]
    fn parse_secret_hex_validates() {
        let hex = "00ff".repeat(16);
        let s = parse_secret_hex(&format!(" {hex}\n")).unwrap();
        assert_eq!(s[0], 0x00);
        assert_eq!(s[1], 0xff);
        assert_eq!(s.len(), 32);
        assert!(parse_secret_hex("abcd").is_none());
        assert!(parse_secret_hex(&"zz".repeat(32)).is_none());
        assert!(parse_secret_hex(&"AB".repeat(32)).is_some());
    }

    fn secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        s
    }

    fn header(codec: u32, rate: u32, ch: u32) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&codec.to_be_bytes());
        h.extend_from_slice(&rate.to_be_bytes());
        h.extend_from_slice(&ch.to_be_bytes());
        h
    }

    /// Mock helper: verifies the secret, sends the header + PCM, then closes (EOF).
    async fn mock_helper(
        expected: [u8; 32],
        hdr: Vec<u8>,
        pcm: Vec<u8>,
    ) -> (SocketAddr, JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 32];
            s.read_exact(&mut got).await.unwrap();
            if got != expected {
                return false; // close without header, like a real helper rejecting auth
            }
            s.write_all(&hdr).await.unwrap();
            // odd-sized framed chunks exercise carry-over across chunk boundaries
            for chunk in pcm.chunks(1001) {
                let len = u32::try_from(chunk.len()).unwrap();
                s.write_all(&len.to_be_bytes()).await.unwrap();
                s.write_all(chunk).await.unwrap();
            }
            s.flush().await.unwrap();
            true
        });
        (addr, task)
    }

    async fn wait_for_bytes(client: &HelperAudioClient, n: u64) {
        for _ in 0..200 {
            if client.stats().bytes_received >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {n} bytes: {:?}", client.stats());
    }

    #[tokio::test]
    async fn loopback_client_handshake_stream_and_wav() {
        let pcm = sine(440.0, 20_000.0, 300, FMT);
        let (addr, server) =
            mock_helper(secret(), header(AUDIO_CODEC_RAW, 48_000, 2), pcm.clone()).await;
        let client = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(client.format(), FMT);
        wait_for_bytes(&client, pcm.len() as u64).await;
        assert!(server.await.unwrap(), "server saw the right auth bytes");

        for _ in 0..200 {
            if !client.stats().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = client.stats();
        assert!(!stats.running, "EOF ends the reader");
        assert_eq!(stats.bytes_received, pcm.len() as u64);
        assert_eq!(stats.overruns, 0);
        assert!(stats.last_error.is_none());

        assert_eq!(client.snapshot_pcm(None), pcm);
        let tail = client.snapshot_pcm(Some(100));
        assert_eq!(tail.len(), FMT.bytes_for_ms(100));
        assert_eq!(&tail[..], &pcm[pcm.len() - tail.len()..]);

        let wav = client.snapshot_wav(Some(100));
        assert_eq!(parse_wav_header(&wav), Some((FMT, tail.len())));
        assert_eq!(&wav[44..], &tail[..]);

        let levels = client.levels(None);
        assert!(levels.speech);
        assert_eq!(levels.duration_ms, 300);
        assert!(levels.rms_dbfs > -10.0);
        client.close();
        client.close();
        assert!(!client.stats().running);
    }

    #[tokio::test]
    async fn pcm_codec_zero_and_mono_header_accepted() {
        let mono = AudioFormat {
            sample_rate: 16_000,
            channels: 1,
        };
        let pcm = sine(300.0, 9000.0, 100, mono);
        let (addr, server) =
            mock_helper(secret(), header(AUDIO_CODEC_PCM, 16_000, 1), pcm.clone()).await;
        let client = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(client.format(), mono);
        wait_for_bytes(&client, pcm.len() as u64).await;
        assert!(server.await.unwrap());
        assert_eq!(client.snapshot_pcm(None), pcm);
    }

    #[tokio::test]
    async fn wrong_codec_is_rejected() {
        let (addr, _server) = mock_helper(
            secret(),
            header(0x6f70_7573, 48_000, 2), // 'opus'
            vec![],
        )
        .await;
        let err = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AUDIO_UNSUPPORTED_CODEC");
    }

    #[tokio::test]
    async fn bad_secret_fails_handshake_without_leaking_it() {
        let mut other = secret();
        other[0] ^= 0xff;
        let (addr, server) =
            mock_helper(other, header(AUDIO_CODEC_RAW, 48_000, 2), vec![0; 64]).await;
        let err = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AUDIO_HANDSHAKE_FAILED");
        assert!(!server.await.unwrap());
        let text = format!("{err} {err:?}");
        assert!(!text.contains(&format!("{:?}", secret())));
    }

    #[tokio::test]
    async fn implausible_format_fails_handshake() {
        let (addr, _server) =
            mock_helper(secret(), header(AUDIO_CODEC_RAW, 48_000, 0), vec![]).await;
        let err = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AUDIO_HANDSHAKE_FAILED");
    }

    #[tokio::test]
    async fn silent_server_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(s);
        });
        let err = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_millis(150))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AUDIO_TIMEOUT");
    }

    #[tokio::test]
    async fn from_stream_works_over_duplex_and_drop_aborts() {
        let (client_side, mut server_side) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut got = [0u8; 32];
            server_side.read_exact(&mut got).await.unwrap();
            assert_eq!(got, secret());
            server_side
                .write_all(&header(AUDIO_CODEC_RAW, 48_000, 2))
                .await
                .unwrap();
            server_side.write_all(&4u32.to_be_bytes()).await.unwrap();
            server_side.write_all(&[1, 0, 2, 0]).await.unwrap();
            server_side
        });
        let client = HelperAudioClient::from_stream_with_capacity(
            BoxedAdbStream::new(client_side),
            &secret(),
            Duration::from_secs(5),
            1000,
        )
        .await
        .unwrap();
        let _server_side = server.await.unwrap();
        wait_for_bytes(&client, 4).await;
        assert_eq!(client.snapshot_pcm(None), vec![1, 0, 2, 0]);
        assert!(client.stats().running);
        drop(client);
    }

    #[tokio::test]
    async fn oversize_audio_chunk_sets_last_error_and_stops() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 32];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(&header(AUDIO_CODEC_RAW, 48_000, 2))
                .await
                .unwrap();
            let too_big = (MAX_AUDIO_CHUNK_BYTES as u32) + 1;
            s.write_all(&too_big.to_be_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let client = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap();
        for _ in 0..200 {
            if !client.stats().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = client.stats();
        assert!(!stats.running);
        assert!(
            stats
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("exceeds max")),
            "{stats:?}"
        );
    }

    #[tokio::test]
    async fn truncated_audio_chunk_sets_last_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 32];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(&header(AUDIO_CODEC_RAW, 48_000, 2))
                .await
                .unwrap();
            // Claim 100 bytes, send only 4 before EOF
            s.write_all(&100u32.to_be_bytes()).await.unwrap();
            s.write_all(&[1, 2, 3, 4]).await.unwrap();
            s.flush().await.unwrap();
        });
        let client = HelperAudioClient::connect_tcp(addr, &secret(), Duration::from_secs(5))
            .await
            .unwrap();
        for _ in 0..200 {
            if !client.stats().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = client.stats();
        assert!(!stats.running);
        assert!(stats.last_error.is_some(), "{stats:?}");
    }

    #[test]
    fn packet_encode_decode_round_trip_with_split_reads_and_resync() {
        let mut pk = AudioPacketizer::new(FMT, AudioDirection::Capture, 20);
        assert_eq!(pk.packet_bytes(), 960 * 4);
        let pcm = sine(440.0, 8000.0, 100, FMT);
        let packets = pk.push_pcm(&pcm);
        assert_eq!(packets.len(), 5);
        for (i, p) in packets.iter().enumerate() {
            assert_eq!(p.seq, i as u32);
            assert_eq!(p.pts_us, i as u64 * 20_000);
            assert_eq!(p.duration_ms(), 20);
        }
        let mut wire = vec![0xDE, 0xAD, 0xBE]; // leading garbage
        for p in &packets {
            wire.extend(encode_audio_packet(p).unwrap());
        }
        let mut dec = AudioPacketDecoder::default();
        let mut got = Vec::new();
        for piece in wire.chunks(777) {
            dec.push(piece);
            got.extend(dec.drain_packets());
        }
        assert_eq!(got, packets);
        assert!(dec.resyncs() >= 1);
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn packetizer_flush_is_frame_aligned_and_continues_timestamps() {
        let mono = AudioFormat {
            sample_rate: 16_000,
            channels: 1,
        };
        let mut pk = AudioPacketizer::new(mono, AudioDirection::Capture, 10);
        assert!(pk.push_pcm(&vec![0u8; 640 + 7]).len() == 2);
        assert_eq!(pk.pending_bytes(), 7);
        let tail = pk.flush().unwrap();
        assert_eq!(tail.payload.len(), 6);
        assert_eq!(tail.seq, 2);
        assert_eq!(tail.pts_us, 20_000);
        assert!(pk.flush().is_none());
    }

    #[test]
    fn decoder_rejects_oversized_unknown_codec_and_zero_format() {
        let good = AudioPacket {
            codec: AudioPacketCodec::Opus,
            direction: AudioDirection::MicInject,
            format: FMT,
            seq: 9,
            pts_us: 5,
            payload: vec![1, 2, 3],
        };
        let mut bad_codec = encode_audio_packet(&good).unwrap();
        bad_codec[4] = 9;
        let mut huge = encode_audio_packet(&good).unwrap();
        huge[24..28].copy_from_slice(&(MAX_AUDIO_CHUNK_BYTES as u32 + 1).to_le_bytes());
        let mut zero_rate = encode_audio_packet(&good).unwrap();
        zero_rate[8..12].copy_from_slice(&0u32.to_le_bytes());
        let mut dec = AudioPacketDecoder::default();
        dec.push(&bad_codec);
        dec.push(&huge);
        dec.push(&zero_rate);
        dec.push(&encode_audio_packet(&good).unwrap());
        let got = dec.drain_packets();
        assert_eq!(got, vec![good.clone()]);
        assert!(dec.resyncs() >= 3);
        let oversized = AudioPacket {
            payload: vec![0; MAX_AUDIO_CHUNK_BYTES + 1],
            ..good
        };
        assert_eq!(
            encode_audio_packet(&oversized).unwrap_err().code(),
            "AUDIO_PACKET_TOO_LARGE"
        );
    }

    #[test]
    fn packet_ring_drops_oldest_and_counts_sequence_gaps() {
        let mk = |seq: u32| AudioPacket {
            codec: AudioPacketCodec::Pcm16,
            direction: AudioDirection::Capture,
            format: FMT,
            seq,
            pts_us: 0,
            payload: vec![seq as u8; 4],
        };
        let mut ring = AudioPacketRing::new(3);
        for seq in [0u32, 1, 2, 3, 6] {
            ring.push(mk(seq));
        }
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.overruns(), 2);
        assert_eq!(ring.gaps(), 2);
        assert_eq!(ring.pop().unwrap().seq, 2);
        assert_eq!(ring.drain_pcm(), vec![3, 3, 3, 3, 6, 6, 6, 6]);
        assert!(ring.is_empty());
        // Wrap-around is contiguous, not a gap.
        let mut wrap = AudioPacketRing::new(4);
        wrap.push(mk(u32::MAX));
        wrap.push(mk(0));
        assert_eq!(wrap.gaps(), 0);
    }

    #[test]
    fn mic_inject_framer_is_gated_on_api_30_and_converts_channels() {
        let err = MicInjectFramer::new(29, 1, FMT, 20).unwrap_err();
        assert_eq!(err.code(), "AUDIO_UNSUPPORTED");
        assert!(err.to_string().contains("API 29"));
        assert!(ensure_audio_api_supported(0).is_ok());
        assert!(ensure_audio_api_supported(30).is_ok());
        assert_eq!(
            MicInjectFramer::new(35, 0, FMT, 20).unwrap_err().code(),
            "AUDIO_INVALID_FORMAT"
        );

        let mut framer = MicInjectFramer::new(35, 1, FMT, 20).unwrap();
        let mono = sine(
            300.0,
            6000.0,
            40,
            AudioFormat {
                sample_rate: 48_000,
                channels: 1,
            },
        );
        let wire = framer.push_mic_pcm(&mono).unwrap();
        assert_eq!(wire.len(), 2);
        let mut dec = AudioPacketDecoder::default();
        for w in &wire {
            dec.push(w);
        }
        let packets = dec.drain_packets();
        assert_eq!(packets.len(), 2);
        assert!(
            packets
                .iter()
                .all(|p| p.direction == AudioDirection::MicInject)
        );
        assert!(
            packets
                .iter()
                .all(|p| p.format == FMT && p.payload.len() == 960 * 4)
        );
        // Mono -> stereo duplicates each sample.
        let p = &packets[0].payload;
        assert_eq!(&p[0..2], &p[2..4]);
        assert_eq!(framer.target_format(), FMT);
    }

    #[test]
    fn convert_channels_stereo_to_mono_averages_and_drops_partial_frames() {
        let stereo = [100i16, 300, -200, -400]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<u8>>();
        let mono = convert_pcm16_channels(&stereo, 2, 1);
        let vals: Vec<i16> = mono
            .chunks(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(vals, vec![200, -300]);
        assert_eq!(convert_pcm16_channels(&[1, 2, 3], 1, 1), vec![1, 2]);
    }

    #[test]
    fn audio_packet_wraps_into_mpa_audio_channel_unit() {
        let hub = crate::mpa_pipe::MpaPipeHub::new();
        let sub = hub.subscribe(crate::mpa_pipe::MPA_CHANNEL_AUDIO);
        let mut pk = AudioPacketizer::new(FMT, AudioDirection::Capture, 20);
        for p in pk.push_pcm(&vec![0u8; 960 * 4 * 2]) {
            hub.publish(crate::mpa_pipe::MPA_CHANNEL_AUDIO, p.into_mpa_unit());
        }
        let first = sub.try_recv().unwrap();
        assert_eq!(first.codec, crate::mpa_pipe::MpaCodec::Pcm);
        assert_eq!(first.data.len(), 960 * 4);
        assert_eq!(sub.try_recv().unwrap().pts_us, 20_000);
    }

    #[test]
    fn mic_inject_framer_carries_partial_source_frames_across_chunks() {
        let mono_fmt = AudioFormat {
            sample_rate: 48_000,
            channels: 1,
        };
        // 20ms @ 48kHz stereo = 960 frames * 4 bytes = 3840 bytes.
        let mut stereo_pcm = Vec::with_capacity(960 * 4 * 2);
        for i in 0..(960 * 2) {
            let l = ((i % 200) as i16) * 10;
            let r = l + 20;
            stereo_pcm.extend_from_slice(&l.to_le_bytes());
            stereo_pcm.extend_from_slice(&r.to_le_bytes());
        }

        // Reference: single unsplit push.
        let mut ref_framer = MicInjectFramer::new(33, 2, mono_fmt, 20).unwrap();
        let ref_pkts = ref_framer.push_mic_pcm(&stereo_pcm).unwrap();
        assert_eq!(ref_pkts.len(), 2);

        // Chunked at odd non-frame-aligned boundaries (1, 3, 5, 7, 13 bytes).
        let mut chunked_framer = MicInjectFramer::new(33, 2, mono_fmt, 20).unwrap();
        let mut chunked_pkts = Vec::new();
        let sizes = [1usize, 3, 5, 7, 13, 17, 29];
        let mut pos = 0;
        let mut idx = 0;
        while pos < stereo_pcm.len() {
            let step = sizes[idx % sizes.len()].min(stereo_pcm.len() - pos);
            chunked_pkts.extend(
                chunked_framer
                    .push_mic_pcm(&stereo_pcm[pos..pos + step])
                    .unwrap(),
            );
            pos += step;
            idx += 1;
        }
        assert_eq!(chunked_pkts, ref_pkts);
    }
}
