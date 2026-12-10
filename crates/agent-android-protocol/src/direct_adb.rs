//! Pure-Rust serverless Direct ADB transport (TCP Wireless ADB, TLS 1.3 `A_STLS`,
//! Android 11+ `SPAKE2` wireless pairing, RSA-2048 ADB auth, and `nusb` USB bulk transport).
//!
//! Zero `adb` server (`TCP 5037`), zero `adb` CLI binary, and zero C/C++ libraries (`libusb`,
//! OpenSSL, BoringSSL, `ring`). All cryptography (`rsa`, `sha1`, `sha2`, `pkcs1`, `pkcs8`,
//! `rustls` + `rustls-rustcrypto`, `rcgen`, `curve25519-dalek`, `hkdf`, `aes-gcm`) and USB
//! enumeration (`nusb`) run in 100% pure Rust across Linux, macOS, and Windows.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use getrandom::rand_core::UnwrapErr;
use getrandom::{SysRng, rand_core::TryRng as _};
use hkdf::Hkdf;
use pkcs1::EncodeRsaPublicKey;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, PKCS_RSA_SHA256, PublicKeyData, SigningKey,
};
use rsa::pkcs1v15::{Pkcs1v15Sign, SigningKey as RsaSha256SigningKey};
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use rsa::{PrivateKey, PublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha1::Sha1;
use sha2_11::{Digest, Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::adb::{
    ADB_MAX_FRAME_LEN, SHELL_V2_ID_CLOSE_STDIN, ShellV2Output, parse_shell_v1_rc,
    try_decode_shell_v2_stream, wrap_shell_v1_with_rc,
};
use crate::adb_sync::{SyncStat, sync_quit, sync_recv, sync_send, sync_stat};
use crate::error::{ProtocolError, ProtocolResult};

/// Env var enabling direct serverless ADB transport (`1`/`true`).
pub const DIRECT_ADB_ENV: &str = "AGENT_ANDROID_DIRECT_ADB";

// ---------------------------------------------------------------------------
// ADB 24-byte wire protocol constants & framing
// ---------------------------------------------------------------------------

pub const A_SYNC: u32 = 0x434e_5953;
pub const A_CNXN: u32 = 0x4e58_4e43;
pub const A_OPEN: u32 = 0x4e45_504f;
pub const A_OKAY: u32 = 0x5941_4b4f;
pub const A_CLSE: u32 = 0x4553_4c43;
pub const A_WRTE: u32 = 0x4554_5257;
pub const A_AUTH: u32 = 0x4854_5541;
pub const A_STLS: u32 = 0x534c_5453;

/// Modern ADB protocol version supporting delayed ACK and checksum omission.
pub const A_VERSION: u32 = 0x0100_0001;
/// Legacy ADB protocol version (mandatory byte-sum payload checksum).
pub const A_VERSION_MIN: u32 = 0x0100_0000;
/// Maximum payload per ADB packet negotiated during `A_CNXN`.
pub const A_MAXDATA: u32 = 1024 * 1024;
/// TLS upgrade version sent in `A_STLS` (`arg0`).
pub const A_STLS_VERSION: u32 = 0x0100_0000;

/// `A_AUTH` sub-type: device challenge token (20 bytes).
pub const A_AUTH_TOKEN: u32 = 1;
/// `A_AUTH` sub-type: PKCS#1 v1.5 RSA signature over the challenge token.
pub const A_AUTH_SIGNATURE: u32 = 2;
/// `A_AUTH` sub-type: base64-encoded Android `RSAPublicKey` struct + comment + NUL.
pub const A_AUTH_RSAPUBLICKEY: u32 = 3;

/// Standard Android USB interface descriptors for ADB bulk endpoints.
pub const ADB_USB_CLASS: u8 = 0xFF;
pub const ADB_USB_SUBCLASS: u8 = 0x42;
pub const ADB_USB_PROTOCOL: u8 = 0x01;

/// Android 11+ wireless pairing protocol constants.
pub const PAIRING_PACKET_VERSION: u8 = 1;
pub const PAIRING_TYPE_SPAKE2_MSG: u8 = 0;
pub const PAIRING_TYPE_PEER_INFO: u8 = 1;
pub const PEER_INFO_TYPE_ADB_RSA_PUB_KEY: u8 = 0;
pub const PEER_INFO_TYPE_ADB_DEVICE_GUID: u8 = 1;
pub const PEER_INFO_SIZE: usize = 8192;
pub const ADB_TLS_EXPORT_LABEL: &[u8] = b"adb-label\0";
pub const ADB_PAIR_HKDF_INFO: &[u8] = b"adb pairing_auth aes-128-gcm key";

const ANDROID_RSA_KEY_BITS: usize = 2048;
const ANDROID_RSA_WORDS: usize = ANDROID_RSA_KEY_BITS / 32; // 64
const ANDROID_RSA_BYTES: usize = ANDROID_RSA_KEY_BITS / 8; // 256
const ANDROID_PUBKEY_STRUCT_LEN: usize = 4 + 4 + ANDROID_RSA_BYTES * 2 + 4; // 524
const ADB_HEADER_LEN: usize = 24;
const MAX_PAIRING_PAYLOAD_BYTES: usize = 64 * 1024;

/// Returns `true` when `AGENT_ANDROID_DIRECT_ADB` is set to a truthy value (`1`/`true`/`yes`).
pub fn direct_adb_env_enabled() -> bool {
    std::env::var(DIRECT_ADB_ENV)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Byte-sum payload checksum used by ADB `A_*` wire frames.
pub fn payload_checksum(payload: &[u8]) -> u32 {
    payload
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// 24-byte little-endian ADB message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdbPacketHeader {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data_length: u32,
    pub data_check: u32,
    pub magic: u32,
}

impl AdbPacketHeader {
    /// Construct a header for `command` with computed `data_check` and `magic = command ^ 0xFFFF_FFFF`.
    pub fn new(command: u32, arg0: u32, arg1: u32, payload: &[u8]) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data_length: payload.len() as u32,
            data_check: payload_checksum(payload),
            magic: command ^ 0xFFFF_FFFF,
        }
    }

    /// Encode the 24-byte header in little-endian wire order.
    pub fn encode(&self) -> [u8; ADB_HEADER_LEN] {
        let mut out = [0u8; ADB_HEADER_LEN];
        out[0..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.arg0.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg1.to_le_bytes());
        out[12..16].copy_from_slice(&self.data_length.to_le_bytes());
        out[16..20].copy_from_slice(&self.data_check.to_le_bytes());
        out[20..24].copy_from_slice(&self.magic.to_le_bytes());
        out
    }

    /// Decode and validate a 24-byte little-endian ADB header.
    pub fn decode(raw: &[u8; ADB_HEADER_LEN]) -> ProtocolResult<Self> {
        let command = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let arg0 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let arg1 = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let data_length = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let data_check = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let magic = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        if magic != (command ^ 0xFFFF_FFFF) {
            return Err(ProtocolError::coded(
                "ADB_PROTOCOL_ERROR",
                format!("Invalid ADB packet magic: cmd=0x{command:08x}, magic=0x{magic:08x}"),
            ));
        }
        Ok(Self {
            command,
            arg0,
            arg1,
            data_length,
            data_check,
            magic,
        })
    }
}

/// Complete ADB wire message (24-byte header + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbMessage {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub payload: Vec<u8>,
}

impl AdbMessage {
    pub fn new(command: u32, arg0: u32, arg1: u32, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            command,
            arg0,
            arg1,
            payload: payload.into(),
        }
    }

    /// Serialize header + payload to wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let hdr = AdbPacketHeader::new(self.command, self.arg0, self.arg1, &self.payload);
        let mut out = Vec::with_capacity(ADB_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Write this ADB message to an async writer and flush.
    ///
    /// Header (24 bytes) and non-empty payload are written and flushed separately so USB
    /// FunctionFS (`adbd`) receives the 24-byte short-packet header and the payload in distinct
    /// bulk OUT transfers with ZLP computed strictly on `payload.len() % wMaxPacketSize == 0`.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> ProtocolResult<()> {
        let hdr = AdbPacketHeader::new(self.command, self.arg0, self.arg1, &self.payload).encode();
        writer.write_all(&hdr).await?;
        writer.flush().await?;
        if !self.payload.is_empty() {
            writer.write_all(&self.payload).await?;
            writer.flush().await?;
        }
        Ok(())
    }

    /// Read and validate one ADB message from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(
        reader: &mut R,
        max_data: usize,
    ) -> ProtocolResult<Self> {
        let mut hdr_buf = [0u8; ADB_HEADER_LEN];
        reader.read_exact(&mut hdr_buf).await?;
        let hdr = AdbPacketHeader::decode(&hdr_buf)?;
        let len = hdr.data_length as usize;
        if len > max_data.max(ADB_MAX_FRAME_LEN) {
            return Err(ProtocolError::coded(
                "ADB_PROTOCOL_ERROR",
                format!("ADB packet payload {len} exceeds max {max_data}"),
            ));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        if hdr.data_check != 0 && hdr.data_check != payload_checksum(&payload) {
            return Err(ProtocolError::coded(
                "ADB_PROTOCOL_ERROR",
                "ADB packet checksum mismatch.",
            ));
        }
        Ok(Self {
            command: hdr.command,
            arg0: hdr.arg0,
            arg1: hdr.arg1,
            payload,
        })
    }
}

// ---------------------------------------------------------------------------
// RSA-2048 ADB key management & Android RSAPublicKey binary struct
// ---------------------------------------------------------------------------

/// RSA-2048 identity used for ADB `A_AUTH` signing, TLS 1.3 `A_STLS` client auth, and pairing.
#[derive(Debug, Clone)]
pub struct AdbKeyPair {
    private_key: PrivateKey,
    public_key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAndroidRsaPublicKey {
    pub num_words: u32,
    pub n0inv: u32,
    pub modulus_be: Vec<u8>,
    pub rr_be: Vec<u8>,
    pub exponent: u32,
}

impl AdbKeyPair {
    /// Generate a fresh 2048-bit RSA keypair using OS entropy (`getrandom::SysRng`).
    pub fn generate() -> ProtocolResult<Self> {
        let mut rng = UnwrapErr(SysRng);
        let private_key = PrivateKey::new(&mut rng, ANDROID_RSA_KEY_BITS).map_err(|e| {
            ProtocolError::coded("ADB_KEY_ERROR", format!("RSA-2048 keygen failed: {e}"))
        })?;
        let public_key = PublicKey::from(&private_key);
        Ok(Self {
            private_key,
            public_key,
        })
    }

    /// Construct from an existing `rsa::PrivateKey`.
    pub fn from_private_key(private_key: PrivateKey) -> Self {
        let public_key = PublicKey::from(&private_key);
        Self {
            private_key,
            public_key,
        }
    }

    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Parse PKCS#8 (or legacy PKCS#1) PEM private key text (`~/.android/adbkey`).
    pub fn from_pem(pem_str: &str) -> ProtocolResult<Self> {
        if let Ok(k) = PrivateKey::from_pkcs8_pem(pem_str) {
            return Ok(Self::from_private_key(k));
        }
        use pkcs1::DecodeRsaPrivateKey;
        let k = PrivateKey::from_pkcs1_pem(pem_str).map_err(|e| {
            ProtocolError::coded("ADB_KEY_ERROR", format!("Failed to parse ADB key PEM: {e}"))
        })?;
        Ok(Self::from_private_key(k))
    }

    /// Encode private key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> ProtocolResult<String> {
        self.private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| {
                ProtocolError::coded(
                    "ADB_KEY_ERROR",
                    format!("Failed to encode ADB key PEM: {e}"),
                )
            })
    }

    /// Standard `~/.android/adbkey` and `~/.android/adbkey.pub` paths.
    pub fn default_key_paths() -> Option<(PathBuf, PathBuf)> {
        let home = dirs::home_dir()?;
        let dir = home.join(".android");
        Some((dir.join("adbkey"), dir.join("adbkey.pub")))
    }

    /// Load an existing RSA ADB key at `priv_path`, or generate & persist it with `0600`
    /// permissions (writing `<base64> <comment>\n` to `pub_path` when supplied).
    pub fn load_or_create(
        priv_path: &Path,
        pub_path: Option<&Path>,
        comment: &str,
    ) -> ProtocolResult<Self> {
        if priv_path.is_file() {
            let pem = std::fs::read_to_string(priv_path)?;
            let kp = Self::from_pem(&pem)?;
            if let Some(pp) = pub_path {
                if !pp.exists() {
                    let line = format!("{}\n", kp.android_pubkey_line(comment)?);
                    write_key_file(pp, line.as_bytes(), false)?;
                }
            }
            return Ok(kp);
        }
        let kp = Self::generate()?;
        let pem = kp.to_pkcs8_pem()?;
        write_key_file(priv_path, pem.as_bytes(), true)?;
        if let Some(pp) = pub_path {
            let line = format!("{}\n", kp.android_pubkey_line(comment)?);
            write_key_file(pp, line.as_bytes(), false)?;
        }
        Ok(kp)
    }

    /// Load or create the user's default `~/.android/adbkey` (not for unit tests!).
    pub fn load_or_create_default() -> ProtocolResult<Self> {
        let (priv_path, pub_path) = Self::default_key_paths().ok_or_else(|| {
            ProtocolError::coded("ADB_KEY_ERROR", "Unable to resolve user home directory.")
        })?;
        Self::load_or_create(&priv_path, Some(&pub_path), "agent-android@localhost")
    }

    /// Encode public key in Android's 524-byte `RSAPublicKey` binary struct format.
    pub fn android_pubkey_bytes(&self) -> ProtocolResult<Vec<u8>> {
        encode_android_rsa_public_key(&self.public_key)
    }

    /// Format `<base64(RSAPublicKey)> <comment>` for `~/.android/adbkey.pub` and `A_AUTH`.
    pub fn android_pubkey_line(&self, comment: &str) -> ProtocolResult<String> {
        let raw = self.android_pubkey_bytes()?;
        let b64 = B64.encode(&raw);
        let c = comment.trim();
        if c.is_empty() {
            Ok(b64)
        } else {
            Ok(format!("{b64} {c}"))
        }
    }

    /// NUL-terminated payload for `A_AUTH(A_AUTH_RSAPUBLICKEY, 0)`.
    pub fn android_pubkey_auth_payload(&self, comment: &str) -> ProtocolResult<Vec<u8>> {
        let mut out = self.android_pubkey_line(comment)?.into_bytes();
        out.push(0);
        Ok(out)
    }

    /// Sign a 20-byte `A_AUTH_TOKEN` challenge using PKCS#1 v1.5 + SHA-1 DigestInfo OID.
    ///
    /// Android `adbd` passes the 20-byte random token directly to `RSA_verify(NID_sha1, ...)`,
    /// so the 20-byte token is treated as a pre-computed SHA-1 digest without re-hashing.
    pub fn sign_auth_token(&self, token: &[u8]) -> ProtocolResult<Vec<u8>> {
        self.private_key
            .sign(Pkcs1v15Sign::new::<Sha1>(), token)
            .map_err(|e| {
                ProtocolError::coded(
                    "ADB_AUTH_SIGN_FAILED",
                    format!("A_AUTH signing failed: {e}"),
                )
            })
    }

    /// Verify a PKCS#1 v1.5 SHA-1 signature over a 20-byte `A_AUTH_TOKEN` challenge.
    pub fn verify_auth_token(&self, token: &[u8], sig: &[u8]) -> bool {
        self.public_key
            .verify(Pkcs1v15Sign::new::<Sha1>(), token, sig)
            .is_ok()
    }

    /// Generate a pure-Rust self-signed X.509 certificate + PKCS#8 private key DER for `A_STLS`
    /// and Android 11+ wireless pairing TLS 1.3.
    pub fn self_signed_x509(
        &self,
        common_name: &str,
    ) -> ProtocolResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
        let pkcs1_pub_der = self
            .public_key
            .to_pkcs1_der()
            .map_err(|e| {
                ProtocolError::coded("ADB_TLS_CERT_ERROR", format!("PKCS#1 encode failed: {e}"))
            })?
            .into_vec();
        let pkcs8_priv_der = self
            .private_key
            .to_pkcs8_der()
            .map_err(|e| {
                ProtocolError::coded("ADB_TLS_CERT_ERROR", format!("PKCS#8 encode failed: {e}"))
            })?
            .as_bytes()
            .to_vec();

        let signer = AdbRsaCertSigner {
            private_key: self.private_key.clone(),
            pkcs1_pub_der,
        };
        let mut params = CertificateParams::new(vec![common_name.to_string()]).map_err(|e| {
            ProtocolError::coded("ADB_TLS_CERT_ERROR", format!("Cert params failed: {e}"))
        })?;
        let mut serial_bytes = [0u8; 16];
        let _ = SysRng.try_fill_bytes(&mut serial_bytes);
        serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x01;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        let cert = params.self_signed(&signer).map_err(|e| {
            ProtocolError::coded("ADB_TLS_CERT_ERROR", format!("X.509 self-sign failed: {e}"))
        })?;
        Ok((
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_priv_der)),
        ))
    }
}

struct AdbRsaCertSigner {
    private_key: PrivateKey,
    pkcs1_pub_der: Vec<u8>,
}

impl PublicKeyData for AdbRsaCertSigner {
    fn der_bytes(&self) -> &[u8] {
        &self.pkcs1_pub_der
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl SigningKey for AdbRsaCertSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sk = RsaSha256SigningKey::<Sha256>::new(self.private_key.clone());
        let mut rng = UnwrapErr(SysRng);
        let sig = sk.sign_with_rng(&mut rng, msg);
        Ok(sig.to_vec())
    }
}

/// Encode an `rsa::PublicKey` (2048-bit) into Android's 524-byte `RSAPublicKey` binary format:
/// `{ len: u32, n0inv: u32, n: [u32; 64], rr: [u32; 64], exponent: u32 }` (little-endian).
pub fn encode_android_rsa_public_key(pub_key: &PublicKey) -> ProtocolResult<Vec<u8>> {
    use rsa::traits::PublicKeyParts as _;

    let n_be = pub_key.n().as_ref().to_be_bytes();
    if n_be.len() != ANDROID_RSA_BYTES {
        return Err(ProtocolError::coded(
            "ADB_KEY_ERROR",
            format!(
                "Android RSAPublicKey requires {ANDROID_RSA_KEY_BITS}-bit modulus (got {} bytes).",
                n_be.len()
            ),
        ));
    }
    let e_be = pub_key.e().to_be_bytes();
    let mut e_u32 = 0u32;
    for &b in e_be.iter() {
        e_u32 = (e_u32 << 8) | u32::from(b);
    }

    // Little-endian 32-bit limbs: limb[0] is least significant 32 bits of modulus `n`.
    let mut n_words = [0u32; ANDROID_RSA_WORDS];
    for (i, w) in n_words.iter_mut().enumerate() {
        let end = ANDROID_RSA_BYTES - i * 4;
        let start = end - 4;
        *w = u32::from_be_bytes([
            n_be[start],
            n_be[start + 1],
            n_be[start + 2],
            n_be[start + 3],
        ]);
    }

    let n0inv = neg_mod_inv_u32(n_words[0])?;

    // Compute RR = R^2 mod n where R = 2^2048, via modular doubling (pure Rust, zero extra crates).
    let rr_be = mod_pow2_be(&n_be, ANDROID_RSA_KEY_BITS * 2);
    let mut rr_words = [0u32; ANDROID_RSA_WORDS];
    for (i, w) in rr_words.iter_mut().enumerate() {
        let end = ANDROID_RSA_BYTES - i * 4;
        let start = end - 4;
        *w = u32::from_be_bytes([
            rr_be[start],
            rr_be[start + 1],
            rr_be[start + 2],
            rr_be[start + 3],
        ]);
    }

    let mut out = Vec::with_capacity(ANDROID_PUBKEY_STRUCT_LEN);
    out.extend_from_slice(&(ANDROID_RSA_WORDS as u32).to_le_bytes());
    out.extend_from_slice(&n0inv.to_le_bytes());
    for w in &n_words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for w in &rr_words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&e_u32.to_le_bytes());
    Ok(out)
}

/// Decode Android's 524-byte `RSAPublicKey` binary struct back into big-endian modulus + metadata.
pub fn decode_android_rsa_public_key(raw: &[u8]) -> ProtocolResult<DecodedAndroidRsaPublicKey> {
    if raw.len() != ANDROID_PUBKEY_STRUCT_LEN {
        return Err(ProtocolError::coded(
            "ADB_KEY_ERROR",
            format!(
                "Invalid Android RSAPublicKey length {} (expected {ANDROID_PUBKEY_STRUCT_LEN}).",
                raw.len()
            ),
        ));
    }
    let num_words = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if num_words as usize != ANDROID_RSA_WORDS {
        return Err(ProtocolError::coded(
            "ADB_KEY_ERROR",
            format!("Unsupported RSAPublicKey word count {num_words}."),
        ));
    }
    let n0inv = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let mut modulus_be = vec![0u8; ANDROID_RSA_BYTES];
    let mut rr_be = vec![0u8; ANDROID_RSA_BYTES];
    for i in 0..ANDROID_RSA_WORDS {
        let n_off = 8 + i * 4;
        let rr_off = 8 + ANDROID_RSA_BYTES + i * 4;
        let nw = u32::from_le_bytes([raw[n_off], raw[n_off + 1], raw[n_off + 2], raw[n_off + 3]]);
        let rw = u32::from_le_bytes([
            raw[rr_off],
            raw[rr_off + 1],
            raw[rr_off + 2],
            raw[rr_off + 3],
        ]);
        let dst = ANDROID_RSA_BYTES - (i + 1) * 4;
        modulus_be[dst..dst + 4].copy_from_slice(&nw.to_be_bytes());
        rr_be[dst..dst + 4].copy_from_slice(&rw.to_be_bytes());
    }
    let exp_off = 8 + ANDROID_RSA_BYTES * 2;
    let exponent = u32::from_le_bytes([
        raw[exp_off],
        raw[exp_off + 1],
        raw[exp_off + 2],
        raw[exp_off + 3],
    ]);
    Ok(DecodedAndroidRsaPublicKey {
        num_words,
        n0inv,
        modulus_be,
        rr_be,
        exponent,
    })
}

/// Compute `(-n0)^(-1) mod 2^32` using Hensel lifting (Newton's method mod 2^k).
fn neg_mod_inv_u32(n0: u32) -> ProtocolResult<u32> {
    if (n0 & 1) == 0 {
        return Err(ProtocolError::coded(
            "ADB_KEY_ERROR",
            "RSA modulus must be odd.",
        ));
    }
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    Ok(inv.wrapping_neg())
}

/// Compute `(2^exp) mod modulus_be` in fixed big-endian byte arrays without allocations in the loop.
fn mod_pow2_be(modulus_be: &[u8], exp: usize) -> Vec<u8> {
    let n = modulus_be.len();
    let mut val = vec![0u8; n];
    if n == 0 {
        return val;
    }
    val[n - 1] = 1;
    for _ in 0..exp {
        // val = (val * 2) mod modulus
        let mut carry = 0u16;
        for b in val.iter_mut().rev() {
            let shifted = (u16::from(*b) << 1) | carry;
            *b = (shifted & 0xFF) as u8;
            carry = shifted >> 8;
        }
        if carry != 0 || cmp_be(&val, modulus_be) != std::cmp::Ordering::Less {
            sub_be_in_place(&mut val, modulus_be);
        }
    }
    val
}

fn cmp_be(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    for (&x, &y) in a.iter().zip(b.iter()) {
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_be_in_place(a: &mut [u8], b: &[u8]) {
    let mut borrow = 0i16;
    for (x, &y) in a.iter_mut().rev().zip(b.iter().rev()) {
        let diff = i16::from(*x) - i16::from(y) - borrow;
        if diff < 0 {
            *x = (diff + 256) as u8;
            borrow = 1;
        } else {
            *x = diff as u8;
            borrow = 0;
        }
    }
}

fn write_key_file(path: &Path, bytes: &[u8], owner_only: bool) -> ProtocolResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        if owner_only {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = if owner_only { 0o600 } else { 0o644 };
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = owner_only;
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust TLS 1.3 helpers (rustls + rustls-rustcrypto)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PermissiveAdbServerCertVerifier;

impl ServerCertVerifier for PermissiveAdbServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Build a pure-Rust `rustls::ClientConfig` for ADB TLS 1.3 (`A_STLS` and wireless pairing).
pub fn build_adb_tls_client_config(key_pair: Option<&AdbKeyPair>) -> ProtocolResult<ClientConfig> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ProtocolError::coded("ADB_TLS_ERROR", format!("TLS13 init failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PermissiveAdbServerCertVerifier));

    let cfg = if let Some(kp) = key_pair {
        let (cert, key) = kp.self_signed_x509("agent-android")?;
        let signing_key = provider.key_provider.load_private_key(key).map_err(|e| {
            ProtocolError::coded("ADB_TLS_ERROR", format!("Load RSA key failed: {e}"))
        })?;
        let certified = Arc::new(CertifiedKey::new(vec![cert], signing_key));
        builder.with_client_cert_resolver(Arc::new(SingleCertResolver(certified)))
    } else {
        builder.with_no_client_auth()
    };
    Ok(cfg)
}

#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for SingleCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Android 11+ Wireless ADB Pairing (SPAKE2 + adb-label\0 + AES-128-GCM)
// ---------------------------------------------------------------------------

/// 6-byte big-endian pairing packet frame header (`version | type | payload_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingPacketHeader {
    pub version: u8,
    pub packet_type: u8,
    pub payload_len: u32,
}

impl PairingPacketHeader {
    pub const LEN: usize = 6;

    pub fn new(packet_type: u8, payload_len: u32) -> Self {
        Self {
            version: PAIRING_PACKET_VERSION,
            packet_type,
            payload_len,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.version;
        out[1] = self.packet_type;
        out[2..6].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8; Self::LEN]) -> ProtocolResult<Self> {
        let version = raw[0];
        if version != PAIRING_PACKET_VERSION {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                format!("Unsupported pairing packet version {version}."),
            ));
        }
        let packet_type = raw[1];
        let payload_len = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        if payload_len as usize > MAX_PAIRING_PAYLOAD_BYTES {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                format!("Pairing packet length {payload_len} exceeds limit."),
            ));
        }
        Ok(Self {
            version,
            packet_type,
            payload_len,
        })
    }

    pub async fn write_packet<W: AsyncWrite + Unpin>(
        writer: &mut W,
        packet_type: u8,
        payload: &[u8],
    ) -> ProtocolResult<()> {
        let hdr = Self::new(packet_type, payload.len() as u32).encode();
        writer.write_all(&hdr).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn read_packet<R: AsyncRead + Unpin>(
        reader: &mut R,
    ) -> ProtocolResult<(u8, Vec<u8>)> {
        let mut hdr_buf = [0u8; Self::LEN];
        reader.read_exact(&mut hdr_buf).await?;
        let hdr = Self::decode(&hdr_buf)?;
        let mut payload = vec![0u8; hdr.payload_len as usize];
        if !payload.is_empty() {
            reader.read_exact(&mut payload).await?;
        }
        Ok((hdr.packet_type, payload))
    }
}

/// Fixed 8192-byte `PeerInfo` structure exchanged after SPAKE2 key agreement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub info_type: u8,
    pub data: Vec<u8>,
}

impl PeerInfo {
    pub fn new(info_type: u8, data: impl Into<Vec<u8>>) -> ProtocolResult<Self> {
        let data = data.into();
        if data.len() >= PEER_INFO_SIZE {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                "PeerInfo payload exceeds 8191 bytes.",
            ));
        }
        Ok(Self { info_type, data })
    }

    /// Construct a `PeerInfo(ADB_RSA_PUB_KEY)` from the host's `AdbKeyPair`.
    pub fn from_adb_key(key_pair: &AdbKeyPair, comment: &str) -> ProtocolResult<Self> {
        let line = key_pair.android_pubkey_line(comment)?.into_bytes();
        Self::new(PEER_INFO_TYPE_ADB_RSA_PUB_KEY, line)
    }

    /// Serialize into the fixed 8192-byte zero-padded wire struct.
    pub fn encode(&self) -> [u8; PEER_INFO_SIZE] {
        let mut out = [0u8; PEER_INFO_SIZE];
        out[0] = self.info_type;
        let n = self.data.len().min(PEER_INFO_SIZE - 1);
        out[1..1 + n].copy_from_slice(&self.data[..n]);
        out
    }

    /// Decode an 8192-byte `PeerInfo` buffer.
    pub fn decode(raw: &[u8]) -> ProtocolResult<Self> {
        if raw.len() != PEER_INFO_SIZE {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                format!(
                    "Invalid PeerInfo size {} (expected {PEER_INFO_SIZE}).",
                    raw.len()
                ),
            ));
        }
        let info_type = raw[0];
        let body = &raw[1..];
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        Ok(Self {
            info_type,
            data: body[..end].to_vec(),
        })
    }
}

/// BoringSSL-compatible Ed25519 SPAKE2 (`spake25519`) implementation in pure Rust.
///
/// Matches BoringSSL `SPAKE2_CTX` (`kEd25519M`, `kEd25519N`, SHA-512 password scalar reduction
/// with cofactor clearing, and length-prefixed SHA-512 transcript hashing).
pub struct BoringSslSpake2 {
    role: Spake2Role,
    my_name: Vec<u8>,
    their_name: Vec<u8>,
    password_scalar: Scalar,
    ephemeral_scalar: Scalar,
    my_msg: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Role {
    Alice,
    Bob,
}

// BoringSSL `kEd25519M` and `kEd25519N` (RFC 9382 edwards25519 generator seeds M & N).
const BORINGSSL_SPAKE2_M_BYTES: [u8; 32] = [
    0xd0, 0x48, 0x03, 0x2c, 0x6e, 0xa0, 0xb6, 0xd6, 0x97, 0xdd, 0xc2, 0xe8, 0x6b, 0xda, 0x85, 0xa3,
    0x3a, 0xda, 0xc9, 0x20, 0xf1, 0xbf, 0x18, 0xe1, 0xb0, 0xc6, 0xd1, 0x66, 0xa5, 0xce, 0xcd, 0xaf,
];
const BORINGSSL_SPAKE2_N_BYTES: [u8; 32] = [
    0xd3, 0xbf, 0xb5, 0x18, 0xf4, 0x4f, 0x34, 0x30, 0xf2, 0x9d, 0x0c, 0x92, 0xaf, 0x50, 0x38, 0x65,
    0xa1, 0xed, 0x32, 0x81, 0xdc, 0x69, 0xb3, 0x5d, 0xd8, 0x68, 0xba, 0x85, 0xf8, 0x86, 0xc4, 0xab,
];

impl BoringSslSpake2 {
    pub fn start(
        role: Spake2Role,
        my_name: &[u8],
        their_name: &[u8],
        password: &[u8],
    ) -> ProtocolResult<(Self, [u8; 32])> {
        let mut rng = UnwrapErr(SysRng);
        let ephemeral_scalar = Scalar::random(&mut rng);
        Self::start_with_scalar(role, my_name, their_name, password, ephemeral_scalar)
    }

    fn start_with_scalar(
        role: Spake2Role,
        my_name: &[u8],
        their_name: &[u8],
        password: &[u8],
        ephemeral_scalar: Scalar,
    ) -> ProtocolResult<(Self, [u8; 32])> {
        let pw_hash: [u8; 64] = Sha512::digest(password).into();
        let mut pw_scalar = Scalar::from_bytes_mod_order_wide(&pw_hash);
        // Clear low 3 bits (cofactor 8) matching BoringSSL CVE-2017-15423 mitigation.
        let mut scalar_bytes = pw_scalar.to_bytes();
        scalar_bytes[0] &= 0xF8;
        pw_scalar = Scalar::from_bytes_mod_order(scalar_bytes);

        let blind_point = match role {
            Spake2Role::Alice => point_from_bytes(&BORINGSSL_SPAKE2_M_BYTES)?,
            Spake2Role::Bob => point_from_bytes(&BORINGSSL_SPAKE2_N_BYTES)?,
        };
        let msg_point = ED25519_BASEPOINT_POINT * ephemeral_scalar + blind_point * pw_scalar;
        let my_msg = msg_point.compress().to_bytes();

        Ok((
            Self {
                role,
                my_name: my_name.to_vec(),
                their_name: their_name.to_vec(),
                password_scalar: pw_scalar,
                ephemeral_scalar,
                my_msg,
            },
            my_msg,
        ))
    }

    pub fn finish(self, their_msg: &[u8]) -> ProtocolResult<[u8; 64]> {
        if their_msg.len() != 32 {
            return Err(ProtocolError::coded(
                "ADB_SPAKE2_ERROR",
                format!("Invalid SPAKE2 message length {}.", their_msg.len()),
            ));
        }
        let their_arr: [u8; 32] = their_msg.try_into().map_err(|_| {
            ProtocolError::coded("ADB_SPAKE2_ERROR", "Invalid SPAKE2 message bytes.")
        })?;
        let their_point = point_from_bytes(&their_arr)?;
        let peer_blind = match self.role {
            Spake2Role::Alice => point_from_bytes(&BORINGSSL_SPAKE2_N_BYTES)?,
            Spake2Role::Bob => point_from_bytes(&BORINGSSL_SPAKE2_M_BYTES)?,
        };
        let unblinded = their_point - (peer_blind * self.password_scalar);
        // Multiply by cofactor (8) * ephemeral_scalar matching BoringSSL small-subgroup defense.
        let k_point = (unblinded * self.ephemeral_scalar).mul_by_cofactor();
        let k_bytes = k_point.compress().to_bytes();

        let (alice_name, bob_name, alice_msg, bob_msg) = match self.role {
            Spake2Role::Alice => (
                &self.my_name[..],
                &self.their_name[..],
                &self.my_msg,
                &their_arr,
            ),
            Spake2Role::Bob => (
                &self.their_name[..],
                &self.my_name[..],
                &their_arr,
                &self.my_msg,
            ),
        };

        let mut hasher = Sha512::new();
        hash_with_u64_le_len(&mut hasher, alice_name);
        hash_with_u64_le_len(&mut hasher, bob_name);
        hash_with_u64_le_len(&mut hasher, alice_msg);
        hash_with_u64_le_len(&mut hasher, bob_msg);
        hash_with_u64_le_len(&mut hasher, &k_bytes);
        hash_with_u64_le_len(&mut hasher, &self.password_scalar.to_bytes());
        Ok(hasher.finalize().into())
    }
}

fn point_from_bytes(bytes: &[u8; 32]) -> ProtocolResult<EdwardsPoint> {
    CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or_else(|| ProtocolError::coded("ADB_SPAKE2_ERROR", "Invalid Edwards25519 point."))
}

fn hash_with_u64_le_len(hasher: &mut Sha512, data: &[u8]) {
    hasher.update((data.len() as u64).to_le_bytes());
    hasher.update(data);
}

/// AES-128-GCM session cipher derived via HKDF-SHA256 from the SPAKE2 shared secret.
pub struct PairingCipher {
    cipher: Aes128Gcm,
    enc_seq: u64,
    dec_seq: u64,
}

impl PairingCipher {
    pub fn derive_from_spake2(spake2_key: &[u8]) -> ProtocolResult<Self> {
        let hk = Hkdf::<Sha256>::new(None, spake2_key);
        let mut okm = [0u8; 16];
        hk.expand(ADB_PAIR_HKDF_INFO, &mut okm).map_err(|_| {
            ProtocolError::coded("ADB_PAIR_CRYPTO_ERROR", "HKDF-SHA256 expand failed.")
        })?;
        let cipher = Aes128Gcm::new_from_slice(&okm).map_err(|_| {
            ProtocolError::coded("ADB_PAIR_CRYPTO_ERROR", "AES-128-GCM key init failed.")
        })?;
        Ok(Self {
            cipher,
            enc_seq: 0,
            dec_seq: 0,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> ProtocolResult<Vec<u8>> {
        let nonce_bytes = seq_to_nonce(self.enc_seq);
        self.enc_seq = self.enc_seq.wrapping_add(1);
        let nonce = Nonce::from(nonce_bytes);
        self.cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| ProtocolError::coded("ADB_PAIR_CRYPTO_ERROR", "AES-GCM encrypt failed."))
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> ProtocolResult<Vec<u8>> {
        let nonce_bytes = seq_to_nonce(self.dec_seq);
        self.dec_seq = self.dec_seq.wrapping_add(1);
        let nonce = Nonce::from(nonce_bytes);
        self.cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| ProtocolError::coded("ADB_PAIR_CRYPTO_ERROR", "AES-GCM decrypt failed."))
    }
}

fn seq_to_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&seq.to_le_bytes());
    nonce
}

/// Result of Android 11+ wireless pairing (`pair_direct`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingResult {
    pub peer_info_type: u8,
    pub peer_payload: Vec<u8>,
    pub peer_guid: Option<String>,
}

/// Pair directly with an Android 11+ wireless debugging pairing endpoint (`ip:port`) using
/// pure-Rust TLS 1.3 (`adb-label\0` key exporter) + SPAKE2 + AES-128-GCM `PeerInfo` exchange.
pub async fn pair_direct(
    addr: SocketAddr,
    pairing_code: &str,
    key_pair: Option<&AdbKeyPair>,
    timeout: Duration,
) -> ProtocolResult<PairingResult> {
    let code = pairing_code.trim();
    if code.is_empty() {
        return Err(ProtocolError::coded(
            "INVALID_PARAMS",
            "Pairing code cannot be empty.",
        ));
    }
    let owned_key;
    let kp = match key_pair {
        Some(k) => k,
        None => {
            owned_key = AdbKeyPair::load_or_create_default()?;
            &owned_key
        }
    };
    let tls_cfg = Arc::new(build_adb_tls_client_config(Some(kp))?);
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::IpAddress(addr.ip().into());

    let fut = async {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls = connector.connect(server_name, tcp).await.map_err(|e| {
            ProtocolError::coded("ADB_PAIR_TLS_FAILED", format!("Pairing TLS failed: {e}"))
        })?;

        let mut exported = [0u8; 64];
        tls.get_ref()
            .1
            .export_keying_material(&mut exported, ADB_TLS_EXPORT_LABEL, None)
            .map_err(|e| {
                ProtocolError::coded(
                    "ADB_PAIR_TLS_FAILED",
                    format!("TLS export_keying_material failed: {e}"),
                )
            })?;

        let mut password = Vec::with_capacity(code.len() + exported.len());
        password.extend_from_slice(code.as_bytes());
        password.extend_from_slice(&exported);

        let (spake, my_msg) = BoringSslSpake2::start(
            Spake2Role::Alice,
            b"adb pair client",
            b"adb pair server",
            &password,
        )?;
        PairingPacketHeader::write_packet(&mut tls, PAIRING_TYPE_SPAKE2_MSG, &my_msg).await?;
        let (pkt_type, their_msg) = PairingPacketHeader::read_packet(&mut tls).await?;
        if pkt_type != PAIRING_TYPE_SPAKE2_MSG {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                format!("Expected SPAKE2_MSG (0), got packet type {pkt_type}."),
            ));
        }

        let shared_key = spake.finish(&their_msg)?;
        let mut cipher = PairingCipher::derive_from_spake2(&shared_key)?;

        let our_peer = PeerInfo::from_adb_key(kp, "agent-android@localhost")?;
        let encrypted = cipher.encrypt(&our_peer.encode())?;
        PairingPacketHeader::write_packet(&mut tls, PAIRING_TYPE_PEER_INFO, &encrypted).await?;

        let (peer_pkt_type, peer_ct) = PairingPacketHeader::read_packet(&mut tls).await?;
        if peer_pkt_type != PAIRING_TYPE_PEER_INFO {
            return Err(ProtocolError::coded(
                "ADB_PAIR_PROTOCOL_ERROR",
                format!("Expected PEER_INFO (1), got packet type {peer_pkt_type}."),
            ));
        }
        let peer_plain = cipher.decrypt(&peer_ct)?;
        let peer_info = PeerInfo::decode(&peer_plain)?;
        let peer_guid = if peer_info.info_type == PEER_INFO_TYPE_ADB_DEVICE_GUID {
            Some(String::from_utf8_lossy(&peer_info.data).to_string())
        } else {
            None
        };
        let _ = tls.shutdown().await;
        Ok(PairingResult {
            peer_info_type: peer_info.info_type,
            peer_payload: peer_info.data,
            peer_guid,
        })
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct wireless pairing timed out."))?
}

/// Resolve `host:port` (including IPv4/IPv6/hostname) and execute [`pair_direct`].
pub async fn pair_direct_host_port(
    host_port: &str,
    pairing_code: &str,
    key_pair: Option<&AdbKeyPair>,
    timeout: Duration,
) -> ProtocolResult<PairingResult> {
    let addr = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port.trim()))
        .await
        .map_err(|_| {
            ProtocolError::coded(
                "ADB_TIMEOUT",
                format!("Timed out resolving pairing endpoint `{host_port}`."),
            )
        })??
        .next()
        .ok_or_else(|| {
            ProtocolError::coded(
                "ADB_CONNECT_FAILED",
                format!("Unable to resolve pairing endpoint `{host_port}`."),
            )
        })?;
    pair_direct(addr, pairing_code, key_pair, timeout).await
}

// ---------------------------------------------------------------------------
// Pure-Rust USB ADB interface discovery & bulk transport via `nusb`
// ---------------------------------------------------------------------------

/// Discovered USB Android device exposing an ADB bulk interface (`0xFF / 0x42 / 0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbAdbDeviceInfo {
    pub bus_id: String,
    pub device_address: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial_number: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub interface_number: u8,
}

/// Returns `true` for standard Android ADB USB interface descriptors (`0xFF / 0x42 / 0x01`).
pub fn is_adb_usb_interface(class: u8, subclass: u8, protocol: u8) -> bool {
    class == ADB_USB_CLASS && subclass == ADB_USB_SUBCLASS && protocol == ADB_USB_PROTOCOL
}

/// Enumerate locally attached USB devices matching the ADB USB interface class (`0xFF/0x42/0x01`).
pub async fn discover_usb_adb_devices() -> ProtocolResult<Vec<UsbAdbDeviceInfo>> {
    let devices = nusb::list_devices()
        .await
        .map_err(|e| ProtocolError::coded("ADB_USB_ERROR", format!("USB enumerate failed: {e}")))?;
    let mut found = Vec::new();
    for dev in devices {
        if let Some(iface) = dev
            .interfaces()
            .find(|i| is_adb_usb_interface(i.class(), i.subclass(), i.protocol()))
        {
            found.push(UsbAdbDeviceInfo {
                bus_id: dev.bus_id().to_string(),
                device_address: dev.device_address(),
                vendor_id: dev.vendor_id(),
                product_id: dev.product_id(),
                serial_number: dev.serial_number().map(ToString::to_string),
                manufacturer: dev.manufacturer_string().map(ToString::to_string),
                product: dev.product_string().map(ToString::to_string),
                interface_number: iface.interface_number(),
            });
        }
    }
    Ok(found)
}

/// Returns `true` when a USB bulk OUT transfer payload length is a non-zero exact multiple of
/// `wMaxPacketSize` (typically 512 or 1024) and therefore requires a trailing Zero-Length Packet (ZLP).
pub(crate) fn needs_usb_zlp(payload_len: usize, max_packet_size: usize) -> bool {
    payload_len > 0 && max_packet_size > 0 && payload_len.is_multiple_of(max_packet_size)
}

/// Combined `AsyncRead + AsyncWrite` wrapper over `nusb` bulk IN/OUT endpoints.
pub struct UsbBulkStream {
    reader: nusb::io::EndpointRead<nusb::transfer::Bulk>,
    writer: nusb::io::EndpointWrite<nusb::transfer::Bulk>,
    max_packet_size: usize,
    bytes_since_flush: usize,
    _interface: nusb::Interface,
}

impl AsyncRead for UsbBulkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for UsbBulkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.writer).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.bytes_since_flush = self.bytes_since_flush.saturating_add(n);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if needs_usb_zlp(self.bytes_since_flush, self.max_packet_size) {
            self.writer.submit_end();
            self.bytes_since_flush = 0;
        }
        let res = Pin::new(&mut self.writer).poll_flush(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.bytes_since_flush = 0;
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if needs_usb_zlp(self.bytes_since_flush, self.max_packet_size) {
            self.writer.submit_end();
            self.bytes_since_flush = 0;
        }
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// Open the pure-Rust `nusb` bulk IN/OUT transport for the selected (or single) USB ADB device.
pub async fn open_usb_adb_transport(serial: Option<&str>) -> ProtocolResult<UsbBulkStream> {
    let devices = nusb::list_devices()
        .await
        .map_err(|e| ProtocolError::coded("ADB_USB_ERROR", format!("USB enumerate failed: {e}")))?;
    let mut matches = Vec::new();
    for dev in devices {
        let Some(iface_num) = dev
            .interfaces()
            .find(|i| is_adb_usb_interface(i.class(), i.subclass(), i.protocol()))
            .map(|i| i.interface_number())
        else {
            continue;
        };
        if let Some(target) = serial.map(str::trim).filter(|s| !s.is_empty()) {
            let fallback_id = format!("usb:{}:{}", dev.bus_id(), dev.device_address());
            if dev.serial_number() != Some(target) && fallback_id != target {
                continue;
            }
        }
        matches.push((dev, iface_num));
    }
    let (dev_info, iface_num) = match matches.len() {
        0 => {
            return Err(ProtocolError::coded(
                "DEVICE_NOT_FOUND",
                "No matching ADB USB interface (0xFF/0x42/0x01) found via nusb.",
            ));
        }
        1 => matches.remove(0),
        _ => {
            return Err(ProtocolError::coded(
                "MULTIPLE_DEVICES",
                "Multiple USB ADB devices detected; pass explicit serial.",
            ));
        }
    };

    let device = dev_info
        .open()
        .await
        .map_err(|e| ProtocolError::coded("ADB_USB_ERROR", format!("USB open failed: {e}")))?;
    let cfg = device.active_configuration().map_err(|e| {
        ProtocolError::coded("ADB_USB_ERROR", format!("USB active config failed: {e}"))
    })?;
    let mut ep_in = None;
    let mut ep_out = None;
    let mut ep_out_max_packet = 512usize;
    for iface_group in cfg.interfaces() {
        if iface_group.interface_number() != iface_num {
            continue;
        }
        for alt in iface_group.alt_settings() {
            if is_adb_usb_interface(alt.class(), alt.subclass(), alt.protocol()) {
                for ep in alt.endpoints() {
                    if ep.transfer_type() == nusb::descriptors::TransferType::Bulk {
                        match ep.direction() {
                            nusb::transfer::Direction::In if ep_in.is_none() => {
                                ep_in = Some(ep.address());
                            }
                            nusb::transfer::Direction::Out if ep_out.is_none() => {
                                ep_out = Some(ep.address());
                                let mps = ep.max_packet_size();
                                if mps > 0 {
                                    ep_out_max_packet = mps;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    let (ep_in, ep_out) = match (ep_in, ep_out) {
        (Some(i), Some(o)) => (i, o),
        _ => {
            return Err(ProtocolError::coded(
                "ADB_USB_ERROR",
                "ADB USB interface missing bulk IN/OUT endpoints.",
            ));
        }
    };

    let interface = device.claim_interface(iface_num).await.map_err(|e| {
        ProtocolError::coded("ADB_USB_ERROR", format!("USB claim_interface failed: {e}"))
    })?;
    let reader = interface
        .endpoint::<nusb::transfer::Bulk, nusb::transfer::In>(ep_in)
        .map_err(|e| ProtocolError::coded("ADB_USB_ERROR", format!("Bulk IN open failed: {e}")))?
        .reader(16 * 1024);
    let writer = interface
        .endpoint::<nusb::transfer::Bulk, nusb::transfer::Out>(ep_out)
        .map_err(|e| ProtocolError::coded("ADB_USB_ERROR", format!("Bulk OUT open failed: {e}")))?
        .writer(16 * 1024);

    Ok(UsbBulkStream {
        reader,
        writer,
        max_packet_size: ep_out_max_packet,
        bytes_since_flush: 0,
        _interface: interface,
    })
}

// ---------------------------------------------------------------------------
// Multiplexed DirectAdbConnection + DirectAdbStream
// ---------------------------------------------------------------------------

trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

enum StreamSlot {
    Pending {
        open_tx: oneshot::Sender<ProtocolResult<u32>>,
        rx_tx: mpsc::UnboundedSender<Vec<u8>>,
        write_ready: Arc<AtomicBool>,
        write_notify: Arc<Notify>,
        remote_closed: Arc<AtomicBool>,
    },
    Open {
        remote_id: u32,
        rx_tx: mpsc::UnboundedSender<Vec<u8>>,
        write_ready: Arc<AtomicBool>,
        write_notify: Arc<Notify>,
        remote_closed: Arc<AtomicBool>,
    },
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&c| c).await;
}

fn drain_slots_on_close(slots: &StdMutex<HashMap<u32, StreamSlot>>) {
    let mut map = slots.lock().unwrap_or_else(|e| e.into_inner());
    for (_, slot) in map.drain() {
        match slot {
            StreamSlot::Pending {
                open_tx,
                write_notify,
                remote_closed,
                ..
            } => {
                remote_closed.store(true, Ordering::Release);
                write_notify.notify_waiters();
                let _ = open_tx.send(Err(ProtocolError::coded(
                    "ADB_STREAM_ERROR",
                    "Direct ADB connection closed.",
                )));
            }
            StreamSlot::Open {
                write_notify,
                remote_closed,
                ..
            } => {
                remote_closed.store(true, Ordering::Release);
                write_notify.notify_waiters();
            }
        }
    }
}

/// Multiplexed direct ADB transport connection (TCP Wireless ADB, TLS 1.3 `A_STLS`, or `nusb` USB).
pub struct DirectAdbConnection {
    banner: String,
    features: Vec<String>,
    max_data: usize,
    next_local_id: AtomicU32,
    tx: mpsc::UnboundedSender<AdbMessage>,
    slots: Arc<StdMutex<HashMap<u32, StreamSlot>>>,
    closed: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for DirectAdbConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectAdbConnection")
            .field("banner", &self.banner)
            .field("features", &self.features)
            .field("max_data", &self.max_data)
            .field("closed", &self.closed.load(Ordering::SeqCst))
            .finish()
    }
}

impl DirectAdbConnection {
    /// Connect directly to a Wireless ADB TCP endpoint (`ip:port`, supporting both `A_AUTH`
    /// RSA-2048 challenge/pubkey auth and TLS 1.3 `A_STLS` upgrade).
    pub async fn connect_tcp(
        addr: SocketAddr,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "ADB_TIMEOUT",
                    format!("Timed out connecting direct ADB to {addr}."),
                )
            })??;
        let _ = stream.set_nodelay(true);
        let server_name = ServerName::IpAddress(addr.ip().into());
        Self::connect_with_tls_upgrade(stream, Some(server_name), key_pair, timeout).await
    }

    /// Connect directly to `<host>:<port>`.
    pub async fn connect_host_port(
        host_port: &str,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let addr = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port.trim()))
            .await
            .map_err(|_| {
                ProtocolError::coded(
                    "ADB_TIMEOUT",
                    format!("Timed out resolving direct ADB target `{host_port}`."),
                )
            })??
            .next()
            .ok_or_else(|| {
                ProtocolError::coded(
                    "ADB_CONNECT_FAILED",
                    format!("Unable to resolve direct ADB target `{host_port}`."),
                )
            })?;
        Self::connect_tcp(addr, key_pair, timeout).await
    }

    /// Connect directly over pure-Rust `nusb` USB bulk transport.
    pub async fn connect_usb(
        serial: Option<&str>,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        Self::connect_usb_serial(serial, key_pair, timeout).await
    }

    /// Connect directly over pure-Rust `nusb` USB bulk transport.
    pub async fn connect_usb_serial(
        serial: Option<&str>,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self> {
        let usb = tokio::time::timeout(timeout, open_usb_adb_transport(serial))
            .await
            .map_err(|_| {
                ProtocolError::coded("ADB_TIMEOUT", "Timed out opening direct USB ADB transport.")
            })??;
        Self::connect_transport(usb, key_pair, timeout).await
    }

    /// Connect over any `AsyncRead + AsyncWrite` transport (loopback TCP, `duplex`, USB bulk).
    pub async fn connect_transport<S>(
        stream: S,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::connect_with_tls_upgrade(stream, None, key_pair, timeout).await
    }

    async fn connect_with_tls_upgrade<S>(
        stream: S,
        tls_server_name: Option<ServerName<'static>>,
        key_pair: AdbKeyPair,
        timeout: Duration,
    ) -> ProtocolResult<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        tokio::time::timeout(timeout, async {
            let mut transport: Box<dyn AsyncStream> = Box::new(stream);
            let cnxn_banner = b"host::features=shell_v2,cmd,stat_v2,ls_v2,abb_exec\0";
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, &cnxn_banner[..])
                .write_to(&mut transport)
                .await?;

            let mut sent_signature = false;
            let mut sent_pubkey = false;
            let (peer_maxdata, banner) = loop {
                let msg = AdbMessage::read_from(&mut transport, A_MAXDATA as usize).await?;
                match msg.command {
                    A_CNXN => {
                        let banner = String::from_utf8_lossy(&msg.payload)
                            .trim_end_matches('\0')
                            .to_string();
                        break ((msg.arg1 as usize).clamp(4096, A_MAXDATA as usize), banner);
                    }
                    A_STLS => {
                        AdbMessage::new(A_STLS, A_STLS_VERSION, 0, [])
                            .write_to(&mut transport)
                            .await?;
                        let tls_cfg = Arc::new(build_adb_tls_client_config(Some(&key_pair))?);
                        let connector = TlsConnector::from(tls_cfg);
                        let server_name = tls_server_name.clone().unwrap_or_else(|| {
                            ServerName::IpAddress(std::net::IpAddr::V4(
                                std::net::Ipv4Addr::LOCALHOST,
                            )
                            .into())
                        });
                        let tls_stream =
                            connector.connect(server_name, transport).await.map_err(|e| {
                                ProtocolError::coded(
                                    "ADB_TLS_FAILED",
                                    format!("A_STLS TLS 1.3 handshake failed: {e}"),
                                )
                            })?;
                        transport = Box::new(tls_stream);
                    }
                    A_AUTH => {
                        if msg.arg0 != A_AUTH_TOKEN {
                            return Err(ProtocolError::coded(
                                "ADB_AUTH_FAILED",
                                format!("Unexpected A_AUTH arg0={}", msg.arg0),
                            ));
                        }
                        if !sent_signature {
                            sent_signature = true;
                            let sig = key_pair.sign_auth_token(&msg.payload)?;
                            AdbMessage::new(A_AUTH, A_AUTH_SIGNATURE, 0, sig)
                                .write_to(&mut transport)
                                .await?;
                        } else if !sent_pubkey {
                            sent_pubkey = true;
                            let pk =
                                key_pair.android_pubkey_auth_payload("agent-android@localhost")?;
                            AdbMessage::new(A_AUTH, A_AUTH_RSAPUBLICKEY, 0, pk)
                                .write_to(&mut transport)
                                .await?;
                        } else {
                            return Err(ProtocolError::with_hint(
                                "DEVICE_UNAUTHORIZED",
                                "Device rejected ADB RSA signature and public key.",
                                "Accept the USB/Wireless Debugging authorization prompt on the device.",
                            ));
                        }
                    }
                    other => {
                        return Err(ProtocolError::coded(
                            "ADB_PROTOCOL_ERROR",
                            format!("Unexpected command 0x{other:08x} during ADB connect."),
                        ));
                    }
                }
            };

            let features = parse_cnxn_features(&banner);
            let (mut read_half, mut write_half) = tokio::io::split(transport);
            let (tx, mut rx) = mpsc::unbounded_channel::<AdbMessage>();
            let slots: Arc<StdMutex<HashMap<u32, StreamSlot>>> =
                Arc::new(StdMutex::new(HashMap::new()));
            let closed = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, mut writer_shutdown_rx) = watch::channel(false);
            let mut reader_shutdown_rx = shutdown_tx.subscribe();

            let writer_closed = Arc::clone(&closed);
            let writer_slots = Arc::clone(&slots);
            let writer_shutdown_tx = shutdown_tx.clone();
            let writer_task = tokio::spawn(async move {
                loop {
                    let maybe_msg = tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut writer_shutdown_rx) => break,
                        m = rx.recv() => m,
                    };
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    if msg.write_to(&mut write_half).await.is_err() {
                        break;
                    }
                }
                writer_closed.store(true, Ordering::SeqCst);
                let _ = writer_shutdown_tx.send(true);
                drain_slots_on_close(&writer_slots);
            });

            let reader_slots = Arc::clone(&slots);
            let reader_tx = tx.clone();
            let reader_closed = Arc::clone(&closed);
            let reader_shutdown_tx = shutdown_tx.clone();
            let reader_task = tokio::spawn(async move {
                loop {
                    let msg = tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut reader_shutdown_rx) => break,
                        res = AdbMessage::read_from(&mut read_half, peer_maxdata) => {
                            match res {
                                Ok(msg) => msg,
                                Err(_) => break,
                            }
                        }
                    };
                    match msg.command {
                        A_OKAY => {
                            let remote_id = msg.arg0;
                            let local_id = msg.arg1;
                            let mut orphan_close: Option<(u32, u32)> = None;
                            {
                                let mut map = reader_slots.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(slot) = map.remove(&local_id) {
                                    match slot {
                                        StreamSlot::Pending {
                                            open_tx,
                                            rx_tx,
                                            write_ready,
                                            write_notify,
                                            remote_closed,
                                        } => {
                                            if open_tx.send(Ok(remote_id)).is_ok() {
                                                write_ready.store(true, Ordering::Release);
                                                write_notify.notify_waiters();
                                                map.insert(
                                                    local_id,
                                                    StreamSlot::Open {
                                                        remote_id,
                                                        rx_tx,
                                                        write_ready,
                                                        write_notify,
                                                        remote_closed,
                                                    },
                                                );
                                            } else if remote_id != 0 {
                                                // Caller dropped `open_rx` (e.g. timed out): close the
                                                // orphaned remote stream on `adbd`.
                                                orphan_close = Some((local_id, remote_id));
                                            }
                                        }
                                        StreamSlot::Open {
                                            remote_id: prev_remote,
                                            rx_tx,
                                            write_ready,
                                            write_notify,
                                            remote_closed,
                                        } => {
                                            write_ready.store(true, Ordering::Release);
                                            write_notify.notify_waiters();
                                            let rid = if prev_remote == 0 {
                                                remote_id
                                            } else {
                                                prev_remote
                                            };
                                            map.insert(
                                                local_id,
                                                StreamSlot::Open {
                                                    remote_id: rid,
                                                    rx_tx,
                                                    write_ready,
                                                    write_notify,
                                                    remote_closed,
                                                },
                                            );
                                        }
                                    }
                                } else if remote_id != 0 {
                                    // Late A_OKAY for a timed-out or already-closed stream: tell
                                    // `adbd` to close `remote_id` so it is not leaked.
                                    orphan_close = Some((0, remote_id));
                                }
                            }
                            if let Some((lid, rid)) = orphan_close {
                                let _ = reader_tx.send(AdbMessage::new(A_CLSE, lid, rid, []));
                            }
                        }
                        A_WRTE => {
                            let remote_id = msg.arg0;
                            let local_id = msg.arg1;
                            let mut ack_remote = None;
                            {
                                let map = reader_slots.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(StreamSlot::Open {
                                    remote_id: known_remote,
                                    rx_tx,
                                    ..
                                }) = map.get(&local_id)
                                {
                                    let _ = rx_tx.send(msg.payload);
                                    let rid = if remote_id != 0 {
                                        remote_id
                                    } else {
                                        *known_remote
                                    };
                                    ack_remote = Some(rid);
                                }
                            }
                            if let Some(rid) = ack_remote {
                                let _ = reader_tx.send(AdbMessage::new(A_OKAY, local_id, rid, []));
                            }
                        }
                        A_CLSE => {
                            let local_id = msg.arg1;
                            let mut map = reader_slots.lock().unwrap_or_else(|e| e.into_inner());
                            match map.remove(&local_id) {
                                Some(StreamSlot::Pending {
                                    open_tx,
                                    write_notify,
                                    remote_closed,
                                    ..
                                }) => {
                                    remote_closed.store(true, Ordering::Release);
                                    write_notify.notify_waiters();
                                    let _ = open_tx.send(Err(ProtocolError::coded(
                                        "ADB_RPC_FAILED",
                                        "Remote adbd closed stream during open.",
                                    )));
                                }
                                Some(StreamSlot::Open {
                                    write_notify,
                                    remote_closed,
                                    ..
                                }) => {
                                    remote_closed.store(true, Ordering::Release);
                                    write_notify.notify_waiters();
                                }
                                None => {}
                            }
                        }
                        _ => {}
                    }
                }
                reader_closed.store(true, Ordering::SeqCst);
                let _ = reader_shutdown_tx.send(true);
                drain_slots_on_close(&reader_slots);
            });

            Ok(Self {
                banner,
                features,
                max_data: peer_maxdata,
                next_local_id: AtomicU32::new(1),
                tx,
                slots,
                closed,
                shutdown_tx,
                reader_task: Mutex::new(Some(reader_task)),
                writer_task: Mutex::new(Some(writer_task)),
            })
        })
        .await
        .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB handshake timed out."))?
    }

    pub fn device_banner(&self) -> &str {
        &self.banner
    }

    pub fn features(&self) -> &[String] {
        &self.features
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Open a multiplexed ADB service stream (`shell,v2,raw:...`, `exec:...`, `sync:`, etc.).
    pub async fn open_service(
        &self,
        service: &str,
        timeout: Duration,
    ) -> ProtocolResult<DirectAdbStream> {
        if self.is_closed() {
            return Err(ProtocolError::coded(
                "ADB_CONNECTION_CLOSED",
                "Direct ADB connection is closed.",
            ));
        }
        let local_id = self.next_local_id.fetch_add(1, Ordering::Relaxed);
        let (open_tx, open_rx) = oneshot::channel();
        let (rx_tx, rx_rx) = mpsc::unbounded_channel();
        let write_ready = Arc::new(AtomicBool::new(true));
        let write_notify = Arc::new(Notify::new());
        let remote_closed = Arc::new(AtomicBool::new(false));
        {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                local_id,
                StreamSlot::Pending {
                    open_tx,
                    rx_tx,
                    write_ready: Arc::clone(&write_ready),
                    write_notify: Arc::clone(&write_notify),
                    remote_closed: Arc::clone(&remote_closed),
                },
            );
        }
        let mut payload = service.as_bytes().to_vec();
        payload.push(0);
        if self
            .tx
            .send(AdbMessage::new(A_OPEN, local_id, 0, payload))
            .is_err()
        {
            self.slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&local_id);
            return Err(ProtocolError::coded(
                "ADB_CONNECTION_CLOSED",
                "Direct ADB writer closed.",
            ));
        }

        let remote_id = match tokio::time::timeout(timeout, open_rx).await {
            Ok(Ok(Ok(rid))) => rid,
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(_)) => {
                return Err(ProtocolError::coded(
                    "ADB_STREAM_ERROR",
                    "Direct ADB open channel dropped.",
                ));
            }
            Err(_) => {
                self.slots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&local_id);
                return Err(ProtocolError::coded(
                    "ADB_TIMEOUT",
                    format!("Timed out opening ADB service `{service}`."),
                ));
            }
        };

        Ok(DirectAdbStream {
            local_id,
            remote_id,
            max_data: self.max_data,
            tx: self.tx.clone(),
            rx: rx_rx,
            pending: Vec::new(),
            pending_pos: 0,
            slots: Arc::clone(&self.slots),
            write_ready,
            write_notify,
            remote_closed,
            conn_closed: Arc::clone(&self.closed),
            write_waiter: None,
            closed: false,
        })
    }

    /// Execute a command via `shell,v2,raw:<cmd>`.
    pub async fn shell_v2(&self, cmd: &str, timeout: Duration) -> ProtocolResult<ShellV2Output> {
        let fut = async {
            let mut stream = self
                .open_service(&format!("shell,v2,raw:{cmd}"), timeout)
                .await?;
            stream
                .write_all(&crate::adb::encode_shell_v2_packet(
                    SHELL_V2_ID_CLOSE_STDIN,
                    &[],
                ))
                .await?;
            stream.flush().await?;
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            try_decode_shell_v2_stream(&raw)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB shell_v2 timed out."))?
    }

    /// Execute a command via legacy `shell:<cmd>` with `__AGENT_ANDROID_RC=` marker.
    pub async fn shell_v1(&self, cmd: &str, timeout: Duration) -> ProtocolResult<ShellV2Output> {
        let fut = async {
            let mut stream = self
                .open_service(&format!("shell:{}", wrap_shell_v1_with_rc(cmd)), timeout)
                .await?;
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            let (stdout, rc) = parse_shell_v1_rc(&raw);
            let Some(rc) = rc else {
                return Err(ProtocolError::coded(
                    "ADB_STREAM_TRUNCATED",
                    "Direct ADB shell: ended without exit marker.",
                ));
            };
            Ok(ShellV2Output {
                stdout,
                stderr: Vec::new(),
                exit_code: rc,
                exit_received: true,
                truncated: false,
            })
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB shell timed out."))?
    }

    /// Execute `exec:<cmd>` raw stream.
    pub async fn exec(&self, cmd: &str, timeout: Duration) -> ProtocolResult<Vec<u8>> {
        let fut = async {
            let mut stream = self.open_service(&format!("exec:{cmd}"), timeout).await?;
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            Ok::<Vec<u8>, ProtocolError>(raw)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB exec timed out."))?
    }

    /// Open `sync:` and query `STAT`.
    pub async fn sync_stat(
        &self,
        remote_path: &str,
        timeout: Duration,
    ) -> ProtocolResult<SyncStat> {
        let fut = async {
            let mut s = self.open_service("sync:", timeout).await?;
            let st = sync_stat(&mut s, remote_path).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<SyncStat, ProtocolError>(st)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB sync STAT timed out."))?
    }

    /// Open `sync:` and upload `data` via `SEND`.
    pub async fn sync_send(
        &self,
        remote_path: &str,
        mode: u32,
        data: &[u8],
        timeout: Duration,
    ) -> ProtocolResult<()> {
        let mtime = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let fut = async {
            let mut s = self.open_service("sync:", timeout).await?;
            sync_send(&mut s, remote_path, mode, data, mtime).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<(), ProtocolError>(())
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB sync SEND timed out."))?
    }

    /// Open `sync:` and download `remote_path` via `RECV`.
    pub async fn sync_recv(
        &self,
        remote_path: &str,
        max_bytes: u64,
        timeout: Duration,
    ) -> ProtocolResult<Vec<u8>> {
        let fut = async {
            let mut s = self.open_service("sync:", timeout).await?;
            let mut sink = Vec::new();
            sync_recv(&mut s, remote_path, &mut sink, max_bytes).await?;
            let _ = sync_quit(&mut s).await;
            Ok::<Vec<u8>, ProtocolError>(sink)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ProtocolError::coded("ADB_TIMEOUT", "Direct ADB sync RECV timed out."))?
    }

    /// Shut down background multiplexer tasks cleanly.
    pub async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        drain_slots_on_close(&self.slots);
        if let Some(h) = self.reader_task.lock().await.take() {
            h.abort();
        }
        if let Some(h) = self.writer_task.lock().await.take() {
            h.abort();
        }
    }
}

impl Drop for DirectAdbConnection {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        drain_slots_on_close(&self.slots);
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
        if let Ok(mut guard) = self.writer_task.try_lock() {
            if let Some(h) = guard.take() {
                h.abort();
            }
        }
    }
}

/// Multiplexed virtual ADB service stream returned by [`DirectAdbConnection::open_service`].
pub struct DirectAdbStream {
    local_id: u32,
    remote_id: u32,
    max_data: usize,
    tx: mpsc::UnboundedSender<AdbMessage>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    pending_pos: usize,
    slots: Arc<StdMutex<HashMap<u32, StreamSlot>>>,
    write_ready: Arc<AtomicBool>,
    write_notify: Arc<Notify>,
    remote_closed: Arc<AtomicBool>,
    conn_closed: Arc<AtomicBool>,
    write_waiter: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    closed: bool,
}

impl DirectAdbStream {
    pub fn local_id(&self) -> u32 {
        self.local_id
    }

    pub fn remote_id(&self) -> u32 {
        self.remote_id
    }

    fn send_close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.local_id);
            let _ = self
                .tx
                .send(AdbMessage::new(A_CLSE, self.local_id, self.remote_id, []));
        }
    }
}

impl Drop for DirectAdbStream {
    fn drop(&mut self) {
        self.send_close();
    }
}

impl AsyncRead for DirectAdbStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pending_pos < self.pending.len() {
                let avail = &self.pending[self.pending_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.pending_pos += n;
                if self.pending_pos >= self.pending.len() {
                    self.pending.clear();
                    self.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.pending = chunk;
                        self.pending_pos = 0;
                    }
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for DirectAdbStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed
            || self.remote_closed.load(Ordering::Acquire)
            || self.conn_closed.load(Ordering::Acquire)
            || self.tx.is_closed()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Direct ADB stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while !self.write_ready.load(Ordering::Acquire) {
            if self.remote_closed.load(Ordering::Acquire)
                || self.conn_closed.load(Ordering::Acquire)
                || self.tx.is_closed()
            {
                self.write_waiter = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Direct ADB stream or connection closed",
                )));
            }
            if self.write_waiter.is_none() {
                let notify = Arc::clone(&self.write_notify);
                self.write_waiter = Some(Box::pin(async move {
                    notify.notified().await;
                }));
            }
            let fut = self
                .write_waiter
                .as_mut()
                .expect("write_waiter initialized");
            match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    if self.remote_closed.load(Ordering::Acquire)
                        || self.conn_closed.load(Ordering::Acquire)
                        || self.tx.is_closed()
                    {
                        self.write_waiter = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "Direct ADB stream or connection closed",
                        )));
                    }
                    if !self.write_ready.load(Ordering::Acquire) {
                        return Poll::Pending;
                    }
                    self.write_waiter = None;
                }
                Poll::Ready(()) => {
                    self.write_waiter = None;
                }
            }
        }
        let max = self.max_data.max(4096);
        let chunk_len = buf.len().min(max);
        let msg = AdbMessage::new(A_WRTE, self.local_id, self.remote_id, &buf[..chunk_len]);
        self.write_ready.store(false, Ordering::Release);
        if self.tx.send(msg).is_err() {
            self.write_ready.store(true, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Direct ADB connection closed",
            )));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send_close();
        Poll::Ready(Ok(()))
    }
}

fn parse_cnxn_features(banner: &str) -> Vec<String> {
    for part in banner.split(';') {
        if let Some(rest) = part.trim().strip_prefix("features=") {
            return rest
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

// ---------------------------------------------------------------------------
// Offline loopback tests (zero real device / zero ~/.android touches)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adb::encode_shell_v2_packet;
    use rustls::DistinguishedName as RustlsDn;
    use rustls::ServerConfig;
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn adb_24_byte_framing_and_checksum_roundtrip() {
        let msg = AdbMessage::new(A_OPEN, 7, 0, b"shell,v2,raw:echo hi\0".to_vec());
        let wire = msg.encode();
        assert_eq!(wire.len(), 24 + msg.payload.len());
        let hdr_bytes: [u8; 24] = wire[..24].try_into().unwrap();
        let hdr = AdbPacketHeader::decode(&hdr_bytes).unwrap();
        assert_eq!(hdr.command, A_OPEN);
        assert_eq!(hdr.arg0, 7);
        assert_eq!(hdr.arg1, 0);
        assert_eq!(hdr.magic, A_OPEN ^ 0xFFFF_FFFF);
        assert_eq!(hdr.data_check, payload_checksum(&msg.payload));

        let mut bad = hdr_bytes;
        bad[20] ^= 0x01;
        assert_eq!(
            AdbPacketHeader::decode(&bad).unwrap_err().code(),
            "ADB_PROTOCOL_ERROR"
        );
    }

    #[test]
    fn rsa_key_management_android_struct_and_auth_signing() {
        let dir = tempfile::tempdir().unwrap();
        let priv_path = dir.path().join("adbkey");
        let pub_path = dir.path().join("adbkey.pub");

        let kp1 = AdbKeyPair::load_or_create(&priv_path, Some(&pub_path), "test@host").unwrap();
        assert!(priv_path.is_file());
        assert!(pub_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let kp2 = AdbKeyPair::load_or_create(&priv_path, Some(&pub_path), "test@host").unwrap();
        let raw_pub = kp1.android_pubkey_bytes().unwrap();
        assert_eq!(raw_pub.len(), 524);
        assert_eq!(raw_pub, kp2.android_pubkey_bytes().unwrap());

        let decoded = decode_android_rsa_public_key(&raw_pub).unwrap();
        assert_eq!(decoded.num_words, 64);
        assert_eq!(decoded.exponent, 65537);
        let n0 = u32::from_be_bytes(decoded.modulus_be[252..256].try_into().unwrap());
        assert_eq!(decoded.n0inv.wrapping_mul(n0).wrapping_add(1), 0);

        let token = [0x42u8; 20];
        let sig = kp1.sign_auth_token(&token).unwrap();
        assert!(kp2.verify_auth_token(&token, &sig));
        let mut tampered = token;
        tampered[0] ^= 0xFF;
        assert!(!kp2.verify_auth_token(&tampered, &sig));
    }

    #[test]
    fn pairing_packet_header_peer_info_and_spake2_aes_gcm_roundtrip() {
        let hdr = PairingPacketHeader::new(PAIRING_TYPE_PEER_INFO, 8208).encode();
        let decoded_hdr = PairingPacketHeader::decode(&hdr).unwrap();
        assert_eq!(decoded_hdr.version, 1);
        assert_eq!(decoded_hdr.packet_type, PAIRING_TYPE_PEER_INFO);
        assert_eq!(decoded_hdr.payload_len, 8208);

        let kp = AdbKeyPair::generate().unwrap();
        let peer = PeerInfo::from_adb_key(&kp, "unit@test").unwrap();
        let raw_peer = peer.encode();
        assert_eq!(raw_peer.len(), PEER_INFO_SIZE);
        let decoded_peer = PeerInfo::decode(&raw_peer).unwrap();
        assert_eq!(decoded_peer.info_type, PEER_INFO_TYPE_ADB_RSA_PUB_KEY);
        assert_eq!(decoded_peer.data, peer.data);

        let pw = b"482910extra_tls_exported_material_0123456789";
        let (alice, alice_msg) = BoringSslSpake2::start(
            Spake2Role::Alice,
            b"adb pair client",
            b"adb pair server",
            pw,
        )
        .unwrap();
        let (bob, bob_msg) =
            BoringSslSpake2::start(Spake2Role::Bob, b"adb pair server", b"adb pair client", pw)
                .unwrap();
        let k_a = alice.finish(&bob_msg).unwrap();
        let k_b = bob.finish(&alice_msg).unwrap();
        assert_eq!(k_a, k_b);

        let mut c_a = PairingCipher::derive_from_spake2(&k_a).unwrap();
        let mut c_b = PairingCipher::derive_from_spake2(&k_b).unwrap();
        let ct = c_a.encrypt(&raw_peer).unwrap();
        let pt = c_b.decrypt(&ct).unwrap();
        assert_eq!(pt, raw_peer);
    }

    #[test]
    fn usb_adb_descriptor_matching_works_offline() {
        assert!(is_adb_usb_interface(0xFF, 0x42, 0x01));
        assert!(!is_adb_usb_interface(0x08, 0x06, 0x50));
        assert!(!is_adb_usb_interface(0xFF, 0x42, 0x02));
    }

    #[tokio::test]
    async fn loopback_direct_adb_auth_shell_v2_and_sync_e2e() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_kp = AdbKeyPair::generate().unwrap();
        let verify_kp = client_kp.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);

            // Challenge 1: send token -> expect RSA signature.
            let token = [0xABu8; 20];
            AdbMessage::new(A_AUTH, A_AUTH_TOKEN, 0, &token[..])
                .write_to(&mut sock)
                .await
                .unwrap();
            let sig_msg = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(sig_msg.command, A_AUTH);
            assert_eq!(sig_msg.arg0, A_AUTH_SIGNATURE);
            assert!(verify_kp.verify_auth_token(&token, &sig_msg.payload));

            // Accept device connection.
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::ro.product.name=mock;features=shell_v2,cmd,stat_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            // Service 1: shell,v2,raw:
            let open1 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open1.command, A_OPEN);
            let service1 = String::from_utf8_lossy(&open1.payload);
            assert!(service1.starts_with("shell,v2,raw:echo direct_ok"));
            let local_id1 = open1.arg0;
            AdbMessage::new(A_OKAY, 100, local_id1, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            // Read CLOSE_STDIN packet from client.
            let wrte1 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(wrte1.command, A_WRTE);
            AdbMessage::new(A_OKAY, 100, local_id1, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            let mut v2 = encode_shell_v2_packet(1, b"direct_ok\n");
            v2.extend_from_slice(&encode_shell_v2_packet(3, &[0]));
            AdbMessage::new(A_WRTE, 100, local_id1, v2)
                .write_to(&mut sock)
                .await
                .unwrap();
            let ack1 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(ack1.command, A_OKAY);
            AdbMessage::new(A_CLSE, 100, local_id1, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            let clse1 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(clse1.command, A_CLSE);

            // Service 2: exec:
            let open2 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open2.command, A_OPEN);
            assert!(String::from_utf8_lossy(&open2.payload).starts_with("exec:id"));
            let local_id2 = open2.arg0;
            AdbMessage::new(A_OKAY, 101, local_id2, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            AdbMessage::new(A_WRTE, 101, local_id2, b"uid=2000(shell)\n".to_vec())
                .write_to(&mut sock)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_CLSE, 101, local_id2, [])
                .write_to(&mut sock)
                .await
                .unwrap();
        });

        let conn = DirectAdbConnection::connect_tcp(addr, client_kp, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(conn.has_feature("shell_v2"));
        let out = conn
            .shell_v2("echo direct_ok", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout_text(), "direct_ok\n");

        let exec_out = conn.exec("id", Duration::from_secs(3)).await.unwrap();
        assert_eq!(exec_out, b"uid=2000(shell)\n");
        conn.close().await;
        srv.await.unwrap();
    }

    #[derive(Debug)]
    struct AcceptAnyClientCert;
    impl ClientCertVerifier for AcceptAnyClientCert {
        fn root_hint_subjects(&self) -> &[RustlsDn] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, rustls::Error> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    fn build_mock_server_tls_config() -> Arc<ServerConfig> {
        let srv_kp = AdbKeyPair::generate().unwrap();
        let (cert, key) = srv_kp.self_signed_x509("adbd-mock").unwrap();
        let provider = Arc::new(rustls_rustcrypto::provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
            .with_single_cert(vec![cert], key)
            .unwrap();
        Arc::new(cfg)
    }

    #[tokio::test]
    async fn loopback_direct_adb_stls_and_spake2_pairing_e2e() {
        let tls_srv_cfg = build_mock_server_tls_config();
        let acceptor = TlsAcceptor::from(Arc::clone(&tls_srv_cfg));

        // Part A: A_STLS TLS 1.3 upgrade + shell_v2
        let stls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stls_addr = stls_listener.local_addr().unwrap();
        let stls_srv = tokio::spawn(async move {
            let (mut sock, _) = stls_listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(A_STLS, A_STLS_VERSION, 0, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            let client_stls = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(client_stls.command, A_STLS);
            let mut tls = acceptor.accept(sock).await.unwrap();
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, b"device::features=shell_v2\0")
                .write_to(&mut tls)
                .await
                .unwrap();
            let open = AdbMessage::read_from(&mut tls, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            AdbMessage::new(A_OKAY, 5, open.arg0, [])
                .write_to(&mut tls)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut tls, A_MAXDATA as usize)
                .await
                .unwrap();
            let mut v2 = encode_shell_v2_packet(1, b"tls_ok\n");
            v2.extend_from_slice(&encode_shell_v2_packet(3, &[0]));
            AdbMessage::new(A_WRTE, 5, open.arg0, v2)
                .write_to(&mut tls)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut tls, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_CLSE, 5, open.arg0, [])
                .write_to(&mut tls)
                .await
                .unwrap();
        });

        let client_kp = AdbKeyPair::generate().unwrap();
        let conn =
            DirectAdbConnection::connect_tcp(stls_addr, client_kp.clone(), Duration::from_secs(5))
                .await
                .unwrap();
        let out = conn
            .shell_v2("echo tls_ok", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(out.stdout_text(), "tls_ok\n");
        conn.close().await;
        stls_srv.await.unwrap();

        // Part B: Android 11+ Wireless ADB Pairing over TLS 1.3 + adb-label\0 + SPAKE2 + AES-GCM
        let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pair_addr = pair_listener.local_addr().unwrap();
        let pair_acceptor = TlsAcceptor::from(tls_srv_cfg);
        let pair_srv = tokio::spawn(async move {
            let (sock, _) = pair_listener.accept().await.unwrap();
            let mut tls = pair_acceptor.accept(sock).await.unwrap();
            let mut exported = [0u8; 64];
            tls.get_ref()
                .1
                .export_keying_material(&mut exported, ADB_TLS_EXPORT_LABEL, None)
                .unwrap();
            let mut password = b"654321".to_vec();
            password.extend_from_slice(&exported);

            let (bob, bob_msg) = BoringSslSpake2::start(
                Spake2Role::Bob,
                b"adb pair server",
                b"adb pair client",
                &password,
            )
            .unwrap();
            let (t0, alice_msg) = PairingPacketHeader::read_packet(&mut tls).await.unwrap();
            assert_eq!(t0, PAIRING_TYPE_SPAKE2_MSG);
            PairingPacketHeader::write_packet(&mut tls, PAIRING_TYPE_SPAKE2_MSG, &bob_msg)
                .await
                .unwrap();

            let shared = bob.finish(&alice_msg).unwrap();
            let mut cipher = PairingCipher::derive_from_spake2(&shared).unwrap();
            let (t1, ct) = PairingPacketHeader::read_packet(&mut tls).await.unwrap();
            assert_eq!(t1, PAIRING_TYPE_PEER_INFO);
            let pt = cipher.decrypt(&ct).unwrap();
            let peer = PeerInfo::decode(&pt).unwrap();
            assert_eq!(peer.info_type, PEER_INFO_TYPE_ADB_RSA_PUB_KEY);

            let srv_peer = PeerInfo::new(PEER_INFO_TYPE_ADB_DEVICE_GUID, b"adb-mock-guid").unwrap();
            let reply_ct = cipher.encrypt(&srv_peer.encode()).unwrap();
            PairingPacketHeader::write_packet(&mut tls, PAIRING_TYPE_PEER_INFO, &reply_ct)
                .await
                .unwrap();
        });

        let pair_res = pair_direct(
            pair_addr,
            "654321",
            Some(&client_kp),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(pair_res.peer_info_type, PEER_INFO_TYPE_ADB_DEVICE_GUID);
        assert_eq!(pair_res.peer_guid.as_deref(), Some("adb-mock-guid"));
        pair_srv.await.unwrap();
    }

    #[test]
    fn usb_zlp_helper_detects_exact_non_zero_max_packet_multiples() {
        assert!(!needs_usb_zlp(0, 512));
        assert!(!needs_usb_zlp(512, 0));
        assert!(needs_usb_zlp(512, 512));
        assert!(needs_usb_zlp(1024, 512));
        assert!(needs_usb_zlp(1024, 1024));
        assert!(needs_usb_zlp(2048, 1024));
        assert!(!needs_usb_zlp(513, 512));
        assert!(!needs_usb_zlp(24, 512));
    }

    #[tokio::test]
    async fn direct_adb_stream_enforces_a_okay_write_backpressure() {
        let client_kp = AdbKeyPair::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (allow_second_okay_tx, allow_second_okay_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(
                A_CNXN,
                A_VERSION,
                A_MAXDATA,
                b"device::ro.product.name=mock;features=shell_v2\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .unwrap();

            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            let local_id = open.arg0;
            AdbMessage::new(A_OKAY, 77, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            // First A_WRTE arrives immediately.
            let wrte1 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(wrte1.command, A_WRTE);
            assert_eq!(wrte1.payload, b"first");

            // Hold A_OKAY until the test verifies the second write is backpressured.
            let _ = allow_second_okay_rx.await;
            AdbMessage::new(A_OKAY, 77, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();

            let wrte2 = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(wrte2.command, A_WRTE);
            assert_eq!(wrte2.payload, b"second");

            AdbMessage::new(A_OKAY, 77, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            AdbMessage::new(A_CLSE, 77, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();
        });

        let conn = DirectAdbConnection::connect_tcp(addr, client_kp, Duration::from_secs(3))
            .await
            .unwrap();
        let mut stream = conn
            .open_service("exec:cat", Duration::from_secs(3))
            .await
            .unwrap();

        stream.write_all(b"first").await.unwrap();

        let second_fut = stream.write_all(b"second");
        tokio::pin!(second_fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut second_fut)
                .await
                .is_err(),
            "second write must wait for A_OKAY before sending next A_WRTE"
        );

        let _ = allow_second_okay_tx.send(());
        second_fut.await.unwrap();
        drop(stream);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn adb_message_write_to_flushes_header_and_payload_separately_for_usb_zlp() {
        #[derive(Default)]
        struct FlushBoundaryWriter {
            current: Vec<u8>,
            transfers: Vec<Vec<u8>>,
        }
        impl AsyncWrite for FlushBoundaryWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.current.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !self.current.is_empty() {
                    let chunk = std::mem::take(&mut self.current);
                    self.transfers.push(chunk);
                }
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.poll_flush(cx)
            }
        }

        // 1. Empty payload -> single 24B header transfer, no ZLP.
        let mut w0 = FlushBoundaryWriter::default();
        AdbMessage::new(A_OKAY, 1, 2, [])
            .write_to(&mut w0)
            .await
            .unwrap();
        assert_eq!(w0.transfers.len(), 1);
        assert_eq!(w0.transfers[0].len(), ADB_HEADER_LEN);
        assert!(!needs_usb_zlp(w0.transfers[0].len(), 512));

        // 2. 512B payload -> 24B header (no ZLP) + 512B payload (needs ZLP at MPS=512).
        let mut w512 = FlushBoundaryWriter::default();
        AdbMessage::new(A_WRTE, 1, 2, vec![0xAB; 512])
            .write_to(&mut w512)
            .await
            .unwrap();
        assert_eq!(w512.transfers.len(), 2);
        assert_eq!(w512.transfers[0].len(), ADB_HEADER_LEN);
        assert_eq!(w512.transfers[1].len(), 512);
        assert!(!needs_usb_zlp(w512.transfers[0].len(), 512));
        assert!(needs_usb_zlp(w512.transfers[1].len(), 512));

        // 3. 488B payload (24 + 488 == 512!) -> 24B header + 488B payload, NEITHER needs ZLP.
        let mut w488 = FlushBoundaryWriter::default();
        AdbMessage::new(A_WRTE, 1, 2, vec![0xCD; 488])
            .write_to(&mut w488)
            .await
            .unwrap();
        assert_eq!(w488.transfers.len(), 2);
        assert_eq!(w488.transfers[0].len(), ADB_HEADER_LEN);
        assert_eq!(w488.transfers[1].len(), 488);
        assert!(!needs_usb_zlp(w488.transfers[0].len(), 512));
        assert!(!needs_usb_zlp(w488.transfers[1].len(), 512));
    }

    #[tokio::test]
    async fn direct_adb_stream_poll_write_unblocks_with_broken_pipe_on_a_clse_and_drop() {
        let client_kp = AdbKeyPair::generate().unwrap();

        // Case 1: Remote A_CLSE while backpressured (write_ready == false) must return BrokenPipe.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let cnxn = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, b"device::features=shell_v2\0")
                .write_to(&mut sock)
                .await
                .unwrap();
            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            let local_id = open.arg0;
            AdbMessage::new(A_OKAY, 99, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            let wrte = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(wrte.command, A_WRTE);
            // Send A_CLSE instead of A_OKAY while client is blocked on second write.
            tokio::time::sleep(Duration::from_millis(25)).await;
            AdbMessage::new(A_CLSE, 99, local_id, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let conn =
            DirectAdbConnection::connect_tcp(addr, client_kp.clone(), Duration::from_secs(3))
                .await
                .unwrap();
        let mut stream = conn
            .open_service("exec:cat", Duration::from_secs(3))
            .await
            .unwrap();
        stream.write_all(b"one").await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), stream.write_all(b"two"))
            .await
            .expect("poll_write must not hang on remote A_CLSE")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        drop(stream);
        conn.close().await;
        srv.await.unwrap();

        // Case 2: Underlying TCP drop while backpressured must return BrokenPipe and terminate writer_task.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, b"device::features=shell_v2\0")
                .write_to(&mut sock)
                .await
                .unwrap();
            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_OKAY, 100, open.arg0, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            // Drop socket abruptly without sending A_CLSE.
        });

        let conn2 = DirectAdbConnection::connect_tcp(addr2, client_kp, Duration::from_secs(3))
            .await
            .unwrap();
        let mut stream2 = conn2
            .open_service("exec:cat", Duration::from_secs(3))
            .await
            .unwrap();
        stream2.write_all(b"one").await.unwrap();
        let err2 = tokio::time::timeout(Duration::from_secs(2), stream2.write_all(b"two"))
            .await
            .expect("poll_write must not hang on connection drop")
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
        assert!(conn2.is_closed());
        drop(stream2);
        srv2.await.unwrap();
    }

    #[tokio::test]
    async fn direct_adb_open_service_timeout_sends_a_clse_on_late_a_okay() {
        let client_kp = AdbKeyPair::generate().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            AdbMessage::new(A_CNXN, A_VERSION, A_MAXDATA, b"device::features=shell_v2\0")
                .write_to(&mut sock)
                .await
                .unwrap();
            let open = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(open.command, A_OPEN);
            // Delay A_OKAY past client's open_service timeout.
            tokio::time::sleep(Duration::from_millis(120)).await;
            AdbMessage::new(A_OKAY, 555, open.arg0, [])
                .write_to(&mut sock)
                .await
                .unwrap();
            // Client must reply with A_CLSE targeting remote_id 555 so adbd frees it.
            let clse = AdbMessage::read_from(&mut sock, A_MAXDATA as usize)
                .await
                .unwrap();
            assert_eq!(clse.command, A_CLSE);
            assert_eq!(clse.arg1, 555);
        });

        let conn = DirectAdbConnection::connect_tcp(addr, client_kp, Duration::from_secs(3))
            .await
            .unwrap();
        let err = match conn
            .open_service("exec:slow", Duration::from_millis(40))
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("expected open_service timeout"),
        };
        assert_eq!(err.code(), "ADB_TIMEOUT");
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server should receive A_CLSE for orphaned stream")
            .unwrap();
        conn.close().await;
    }
}
