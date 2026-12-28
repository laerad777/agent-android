//! Gateway-enforced `Args-Digest` single-use human approval broker and
//! WebAuthn ES256 Passkey verification scaffold.
//!
//! Design properties:
//! - Every [`ApprovalCard`] is cryptographically bound to
//!   `(session_id, device_id, lease_id, tool, args_sha256)`.
//! - Default TTL is 60 seconds; expired pending cards fail closed to [`ApprovalDecisionKind::Deny`].
//! - [`ApprovalBroker::decide_as_operator`] enforces [`crate::anti_self_approval`] before
//!   recording a human decision; [`ApprovalBroker::decide`] is an isolated operator/gateway
//!   entry point and must NEVER be exposed to agent tool handlers.
//! - Decisions and `approval_token`s are single-use (`consume_decision` / `consume_token` /
//!   `enforce_approval` reject replays).
//! - Optional WebAuthn ES256 Passkey ceremony (`PasskeyChallenge` / `PasskeyAssertion`) validates
//!   `rpIdHash`, UP/UV flags, monotonic `sign_count`, `clientDataJSON`, single-use challenge
//!   consumption, and delegates signature verification to [`Es256SignatureVerifier`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::anti_self_approval::{
    verify_current_process_not_agent_descendant, verify_current_process_not_agent_descendant_in_dir,
};
use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::write_private_bytes;

/// Default TTL for human approval cards (60 seconds, auto fail-closed `Deny`).
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 60;

/// Default TTL for WebAuthn passkey challenges (60 seconds).
pub const DEFAULT_PASSKEY_CHALLENGE_TTL_SECS: u64 = 60;

/// Filename inside `<runtime_dir>` persisting cross-process approval cards (`0600`).
pub const APPROVALS_FILENAME: &str = "approvals.json";

/// Filename beside it of the key under which typed text is digested (`0600`).
pub const DIGEST_KEY_FILENAME: &str = "approval_digest.key";

/// WebAuthn authenticatorData User Present (UP) flag bit.
const WEBAUTHN_FLAG_UP: u8 = 0x01;
/// WebAuthn authenticatorData User Verified (UV) flag bit.
const WEBAUTHN_FLAG_UV: u8 = 0x04;

const SCREEN_STABLE_MS: u64 = 1500;
const SCREEN_HISTORY_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Serialize, Deserialize)]
struct ScreenInstability {
    first_receipt: String,
    quiet_required: bool,
    latest_digest: String,
    changed_at: u64,
    observed_at: u64,
}

impl ScreenInstability {
    fn observe(&mut self, digest: &str, now: u64) {
        if digest != self.latest_digest || now < self.changed_at {
            self.latest_digest = digest.to_string();
            self.changed_at = now;
        }
        self.observed_at = now;
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Recursively canonicalize a JSON [`Value`] by sorting all object keys lexicographically.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Produce deterministic compact canonical JSON bytes (lexicographically sorted keys).
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let canonical = canonicalize_json(value);
    serde_json::to_vec(&canonical).unwrap_or_default()
}

/// Lowercase hex encoding helper without extra crate dependencies.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Operator decision on a pending [`ApprovalCard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    AllowOnce,
    AllowTask,
    AllowAlways,
    Deny,
    TakeOver,
}

impl ApprovalDecisionKind {
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowTask | Self::AllowAlways)
    }
}

/// Cryptographic binding tuple tying an approval card to the exact execution context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub session_id: String,
    pub device_id: String,
    pub lease_id: String,
    pub tool: String,
    /// HMAC-SHA256 of the canonical arguments under [`ApprovalBroker::keyed_digest`]. The
    /// arguments hold typed text, which a plain hash would give away to anyone who can guess it.
    /// The name is that of the persisted field.
    pub args_sha256: String,
}

impl ApprovalBinding {
    /// Compute the SHA-256 hex digest over the full binding tuple.
    pub fn compute_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agent-android.approval.v1\0");
        for field in [
            self.session_id.as_str(),
            self.device_id.as_str(),
            self.lease_id.as_str(),
            self.tool.as_str(),
            self.args_sha256.as_str(),
        ] {
            let len = (field.len() as u64).to_be_bytes();
            hasher.update(len);
            hasher.update(field.as_bytes());
        }
        hex_encode(&hasher.finalize())
    }
}

/// Lifecycle state of an [`ApprovalCard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCardStatus {
    Pending,
    Decided,
    Consumed,
    Expired,
}

/// Human approval card presented out-of-band by the gateway/operator UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub card_id: String,
    pub binding: ApprovalBinding,
    pub binding_digest: String,
    pub summary: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub status: ApprovalCardStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ApprovalDecisionKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    pub requires_passkey: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_challenge_id: Option<String>,
    /// [`ApprovalBroker::screen_digest`] of the screen the gate judged when it asked. Empty when the card was made
    /// without a screen. Copied into the receipt, which the MAC then covers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub screen_digest: String,
}

impl ApprovalCard {
    pub const fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// Result returned when consuming an [`ApprovalCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalOutcome {
    pub card_id: String,
    pub decision: ApprovalDecisionKind,
    pub binding_digest: String,
    pub consumed: bool,
    pub auto_denied_expired: bool,
}

/// Registered WebAuthn ES256 (P-256 / COSE alg `-7`) passkey credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub rp_id: String,
    pub public_key_x: [u8; 32],
    pub public_key_y: [u8; 32],
    pub sign_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl PasskeyCredential {
    /// Construct from an uncompressed SEC1 P-256 public key (`0x04 || X[32] || Y[32]`).
    pub fn from_uncompressed_sec1(
        credential_id: impl Into<String>,
        rp_id: impl Into<String>,
        sec1_bytes: &[u8],
        label: Option<String>,
    ) -> CoreResult<Self> {
        let key = P256PublicKey::from_sec1_uncompressed(sec1_bytes)?;
        Ok(Self::from_public_key(credential_id, rp_id, &key, label))
    }

    /// Construct from a WebAuthn COSE_Key EC2 / ES256 / P-256 public key (attestedCredentialData).
    pub fn from_cose_key(
        credential_id: impl Into<String>,
        rp_id: impl Into<String>,
        cose_key: &[u8],
        label: Option<String>,
    ) -> CoreResult<Self> {
        let key = P256PublicKey::from_cose_ec2(cose_key)?;
        Ok(Self::from_public_key(credential_id, rp_id, &key, label))
    }

    /// Construct from an already validated [`P256PublicKey`].
    pub fn from_public_key(
        credential_id: impl Into<String>,
        rp_id: impl Into<String>,
        key: &P256PublicKey,
        label: Option<String>,
    ) -> Self {
        let (x, y) = (*key.x(), *key.y());
        Self {
            credential_id: credential_id.into(),
            rp_id: rp_id.into(),
            public_key_x: x,
            public_key_y: y,
            sign_count: 0,
            label,
        }
    }

    /// Re-validate and return the stored public key (fails closed for tampered/corrupt keys).
    pub fn public_key(&self) -> CoreResult<P256PublicKey> {
        P256PublicKey::from_affine_coordinates(&self.public_key_x, &self.public_key_y)
    }
}

/// Single-use WebAuthn authentication challenge issued for passkey-gated approvals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyChallenge {
    pub challenge_id: String,
    pub challenge_b64url: String,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed: bool,
}

/// WebAuthn ES256 assertion submitted by the operator authenticator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub challenge_id: String,
    pub credential_id: String,
    /// Base64url-encoded WebAuthn `authenticatorData` (`rpIdHash[32] || flags[1] || signCount[4] || ...`).
    pub authenticator_data_b64url: String,
    /// Base64url-encoded UTF-8 `clientDataJSON`.
    pub client_data_json_b64url: String,
    /// Base64url-encoded ES256 signature (ASN.1 DER or raw 64-byte `r || s`).
    pub signature_b64url: String,
}

/// Receipt returned on successful passkey assertion verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyVerificationReceipt {
    pub challenge_id: String,
    pub credential_id: String,
    pub rp_id: String,
    pub user_present: bool,
    pub user_verified: bool,
    pub sign_count: u32,
    pub signed_payload_sha256: String,
}

/// Pluggable cryptographic ES256 (ECDSA P-256 + SHA-256) signature verifier boundary.
///
/// The broker performs full WebAuthn ceremony checks (`rpIdHash`, UP/UV flags, monotonic
/// `sign_count`, `clientDataJSON`, single-use challenge consumption) and calls this trait
/// to verify the ECDSA-P256-SHA256 signature over `authenticatorData || SHA256(clientDataJSON)`.
pub trait Es256SignatureVerifier: Send + Sync + std::fmt::Debug {
    fn verify_es256(
        &self,
        pubkey_x: &[u8; 32],
        pubkey_y: &[u8; 32],
        signed_payload: &[u8],
        signature: &[u8],
    ) -> CoreResult<()>;
}

/// Fail-closed default WebAuthn ES256 verifier.
///
/// Refuses every passkey assertion until the host application injects a real
/// cryptographic ES256 verifier via [`ApprovalBroker::with_passkey_verifier`].
/// Production code MUST NEVER accept unverified signature blobs.
#[derive(Debug, Default)]
pub struct FailClosedEs256Verifier;

impl Es256SignatureVerifier for FailClosedEs256Verifier {
    fn verify_es256(
        &self,
        _pubkey_x: &[u8; 32],
        _pubkey_y: &[u8; 32],
        _signed_payload: &[u8],
        _signature: &[u8],
    ) -> CoreResult<()> {
        Err(CoreError::policy(
            "PASSKEY_VERIFIER_UNCONFIGURED",
            "Cryptographic ES256 verifier not configured; refusing unverified passkey assertion",
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust NIST P-256 (secp256r1) ECDSA-SHA256 verification (FIPS 186-5 §6.4.2 / SEC1 §4.1.4)
// ---------------------------------------------------------------------------------------------
//
// Implemented directly on 4x64-bit little-endian limbs with Montgomery (CIOS) multiplication
// under `#![forbid(unsafe_code)]`, without any external elliptic-curve crate. Field/scalar
// add, sub and the final Montgomery reduction use branch-free mask selection. Signature
// *verification* only ever handles public data (public key, message digest, signature), so the
// double-scalar multiplication (Shamir's trick) is intentionally variable-time; no secret key
// material is ever processed by production code in this module.

/// 256-bit unsigned integer as four little-endian 64-bit limbs.
type U256 = [u64; 4];

const P256_P_HEX: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_B_HEX: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const P256_GX_HEX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const P256_GY_HEX: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

const COSE_KTY_EC2: u64 = 2;
const COSE_ALG_ES256: i64 = -7;
const COSE_CRV_P256: u64 = 1;

fn u256_from_be(bytes: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let hi = 32 - 8 * i;
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[hi - 8..hi]);
        *limb = u64::from_be_bytes(word);
    }
    out
}

fn u256_to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in a.iter().enumerate() {
        let hi = 32 - 8 * i;
        out[hi - 8..hi].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn u256_from_hex(hex: &str) -> U256 {
    let raw = hex.as_bytes();
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        let nib = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => 0,
            }
        };
        *byte = (nib(raw[2 * i]) << 4) | nib(raw[2 * i + 1]);
    }
    u256_from_be(&bytes)
}

fn u256_is_zero(a: &U256) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

/// `a < b` for 256-bit integers.
fn u256_lt(a: &U256, b: &U256) -> bool {
    sub_raw(a, b).1 != 0
}

fn add_raw(a: &U256, b: &U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let v = u128::from(a[i]) + u128::from(b[i]) + u128::from(carry);
        out[i] = v as u64;
        carry = (v >> 64) as u64;
    }
    (out, carry)
}

fn sub_raw(a: &U256, b: &U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    (out, borrow)
}

/// Branch-free select: returns `a` when `choose_a` is true, otherwise `b`.
fn u256_select(choose_a: bool, a: &U256, b: &U256) -> U256 {
    let mask = 0u64.wrapping_sub(u64::from(choose_a));
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
    out
}

fn u256_bit(a: &U256, bit: usize) -> bool {
    (a[bit / 64] >> (bit % 64)) & 1 == 1
}

/// Montgomery arithmetic modulo an odd 256-bit modulus `m` with `2^255 < m < 2^256`.
#[derive(Debug, Clone, Copy)]
struct MontField {
    m: U256,
    /// `-m^{-1} mod 2^64`.
    m_inv: u64,
    /// `R mod m` (Montgomery form of 1), `R = 2^256`.
    one: U256,
    /// `R^2 mod m`.
    r2: U256,
}

impl MontField {
    fn new(m: U256) -> Self {
        // Newton-Hensel lifting: each iteration doubles the number of correct low bits.
        let mut inv: u64 = 1;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let mut field = Self {
            m,
            m_inv: inv.wrapping_neg(),
            one: [0; 4],
            r2: [0; 4],
        };
        // Derive R mod m and R^2 mod m by 256 / 512 modular doublings of 1 (no magic constants).
        let mut x: U256 = [1, 0, 0, 0];
        for _ in 0..256 {
            x = field.add(&x, &x);
        }
        field.one = x;
        for _ in 0..256 {
            x = field.add(&x, &x);
        }
        field.r2 = x;
        field
    }

    /// Reduce any 256-bit integer below `m` (valid because `2^256 < 2m`).
    fn reduce_once(&self, a: &U256) -> U256 {
        let (d, borrow) = sub_raw(a, &self.m);
        u256_select(borrow == 0, &d, a)
    }

    fn add(&self, a: &U256, b: &U256) -> U256 {
        let (s, carry) = add_raw(a, b);
        let (d, borrow) = sub_raw(&s, &self.m);
        u256_select(carry != 0 || borrow == 0, &d, &s)
    }

    fn sub(&self, a: &U256, b: &U256) -> U256 {
        let (d, borrow) = sub_raw(a, b);
        let mask = 0u64.wrapping_sub(borrow);
        let masked_m = [
            self.m[0] & mask,
            self.m[1] & mask,
            self.m[2] & mask,
            self.m[3] & mask,
        ];
        add_raw(&d, &masked_m).0
    }

    /// Montgomery product `a * b * R^{-1} mod m` (Coarsely Integrated Operand Scanning).
    fn mul(&self, a: &U256, b: &U256) -> U256 {
        let mut t = [0u64; 6];
        for &bi in b.iter() {
            let mut carry = 0u64;
            for j in 0..4 {
                let v = u128::from(t[j]) + u128::from(a[j]) * u128::from(bi) + u128::from(carry);
                t[j] = v as u64;
                carry = (v >> 64) as u64;
            }
            let v = u128::from(t[4]) + u128::from(carry);
            t[4] = v as u64;
            t[5] = (v >> 64) as u64;

            let q = t[0].wrapping_mul(self.m_inv);
            let v = u128::from(t[0]) + u128::from(q) * u128::from(self.m[0]);
            let mut carry = (v >> 64) as u64;
            for j in 1..4 {
                let v =
                    u128::from(t[j]) + u128::from(q) * u128::from(self.m[j]) + u128::from(carry);
                t[j - 1] = v as u64;
                carry = (v >> 64) as u64;
            }
            let v = u128::from(t[4]) + u128::from(carry);
            t[3] = v as u64;
            t[4] = t[5] + ((v >> 64) as u64);
            t[5] = 0;
        }
        let r = [t[0], t[1], t[2], t[3]];
        let (d, borrow) = sub_raw(&r, &self.m);
        u256_select(t[4] != 0 || borrow == 0, &d, &r)
    }

    fn sqr(&self, a: &U256) -> U256 {
        self.mul(a, a)
    }

    #[allow(clippy::wrong_self_convention)]
    fn to_mont(&self, a: &U256) -> U256 {
        self.mul(&self.reduce_once(a), &self.r2)
    }

    #[allow(clippy::wrong_self_convention)]
    fn from_mont(&self, a: &U256) -> U256 {
        self.mul(a, &[1, 0, 0, 0])
    }

    /// Montgomery-form exponentiation `a^e` (square-and-multiply, public exponents only).
    fn pow(&self, a: &U256, e: &U256) -> U256 {
        let mut acc = self.one;
        for bit in (0..256).rev() {
            acc = self.sqr(&acc);
            if u256_bit(e, bit) {
                acc = self.mul(&acc, a);
            }
        }
        acc
    }

    /// Montgomery-form inverse via Fermat's little theorem (`m` prime).
    fn inv(&self, a: &U256) -> U256 {
        let (m_minus_2, _) = sub_raw(&self.m, &[2, 0, 0, 0]);
        self.pow(a, &m_minus_2)
    }
}

/// Jacobian projective point with Montgomery-form coordinates; `z == 0` encodes infinity.
#[derive(Debug, Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

struct P256Curve {
    fp: MontField,
    fq: MontField,
    n: U256,
    half_n: U256,
    b_mont: U256,
    g: JacobianPoint,
    infinity: JacobianPoint,
}

fn p256_curve() -> &'static P256Curve {
    static CURVE: std::sync::OnceLock<P256Curve> = std::sync::OnceLock::new();
    CURVE.get_or_init(|| {
        let p = u256_from_hex(P256_P_HEX);
        let n = u256_from_hex(P256_N_HEX);
        let fp = MontField::new(p);
        let fq = MontField::new(n);
        let mut half_n = [0u64; 4];
        for i in 0..4 {
            let hi = if i < 3 { n[i + 1] << 63 } else { 0 };
            half_n[i] = (n[i] >> 1) | hi;
        }
        let g = JacobianPoint {
            x: fp.to_mont(&u256_from_hex(P256_GX_HEX)),
            y: fp.to_mont(&u256_from_hex(P256_GY_HEX)),
            z: fp.one,
        };
        P256Curve {
            b_mont: fp.to_mont(&u256_from_hex(P256_B_HEX)),
            infinity: JacobianPoint {
                x: fp.one,
                y: fp.one,
                z: [0; 4],
            },
            fp,
            fq,
            n,
            half_n,
            g,
        }
    })
}

impl P256Curve {
    fn is_infinity(p: &JacobianPoint) -> bool {
        u256_is_zero(&p.z)
    }

    /// Point doubling for `a = -3` (`dbl-2001-b`).
    fn double(&self, p: &JacobianPoint) -> JacobianPoint {
        if Self::is_infinity(p) || u256_is_zero(&p.y) {
            return self.infinity;
        }
        let f = &self.fp;
        let delta = f.sqr(&p.z);
        let gamma = f.sqr(&p.y);
        let beta = f.mul(&p.x, &gamma);
        let t = f.mul(&f.sub(&p.x, &delta), &f.add(&p.x, &delta));
        let alpha = f.add(&f.add(&t, &t), &t);
        let beta2 = f.add(&beta, &beta);
        let beta4 = f.add(&beta2, &beta2);
        let beta8 = f.add(&beta4, &beta4);
        let x3 = f.sub(&f.sqr(&alpha), &beta8);
        let yz = f.add(&p.y, &p.z);
        let z3 = f.sub(&f.sub(&f.sqr(&yz), &gamma), &delta);
        let gamma_sq = f.sqr(&gamma);
        let g2 = f.add(&gamma_sq, &gamma_sq);
        let g4 = f.add(&g2, &g2);
        let g8 = f.add(&g4, &g4);
        let y3 = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x3)), &g8);
        JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// General Jacobian point addition (`add-1998-cmo-2`) with doubling/inverse fallbacks.
    fn add(&self, p: &JacobianPoint, q: &JacobianPoint) -> JacobianPoint {
        if Self::is_infinity(p) {
            return *q;
        }
        if Self::is_infinity(q) {
            return *p;
        }
        let f = &self.fp;
        let z1z1 = f.sqr(&p.z);
        let z2z2 = f.sqr(&q.z);
        let u1 = f.mul(&p.x, &z2z2);
        let u2 = f.mul(&q.x, &z1z1);
        let s1 = f.mul(&p.y, &f.mul(&q.z, &z2z2));
        let s2 = f.mul(&q.y, &f.mul(&p.z, &z1z1));
        let h = f.sub(&u2, &u1);
        let r = f.sub(&s2, &s1);
        if u256_is_zero(&h) {
            return if u256_is_zero(&r) {
                self.double(p)
            } else {
                self.infinity
            };
        }
        let hh = f.sqr(&h);
        let hhh = f.mul(&h, &hh);
        let v = f.mul(&u1, &hh);
        let x3 = f.sub(&f.sub(&f.sqr(&r), &hhh), &f.add(&v, &v));
        let y3 = f.sub(&f.mul(&r, &f.sub(&v, &x3)), &f.mul(&s1, &hhh));
        let z3 = f.mul(&f.mul(&p.z, &q.z), &h);
        JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `u1 * P + u2 * Q` via Shamir's simultaneous double-and-add (public scalars only).
    fn mul_add(&self, u1: &U256, p: &JacobianPoint, u2: &U256, q: &JacobianPoint) -> JacobianPoint {
        let pq = self.add(p, q);
        let mut acc = self.infinity;
        for bit in (0..256).rev() {
            acc = self.double(&acc);
            match (u256_bit(u1, bit), u256_bit(u2, bit)) {
                (true, false) => acc = self.add(&acc, p),
                (false, true) => acc = self.add(&acc, q),
                (true, true) => acc = self.add(&acc, &pq),
                (false, false) => {}
            }
        }
        acc
    }

    /// Convert to normal-form affine `(x, y)`; `None` for the point at infinity.
    fn to_affine(&self, p: &JacobianPoint) -> Option<(U256, U256)> {
        if Self::is_infinity(p) {
            return None;
        }
        let f = &self.fp;
        let zinv = f.inv(&p.z);
        let zinv2 = f.sqr(&zinv);
        let zinv3 = f.mul(&zinv2, &zinv);
        Some((
            f.from_mont(&f.mul(&p.x, &zinv2)),
            f.from_mont(&f.mul(&p.y, &zinv3)),
        ))
    }

    /// Check `y^2 == x^3 - 3x + b (mod p)` for normal-form coordinates already `< p`.
    fn is_on_curve(&self, x: &U256, y: &U256) -> bool {
        let f = &self.fp;
        let xm = f.to_mont(x);
        let ym = f.to_mont(y);
        let x3 = f.mul(&f.sqr(&xm), &xm);
        let three_x = f.add(&f.add(&xm, &xm), &xm);
        let rhs = f.add(&f.sub(&x3, &three_x), &self.b_mont);
        let lhs = f.sqr(&ym);
        lhs == rhs
    }
}

fn es256_err(code: &str, message: impl Into<String>) -> CoreError {
    CoreError::policy(code, message)
}

fn policy_with_hint_and_details(
    code: impl Into<String>,
    message: impl Into<String>,
    hint: Option<String>,
    details: Value,
) -> CoreError {
    CoreError::Coded {
        code: code.into(),
        message: message.into(),
        outcome: crate::error::Outcome::NotSent,
        hint,
        details: Some(details),
        is_policy: true,
    }
}

/// Validated NIST P-256 public key (affine point on the curve, never the identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P256PublicKey {
    x: [u8; 32],
    y: [u8; 32],
}

impl P256PublicKey {
    /// Validate big-endian affine coordinates (`x, y < p` and on-curve; P-256 has cofactor 1).
    pub fn from_affine_coordinates(x: &[u8; 32], y: &[u8; 32]) -> CoreResult<Self> {
        let curve = p256_curve();
        let xi = u256_from_be(x);
        let yi = u256_from_be(y);
        if !u256_lt(&xi, &curve.fp.m) || !u256_lt(&yi, &curve.fp.m) {
            return Err(es256_err(
                "INVALID_PASSKEY_PUBLIC_KEY",
                "P-256 public key coordinate is not a canonical field element (>= p).",
            ));
        }
        if !curve.is_on_curve(&xi, &yi) {
            return Err(es256_err(
                "INVALID_PASSKEY_PUBLIC_KEY",
                "P-256 public key point is not on the secp256r1 curve.",
            ));
        }
        Ok(Self { x: *x, y: *y })
    }

    /// Decode an uncompressed SEC1 point (`0x04 || X[32] || Y[32]`).
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(es256_err(
                "INVALID_PASSKEY_PUBLIC_KEY",
                "Expected 65-byte uncompressed SEC1 P-256 public key (0x04 || X || Y).",
            ));
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&bytes[1..33]);
        y.copy_from_slice(&bytes[33..65]);
        Self::from_affine_coordinates(&x, &y)
    }

    /// Decode a COSE_Key `EC2` ES256 public key (`{1: 2, 3: -7, -1: 1, -2: x, -3: y}`, RFC 9053).
    pub fn from_cose_ec2(cose_key: &[u8]) -> CoreResult<Self> {
        let (x, y) = decode_cose_ec2_es256(cose_key)?;
        Self::from_affine_coordinates(&x, &y)
    }

    pub fn x(&self) -> &[u8; 32] {
        &self.x
    }

    pub fn y(&self) -> &[u8; 32] {
        &self.y
    }

    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&self.x);
        out[33..65].copy_from_slice(&self.y);
        out
    }

    #[allow(clippy::wrong_self_convention)]
    fn to_jacobian(&self) -> JacobianPoint {
        let curve = p256_curve();
        JacobianPoint {
            x: curve.fp.to_mont(&u256_from_be(&self.x)),
            y: curve.fp.to_mont(&u256_from_be(&self.y)),
            z: curve.fp.one,
        }
    }
}

/// Encoding detected while parsing an ES256 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Es256SignatureEncoding {
    /// ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` (WebAuthn §6.5.6 mandated form).
    Der,
    /// IEEE P1363 fixed-width `r[32] || s[32]` (JOSE / COSE raw form).
    RawP1363,
}

fn parse_der_unsigned_integer(buf: &[u8], idx: &mut usize) -> Option<[u8; 32]> {
    if *idx + 2 > buf.len() || buf[*idx] != 0x02 {
        return None;
    }
    let len = buf[*idx + 1] as usize;
    *idx += 2;
    if len == 0 || len > 33 || buf[*idx - 1] & 0x80 != 0 || *idx + len > buf.len() {
        return None;
    }
    let body = &buf[*idx..*idx + len];
    *idx += len;
    if body[0] & 0x80 != 0 {
        return None; // negative INTEGER
    }
    if len > 1 && body[0] == 0x00 && body[1] & 0x80 == 0 {
        return None; // non-minimal (BER-only) leading zero
    }
    let digits = if len == 33 {
        if body[0] != 0x00 {
            return None;
        }
        &body[1..]
    } else {
        body
    };
    let mut out = [0u8; 32];
    out[32 - digits.len()..].copy_from_slice(digits);
    Some(out)
}

fn parse_der_ecdsa_signature(sig: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if sig.len() < 8 || sig.len() > 72 || sig[0] != 0x30 || sig[1] & 0x80 != 0 {
        return None;
    }
    if sig[1] as usize + 2 != sig.len() {
        return None;
    }
    let mut idx = 2;
    let r = parse_der_unsigned_integer(sig, &mut idx)?;
    let s = parse_der_unsigned_integer(sig, &mut idx)?;
    (idx == sig.len()).then_some((r, s))
}

/// Parse an ES256 signature as strict ASN.1 DER or 64-byte raw IEEE P1363 `r || s`.
///
/// Returns big-endian `(r, s)` plus the detected encoding. Scalar range checks
/// (`1 <= r, s < n`) are enforced by [`verify_p256_ecdsa_sha256`].
pub fn parse_es256_signature(
    signature: &[u8],
) -> CoreResult<([u8; 32], [u8; 32], Es256SignatureEncoding)> {
    if signature.first() == Some(&0x30) {
        if let Some((r, s)) = parse_der_ecdsa_signature(signature) {
            return Ok((r, s, Es256SignatureEncoding::Der));
        }
    }
    if signature.len() == 64 {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&signature[..32]);
        s.copy_from_slice(&signature[32..]);
        return Ok((r, s, Es256SignatureEncoding::RawP1363));
    }
    Err(es256_err(
        "PASSKEY_SIGNATURE_MALFORMED",
        "Invalid ES256 signature encoding (expected strict ASN.1 DER or 64-byte raw r||s).",
    ))
}

/// Verify a NIST P-256 ECDSA signature over `SHA-256(message)`.
///
/// Accepts DER or raw P1363 signatures, rejects `r`/`s` outside `[1, n-1]`, and optionally
/// enforces canonical low-S (`s <= n/2`) to refuse malleated signatures.
pub fn verify_p256_ecdsa_sha256(
    public_key: &P256PublicKey,
    message: &[u8],
    signature: &[u8],
    require_low_s: bool,
) -> CoreResult<()> {
    let digest: [u8; 32] = Sha256::digest(message).into();
    verify_p256_ecdsa_prehashed(public_key, &digest, signature, require_low_s)
}

/// Verify a NIST P-256 ECDSA signature over a precomputed SHA-256 digest.
pub fn verify_p256_ecdsa_prehashed(
    public_key: &P256PublicKey,
    digest: &[u8; 32],
    signature: &[u8],
    require_low_s: bool,
) -> CoreResult<()> {
    let curve = p256_curve();
    let (r_be, s_be, _) = parse_es256_signature(signature)?;
    let r = u256_from_be(&r_be);
    let s = u256_from_be(&s_be);
    if u256_is_zero(&r) || u256_is_zero(&s) || !u256_lt(&r, &curve.n) || !u256_lt(&s, &curve.n) {
        return Err(es256_err(
            "PASSKEY_SIGNATURE_INVALID",
            "ES256 signature scalar r or s is outside [1, n-1].",
        ));
    }
    if require_low_s && u256_lt(&curve.half_n, &s) {
        return Err(es256_err(
            "PASSKEY_SIGNATURE_HIGH_S",
            "ES256 signature uses non-canonical high-S (s > n/2) while low-S is required.",
        ));
    }
    let fq = &curve.fq;
    // e = leftmost 256 bits of SHA-256 digest (bit length of n is exactly 256), reduced mod n.
    let e = fq.reduce_once(&u256_from_be(digest));
    let w = fq.inv(&fq.to_mont(&s));
    let u1 = fq.from_mont(&fq.mul(&fq.to_mont(&e), &w));
    let u2 = fq.from_mont(&fq.mul(&fq.to_mont(&r), &w));
    let point = curve.mul_add(&u1, &curve.g, &u2, &public_key.to_jacobian());
    let Some((x, _)) = curve.to_affine(&point) else {
        return Err(es256_err(
            "PASSKEY_SIGNATURE_INVALID",
            "ES256 verification produced the point at infinity.",
        ));
    };
    let v = fq.reduce_once(&x);
    if constant_time_eq(&u256_to_be(&v), &r_be) {
        Ok(())
    } else {
        Err(es256_err(
            "PASSKEY_SIGNATURE_INVALID",
            "ES256 (ECDSA P-256 SHA-256) signature verification failed.",
        ))
    }
}

/// Length-checked constant-time byte comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

// ---- Minimal strict CBOR reader for COSE_Key (definite-length, no tags, no floats) ----

enum CborItem<'a> {
    Uint(u64),
    Nint(u64),
    Bytes(&'a [u8]),
    Text,
    Simple,
}

struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn head(&mut self) -> Option<(u8, u64)> {
        let first = *self.take(1)?.first()?;
        let major = first >> 5;
        let info = first & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            _ => return None, // indefinite length / reserved values are refused
        };
        Some((major, arg))
    }

    fn item(&mut self) -> Option<CborItem<'a>> {
        let (major, arg) = self.head()?;
        match major {
            0 => Some(CborItem::Uint(arg)),
            1 => Some(CborItem::Nint(arg)),
            2 => Some(CborItem::Bytes(self.take(usize::try_from(arg).ok()?)?)),
            3 => {
                let raw = self.take(usize::try_from(arg).ok()?)?;
                std::str::from_utf8(raw).ok()?;
                Some(CborItem::Text)
            }
            7 if matches!(arg, 20..=22) => Some(CborItem::Simple),
            _ => None,
        }
    }
}

fn cose_int_label(item: &CborItem<'_>) -> Option<i64> {
    match *item {
        CborItem::Uint(v) => i64::try_from(v).ok(),
        CborItem::Nint(v) => i64::try_from(v).ok().map(|v| -1 - v),
        _ => None,
    }
}

/// Decode a strict COSE_Key EC2 / ES256 / P-256 map into raw `(x, y)` coordinates.
fn decode_cose_ec2_es256(cose_key: &[u8]) -> CoreResult<([u8; 32], [u8; 32])> {
    let bad = |why: &str| {
        es256_err(
            "INVALID_PASSKEY_PUBLIC_KEY",
            format!("Invalid COSE_Key EC2/ES256 public key: {why}."),
        )
    };
    let mut rd = CborReader {
        buf: cose_key,
        pos: 0,
    };
    let (major, count) = rd.head().ok_or_else(|| bad("truncated CBOR header"))?;
    if major != 5 || count == 0 || count > 16 {
        return Err(bad("expected a definite-length CBOR map"));
    }
    let mut seen = HashSet::new();
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut x, mut y) = (None, None);
    for _ in 0..count {
        let key_item = rd.item().ok_or_else(|| bad("malformed map key"))?;
        let label = cose_int_label(&key_item).ok_or_else(|| bad("non-integer map label"))?;
        if !seen.insert(label) {
            return Err(bad("duplicate map label"));
        }
        let value = rd
            .item()
            .ok_or_else(|| bad("malformed or unsupported map value"))?;
        match label {
            1 => kty = cose_int_label(&value),
            3 => alg = cose_int_label(&value),
            -1 => crv = cose_int_label(&value),
            -2 | -3 => {
                let CborItem::Bytes(raw) = value else {
                    return Err(bad("coordinate is not a byte string"));
                };
                let arr: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| bad("coordinate must be exactly 32 bytes"))?;
                if label == -2 {
                    x = Some(arr);
                } else {
                    y = Some(arr);
                }
            }
            _ => {}
        }
    }
    if rd.pos != cose_key.len() {
        return Err(bad("trailing bytes after COSE_Key map"));
    }
    if kty != Some(COSE_KTY_EC2 as i64) {
        return Err(bad("kty must be EC2 (2)"));
    }
    if alg != Some(COSE_ALG_ES256) {
        return Err(bad("alg must be ES256 (-7)"));
    }
    if crv != Some(COSE_CRV_P256 as i64) {
        return Err(bad("crv must be P-256 (1)"));
    }
    match (x, y) {
        (Some(x), Some(y)) => Ok((x, y)),
        _ => Err(bad("missing x (-2) or y (-3) coordinate")),
    }
}

/// Production ES256 verifier backed by the in-crate pure-Rust P-256 ECDSA implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct P256Es256Verifier {
    /// Refuse malleable high-S signatures (`s > n/2`). WebAuthn authenticators are not required
    /// to emit low-S, so the default accepts both; replay is prevented by single-use challenges.
    pub require_low_s: bool,
}

impl P256Es256Verifier {
    pub const fn strict_low_s() -> Self {
        Self {
            require_low_s: true,
        }
    }
}

impl Es256SignatureVerifier for P256Es256Verifier {
    fn verify_es256(
        &self,
        pubkey_x: &[u8; 32],
        pubkey_y: &[u8; 32],
        signed_payload: &[u8],
        signature: &[u8],
    ) -> CoreResult<()> {
        if signed_payload.is_empty() {
            return Err(es256_err(
                "PASSKEY_SIGNATURE_INVALID",
                "WebAuthn signed payload is empty.",
            ));
        }
        let key = P256PublicKey::from_affine_coordinates(pubkey_x, pubkey_y)?;
        verify_p256_ecdsa_sha256(&key, signed_payload, signature, self.require_low_s)
    }
}

// ---- WebAuthn Level 2/3 assertion verification ----

/// Returns `true` only for strict loopback origins `http(s)://{localhost|127.0.0.1|[::1]}[:port]`
/// with no path, query, fragment, userinfo, or non-canonical port.
pub fn is_strict_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || b.is_ascii_whitespace())
    {
        return false;
    }
    let (host, port) = if let Some(after) = rest.strip_prefix("[::1]") {
        ("[::1]", after)
    } else if let Some(colon) = rest.find(':') {
        (&rest[..colon], &rest[colon..])
    } else {
        (rest, "")
    };
    if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        return false;
    }
    if port.is_empty() {
        return true;
    }
    let Some(digits) = port.strip_prefix(':') else {
        return false;
    };
    if digits.is_empty()
        || digits.len() > 5
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    digits
        .parse::<u32>()
        .is_ok_and(|p| (1..=65_535).contains(&p))
}

/// Relying-party expectations for [`verify_webauthn_es256_assertion`].
#[derive(Debug, Clone)]
pub struct WebAuthnAssertionExpectations<'a> {
    /// Relying party ID whose SHA-256 must equal `authenticatorData.rpIdHash`.
    pub rp_id: &'a str,
    /// Base64url (no padding) challenge issued for this ceremony.
    pub expected_challenge_b64url: &'a str,
    /// Exact allowed origins. When empty, only strict loopback origins are accepted.
    pub allowed_origins: &'a [String],
    /// Require the User Verified (UV) flag in addition to User Present (UP).
    pub require_user_verification: bool,
    /// Previously stored authenticator `signCount` for anti-clone enforcement.
    pub stored_sign_count: u32,
}

/// Successful WebAuthn ES256 assertion verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertionReport {
    pub origin: String,
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub sign_count: u32,
    pub signature_encoding: Es256SignatureEncoding,
    pub signed_payload_sha256: String,
}

/// WebAuthn authenticatorData Backup Eligible (BE) flag bit.
const WEBAUTHN_FLAG_BE: u8 = 0x08;
/// WebAuthn authenticatorData Backup State (BS) flag bit.
const WEBAUTHN_FLAG_BS: u8 = 0x10;

/// Full WebAuthn Level 2/3 `navigator.credentials.get()` ES256 assertion verification
/// (W3C WebAuthn §7.2 steps 11-21) using the in-crate pure-Rust P-256 verifier.
///
/// Checks, in order: `clientDataJSON.type == "webauthn.get"`, constant-time challenge match,
/// strict origin allowlist (loopback-only by default), `crossOrigin != true` and no `topOrigin`,
/// `rpIdHash == SHA-256(rp_id)`, UP (and optionally UV) flags, BE/BS consistency, the ES256
/// signature over `authenticatorData || SHA-256(clientDataJSON)`, and finally monotonic
/// `signCount` anti-clone enforcement when either counter is non-zero.
pub fn verify_webauthn_es256_assertion(
    public_key: &P256PublicKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
    expect: &WebAuthnAssertionExpectations<'_>,
    require_low_s: bool,
) -> CoreResult<WebAuthnAssertionReport> {
    let verifier = P256Es256Verifier { require_low_s };
    verify_webauthn_assertion_with(
        &verifier,
        public_key.x(),
        public_key.y(),
        authenticator_data,
        client_data_json,
        signature,
        expect,
    )
}

fn verify_webauthn_assertion_with(
    verifier: &dyn Es256SignatureVerifier,
    pubkey_x: &[u8; 32],
    pubkey_y: &[u8; 32],
    auth_data: &[u8],
    client_data_bytes: &[u8],
    signature: &[u8],
    expect: &WebAuthnAssertionExpectations<'_>,
) -> CoreResult<WebAuthnAssertionReport> {
    // 1. clientDataJSON
    let client_data: Value = serde_json::from_slice(client_data_bytes).map_err(|e| {
        CoreError::policy(
            "PASSKEY_INVALID_CLIENT_DATA",
            format!("Failed to parse clientDataJSON: {e}"),
        )
    })?;
    if !client_data.is_object() {
        return Err(CoreError::policy(
            "PASSKEY_INVALID_CLIENT_DATA",
            "clientDataJSON must be a JSON object.",
        ));
    }
    let cd_type = client_data
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if cd_type != "webauthn.get" {
        return Err(CoreError::policy(
            "PASSKEY_INVALID_CLIENT_DATA",
            format!("Unexpected WebAuthn clientData.type {cd_type:?} (expected webauthn.get)."),
        ));
    }
    let cd_challenge = client_data
        .get("challenge")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if expect.expected_challenge_b64url.is_empty()
        || !constant_time_eq(
            cd_challenge.as_bytes(),
            expect.expected_challenge_b64url.as_bytes(),
        )
    {
        return Err(CoreError::policy(
            "PASSKEY_CHALLENGE_MISMATCH",
            "WebAuthn clientData.challenge does not match issued challenge.",
        ));
    }
    let origin = client_data
        .get("origin")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let origin_ok = if expect.allowed_origins.is_empty() {
        is_strict_loopback_origin(origin)
    } else {
        expect.allowed_origins.iter().any(|o| o == origin)
    };
    if !origin_ok {
        return Err(CoreError::policy(
            "PASSKEY_ORIGIN_MISMATCH",
            format!("WebAuthn clientData.origin {origin:?} is not an allowed approval origin."),
        ));
    }
    if client_data.get("crossOrigin").and_then(Value::as_bool) == Some(true)
        || client_data.get("topOrigin").is_some()
    {
        return Err(CoreError::policy(
            "PASSKEY_ORIGIN_MISMATCH",
            "Cross-origin / embedded WebAuthn assertions are refused for operator approvals.",
        ));
    }
    if client_data
        .get("tokenBinding")
        .and_then(|t| t.get("status"))
        .and_then(Value::as_str)
        == Some("present")
    {
        return Err(CoreError::policy(
            "PASSKEY_INVALID_CLIENT_DATA",
            "Token Binding is not supported; refusing assertion bound to an unknown TLS channel.",
        ));
    }

    // 2. authenticatorData
    if auth_data.len() < 37 {
        return Err(CoreError::policy(
            "PASSKEY_INVALID_AUTH_DATA",
            format!(
                "WebAuthn authenticatorData too short ({} bytes, minimum 37).",
                auth_data.len()
            ),
        ));
    }
    let expected_rp_hash = Sha256::digest(expect.rp_id.as_bytes());
    if !constant_time_eq(&auth_data[..32], &expected_rp_hash) {
        return Err(CoreError::policy(
            "PASSKEY_RP_ID_MISMATCH",
            "authenticatorData rpIdHash does not match expected relying party ID.",
        ));
    }
    let flags = auth_data[32];
    let user_present = flags & WEBAUTHN_FLAG_UP != 0;
    let user_verified = flags & WEBAUTHN_FLAG_UV != 0;
    let backup_eligible = flags & WEBAUTHN_FLAG_BE != 0;
    let backup_state = flags & WEBAUTHN_FLAG_BS != 0;
    if !user_present {
        return Err(CoreError::policy(
            "PASSKEY_USER_NOT_PRESENT",
            "WebAuthn authenticatorData User Present (UP) flag is not set.",
        ));
    }
    if expect.require_user_verification && !user_verified {
        return Err(CoreError::policy(
            "PASSKEY_USER_NOT_VERIFIED",
            "WebAuthn authenticatorData User Verified (UV) flag is required but not set.",
        ));
    }
    if backup_state && !backup_eligible {
        return Err(CoreError::policy(
            "PASSKEY_INVALID_AUTH_DATA",
            "authenticatorData sets Backup State (BS) without Backup Eligible (BE).",
        ));
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // 3. ES256 signature over authenticatorData || SHA-256(clientDataJSON)
    let client_data_hash = Sha256::digest(client_data_bytes);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(auth_data);
    signed_payload.extend_from_slice(&client_data_hash);
    let (_, _, signature_encoding) = parse_es256_signature(signature)?;
    verifier.verify_es256(pubkey_x, pubkey_y, &signed_payload, signature)?;

    // 4. Monotonic signCount anti-clone check (WebAuthn §7.2 step 21)
    if (sign_count > 0 || expect.stored_sign_count > 0) && sign_count <= expect.stored_sign_count {
        return Err(CoreError::policy(
            "PASSKEY_SIGN_COUNT_ROLLBACK",
            format!(
                "Authenticator sign_count did not advance ({sign_count} <= {}); possible cloned credential.",
                expect.stored_sign_count
            ),
        ));
    }

    Ok(WebAuthnAssertionReport {
        origin: origin.to_string(),
        user_present,
        user_verified,
        backup_eligible,
        backup_state,
        sign_count,
        signature_encoding,
        signed_payload_sha256: hex_encode(&Sha256::digest(&signed_payload)),
    })
}

// ---- HMAC-SHA256 (RFC 2104) for single-use approval receipts ----

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out: [u8; 32] = outer.finalize().into();
    for b in block
        .iter_mut()
        .chain(ipad.iter_mut())
        .chain(opad.iter_mut())
    {
        *b = 0;
    }
    std::hint::black_box(&block);
    out
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BrokerState {
    #[serde(default)]
    cards: HashMap<String, ApprovalCard>,
    /// `(session_id, device_id, tool)` grants created by `AllowTask`.
    #[serde(default)]
    task_grants: HashSet<(String, String, String)>,
    /// `(device_id, tool)` grants created by `AllowAlways`.
    #[serde(default)]
    always_grants: HashSet<(String, String)>,
    #[serde(default)]
    credentials: HashMap<String, PasskeyCredential>,
    #[serde(default)]
    challenges: HashMap<String, PasskeyChallenge>,
    #[serde(default, skip_serializing)]
    last_asked_screen: Option<Value>,
    /// Base64url HMAC-SHA256 key authenticating [`ApprovalReceipt`]s (lazily generated, `0600`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_mac_key_b64url: Option<String>,
    /// Consumed receipt IDs mapped to their expiry (pruned once expired; replays fail anyway).
    #[serde(default)]
    consumed_receipts: HashMap<String, u64>,
    /// The screen lines a card was asked on, keyed by its `screen_digest`, so a later press that
    /// does not match can say what changed. Kept with the cards; a restart reads the same file.
    #[serde(default)]
    shown_screens: HashMap<String, Vec<String>>,
    /// Private picture evidence, never included in the card or in its screen lines.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    approval_pictures: HashMap<String, crate::service::approval_picture::ApprovalPicture>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    unstable_screens: HashMap<String, ScreenInstability>,
}

/// Thread-safe, optionally `0600` disk-persisted gateway-enforced human approval broker.
#[derive(Debug)]
pub struct ApprovalBroker {
    default_ttl_secs: u64,
    rp_id: String,
    require_user_verification: bool,
    allowed_origins: Vec<String>,
    verifier: Arc<dyn Es256SignatureVerifier>,
    disk_path: Option<PathBuf>,
    state: StdMutex<BrokerState>,
    digest_key: OnceLock<[u8; 32]>,
    /// The screen the gate judged last, for a receipt minted by hand. Never written to disk.
    last_asked_screen: StdMutex<Option<Vec<String>>>,
}

impl Default for ApprovalBroker {
    fn default() -> Self {
        Self::new("agent-android.local")
    }
}

impl ApprovalBroker {
    pub fn new(rp_id: impl Into<String>) -> Self {
        Self {
            default_ttl_secs: DEFAULT_APPROVAL_TTL_SECS,
            rp_id: rp_id.into(),
            require_user_verification: false,
            allowed_origins: Vec::new(),
            verifier: Arc::new(P256Es256Verifier::default()),
            disk_path: None,
            digest_key: OnceLock::new(),
            last_asked_screen: StdMutex::new(None),
            state: StdMutex::new(BrokerState::default()),
        }
    }

    /// Persist and synchronize approval cards & decisions across processes (`MCP`, `daemon`,
    /// `mirror`, and `agent-android approve` CLI) via an atomic `0600` JSON file.
    pub fn with_disk_path(mut self, path: PathBuf) -> Self {
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(mut loaded) = serde_json::from_slice::<BrokerState>(&bytes)
        {
            // A file written by an older program keeps whole screens: mask them and drop the lines
            // of cards that can no longer back a receipt.
            let now_ms = now_epoch_ms();
            let mut changed = loaded.last_asked_screen.take().is_some();
            for card in loaded.cards.values_mut() {
                let code_screen = loaded
                    .shown_screens
                    .get(&card.screen_digest)
                    .is_some_and(|lines| screen_has_code_cue(lines));
                let masked = mask_approval_text(&card.summary, code_screen);
                changed |= masked != card.summary;
                card.summary = masked;
            }
            let before = serde_json::to_vec(&loaded.shown_screens).unwrap_or_default();
            let keep: HashSet<String> = loaded
                .cards
                .values()
                .filter(|c| !c.is_expired_at(now_ms))
                .map(|c| c.screen_digest.clone())
                .filter(|d| !d.is_empty())
                .collect();
            loaded
                .shown_screens
                .retain(|digest, _| keep.contains(digest));
            loaded.approval_pictures.retain(|digest, _| keep.contains(digest));
            for lines in loaded.shown_screens.values_mut() {
                *lines = masked_screen(lines);
            }
            let after = serde_json::to_vec(&loaded.shown_screens).unwrap_or_default();
            self.state = StdMutex::new(loaded);
            self.disk_path = Some(path.clone());
            if before != after || changed {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let _ = self.persist_to_disk_locked(&st);
            }
            return self;
        }
        self.disk_path = Some(path);
        self
    }

    /// HMAC-SHA256, under a key only this broker holds, of bytes that may carry typed text.
    /// Brokers on one runtime directory share the key, so that a card made by one process is
    /// recognised by the next.
    pub fn keyed_digest(&self, bytes: &[u8]) -> String {
        hex_encode(&self.keyed_digest_bytes(&[bytes]))
    }

    pub(crate) fn keyed_digest_bytes(&self, parts: &[&[u8]]) -> [u8; 32] {
        let key = self
            .digest_key
            .get_or_init(|| self.shared_digest_key().unwrap_or_else(fresh_random_32));
        hmac_sha256(key, parts)
    }

    pub(crate) fn press_screen_digest(
        &self,
        shown: &[String],
        picture: &crate::service::approval_picture::ApprovalPicture,
    ) -> String {
        hex_encode(&self.keyed_digest_bytes(&[
            b"agent-android.approval-press-screen.v1\0",
            self.screen_digest(shown).as_bytes(),
            picture.digest().as_bytes(),
        ]))
    }

    /// The key kept beside the approvals file, made on first use. `None` without a file, or when
    /// it cannot be kept: then this process has a key of its own.
    fn shared_digest_key(&self) -> Option<[u8; 32]> {
        let path = self
            .disk_path
            .as_deref()?
            .with_file_name(DIGEST_KEY_FILENAME);
        let _gate = self.acquire_disk_gate().ok()?;
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(key) = <[u8; 32]>::try_from(bytes)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            return Some(key);
        }
        let key = fresh_random_32();
        write_private_bytes(&path, &key).ok()?;
        Some(key)
    }

    /// Digest of the screen an approval is given for: the lines the gate judged, ticks left out,
    /// in the order the tree draws them. Keyed: the lines hold the account numbers that are masked
    /// where they are kept, which a plain hash would give away to anyone who tries them all.
    pub fn screen_digest(&self, shown: &[String]) -> String {
        let mut bytes = b"agent-android.approval-screen.v1\0".to_vec();
        for line in shown {
            bytes.extend_from_slice(&(line.len() as u64).to_be_bytes());
            bytes.extend_from_slice(line.as_bytes());
        }
        self.keyed_digest(&bytes)
    }

    /// The binding of one call.
    pub fn bind(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
    ) -> ApprovalBinding {
        ApprovalBinding {
            session_id: session_id.into(),
            device_id: device_id.into(),
            lease_id: lease_id.into(),
            tool: tool.into(),
            args_sha256: self.keyed_digest(&canonical_json_bytes(args)),
        }
    }

    fn acquire_disk_gate(&self) -> CoreResult<Option<std::fs::File>> {
        let Some(ref path) = self.disk_path else {
            return Ok(None);
        };
        let Some(parent) = path.parent() else {
            return Ok(None);
        };
        std::fs::create_dir_all(parent).map_err(|e| {
            CoreError::coded(
                "APPROVAL_PERSIST_FAILED",
                format!(
                    "Failed to create approval runtime dir {}: {e}",
                    parent.display()
                ),
            )
        })?;
        let gate_path = parent.join(".approvals.gate");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let gate_file = opts.open(&gate_path).map_err(|e| {
            CoreError::coded(
                "APPROVAL_PERSIST_FAILED",
                format!(
                    "Failed to open approval lock file {}: {e}",
                    gate_path.display()
                ),
            )
        })?;
        fs2::FileExt::lock_exclusive(&gate_file).map_err(|e| {
            CoreError::coded(
                "APPROVAL_PERSIST_FAILED",
                format!(
                    "Failed to lock approval lock file {}: {e}",
                    gate_path.display()
                ),
            )
        })?;
        Ok(Some(gate_file))
    }

    fn reload_from_disk_locked(&self, st: &mut BrokerState) {
        let Some(ref path) = self.disk_path else {
            return;
        };
        if let Ok(bytes) = std::fs::read(path)
            && let Ok(loaded) = serde_json::from_slice::<BrokerState>(&bytes)
        {
            *st = loaded;
        }
    }

    fn persist_to_disk_locked(&self, st: &BrokerState) -> CoreResult<()> {
        let Some(ref path) = self.disk_path else {
            return Ok(());
        };
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        std::fs::create_dir_all(parent).map_err(|e| {
            CoreError::coded(
                "APPROVAL_PERSIST_FAILED",
                format!(
                    "Failed to create approval runtime dir {}: {e}",
                    parent.display()
                ),
            )
        })?;
        let bytes = serde_json::to_vec_pretty(st).map_err(|e| {
            CoreError::coded(
                "APPROVAL_PERSIST_FAILED",
                format!("Failed to serialize {APPROVALS_FILENAME}: {e}"),
            )
        })?;
        let tmp = parent.join(format!(
            ".{APPROVALS_FILENAME}.tmp.{}.{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let write_res = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .and_then(|mut f| {
                    f.write_all(&bytes)?;
                    f.sync_all()
                });
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::coded(
                    "APPROVAL_PERSIST_FAILED",
                    format!(
                        "Failed to write temporary approvals file {}: {e}",
                        tmp.display()
                    ),
                ));
            }
            if let Err(e) = std::fs::rename(&tmp, path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::coded(
                    "APPROVAL_PERSIST_FAILED",
                    format!(
                        "Failed to atomically rename approvals file {}: {e}",
                        path.display()
                    ),
                ));
            }
        }
        #[cfg(not(unix))]
        {
            if let Err(e) = std::fs::write(&tmp, &bytes) {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::coded(
                    "APPROVAL_PERSIST_FAILED",
                    format!(
                        "Failed to write temporary approvals file {}: {e}",
                        tmp.display()
                    ),
                ));
            }
            if let Err(e) = std::fs::rename(&tmp, path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::coded(
                    "APPROVAL_PERSIST_FAILED",
                    format!(
                        "Failed to atomically rename approvals file {}: {e}",
                        path.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn with_default_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.default_ttl_secs = ttl_secs.max(1);
        self
    }

    pub fn with_require_user_verification(mut self, require_uv: bool) -> Self {
        self.require_user_verification = require_uv;
        self
    }

    /// Restrict accepted WebAuthn `clientData.origin` values to this exact allowlist.
    ///
    /// When empty (default), only strict loopback origins (`http(s)://localhost|127.0.0.1|[::1]`)
    /// are accepted, matching the loopback-only operator approval UI.
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins
            .into_iter()
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();
        self
    }

    pub fn with_passkey_verifier(mut self, verifier: Arc<dyn Es256SignatureVerifier>) -> Self {
        self.verifier = verifier;
        self
    }

    /// Register a WebAuthn ES256 passkey credential for operator verification.
    pub fn register_passkey(&self, credential: PasskeyCredential) {
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        st.credentials
            .insert(credential.credential_id.clone(), credential);
        let _ = self.persist_to_disk_locked(&st);
    }

    /// Issue a single-use WebAuthn passkey challenge.
    pub fn issue_passkey_challenge(
        &self,
        card_id: Option<String>,
        ttl_secs: Option<u64>,
    ) -> PasskeyChallenge {
        self.issue_passkey_challenge_at(card_id, ttl_secs, now_epoch_ms())
    }

    pub fn issue_passkey_challenge_at(
        &self,
        card_id: Option<String>,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> PasskeyChallenge {
        let mut challenge_bytes = [0u8; 32];
        let u1 = uuid::Uuid::new_v4();
        let u2 = uuid::Uuid::new_v4();
        challenge_bytes[..16].copy_from_slice(u1.as_bytes());
        challenge_bytes[16..].copy_from_slice(u2.as_bytes());
        let challenge_b64url =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_bytes);
        let challenge_id = uuid::Uuid::new_v4().to_string();
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_PASSKEY_CHALLENGE_TTL_SECS)
            .max(1);
        let challenge = PasskeyChallenge {
            challenge_id: challenge_id.clone(),
            challenge_b64url,
            rp_id: self.rp_id.clone(),
            card_id,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl * 1000),
            consumed: false,
        };
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        st.challenges.insert(challenge_id, challenge.clone());
        let _ = self.persist_to_disk_locked(&st);
        challenge
    }

    /// Verify a WebAuthn ES256 [`PasskeyAssertion`] and consume its single-use challenge.
    pub fn verify_passkey_assertion(
        &self,
        assertion: &PasskeyAssertion,
    ) -> CoreResult<PasskeyVerificationReceipt> {
        self.verify_passkey_assertion_at(assertion, now_epoch_ms())
    }

    pub fn verify_passkey_assertion_at(
        &self,
        assertion: &PasskeyAssertion,
        now_ms: u64,
    ) -> CoreResult<PasskeyVerificationReceipt> {
        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let challenge = st
            .challenges
            .get(&assertion.challenge_id)
            .cloned()
            .ok_or_else(|| {
                CoreError::policy(
                    "PASSKEY_CHALLENGE_UNKNOWN",
                    format!("Unknown passkey challenge_id {:?}.", assertion.challenge_id),
                )
            })?;
        if challenge.consumed {
            return Err(CoreError::policy(
                "PASSKEY_CHALLENGE_REPLAYED",
                "Passkey challenge has already been consumed.",
            ));
        }
        if now_ms >= challenge.expires_at_ms {
            return Err(CoreError::policy(
                "PASSKEY_CHALLENGE_EXPIRED",
                "Passkey challenge has expired.",
            ));
        }

        let cred = st
            .credentials
            .get(&assertion.credential_id)
            .cloned()
            .ok_or_else(|| {
                CoreError::policy(
                    "PASSKEY_CREDENTIAL_UNKNOWN",
                    format!(
                        "Unknown passkey credential_id {:?}.",
                        assertion.credential_id
                    ),
                )
            })?;
        if cred.rp_id != challenge.rp_id {
            return Err(CoreError::policy(
                "PASSKEY_RP_ID_MISMATCH",
                format!(
                    "Credential rp_id {:?} does not match challenge rp_id {:?}.",
                    cred.rp_id, challenge.rp_id
                ),
            ));
        }

        let decode = |field: &str, raw: &str, code: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(raw.trim())
                .map_err(|e| {
                    CoreError::policy(code, format!("Failed to decode {field} base64url: {e}"))
                })
        };
        let client_data_bytes = decode(
            "clientDataJSON",
            &assertion.client_data_json_b64url,
            "PASSKEY_INVALID_CLIENT_DATA",
        )?;
        let auth_data = decode(
            "authenticatorData",
            &assertion.authenticator_data_b64url,
            "PASSKEY_INVALID_AUTH_DATA",
        )?;
        let signature = decode(
            "signature",
            &assertion.signature_b64url,
            "PASSKEY_SIGNATURE_MALFORMED",
        )?;
        let report = verify_webauthn_assertion_with(
            self.verifier.as_ref(),
            &cred.public_key_x,
            &cred.public_key_y,
            &auth_data,
            &client_data_bytes,
            &signature,
            &WebAuthnAssertionExpectations {
                rp_id: &challenge.rp_id,
                expected_challenge_b64url: &challenge.challenge_b64url,
                allowed_origins: &self.allowed_origins,
                require_user_verification: self.require_user_verification,
                stored_sign_count: cred.sign_count,
            },
        )?;
        let sign_count = report.sign_count;

        // 4. Consume challenge and advance credential sign_count
        if let Some(stored_ch) = st.challenges.get_mut(&assertion.challenge_id) {
            stored_ch.consumed = true;
        }
        if let Some(stored_cred) = st.credentials.get_mut(&assertion.credential_id) {
            stored_cred.sign_count = sign_count;
        }
        self.persist_to_disk_locked(&st)?;

        Ok(PasskeyVerificationReceipt {
            challenge_id: challenge.challenge_id,
            credential_id: cred.credential_id,
            rp_id: cred.rp_id,
            user_present: report.user_present,
            user_verified: report.user_verified,
            sign_count,
            signed_payload_sha256: report.signed_payload_sha256,
        })
    }

    /// Check whether an active `AllowAlways` or `AllowTask` grant already covers this call.
    pub fn check_preapproved(
        &self,
        session_id: &str,
        device_id: &str,
        tool: &str,
    ) -> Option<ApprovalDecisionKind> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        if st
            .always_grants
            .contains(&(device_id.to_string(), tool.to_string()))
        {
            return Some(ApprovalDecisionKind::AllowAlways);
        }
        if st.task_grants.contains(&(
            session_id.to_string(),
            device_id.to_string(),
            tool.to_string(),
        )) {
            return Some(ApprovalDecisionKind::AllowTask);
        }
        None
    }

    /// Find an existing non-expired pending card with the identical `binding_digest`, or create one.
    #[allow(clippy::too_many_arguments)]
    pub fn find_or_request_approval(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
        summary: impl Into<String>,
        ttl_secs: Option<u64>,
        requires_passkey: bool,
    ) -> ApprovalCard {
        self.find_or_request_approval_for_screen(
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            summary,
            ttl_secs,
            requires_passkey,
            "",
        )
    }

    /// As [`Self::find_or_request_approval`], remembering `screen_digest` on a card it creates.
    /// A pending card for the same action keeps the screen it was asked on.
    #[allow(clippy::too_many_arguments)]
    pub fn find_or_request_approval_for_screen(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
        summary: impl Into<String>,
        ttl_secs: Option<u64>,
        requires_passkey: bool,
        screen_digest: impl Into<String>,
    ) -> ApprovalCard {
        let screen_digest = screen_digest.into();
        let now_ms = now_epoch_ms();
        let session_s = session_id.into();
        let device_s = device_id.into();
        let lease_s = lease_id.into();
        let tool_s = tool.into();
        let binding = self.bind(
            session_s.clone(),
            device_s.clone(),
            lease_s.clone(),
            tool_s.clone(),
            args,
        );
        let want_digest = binding.compute_digest();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.reload_from_disk_locked(&mut st);
            if let Some(existing) = st
                .cards
                .values()
                .find(|c| {
                    c.status == ApprovalCardStatus::Pending
                        && !c.is_expired_at(now_ms)
                        && c.binding_digest == want_digest
                        // A card is of the screen it was asked on, not of a later one.
                        && c.screen_digest == screen_digest
                })
                .cloned()
            {
                return existing;
            }
        }
        self.request_approval_for_screen_at(
            session_s,
            device_s,
            lease_s,
            tool_s,
            args,
            summary,
            ttl_secs,
            requires_passkey,
            now_ms,
            screen_digest,
        )
    }

    /// Create a new cryptographically bound [`ApprovalCard`] with default 60s TTL.
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
        summary: impl Into<String>,
        ttl_secs: Option<u64>,
        requires_passkey: bool,
    ) -> ApprovalCard {
        self.request_approval_at(
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            summary,
            ttl_secs,
            requires_passkey,
            now_epoch_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_at(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
        summary: impl Into<String>,
        ttl_secs: Option<u64>,
        requires_passkey: bool,
        now_ms: u64,
    ) -> ApprovalCard {
        self.request_approval_for_screen_at(
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            summary,
            ttl_secs,
            requires_passkey,
            now_ms,
            "",
        )
    }

    /// As [`Self::request_approval_at`], remembering `screen_digest`: the screen the gate judged.
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_for_screen_at(
        &self,
        session_id: impl Into<String>,
        device_id: impl Into<String>,
        lease_id: impl Into<String>,
        tool: impl Into<String>,
        args: &Value,
        summary: impl Into<String>,
        ttl_secs: Option<u64>,
        requires_passkey: bool,
        now_ms: u64,
        screen_digest: impl Into<String>,
    ) -> ApprovalCard {
        let binding = self.bind(session_id, device_id, lease_id, tool, args);
        let binding_digest = binding.compute_digest();
        let card_id = uuid::Uuid::new_v4().to_string();
        let ttl = ttl_secs.unwrap_or(self.default_ttl_secs).max(1);
        let passkey_challenge_id = if requires_passkey {
            Some(
                self.issue_passkey_challenge_at(Some(card_id.clone()), Some(ttl), now_ms)
                    .challenge_id,
            )
        } else {
            None
        };
        let summary = masked_screen(&[summary.into()]).join("");
        let card = ApprovalCard {
            card_id: card_id.clone(),
            binding,
            binding_digest,
            summary,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl * 1000),
            status: ApprovalCardStatus::Pending,
            decision: None,
            decided_by: None,
            decided_at_ms: None,
            approval_token: None,
            requires_passkey,
            passkey_challenge_id,
            screen_digest: screen_digest.into(),
        };
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        st.cards.insert(card_id, card.clone());
        let _ = self.persist_to_disk_locked(&st);
        card
    }

    /// Operator-enforced decision entry point that verifies [`crate::anti_self_approval`]
    /// (blocking AI agent / MCP descendants and `active_agent_pids.json` hosts) before deciding.
    pub fn decide_as_operator(
        &self,
        card_id: &str,
        decision: ApprovalDecisionKind,
        decided_by: impl Into<String>,
        passkey_assertion: Option<&PasskeyAssertion>,
    ) -> CoreResult<ApprovalCard> {
        if let Some(dir) = self.disk_path.as_deref().and_then(|p| p.parent()) {
            verify_current_process_not_agent_descendant_in_dir(None, Some(dir))?;
        } else {
            verify_current_process_not_agent_descendant()?;
        }
        self.decide(card_id, decision, decided_by, passkey_assertion)
    }

    /// Convenience boolean wrapper around [`Self::decide`] (`approved = true` -> `AllowOnce`, `false` -> `Deny`).
    pub fn decide_bool(
        &self,
        card_id: &str,
        approved: bool,
        decided_by: impl Into<String>,
        passkey_assertion: Option<&PasskeyAssertion>,
    ) -> CoreResult<ApprovalCard> {
        let decision = if approved {
            ApprovalDecisionKind::AllowOnce
        } else {
            ApprovalDecisionKind::Deny
        };
        self.decide(card_id, decision, decided_by, passkey_assertion)
    }

    /// Isolated operator-side decision entry point.
    ///
    /// Security boundary: this method MUST only be invoked by the human gateway/UI/CLI
    /// after verifying anti-self-approval guards and MUST NEVER be exposed to agent tools.
    pub fn decide(
        &self,
        card_id: &str,
        decision: ApprovalDecisionKind,
        decided_by: impl Into<String>,
        passkey_assertion: Option<&PasskeyAssertion>,
    ) -> CoreResult<ApprovalCard> {
        self.decide_at(
            card_id,
            decision,
            decided_by,
            passkey_assertion,
            now_epoch_ms(),
        )
    }

    pub fn decide_at(
        &self,
        card_id: &str,
        decision: ApprovalDecisionKind,
        decided_by: impl Into<String>,
        passkey_assertion: Option<&PasskeyAssertion>,
        now_ms: u64,
    ) -> CoreResult<ApprovalCard> {
        // Pre-check passkey requirement before mutating card state
        let required_challenge_id = {
            let _gate = self.acquire_disk_gate()?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.reload_from_disk_locked(&mut st);
            let card = st.cards.get_mut(card_id).ok_or_else(|| {
                CoreError::policy(
                    "APPROVAL_NOT_FOUND",
                    format!("Approval card {card_id:?} does not exist."),
                )
            })?;
            if card.status == ApprovalCardStatus::Pending && card.is_expired_at(now_ms) {
                card.status = ApprovalCardStatus::Expired;
                card.decision = Some(ApprovalDecisionKind::Deny);
                card.decided_by = Some("ttl_auto_deny".into());
                card.decided_at_ms = Some(now_ms);
                self.persist_to_disk_locked(&st)?;
                return Err(CoreError::policy(
                    "APPROVAL_EXPIRED",
                    format!("Approval card {card_id:?} expired and auto-denied (fail-closed)."),
                ));
            }
            if card.status != ApprovalCardStatus::Pending {
                return Err(CoreError::policy(
                    "APPROVAL_ALREADY_DECIDED",
                    format!(
                        "Approval card {card_id:?} is already in terminal/decided state {:?}.",
                        card.status
                    ),
                ));
            }
            if card.requires_passkey && decision.is_allow() {
                card.passkey_challenge_id.clone()
            } else {
                None
            }
        };

        if let Some(expected_challenge_id) = required_challenge_id {
            let assertion = passkey_assertion.ok_or_else(|| {
                CoreError::policy(
                    "PASSKEY_REQUIRED",
                    format!(
                        "Approval card {card_id:?} requires WebAuthn ES256 passkey verification."
                    ),
                )
            })?;
            if assertion.challenge_id != expected_challenge_id {
                return Err(CoreError::policy(
                    "PASSKEY_CHALLENGE_MISMATCH",
                    "Passkey assertion challenge_id does not match approval card challenge.",
                ));
            }
            self.verify_passkey_assertion_at(assertion, now_ms)?;
        }

        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let card = st.cards.get_mut(card_id).ok_or_else(|| {
            CoreError::policy(
                "APPROVAL_NOT_FOUND",
                format!("Approval card {card_id:?} does not exist."),
            )
        })?;
        if card.status != ApprovalCardStatus::Pending {
            return Err(CoreError::policy(
                "APPROVAL_ALREADY_DECIDED",
                format!("Approval card {card_id:?} is no longer pending."),
            ));
        }
        if card.is_expired_at(now_ms) {
            card.status = ApprovalCardStatus::Expired;
            card.decision = Some(ApprovalDecisionKind::Deny);
            card.decided_by = Some("ttl_auto_deny".into());
            card.decided_at_ms = Some(now_ms);
            self.persist_to_disk_locked(&st)?;
            return Err(CoreError::policy(
                "APPROVAL_EXPIRED",
                format!("Approval card {card_id:?} expired and auto-denied (fail-closed)."),
            ));
        }

        card.status = ApprovalCardStatus::Decided;
        card.decision = Some(decision);
        card.decided_by = Some(decided_by.into());
        card.decided_at_ms = Some(now_ms);
        card.approval_token = if decision.is_allow() {
            Some(format!("apr_{}", uuid::Uuid::new_v4().simple()))
        } else {
            None
        };

        let updated = card.clone();
        match decision {
            ApprovalDecisionKind::AllowTask => {
                st.task_grants.insert((
                    updated.binding.session_id.clone(),
                    updated.binding.device_id.clone(),
                    updated.binding.tool.clone(),
                ));
            }
            ApprovalDecisionKind::AllowAlways => {
                st.always_grants.insert((
                    updated.binding.device_id.clone(),
                    updated.binding.tool.clone(),
                ));
            }
            _ => {}
        }
        self.persist_to_disk_locked(&st)?;
        Ok(updated)
    }

    /// Single-use consumption verifying the full cryptographic binding
    /// `(session_id, device_id, lease_id, tool, args_sha256)`.
    ///
    /// Expired pending cards automatically transition to `Expired` with `Deny`.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_decision(
        &self,
        card_id: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
    ) -> CoreResult<ApprovalOutcome> {
        self.consume_decision_at(
            card_id,
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            now_epoch_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_decision_at(
        &self,
        card_id: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
        now_ms: u64,
    ) -> CoreResult<ApprovalOutcome> {
        let expected_binding = self.bind(session_id, device_id, lease_id, tool, args);
        let expected_digest = expected_binding.compute_digest();

        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let card = st.cards.get_mut(card_id).ok_or_else(|| {
            CoreError::policy(
                "APPROVAL_NOT_FOUND",
                format!("Approval card {card_id:?} does not exist."),
            )
        })?;

        if card.binding_digest != expected_digest || card.binding != expected_binding {
            return Err(policy_with_hint_and_details(
                "APPROVAL_BINDING_MISMATCH",
                "Approval card cryptographic binding does not match execution context/args.",
                Some(
                    "Request a fresh approval card for the exact tool arguments and lease.".into(),
                ),
                serde_json::json!({
                    "card_id": card_id,
                    "expected_digest": expected_digest,
                    "card_digest": card.binding_digest,
                }),
            ));
        }

        if card.status == ApprovalCardStatus::Consumed {
            return Err(CoreError::policy(
                "APPROVAL_ALREADY_CONSUMED",
                format!("Approval card {card_id:?} has already been consumed (single-use)."),
            ));
        }

        if card.status == ApprovalCardStatus::Pending {
            if card.is_expired_at(now_ms) {
                card.status = ApprovalCardStatus::Expired;
                card.decision = Some(ApprovalDecisionKind::Deny);
                card.decided_by = Some("ttl_auto_deny".into());
                card.decided_at_ms = Some(now_ms);
                let out = ApprovalOutcome {
                    card_id: card.card_id.clone(),
                    decision: ApprovalDecisionKind::Deny,
                    binding_digest: card.binding_digest.clone(),
                    consumed: true,
                    auto_denied_expired: true,
                };
                self.persist_to_disk_locked(&st)?;
                return Ok(out);
            }
            return Err(CoreError::policy(
                "APPROVAL_PENDING",
                format!("Approval card {card_id:?} is still awaiting human decision."),
            ));
        }

        if card.status == ApprovalCardStatus::Expired {
            return Ok(ApprovalOutcome {
                card_id: card.card_id.clone(),
                decision: ApprovalDecisionKind::Deny,
                binding_digest: card.binding_digest.clone(),
                consumed: true,
                auto_denied_expired: true,
            });
        }

        let decision = card.decision.unwrap_or(ApprovalDecisionKind::Deny);
        if decision.is_allow() && card.is_expired_at(now_ms) {
            card.status = ApprovalCardStatus::Expired;
            card.decision = Some(ApprovalDecisionKind::Deny);
            let out = ApprovalOutcome {
                card_id: card.card_id.clone(),
                decision: ApprovalDecisionKind::Deny,
                binding_digest: card.binding_digest.clone(),
                consumed: true,
                auto_denied_expired: true,
            };
            self.persist_to_disk_locked(&st)?;
            return Ok(out);
        }

        card.status = ApprovalCardStatus::Consumed;
        let out = ApprovalOutcome {
            card_id: card.card_id.clone(),
            decision,
            binding_digest: card.binding_digest.clone(),
            consumed: true,
            auto_denied_expired: false,
        };
        self.persist_to_disk_locked(&st)?;
        Ok(out)
    }

    /// Consume a single-use `approval_token` issued by [`Self::decide`], verifying the full
    /// cryptographic binding `(session_id, device_id, lease_id, tool, args_sha256)`.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_token(
        &self,
        approval_token: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
    ) -> CoreResult<ApprovalOutcome> {
        self.consume_token_at(
            approval_token,
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            now_epoch_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_token_at(
        &self,
        approval_token: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
        now_ms: u64,
    ) -> CoreResult<ApprovalOutcome> {
        let card_id = {
            let _gate = self.acquire_disk_gate()?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.reload_from_disk_locked(&mut st);
            st.cards
                .values()
                .find(|c| c.approval_token.as_deref() == Some(approval_token))
                .map(|c| c.card_id.clone())
                .ok_or_else(|| {
                    CoreError::policy(
                        "APPROVAL_TOKEN_UNKNOWN",
                        "Approval token is unknown or invalid.",
                    )
                })?
        };
        self.enforce_approval_at(
            &card_id, session_id, device_id, lease_id, tool, args, now_ms,
        )
    }

    /// Enforce single-use approval: consumes the card and returns `Err` unless the human
    /// explicitly approved (`AllowOnce`, `AllowTask`, or `AllowAlways`).
    #[allow(clippy::too_many_arguments)]
    pub fn enforce_approval(
        &self,
        card_id: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
    ) -> CoreResult<ApprovalOutcome> {
        self.enforce_approval_at(
            card_id,
            session_id,
            device_id,
            lease_id,
            tool,
            args,
            now_epoch_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enforce_approval_at(
        &self,
        card_id: &str,
        session_id: &str,
        device_id: &str,
        lease_id: &str,
        tool: &str,
        args: &Value,
        now_ms: u64,
    ) -> CoreResult<ApprovalOutcome> {
        let outcome =
            self.consume_decision_at(card_id, session_id, device_id, lease_id, tool, args, now_ms)?;
        match outcome.decision {
            ApprovalDecisionKind::AllowOnce
            | ApprovalDecisionKind::AllowTask
            | ApprovalDecisionKind::AllowAlways => Ok(outcome),
            ApprovalDecisionKind::Deny => {
                let code = if outcome.auto_denied_expired {
                    "APPROVAL_EXPIRED"
                } else {
                    "APPROVAL_DENIED"
                };
                Err(CoreError::policy_with_details(
                    code,
                    if outcome.auto_denied_expired {
                        format!("Approval card {card_id:?} expired and failed closed (Deny).")
                    } else {
                        format!("Human operator denied approval card {card_id:?}.")
                    },
                    serde_json::json!({ "outcome": outcome }),
                ))
            }
            ApprovalDecisionKind::TakeOver => Err(policy_with_hint_and_details(
                "APPROVAL_TAKEOVER",
                format!("Human operator selected TakeOver on approval card {card_id:?}."),
                Some("Pause automation and wait for human handback + fresh observe.".into()),
                serde_json::json!({ "outcome": outcome }),
            )),
        }
    }

    /// List all currently pending (non-expired) approval cards, sweeping expired ones to `Deny`.
    pub fn list_pending(&self) -> Vec<ApprovalCard> {
        self.list_pending_at(now_epoch_ms())
    }

    pub fn list_pending_at(&self, now_ms: u64) -> Vec<ApprovalCard> {
        self.list_pending_inner(now_ms, false)
    }

    /// For the local operator CLI and authenticated mirror only, not daemon or MCP listings.
    pub fn list_pending_for_operator(&self) -> Vec<ApprovalCard> {
        self.list_pending_inner(now_epoch_ms(), true)
    }

    fn list_pending_inner(&self, now_ms: u64, operator: bool) -> Vec<ApprovalCard> {
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let mut dirty = false;
        let mut pending = Vec::new();
        for card in st.cards.values_mut() {
            if card.status == ApprovalCardStatus::Pending {
                if card.is_expired_at(now_ms) {
                    card.status = ApprovalCardStatus::Expired;
                    card.decision = Some(ApprovalDecisionKind::Deny);
                    card.decided_by = Some("ttl_auto_deny".into());
                    card.decided_at_ms = Some(now_ms);
                    dirty = true;
                } else {
                    pending.push(card.clone());
                }
            }
        }
        if dirty {
            let _ = self.persist_to_disk_locked(&st);
        }
        if operator {
            for card in &mut pending {
                if let Some(lines) = st.shown_screens.get(&card.screen_digest) {
                    let safe = masked_screen(lines);
                    let mut details = Vec::new();
                    for field in safe.iter().flat_map(|line| visible_fields(drop_comparison_tag(line))).map(str::trim) {
                        if (is_transfer_detail(field) || is_masked_account(field)) && !details.contains(&field) {
                            details.push(field);
                        }
                    }
                    if !details.is_empty() {
                        card.summary.push_str(" — ");
                        card.summary.push_str(&details.join(" · "));
                    }
                }
            }
        }
        pending.sort_by_key(|c| c.created_at_ms);
        pending
    }

    /// Inspect a card by ID (sweeping expiry if needed).
    pub fn get_card(&self, card_id: &str) -> Option<ApprovalCard> {
        self.get_card_at(card_id, now_epoch_ms())
    }

    pub fn get_card_at(&self, card_id: &str, now_ms: u64) -> Option<ApprovalCard> {
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let card = st.cards.get_mut(card_id)?;
        let mut dirty = false;
        if card.status == ApprovalCardStatus::Pending && card.is_expired_at(now_ms) {
            card.status = ApprovalCardStatus::Expired;
            card.decision = Some(ApprovalDecisionKind::Deny);
            card.decided_by = Some("ttl_auto_deny".into());
            card.decided_at_ms = Some(now_ms);
            dirty = true;
        }
        let cloned = card.clone();
        if dirty {
            let _ = self.persist_to_disk_locked(&st);
        }
        Some(cloned)
    }

    /// Revoke `AllowTask` grants (for a session or all) and optionally `AllowAlways` grants.
    pub fn revoke_grants(&self, session_id: Option<&str>, include_always: bool) {
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        if let Some(sid) = session_id {
            st.task_grants.retain(|(s, _, _)| s != sid);
        } else {
            st.task_grants.clear();
        }
        if include_always {
            st.always_grants.clear();
        }
        let _ = self.persist_to_disk_locked(&st);
    }
}

/// Default lifetime of a minted [`ApprovalReceipt`] (capped by the card's own expiry).
pub const DEFAULT_APPROVAL_RECEIPT_TTL_SECS: u64 = 30;

/// Compute the action digest an [`ApprovalReceipt`] is bound to: SHA-256 over the full card
/// binding digest (`session/device/lease/tool/sha256(args)`) and the lowercased target package.
pub fn approval_action_digest(binding: &ApprovalBinding, package: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agent-android.approval-action.v1\0");
    for field in [
        binding.compute_digest(),
        package.trim().to_ascii_lowercase(),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex_encode(&hasher.finalize())
}

fn code_cue() -> &'static regex::Regex {
    static CUE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        // ASCII boundaries recognize OTP번호, PIN번호 and OTP를 without matching words like
        // "option" and "shipping". Korean particles can directly follow the cue.
        regex::Regex::new(concat!(
            r"(?i)(?:인증\s*(?:번호|코드)|보안\s*(?:번호|코드)|확인\s*코드|",
            r"본인\s*확인\s*(?:번호|코드)|승인\s*(?:번호|코드)|비밀\s*번호|",
            r"(?:일\s*회용|일\s*회\s*사용)\s*(?:번호|비밀번호|코드)|",
            r"(?-u:\b)(?:otp|one[- ]time (?:code|password|pin)|password|passcode|pin|cvv|cvc|",
            r"(?:verification|security|authentication|auth|approval|confirmation|backup|recovery|2fa|mfa|login|access)\s+code)(?-u:\b))",
        ))
        .unwrap()
    });
    &CUE
}

fn has_code_cue(text: &str) -> bool {
    code_cue().is_match(text)
}

pub(crate) fn screen_has_code_cue(lines: &[String]) -> bool {
    lines
        .iter()
        .any(|line| visible_fields(drop_comparison_tag(line)).any(has_code_cue))
}

fn visible_fields(line: &str) -> impl Iterator<Item = &str> {
    line.split('\u{1f}')
        .enumerate()
        .filter_map(|(i, text)| matches!(i, 0 | 1 | 4).then_some(text))
}

/// A value may be alphabetic or contain punctuation. A label followed by a delimiter
/// is much stronger evidence than the same word occurring in a sentence.
fn assigned_credential(text: &str) -> Option<&str> {
    let tail = code_cue().find(text)?.end();
    let value = text[tail..].trim_start().strip_prefix([':', '：', '='])?.trim_start();
    (!value.is_empty()).then_some(value)
}

fn password_label(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "password" | "new password" | "password field" | "비밀번호" | "비밀 번호" | "비밀번호 입력" | "비밀 번호 입력")
}

fn standalone_code(text: &str) -> bool {
    let text = text.trim();
    let digits = decimal_count(text);
    let letters = text.chars().filter(|c| c.is_ascii_uppercase()).count();
    digits >= 1 && letters >= 1 && digits + letters >= 4 && text.chars().all(|c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'
    }) && !text.ends_with("GB")
}

fn decimal_count(text: &str) -> usize {
    decimal_matches(text).count()
}

fn decimal_matches(text: &str) -> regex::Matches<'static, '_> {
    static DIGIT: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\p{Nd}").unwrap());
    DIGIT.find_iter(text)
}

/// Redact before rendering a refusal or writing a card. Use the whole screen as context so
/// a label and neighbouring digit boxes are handled together, including non-editable boxes.
pub fn masked_screen(lines: &[String]) -> Vec<String> {
    let code_screen = screen_has_code_cue(lines);
    let transfer_screen = lines.iter().any(|line| {
        visible_fields(drop_comparison_tag(line)).any(is_recipient_name)
    });
    let mut password_value_next = false;
    // Numeric-only nodes can be a split field even with a label between boxes.
    // Do not classify counts with descriptive words as digit boxes.
    let short_box = |line: &str| {
        visible_fields(line).any(|field| {
            let field = field.trim();
            let count = field.chars().count();
            (1..=3).contains(&count) && count == decimal_count(field)
        })
    };
    let split_boxes = code_screen && lines.iter().filter(|line| short_box(line)).take(2).count() > 1;
    lines
        .iter()
        .map(|line| {
            let visible = drop_comparison_tag(line);
            let fields = || visible_fields(visible);
            let structural = visible.split('\u{1f}').nth(4).is_some_and(|state| {
                state.split(" state:").next().is_some_and(|flags| flags.contains("password field"))
            });
            let password_label_here = fields().any(password_label);
            let password_value = !password_label_here && password_value_next && fields().any(|s| !s.trim().is_empty());
            if password_label_here || password_value {
                password_value_next = password_label_here;
            }
            let digit_box = code_screen && (split_boxes || fields().any(|field| {
                let field = field.trim();
                field.chars().count() == 3 && decimal_count(field) == 3
            }));
            let mut safe = visible
                .split('\u{1f}')
                .enumerate()
                .map(|(i, text)| {
                    if structural && matches!(i, 0 | 1 | 4) && !text.trim().is_empty() {
                        return "****".to_string();
                    }
                    if matches!(i, 0 | 1 | 4) {
                        let masked = mask_approval_text_inner(text, code_screen, digit_box, transfer_screen && !password_value);
                        if password_value && masked == text && !text.trim().is_empty()
                            && !is_explicit_quantity(text) && !is_transfer_detail(text)
                        {
                            "****".to_string()
                        } else {
                            masked
                        }
                    } else {
                        text.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\u{1f}");
            safe.push_str(&line[visible.len()..]);
            safe
        })
        .collect()
}

/// A narrowly structured recipient field is deliberately readable by the operator.
fn is_recipient_name(text: &str) -> bool {
    static RECIPIENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:받는\s*(?:분|사람)|수취인)\s*[:：]?\s+[가-힣]{2,5}$").unwrap()
    });
    RECIPIENT.is_match(text.trim())
}

/// Unambiguous transfer fields are not the loose password value after a standalone label.
fn is_transfer_detail(text: &str) -> bool {
    static AMOUNT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:[₩$€¥£]\s*[0-9][0-9,.]*|[0-9][0-9,.]*\s*원)$").unwrap()
    });
    is_recipient_name(text) || AMOUNT.is_match(text.trim())
}

/// Preserve the account suffix on remasking; never expose any other digits of an account.
fn is_masked_account(text: &str) -> bool {
    static ACCOUNT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:계좌(?:\s*번호)?\s*[:：]?\s+)?\*{3}-\*{3}-\*{2}[0-9]{4}$").unwrap()
    });
    ACCOUNT.is_match(text.trim())
}

fn is_explicit_quantity(text: &str) -> bool {
    static QUANTITY: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^(?:수량|qty|quantity)\s*:?\s*\d+\s*(?:개|items?)?$").unwrap()
    });
    QUANTITY.is_match(text.trim())
}

pub(crate) fn label_may_repeat_credential(label: &str, lines: &[String]) -> bool {
    let mut after_password_label = false;
    for line in lines {
        for field in visible_fields(line).map(str::trim).filter(|s| !s.is_empty()) {
            if after_password_label && !password_label(field) && label.contains(field) {
                return true;
            }
            after_password_label = password_label(field);
        }
    }
    false
}

pub(crate) fn mask_approval_text(text: &str, code_screen: bool) -> String {
    let trimmed = text.trim();
    let digits = decimal_count(trimmed);
    let possible_box = code_screen && digits != 0 && trimmed.chars().count() == digits;
    mask_approval_text_inner(text, code_screen, possible_box, false)
}

fn mask_approval_text_inner(text: &str, code_screen: bool, digit_box: bool, transfer_screen: bool) -> String {
    if let Some(value) = assigned_credential(text) {
        return format!("{}****", &text[..text.len() - value.len()]);
    }
    if code_screen && standalone_code(text) {
        return "****".to_string();
    }
    // Only join comma/slash groups if no currency/amount context identifies these
    // digits as an amount. Do not run the normal mask on a code one group at a time.
    let text_trimmed = text.trim();
    let digits = decimal_count(text_trimmed);
    if code_screen && text_trimmed.contains([',', '/']) && digits >= 4
        && text_trimmed.chars().filter(|c| !c.is_whitespace() && !",/".contains(*c)).count() == digits
    {
        return "****".to_string();
    }
    static NUMBER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\p{Nd}(?:[\p{Zs}\t.\-‐‑–－\u{200B}-\u{200D}\u{2060}]*\p{Nd})*").unwrap()
    });
    static AMOUNT_BEFORE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)(?:[₩$€¥£]|금액|잔액|가격|합계|\b(?:amount|balance|price|total|USD|KRW|EUR|JPY|GBP)\b)\s*[:=]?\s*$").unwrap()
    });
    static AMOUNT_AFTER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^(?:원|[₩$€¥£]|(?:USD|KRW|EUR|JPY|GBP)\b)").unwrap()
    });
    static GROUPED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:^|[^0-9,])[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]{1,2})?(?:[^0-9,]|$)")
            .unwrap()
    });
    let groups: Vec<_> = GROUPED.find_iter(text).collect();
    let code_screen = code_screen || has_code_cue(text);
    // These structured fields are for the operator, not the AX observation PII filter.
    if is_recipient_name(text) {
        return text.to_string();
    }
    if is_masked_account(text) {
        return text.to_string();
    }
    static ACCOUNT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:(계좌(?:\s*번호)?\s*[:：]?\s+))?[0-9]{3}-[0-9]{3}-[0-9]{2}([0-9]{4})$").unwrap()
    });
    if let Some(parts) = ACCOUNT.captures(text.trim())
        && (parts.get(1).is_some() || transfer_screen)
    {
        return format!("{}***-***-**{}", parts.get(1).map_or("", |m| m.as_str()), &parts[2]);
    }
    let masked = NUMBER.replace_all(text, |found: &regex::Captures<'_>| {
        let found = found.get(0).unwrap();
        let number = found.as_str();
        let before = text[..found.start()].trim_end();
        let after = text[found.end()..].trim_start();
        let digits = decimal_count(number);
        let cue_tail = before.trim_end_matches([':', '：', '=', ' ', '(', '[', '“', '"', '-']);
        let explicit_code = code_cue().find_iter(cue_tail).last().is_some_and(|cue| {
            let tail = cue_tail[cue.end()..].trim();
            matches!(tail, "" | "번호" | "코드" | "를" | "을")
        });
        // Attach a currency suffix to its own amount, not to an earlier code in the same
        // run. Require a substantial separate value; otherwise the suffix is ambiguous.
        if code_screen
            && AMOUNT_AFTER.is_match(after)
            && let Some(split) = number.rfind(char::is_whitespace)
        {
            let (first, last) = number.split_at(split);
            let first_digits = decimal_count(first);
            let last = last.trim_start();
            if ((4..=8).contains(&first_digits) || explicit_code)
                && last.chars().all(|c| c.is_ascii_digit() || c == '.')
                && decimal_count(last) >= 4
            {
                return format!(
                    "****{}{}",
                    &number[first.trim_end().len()..number.len() - last.len()],
                    last
                );
            }
        }
        // The numeric run can include the hour of a timestamp, separated by a space.
        let date_part = if after.starts_with(':') {
            number.rsplit_once(' ').map_or(number, |(date, _)| date)
        } else {
            number
        };
        let date = ["%Y-%m-%d", "%Y.%m.%d", "%Y%m%d"].into_iter().any(|fmt| {
            chrono::NaiveDate::parse_from_str(date_part, fmt).is_ok_and(|d| {
                use chrono::Datelike;
                (1900..=2199).contains(&d.year()) && matches!(date_part.len(), 8 | 10)
            })
        });
        let date_unit = after.starts_with(['년', '월', '일'])
            && digits <= 4
            && !number.contains([' ', '-', '.']);
        let amount = AMOUNT_BEFORE.is_match(before)
            || AMOUNT_AFTER.is_match(after)
                && (!code_screen || !number.contains(char::is_whitespace))
            || groups
                .iter()
                .any(|m| m.start() <= found.start() && found.end() <= m.end());
        let time = (after.starts_with(':')
            || before.ends_with(':')
                && before
                    .trim_end_matches(':')
                    .ends_with(|c: char| c.is_ascii_digit()))
            && digits <= 2;
        let bare_compact_date = code_screen && date_part == text.trim()
            && date_part.len() == 8 && date_part.bytes().all(|b| b.is_ascii_digit());
        if (amount || date && !bare_compact_date || date_unit || time) && !explicit_code {
            return number.to_string();
        }
        if digit_box && digits <= 3
            || explicit_code && digits >= 3
            || code_screen && digits >= 4
        {
            return "****".to_string();
        }
        if digits < 6 {
            return number.to_string();
        }
        let mut result = String::with_capacity(number.len());
        let mut prev = 0;
        for digit in decimal_matches(number).take(digits - 4) {
            result.push_str(&number[prev..digit.start()]);
            result.push('*');
            prev = digit.end();
        }
        result.push_str(&number[prev..]);
        result
    });
    crate::privacy::redact_text(
        &masked,
        false,
        crate::privacy::RedactionMode::Irreversible,
        None,
    )
    .0
}

pub(crate) fn drop_comparison_tag(line: &str) -> &str {
    match line.rsplit_once('\u{1f}') {
        Some((safe, tag)) if tag.starts_with("masked=") => safe,
        _ => line,
    }
}

/// What changed between the screen an approval was given for and the screen up now: the lines that
/// went, then the lines that came, each in the order it stands.
pub fn screen_change(approved: &[String], now: &[String]) -> (Vec<String>, Vec<String>) {
    let mut left = approved.to_vec();
    let mut came = Vec::new();
    for line in now {
        match left.iter().position(|kept| kept == line) {
            Some(at) => {
                left.remove(at);
            }
            None => came.push(line.clone()),
        }
    }
    (left, came)
}

/// HMAC-SHA256-authenticated, single-use receipt proving a human operator approved one exact
/// action. Bound to `action_digest`, `package`, `control_epoch`, an expiry, and `screen_digest`:
/// the screen the gate judged when it asked. Empty on a receipt minted before that, or for a card
/// that was never shown a screen; such a receipt is refused rather than pressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub receipt_id: String,
    pub card_id: String,
    pub action_digest: String,
    pub package: String,
    pub control_epoch: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub mac_b64url: String,
    /// [`ApprovalBroker::screen_digest`] of the screen approved. Absent on a receipt from before.
    #[serde(default)]
    pub screen_digest: String,
}

/// Unforgeable proof that an [`ApprovalReceipt`] passed MAC, binding, epoch, expiry and
/// single-use checks. Only [`ApprovalBroker::verify_and_consume_receipt_at`] can construct it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApprovalReceipt {
    receipt_id: String,
    card_id: String,
    action_digest: String,
    package: String,
    control_epoch: u64,
}

impl VerifiedApprovalReceipt {
    pub fn receipt_id(&self) -> &str {
        &self.receipt_id
    }
    pub fn card_id(&self) -> &str {
        &self.card_id
    }
    pub fn action_digest(&self) -> &str {
        &self.action_digest
    }
    pub fn package(&self) -> &str {
        &self.package
    }
    pub fn control_epoch(&self) -> u64 {
        self.control_epoch
    }
}

fn receipt_mac_parts(r: &ApprovalReceipt) -> Vec<Vec<u8>> {
    let mut parts: Vec<Vec<u8>> = vec![b"agent-android.approval-receipt.v1\0".to_vec()];
    for field in [
        r.receipt_id.as_str(),
        r.card_id.as_str(),
        r.action_digest.as_str(),
        &r.package.trim().to_ascii_lowercase(),
    ] {
        parts.push((field.len() as u64).to_be_bytes().to_vec());
        parts.push(field.as_bytes().to_vec());
    }
    parts.push(r.control_epoch.to_be_bytes().to_vec());
    parts.push(r.issued_at_ms.to_be_bytes().to_vec());
    parts.push(r.expires_at_ms.to_be_bytes().to_vec());
    // The screen is part of what was approved: a receipt with the digest swapped does not pass.
    parts.push((r.screen_digest.len() as u64).to_be_bytes().to_vec());
    parts.push(r.screen_digest.as_bytes().to_vec());
    parts
}

fn compute_receipt_mac(key: &[u8], r: &ApprovalReceipt) -> [u8; 32] {
    let parts = receipt_mac_parts(r);
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    hmac_sha256(key, &refs)
}

fn fresh_random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out
}

impl ApprovalBroker {
    fn receipt_key_locked(st: &mut BrokerState) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        if let Some(key) = st
            .receipt_mac_key_b64url
            .as_deref()
            .and_then(|k| b64.decode(k).ok())
            .filter(|k| k.len() == 32)
        {
            return key;
        }
        let key = fresh_random_32();
        st.receipt_mac_key_b64url = Some(b64.encode(key));
        key.to_vec()
    }

    /// The screen the gate judged last time it was asked, so a receipt minted by hand for that ask
    /// is of the same screen.
    pub fn last_asked_screen(&self) -> Option<Vec<String>> {
        let last = self
            .last_asked_screen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        last.clone()
    }

    pub fn remember_last_screen(&self, shown: &[String]) {
        let mut last = self
            .last_asked_screen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *last = Some(shown.to_vec());
    }

    /// Keep an opaque equality tag for masked lines. It is used only when comparing old and new
    /// screens, and is never sent as part of a refusal or shown on a card.
    pub(crate) fn comparison_screen(&self, shown: &[String]) -> Vec<String> {
        let mut safe = masked_screen(shown);
        for (original, safe) in shown.iter().zip(&mut safe) {
            if original != safe {
                safe.push('\u{1f}');
                safe.push_str("masked=");
                safe.push_str(&self.keyed_digest(original.as_bytes()));
            }
        }
        safe
    }

    /// Remember the screen a pending or decided card was asked on. A card that already has a
    /// screen keeps it. Returns the digest now on the card.
    pub fn remember_screen(&self, card_id: &str, shown: &[String]) -> String {
        let digest = self.screen_digest(shown);
        let safe = self.comparison_screen(shown);
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let Some(card) = st.cards.get_mut(card_id) else {
            return String::new();
        };
        if card.screen_digest.is_empty() {
            card.screen_digest.clone_from(&digest);
        }
        let kept = card.screen_digest.clone();
        if kept == digest {
            st.shown_screens.insert(kept.clone(), safe);
        }
        let _ = self.persist_to_disk_locked(&st);
        kept
    }

    /// Remember the screen lines a card was asked on, so a press that does not match can name
    /// what changed. The digest on the card is unchanged.
    pub(crate) fn note_press_screen(
        &self,
        card_id: &str,
        shown: &[String],
        picture: crate::service::approval_picture::ApprovalPicture,
    ) {
        // Before the gate below: the key is read under it.
        let of_shown = self.press_screen_digest(shown, &picture);
        let safe = self.comparison_screen(shown);
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let Some(digest) = st.cards.get(card_id).map(|card| card.screen_digest.clone()) else {
            return;
        };
        if digest != of_shown {
            return;
        }
        // Lines of cards that can no longer back a receipt are dropped.
        let now_ms = now_epoch_ms();
        let BrokerState {
            cards,
            shown_screens,
            approval_pictures,
            ..
        } = &mut *st;
        let keeps = |kept: &String| {
            cards.values().any(|c| c.screen_digest == *kept && !c.is_expired_at(now_ms))
        };
        shown_screens.retain(|kept, _| keeps(kept));
        approval_pictures.retain(|kept, _| keeps(kept));
        approval_pictures.insert(digest.clone(), picture);
        shown_screens.insert(digest, safe);
        let _ = self.persist_to_disk_locked(&st);
    }

    pub(crate) fn approval_picture_for(
        &self,
        digest: &str,
    ) -> Option<crate::service::approval_picture::ApprovalPicture> {
        let _gate = self.acquire_disk_gate().ok()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        st.approval_pictures.get(digest).cloned()
    }

    /// Track distinct approvals that missed their screen. With no failed approval this is an
    /// observation on a request for a card, including while card creation is suppressed.
    pub(crate) fn wait_for_stable_screen(
        &self,
        action_digest: &str,
        screen_digest: &str,
        failed_receipt: Option<&str>,
    ) -> CoreResult<bool> {
        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let now = now_epoch_ms();
        st.unstable_screens
            .retain(|_, entry| now.saturating_sub(entry.observed_at) < SCREEN_HISTORY_MS);
        if let Some(entry) = st.unstable_screens.get_mut(action_digest) {
            let new_picture = screen_digest != entry.latest_digest;
            entry.observe(screen_digest, now);
            if failed_receipt.is_some_and(|receipt| new_picture || receipt != entry.first_receipt) {
                entry.quiet_required = true;
            }
            let blocked =
                entry.quiet_required && now.saturating_sub(entry.changed_at) < SCREEN_STABLE_MS;
            if entry.quiet_required && !blocked {
                st.unstable_screens.remove(action_digest);
            }
            self.persist_to_disk_locked(&st)?;
            return Ok(blocked);
        }
        if let Some(receipt) = failed_receipt {
            st.unstable_screens.insert(
                action_digest.to_string(),
                ScreenInstability {
                    first_receipt: receipt.to_string(),
                    quiet_required: false,
                    latest_digest: screen_digest.to_string(),
                    changed_at: now,
                    observed_at: now,
                },
            );
            self.persist_to_disk_locked(&st)?;
        }
        Ok(false)
    }

    pub(crate) fn clear_screen_instability(&self, action_digest: &str) {
        let Ok(_gate) = self.acquire_disk_gate() else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        if st.unstable_screens.remove(action_digest).is_some() {
            let _ = self.persist_to_disk_locked(&st);
        }
    }

    /// The screen lines remembered for `digest`, if this broker still has them.
    pub fn shown_for(&self, digest: &str) -> Option<Vec<String>> {
        self.comparison_screen_for(digest).map(|rows| {
            rows.into_iter()
                .map(|line| drop_comparison_tag(&line).to_owned())
                .collect()
        })
    }

    pub(crate) fn comparison_screen_for(&self, digest: &str) -> Option<Vec<String>> {
        let _gate = self.acquire_disk_gate().ok();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        st.shown_screens
            .get(digest)
            .map(|lines| masked_screen(lines))
    }

    /// Convert an operator-approved card into a single-use, HMAC-bound [`ApprovalReceipt`].
    ///
    /// The card must be `Decided` with an allow decision and unexpired; it is transitioned to
    /// `Consumed` so the same human decision can never back two actions. The receipt carries the
    /// screen the card was asked on.
    pub fn issue_receipt_for_card(
        &self,
        card_id: &str,
        package: &str,
        control_epoch: u64,
    ) -> CoreResult<ApprovalReceipt> {
        self.issue_receipt_for_card_at(card_id, package, control_epoch, now_epoch_ms())
    }

    pub fn issue_receipt_for_card_at(
        &self,
        card_id: &str,
        package: &str,
        control_epoch: u64,
        now_ms: u64,
    ) -> CoreResult<ApprovalReceipt> {
        let package = package.trim().to_ascii_lowercase();
        if package.is_empty() {
            return Err(CoreError::policy(
                "APPROVAL_RECEIPT_INVALID",
                "Approval receipts must be bound to a known target package.",
            ));
        }
        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let card = st.cards.get_mut(card_id).ok_or_else(|| {
            CoreError::policy(
                "APPROVAL_NOT_FOUND",
                format!("Approval card {card_id:?} does not exist."),
            )
        })?;
        match card.status {
            ApprovalCardStatus::Decided => {}
            ApprovalCardStatus::Pending => {
                return Err(CoreError::policy(
                    "APPROVAL_PENDING",
                    format!("Approval card {card_id:?} is still awaiting human decision."),
                ));
            }
            ApprovalCardStatus::Consumed => {
                return Err(CoreError::policy(
                    "APPROVAL_ALREADY_CONSUMED",
                    format!("Approval card {card_id:?} has already been consumed (single-use)."),
                ));
            }
            ApprovalCardStatus::Expired => {
                return Err(CoreError::policy(
                    "APPROVAL_EXPIRED",
                    format!("Approval card {card_id:?} expired and auto-denied (fail-closed)."),
                ));
            }
        }
        let decision = card.decision.unwrap_or(ApprovalDecisionKind::Deny);
        if !decision.is_allow() {
            return Err(CoreError::policy(
                if decision == ApprovalDecisionKind::TakeOver {
                    "APPROVAL_TAKEOVER"
                } else {
                    "APPROVAL_DENIED"
                },
                format!("Approval card {card_id:?} was not approved ({decision:?})."),
            ));
        }
        if card.is_expired_at(now_ms) {
            card.status = ApprovalCardStatus::Expired;
            card.decision = Some(ApprovalDecisionKind::Deny);
            self.persist_to_disk_locked(&st)?;
            return Err(CoreError::policy(
                "APPROVAL_EXPIRED",
                format!("Approval card {card_id:?} expired before a receipt was minted."),
            ));
        }
        card.status = ApprovalCardStatus::Consumed;
        let action_digest = approval_action_digest(&card.binding, &package);
        let screen_digest = card.screen_digest.clone();
        let expires_at_ms = card
            .expires_at_ms
            .min(now_ms.saturating_add(DEFAULT_APPROVAL_RECEIPT_TTL_SECS * 1000));
        let mut receipt = ApprovalReceipt {
            receipt_id: format!("rcpt_{}", uuid::Uuid::new_v4().simple()),
            card_id: card_id.to_string(),
            action_digest,
            package,
            control_epoch,
            issued_at_ms: now_ms,
            expires_at_ms,
            mac_b64url: String::new(),
            screen_digest,
        };
        let key = Self::receipt_key_locked(&mut st);
        receipt.mac_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(compute_receipt_mac(&key, &receipt));
        self.persist_to_disk_locked(&st)?;
        Ok(receipt)
    }

    /// Verify and atomically consume an [`ApprovalReceipt`] for one exact action.
    ///
    /// Fails closed with `APPROVAL_RECEIPT_FORGED` (bad MAC), `APPROVAL_RECEIPT_REPLAYED`,
    /// `APPROVAL_RECEIPT_EXPIRED`, `APPROVAL_RECEIPT_BINDING_MISMATCH` (action digest / package),
    /// or `APPROVAL_RECEIPT_EPOCH_MISMATCH` (estop / pause / lease epoch changed). Any
    /// authentic-but-misused receipt is burned so it cannot be probed or retried.
    pub fn verify_and_consume_receipt(
        &self,
        receipt: &ApprovalReceipt,
        expected_action_digest: &str,
        expected_package: &str,
        current_control_epoch: u64,
    ) -> CoreResult<VerifiedApprovalReceipt> {
        self.verify_and_consume_receipt_at(
            receipt,
            expected_action_digest,
            expected_package,
            current_control_epoch,
            now_epoch_ms(),
        )
    }

    pub fn verify_and_consume_receipt_at(
        &self,
        receipt: &ApprovalReceipt,
        expected_action_digest: &str,
        expected_package: &str,
        current_control_epoch: u64,
        now_ms: u64,
    ) -> CoreResult<VerifiedApprovalReceipt> {
        self.check_receipt_at(
            receipt,
            expected_action_digest,
            expected_package,
            current_control_epoch,
            now_ms,
            true,
        )
    }

    // Only a genuine, live receipt for this action can affect its screen stability history.
    pub(crate) fn check_receipt_before_screen_mismatch(
        &self,
        receipt: &ApprovalReceipt,
        action_digest: &str,
        package: &str,
        epoch: u64,
    ) -> CoreResult<()> {
        self.check_receipt_at(
            receipt,
            action_digest,
            package,
            epoch,
            now_epoch_ms(),
            false,
        )
        .map(drop)
    }

    fn check_receipt_at(
        &self,
        receipt: &ApprovalReceipt,
        expected_action_digest: &str,
        expected_package: &str,
        current_control_epoch: u64,
        now_ms: u64,
        consume: bool,
    ) -> CoreResult<VerifiedApprovalReceipt> {
        let _gate = self.acquire_disk_gate()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_from_disk_locked(&mut st);
        let Some(key) = st
            .receipt_mac_key_b64url
            .as_deref()
            .and_then(|k| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(k)
                    .ok()
            })
            .filter(|k| k.len() == 32)
        else {
            return Err(CoreError::policy(
                "APPROVAL_RECEIPT_FORGED",
                "No approval receipt key exists; receipt cannot be authentic.",
            ));
        };
        let presented = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(receipt.mac_b64url.trim())
            .unwrap_or_default();
        if !constant_time_eq(&presented, &compute_receipt_mac(&key, receipt)) {
            return Err(CoreError::policy(
                "APPROVAL_RECEIPT_FORGED",
                "Approval receipt MAC verification failed (forged or tampered receipt).",
            ));
        }
        st.consumed_receipts.retain(|_, exp| *exp > now_ms);
        if st.consumed_receipts.contains_key(&receipt.receipt_id) {
            return Err(CoreError::policy(
                "APPROVAL_RECEIPT_REPLAYED",
                "Approval receipt has already been consumed (single-use).",
            ));
        }
        if now_ms >= receipt.expires_at_ms {
            return Err(CoreError::policy(
                "APPROVAL_RECEIPT_EXPIRED",
                "Approval receipt has expired.",
            ));
        }
        // Authentic and fresh: burn it now so any mismatch below cannot be retried.
        if consume {
            st.consumed_receipts
                .insert(receipt.receipt_id.clone(), receipt.expires_at_ms);
            self.persist_to_disk_locked(&st)?;
        }
        let pkg_ok = receipt
            .package
            .eq_ignore_ascii_case(expected_package.trim());
        if !constant_time_eq(
            receipt.action_digest.as_bytes(),
            expected_action_digest.as_bytes(),
        ) || !pkg_ok
        {
            return Err(policy_with_hint_and_details(
                "APPROVAL_RECEIPT_BINDING_MISMATCH",
                "Approval receipt is bound to a different action or package.",
                Some("Request a fresh approval for the exact action.".into()),
                serde_json::json!({
                    "receipt_id": receipt.receipt_id,
                    "package_matches": pkg_ok,
                }),
            ));
        }
        if receipt.control_epoch != current_control_epoch {
            return Err(CoreError::policy_with_details(
                "APPROVAL_RECEIPT_EPOCH_MISMATCH",
                "Approval receipt was minted under a different control epoch (estop/pause/lease changed).",
                serde_json::json!({
                    "receipt_epoch": receipt.control_epoch,
                    "current_epoch": current_control_epoch,
                }),
            ));
        }
        Ok(VerifiedApprovalReceipt {
            receipt_id: receipt.receipt_id.clone(),
            card_id: receipt.card_id.clone(),
            action_digest: receipt.action_digest.clone(),
            package: receipt.package.clone(),
            control_epoch: receipt.control_epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RP: &str = "agent-android.local";
    const ORIGIN: &str = "http://localhost:7681";

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex32(hex: &str) -> [u8; 32] {
        hex_to_bytes(hex).try_into().unwrap()
    }

    /// Test-only deterministic secret scalar (never used by production code).
    fn test_scalar(seed: &str) -> U256 {
        let c = p256_curve();
        let d =
            c.fq.reduce_once(&u256_from_be(&Sha256::digest(seed.as_bytes()).into()));
        assert!(!u256_is_zero(&d));
        d
    }

    fn base_mul(k: &U256) -> (U256, U256) {
        let c = p256_curve();
        c.to_affine(&c.mul_add(k, &c.g, &[0; 4], &c.g)).unwrap()
    }

    fn test_public_key(d: &U256) -> P256PublicKey {
        let (x, y) = base_mul(d);
        P256PublicKey::from_affine_coordinates(&u256_to_be(&x), &u256_to_be(&y)).unwrap()
    }

    /// Test-only ECDSA signer with an explicit nonce `k`: `s = k^-1 (e + r d) mod n`.
    fn sign_with_k(d: &U256, k: &U256, msg: &[u8]) -> ([u8; 32], [u8; 32]) {
        let c = p256_curve();
        let fq = &c.fq;
        let e = fq.reduce_once(&u256_from_be(&Sha256::digest(msg).into()));
        let r = fq.reduce_once(&base_mul(k).0);
        let rd = fq.mul(&fq.to_mont(&r), &fq.to_mont(d));
        let sum = fq.add(&fq.to_mont(&e), &rd);
        let s = fq.from_mont(&fq.mul(&fq.inv(&fq.to_mont(k)), &sum));
        (u256_to_be(&r), u256_to_be(&s))
    }

    fn sign_raw(d: &U256, msg: &[u8]) -> Vec<u8> {
        let mut seed = u256_to_be(d).to_vec();
        seed.extend_from_slice(msg);
        let k = p256_curve()
            .fq
            .reduce_once(&u256_from_be(&Sha256::digest(&seed).into()));
        let (r, s) = sign_with_k(d, &k, msg);
        [r.as_slice(), s.as_slice()].concat()
    }

    fn der_int(v: &[u8]) -> Vec<u8> {
        let mut digits: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
        if digits.is_empty() || digits[0] & 0x80 != 0 {
            digits.insert(0, 0);
        }
        let mut out = vec![0x02, digits.len() as u8];
        out.extend_from_slice(&digits);
        out
    }

    fn der_sig(raw: &[u8]) -> Vec<u8> {
        let body = [der_int(&raw[..32]), der_int(&raw[32..])].concat();
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    /// Negate `s` (`s' = n - s`) producing the malleated twin signature.
    fn flip_s(raw: &[u8]) -> Vec<u8> {
        let n = p256_curve().n;
        let s: [u8; 32] = raw[32..].try_into().unwrap();
        let flipped = sub_raw(&n, &u256_from_be(&s)).0;
        [&raw[..32], u256_to_be(&flipped).as_slice()].concat()
    }

    fn is_high_s(raw: &[u8]) -> bool {
        let s: [u8; 32] = raw[32..].try_into().unwrap();
        u256_lt(&p256_curve().half_n, &u256_from_be(&s))
    }

    fn auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&sign_count.to_be_bytes());
        ad
    }

    fn client_data(challenge_b64url: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge_b64url,
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn signed_payload(ad: &[u8], cd: &[u8]) -> Vec<u8> {
        [ad, Sha256::digest(cd).as_slice()].concat()
    }

    fn cose_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
        let mut k = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        k.extend_from_slice(x);
        k.extend_from_slice(&[0x22, 0x58, 0x20]);
        k.extend_from_slice(y);
        k
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_assertion(
        d: &U256,
        rp_id: &str,
        challenge: &PasskeyChallenge,
        credential_id: &str,
        origin: &str,
        flags: u8,
        sign_count: u32,
        der: bool,
    ) -> PasskeyAssertion {
        let ad = auth_data(rp_id, flags, sign_count);
        let cd = client_data(&challenge.challenge_b64url, origin);
        let raw = sign_raw(d, &signed_payload(&ad, &cd));
        let sig = if der { der_sig(&raw) } else { raw };
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        PasskeyAssertion {
            challenge_id: challenge.challenge_id.clone(),
            credential_id: credential_id.to_string(),
            authenticator_data_b64url: b64.encode(&ad),
            client_data_json_b64url: b64.encode(&cd),
            signature_b64url: b64.encode(&sig),
        }
    }

    fn register_test_passkey(broker: &ApprovalBroker, seed: &str, credential_id: &str) -> U256 {
        let d = test_scalar(seed);
        let pk = test_public_key(&d);
        let cred = PasskeyCredential::from_uncompressed_sec1(
            credential_id,
            RP,
            &pk.to_sec1_uncompressed(),
            Some("Hardware Passkey".into()),
        )
        .unwrap();
        broker.register_passkey(cred);
        d
    }

    #[test]
    fn canonical_args_digest_is_key_order_invariant() {
        let a = json!({"b": 2, "a": {"y": true, "x": [1, 2]}});
        let b = json!({"a": {"x": [1, 2], "y": true}, "b": 2});
        assert_eq!(canonical_json_bytes(&a), canonical_json_bytes(&b));
        let c = json!({"a": {"x": [2, 1], "y": true}, "b": 2});
        assert_ne!(canonical_json_bytes(&a), canonical_json_bytes(&c));
    }

    #[test]
    fn single_use_approval_and_binding_mismatch_protection() {
        let broker = ApprovalBroker::new("agent-android.local");
        let args = json!({"x": 120, "y": 340, "label": "Pay Now"});
        let t0 = 1_700_000_000_000;
        let card = broker.request_approval_at(
            "sess-1",
            "serial-1",
            "lease-1",
            "tap",
            &args,
            "Approve tap on Pay Now",
            None,
            false,
            t0,
        );
        assert_eq!(card.expires_at_ms - card.created_at_ms, 60_000);
        assert_eq!(broker.list_pending_at(t0 + 1_000).len(), 1);

        let decided = broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "alice",
                None,
                t0 + 5_000,
            )
            .unwrap();
        assert_eq!(decided.status, ApprovalCardStatus::Decided);
        let token = decided.approval_token.clone().unwrap();
        assert!(token.starts_with("apr_"));

        // Tampered args must be rejected
        let tampered_args = json!({"x": 999, "y": 340, "label": "Pay Now"});
        let err = broker
            .enforce_approval_at(
                &card.card_id,
                "sess-1",
                "serial-1",
                "lease-1",
                "tap",
                &tampered_args,
                t0 + 6_000,
            )
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_BINDING_MISMATCH");

        // Mismatched device/session must be rejected
        let dev_err = broker
            .enforce_approval_at(
                &card.card_id,
                "sess-1",
                "serial-OTHER",
                "lease-1",
                "tap",
                &args,
                t0 + 6_000,
            )
            .unwrap_err();
        assert_eq!(dev_err.code(), "APPROVAL_BINDING_MISMATCH");

        let sess_err = broker
            .enforce_approval_at(
                &card.card_id,
                "sess-OTHER",
                "serial-1",
                "lease-1",
                "tap",
                &args,
                t0 + 6_000,
            )
            .unwrap_err();
        assert_eq!(sess_err.code(), "APPROVAL_BINDING_MISMATCH");

        // Exact token + binding succeeds once
        let outcome = broker
            .consume_token_at(
                &token,
                "sess-1",
                "serial-1",
                "lease-1",
                "tap",
                &args,
                t0 + 6_000,
            )
            .unwrap();
        assert_eq!(outcome.decision, ApprovalDecisionKind::AllowOnce);
        assert!(outcome.consumed);

        // Replay via card_id or token must fail
        let replay = broker
            .enforce_approval_at(
                &card.card_id,
                "sess-1",
                "serial-1",
                "lease-1",
                "tap",
                &args,
                t0 + 7_000,
            )
            .unwrap_err();
        assert_eq!(replay.code(), "APPROVAL_ALREADY_CONSUMED");

        let token_replay = broker
            .consume_token_at(
                &token,
                "sess-1",
                "serial-1",
                "lease-1",
                "tap",
                &args,
                t0 + 7_000,
            )
            .unwrap_err();
        assert_eq!(token_replay.code(), "APPROVAL_ALREADY_CONSUMED");
    }

    #[test]
    fn disk_persistence_uses_0600_and_syncs_across_instances() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(APPROVALS_FILENAME);
        let b1 = ApprovalBroker::new("agent-android.local").with_disk_path(path.clone());
        let b2 = ApprovalBroker::new("agent-android.local").with_disk_path(path.clone());

        let args = json!({"x": 10, "y": 20});
        let t0 = 1_700_000_000_000;
        let card = b1.request_approval_at(
            "sess-1", "dev-1", "lease-1", "tap", &args, "tap", None, false, t0,
        );
        assert_eq!(b2.list_pending_at(t0 + 100).len(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        b2.decide_at(
            &card.card_id,
            ApprovalDecisionKind::AllowOnce,
            "human",
            None,
            t0 + 200,
        )
        .unwrap();

        let out = b1
            .enforce_approval_at(
                &card.card_id,
                "sess-1",
                "dev-1",
                "lease-1",
                "tap",
                &args,
                t0 + 300,
            )
            .unwrap();
        assert!(out.consumed);
    }

    #[test]
    fn expired_card_auto_fails_closed_to_deny() {
        let broker = ApprovalBroker::new("agent-android.local");
        let args = json!({"label": "Delete Account"});
        let t0 = 1_700_000_000_000;
        let card = broker.request_approval_at(
            "sess-1",
            "serial-1",
            "lease-1",
            "tap",
            &args,
            "Delete Account",
            Some(60),
            false,
            t0,
        );

        let err = broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "alice",
                None,
                t0 + 60_000,
            )
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_EXPIRED");

        let refreshed = broker.get_card_at(&card.card_id, t0 + 60_001).unwrap();
        assert_eq!(refreshed.status, ApprovalCardStatus::Expired);
        assert_eq!(refreshed.decision, Some(ApprovalDecisionKind::Deny));

        let enforce_err = broker
            .enforce_approval_at(
                &card.card_id,
                "sess-1",
                "serial-1",
                "lease-1",
                "tap",
                &args,
                t0 + 60_001,
            )
            .unwrap_err();
        assert_eq!(enforce_err.code(), "APPROVAL_EXPIRED");
    }

    #[test]
    fn allow_task_allow_always_and_takeover_decisions() {
        let broker = ApprovalBroker::new("agent-android.local");
        let t0 = 1_700_000_000_000;
        let args = json!({"text": "hello"});

        let c1 = broker.request_approval_at(
            "sess-A",
            "dev-1",
            "lease-1",
            "type_text",
            &args,
            "type",
            None,
            false,
            t0,
        );
        broker
            .decide_at(
                &c1.card_id,
                ApprovalDecisionKind::AllowTask,
                "op",
                None,
                t0 + 100,
            )
            .unwrap();
        assert_eq!(
            broker.check_preapproved("sess-A", "dev-1", "type_text"),
            Some(ApprovalDecisionKind::AllowTask)
        );
        assert_eq!(
            broker.check_preapproved("sess-B", "dev-1", "type_text"),
            None
        );

        let c2 = broker.request_approval_at(
            "sess-B", "dev-1", "lease-2", "tap", &args, "tap", None, false, t0,
        );
        broker
            .decide_at(
                &c2.card_id,
                ApprovalDecisionKind::AllowAlways,
                "op",
                None,
                t0 + 100,
            )
            .unwrap();
        assert_eq!(
            broker.check_preapproved("sess-C", "dev-1", "tap"),
            Some(ApprovalDecisionKind::AllowAlways)
        );

        let c3 = broker.request_approval_at(
            "sess-A", "dev-1", "lease-3", "tap", &args, "takeover", None, false, t0,
        );
        broker
            .decide_at(
                &c3.card_id,
                ApprovalDecisionKind::TakeOver,
                "op",
                None,
                t0 + 100,
            )
            .unwrap();
        let err = broker
            .enforce_approval_at(
                &c3.card_id,
                "sess-A",
                "dev-1",
                "lease-3",
                "tap",
                &args,
                t0 + 200,
            )
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_TAKEOVER");
    }

    #[test]
    fn p256_curve_constants_and_group_order_are_consistent() {
        let c = p256_curve();
        let gx = u256_from_hex(P256_GX_HEX);
        let gy = u256_from_hex(P256_GY_HEX);
        assert!(c.is_on_curve(&gx, &gy));
        assert!(!c.is_on_curve(&gx, &c.fp.add(&gy, &[1, 0, 0, 0])));
        // n * G = O and (n - 1) * G = -G
        let n_g = c.mul_add(&c.n, &c.g, &[0; 4], &c.g);
        assert!(P256Curve::is_infinity(&n_g));
        let (nm1, _) = sub_raw(&c.n, &[1, 0, 0, 0]);
        let (x, y) = base_mul(&nm1);
        assert_eq!(x, gx);
        assert_eq!(y, sub_raw(&c.fp.m, &gy).0);
        // 2G via doubling equals G + G via the addition formula's doubling fallback.
        let two = base_mul(&[2, 0, 0, 0]);
        assert_eq!(c.to_affine(&c.add(&c.g, &c.g)).unwrap(), two);
        assert!(c.is_on_curve(&two.0, &two.1));
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rfc6979_a25_p256_sha256_vectors_verify_and_reproduce() {
        // RFC 6979 Appendix A.2.5 (ECDSA, 256 bits, prime field) with SHA-256.
        let d = u256_from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let pk = test_public_key(&d);
        assert_eq!(
            pk.x(),
            &hex32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
        );
        assert_eq!(
            pk.y(),
            &hex32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
        );
        let vectors = [
            (
                b"sample".as_slice(),
                "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
            ),
            (
                b"test".as_slice(),
                "d16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0",
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
                "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
            ),
        ];
        for (msg, k_hex, r_hex, s_hex) in vectors {
            let raw = [hex_to_bytes(r_hex), hex_to_bytes(s_hex)].concat();
            verify_p256_ecdsa_sha256(&pk, msg, &raw, false).unwrap();
            verify_p256_ecdsa_sha256(&pk, msg, &der_sig(&raw), false).unwrap();
            let (r, s) = sign_with_k(&d, &u256_from_hex(k_hex), msg);
            assert_eq!((r, s), (hex32(r_hex), hex32(s_hex)));
            assert_eq!(
                verify_p256_ecdsa_sha256(&pk, b"tampered", &raw, false)
                    .unwrap_err()
                    .code(),
                "PASSKEY_SIGNATURE_INVALID"
            );
        }
        // "sample" has high-S (0xf7cb.. > n/2): strict low-S mode must refuse it, accept its twin.
        let sample = [hex_to_bytes(vectors[0].2), hex_to_bytes(vectors[0].3)].concat();
        assert!(is_high_s(&sample));
        assert_eq!(
            verify_p256_ecdsa_sha256(&pk, b"sample", &sample, true)
                .unwrap_err()
                .code(),
            "PASSKEY_SIGNATURE_HIGH_S"
        );
        verify_p256_ecdsa_sha256(&pk, b"sample", &flip_s(&sample), true).unwrap();
    }

    #[test]
    fn openssl_generated_der_vector_verifies_and_rejects_tampering() {
        // Independently generated with `openssl dgst -sha256 -sign` (prime256v1).
        let pk = P256PublicKey::from_sec1_uncompressed(&hex_to_bytes(
            "048342afe0c2b275af2cc42bdc7dd7fa4e92f9b7b54b6ec39d113ce70de4157ca0f43e8dcbc7db21502c04387b11f1ecdfbac3239165119afcfc983e11b647a207",
        ))
        .unwrap();
        let msg = b"agent-android openssl p256 vector";
        let der = hex_to_bytes(
            "3046022100fdca19115c0417a6a4a5bd9a117f1f8965d2f9678de6dc5e1365ac71da056f75022100f3d5c2b50f2d42089379118382a9767386bcfd10e81468a565173a13570e9050",
        );
        let (r, s, enc) = parse_es256_signature(&der).unwrap();
        assert_eq!(enc, Es256SignatureEncoding::Der);
        verify_p256_ecdsa_sha256(&pk, msg, &der, false).unwrap();
        let raw = [r.as_slice(), s.as_slice()].concat();
        verify_p256_ecdsa_sha256(&pk, msg, &raw, false).unwrap();
        assert!(is_high_s(&raw));
        assert_eq!(
            verify_p256_ecdsa_sha256(&pk, msg, &der, true)
                .unwrap_err()
                .code(),
            "PASSKEY_SIGNATURE_HIGH_S"
        );
        verify_p256_ecdsa_sha256(&pk, msg, &der_sig(&flip_s(&raw)), true).unwrap();

        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 1;
        assert!(verify_p256_ecdsa_sha256(&pk, &bad_msg, &der, false).is_err());
        let mut bad_r = raw.clone();
        bad_r[31] ^= 1;
        assert!(verify_p256_ecdsa_sha256(&pk, msg, &bad_r, false).is_err());
        let mut bad_s = raw.clone();
        bad_s[63] ^= 1;
        assert!(verify_p256_ecdsa_sha256(&pk, msg, &bad_s, false).is_err());
        let other = test_public_key(&test_scalar("other-key"));
        assert!(verify_p256_ecdsa_sha256(&other, msg, &der, false).is_err());
    }

    #[test]
    fn es256_signature_parser_is_strict_and_rejects_out_of_range_scalars() {
        let d = test_scalar("parser");
        let pk = test_public_key(&d);
        let raw = sign_raw(&d, b"msg");
        let der = der_sig(&raw);
        verify_p256_ecdsa_sha256(&pk, b"msg", &der, false).unwrap();

        // Trailing garbage, BER long-form length, negative and non-minimal INTEGERs.
        let mut trailing = der.clone();
        trailing.push(0);
        assert_eq!(
            parse_es256_signature(&trailing).unwrap_err().code(),
            "PASSKEY_SIGNATURE_MALFORMED"
        );
        let mut long_form = vec![0x30, 0x81, der[1]];
        long_form.extend_from_slice(&der[2..]);
        assert!(parse_es256_signature(&long_form).is_err());
        assert!(parse_es256_signature(&[0x30, 0x06, 0x02, 0x01, 0x85, 0x02, 0x01, 0x07]).is_err());
        assert!(
            parse_es256_signature(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x07]).is_err()
        );
        assert!(parse_es256_signature(&[0xab; 63]).is_err());
        assert!(parse_es256_signature(&[]).is_err());

        // r = 0, s = 0, s = n and r = n are all refused.
        let n = u256_to_be(&p256_curve().n);
        for bad in [
            [[0u8; 32].as_slice(), &raw[32..]].concat(),
            [&raw[..32], [0u8; 32].as_slice()].concat(),
            [&raw[..32], n.as_slice()].concat(),
            [n.as_slice(), &raw[32..]].concat(),
        ] {
            assert_eq!(
                verify_p256_ecdsa_sha256(&pk, b"msg", &bad, false)
                    .unwrap_err()
                    .code(),
                "PASSKEY_SIGNATURE_INVALID"
            );
        }
    }

    #[test]
    fn public_key_decoding_validates_sec1_and_cose_ec2() {
        let pk = test_public_key(&test_scalar("cose"));
        let sec1 = pk.to_sec1_uncompressed();
        assert_eq!(P256PublicKey::from_sec1_uncompressed(&sec1).unwrap(), pk);
        let mut off_curve = sec1;
        off_curve[64] ^= 1;
        assert_eq!(
            P256PublicKey::from_sec1_uncompressed(&off_curve)
                .unwrap_err()
                .code(),
            "INVALID_PASSKEY_PUBLIC_KEY"
        );
        let mut compressed = sec1;
        compressed[0] = 0x02;
        assert!(P256PublicKey::from_sec1_uncompressed(&compressed).is_err());
        assert!(P256PublicKey::from_affine_coordinates(&[0; 32], &[0; 32]).is_err());
        assert!(P256PublicKey::from_affine_coordinates(&[0xff; 32], pk.y()).is_err());

        let cose = cose_key(pk.x(), pk.y());
        assert_eq!(P256PublicKey::from_cose_ec2(&cose).unwrap(), pk);
        let cred = PasskeyCredential::from_cose_key("c", RP, &cose, None).unwrap();
        assert_eq!(cred.public_key().unwrap(), pk);

        let mut wrong_alg = cose.clone();
        wrong_alg[4] = 0x38; // -25 (ECDH-ES)
        wrong_alg.insert(5, 0x18);
        assert!(P256PublicKey::from_cose_ec2(&wrong_alg).is_err());
        let mut wrong_crv = cose.clone();
        wrong_crv[6] = 0x02; // P-384
        assert!(P256PublicKey::from_cose_ec2(&wrong_crv).is_err());
        let mut wrong_kty = cose.clone();
        wrong_kty[2] = 0x01; // OKP
        assert!(P256PublicKey::from_cose_ec2(&wrong_kty).is_err());
        let mut dup = cose.clone();
        dup[0] = 0xa6;
        dup.extend_from_slice(&[0x01, 0x02]);
        assert!(P256PublicKey::from_cose_ec2(&dup).is_err());
        let mut trailing = cose.clone();
        trailing.push(0x00);
        assert!(P256PublicKey::from_cose_ec2(&trailing).is_err());
        let mut indefinite = cose.clone();
        indefinite[0] = 0xbf;
        assert!(P256PublicKey::from_cose_ec2(&indefinite).is_err());
        assert!(P256PublicKey::from_cose_ec2(&cose[..cose.len() - 1]).is_err());
    }

    #[test]
    fn strict_loopback_origin_parser() {
        for ok in [
            "http://localhost",
            "http://localhost:7681",
            "https://127.0.0.1:443",
            "http://[::1]:8080",
        ] {
            assert!(is_strict_loopback_origin(ok), "{ok}");
        }
        for bad in [
            "http://localhost.evil.com",
            "http://evil.com",
            "http://127.0.0.1:8080/path",
            "http://user@localhost",
            "ftp://localhost",
            "http://localhost:0",
            "http://localhost:070",
            "http://localhost:99999",
            "http://localhost:",
            "localhost:8080",
            "http://127.0.0.2",
            "http://[::1]evil",
            "null",
            "",
        ] {
            assert!(!is_strict_loopback_origin(bad), "{bad}");
        }
    }

    #[test]
    fn webauthn_assertion_from_independent_python_signer_verifies() {
        // Generated with Python `cryptography` (SECP256R1, ECDSA-SHA256, DER) — independent signer.
        let pk = P256PublicKey::from_sec1_uncompressed(&hex_to_bytes(
            "04bd7c73b88b2e9b4ceda62022b2da8be13193a5b56edc26e7df7842e24cd0b5eb0605ada7bda83ac6a2b80d7e314040fa47ff16b83bac85cedb014451bb7ce71a",
        ))
        .unwrap();
        let challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let cd = br#"{"type":"webauthn.get","challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","origin":"http://localhost:8787","crossOrigin":false}"#;
        let ad = hex_to_bytes(
            "49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000007",
        );
        let sig = hex_to_bytes(
            "3045022100a2064aa139805a73d73b3ce8d87a54382d840283804f5bf95d931028ac5df5d602200080d1d1c85104b1552ce8b53d097bfa3608e950166485a6009574d888dfdf08",
        );
        let origins: Vec<String> = Vec::new();
        let mut expect = WebAuthnAssertionExpectations {
            rp_id: "localhost",
            expected_challenge_b64url: challenge,
            allowed_origins: &origins,
            require_user_verification: true,
            stored_sign_count: 6,
        };
        let report = verify_webauthn_es256_assertion(&pk, &ad, cd, &sig, &expect, false).unwrap();
        assert_eq!(report.sign_count, 7);
        assert!(report.user_present && report.user_verified);
        assert_eq!(report.origin, "http://localhost:8787");
        assert_eq!(report.signature_encoding, Es256SignatureEncoding::Der);

        expect.stored_sign_count = 7;
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad, cd, &sig, &expect, false)
                .unwrap_err()
                .code(),
            "PASSKEY_SIGN_COUNT_ROLLBACK"
        );
        expect.stored_sign_count = 6;
        let pinned = vec!["https://approve.example".to_string()];
        expect.allowed_origins = &pinned;
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad, cd, &sig, &expect, false)
                .unwrap_err()
                .code(),
            "PASSKEY_ORIGIN_MISMATCH"
        );
        expect.allowed_origins = &origins;
        expect.rp_id = "agent-android.local";
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad, cd, &sig, &expect, false)
                .unwrap_err()
                .code(),
            "PASSKEY_RP_ID_MISMATCH"
        );
    }

    #[test]
    fn webauthn_generated_keypair_tamper_matrix() {
        let d = test_scalar("webauthn-generated");
        let pk = test_public_key(&d);
        let challenge = "Y2hhbGxlbmdlLWJ5dGVzLWZvci10YW1wZXItbWF0cml4";
        let origins: Vec<String> = Vec::new();
        let expect = WebAuthnAssertionExpectations {
            rp_id: RP,
            expected_challenge_b64url: challenge,
            allowed_origins: &origins,
            require_user_verification: false,
            stored_sign_count: 0,
        };
        let check = |ad: &[u8], cd: &[u8], sig: &[u8]| {
            verify_webauthn_es256_assertion(&pk, ad, cd, sig, &expect, false)
        };
        let ad = auth_data(RP, WEBAUTHN_FLAG_UP, 0);
        let cd = client_data(challenge, ORIGIN);
        let raw = sign_raw(&d, &signed_payload(&ad, &cd));
        // signCount 0 with stored 0 is allowed (authenticator without counters).
        check(&ad, &cd, &raw).unwrap();
        check(&ad, &cd, &der_sig(&raw)).unwrap();

        // Malleated twin: both accepted by default, exactly the high-S one refused in strict mode.
        let twin = flip_s(&raw);
        check(&ad, &cd, &twin).unwrap();
        let (high, low) = if is_high_s(&raw) {
            (raw.clone(), twin)
        } else {
            (twin, raw.clone())
        };
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad, &cd, &high, &expect, true)
                .unwrap_err()
                .code(),
            "PASSKEY_SIGNATURE_HIGH_S"
        );
        verify_webauthn_es256_assertion(&pk, &ad, &cd, &low, &expect, true).unwrap();

        // Wrong signature / tampered authenticatorData flags (signature covers authData).
        let other = sign_raw(&test_scalar("someone-else"), &signed_payload(&ad, &cd));
        assert_eq!(
            check(&ad, &cd, &other).unwrap_err().code(),
            "PASSKEY_SIGNATURE_INVALID"
        );
        let mut ad_uv = ad.clone();
        ad_uv[32] |= WEBAUTHN_FLAG_UV;
        assert_eq!(
            check(&ad_uv, &cd, &raw).unwrap_err().code(),
            "PASSKEY_SIGNATURE_INVALID"
        );

        // Tampered challenge / origin are refused before signature checks.
        let cd_bad_ch = client_data("ZXZpbC1jaGFsbGVuZ2U", ORIGIN);
        let sig_bad_ch = sign_raw(&d, &signed_payload(&ad, &cd_bad_ch));
        assert_eq!(
            check(&ad, &cd_bad_ch, &sig_bad_ch).unwrap_err().code(),
            "PASSKEY_CHALLENGE_MISMATCH"
        );
        for origin in ["https://evil.example", "http://localhost.evil.com:7681"] {
            let cd_bad = client_data(challenge, origin);
            let sig_bad = sign_raw(&d, &signed_payload(&ad, &cd_bad));
            assert_eq!(
                check(&ad, &cd_bad, &sig_bad).unwrap_err().code(),
                "PASSKEY_ORIGIN_MISMATCH"
            );
        }
        let cross = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": true,
        }))
        .unwrap();
        let sig_cross = sign_raw(&d, &signed_payload(&ad, &cross));
        assert_eq!(
            check(&ad, &cross, &sig_cross).unwrap_err().code(),
            "PASSKEY_ORIGIN_MISMATCH"
        );
        let create = serde_json::to_vec(&json!({
            "type": "webauthn.create", "challenge": challenge, "origin": ORIGIN,
        }))
        .unwrap();
        assert_eq!(
            check(&ad, &create, &raw).unwrap_err().code(),
            "PASSKEY_INVALID_CLIENT_DATA"
        );

        // UP missing, UV required, BS without BE, wrong rpId, truncated authData.
        let ad_no_up = auth_data(RP, 0, 0);
        let sig_no_up = sign_raw(&d, &signed_payload(&ad_no_up, &cd));
        assert_eq!(
            check(&ad_no_up, &cd, &sig_no_up).unwrap_err().code(),
            "PASSKEY_USER_NOT_PRESENT"
        );
        let mut strict_uv = expect.clone();
        strict_uv.require_user_verification = true;
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad, &cd, &raw, &strict_uv, false)
                .unwrap_err()
                .code(),
            "PASSKEY_USER_NOT_VERIFIED"
        );
        let ad_bs = auth_data(RP, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_BS, 0);
        assert_eq!(
            check(&ad_bs, &cd, &raw).unwrap_err().code(),
            "PASSKEY_INVALID_AUTH_DATA"
        );
        let ad_rp = auth_data("evil.example", WEBAUTHN_FLAG_UP, 0);
        assert_eq!(
            check(&ad_rp, &cd, &raw).unwrap_err().code(),
            "PASSKEY_RP_ID_MISMATCH"
        );
        assert_eq!(
            check(&ad[..36], &cd, &raw).unwrap_err().code(),
            "PASSKEY_INVALID_AUTH_DATA"
        );

        // signCount rollback with a validly signed assertion.
        let ad5 = auth_data(RP, WEBAUTHN_FLAG_UP, 5);
        let sig5 = sign_raw(&d, &signed_payload(&ad5, &cd));
        let mut counted = expect.clone();
        counted.stored_sign_count = 5;
        assert_eq!(
            verify_webauthn_es256_assertion(&pk, &ad5, &cd, &sig5, &counted, false)
                .unwrap_err()
                .code(),
            "PASSKEY_SIGN_COUNT_ROLLBACK"
        );
        counted.stored_sign_count = 4;
        verify_webauthn_es256_assertion(&pk, &ad5, &cd, &sig5, &counted, false).unwrap();
    }

    #[test]
    fn default_approval_broker_uses_real_es256_and_fails_closed_on_garbage() {
        let broker = ApprovalBroker::new(RP);
        let d = register_test_passkey(&broker, "default-broker", "cred-default");
        let t0 = 1_700_000_000_000;
        let ch = broker.issue_passkey_challenge_at(None, Some(60), t0);
        let mut forged = build_signed_assertion(
            &d,
            RP,
            &ch,
            "cred-default",
            ORIGIN,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            1,
            true,
        );
        forged.signature_b64url =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xabu8; 64]);
        let err = broker
            .verify_passkey_assertion_at(&forged, t0 + 100)
            .unwrap_err();
        assert_eq!(err.code(), "PASSKEY_SIGNATURE_INVALID");

        // Challenge was not consumed by the failed attempt; a genuine assertion then succeeds.
        let good = build_signed_assertion(
            &d,
            RP,
            &ch,
            "cred-default",
            ORIGIN,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            1,
            true,
        );
        let receipt = broker.verify_passkey_assertion_at(&good, t0 + 200).unwrap();
        assert_eq!(receipt.sign_count, 1);

        // An explicitly injected fail-closed verifier still refuses everything.
        let locked =
            ApprovalBroker::new(RP).with_passkey_verifier(Arc::new(FailClosedEs256Verifier));
        let d2 = register_test_passkey(&locked, "locked", "cred-locked");
        let ch2 = locked.issue_passkey_challenge_at(None, Some(60), t0);
        let a2 = build_signed_assertion(
            &d2,
            RP,
            &ch2,
            "cred-locked",
            ORIGIN,
            WEBAUTHN_FLAG_UP,
            1,
            false,
        );
        assert_eq!(
            locked
                .verify_passkey_assertion_at(&a2, t0 + 100)
                .unwrap_err()
                .code(),
            "PASSKEY_VERIFIER_UNCONFIGURED"
        );
    }

    #[test]
    fn passkey_es256_verification_and_passkey_gated_approval() {
        let broker = ApprovalBroker::new(RP).with_require_user_verification(true);
        let d = register_test_passkey(&broker, "gated", "cred-1");

        let t0 = 1_700_000_000_000;
        let args = json!({"amount": 50000});
        let card = broker.request_approval_at(
            "sess-1",
            "dev-1",
            "lease-1",
            "tap",
            &args,
            "High-risk transfer",
            Some(60),
            true,
            t0,
        );
        let challenge_id = card.passkey_challenge_id.clone().unwrap();

        let missing = broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "op",
                None,
                t0 + 100,
            )
            .unwrap_err();
        assert_eq!(missing.code(), "PASSKEY_REQUIRED");

        let challenge = {
            let st = broker.state.lock().unwrap();
            st.challenges.get(&challenge_id).cloned().unwrap()
        };
        let flags = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;

        // Wrong origin and wrong key are refused without consuming the challenge.
        let wrong_origin = build_signed_assertion(
            &d,
            RP,
            &challenge,
            "cred-1",
            "https://evil.example",
            flags,
            1,
            true,
        );
        assert_eq!(
            broker
                .decide_at(
                    &card.card_id,
                    ApprovalDecisionKind::AllowOnce,
                    "op",
                    Some(&wrong_origin),
                    t0 + 150
                )
                .unwrap_err()
                .code(),
            "PASSKEY_ORIGIN_MISMATCH"
        );
        let wrong_key = build_signed_assertion(
            &test_scalar("attacker"),
            RP,
            &challenge,
            "cred-1",
            ORIGIN,
            flags,
            1,
            true,
        );
        assert_eq!(
            broker
                .decide_at(
                    &card.card_id,
                    ApprovalDecisionKind::AllowOnce,
                    "op",
                    Some(&wrong_key),
                    t0 + 160
                )
                .unwrap_err()
                .code(),
            "PASSKEY_SIGNATURE_INVALID"
        );

        let assertion =
            build_signed_assertion(&d, RP, &challenge, "cred-1", ORIGIN, flags, 1, true);
        let decided = broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "op",
                Some(&assertion),
                t0 + 200,
            )
            .unwrap();
        assert_eq!(decided.status, ApprovalCardStatus::Decided);

        let replay_err = broker
            .verify_passkey_assertion_at(&assertion, t0 + 300)
            .unwrap_err();
        assert_eq!(replay_err.code(), "PASSKEY_CHALLENGE_REPLAYED");

        let ch2 = broker.issue_passkey_challenge_at(None, Some(60), t0 + 400);
        let rollback = build_signed_assertion(&d, RP, &ch2, "cred-1", ORIGIN, flags, 1, false);
        let rb_err = broker
            .verify_passkey_assertion_at(&rollback, t0 + 500)
            .unwrap_err();
        assert_eq!(rb_err.code(), "PASSKEY_SIGN_COUNT_ROLLBACK");

        let advanced = build_signed_assertion(&d, RP, &ch2, "cred-1", ORIGIN, flags, 2, false);
        let receipt = broker
            .verify_passkey_assertion_at(&advanced, t0 + 500)
            .unwrap();
        assert!(receipt.user_present);
        assert!(receipt.user_verified);
        assert_eq!(receipt.sign_count, 2);
    }

    fn decided_card(broker: &ApprovalBroker, args: &Value, t0: u64) -> ApprovalCard {
        let card = broker.request_approval_at(
            "sess-r", "dev-r", "lease-r", "tap", args, "Send", None, false, t0,
        );
        broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "op",
                None,
                t0 + 10,
            )
            .unwrap()
    }

    #[test]
    fn approval_receipts_are_hmac_bound_single_use_and_epoch_scoped() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(APPROVALS_FILENAME);
        let broker = ApprovalBroker::new(RP).with_disk_path(path.clone());
        let t0 = 1_700_000_000_000;
        let args = json!({"x": 10, "y": 20, "label": "Send"});

        // Pending cards cannot mint receipts.
        let pending = broker.request_approval_at(
            "sess-r", "dev-r", "lease-r", "tap", &args, "Send", None, false, t0,
        );
        assert_eq!(
            broker
                .issue_receipt_for_card_at(&pending.card_id, "com.example.chat", 1, t0 + 1)
                .unwrap_err()
                .code(),
            "APPROVAL_PENDING"
        );

        let card = decided_card(&broker, &args, t0);
        let receipt = broker
            .issue_receipt_for_card_at(&card.card_id, "com.example.chat", 7, t0 + 20)
            .unwrap();
        assert!(receipt.receipt_id.starts_with("rcpt_"));
        assert!(receipt.expires_at_ms <= card.expires_at_ms);
        let digest = approval_action_digest(&card.binding, "com.example.chat");
        assert_eq!(receipt.action_digest, digest);

        // Card is consumed by minting: no second receipt and no token-path reuse.
        assert_eq!(
            broker
                .issue_receipt_for_card_at(&card.card_id, "com.example.chat", 7, t0 + 21)
                .unwrap_err()
                .code(),
            "APPROVAL_ALREADY_CONSUMED"
        );
        assert_eq!(
            broker
                .enforce_approval_at(
                    &card.card_id,
                    "sess-r",
                    "dev-r",
                    "lease-r",
                    "tap",
                    &args,
                    t0 + 22
                )
                .unwrap_err()
                .code(),
            "APPROVAL_ALREADY_CONSUMED"
        );

        // Forgery: any field change or MAC change breaks HMAC verification.
        let mut forged_pkg = receipt.clone();
        forged_pkg.package = "com.other.app".into();
        let mut forged_epoch = receipt.clone();
        forged_epoch.control_epoch = 8;
        let mut forged_exp = receipt.clone();
        forged_exp.expires_at_ms += 600_000;
        let mut forged_mac = receipt.clone();
        forged_mac.mac_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        for forged in [&forged_pkg, &forged_epoch, &forged_exp, &forged_mac] {
            assert_eq!(
                broker
                    .verify_and_consume_receipt_at(
                        forged,
                        &digest,
                        &forged.package,
                        forged.control_epoch,
                        t0 + 30
                    )
                    .unwrap_err()
                    .code(),
                "APPROVAL_RECEIPT_FORGED"
            );
        }

        // A second broker instance sharing the 0600 state verifies the authentic receipt once.
        let other_instance = ApprovalBroker::new(RP).with_disk_path(path.clone());
        let verified = other_instance
            .verify_and_consume_receipt_at(&receipt, &digest, "COM.EXAMPLE.CHAT", 7, t0 + 40)
            .unwrap();
        assert_eq!(verified.receipt_id(), receipt.receipt_id);
        assert_eq!(verified.package(), "com.example.chat");
        assert_eq!(verified.control_epoch(), 7);
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&receipt, &digest, "com.example.chat", 7, t0 + 41)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_REPLAYED"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Epoch change (estop / pause / lease rotation) invalidates and burns the receipt.
        let c2 = decided_card(&broker, &args, t0 + 100);
        let r2 = broker
            .issue_receipt_for_card_at(&c2.card_id, "com.example.chat", 7, t0 + 120)
            .unwrap();
        let d2 = approval_action_digest(&c2.binding, "com.example.chat");
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&r2, &d2, "com.example.chat", 8, t0 + 130)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_EPOCH_MISMATCH"
        );
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&r2, &d2, "com.example.chat", 7, t0 + 131)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_REPLAYED"
        );

        // Binding mismatch (different action digest or package) is refused and burned.
        let c3 = decided_card(&broker, &args, t0 + 200);
        let r3 = broker
            .issue_receipt_for_card_at(&c3.card_id, "com.example.chat", 7, t0 + 220)
            .unwrap();
        let other_args = json!({"x": 999});
        let other_digest = approval_action_digest(
            &broker.bind("sess-r", "dev-r", "lease-r", "tap", &other_args),
            "com.example.chat",
        );
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&r3, &other_digest, "com.example.chat", 7, t0 + 230)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_BINDING_MISMATCH"
        );
        let c4 = decided_card(&broker, &args, t0 + 300);
        let r4 = broker
            .issue_receipt_for_card_at(&c4.card_id, "com.example.chat", 7, t0 + 320)
            .unwrap();
        let d4 = approval_action_digest(&c4.binding, "com.example.chat");
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&r4, &d4, "viva.republica.toss", 7, t0 + 330)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_BINDING_MISMATCH"
        );

        // Expiry.
        let c5 = decided_card(&broker, &args, t0 + 400);
        let r5 = broker
            .issue_receipt_for_card_at(&c5.card_id, "com.example.chat", 7, t0 + 420)
            .unwrap();
        let d5 = approval_action_digest(&c5.binding, "com.example.chat");
        assert_eq!(
            broker
                .verify_and_consume_receipt_at(&r5, &d5, "com.example.chat", 7, r5.expires_at_ms)
                .unwrap_err()
                .code(),
            "APPROVAL_RECEIPT_EXPIRED"
        );

        // Denied cards never mint receipts; a fresh broker key rejects foreign receipts.
        let denied = broker.request_approval_at(
            "sess-r",
            "dev-r",
            "lease-r",
            "tap",
            &args,
            "Send",
            None,
            false,
            t0 + 500,
        );
        broker
            .decide_at(
                &denied.card_id,
                ApprovalDecisionKind::Deny,
                "op",
                None,
                t0 + 510,
            )
            .unwrap();
        assert_eq!(
            broker
                .issue_receipt_for_card_at(&denied.card_id, "com.example.chat", 7, t0 + 520)
                .unwrap_err()
                .code(),
            "APPROVAL_DENIED"
        );
        let foreign = ApprovalBroker::new(RP);
        let forged_err = foreign
            .verify_and_consume_receipt_at(&r5, &d5, "com.example.chat", 7, t0 + 430)
            .unwrap_err();
        assert_eq!(forged_err.code(), "APPROVAL_RECEIPT_FORGED");
        assert_eq!(forged_err.exit_code(), crate::error::EXIT_POLICY);
    }

    #[test]
    fn approval_policy_refusals_always_exit_with_exit_policy() {
        use crate::error::EXIT_POLICY;
        let broker = ApprovalBroker::new("agent-android.local");
        let args = json!({ "x": 10, "y": 20 });
        let t0 = 1_700_000_000_000u64;

        let tok_err = broker
            .consume_token_at("apr_nonexistent", "s", "d", "l", "tap", &args, t0)
            .unwrap_err();
        assert_eq!(tok_err.code(), "APPROVAL_TOKEN_UNKNOWN");
        assert_eq!(tok_err.exit_code(), EXIT_POLICY);

        let card = broker.request_approval_at("s", "d", "l", "tap", &args, "Send", None, false, t0);
        let pend_err = broker
            .enforce_approval_at(&card.card_id, "s", "d", "l", "tap", &args, t0 + 10)
            .unwrap_err();
        assert_eq!(pend_err.code(), "APPROVAL_PENDING");
        assert_eq!(pend_err.exit_code(), EXIT_POLICY);

        let bind_err = broker
            .enforce_approval_at(
                &card.card_id,
                "s",
                "d",
                "l",
                "tap",
                &json!({ "x": 99 }),
                t0 + 10,
            )
            .unwrap_err();
        assert_eq!(bind_err.code(), "APPROVAL_BINDING_MISMATCH");
        assert_eq!(bind_err.exit_code(), EXIT_POLICY);

        broker
            .decide_at(
                &card.card_id,
                ApprovalDecisionKind::AllowOnce,
                "op",
                None,
                t0 + 20,
            )
            .unwrap();
        let rcpt = broker
            .issue_receipt_for_card_at(&card.card_id, "com.example.chat", 5, t0 + 30)
            .unwrap();
        let digest = approval_action_digest(&card.binding, "com.example.chat");

        let epoch_err = broker
            .verify_and_consume_receipt_at(&rcpt, &digest, "com.example.chat", 6, t0 + 40)
            .unwrap_err();
        assert_eq!(epoch_err.code(), "APPROVAL_RECEIPT_EPOCH_MISMATCH");
        assert_eq!(epoch_err.exit_code(), EXIT_POLICY);

        let replay_err = broker
            .verify_and_consume_receipt_at(&rcpt, &digest, "com.example.chat", 5, t0 + 41)
            .unwrap_err();
        assert_eq!(replay_err.code(), "APPROVAL_RECEIPT_REPLAYED");
        assert_eq!(replay_err.exit_code(), EXIT_POLICY);
    }
}
