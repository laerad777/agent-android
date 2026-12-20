//! Live runtime wiring between `agent-android-core` and `android-ilux-cutover`.
//!
//! Enforces `ILUX_CORE_MODE` (`off` default | `shadow` | `primary`), loopback-only
//! `ILUX_CORE_ADDR` (`127.0.0.1:18790` default), and `ILUX_CORE_TIMEOUT_MS` (`2000` default)
//! with zero floating-point arithmetic and strict fail-closed authority boundaries.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use android_ilux_cutover::{
    cutover::{
        AdbLease, AdbLeaseRequest, CutoverMode, LeaseError, LeaseGrant, LeaseWireContract,
        LocalAdbLeases, Product, PurchaseBlock, PurchaseIntent, PurchaseOutcome, PurchaseProof,
        ShadowObservation, is_invisible, local_evaluate_purchase_gate,
    },
    http_client::{ClientError, RemoteCode, RequestId},
    redaction::redact,
    runtime::{IluxRuntime, RuntimeConfigError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::control_lock::{ControlLock, DEFAULT_TTL, MAX_TTL, PublicLease, SESSION_ENV};
use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

pub use android_ilux_cutover::{
    cutover::{CutoverMode as IluxCutoverMode, LeaseWireContract as IluxLeaseWireContract},
    runtime::{
        DEFAULT_ILUX_CORE_ADDR, DEFAULT_ILUX_CORE_TIMEOUT_MS, ENV_ILUX_CORE_ADDR,
        ENV_ILUX_CORE_LEASE_CONTRACT, ENV_ILUX_CORE_MODE, ENV_ILUX_CORE_TIMEOUT_MS,
        ENV_ILUX_CORE_URL, IluxRuntimeConfig,
    },
};

const ILUX_LEASE_FILENAME: &str = "ilux_lease.json";
const LOCAL_RELEASE_TTL_MS: NonZeroU64 = NonZeroU64::MIN.saturating_add(999);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseProductInput {
    pub model_key: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseIntentInput {
    pub order_key: String,
    pub buyer_id: String,
    pub product: PurchaseProductInput,
    pub option_color: String,
    pub quantity: NonZeroU32,
    pub random_address: String,
    pub safe_phone: String,
    pub target_amount_won: i64,
    #[serde(default)]
    pub exact_amount_card_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseProofInput {
    pub buyer_id: String,
    #[serde(default)]
    pub product: Option<PurchaseProductInput>,
    #[serde(default)]
    pub option_color: Option<String>,
    #[serde(default)]
    pub quantity: Option<NonZeroU32>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub safe_phone: Option<String>,
    #[serde(default)]
    pub button_amount_won: Option<i64>,
    #[serde(default)]
    pub card: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseGateReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_policy: bool,
    pub mode: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow: Option<String>,
    pub audit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IluxStatusReport {
    pub ok: bool,
    pub mode: String,
    pub addr: String,
    pub timeout_ms: u64,
    pub lease_contract: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedIluxLease {
    pub serial: String,
    pub owner: String,
    pub owner_hash: String,
    pub reason: String,
    pub fencing_token: u64,
    pub expires_at_ms: u64,
    pub endpoint: String,
    pub lease_contract: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectLeaseReport {
    pub ok: bool,
    pub mode: String,
    pub action: String,
    pub lease_key: String,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fencing_token: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub audit: String,
}

pub fn config_error_to_core(err: RuntimeConfigError) -> CoreError {
    CoreError::coded("ILUX_CONFIG_INVALID", err.to_string())
}

pub fn mode_name(mode: CutoverMode) -> &'static str {
    match mode {
        CutoverMode::Off => "off",
        CutoverMode::Shadow => "shadow",
        CutoverMode::Primary => "primary",
    }
}

pub fn lease_contract_name(contract: LeaseWireContract) -> &'static str {
    match contract {
        LeaseWireContract::Main => "main",
        LeaseWireContract::Specified => "specified",
    }
}

fn parse_lease_contract_name(name: &str) -> Option<LeaseWireContract> {
    match name {
        "main" => Some(LeaseWireContract::Main),
        "specified" => Some(LeaseWireContract::Specified),
        _ => None,
    }
}

fn block_code(block: PurchaseBlock) -> &'static str {
    match block {
        PurchaseBlock::AmountMismatch => "amount_mismatch",
        PurchaseBlock::UnassignedBuyer => "unassigned_buyer",
        PurchaseBlock::MissingAttestation => "missing_attestation",
        PurchaseBlock::AttestationMismatch => "attestation_mismatch",
        PurchaseBlock::WrongCard => "wrong_card",
        PurchaseBlock::AlreadyClaimed => "already_claimed",
        PurchaseBlock::Unavailable(ClientError::Remote(RemoteCode::InvalidParams)) => {
            "invalid_params"
        }
        PurchaseBlock::Unavailable(_) => "ilux_unavailable",
    }
}

fn shadow_label(obs: ShadowObservation) -> String {
    match obs {
        ShadowObservation::Agreed => "agreed".to_string(),
        ShadowObservation::Drift { local, remote } => {
            let l = match local {
                Ok(()) => "allow",
                Err(b) => block_code(b),
            };
            let r = match remote {
                Ok(()) => "allow",
                Err(b) => block_code(b),
            };
            format!("drift(local={l},remote={r})")
        }
        ShadowObservation::Unavailable(err) => format!("unavailable({err:?})"),
    }
}

fn parse_request_id(raw: Option<&str>) -> CoreResult<Option<RequestId>> {
    match raw {
        None => Ok(None),
        Some(text) => RequestId::new(text)
            .map(Some)
            .map_err(|_| CoreError::coded("INVALID_REQUEST_ID", "Invalid X-Request-Id value.")),
    }
}

fn hash_session(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn sanitize_owner_token(owner: Option<&str>, caller_hash: &str) -> String {
    let fallback = format!("session-{}", &caller_hash[..10]);
    let Some(raw) = owner
        .map(|s| s.trim_matches(is_invisible))
        .filter(|s| !s.is_empty())
    else {
        return fallback;
    };
    let visible: String = raw
        .chars()
        .map(|c| if is_invisible(c) { '_' } else { c })
        .take(255)
        .collect();
    let scrubbed = redact(&visible);
    let sanitized: String = scrubbed
        .chars()
        .map(|c| if is_invisible(c) { '_' } else { c })
        .take(255)
        .collect();
    if sanitized.is_empty() {
        fallback
    } else {
        sanitized
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn map_lease_error(err: LeaseError) -> CoreError {
    match err {
        LeaseError::InvalidInput => {
            CoreError::coded("INVALID_PARAMS", "Invalid ADB lease serial, owner, or TTL.")
        }
        LeaseError::Busy => CoreError::coded(
            "CONTROL_LOCKED",
            "ADB device lease is currently held by another owner in ilux-core-server.",
        ),
        LeaseError::Expired => CoreError::coded(
            "CONTROL_LOCK_EXPIRED",
            "ADB device lease grant returned already expired.",
        ),
        LeaseError::StaleToken => CoreError::coded(
            "STALE_FENCING_TOKEN",
            "ADB lease fencing token is stale or already released.",
        ),
        LeaseError::WrongAuthority => CoreError::coded(
            "WRONG_AUTHORITY",
            "ADB lease was minted under a different authority; drain active leases before switching ILUX_CORE_MODE or ILUX_CORE_ADDR.",
        ),
        LeaseError::ClockUnavailable => {
            CoreError::coded("ILUX_LEASE_UNAVAILABLE", "System clock unavailable.")
        }
        LeaseError::Unavailable(client_err) => CoreError::coded(
            "ILUX_LEASE_UNAVAILABLE",
            format!("ilux-core-server lease RPC failed closed ({client_err:?})."),
        ),
    }
}

struct FailClosedLocalLeases;

impl LocalAdbLeases for FailClosedLocalLeases {
    fn acquire(
        &mut self,
        _: &str,
        _: &str,
        _: u64,
        _: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        Err(LeaseError::WrongAuthority)
    }

    fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
        Err(LeaseError::WrongAuthority)
    }
}

struct EphemeralLocalLeases {
    token: u64,
}

impl LocalAdbLeases for EphemeralLocalLeases {
    fn acquire(
        &mut self,
        _: &str,
        _: &str,
        now_ms: u64,
        ttl_ms: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError> {
        self.token = self.token.saturating_add(1).max(1);
        let expires_at_ms = now_ms
            .checked_add(ttl_ms.get())
            .ok_or(LeaseError::InvalidInput)?;
        Ok(LeaseGrant {
            fencing_token: NonZeroU64::new(self.token).ok_or(LeaseError::InvalidInput)?,
            expires_at_ms,
        })
    }

    fn release(&mut self, _: &str, _: &str, _: NonZeroU64, _: u64) -> Result<(), LeaseError> {
        Ok(())
    }
}

/// Evaluate a purchase gate through `IluxRuntime` (`off` | `shadow` | `primary`).
pub fn evaluate_purchase_gate_with_runtime(
    runtime: &IluxRuntime,
    intent: &PurchaseIntentInput,
    proof: &PurchaseProofInput,
    request_id: Option<&str>,
) -> CoreResult<PurchaseGateReport> {
    let req_id = parse_request_id(request_id)?;
    let intent_ref = PurchaseIntent {
        order_key: &intent.order_key,
        buyer_id: &intent.buyer_id,
        product: Product {
            model_key: &intent.product.model_key,
            name: &intent.product.name,
        },
        option_color: &intent.option_color,
        quantity: intent.quantity,
        random_address: &intent.random_address,
        safe_phone: &intent.safe_phone,
        target_amount_won: intent.target_amount_won,
        exact_amount_card_override: intent.exact_amount_card_override.as_deref(),
    };
    let proof_product = proof.product.as_ref().map(|p| Product {
        model_key: p.model_key.as_str(),
        name: p.name.as_str(),
    });
    let proof_ref = PurchaseProof {
        buyer_id: &proof.buyer_id,
        product: proof_product,
        option_color: proof.option_color.as_deref(),
        quantity: proof.quantity,
        address: proof.address.as_deref(),
        safe_phone: proof.safe_phone.as_deref(),
        button_amount_won: proof.button_amount_won,
        card: proof.card.as_deref(),
    };

    let mut audit_line = String::new();
    let outcome: PurchaseOutcome = runtime.evaluate_purchase(
        &intent_ref,
        &proof_ref,
        req_id.as_ref(),
        local_evaluate_purchase_gate,
        |event| {
            audit_line = event.to_string();
        },
    );

    let (ok, is_policy, decision, block_reason) = match outcome.decision {
        Ok(()) => (true, false, "allow".to_string(), None),
        Err(block) => (
            false,
            true,
            "block".to_string(),
            Some(block_code(block).to_string()),
        ),
    };

    Ok(PurchaseGateReport {
        ok,
        is_policy,
        mode: mode_name(runtime.mode()).to_string(),
        decision,
        block_reason,
        shadow: outcome.shadow.map(shadow_label),
        audit: audit_line,
    })
}

/// Inspect effective `IluxRuntime` configuration and optionally probe `/healthz`.
pub fn probe_ilux_status(
    runtime: &IluxRuntime,
    probe_health: bool,
    request_id: Option<&str>,
) -> CoreResult<IluxStatusReport> {
    let req_id = parse_request_id(request_id)?;
    let (healthy, health_error) = if probe_health {
        match runtime.health(req_id.as_ref()) {
            Ok(()) => (Some(true), None),
            Err(err) => (Some(false), Some(format_client_error(err))),
        }
    } else {
        (None, None)
    };
    let timeout_ms = u64::try_from(runtime.timeout().as_millis()).unwrap_or(u64::MAX);
    Ok(IluxStatusReport {
        ok: healthy.unwrap_or(true),
        mode: mode_name(runtime.mode()).to_string(),
        addr: runtime.addr().to_string(),
        timeout_ms,
        lease_contract: lease_contract_name(runtime.lease_contract()).to_string(),
        healthy,
        health_error,
    })
}

fn format_client_error(err: ClientError) -> String {
    format!("{err:?}")
}

pub fn read_persisted_primary_lease(control_dir: &Path) -> CoreResult<Option<PersistedIluxLease>> {
    let path = control_dir.join(ILUX_LEASE_FILENAME);
    match read_private_bytes(&path)? {
        Some(bytes) => {
            let lease: PersistedIluxLease = serde_json::from_slice(&bytes).map_err(|_| {
                CoreError::coded(
                    "CORRUPT_ILUX_LEASE",
                    "Persisted ilux primary lease receipt is malformed; drain or remove before retrying.",
                )
            })?;
            Ok(Some(lease))
        }
        None => Ok(None),
    }
}

/// Read the active (unexpired) persisted primary lease, pruning an expired receipt file.
/// Malformed `ilux_lease.json` fails closed with `CORRUPT_ILUX_LEASE`.
pub fn read_active_primary_lease(control_dir: &Path) -> CoreResult<Option<PersistedIluxLease>> {
    let Some(lease) = read_persisted_primary_lease(control_dir)? else {
        return Ok(None);
    };
    if lease.expires_at_ms <= unix_now_ms() {
        let _ = std::fs::remove_file(control_dir.join(ILUX_LEASE_FILENAME));
        return Ok(None);
    }
    Ok(Some(lease))
}

fn caller_session_hash(session_key: Option<&str>) -> Option<String> {
    session_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(hash_session)
}

fn persisted_to_public(lease: &PersistedIluxLease, caller_hash: Option<&str>) -> PublicLease {
    let mine = caller_hash.is_some_and(|h| h == lease.owner_hash);
    ControlLock::public_lease_from_ms(
        redact(&lease.owner).into_owned(),
        lease.reason.clone(),
        lease.expires_at_ms,
        mine,
        lease.fencing_token,
    )
}

fn deny_primary_lease(lease: &PersistedIluxLease, caller_hash: Option<&str>) -> CoreError {
    let owner_safe = redact(&lease.owner);
    CoreError::with_details(
        "CONTROL_LOCKED",
        format!("Control lease is held by {owner_safe}: {}", lease.reason),
        None,
        serde_json::json!({ "control_lock": persisted_to_public(lease, caller_hash) }),
    )
}

pub fn primary_lease_status(
    control_dir: &Path,
    session_key: Option<&str>,
) -> CoreResult<Option<PublicLease>> {
    let caller_hash = caller_session_hash(session_key);
    let active = read_active_primary_lease(control_dir)?;
    Ok(active.map(|l| persisted_to_public(&l, caller_hash.as_deref())))
}

pub fn primary_has_active_lease(control_dir: &Path) -> CoreResult<bool> {
    Ok(read_active_primary_lease(control_dir)?.is_some())
}

pub fn primary_current_epoch(control_dir: &Path) -> CoreResult<u64> {
    Ok(read_active_primary_lease(control_dir)?
        .map(|l| l.fencing_token)
        .unwrap_or(0))
}

pub fn check_primary_admitted(control_dir: &Path, session_key: Option<&str>) -> CoreResult<()> {
    let Some(active) = read_active_primary_lease(control_dir)? else {
        return Ok(());
    };
    let caller_hash = caller_session_hash(session_key);
    if caller_hash.as_deref() != Some(active.owner_hash.as_str()) {
        return Err(deny_primary_lease(&active, caller_hash.as_deref()));
    }
    Ok(())
}

pub fn assert_primary_owner(
    control_dir: &Path,
    session_key: Option<&str>,
) -> CoreResult<PublicLease> {
    let raw_key = session_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::coded(
                "SESSION_REQUIRED",
                format!("Provide session_key or set {SESSION_ENV} to a private per-session key."),
            )
        })?;
    let caller_hash = hash_session(raw_key);
    match read_active_primary_lease(control_dir)? {
        Some(active) if active.owner_hash == caller_hash => {
            Ok(persisted_to_public(&active, Some(&caller_hash)))
        }
        Some(other) => {
            let owner_safe = redact(&other.owner);
            Err(CoreError::with_details(
                "CONTROL_LOCKED",
                format!("Control lease is held by {owner_safe}: {}", other.reason),
                None,
                serde_json::json!({
                    "control_lock": persisted_to_public(&other, Some(&caller_hash)),
                    "caller_hash_prefix": &caller_hash[..8],
                }),
            ))
        }
        None => Err(CoreError::coded(
            "CONTROL_LOCK_NOT_HELD",
            "No active ilux primary control lease is currently held.",
        )),
    }
}

pub fn validate_primary_epoch(
    control_dir: &Path,
    expected_epoch: u64,
    session_key: Option<&str>,
) -> CoreResult<PublicLease> {
    let caller_hash = caller_session_hash(session_key);
    let Some(active) = read_active_primary_lease(control_dir)? else {
        return Err(CoreError::epoch_mismatch(
            expected_epoch,
            0,
            format!(
                "Control epoch mismatch: expected {expected_epoch}, but no active ilux primary control lease (current_epoch=0)."
            ),
        ));
    };
    if expected_epoch == 0 || active.fencing_token != expected_epoch {
        return Err(CoreError::epoch_mismatch(
            expected_epoch,
            active.fencing_token,
            format!(
                "Control epoch mismatch: expected {expected_epoch}, current ilux primary lease epoch is {}.",
                active.fencing_token
            ),
        ));
    }
    if let Some(raw_key) = session_key {
        let trimmed = raw_key.trim();
        if trimmed.is_empty() || hash_session(trimmed) != active.owner_hash {
            let owner_safe = redact(&active.owner);
            return Err(CoreError::epoch_mismatch(
                expected_epoch,
                active.fencing_token,
                format!(
                    "Control epoch {expected_epoch} is held by another session (owner={owner_safe}, current_epoch={}).",
                    active.fencing_token
                ),
            ));
        }
    }
    Ok(persisted_to_public(&active, caller_hash.as_deref()))
}

/// Best-effort release of any persisted ilux primary lease on E-STOP.
/// Always removes `ilux_lease.json` locally even if `ilux-core-server` is unreachable.
pub fn force_release_primary_on_estop(runtime: &IluxRuntime, control_dir: &Path) -> u64 {
    let path = control_dir.join(ILUX_LEASE_FILENAME);
    let mut released_token = 0;
    if let Ok(Some(persisted)) = read_persisted_primary_lease(control_dir) {
        released_token = persisted.fencing_token;
        if runtime.mode() == CutoverMode::Primary {
            if let (Ok(endpoint), Some(wire), Some(token)) = (
                persisted.endpoint.parse::<SocketAddr>(),
                parse_lease_contract_name(&persisted.lease_contract),
                NonZeroU64::new(persisted.fencing_token),
            ) {
                if let Ok(lease) = AdbLease::from_persisted_primary(
                    &persisted.serial,
                    &persisted.owner,
                    LeaseGrant {
                        fencing_token: token,
                        expires_at_ms: persisted.expires_at_ms,
                    },
                    endpoint,
                    wire,
                ) {
                    let mut fail_closed = FailClosedLocalLeases;
                    let _ = runtime.release_adb_lease(
                        &lease,
                        unix_now_ms(),
                        None,
                        &mut fail_closed,
                        |_| {},
                    );
                }
            }
        }
    }
    let _ = std::fs::remove_file(path);
    released_token
}

#[derive(Debug, Clone, Copy)]
pub struct PrimaryLeaseAcquireParams<'a> {
    pub serial: &'a str,
    pub session_key: Option<&'a str>,
    pub owner: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub ttl_secs: Option<u64>,
    pub request_id: Option<&'a str>,
}

pub fn acquire_primary_adb_lease(
    runtime: &IluxRuntime,
    control_dir: &Path,
    params: PrimaryLeaseAcquireParams<'_>,
) -> CoreResult<PersistedIluxLease> {
    let PrimaryLeaseAcquireParams {
        serial,
        session_key,
        owner,
        reason,
        ttl_secs,
        request_id,
    } = params;
    if runtime.mode() != CutoverMode::Primary {
        return Err(map_lease_error(LeaseError::WrongAuthority));
    }
    let raw_key = session_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::coded(
                "SESSION_REQUIRED",
                format!("Provide session_key or set {SESSION_ENV} to a private per-session key."),
            )
        })?;
    if raw_key.len() > 512 {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "Session key must contain 1-512 characters.",
        ));
    }
    let ttl_val = ttl_secs.unwrap_or(DEFAULT_TTL);
    if !(1..=MAX_TTL).contains(&ttl_val) {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Lock TTL must be 1-{MAX_TTL} seconds."),
        ));
    }
    let ttl_ms = NonZeroU64::new(ttl_val.saturating_mul(1000))
        .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "TTL must be positive."))?;
    let caller_hash = hash_session(raw_key);
    let owner_token = sanitize_owner_token(owner, &caller_hash);
    let reason_str = reason
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .unwrap_or("interactive control")
        .to_string();
    let req_id = parse_request_id(request_id)?;

    let mut fail_closed = FailClosedLocalLeases;
    let lease = runtime
        .acquire_adb_lease(
            AdbLeaseRequest {
                serial: serial.trim(),
                owner: &owner_token,
                now_ms: unix_now_ms(),
                ttl_ms,
            },
            req_id.as_ref(),
            &mut fail_closed,
            |_| {},
        )
        .map_err(map_lease_error)?;

    let persisted = PersistedIluxLease {
        serial: serial.trim().to_string(),
        owner: owner_token,
        owner_hash: caller_hash,
        reason: reason_str,
        fencing_token: lease.fencing_token().get(),
        expires_at_ms: lease.expires_at_ms(),
        endpoint: runtime.addr().to_string(),
        lease_contract: lease_contract_name(runtime.lease_contract()).to_string(),
    };

    ensure_private_dir(control_dir)?;
    let bytes = serde_json::to_vec(&persisted)?;
    write_private_bytes(&control_dir.join(ILUX_LEASE_FILENAME), &bytes)?;
    Ok(persisted)
}

pub fn release_primary_adb_lease(
    runtime: &IluxRuntime,
    control_dir: &Path,
    session_key: Option<&str>,
    request_id: Option<&str>,
) -> CoreResult<u64> {
    if runtime.mode() != CutoverMode::Primary {
        return Err(map_lease_error(LeaseError::WrongAuthority));
    }
    let raw_key = session_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::coded(
                "SESSION_REQUIRED",
                format!("Provide session_key or set {SESSION_ENV} to a private per-session key."),
            )
        })?;
    let caller_hash = hash_session(raw_key);
    let req_id = parse_request_id(request_id)?;

    let Some(persisted) = read_persisted_primary_lease(control_dir)? else {
        if control_dir.join("lease.json").exists() {
            return Err(map_lease_error(LeaseError::WrongAuthority));
        }
        return Err(CoreError::coded(
            "CONTROL_LOCK_NOT_HELD",
            "No active ilux primary control lease is currently held.",
        ));
    };

    if persisted.owner_hash != caller_hash {
        let owner_safe = redact(&persisted.owner);
        return Err(CoreError::coded(
            "CONTROL_LOCKED",
            format!("Control lease is held by {owner_safe}."),
        ));
    }

    let endpoint: SocketAddr = persisted
        .endpoint
        .parse()
        .map_err(|_| map_lease_error(LeaseError::WrongAuthority))?;
    let wire = parse_lease_contract_name(&persisted.lease_contract)
        .ok_or_else(|| map_lease_error(LeaseError::WrongAuthority))?;
    let token = NonZeroU64::new(persisted.fencing_token)
        .ok_or_else(|| map_lease_error(LeaseError::StaleToken))?;
    let lease = AdbLease::from_persisted_primary(
        &persisted.serial,
        &persisted.owner,
        LeaseGrant {
            fencing_token: token,
            expires_at_ms: persisted.expires_at_ms,
        },
        endpoint,
        wire,
    )
    .map_err(map_lease_error)?;

    let mut fail_closed = FailClosedLocalLeases;
    runtime
        .release_adb_lease(
            &lease,
            unix_now_ms(),
            req_id.as_ref(),
            &mut fail_closed,
            |_| {},
        )
        .map_err(map_lease_error)?;

    let _ = std::fs::remove_file(control_dir.join(ILUX_LEASE_FILENAME));
    Ok(persisted.fencing_token)
}

/// Direct ADB lease operation for `agent-android ilux lease <acquire|release>`.
pub fn direct_ilux_lease_op(
    runtime: &IluxRuntime,
    action: &str,
    serial: &str,
    owner: &str,
    ttl_ms: u64,
    fencing_token: Option<u64>,
    request_id: Option<&str>,
) -> CoreResult<DirectLeaseReport> {
    let req_id = parse_request_id(request_id)?;
    let mut audit_line = String::new();
    match action {
        "acquire" => {
            let ttl = NonZeroU64::new(ttl_ms)
                .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "ttl_ms must be positive."))?;
            let mut local = EphemeralLocalLeases { token: 0 };
            let lease = runtime
                .acquire_adb_lease(
                    AdbLeaseRequest {
                        serial,
                        owner,
                        now_ms: unix_now_ms(),
                        ttl_ms: ttl,
                    },
                    req_id.as_ref(),
                    &mut local,
                    |event| audit_line = event.to_string(),
                )
                .map_err(map_lease_error)?;
            Ok(DirectLeaseReport {
                ok: true,
                mode: mode_name(runtime.mode()).to_string(),
                action: "acquire".to_string(),
                lease_key: lease.lease_key().to_string(),
                owner: lease.owner().to_string(),
                fencing_token: Some(lease.fencing_token().get()),
                expires_at_ms: Some(lease.expires_at_ms()),
                audit: audit_line,
            })
        }
        "release" => {
            let raw_token = fencing_token.ok_or_else(|| {
                CoreError::coded("INVALID_PARAMS", "--fencing-token is required for release.")
            })?;
            let token = NonZeroU64::new(raw_token).ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "--fencing-token must be a positive integer.",
                )
            })?;
            let grant = LeaseGrant {
                fencing_token: token,
                expires_at_ms: unix_now_ms().saturating_add(1),
            };
            let mut local = EphemeralLocalLeases { token: raw_token };
            if runtime.mode() == CutoverMode::Primary {
                let lease = runtime
                    .reconstruct_primary_lease(serial, owner, grant)
                    .map_err(map_lease_error)?;
                runtime
                    .release_adb_lease(
                        &lease,
                        unix_now_ms(),
                        req_id.as_ref(),
                        &mut FailClosedLocalLeases,
                        |event| audit_line = event.to_string(),
                    )
                    .map_err(map_lease_error)?;
            } else {
                // Local-only modes (`off`/`shadow`) never touch the network.
                let lease = runtime
                    .acquire_adb_lease(
                        AdbLeaseRequest {
                            serial,
                            owner,
                            now_ms: unix_now_ms(),
                            ttl_ms: LOCAL_RELEASE_TTL_MS,
                        },
                        req_id.as_ref(),
                        &mut local,
                        |_| {},
                    )
                    .map_err(map_lease_error)?;
                runtime
                    .release_adb_lease(
                        &lease,
                        unix_now_ms(),
                        req_id.as_ref(),
                        &mut local,
                        |event| audit_line = event.to_string(),
                    )
                    .map_err(map_lease_error)?;
            }
            Ok(DirectLeaseReport {
                ok: true,
                mode: mode_name(runtime.mode()).to_string(),
                action: "release".to_string(),
                lease_key: format!("adb:{serial}"),
                owner: owner.to_string(),
                fencing_token: Some(raw_token),
                expires_at_ms: None,
                audit: audit_line,
            })
        }
        other => Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported ilux lease action '{other}' (expected acquire|release)."),
        )),
    }
}
