use std::{
    fmt,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    http_client::{ClientError, IluxClient, RemoteCode, RequestId},
    json::{Quoted, Value},
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CutoverMode {
    #[default]
    Off,
    Shadow,
    Primary,
}

#[derive(Clone, Copy)]
pub struct Product<'a> {
    pub model_key: &'a str,
    pub name: &'a str,
}

#[derive(Clone, Copy)]
pub struct PurchaseIntent<'a> {
    pub order_key: &'a str,
    pub buyer_id: &'a str,
    pub product: Product<'a>,
    pub option_color: &'a str,
    pub quantity: NonZeroU32,
    pub random_address: &'a str,
    pub safe_phone: &'a str,
    pub target_amount_won: i64,
    pub exact_amount_card_override: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct PurchaseProof<'a> {
    pub buyer_id: &'a str,
    pub product: Option<Product<'a>>,
    pub option_color: Option<&'a str>,
    pub quantity: Option<NonZeroU32>,
    pub address: Option<&'a str>,
    pub safe_phone: Option<&'a str>,
    pub button_amount_won: Option<i64>,
    pub card: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurchaseBlock {
    AmountMismatch,
    UnassignedBuyer,
    MissingAttestation,
    AttestationMismatch,
    WrongCard,
    AlreadyClaimed,
    Unavailable(ClientError),
}

impl From<ClientError> for PurchaseBlock {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Remote(RemoteCode::AmountMismatch) => Self::AmountMismatch,
            ClientError::Remote(RemoteCode::UnassignedBuyer) => Self::UnassignedBuyer,
            ClientError::Remote(RemoteCode::MissingAttestation) => Self::MissingAttestation,
            ClientError::Remote(RemoteCode::AttestationMismatch) => Self::AttestationMismatch,
            ClientError::Remote(RemoteCode::WrongCard) => Self::WrongCard,
            ClientError::Remote(RemoteCode::AlreadyClaimed) => Self::AlreadyClaimed,
            _ => Self::Unavailable(error),
        }
    }
}

pub type PurchaseDecision = Result<(), PurchaseBlock>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowObservation {
    Agreed,
    Drift {
        local: PurchaseDecision,
        remote: PurchaseDecision,
    },
    Unavailable(ClientError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only an accepted gate decision can continue to the caller's payment boundary"]
pub struct PurchaseOutcome {
    pub decision: PurchaseDecision,
    pub shadow: Option<ShadowObservation>,
}

pub struct PurchaseCutoverRouter<'a> {
    mode: CutoverMode,
    client: &'a IluxClient,
}

impl<'a> PurchaseCutoverRouter<'a> {
    pub const fn new(mode: CutoverMode, client: &'a IluxClient) -> Self {
        Self { mode, client }
    }

    pub fn evaluate(
        &self,
        intent: &PurchaseIntent<'_>,
        proof: &PurchaseProof<'_>,
        request_id: Option<&RequestId>,
        local: impl FnOnce(&PurchaseIntent<'_>, &PurchaseProof<'_>) -> PurchaseDecision,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> PurchaseOutcome {
        let outcome = match self.mode {
            CutoverMode::Off => PurchaseOutcome {
                decision: local(intent, proof),
                shadow: None,
            },
            CutoverMode::Shadow => {
                let decision = local(intent, proof);
                let shadow = match self.remote(intent, proof, request_id) {
                    Err(PurchaseBlock::Unavailable(error)) => ShadowObservation::Unavailable(error),
                    remote if remote == decision => ShadowObservation::Agreed,
                    remote => ShadowObservation::Drift {
                        local: decision,
                        remote,
                    },
                };
                PurchaseOutcome {
                    decision,
                    shadow: Some(shadow),
                }
            }
            CutoverMode::Primary => PurchaseOutcome {
                decision: self
                    .remote(intent, proof, request_id)
                    .and_then(|()| exact_boundary(intent, proof)),
                shadow: None,
            },
        };
        audit(AuditEvent {
            mode: self.mode,
            request_id,
            outcome: AuditOutcome::Purchase(outcome),
        });
        outcome
    }

    fn remote(
        &self,
        intent: &PurchaseIntent<'_>,
        proof: &PurchaseProof<'_>,
        request_id: Option<&RequestId>,
    ) -> PurchaseDecision {
        let q = Quoted;
        self.client
            .rpc(
                "phone_purchase.evaluate_gate",
                format_args!(
                    concat!(
                    "{{\"intent\":{{\"order_key\":{},\"buyer_id\":{},\"product\":{},",
                    "\"option_color\":{},\"quantity\":{},\"random_address\":{},\"safe_phone\":{},",
                    "\"target_amount_won\":{}{}}},\"proof\":{{\"buyer_id\":{},\"product\":{},",
                    "\"option_color\":{},\"quantity\":{},\"address\":{},\"safe_phone\":{},",
                    "\"button_amount_won\":{},\"card\":{}}}}}"
                ),
                    q(intent.order_key),
                    q(intent.buyer_id),
                    JsonProduct(intent.product),
                    q(intent.option_color),
                    intent.quantity,
                    q(intent.random_address),
                    q(intent.safe_phone),
                    intent.target_amount_won,
                    CardOverride(intent.exact_amount_card_override),
                    q(proof.buyer_id),
                    JsonOption(proof.product.map(JsonProduct)),
                    JsonOption(proof.option_color.map(q)),
                    JsonOption(proof.quantity),
                    JsonOption(proof.address.map(q)),
                    JsonOption(proof.safe_phone.map(q)),
                    JsonOption(proof.button_amount_won),
                    JsonOption(proof.card.map(q)),
                ),
                request_id,
                |result| require_true(result, "passed"),
            )
            .map_err(PurchaseBlock::from)
    }
}

pub const DEFAULT_PURCHASE_CARD: &str = "naver_pay_line_friends_shinhan_9905";

/// Deterministic local purchase gate evaluator (integer-only exact 1-won policy).
///
/// Mirrors `ilux-core-server` `phone_purchase.evaluate_gate` (`core-phone-purchase`) rules
/// with zero floats, zero tolerance, and exact evaluation order:
/// 1. Buyer allowlist and `proof.buyer_id == intent.buyer_id`
/// 2. Exact 1-won amount (`target > 0`, `button == target`, `button > 0`)
/// 3. Non-blank attestation matching for product, option_color, quantity, address, safe_phone
/// 4. Real-mobile (`010`..`019` / `+82`) rejection on `safe_phone`
/// 5. Card rule (`exact_amount_card_override`, `jiyoung_c` any non-empty card, else default card)
pub fn local_evaluate_purchase_gate(
    intent: &PurchaseIntent<'_>,
    proof: &PurchaseProof<'_>,
) -> PurchaseDecision {
    if !matches!(
        intent.buyer_id,
        "reflexion" | "reflex777" | "lgdirect" | "jiyoung_c"
    ) || proof.buyer_id != intent.buyer_id
    {
        return Err(PurchaseBlock::UnassignedBuyer);
    }

    let button_amount_won = proof
        .button_amount_won
        .ok_or(PurchaseBlock::MissingAttestation)?;
    if intent.target_amount_won <= 0 {
        return Err(PurchaseBlock::AttestationMismatch);
    }
    if button_amount_won != intent.target_amount_won {
        return Err(PurchaseBlock::AmountMismatch);
    }
    if button_amount_won <= 0 {
        return Err(PurchaseBlock::AttestationMismatch);
    }

    let product = proof.product.ok_or(PurchaseBlock::MissingAttestation)?;
    check_attestation_text(intent.product.name, Some(product.name))?;
    if product.model_key != intent.product.model_key {
        return Err(PurchaseBlock::AttestationMismatch);
    }
    check_attestation_text(intent.option_color, proof.option_color)?;
    let quantity = proof.quantity.ok_or(PurchaseBlock::MissingAttestation)?;
    if quantity != intent.quantity {
        return Err(PurchaseBlock::AttestationMismatch);
    }
    check_attestation_text(intent.random_address, proof.address)?;
    check_attestation_text(intent.safe_phone, proof.safe_phone)?;
    if looks_like_real_mobile(intent.safe_phone) {
        return Err(PurchaseBlock::AttestationMismatch);
    }

    let card = proof
        .card
        .filter(|text| !text.trim().is_empty())
        .ok_or(PurchaseBlock::MissingAttestation)?;
    if let Some(expected) = intent.exact_amount_card_override {
        if expected.trim().is_empty() || card != expected {
            return Err(PurchaseBlock::WrongCard);
        }
    } else if intent.buyer_id != "jiyoung_c" && card != DEFAULT_PURCHASE_CARD {
        return Err(PurchaseBlock::WrongCard);
    }
    Ok(())
}

fn check_attestation_text(expected: &str, observed: Option<&str>) -> PurchaseDecision {
    let observed = observed
        .filter(|text| !text.trim().is_empty())
        .ok_or(PurchaseBlock::MissingAttestation)?;
    if observed != expected {
        return Err(PurchaseBlock::AttestationMismatch);
    }
    Ok(())
}

fn looks_like_real_mobile(text: &str) -> bool {
    let mut digits = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ('\u{ff10}'..='\u{ff19}').contains(&ch) {
            digits.push(char::from(b'0' + (ch as u32 - 0xff10) as u8));
        }
    }
    let national = if let Some(rest) = digits
        .strip_prefix("0082")
        .or_else(|| digits.strip_prefix("82"))
    {
        if rest.starts_with('0') {
            rest
        } else if matches!(rest.get(..2), Some("10" | "11" | "16" | "17" | "18" | "19"))
            && rest.len() >= 9
        {
            return true;
        } else {
            digits.as_str()
        }
    } else {
        digits.as_str()
    };
    matches!(
        national.get(..3),
        Some("010" | "011" | "016" | "017" | "018" | "019")
    )
}

fn exact_boundary(intent: &PurchaseIntent<'_>, proof: &PurchaseProof<'_>) -> PurchaseDecision {
    if proof.buyer_id != intent.buyer_id
        || !matches!(
            intent.buyer_id,
            "reflexion" | "reflex777" | "lgdirect" | "jiyoung_c"
        )
    {
        return Err(PurchaseBlock::UnassignedBuyer);
    }
    let button = proof
        .button_amount_won
        .ok_or(PurchaseBlock::MissingAttestation)?;
    if button != intent.target_amount_won {
        return Err(PurchaseBlock::AmountMismatch);
    }
    Ok(())
}

struct JsonProduct<'a>(Product<'a>);

impl fmt::Display for JsonProduct<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            r#"{{"model_key":{},"name":{}}}"#,
            Quoted(self.0.model_key),
            Quoted(self.0.name)
        )
    }
}

struct JsonOption<T>(Option<T>);

impl<T: fmt::Display> fmt::Display for JsonOption<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => fmt::Display::fmt(value, f),
            None => f.write_str("null"),
        }
    }
}

struct CardOverride<'a>(Option<&'a str>);

impl fmt::Display for CardOverride<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(card) = self.0 {
            write!(f, r#", "exact_amount_card_override":{}"#, Quoted(card))?;
        }
        Ok(())
    }
}

fn require_true(value: &Value<'_>, key: &str) -> Result<(), ClientError> {
    (value.get(key).and_then(Value::boolean) == Some(true))
        .then_some(())
        .ok_or(ClientError::Protocol)
}

/// ilux main and the requested cutover lease contract share the v1 header but not the payload.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LeaseWireContract {
    #[default]
    Main,
    Specified,
}

#[derive(Clone, Copy)]
pub struct AdbLeaseRequest<'a> {
    pub serial: &'a str,
    pub owner: &'a str,
    /// Capture immediately before acquiring. `Main` primary uses ilux's clock instead.
    pub now_ms: u64,
    pub ttl_ms: NonZeroU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseGrant {
    pub fencing_token: NonZeroU64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    InvalidInput,
    Busy,
    Expired,
    StaleToken,
    WrongAuthority,
    ClockUnavailable,
    Unavailable(ClientError),
}

impl From<ClientError> for LeaseError {
    fn from(error: ClientError) -> Self {
        if error == ClientError::Remote(RemoteCode::StaleFencingToken) {
            Self::StaleToken
        } else {
            Self::Unavailable(error)
        }
    }
}

/// The existing local lock implementation. Use one shared instance/store for a device.
pub trait LocalAdbLeases {
    fn acquire(
        &mut self,
        key: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: NonZeroU64,
    ) -> Result<LeaseGrant, LeaseError>;
    fn release(
        &mut self,
        key: &str,
        owner: &str,
        fencing_token: NonZeroU64,
        now_ms: u64,
    ) -> Result<(), LeaseError>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Authority {
    Local,
    Ilux(SocketAddr, LeaseWireContract),
}

/// A grant tied to its original authority, device and owner.
#[must_use = "ADB work must not proceed without a live fencing grant"]
pub struct AdbLease {
    key: String,
    owner: String,
    grant: LeaseGrant,
    authority: Authority,
}

impl fmt::Debug for AdbLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdbLease")
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

impl AdbLease {
    pub fn lease_key(&self) -> &str {
        &self.key
    }
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub const fn fencing_token(&self) -> NonZeroU64 {
        self.grant.fencing_token
    }
    pub const fn expires_at_ms(&self) -> u64 {
        self.grant.expires_at_ms
    }

    /// Reconstruct a primary remote lease receipt persisted across CLI invocations.
    ///
    /// Binds strictly to `Authority::Ilux(endpoint, wire)` so `AdbLeaseCutoverRouter::release`
    /// still rejects any mismatching mode, endpoint, or wire contract with `WrongAuthority`.
    pub fn from_persisted_primary(
        serial: &str,
        owner: &str,
        grant: LeaseGrant,
        endpoint: SocketAddr,
        wire: LeaseWireContract,
    ) -> Result<Self, LeaseError> {
        let valid = |text: &str| {
            !text.is_empty()
                && text.len() <= 255
                && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        };
        if !valid(serial)
            || !valid(owner)
            || !endpoint.ip().is_loopback()
            || endpoint.port() == 0
            || matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0)
        {
            return Err(LeaseError::InvalidInput);
        }
        Ok(Self {
            key: format!("adb:{serial}"),
            owner: owner.to_owned(),
            grant,
            authority: Authority::Ilux(endpoint, wire),
        })
    }
}

pub struct AdbLeaseCutoverRouter<'a> {
    mode: CutoverMode,
    client: &'a IluxClient,
    wire: LeaseWireContract,
}

impl<'a> AdbLeaseCutoverRouter<'a> {
    pub const fn new(mode: CutoverMode, client: &'a IluxClient) -> Self {
        Self {
            mode,
            client,
            wire: LeaseWireContract::Main,
        }
    }

    pub const fn with_lease_contract(mut self, wire: LeaseWireContract) -> Self {
        self.wire = wire;
        self
    }

    fn authority(&self) -> Authority {
        match self.mode {
            CutoverMode::Off | CutoverMode::Shadow => Authority::Local,
            CutoverMode::Primary => Authority::Ilux(self.client.endpoint(), self.wire),
        }
    }

    pub fn acquire(
        &self,
        request: AdbLeaseRequest<'_>,
        request_id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> Result<AdbLease, LeaseError> {
        let result = self.acquire_inner(request, request_id, local);
        audit(AuditEvent {
            mode: self.mode,
            request_id,
            outcome: AuditOutcome::Acquire(result.as_ref().map(|_| ()).map_err(|e| *e)),
        });
        result
    }

    fn acquire_inner(
        &self,
        request: AdbLeaseRequest<'_>,
        id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
    ) -> Result<AdbLease, LeaseError> {
        let AdbLeaseRequest {
            serial,
            owner,
            now_ms,
            ttl_ms,
        } = request;
        let valid = |text: &str| {
            !text.is_empty()
                && text.len() <= 255
                && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        };
        if !valid(serial) || !valid(owner) {
            return Err(LeaseError::InvalidInput);
        }
        let authority = self.authority();
        if !matches!(authority, Authority::Ilux(_, LeaseWireContract::Main))
            && now_ms.checked_add(ttl_ms.get()).is_none()
        {
            return Err(LeaseError::InvalidInput);
        }
        let key = format!("adb:{serial}");
        let (grant, checked_at) = match authority {
            Authority::Local => (local.acquire(&key, owner, now_ms, ttl_ms)?, now_ms),
            Authority::Ilux(_, LeaseWireContract::Main) => {
                let grant = self
                    .client
                    .rpc(
                        "storage.acquire_lease",
                        format_args!(
                            r#"{{"lease_key":{},"owner":{},"lease_ms":{ttl_ms}}}"#,
                            Quoted(&key),
                            Quoted(owner)
                        ),
                        id,
                        |value| match value.get("outcome").and_then(Value::text) {
                            Some("Acquired") => parse_grant(value).map(Some),
                            Some("Busy")
                                if value.get("fencing_token").is_none()
                                    && value.get("expires_at_ms").is_none() =>
                            {
                                Ok(None)
                            }
                            _ => Err(ClientError::Protocol),
                        },
                    )?
                    .ok_or(LeaseError::Busy)?;
                (grant, unix_ms()?)
            }
            Authority::Ilux(_, LeaseWireContract::Specified) => {
                let start = Instant::now();
                let grant = self.client.rpc(
                    "storage.acquire_lease",
                    format_args!(
                        r#"{{"lease_key":{},"owner":{},"now_ms":{now_ms},"ttl_ms":{ttl_ms}}}"#,
                        Quoted(&key),
                        Quoted(owner)
                    ),
                    id,
                    |value| {
                        if value.get("outcome").is_some() {
                            return Err(ClientError::Protocol);
                        }
                        parse_grant(value)
                    },
                )?;
                (
                    grant,
                    now_ms
                        .saturating_add(start.elapsed().as_millis().try_into().unwrap_or(u64::MAX)),
                )
            }
        };
        if grant.expires_at_ms <= checked_at {
            return Err(LeaseError::Expired);
        }
        Ok(AdbLease {
            key,
            owner: owner.to_owned(),
            grant,
            authority,
        })
    }

    /// Release the exact grant; never switch authorities or retry inside the adapter.
    pub fn release(
        &self,
        lease: &AdbLease,
        now_ms: u64,
        request_id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> Result<(), LeaseError> {
        let result = self.release_inner(lease, now_ms, request_id, local);
        audit(AuditEvent {
            mode: self.mode,
            request_id,
            outcome: AuditOutcome::Release(result),
        });
        result
    }

    fn release_inner(
        &self,
        lease: &AdbLease,
        now_ms: u64,
        id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
    ) -> Result<(), LeaseError> {
        let authority = self.authority();
        if lease.authority != authority {
            return Err(LeaseError::WrongAuthority);
        }
        let key = Quoted(&lease.key);
        let token = lease.fencing_token();
        match authority {
            Authority::Local => local.release(&lease.key, &lease.owner, token, now_ms),
            Authority::Ilux(_, LeaseWireContract::Main) => self
                .client
                .rpc(
                    "storage.release_lease",
                    format_args!(r#"{{"lease_key":{key},"fencing_token":{token}}}"#),
                    id,
                    |value| {
                        (value.get("outcome").and_then(Value::text) == Some("Released")
                            && value.get("released").is_none())
                        .then_some(())
                        .ok_or(ClientError::Protocol)
                    },
                )
                .map_err(LeaseError::from),
            Authority::Ilux(_, LeaseWireContract::Specified) => {
                let released = self.client.rpc(
                    "storage.release_lease",
                    format_args!(
                        r#"{{"lease_key":{key},"owner":{},"fencing_token":{token}}}"#,
                        Quoted(&lease.owner)
                    ),
                    id,
                    |value| {
                        if value.get("outcome").is_some() {
                            return Err(ClientError::Protocol);
                        }
                        value
                            .get("released")
                            .and_then(Value::boolean)
                            .ok_or(ClientError::Protocol)
                    },
                )?;
                released.then_some(()).ok_or(LeaseError::StaleToken)
            }
        }
    }
}

fn parse_grant(value: &Value<'_>) -> Result<LeaseGrant, ClientError> {
    let number = |key| {
        value
            .get(key)
            .and_then(Value::unsigned)
            .ok_or(ClientError::Protocol)
    };
    let fencing_token = NonZeroU64::new(number("fencing_token")?).ok_or(ClientError::Protocol)?;
    Ok(LeaseGrant {
        fencing_token,
        expires_at_ms: number("expires_at_ms")?,
    })
}

fn unix_ms() -> Result<u64, LeaseError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| time.as_millis().try_into().ok())
        .ok_or(LeaseError::ClockUnavailable)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Purchase(PurchaseOutcome),
    Acquire(Result<(), LeaseError>),
    Release(Result<(), LeaseError>),
}

/// Contains only decision metadata and the same scrubbed ID sent over TCP.
#[derive(Debug)]
pub struct AuditEvent<'a> {
    pub mode: CutoverMode,
    pub outcome: AuditOutcome,
    pub request_id: Option<&'a RequestId>,
}

impl fmt::Display for AuditEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mode={:?} outcome={:?}", self.mode, self.outcome)?;
        if let Some(id) = self.request_id {
            write!(f, " request_id={}", id.as_str())?;
        }
        Ok(())
    }
}
