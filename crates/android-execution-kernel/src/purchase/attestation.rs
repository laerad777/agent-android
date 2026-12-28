//! Fail-closed exact-won purchase pre-payment attestation compatibility.
//!
//! Validates [`PurchaseAttestation`] and delegates exact-won arithmetic to
//! [`crate::purchase::amount::ExactWonGate`] (single arithmetic path).
//!
//! Note: [`attestation_digest`] is a deterministic audit trail digest, **not**
//! an authorization credential or cryptographic signature.

use crate::purchase::amount::{ExactWonGate, ExactWonRequest, GateCode};

/// Deterministic attestation digest using 64-bit FNV-1a over a canonical,
/// length-prefixed encoding of every field.
///
/// This digest is for audit correlation only and is not an authorization
/// credential.
pub fn attestation_digest(att: &PurchaseAttestation) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash = feed_str(hash, "android-execution-kernel/purchase-attestation/v1");
    hash = feed_str(hash, &att.buyer_id);
    hash = feed_u64(hash, att.assigned_ids.len() as u64);
    for id in &att.assigned_ids {
        hash = feed_str(hash, id);
    }
    hash = feed_str(hash, &att.product);
    hash = feed_str(hash, &att.option);
    hash = feed_u64(hash, u64::from(att.qty));
    hash = feed_i128(hash, att.target_pay_krw);
    hash = feed_i128(hash, att.actual_pay_button_krw);
    hash = feed_str(hash, &att.card_last4);
    hash = feed_u8(hash, u8::from(att.has_safe_phone_number));
    hash = feed_u8(hash, u8::from(att.random_address_verified));
    hash
}

/// Format a digest as a fixed-width lowercase hexadecimal string.
pub fn digest_hex(digest: u64) -> String {
    format!("{digest:016x}")
}

/// Purchase attestation captured from the checkout UI immediately before the
/// pay button is pressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurchaseAttestation {
    pub buyer_id: String,
    /// Buyer/account IDs assigned to this purchase job.
    pub assigned_ids: Vec<String>,
    pub product: String,
    pub option: String,
    pub qty: u32,
    /// Quoted total in KRW.
    pub target_pay_krw: i128,
    /// Total rendered on the actual pay button in KRW.
    pub actual_pay_button_krw: i128,
    pub card_last4: String,
    /// Safe phone number (안심번호) was issued and attached to the order.
    pub has_safe_phone_number: bool,
    /// Randomized address verification completed.
    pub random_address_verified: bool,
}

/// Deterministic verdict of [`evaluate_purchase_payment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurchaseVerdict {
    /// Every invariant matched exactly; the attestation digest is included for
    /// the audit trail (not an authorization credential).
    AllowExactPayment { digest: u64 },
    /// `buyer_id` is empty or not present in `assigned_ids`.
    BlockUnassignedBuyer,
    /// The pay button total differs from the quoted total by any amount,
    /// including one won cheaper or one won more expensive.
    BlockAmountMismatch {
        expected: i128,
        actual: i128,
        diff: i128,
    },
    /// Quantity is zero.
    BlockInvalidQuantity { qty: u32 },
    /// Quoted or rendered total is zero or negative.
    BlockNonPositiveAmount {
        target_pay_krw: i128,
        actual_pay_button_krw: i128,
    },
    /// Safe phone number (안심번호) was not issued/attached.
    BlockMissingSafePhoneNumber,
    /// Randomized address was not verified.
    BlockUnverifiedRandomAddress,
}

impl PurchaseVerdict {
    /// True only for [`PurchaseVerdict::AllowExactPayment`].
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::AllowExactPayment { .. })
    }

    /// True for every blocking verdict.
    pub fn is_blocked(&self) -> bool {
        !self.is_allowed()
    }

    /// Digest carried by an allow verdict.
    pub fn digest(&self) -> Option<u64> {
        match self {
            Self::AllowExactPayment { digest } => Some(*digest),
            _ => None,
        }
    }

    /// Stable machine-readable reason code for logs and metrics.
    pub fn code(&self) -> &'static str {
        match self {
            Self::AllowExactPayment { .. } => "ALLOW_EXACT_PAYMENT",
            Self::BlockUnassignedBuyer => "BLOCK_UNASSIGNED_BUYER",
            Self::BlockAmountMismatch { .. } => "BLOCK_AMOUNT_MISMATCH",
            Self::BlockInvalidQuantity { .. } => "BLOCK_INVALID_QUANTITY",
            Self::BlockNonPositiveAmount { .. } => "BLOCK_NON_POSITIVE_AMOUNT",
            Self::BlockMissingSafePhoneNumber => "BLOCK_MISSING_SAFE_PHONE_NUMBER",
            Self::BlockUnverifiedRandomAddress => "BLOCK_UNVERIFIED_RANDOM_ADDRESS",
        }
    }
}

/// Evaluate a purchase attestation fail-closed.
///
/// Precedence is deterministic:
/// 1. buyer assignment,
/// 2. quantity (`qty == 0`),
/// 3. exact-won gate (`ExactWonGate::evaluate`),
/// 4. safe phone number and randomized address attestations.
pub fn evaluate_purchase_payment(att: &PurchaseAttestation) -> PurchaseVerdict {
    if att.buyer_id.trim().is_empty() || !att.assigned_ids.iter().any(|id| id == &att.buyer_id) {
        return PurchaseVerdict::BlockUnassignedBuyer;
    }

    if att.qty == 0 {
        return PurchaseVerdict::BlockInvalidQuantity { qty: att.qty };
    }

    let gate_req = ExactWonRequest {
        target_amount_won: att.target_pay_krw,
        ui_pay_button_after_card_discount_won: att.actual_pay_button_krw,
        listed_price_won: None,
        discount: None,
        ui_pay_button_before_discount_won: None,
    };
    let gate_decision = ExactWonGate::evaluate(&gate_req);
    match gate_decision.code {
        GateCode::BlockInvalidAmount => {
            return PurchaseVerdict::BlockNonPositiveAmount {
                target_pay_krw: att.target_pay_krw,
                actual_pay_button_krw: att.actual_pay_button_krw,
            };
        }
        GateCode::BlockAmountMismatch => {
            return PurchaseVerdict::BlockAmountMismatch {
                expected: gate_decision.target_amount_won,
                actual: gate_decision.ui_amount_won,
                diff: gate_decision.delta_won,
            };
        }
        GateCode::Allow => {}
    }

    if !att.has_safe_phone_number {
        return PurchaseVerdict::BlockMissingSafePhoneNumber;
    }

    if !att.random_address_verified {
        return PurchaseVerdict::BlockUnverifiedRandomAddress;
    }

    PurchaseVerdict::AllowExactPayment {
        digest: attestation_digest(att),
    }
}

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn feed_u8(mut hash: u64, byte: u8) -> u64 {
    hash ^= u64::from(byte);
    hash.wrapping_mul(FNV_PRIME)
}

fn feed_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash = feed_u8(hash, byte);
    }
    hash
}

fn feed_u64(hash: u64, value: u64) -> u64 {
    feed_bytes(hash, &value.to_le_bytes())
}

fn feed_i128(hash: u64, value: i128) -> u64 {
    feed_bytes(hash, &value.to_le_bytes())
}

fn feed_str(hash: u64, value: &str) -> u64 {
    let hash = feed_u64(hash, value.len() as u64);
    feed_bytes(hash, value.as_bytes())
}
