//! Exact `i128` won arithmetic and the 1-won-exact payment gate.
//!
//! Owner rule: never optimize the payable amount up or down. If the UI pay
//! button after card discount differs from the settlement-sheet target by
//! even 1 won, block with [`GateCode::BlockAmountMismatch`].

use std::fmt;

use android_core_platform::normalize::fold_confusables;

/// Denominator for basis-point discounts (1 bp = 0.01%).
pub const BP_DENOMINATOR: i128 = 10_000;

/// Maximum basis points accepted for a card instant discount (100%).
pub const MAX_DISCOUNT_BP: u32 = 10_000;

/// Public decision code for an allowed preflight.
pub const CODE_ALLOW: &str = "ALLOW";
/// Public decision code when the UI amount differs from the target amount,
/// whether higher or lower.
pub const CODE_BLOCK_AMOUNT_MISMATCH: &str = "BLOCK_AMOUNT_MISMATCH";
/// Public decision code for malformed or non-positive amount inputs.
pub const CODE_BLOCK_INVALID_AMOUNT: &str = "BLOCK_INVALID_AMOUNT";

/// Errors produced by won parsing, settlement parsing, and discount math.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmountError {
    /// The input contained no digits.
    Empty,
    /// A non-digit, non-comma character was found in the number.
    InvalidCharacter(char),
    /// Comma grouping is not valid Korean thousands grouping.
    InvalidGrouping,
    /// The number does not fit into `i128`.
    Overflow,
    /// A settlement sheet line is malformed.
    MalformedSettlement(&'static str),
    /// The same model correction appeared twice.
    DuplicateModel(String),
    /// The settlement sheet has no base amount line.
    MissingBaseAmount,
    /// A discount rule field is invalid.
    InvalidDiscount(&'static str),
    /// The computed discount is larger than the listed price.
    DiscountExceedsPrice,
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("amount is empty"),
            Self::InvalidCharacter(ch) => write!(f, "invalid character in amount: {ch:?}"),
            Self::InvalidGrouping => f.write_str("invalid thousands grouping in amount"),
            Self::Overflow => f.write_str("amount overflows i128"),
            Self::MalformedSettlement(reason) => write!(f, "malformed settlement sheet: {reason}"),
            Self::DuplicateModel(model) => {
                write!(f, "duplicate settlement correction for {model:?}")
            }
            Self::MissingBaseAmount => f.write_str("settlement sheet is missing a base amount"),
            Self::InvalidDiscount(reason) => write!(f, "invalid discount rule: {reason}"),
            Self::DiscountExceedsPrice => {
                f.write_str("computed card discount exceeds the listed price")
            }
        }
    }
}

impl std::error::Error for AmountError {}

fn strip_ascii_suffix_ci<'a>(input: &'a str, suffix: &str) -> Option<&'a str> {
    let len = input.len();
    let slen = suffix.len();
    if len < slen || !suffix.is_ascii() {
        return None;
    }
    let tail = input.get(len - slen..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        Some(input[..len - slen].trim_end())
    } else {
        None
    }
}

/// Parse a won amount strictly into `i128`.
///
/// Accepts plain digits (`1234500`), comma-grouped digits (`1,234,500`),
/// an optional trailing `원` or `won`, and an optional leading `₩`.
/// Negative, decimal, and malformed-grouping inputs are rejected.
pub fn parse_won(input: &str) -> Result<i128, AmountError> {
    let mut s = input.trim();
    if s.is_empty() {
        return Err(AmountError::Empty);
    }
    if let Some(rest) = s.strip_suffix('원') {
        s = rest.trim_end();
    } else if let Some(rest) = strip_ascii_suffix_ci(s, "won") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix('₩') {
        s = rest.trim_start();
    }
    if s.is_empty() {
        return Err(AmountError::Empty);
    }

    if !s.contains(',') {
        let mut total: i128 = 0;
        for ch in s.chars() {
            if !ch.is_ascii_digit() {
                return Err(AmountError::InvalidCharacter(ch));
            }
            total = total
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(ch as u8 - b'0')))
                .ok_or(AmountError::Overflow)?;
        }
        return Ok(total);
    }

    let mut groups = s.split(',');
    let first = groups.next().unwrap_or("");
    if first.is_empty() {
        return Err(AmountError::InvalidGrouping);
    }
    if let Some(ch) = first.chars().find(|c| !c.is_ascii_digit()) {
        return Err(AmountError::InvalidCharacter(ch));
    }
    if first.len() > 3 {
        return Err(AmountError::InvalidGrouping);
    }
    let mut total: i128 = 0;
    for ch in first.chars() {
        total = total
            .checked_mul(10)
            .and_then(|v| v.checked_add(i128::from(ch as u8 - b'0')))
            .ok_or(AmountError::Overflow)?;
    }
    for group in groups {
        if let Some(ch) = group.chars().find(|c| !c.is_ascii_digit()) {
            return Err(AmountError::InvalidCharacter(ch));
        }
        if group.len() != 3 {
            return Err(AmountError::InvalidGrouping);
        }
        for ch in group.chars() {
            total = total
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(ch as u8 - b'0')))
                .ok_or(AmountError::Overflow)?;
        }
    }
    Ok(total)
}

/// A `모델 : 금액` correction entry from the settlement sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAmount {
    /// Trimmed model name from the sheet.
    pub model: String,
    /// Corrected exact amount in won.
    pub amount_won: i128,
}

fn split_label_amount(line: &str) -> Option<(&str, &str)> {
    let colon = line.find([':', '：'])?;
    Some((
        &line[..colon],
        &line[colon + line[colon..].chars().next()?.len_utf8()..],
    ))
}

fn model_key(model: &str) -> String {
    let mut key = fold_confusables(model);
    key.retain(|c| !c.is_whitespace());
    key
}

fn is_base_label(label: &str) -> bool {
    matches!(
        label.to_ascii_lowercase().as_str(),
        "기본" | "기본금액" | "기본 금액" | "기본가" | "base" | "base_amount" | "base amount"
    )
}

/// Settlement sheet: a base amount plus per-model corrections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementTable {
    /// Base settlement amount in won.
    pub base_amount_won: i128,
    /// Per-model correction entries.
    pub corrections: Vec<ModelAmount>,
}

impl SettlementTable {
    /// Parse a settlement sheet.
    ///
    /// Format: one `라벨 : 금액` per line. A base line is labelled
    /// `기본금액`, `기본`, or `base`; every other label is a model
    /// correction (for example `S26 Ultra : 1,150,000원`). Blank lines and
    /// `#` comments are ignored. All amounts must be positive.
    pub fn parse(text: &str) -> Result<Self, AmountError> {
        let mut base: Option<i128> = None;
        let mut corrections: Vec<ModelAmount> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (label, value_text) = split_label_amount(line)
                .ok_or(AmountError::MalformedSettlement("expected '라벨 : 금액'"))?;
            let label = label.trim();
            let value = parse_won(value_text)?;
            if value <= 0 {
                return Err(AmountError::MalformedSettlement(
                    "settlement amounts must be positive",
                ));
            }
            if is_base_label(label) {
                if base.is_some() {
                    return Err(AmountError::MalformedSettlement("duplicate base amount"));
                }
                base = Some(value);
            } else {
                if label.is_empty() {
                    return Err(AmountError::MalformedSettlement("empty model name"));
                }
                let key = model_key(label);
                if corrections.iter().any(|entry| model_key(&entry.model) == key) {
                    return Err(AmountError::DuplicateModel(label.to_string()));
                }
                corrections.push(ModelAmount {
                    model: label.to_string(),
                    amount_won: value,
                });
            }
        }
        let base_amount_won = base.ok_or(AmountError::MissingBaseAmount)?;
        Ok(Self {
            base_amount_won,
            corrections,
        })
    }

    /// Resolve the exact target amount for a model, applying a correction
    /// when one exists. Unknown/absent models fall back to the base amount.
    pub fn target_amount(&self, model: Option<&str>) -> i128 {
        model
            .and_then(|model| self.correction(model))
            .unwrap_or(self.base_amount_won)
    }

    /// The amount listed for `model`, ignoring case and spacing.
    pub fn correction(&self, model: &str) -> Option<i128> {
        let key = model_key(model);
        self.corrections
            .iter()
            .find(|entry| model_key(&entry.model) == key)
            .map(|entry| entry.amount_won)
    }
}

/// Kind of card instant discount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscountKind {
    /// Basis points of the listed price, floored to whole won
    /// (`price * bp / 10_000`).
    BasisPoints(u32),
    /// Fixed won discount.
    Fixed(i128),
}

/// Card instant-discount rule with exact integer arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardDiscount {
    /// Percentage or fixed rule.
    pub kind: DiscountKind,
    /// Optional cap on the discount in won.
    pub max_discount_won: Option<i128>,
    /// Minimum listed price required for the discount (0 means always).
    pub min_spend_won: i128,
}

impl CardDiscount {
    /// Basis-point discount rule (floor to whole won).
    pub fn bp(bp: u32) -> Self {
        Self {
            kind: DiscountKind::BasisPoints(bp),
            max_discount_won: None,
            min_spend_won: 0,
        }
    }

    /// Fixed-won discount rule.
    pub fn fixed(amount_won: i128) -> Self {
        Self {
            kind: DiscountKind::Fixed(amount_won),
            max_discount_won: None,
            min_spend_won: 0,
        }
    }

    /// Set the maximum discount cap.
    pub fn with_max(mut self, max_discount_won: i128) -> Self {
        self.max_discount_won = Some(max_discount_won);
        self
    }

    /// Set the minimum spend for the discount to apply.
    pub fn with_min_spend(mut self, min_spend_won: i128) -> Self {
        self.min_spend_won = min_spend_won;
        self
    }

    /// Validate static rule fields.
    pub fn validate(&self) -> Result<(), AmountError> {
        match self.kind {
            DiscountKind::BasisPoints(bp) => {
                if bp > MAX_DISCOUNT_BP {
                    return Err(AmountError::InvalidDiscount(
                        "basis points must be <= 10000",
                    ));
                }
            }
            DiscountKind::Fixed(amount) => {
                if amount < 0 {
                    return Err(AmountError::InvalidDiscount("fixed discount is negative"));
                }
            }
        }
        if let Some(max) = self.max_discount_won {
            if max < 0 {
                return Err(AmountError::InvalidDiscount("max discount is negative"));
            }
        }
        if self.min_spend_won < 0 {
            return Err(AmountError::InvalidDiscount("min spend is negative"));
        }
        Ok(())
    }

    /// Compute the exact discount in won for `price_won`.
    ///
    /// `basis points` are floored to whole won; the cap is applied after
    /// flooring, and the minimum-spend threshold is inclusive.
    pub fn discount_for(&self, price_won: i128) -> Result<i128, AmountError> {
        self.validate()?;
        if price_won < 0 {
            return Err(AmountError::InvalidDiscount("price is negative"));
        }
        if price_won < self.min_spend_won {
            return Ok(0);
        }
        let raw = match self.kind {
            DiscountKind::BasisPoints(bp) => price_won
                .checked_mul(i128::from(bp))
                .ok_or(AmountError::Overflow)?
                .checked_div(BP_DENOMINATOR)
                .ok_or(AmountError::Overflow)?,
            DiscountKind::Fixed(amount) => amount,
        };
        let capped = match self.max_discount_won {
            Some(max) => raw.min(max),
            None => raw,
        };
        if capped > price_won {
            return Err(AmountError::DiscountExceedsPrice);
        }
        Ok(capped)
    }

    /// Compute the exact payable amount after the discount.
    pub fn payable_for(&self, listed_price_won: i128) -> Result<i128, AmountError> {
        let discount = self.discount_for(listed_price_won)?;
        listed_price_won
            .checked_sub(discount)
            .ok_or(AmountError::Overflow)
    }
}

/// Gate decision code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateCode {
    /// Target and UI amounts match exactly (and discount math agrees).
    Allow,
    /// Any positive/negative difference from the target amount, including
    /// a discount-payable mismatch.
    BlockAmountMismatch,
    /// Non-positive, missing, or invalid amount/discount inputs.
    BlockInvalidAmount,
}

impl GateCode {
    /// Stable string code used by CLI and attestations.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => CODE_ALLOW,
            Self::BlockAmountMismatch => CODE_BLOCK_AMOUNT_MISMATCH,
            Self::BlockInvalidAmount => CODE_BLOCK_INVALID_AMOUNT,
        }
    }
}

/// Inputs for one exact-won gate evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactWonRequest {
    /// Expected final payment amount in won (settlement sheet base +
    /// model correction).
    pub target_amount_won: i128,
    /// Amount displayed on the UI pay button after card discount.
    pub ui_pay_button_after_card_discount_won: i128,
    /// Optional listed price before card discount, used to verify the
    /// discount arithmetic.
    pub listed_price_won: Option<i128>,
    /// Optional card instant-discount rule. Requires `listed_price_won`.
    pub discount: Option<CardDiscount>,
    /// Optional UI price before card discount (cross-check only).
    pub ui_pay_button_before_discount_won: Option<i128>,
}

/// Full gate result, kept for attestation output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateDecision {
    /// Gate outcome code.
    pub code: GateCode,
    /// Settlement target amount.
    pub target_amount_won: i128,
    /// UI pay-button amount after card discount.
    pub ui_amount_won: i128,
    /// Computed discount in won when a listed price was supplied.
    pub computed_discount_won: Option<i128>,
    /// Listed price minus computed discount when supplied.
    pub expected_payable_won: Option<i128>,
    /// Signed `ui - target` delta in won.
    pub delta_won: i128,
    /// Human-readable reason (not a contract; use [`Self::code`]).
    pub reason: &'static str,
}

impl GateDecision {
    /// True only for exact match.
    pub fn allowed(&self) -> bool {
        self.code == GateCode::Allow
    }
}

/// 1-won-exact payment preflight gate.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExactWonGate;

impl ExactWonGate {
    /// Evaluate the exact-won gate.
    ///
    /// Both overpayment and underpayment are blocked with
    /// `BLOCK_AMOUNT_MISMATCH`. When `listed_price_won` is supplied, the
    /// exact discount math must produce `target_amount_won` as well.
    pub fn evaluate(req: &ExactWonRequest) -> GateDecision {
        let delta_won = req
            .ui_pay_button_after_card_discount_won
            .saturating_sub(req.target_amount_won);
        let invalid = |reason: &'static str| GateDecision {
            code: GateCode::BlockInvalidAmount,
            target_amount_won: req.target_amount_won,
            ui_amount_won: req.ui_pay_button_after_card_discount_won,
            computed_discount_won: None,
            expected_payable_won: None,
            delta_won,
            reason,
        };
        let mismatch = |computed_discount_won: Option<i128>,
                        expected_payable_won: Option<i128>,
                        reason: &'static str| GateDecision {
            code: GateCode::BlockAmountMismatch,
            target_amount_won: req.target_amount_won,
            ui_amount_won: req.ui_pay_button_after_card_discount_won,
            computed_discount_won,
            expected_payable_won,
            delta_won,
            reason,
        };

        if req.target_amount_won <= 0 || req.ui_pay_button_after_card_discount_won <= 0 {
            return invalid("target and UI payment amounts must be positive");
        }
        if req.discount.is_some() && req.listed_price_won.is_none() {
            return invalid("a discount rule requires a listed price");
        }
        if let Some(listed) = req.listed_price_won {
            if listed <= 0 {
                return invalid("listed price must be positive");
            }
        }
        if let Some(before) = req.ui_pay_button_before_discount_won {
            if before <= 0 {
                return invalid("UI pre-discount amount must be positive");
            }
        }

        let Some(listed) = req.listed_price_won else {
            if req.ui_pay_button_after_card_discount_won != req.target_amount_won {
                return mismatch(None, None, "UI pay amount differs from settlement target");
            }
            return GateDecision {
                code: GateCode::Allow,
                target_amount_won: req.target_amount_won,
                ui_amount_won: req.ui_pay_button_after_card_discount_won,
                computed_discount_won: None,
                expected_payable_won: None,
                delta_won,
                reason: "UI pay amount matches settlement target exactly",
            };
        };

        let computed_discount = match req.discount {
            Some(discount) => match discount.discount_for(listed) {
                Ok(value) => value,
                Err(_) => return invalid("card discount rule is invalid for the listed price"),
            },
            None => 0,
        };
        let Some(expected_payable) = listed.checked_sub(computed_discount) else {
            return invalid("discounted payable amount overflows");
        };
        if expected_payable <= 0 {
            return invalid("discounted payable amount must be positive");
        }
        if let Some(before) = req.ui_pay_button_before_discount_won {
            if before != listed {
                return mismatch(
                    Some(computed_discount),
                    Some(expected_payable),
                    "UI pre-discount amount differs from listed price",
                );
            }
        }
        if expected_payable != req.target_amount_won {
            return mismatch(
                Some(computed_discount),
                Some(expected_payable),
                "discount calculation does not land on the settlement target",
            );
        }
        if req.ui_pay_button_after_card_discount_won != req.target_amount_won {
            return mismatch(
                Some(computed_discount),
                Some(expected_payable),
                "UI pay amount differs from settlement target",
            );
        }
        GateDecision {
            code: GateCode::Allow,
            target_amount_won: req.target_amount_won,
            ui_amount_won: req.ui_pay_button_after_card_discount_won,
            computed_discount_won: Some(computed_discount),
            expected_payable_won: Some(expected_payable),
            delta_won,
            reason: "UI pay amount matches settlement target and card discount math",
        }
    }
}
