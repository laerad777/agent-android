//! Buyer/device/card policy binding with fail-closed defaults.

use std::collections::BTreeMap;
use std::fmt;

/// Default owner card last-4 digits used by the built-in preset.
pub const DEFAULT_OWNER_CARD_LAST4: &str = "9905";
/// Default owner card label used by the built-in preset.
pub const DEFAULT_OWNER_CARD_LABEL: &str = "현대카드";
/// Default designated sub-account device serial used by the built-in preset.
pub const DEFAULT_SUB_DEVICE_SERIAL: &str = "sub-device-001";
/// Built-in owner buyer IDs.
pub const DEFAULT_OWNER_IDS: &[&str] = &["owner", "owner_main"];
/// Built-in sub buyer IDs.
pub const DEFAULT_SUB_IDS: &[&str] = &["sub", "sub_id"];

/// Configuration-time policy errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyConfigError {
    /// Buyer ID is empty after trimming.
    EmptyBuyerId,
    /// Device serial constraint is empty.
    EmptyDeviceSerial,
    /// Card label constraint is empty.
    EmptyCardLabel,
    /// Card last-4 must be exactly four ASCII digits.
    InvalidCardLast4(String),
    /// A buyer ID was registered twice.
    DuplicateBuyer(String),
    /// A policy table line is malformed.
    MalformedLine(usize),
    /// The policy table line has the wrong number of fields.
    WrongFieldCount(usize),
}

impl fmt::Display for PolicyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBuyerId => f.write_str("buyer id is empty"),
            Self::EmptyDeviceSerial => f.write_str("device serial is empty"),
            Self::EmptyCardLabel => f.write_str("card label is empty"),
            Self::InvalidCardLast4(value) => {
                write!(f, "card last4 must be 4 ASCII digits, got {value:?}")
            }
            Self::DuplicateBuyer(id) => write!(f, "duplicate policy for buyer {id:?}"),
            Self::MalformedLine(line) => write!(f, "malformed policy line {line}"),
            Self::WrongFieldCount(line) => {
                write!(f, "policy line {line} must have 4 pipe-separated fields")
            }
        }
    }
}

impl std::error::Error for PolicyConfigError {}

/// Policy constraint bound to one buyer ID.
///
/// `None` fields are unconstrained; `Some` fields must match exactly (label
/// comparison ignores whitespace and ASCII case).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuyerRule {
    /// Buyer identifier.
    pub buyer_id: String,
    /// Required device serial, if bound.
    pub allowed_device_serial: Option<String>,
    /// Required card last 4 digits, if bound.
    pub required_card_last4: Option<String>,
    /// Required card label, if bound.
    pub required_card_label: Option<String>,
}

impl BuyerRule {
    /// Start an unconstrained rule for `buyer_id`.
    pub fn new(buyer_id: impl Into<String>) -> Self {
        Self {
            buyer_id: buyer_id.into(),
            allowed_device_serial: None,
            required_card_last4: None,
            required_card_label: None,
        }
    }

    /// Bind an allowed device serial.
    pub fn with_device_serial(mut self, serial: impl Into<String>) -> Self {
        self.allowed_device_serial = Some(serial.into());
        self
    }

    /// Bind the required card last-4 digits.
    pub fn with_card_last4(mut self, last4: impl Into<String>) -> Self {
        self.required_card_last4 = Some(last4.into());
        self
    }

    /// Bind the required card label.
    pub fn with_card_label(mut self, label: impl Into<String>) -> Self {
        self.required_card_label = Some(label.into());
        self
    }

    fn normalized(self) -> Result<Self, PolicyConfigError> {
        let buyer_id = self.buyer_id.trim().to_string();
        if buyer_id.is_empty() {
            return Err(PolicyConfigError::EmptyBuyerId);
        }
        let normalize_opt = |value: Option<String>,
                             empty_err: PolicyConfigError|
         -> Result<Option<String>, PolicyConfigError> {
            match value {
                None => Ok(None),
                Some(raw) => {
                    let trimmed = raw.trim().to_string();
                    if trimmed.is_empty() {
                        Err(empty_err)
                    } else {
                        Ok(Some(trimmed))
                    }
                }
            }
        };
        let allowed_device_serial = normalize_opt(
            self.allowed_device_serial,
            PolicyConfigError::EmptyDeviceSerial,
        )?;
        let required_card_label =
            normalize_opt(self.required_card_label, PolicyConfigError::EmptyCardLabel)?;
        let required_card_last4 = match self.required_card_last4 {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    Some(trimmed)
                } else {
                    return Err(PolicyConfigError::InvalidCardLast4(raw));
                }
            }
        };
        Ok(Self {
            buyer_id,
            allowed_device_serial,
            required_card_last4,
            required_card_label,
        })
    }
}

/// Policy decision codes (all denials are fail-closed `DENY_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyCode {
    /// Every check passed.
    Allow,
    /// Buyer ID is not in the policy table.
    DenyUnregisteredBuyer,
    /// Device serial differs from the bound serial.
    DenyDeviceMismatch,
    /// Card last-4 differs from the bound last-4.
    DenyCardMismatch,
    /// Card label differs from the bound label.
    DenyCardLabelMismatch,
    /// A required field was absent/empty.
    DenyMissingField,
    /// The safe-number (안심번호) checkbox is not checked.
    DenySafeNumberUnchecked,
    /// Quantity is zero or differs from the expected quantity.
    DenyQuantityMismatch,
    /// Selected option is empty or differs from the expected option.
    DenyOptionMismatch,
}

impl PolicyCode {
    /// Stable string code used by CLI and attestations.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::DenyUnregisteredBuyer => "DENY_UNREGISTERED_BUYER",
            Self::DenyDeviceMismatch => "DENY_DEVICE_MISMATCH",
            Self::DenyCardMismatch => "DENY_CARD_MISMATCH",
            Self::DenyCardLabelMismatch => "DENY_CARD_LABEL_MISMATCH",
            Self::DenyMissingField => "DENY_MISSING_FIELD",
            Self::DenySafeNumberUnchecked => "DENY_SAFE_NUMBER_UNCHECKED",
            Self::DenyQuantityMismatch => "DENY_QUANTITY_MISMATCH",
            Self::DenyOptionMismatch => "DENY_OPTION_MISMATCH",
        }
    }
}

/// Policy evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Decision code.
    pub code: PolicyCode,
    /// Human-readable reason (not a contract).
    pub reason: &'static str,
}

impl PolicyDecision {
    /// True only for [`PolicyCode::Allow`].
    pub fn allowed(&self) -> bool {
        self.code == PolicyCode::Allow
    }

    fn allow(reason: &'static str) -> Self {
        Self {
            code: PolicyCode::Allow,
            reason,
        }
    }

    fn deny(code: PolicyCode, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

/// Runtime facts observed at the purchase screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuyerGateRequest<'a> {
    /// Buyer/account ID.
    pub buyer_id: &'a str,
    /// Device serial bound to the device.
    pub device_serial: &'a str,
    /// Card last-4 displayed by the UI (if available).
    pub card_last4: Option<&'a str>,
    /// Card label/issuer displayed by the UI (if available).
    pub card_label: Option<&'a str>,
    /// Whether the 안심번호 checkbox is checked.
    pub safe_number_checked: bool,
    /// Actual selected quantity.
    pub quantity: u32,
    /// Expected settlement quantity.
    pub expected_quantity: u32,
    /// Actual selected SKU option.
    pub selected_option: &'a str,
    /// Expected settlement SKU option.
    pub expected_option: &'a str,
}

fn normalized_eq(left: &str, right: &str) -> bool {
    let mut li = left
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| ch.to_ascii_lowercase());
    let mut ri = right
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| ch.to_ascii_lowercase());
    loop {
        match (li.next(), ri.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// Configurable `(buyer_id, allowed_device_serial, required_card_last4,
/// required_card_label)` policy table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuyerPolicy {
    rules: BTreeMap<String, BuyerRule>,
}

impl BuyerPolicy {
    /// Empty policy table (every buyer is denied until registered).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a rule; duplicate buyer IDs are rejected.
    pub fn add_rule(&mut self, rule: BuyerRule) -> Result<(), PolicyConfigError> {
        let rule = rule.normalized()?;
        if self.rules.contains_key(&rule.buyer_id) {
            return Err(PolicyConfigError::DuplicateBuyer(rule.buyer_id));
        }
        self.rules.insert(rule.buyer_id.clone(), rule);
        Ok(())
    }

    /// Builder variant of [`Self::add_rule`].
    pub fn with_rule(mut self, rule: BuyerRule) -> Result<Self, PolicyConfigError> {
        self.add_rule(rule)?;
        Ok(self)
    }

    /// Built-in preset: owners require card label `현대카드` and last-4
    /// `9905`; sub accounts require device serial `sub-device-001`.
    ///
    /// Use [`Self::parse_table`], [`Self::with_owner_preset`], or
    /// [`Self::with_sub_preset`] to override labels and serials.
    pub fn builtin_default() -> Self {
        let mut policy = Self::new();
        for &owner_id in DEFAULT_OWNER_IDS {
            let rule = BuyerRule::new(owner_id)
                .with_card_last4(DEFAULT_OWNER_CARD_LAST4)
                .with_card_label(DEFAULT_OWNER_CARD_LABEL);
            if let Ok(rule) = rule.normalized() {
                policy.rules.insert(rule.buyer_id.clone(), rule);
            }
        }
        for &sub_id in DEFAULT_SUB_IDS {
            let rule = BuyerRule::new(sub_id).with_device_serial(DEFAULT_SUB_DEVICE_SERIAL);
            if let Ok(rule) = rule.normalized() {
                policy.rules.insert(rule.buyer_id.clone(), rule);
            }
        }
        policy
    }

    /// Add owner preset rules (`owner_ids` -> card label + last-4).
    pub fn with_owner_preset(
        mut self,
        owner_ids: &[&str],
        card_label: &str,
        card_last4: &str,
    ) -> Result<Self, PolicyConfigError> {
        for &owner_id in owner_ids {
            self.add_rule(
                BuyerRule::new(owner_id)
                    .with_card_last4(card_last4)
                    .with_card_label(card_label),
            )?;
        }
        Ok(self)
    }

    /// Add sub-account preset rules (`sub_ids` -> designated device serial).
    pub fn with_sub_preset(
        mut self,
        sub_ids: &[&str],
        device_serial: &str,
    ) -> Result<Self, PolicyConfigError> {
        for &sub_id in sub_ids {
            self.add_rule(BuyerRule::new(sub_id).with_device_serial(device_serial))?;
        }
        Ok(self)
    }

    /// Parse a pipe-separated policy table.
    ///
    /// Each non-empty, non-comment line is:
    /// `buyer_id|allowed_device_serial|required_card_last4|required_card_label`.
    /// Use `*` for an unconstrained field.
    pub fn parse_table(text: &str) -> Result<Self, PolicyConfigError> {
        let mut policy = Self::new();
        for (index, raw_line) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('|').map(str::trim).collect();
            if fields.len() != 4 {
                return Err(PolicyConfigError::WrongFieldCount(line_no));
            }
            let buyer_id = fields[0];
            if buyer_id.is_empty() || buyer_id == "*" {
                return Err(PolicyConfigError::MalformedLine(line_no));
            }
            let optional = |value: &str| -> Option<String> {
                if value.is_empty() || value == "*" {
                    None
                } else {
                    Some(value.to_string())
                }
            };
            let mut rule = BuyerRule::new(buyer_id);
            if let Some(serial) = optional(fields[1]) {
                rule = rule.with_device_serial(serial);
            }
            if let Some(last4) = optional(fields[2]) {
                rule = rule.with_card_last4(last4);
            }
            if let Some(label) = optional(fields[3]) {
                rule = rule.with_card_label(label);
            }
            policy.add_rule(rule)?;
        }
        Ok(policy)
    }

    /// Look up a registered rule.
    pub fn rule(&self, buyer_id: &str) -> Option<&BuyerRule> {
        self.rules.get(buyer_id.trim())
    }

    /// Number of registered buyers.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no buyers are registered.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluate all policy bindings for one purchase attempt.
    ///
    /// Checks run in a fixed fail-closed order: registered buyer, device,
    /// card last-4, card label, safe-number checkbox, quantity, option.
    pub fn check(&self, req: &BuyerGateRequest<'_>) -> PolicyDecision {
        let buyer_id = req.buyer_id.trim();
        if buyer_id.is_empty() {
            return PolicyDecision::deny(PolicyCode::DenyMissingField, "buyer id is empty");
        }
        let Some(rule) = self.rules.get(buyer_id) else {
            return PolicyDecision::deny(
                PolicyCode::DenyUnregisteredBuyer,
                "buyer is not registered in the policy table",
            );
        };

        if let Some(required_serial) = &rule.allowed_device_serial {
            let actual = req.device_serial.trim();
            if actual.is_empty() {
                return PolicyDecision::deny(
                    PolicyCode::DenyMissingField,
                    "device serial is missing",
                );
            }
            if actual != required_serial {
                return PolicyDecision::deny(
                    PolicyCode::DenyDeviceMismatch,
                    "device serial is not bound to this buyer",
                );
            }
        }

        if let Some(required_last4) = &rule.required_card_last4 {
            let Some(actual) = req.card_last4.map(str::trim).filter(|v| !v.is_empty()) else {
                return PolicyDecision::deny(PolicyCode::DenyMissingField, "card last4 is missing");
            };
            if actual != required_last4 {
                return PolicyDecision::deny(
                    PolicyCode::DenyCardMismatch,
                    "card last4 differs from the bound card",
                );
            }
        }

        if let Some(required_label) = &rule.required_card_label {
            let Some(actual) = req.card_label.map(str::trim).filter(|v| !v.is_empty()) else {
                return PolicyDecision::deny(PolicyCode::DenyMissingField, "card label is missing");
            };
            if !normalized_eq(actual, required_label) {
                return PolicyDecision::deny(
                    PolicyCode::DenyCardLabelMismatch,
                    "card label differs from the bound card",
                );
            }
        }

        if !req.safe_number_checked {
            return PolicyDecision::deny(
                PolicyCode::DenySafeNumberUnchecked,
                "safe-number checkbox is not checked",
            );
        }

        if req.quantity == 0 || req.expected_quantity == 0 || req.quantity != req.expected_quantity
        {
            return PolicyDecision::deny(
                PolicyCode::DenyQuantityMismatch,
                "quantity does not match the expected quantity",
            );
        }

        let selected = req.selected_option.trim();
        let expected = req.expected_option.trim();
        if selected.is_empty() || expected.is_empty() || !normalized_eq(selected, expected) {
            return PolicyDecision::deny(
                PolicyCode::DenyOptionMismatch,
                "selected option does not match the expected option",
            );
        }

        PolicyDecision::allow("buyer policy bindings match")
    }
}
