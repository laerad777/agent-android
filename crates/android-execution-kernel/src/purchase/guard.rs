//! Combined preflight guard: exact-won gate -> buyer policy -> ledger lock.

use crate::purchase::amount::{
    CODE_ALLOW, CODE_BLOCK_AMOUNT_MISMATCH, CODE_BLOCK_INVALID_AMOUNT, ExactWonGate,
    ExactWonRequest, GateCode, GateDecision,
};
use crate::purchase::idempotency::{
    CODE_BLOCK_DUPLICATE_LINE, IdemError, IdempotencyLedger, LineKey,
};
use crate::purchase::policy::{BuyerGateRequest, BuyerPolicy, PolicyCode};

/// Inputs for one full purchase preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightRequest<'a> {
    /// Idempotency key for this order line.
    pub line_key: &'a LineKey,
    /// Exact-won gate inputs.
    pub amount: ExactWonRequest,
    /// Buyer/device/card policy inputs.
    pub buyer: BuyerGateRequest<'a>,
}

/// Result of one full purchase preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightDecision {
    /// True only when every layer passed and the line was reserved.
    pub allowed: bool,
    /// Stable decision code (`ALLOW`, `BLOCK_AMOUNT_MISMATCH`, `DENY_*`, ...).
    pub code: &'static str,
    /// Detailed amount gate evaluation.
    pub gate: GateDecision,
    /// Detail code/reason for policy or idempotency failures.
    pub detail: &'static str,
}

/// Preflight state machine combining amount gate, buyer policy, and ledger.
#[derive(Debug, Clone, Default)]
pub struct PurchaseGuard {
    /// Buyer policy table.
    pub policy: BuyerPolicy,
    /// Idempotency ledger.
    pub ledger: IdempotencyLedger,
}

impl PurchaseGuard {
    /// Create a guard with the given policy and an empty ledger.
    pub fn new(policy: BuyerPolicy) -> Self {
        Self {
            policy,
            ledger: IdempotencyLedger::new(),
        }
    }

    /// Create a guard with an existing policy and ledger.
    pub fn with_ledger(policy: BuyerPolicy, ledger: IdempotencyLedger) -> Self {
        Self { policy, ledger }
    }

    /// Run preflight in fail-closed order:
    /// 1. exact-won amount gate,
    /// 2. buyer/device/card/safe-number/quantity/option policy,
    /// 3. one-shot idempotency reservation (only on allow).
    pub fn preflight(&mut self, req: &PreflightRequest<'_>) -> PreflightDecision {
        let gate = ExactWonGate::evaluate(&req.amount);
        if !gate.allowed() {
            let code = match gate.code {
                GateCode::BlockAmountMismatch => CODE_BLOCK_AMOUNT_MISMATCH,
                GateCode::BlockInvalidAmount => CODE_BLOCK_INVALID_AMOUNT,
                GateCode::Allow => CODE_ALLOW,
            };
            return PreflightDecision {
                allowed: false,
                code,
                gate,
                detail: gate.reason,
            };
        }

        let policy_decision = self.policy.check(&req.buyer);
        if !policy_decision.allowed() {
            return PreflightDecision {
                allowed: false,
                code: policy_decision.code.as_str(),
                gate,
                detail: policy_decision.reason,
            };
        }

        match self.ledger.reserve(req.line_key) {
            Ok(()) => PreflightDecision {
                allowed: true,
                code: CODE_ALLOW,
                gate,
                detail: "preflight passed and line reserved",
            },
            Err(error) => PreflightDecision {
                allowed: false,
                code: CODE_BLOCK_DUPLICATE_LINE,
                gate,
                detail: error.code(),
            },
        }
    }

    /// Mark a reserved line as paid.
    pub fn mark_paid(&mut self, key: &LineKey) -> Result<(), IdemError> {
        self.ledger.mark_paid(key)
    }

    /// Mark a reserved line as failed (allowing a retry).
    pub fn mark_failed(&mut self, key: &LineKey) -> Result<(), IdemError> {
        self.ledger.mark_failed(key)
    }
}

/// Convenience check: whether a policy code is an explicit deny.
pub fn is_policy_deny(code: PolicyCode) -> bool {
    code != PolicyCode::Allow
}
