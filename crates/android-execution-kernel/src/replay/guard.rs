//! Integrated fail-closed action guard: sequence validation, sensitive-screen
//! policy, loop breaker, and redacted bounded audit logging.

use crate::loop_breaker::{ActionLoopBreaker, LoopBreach, LoopBreakerConfig, LoopVerdict};
use crate::replay::action::{ActionEvent, ActionKind, ScreenContext, action_fingerprint};
use crate::replay::audit::{AuditKind, AuditLog};
use crate::replay::policy::{BlockReason, PolicyDecision, PolicyEngine};
use crate::replay::sequence::{SequenceConfig, SequenceValidator, SequenceViolation};

/// Configuration for [`ActionGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardConfig {
    pub sequence: SequenceConfig,
    pub loops: LoopBreakerConfig,
    pub audit_capacity: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            sequence: SequenceConfig::default(),
            loops: LoopBreakerConfig {
                max_steps: usize::MAX,
                ..LoopBreakerConfig::default()
            },
            audit_capacity: 256,
        }
    }
}

/// Why the guard blocked an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardReason {
    Sequence(SequenceViolation),
    Policy(BlockReason),
    Loop(LoopBreach),
}

impl GuardReason {
    pub fn describe(&self) -> String {
        match self {
            Self::Sequence(v) => v.describe(),
            Self::Policy(v) => v.describe(),
            Self::Loop(v) => v.describe(),
        }
    }
}

/// Deterministic guard verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardDecision {
    allowed: bool,
    reasons: Vec<GuardReason>,
}

impl GuardDecision {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            reasons: Vec::new(),
        }
    }

    pub fn block(reasons: Vec<GuardReason>) -> Self {
        Self {
            allowed: false,
            reasons,
        }
    }

    pub fn is_allowed(&self) -> bool {
        self.allowed
    }

    pub fn is_blocked(&self) -> bool {
        !self.allowed
    }

    pub fn reasons(&self) -> &[GuardReason] {
        &self.reasons
    }
}

/// Stateful action guard.
#[derive(Debug, Clone)]
pub struct ActionGuard {
    sequence: SequenceValidator,
    loops: ActionLoopBreaker,
    policy: PolicyEngine,
    audit: AuditLog,
    allowed_count: u64,
    blocked_count: u64,
    /// Something that presses nothing came after the last press.
    commanded: bool,
}

impl Default for ActionGuard {
    fn default() -> Self {
        Self::new(GuardConfig::default())
    }
}

impl ActionGuard {
    pub fn new(config: GuardConfig) -> Self {
        Self {
            sequence: SequenceValidator::new(config.sequence),
            loops: ActionLoopBreaker::new(config.loops),
            policy: PolicyEngine::new(),
            audit: AuditLog::new(config.audit_capacity),
            allowed_count: 0,
            blocked_count: 0,
            commanded: false,
        }
    }

    pub fn with_policy(mut self, policy: PolicyEngine) -> Self {
        self.policy = policy;
        self
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    pub fn loops(&self) -> &ActionLoopBreaker {
        &self.loops
    }

    pub fn allowed_count(&self) -> u64 {
        self.allowed_count
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count
    }

    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    /// The last press turned out to be a scroll. The next action repeats nothing.
    pub fn interrupt_repeat(&mut self) {
        self.loops.interrupt();
    }

    /// Evaluate one event against screen context.
    ///
    /// Sequence state advances only for structurally valid, monotonic events.
    /// Policy-blocked events do not feed the loop breaker because they are
    /// never executed.
    pub fn process(&mut self, event: &ActionEvent, screen: &ScreenContext) -> GuardDecision {
        if let Err(violations) = self.sequence.validate(event) {
            self.blocked_count = self.blocked_count.saturating_add(1);
            let detail = violations
                .iter()
                .map(SequenceViolation::describe)
                .collect::<Vec<_>>()
                .join("; ");
            self.audit.record(
                event.timestamp_ms,
                AuditKind::SequenceBlock,
                &format!(
                    "BLOCK sequence seq={} action={} reason={}",
                    event.sequence,
                    summarize_action(&event.action),
                    detail
                ),
            );
            return GuardDecision::block(
                violations.into_iter().map(GuardReason::Sequence).collect(),
            );
        }

        match self.policy.evaluate(screen, &event.action) {
            PolicyDecision::Allow => {}
            PolicyDecision::Block { reasons } => {
                self.blocked_count = self.blocked_count.saturating_add(1);
                let detail = reasons
                    .iter()
                    .map(BlockReason::describe)
                    .collect::<Vec<_>>()
                    .join("; ");
                self.audit.record(
                    event.timestamp_ms,
                    AuditKind::PolicyBlock,
                    &format!(
                        "BLOCK policy seq={} package={} action={} reason={}",
                        event.sequence,
                        screen.package,
                        summarize_action(&event.action),
                        detail
                    ),
                );
                return GuardDecision::block(
                    reasons.into_iter().map(GuardReason::Policy).collect(),
                );
            }
        }

        let summary = summarize_action(&event.action);
        if let ActionKind::Command { .. } = event.action {
            self.commanded = true;
            return self.allow(event, screen, &summary);
        }
        // A command makes the next press a new one, except where a repeated press costs money or
        // tries a secret: there it stays the third press of the same button.
        if std::mem::take(&mut self.commanded) && !event.sensitive_screen {
            self.loops.interrupt();
        }
        let mut fp =
            action_fingerprint(&event.action) ^ event.detail.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        if is_repeatable_navigation(&event.action) {
            // Each step shows new content, so it never equals the previous one.
            fp ^= event.sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        if let LoopVerdict::Block { breach, .. } =
            self.loops
                .observe_fingerprint(event.timestamp_ms, fp, &summary)
            && !event.asked_again
        {
            self.blocked_count = self.blocked_count.saturating_add(1);
            self.audit.record(
                event.timestamp_ms,
                AuditKind::LoopBlock,
                &format!(
                    "BLOCK loop seq={} package={} action={} reason={}",
                    event.sequence,
                    screen.package,
                    summary,
                    breach.describe()
                ),
            );
            return GuardDecision::block(vec![GuardReason::Loop(breach)]);
        }

        self.allow(event, screen, &summary)
    }

    fn allow(
        &mut self,
        event: &ActionEvent,
        screen: &ScreenContext,
        summary: &str,
    ) -> GuardDecision {
        self.allowed_count = self.allowed_count.saturating_add(1);
        self.audit.record(
            event.timestamp_ms,
            AuditKind::Allowed,
            &format!(
                "ALLOW seq={} package={} action={}",
                event.sequence, screen.package, summary
            ),
        );
        GuardDecision::allow()
    }
}

/// Paging through a list, leaving a screen and opening apps repeat on purpose;
/// the loop breaker watches only presses, text and keys.
/// A zero scroll carries no movement (it stands for a pointer click).
fn is_repeatable_navigation(action: &ActionKind) -> bool {
    matches!(
        action,
        ActionKind::Swipe { .. }
            | ActionKind::Back
            | ActionKind::Home
            | ActionKind::OpenApp { .. }
    ) || matches!(action, ActionKind::Scroll { dx, dy } if (*dx, *dy) != (0, 0))
}

/// Audit-safe action summary. Never logs raw text input.
pub fn summarize_action(action: &ActionKind) -> String {
    match action {
        ActionKind::Tap { x, y } => format!("Tap({x},{y})"),
        ActionKind::TapNode { node_id, label } => {
            format!(
                "TapNode({node_id}, label={})",
                label.as_deref().unwrap_or("-")
            )
        }
        ActionKind::Swipe {
            from,
            to,
            duration_ms,
        } => format!(
            "Swipe(({},{})->({},{}), {}ms)",
            from.0, from.1, to.0, to.1, duration_ms
        ),
        ActionKind::TextInput { field, text } => format!(
            "TextInput(field={}, len={})",
            field.as_deref().unwrap_or("-"),
            text.chars().count()
        ),
        ActionKind::KeyPress { key } => format!("KeyPress({key})"),
        ActionKind::Scroll { dx, dy } => format!("Scroll({dx},{dy})"),
        ActionKind::OpenApp { package } => format!("OpenApp({package})"),
        ActionKind::Back => "Back".to_string(),
        ActionKind::Home => "Home".to_string(),
        ActionKind::Recents => "Recents".to_string(),
        ActionKind::Wait { ms } => format!("Wait({ms}ms)"),
        ActionKind::Command { name } => format!("Command({name})"),
    }
}
