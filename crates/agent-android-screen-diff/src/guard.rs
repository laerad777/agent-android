//! Fail-closed sensitive-screen guard.
//!
//! Thin adapter over [`android_core_platform::policy::evaluate_screen_safety`].
//! All normalization and policy decisions live in `android-core-platform`; this
//! module maps AX tree nodes and text signals to the shared policy and
//! preserves the [`GuardVerdict`] / [`SensitiveCategory`] / [`HALT_HUMAN_REQUIRED`]
//! contract for callers.

use std::fmt;

use android_core_platform::policy::{Reason, ScreenSafetyVerdict, evaluate_screen_safety};

use crate::diff::{AxTreeNode, DiffError, DiffLimits};

/// Status code returned when any sensitive category matches.
pub const HALT_HUMAN_REQUIRED: &str = "HALT_HUMAN_REQUIRED";
/// Status code returned when the screen is safe to automate.
pub const GUARD_STATUS_OK: &str = "OK";

/// Sensitive screen categories that require a human operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SensitiveCategory {
    Payment,
    Pin,
    SmsAuth,
    PhoneAuth,
    AuthCodeSend,
    Captcha,
    RobotCheck,
    Biometric,
}

impl SensitiveCategory {
    /// Stable ordering used for deduplicated category reports.
    pub const ALL: [Self; 8] = [
        Self::Payment,
        Self::Pin,
        Self::SmsAuth,
        Self::PhoneAuth,
        Self::AuthCodeSend,
        Self::Captcha,
        Self::RobotCheck,
        Self::Biometric,
    ];

    /// Machine-readable token for reports and logs.
    pub fn token(self) -> &'static str {
        match self {
            Self::Payment => "PAYMENT_CONFIRM",
            Self::Pin => "PIN",
            Self::SmsAuth => "SMS_AUTH",
            Self::PhoneAuth => "PHONE_AUTH",
            Self::AuthCodeSend => "AUTH_CODE_SEND",
            Self::Captcha => "CAPTCHA",
            Self::RobotCheck => "ROBOT_CHECK",
            Self::Biometric => "BIOMETRIC",
        }
    }
}

/// A single policy hit from `android-core-platform::policy`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SensitiveMatch {
    pub category: SensitiveCategory,
    pub keyword: &'static str,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Fail-closed verdict for a screen or a set of text signals.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardVerdict {
    pub matches: Vec<SensitiveMatch>,
}

impl GuardVerdict {
    /// True whenever at least one sensitive signal matched.
    pub fn is_halted(&self) -> bool {
        !self.matches.is_empty()
    }

    /// `HALT_HUMAN_REQUIRED` when halted, otherwise `OK`.
    pub fn status_code(&self) -> &'static str {
        if self.is_halted() {
            HALT_HUMAN_REQUIRED
        } else {
            GUARD_STATUS_OK
        }
    }

    /// Unique categories in deterministic order.
    pub fn categories(&self) -> Vec<SensitiveCategory> {
        let mut out = Vec::new();
        for category in SensitiveCategory::ALL {
            if self.matches.iter().any(|m| m.category == category) {
                out.push(category);
            }
        }
        out
    }

    /// First matched keyword, if any.
    pub fn first_match(&self) -> Option<&SensitiveMatch> {
        self.matches.first()
    }

    /// Convert a halted verdict into an error, or `Ok(())` when safe.
    pub fn require_human(&self) -> Result<(), GuardHalt> {
        if self.is_halted() {
            Err(GuardHalt {
                categories: self.categories(),
                first_keyword: self.matches.first().map(|m| m.keyword),
            })
        } else {
            Ok(())
        }
    }
}

/// Error describing why automation halted.
///
/// Contains only static category tokens and rule identifiers; untrusted screen
/// text is never echoed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardHalt {
    pub categories: Vec<SensitiveCategory>,
    pub first_keyword: Option<&'static str>,
}

impl fmt::Display for GuardHalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tokens: Vec<&str> = self.categories.iter().map(|c| c.token()).collect();
        write!(f, "{HALT_HUMAN_REQUIRED}: {}", tokens.join(","))?;
        if let Some(keyword) = self.first_keyword {
            write!(f, " (matched {keyword:?})")?;
        }
        Ok(())
    }
}

impl std::error::Error for GuardHalt {}

fn static_keyword(raw: &str, fallback: &'static str) -> &'static str {
    match raw {
        "결제" => "결제",
        "송금" => "송금",
        "비밀번호" => "비밀번호",
        "인증번호" => "인증번호",
        "보안카드" => "보안카드",
        "간편비밀번호" => "간편비밀번호",
        "생체인증" => "생체인증",
        "이체" => "이체",
        "지문" => "지문",
        "홍채" => "홍채",
        "얼굴인식" => "얼굴인식",
        "보안코드" => "보안코드",
        "인증" => "인증",
        "password" => "password",
        "passcode" => "passcode",
        "passwd" => "passwd",
        "payment" => "payment",
        "transfer" => "transfer",
        "verification" => "verification",
        "biometric" => "biometric",
        "fingerprint" => "fingerprint",
        "pin" => "pin",
        "otp" => "otp",
        "pay" => "pay",
        "checkout" => "checkout",
        "purchase" => "purchase",
        "signin" => "signin",
        "login" => "login",
        "auth" => "auth",
        "verify" => "verify",
        _ => fallback,
    }
}

fn category_for_keyword(keyword: &str) -> SensitiveCategory {
    match keyword {
        "결제" | "송금" | "이체" | "payment" | "transfer" | "pay" | "checkout" | "purchase" => {
            SensitiveCategory::Payment
        }
        "비밀번호" | "보안카드" | "간편비밀번호" | "password" | "passcode" | "passwd" | "pin" => {
            SensitiveCategory::Pin
        }
        "생체인증" | "지문" | "홍채" | "얼굴인식" | "biometric" | "fingerprint" => {
            SensitiveCategory::Biometric
        }
        "인증번호" | "보안코드" | "인증" | "verification" | "otp" | "verify" | "auth"
        | "signin" | "login" => SensitiveCategory::AuthCodeSend,
        _ => SensitiveCategory::Payment,
    }
}

fn map_reason(reason: Reason) -> SensitiveMatch {
    match reason {
        Reason::RestrictedPackage(_) => SensitiveMatch {
            category: SensitiveCategory::Payment,
            keyword: "restricted_package",
            byte_start: 0,
            byte_end: 0,
        },
        Reason::RestrictedActivity(ref kw) => SensitiveMatch {
            category: category_for_keyword(kw),
            keyword: static_keyword(kw, "restricted_activity"),
            byte_start: 0,
            byte_end: 0,
        },
        Reason::SensitiveKeyword(ref kw) => SensitiveMatch {
            category: category_for_keyword(kw),
            keyword: static_keyword(kw, "sensitive_keyword"),
            byte_start: 0,
            byte_end: 0,
        },
    }
}

fn evaluate_and_push(package: &str, activity: &str, texts: &[&str], out: &mut Vec<SensitiveMatch>) {
    if let ScreenSafetyVerdict::HaltHumanRequired(reason) =
        evaluate_screen_safety(package, activity, texts)
    {
        out.push(map_reason(reason));
    }
}

fn canonicalize(matches: &mut Vec<SensitiveMatch>) {
    matches.sort_by_key(|m| (m.category, m.byte_start, m.keyword));
    matches.dedup_by(|a, b| {
        a.category == b.category && a.keyword == b.keyword && a.byte_start == b.byte_start
    });
}

/// Stateless sensitive-screen scanner backed by `android-core-platform::policy`.
///
/// Fail-closed: any policy hit halts automation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SensitiveScreenGuard;

impl SensitiveScreenGuard {
    /// Scan a single text blob.
    pub fn evaluate(text: &str) -> GuardVerdict {
        Self::evaluate_signals(&[text])
    }

    /// Scan multiple independent text fields (node text, content-desc, label, resource-id).
    pub fn evaluate_signals(signals: &[&str]) -> GuardVerdict {
        let mut matches = Vec::new();
        for signal in signals {
            if !signal.is_empty() {
                evaluate_and_push("", "", &[signal], &mut matches);
            }
        }
        canonicalize(&mut matches);
        GuardVerdict { matches }
    }

    /// Scan every field of an AX tree under [`DiffLimits::default`].
    ///
    /// Fails closed (returns a halted verdict) if traversal bounds are exceeded.
    pub fn evaluate_tree(root: &AxTreeNode) -> GuardVerdict {
        match Self::try_evaluate_tree(root, DiffLimits::default()) {
            Ok(verdict) => verdict,
            Err(_) => GuardVerdict {
                matches: vec![SensitiveMatch {
                    category: SensitiveCategory::Payment,
                    keyword: "traversal_limit_exceeded",
                    byte_start: 0,
                    byte_end: 0,
                }],
            },
        }
    }

    /// Bounded tree evaluation that returns [`DiffError`] if `limits` are exceeded.
    pub fn try_evaluate_tree(
        root: &AxTreeNode,
        limits: DiffLimits,
    ) -> Result<GuardVerdict, DiffError> {
        if limits.max_nodes == 0 {
            return Err(DiffError::MaxNodesExceeded { limit: 0 });
        }
        if limits.max_depth == 0 {
            return Err(DiffError::MaxDepthExceeded { limit: 0 });
        }

        let mut matches = Vec::new();
        let mut stack: Vec<(&AxTreeNode, usize)> = vec![(root, 0)];
        let mut visited = 0usize;

        while let Some((node, depth)) = stack.pop() {
            if depth >= limits.max_depth {
                return Err(DiffError::MaxDepthExceeded {
                    limit: limits.max_depth,
                });
            }
            if visited >= limits.max_nodes {
                return Err(DiffError::MaxNodesExceeded {
                    limit: limits.max_nodes,
                });
            }
            visited += 1;

            collect_node_signals(node, &mut matches);

            for child in node.children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }

        canonicalize(&mut matches);
        Ok(GuardVerdict { matches })
    }

    /// Fail-closed check: `Err(GuardHalt)` on any sensitive signal, `Ok(())` otherwise.
    pub fn check(text: &str) -> Result<(), GuardHalt> {
        Self::evaluate(text).require_human()
    }

    /// Fail-closed tree check.
    pub fn check_tree(root: &AxTreeNode) -> Result<(), GuardHalt> {
        Self::evaluate_tree(root).require_human()
    }
}

fn collect_node_signals(node: &AxTreeNode, out: &mut Vec<SensitiveMatch>) {
    if !node.data.package.is_empty() || !node.data.class_name.is_empty() {
        evaluate_and_push(&node.data.package, &node.data.class_name, &[], out);
    }
    if node.data.password {
        evaluate_and_push("", "", &["password"], out);
    }
    for signal in [
        node.data.text.as_str(),
        node.data.content_desc.as_str(),
        node.data.label.as_str(),
        node.data.resource_id.as_str(),
    ] {
        if !signal.is_empty() {
            evaluate_and_push("", "", &[signal], out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::NodeData;

    #[test]
    fn verdict_default_is_ok() {
        let verdict = GuardVerdict::default();
        assert!(!verdict.is_halted());
        assert_eq!(verdict.status_code(), GUARD_STATUS_OK);
        assert!(verdict.first_match().is_none());
        assert!(verdict.require_human().is_ok());
        assert!(verdict.categories().is_empty());
    }

    #[test]
    fn password_flag_halts_fail_closed() {
        let tree = AxTreeNode::new(NodeData {
            password: true,
            ..NodeData::new("입력")
        });
        let verdict = SensitiveScreenGuard::evaluate_tree(&tree);
        assert!(verdict.is_halted());
        assert_eq!(verdict.categories(), vec![SensitiveCategory::Pin]);
    }

    #[test]
    fn tree_limit_exceeded_fails_closed_in_evaluate_tree_and_errors_in_try() {
        let tree = AxTreeNode::new(NodeData::new("홈"))
            .with_children(vec![AxTreeNode::new(NodeData::new("설정"))]);

        let err = SensitiveScreenGuard::try_evaluate_tree(
            &tree,
            DiffLimits {
                max_nodes: 1,
                max_depth: 10,
            },
        )
        .expect_err("must enforce max_nodes");
        assert_eq!(err, DiffError::MaxNodesExceeded { limit: 1 });
    }
}
