//! Fail-closed sensitive-screen policy engine delegating to
//! [`android_core_platform::policy::evaluate_screen_safety`].

use android_core_platform::policy::{Reason, ScreenSafetyVerdict, evaluate_screen_safety};

pub use android_core_platform::normalize::normalize_for_matching;

use crate::replay::action::{ActionKind, ScreenContext};

/// Why a screen or action is considered sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SensitiveCategory {
    Payment,
    Credential,
    Otp,
    Biometric,
    FinancialApp,
}

/// Which text source triggered the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TextSource {
    ScreenTitle,
    ScreenLabel,
    ActionLabel,
    ActionField,
}

/// Individual block reason. Policy is fail-closed: any reason blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    UnknownContext,
    SensitivePackage {
        package: String,
        category: SensitiveCategory,
    },
    SensitiveText {
        source: TextSource,
        category: SensitiveCategory,
        keyword: String,
    },
}

impl BlockReason {
    pub fn describe(&self) -> String {
        match self {
            Self::UnknownContext => "unknown screen context".to_string(),
            Self::SensitivePackage { package, category } => {
                format!("sensitive package {package} ({category:?})")
            }
            Self::SensitiveText {
                source,
                category,
                keyword,
            } => format!("sensitive text {source:?}: {category:?} keyword '{keyword}'"),
        }
    }
}

/// Policy verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Block { reasons: Vec<BlockReason> },
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn is_blocked(&self) -> bool {
        !self.is_allowed()
    }

    pub fn reasons(&self) -> &[BlockReason] {
        match self {
            Self::Allow => &[],
            Self::Block { reasons } => reasons,
        }
    }
}

/// Returns true when the package name belongs to a restricted financial/banking/auth app
/// according to [`android_core_platform::policy::evaluate_screen_safety`].
pub fn is_financial_package(package: &str) -> bool {
    matches!(
        evaluate_screen_safety(package, "", &[]),
        ScreenSafetyVerdict::HaltHumanRequired(_)
    )
}

fn classify_keyword(keyword: &str) -> SensitiveCategory {
    match keyword {
        "비밀번호" | "간편비밀번호" | "password" | "passcode" | "passwd" | "pin" => {
            SensitiveCategory::Credential
        }
        "인증번호" | "보안코드" | "인증" | "otp" | "verification" => {
            SensitiveCategory::Otp
        }
        "생체인증" | "지문" | "홍채" | "얼굴인식" | "biometric" | "fingerprint" => {
            SensitiveCategory::Biometric
        }
        _ => SensitiveCategory::Payment,
    }
}

/// Fail-closed sensitive screen policy engine delegating to `android-core-platform`.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    strict_unknown_package: bool,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            strict_unknown_package: true,
        }
    }

    /// When `false`, an empty package is treated as benign. Default `true`.
    pub fn with_strict_unknown_package(mut self, strict: bool) -> Self {
        self.strict_unknown_package = strict;
        self
    }

    fn check_text(
        &self,
        package: &str,
        text: &str,
        source: TextSource,
        out: &mut Vec<BlockReason>,
    ) {
        if text.is_empty() {
            return;
        }
        if let ScreenSafetyVerdict::HaltHumanRequired(reason) =
            evaluate_screen_safety(package, "", &[text])
        {
            match reason {
                Reason::RestrictedPackage(_) => out.push(BlockReason::SensitivePackage {
                    package: package.to_string(),
                    category: SensitiveCategory::FinancialApp,
                }),
                Reason::RestrictedActivity(kw) | Reason::SensitiveKeyword(kw) => {
                    out.push(BlockReason::SensitiveText {
                        source,
                        category: classify_keyword(&kw),
                        keyword: kw,
                    });
                }
            }
        }
    }

    /// Evaluate a screen + action pair. Any doubt blocks.
    pub fn evaluate(&self, screen: &ScreenContext, action: &ActionKind) -> PolicyDecision {
        let mut reasons = Vec::new();

        if screen.package.trim().is_empty() && self.strict_unknown_package {
            reasons.push(BlockReason::UnknownContext);
        } else if !screen.package.trim().is_empty() && is_financial_package(&screen.package) {
            reasons.push(BlockReason::SensitivePackage {
                package: screen.package.clone(),
                category: SensitiveCategory::FinancialApp,
            });
        }

        // For packages like com.nhn.android.search that only halt in pay context,
        // pass the package along when evaluating text; otherwise pass "" so
        // SensitivePackage isn't duplicated per text item.
        let text_pkg = if reasons
            .iter()
            .any(|r| matches!(r, BlockReason::SensitivePackage { .. }))
        {
            ""
        } else {
            screen.package.as_str()
        };

        if let Some(title) = &screen.title {
            self.check_text(text_pkg, title, TextSource::ScreenTitle, &mut reasons);
        }
        for label in &screen.labels {
            self.check_text(text_pkg, label, TextSource::ScreenLabel, &mut reasons);
        }

        match action {
            ActionKind::TapNode { node_id, label } => {
                self.check_text(text_pkg, node_id, TextSource::ActionLabel, &mut reasons);
                if let Some(label) = label {
                    self.check_text(text_pkg, label, TextSource::ActionLabel, &mut reasons);
                }
            }
            ActionKind::TextInput {
                field: Some(field), ..
            } => {
                self.check_text(text_pkg, field, TextSource::ActionField, &mut reasons);
            }
            ActionKind::OpenApp { package } if is_financial_package(package) => {
                reasons.push(BlockReason::SensitivePackage {
                    package: package.clone(),
                    category: SensitiveCategory::FinancialApp,
                });
            }
            _ => {}
        }

        if reasons.is_empty() {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Block { reasons }
        }
    }
}
