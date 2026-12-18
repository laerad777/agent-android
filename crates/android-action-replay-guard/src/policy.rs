//! Fail-closed sensitive-screen policy engine.
//!
//! Hard-blocks actions on payment, credential, OTP/2FA, biometric, and
//! financial-package screens. Matching runs on a Unicode-confusable-folded
//! skeleton so fullwidth, mathematical, Cyrillic/Greek, accented, zero-width,
//! punctuation-splitting, and leetspeak bypasses are still blocked.

use crate::action::{ActionKind, ScreenContext};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    Compact,
    Token,
}

#[derive(Debug, Clone)]
struct KeywordRule {
    needle: String,
    display: &'static str,
    category: SensitiveCategory,
    mode: MatchMode,
}

const PAYMENT_KEYWORDS: &[&str] = &[
    "결제",
    "결제하기",
    "결제수단",
    "결제완료",
    "구매",
    "구매하기",
    "송금",
    "송금하기",
    "이체",
    "이체하기",
    "입금",
    "출금",
    "충전하기",
    "카드등록",
    "주문",
    "주문하기",
    "pay",
    "paynow",
    "payment",
    "checkout",
    "placeorder",
    "buynow",
    "purchase",
    "confirmorder",
    "sendmoney",
    "transfer",
    "withdraw",
    "deposit",
    "topup",
    "billing",
    "subscribe",
    "donate",
];

const CREDENTIAL_KEYWORDS: &[&str] = &[
    "비밀번호",
    "간편비밀번호",
    "암호",
    "패스워드",
    "패스코드",
    "비번",
    "password",
    "passcode",
    "passphrase",
    "loginpassword",
    "enterpin",
    "yourpin",
    "pin번호",
];

const CREDENTIAL_TOKEN_KEYWORDS: &[&str] = &["pin"];

const OTP_KEYWORDS: &[&str] = &[
    "otp",
    "인증번호",
    "인증코드",
    "본인인증",
    "일회용비밀번호",
    "일회용코드",
    "보안코드",
    "verificationcode",
    "verifycode",
    "2fa",
    "twofactor",
    "twofactorauthentication",
    "multifactor",
    "authenticator",
    "smscode",
    "onetimepassword",
    "onetimecode",
    "authcode",
];

const BIOMETRIC_KEYWORDS: &[&str] = &[
    "생체인증",
    "생체",
    "지문인식",
    "지문",
    "홍채",
    "얼굴인식",
    "얼굴",
    "안면인식",
    "faceid",
    "touchid",
    "fingerprint",
    "biometric",
    "biometrics",
    "facialrecognition",
    "iris",
    "passkey",
    "syncedpasskeys",
];

const FINANCIAL_PACKAGE_MARKERS: &[&str] = &[
    "bank",
    "banking",
    "pay",
    "payment",
    "wallet",
    "card",
    "toss",
    "finance",
    "fintech",
    "securities",
    "insurance",
    "kakaopay",
    "naverpay",
    "samsungpay",
    "paypal",
    "venmo",
    "cashapp",
    "revolut",
    "monzo",
    "chime",
    "alipay",
    "wechatpay",
    "phonepe",
    "paytm",
    "paisa",
    "stripe",
    "epost",
    "kbstar",
    "shinhan",
    "woori",
    "hanabank",
    "ibk",
    "nhbank",
    "nonghyup",
    "scfirst",
    "hyundaicard",
    "lottecard",
    "bccard",
    "kakaobank",
];

/// Lowercase a single confusable character to its ASCII skeleton.
fn fold_confusable(c: char) -> Option<char> {
    let u = c as u32;

    // Combining marks and format/zero-width/control characters vanish.
    if u < 0x20 && c != '\t' {
        return None;
    }
    if matches!(u,
        0x007F..=0x009F
            | 0x00AD
            | 0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
    ) {
        return None;
    }

    // Fullwidth ASCII (after lowercasing, still fullwidth forms).
    if (0xFF01..=0xFF5E).contains(&u) {
        let mapped = char::from_u32(u - 0xFEE0)?;
        return fold_ascii(mapped.to_ascii_lowercase());
    }
    if u == 0x3000 {
        return None;
    }

    // Mathematical alphanumeric symbols.
    if let Some(ch) = map_math_alphanumeric(u) {
        return fold_ascii(ch.to_ascii_lowercase());
    }

    // Letterlike symbols.
    if let Some(ch) = match u {
        0x210A => Some('g'),
        0x210B..=0x210F => Some('h'),
        0x2110 | 0x2111 => Some('i'),
        0x2112 | 0x2113 => Some('l'),
        0x2115 => Some('n'),
        0x2118 => Some('p'),
        0x2119 => Some('p'),
        0x211A => Some('q'),
        0x211B..=0x211D => Some('r'),
        0x2124 => Some('z'),
        0x2128 => Some('z'),
        0x212A => Some('k'),
        0x212B => Some('a'),
        0x212C => Some('b'),
        0x212D => Some('c'),
        0x212F => Some('e'),
        0x2130 => Some('e'),
        0x2131 => Some('f'),
        0x2133 => Some('m'),
        0x2134 => Some('o'),
        _ => None,
    } {
        return fold_ascii(ch);
    }

    let lower = c.to_lowercase().next().unwrap_or(c);
    let lu = lower as u32;

    // Cyrillic/Greek homoglyphs.
    if let Some(ch) = match lu {
        0x0430 | 0x03B1 => Some('a'),
        0x0432 | 0x03B2 => Some('b'),
        0x0441 | 0x03F2 => Some('c'),
        0x0434 => Some('d'),
        0x0435 | 0x0451 | 0x03B5 => Some('e'),
        0x0444 | 0x03C6 => Some('f'),
        0x0433 => Some('g'),
        0x043D => Some('h'),
        0x0456 | 0x0457 | 0x03B9 => Some('i'),
        0x0458 => Some('j'),
        0x043A | 0x03BA => Some('k'),
        0x043C | 0x03BC => Some('m'),
        0x043F | 0x03C0 => Some('n'),
        0x043E | 0x03BF | 0x03B8 => Some('o'),
        0x0440 | 0x03C1 => Some('p'),
        0x0455 | 0x03C3 | 0x03C2 => Some('s'),
        0x0442 | 0x03C4 => Some('t'),
        0x0443 => Some('y'),
        0x03C5 => Some('u'),
        0x03BD => Some('v'),
        0x0445 | 0x03C7 => Some('x'),
        0x03C9 => Some('w'),
        0x0437 => Some('z'),
        0x044C => Some('b'),
        _ => None,
    } {
        return fold_ascii(ch);
    }

    // Latin accents (NFKD base-letter fallback without external crates).
    if let Some(ch) = match lu {
        0x00E0..=0x00E5 | 0x0101 | 0x0103 | 0x0105 => Some('a'),
        0x00E7 | 0x0107 | 0x0109 | 0x010B | 0x010D => Some('c'),
        0x010F | 0x0111 => Some('d'),
        0x00E8..=0x00EB | 0x0113 | 0x0115 | 0x0117 | 0x0119 | 0x011B => Some('e'),
        0x011D | 0x011F | 0x0121 | 0x0123 => Some('g'),
        0x0125 => Some('h'),
        0x00EC..=0x00EF | 0x0129 | 0x012B | 0x012D | 0x012F | 0x0131 => Some('i'),
        0x0142 => Some('l'),
        0x00F1 | 0x0144 | 0x0146 | 0x0148 => Some('n'),
        0x00F2..=0x00F6 | 0x00F8 | 0x014D | 0x014F | 0x0151 => Some('o'),
        0x0155 | 0x0157 | 0x0159 => Some('r'),
        0x015B | 0x015D | 0x015F | 0x0161 | 0x00DF => Some('s'),
        0x0163 | 0x0165 | 0x0167 => Some('t'),
        0x00F9..=0x00FC | 0x0169 | 0x016B | 0x016D | 0x016F | 0x0171 | 0x0173 => Some('u'),
        0x00FD | 0x00FF | 0x0177 => Some('y'),
        0x017A | 0x017C | 0x017E => Some('z'),
        _ => None,
    } {
        return fold_ascii(ch);
    }

    if lower.is_ascii() {
        fold_ascii(lower)
    } else {
        Some(lower)
    }
}

fn map_math_alphanumeric(u: u32) -> Option<char> {
    const BLOCKS: &[(u32, u32)] = &[
        (0x1D400, 0x1D41A), // bold
        (0x1D434, 0x1D44E), // italic
        (0x1D468, 0x1D482), // bold italic
        (0x1D49C, 0x1D4B6), // script
        (0x1D4D0, 0x1D4EA), // bold script
        (0x1D504, 0x1D51E), // fraktur
        (0x1D538, 0x1D552), // double-struck
        (0x1D56C, 0x1D586), // bold fraktur
        (0x1D5A0, 0x1D5BA), // sans-serif
        (0x1D5D4, 0x1D5EE), // sans-serif bold
        (0x1D608, 0x1D622), // sans-serif italic
        (0x1D63C, 0x1D656), // sans-serif bold italic
        (0x1D670, 0x1D68A), // monospace
    ];
    for &(upper, lower) in BLOCKS {
        if (upper..upper + 26).contains(&u) {
            return char::from_u32(u32::from(b'A') + (u - upper));
        }
        if (lower..lower + 26).contains(&u) {
            return char::from_u32(u32::from(b'a') + (u - lower));
        }
    }
    const DIGIT_BLOCKS: &[u32] = &[0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6];
    for &start in DIGIT_BLOCKS {
        if (start..start + 10).contains(&u) {
            return char::from_u32(u32::from(b'0') + (u - start));
        }
    }
    None
}

fn fold_ascii(c: char) -> Option<char> {
    let lower = c.to_ascii_lowercase();
    match lower {
        '0' => Some('o'),
        '1' => Some('i'),
        '3' => Some('e'),
        '4' => Some('a'),
        '5' => Some('s'),
        '7' => Some('t'),
        '8' => Some('b'),
        '@' => Some('a'),
        '$' => Some('s'),
        '!' => Some('i'),
        c if c.is_ascii_alphanumeric() => Some(c),
        c if is_hangul(c) => Some(c),
        _ => None,
    }
}

fn is_hangul(c: char) -> bool {
    matches!(c as u32, 0xAC00..=0xD7A3 | 0x3130..=0x318F | 0x1100..=0x11FF)
}

/// Fold text to a compact matching skeleton (no spaces/punctuation/confusables,
/// lowercase, leetspeak-normalized).
pub fn normalize_for_matching(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if let Some(ch) = fold_confusable(c)
            && (ch.is_alphanumeric() || is_hangul(ch))
        {
            out.push(ch);
        }
    }
    out
}

/// Fold text to whitespace/punctuation-separated tokens for exact-token rules.
fn normalized_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for c in input.chars() {
        match fold_confusable(c) {
            Some(ch) if ch.is_alphanumeric() || is_hangul(ch) => current.push(ch),
            _ => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Returns true when the package name belongs to a financial/banking app.
pub fn is_financial_package(package: &str) -> bool {
    let compact = normalize_for_matching(package);
    if compact.is_empty() {
        return false;
    }
    FINANCIAL_PACKAGE_MARKERS
        .iter()
        .any(|marker| compact.contains(marker))
}

/// Fail-closed sensitive screen policy engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    rules: Vec<KeywordRule>,
    strict_unknown_package: bool,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    pub fn new() -> Self {
        let mut rules = Vec::new();
        let groups: &[(&[&str], SensitiveCategory)] = &[
            (PAYMENT_KEYWORDS, SensitiveCategory::Payment),
            (CREDENTIAL_KEYWORDS, SensitiveCategory::Credential),
            (OTP_KEYWORDS, SensitiveCategory::Otp),
            (BIOMETRIC_KEYWORDS, SensitiveCategory::Biometric),
        ];
        for &(keywords, category) in groups {
            for &keyword in keywords {
                rules.push(KeywordRule {
                    needle: normalize_for_matching(keyword),
                    display: keyword,
                    category,
                    mode: MatchMode::Compact,
                });
            }
        }
        for &keyword in CREDENTIAL_TOKEN_KEYWORDS {
            rules.push(KeywordRule {
                needle: normalize_for_matching(keyword),
                display: keyword,
                category: SensitiveCategory::Credential,
                mode: MatchMode::Token,
            });
        }
        Self {
            rules,
            strict_unknown_package: true,
        }
    }

    /// When `false`, an empty package is treated as benign. Default `true`.
    pub fn with_strict_unknown_package(mut self, strict: bool) -> Self {
        self.strict_unknown_package = strict;
        self
    }

    fn scan_text(&self, text: &str, source: TextSource, out: &mut Vec<BlockReason>) {
        if text.is_empty() {
            return;
        }
        let compact = normalize_for_matching(text);
        let tokens = if self.rules.iter().any(|rule| rule.mode == MatchMode::Token) {
            normalized_tokens(text)
        } else {
            Vec::new()
        };
        for rule in &self.rules {
            let matched = match rule.mode {
                MatchMode::Compact => compact.contains(&rule.needle),
                MatchMode::Token => tokens.iter().any(|t| t == &rule.needle),
            };
            if matched {
                out.push(BlockReason::SensitiveText {
                    source,
                    category: rule.category,
                    keyword: rule.display.to_string(),
                });
            }
        }
    }

    /// Evaluate a screen + action pair. Any doubt blocks.
    pub fn evaluate(&self, screen: &ScreenContext, action: &ActionKind) -> PolicyDecision {
        let mut reasons = Vec::new();

        if screen.package.trim().is_empty() && self.strict_unknown_package {
            reasons.push(BlockReason::UnknownContext);
        } else if is_financial_package(&screen.package) {
            reasons.push(BlockReason::SensitivePackage {
                package: screen.package.clone(),
                category: SensitiveCategory::FinancialApp,
            });
        }

        if let Some(title) = &screen.title {
            self.scan_text(title, TextSource::ScreenTitle, &mut reasons);
        }
        for label in &screen.labels {
            self.scan_text(label, TextSource::ScreenLabel, &mut reasons);
        }

        match action {
            ActionKind::TapNode { node_id, label } => {
                self.scan_text(node_id, TextSource::ActionLabel, &mut reasons);
                if let Some(label) = label {
                    self.scan_text(label, TextSource::ActionLabel, &mut reasons);
                }
            }
            ActionKind::TextInput {
                field: Some(field), ..
            } => {
                self.scan_text(field, TextSource::ActionField, &mut reasons);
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
