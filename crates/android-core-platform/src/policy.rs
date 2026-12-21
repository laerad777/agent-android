//! Fail-closed screen safety evaluation.
//!
//! Any screen that may involve payment, money transfer, credentials, OTP/PIN
//! entry, CAPTCHA/robot-check or explicit human verification, or a biometric
//! prompt halts and requires a human decision. The matcher normalizes common
//! Unicode evasion tricks (fullwidth forms, homoglyphs, zero-width characters,
//! leetspeak, and spaced-out letters) before deciding, and never echoes
//! untrusted input strings in diagnostic reasons.

use std::fmt;

use crate::normalize::{fold_confusables, tokenize_with_leet};

/// Why a screen was halted.
///
/// Contains only static rule/keyword identifiers so untrusted screen text or
/// package strings are never echoed into diagnostic outputs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Package belongs to a restricted financial / card / authentication app.
    RestrictedPackage(String),
    /// Activity name suggests a sensitive flow.
    RestrictedActivity(String),
    /// On-screen text contains a sensitive keyword after normalization.
    SensitiveKeyword(String),
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RestrictedPackage(rule) => write!(f, "restricted package rule: {rule}"),
            Self::RestrictedActivity(keyword) => write!(f, "restricted activity: {keyword}"),
            Self::SensitiveKeyword(keyword) => write!(f, "sensitive keyword: {keyword}"),
        }
    }
}

impl std::error::Error for Reason {}

/// Result of evaluating whether automation may continue on a screen.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScreenSafetyVerdict {
    /// No sensitive signal was found.
    Allow,
    /// Stop automation and require a human decision.
    HaltHumanRequired(Reason),
}

impl ScreenSafetyVerdict {
    /// Returns `true` when the screen is safe for automation.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns `true` when the screen must halt for a human.
    pub fn is_halted(&self) -> bool {
        matches!(self, Self::HaltHumanRequired(_))
    }
}

const KOREAN_KEYWORDS: &[&str] = &[
    "결제",
    "송금",
    "비밀번호",
    "인증번호",
    "보안카드",
    "간편비밀번호",
    "생체인증",
    "이체",
    "지문",
    "홍채",
    "얼굴인식",
    "보안코드",
    "인증",
    "캡차",
    "캡챠",
    "보안문자",
    "로봇이아닙니다",
    "로봇이아닌",
    "로봇이아님",
    "로봇확인",
    "사람인지확인",
];

/// Longer ASCII keywords may be matched as substrings of a token so that
/// forms such as `PaymentActivity` or `password_reset` are caught.
const ASCII_SUBSTRING_KEYWORDS: &[&str] = &[
    "password",
    "passcode",
    "passwd",
    "payment",
    "transfer",
    "verification",
    "biometric",
    "fingerprint",
    "captcha",
];

/// Multi-word human-verification and robot-check cues matched in compacted
/// normalized form so benign single words like "robot" or "human" do not halt.
const HUMAN_VERIFICATION_PHRASES: &[&str] = &[
    "notarobot",
    "verifyyouarehuman",
    "verifythatyouarehuman",
    "confirmyouarehuman",
    "confirmyourehuman",
    "proveyouarehuman",
    "proveyourehuman",
    "humanverification",
    "areyouarobot",
    "robotcheck",
    "robotverification",
    "securitycodeimage",
];

/// Short ASCII keywords are matched as whole tokens (or as consecutive
/// one-letter tokens) to avoid false positives such as `shipping`.
const ASCII_TOKEN_KEYWORDS: &[&str] = &["pin", "otp", "pay"];

const ACTIVITY_EXTRA_KEYWORDS: &[&str] =
    &["checkout", "purchase", "signin", "login", "auth", "verify"];

const RESTRICTED_PACKAGE_PREFIXES: &[&str] = &[
    "com.kakaobank",
    "com.shinhan",
    "com.kbcard",
    "com.samsung.android.spay",
    "com.samsung.android.samsungpass",
    "com.kakaopay",
    "com.toss",
    "viva.republica.toss",
];

const FINANCE_SEGMENTS: &[&str] = &[
    "bank",
    "kbcard",
    "shinhan",
    "kakaobank",
    "kakaopay",
    "toss",
    "tossbank",
    "kbank",
    "payco",
    "spay",
    "samsungpay",
    "googlepay",
    "gpay",
    "paypal",
    "venmo",
    "cashapp",
    "pass",
    "passapp",
    "samsungpass",
    "wallet",
    "finance",
    "securities",
    "insurance",
    "lottecard",
    "hyundaicard",
    "samsungcard",
    "bccard",
    "wooribank",
    "hanabank",
    "ibk",
    "nhbank",
    "nonghyup",
];

const PACKAGE_SEGMENT_SUBSTRINGS: &[&str] = &[
    "bank",
    "card",
    "pay",
    "wallet",
    "finance",
    "securities",
    "insurance",
];

const PACKAGE_SEGMENT_PREFIXES: &[&str] = &[
    "kakaobank",
    "kakaopay",
    "shinhan",
    "kbcard",
    "lottecard",
    "hyundaicard",
    "samsungcard",
    "wooribank",
    "hanabank",
    "nonghyup",
];

const NHN_SEARCH_PACKAGE: &str = "com.nhn.android.search";

/// Evaluate whether the current screen must halt for human confirmation.
///
/// `package` and `activity` are Android identifiers; `texts` are all visible
/// texts on the screen. Evaluation is fail-closed: any recognized restricted
/// package, restricted activity, or sensitive keyword after normalization
/// yields [`ScreenSafetyVerdict::HaltHumanRequired`].
pub fn evaluate_screen_safety(
    package: &str,
    activity: &str,
    texts: &[&str],
) -> ScreenSafetyVerdict {
    let pkg = normalize_package(package);
    let activity_norm = fold_confusables(&expand_camel_case(activity));
    let activity_tokens = tokenize_with_leet(&activity_norm);

    if let Some(rule) = matched_restricted_package_rule(&pkg) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedPackage(rule.to_string()));
    }

    if let Some(keyword) = find_activity_keyword(&activity_norm, &activity_tokens) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedActivity(keyword));
    }

    for text in texts {
        let norm = fold_confusables(text);
        if let Some(keyword) = find_text_keyword(&norm) {
            return ScreenSafetyVerdict::HaltHumanRequired(Reason::SensitiveKeyword(keyword));
        }
    }

    // Naver / PASS shares a package with search; only treat it as restricted
    // when the activity or text carries a payment signal. Generic text signals
    // were already caught above, so this covers activity-only payment hints.
    if pkg == NHN_SEARCH_PACKAGE || pkg.starts_with("com.nhn.android.search.") {
        if activity_norm.contains("pay")
            || activity_norm.contains("결제")
            || activity_norm.contains("송금")
            || activity_norm.contains("checkout")
        {
            return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedPackage(
                NHN_SEARCH_PACKAGE.to_string(),
            ));
        }
    }

    ScreenSafetyVerdict::Allow
}

fn normalize_package(package: &str) -> String {
    fold_confusables(package)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn matched_restricted_package_rule(pkg: &str) -> Option<&'static str> {
    if pkg.is_empty() {
        return None;
    }
    for prefix in RESTRICTED_PACKAGE_PREFIXES {
        if pkg == *prefix {
            return Some(*prefix);
        }
        if let Some(rest) = pkg.strip_prefix(prefix) {
            if rest.starts_with('.') {
                return Some(*prefix);
            }
        }
    }
    for segment in pkg.split('.') {
        if segment.is_empty() {
            continue;
        }
        if let Some(matched) = FINANCE_SEGMENTS.iter().find(|&&s| s == segment) {
            return Some(*matched);
        }
        if segment.contains("pass") && !segment.contains("compass") {
            return Some("pass");
        }
        if let Some(matched) = PACKAGE_SEGMENT_SUBSTRINGS
            .iter()
            .find(|&&sub| segment.contains(sub))
        {
            return Some(*matched);
        }
        if let Some(matched) = PACKAGE_SEGMENT_PREFIXES
            .iter()
            .find(|&&prefix| segment.starts_with(prefix))
        {
            return Some(*matched);
        }
    }
    None
}

fn find_activity_keyword(activity_norm: &str, tokens: &[String]) -> Option<String> {
    let compact = tokens.concat();
    for keyword in KOREAN_KEYWORDS {
        if compact.contains(keyword) {
            return Some((*keyword).to_string());
        }
    }
    for keyword in ASCII_SUBSTRING_KEYWORDS {
        if activity_norm.contains(keyword) {
            return Some((*keyword).to_string());
        }
    }
    let letter_runs = single_letter_runs(tokens);
    for keyword in ASCII_TOKEN_KEYWORDS {
        if tokens.iter().any(|t| token_is_keyword(t, keyword))
            || letter_runs.iter().any(|run| run == keyword)
        {
            return Some((*keyword).to_string());
        }
    }
    for keyword in ACTIVITY_EXTRA_KEYWORDS {
        if tokens.iter().any(|t| t.contains(keyword)) || compact.contains(keyword) {
            return Some((*keyword).to_string());
        }
    }
    for phrase in HUMAN_VERIFICATION_PHRASES {
        if compact.contains(phrase) {
            return Some((*phrase).to_string());
        }
    }
    None
}

fn find_text_keyword(norm: &str) -> Option<String> {
    let tokens = tokenize_with_leet(norm);
    let compact = tokens.concat();

    for keyword in KOREAN_KEYWORDS {
        if compact.contains(keyword) {
            return Some((*keyword).to_string());
        }
    }

    for token in &tokens {
        for keyword in ASCII_SUBSTRING_KEYWORDS {
            if token.contains(keyword) {
                return Some((*keyword).to_string());
            }
        }
        for keyword in ASCII_TOKEN_KEYWORDS {
            if token_is_keyword(token, keyword) {
                return Some((*keyword).to_string());
            }
        }
    }

    // Consecutive one-character tokens such as "P I N" or "O.T.P".
    for run in single_letter_runs(&tokens) {
        for keyword in ASCII_TOKEN_KEYWORDS {
            if run == *keyword {
                return Some((*keyword).to_string());
            }
        }
        for keyword in ASCII_SUBSTRING_KEYWORDS {
            if run.contains(keyword) {
                return Some((*keyword).to_string());
            }
        }
    }

    // Fully compacted form catches spaced letters with mixed separators.
    for keyword in ASCII_SUBSTRING_KEYWORDS {
        if compact.contains(keyword) {
            return Some((*keyword).to_string());
        }
    }
    for phrase in HUMAN_VERIFICATION_PHRASES {
        if compact.contains(phrase) {
            return Some((*phrase).to_string());
        }
    }
    for keyword in ASCII_TOKEN_KEYWORDS {
        if compact == *keyword {
            return Some((*keyword).to_string());
        }
    }

    None
}

fn token_is_keyword(token: &str, keyword: &str) -> bool {
    match keyword {
        "pin" | "otp" => token == keyword,
        "pay" => {
            token == keyword
                || token.ends_with("pay")
                || (token.starts_with("pay") && token != "payload")
        }
        _ => token.contains(keyword),
    }
}

fn single_letter_runs(tokens: &[String]) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current = String::new();
    for token in tokens {
        let is_single = token.chars().count() == 1 && token.is_ascii();
        if is_single {
            current.push_str(token);
        } else if !current.is_empty() {
            runs.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        runs.push(current);
    }
    runs
}

fn expand_camel_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut prev: Option<char> = None;
    for ch in input.chars() {
        if let Some(p) = prev {
            if (p.is_lowercase() || p.is_ascii_digit()) && ch.is_uppercase() {
                out.push(' ');
            }
        }
        out.push(ch);
        prev = Some(ch);
    }
    out
}
