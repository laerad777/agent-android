//! Fail-closed screen safety evaluation.
//!
//! Any screen that may involve payment, money transfer, credentials, OTP/PIN
//! entry, or a biometric prompt halts and requires a human decision. The
//! matcher normalizes common Unicode evasion tricks (fullwidth forms,
//! homoglyphs, zero-width characters, leetspeak, and spaced-out letters)
//! before deciding.

use std::fmt;

/// Why a screen was halted.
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
            Self::RestrictedPackage(pkg) => write!(f, "restricted package: {pkg}"),
            Self::RestrictedActivity(activity) => write!(f, "restricted activity: {activity}"),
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
    let activity_norm = normalize_for_scan(&expand_camel_case(activity));
    let activity_tokens = tokenize(&activity_norm);

    if is_restricted_package(&pkg) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedPackage(
            package.to_string(),
        ));
    }

    if let Some(keyword) = find_activity_keyword(&activity_norm, &activity_tokens) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedActivity(keyword));
    }

    for text in texts {
        let norm = normalize_for_scan(text);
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
                package.to_string(),
            ));
        }
    }

    ScreenSafetyVerdict::Allow
}

fn normalize_package(package: &str) -> String {
    normalize_for_scan(package)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn is_restricted_package(pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    for prefix in RESTRICTED_PACKAGE_PREFIXES {
        if pkg == *prefix {
            return true;
        }
        if let Some(rest) = pkg.strip_prefix(prefix) {
            if rest.starts_with('.') {
                return true;
            }
        }
    }
    for segment in pkg.split('.') {
        if segment.is_empty() {
            continue;
        }
        if FINANCE_SEGMENTS.contains(&segment) {
            return true;
        }
        let has_pass = segment.contains("pass") && !segment.contains("compass");
        if segment.contains("bank")
            || segment.contains("card")
            || segment.contains("pay")
            || has_pass
            || segment.contains("wallet")
            || segment.contains("finance")
            || segment.contains("securities")
            || segment.contains("insurance")
        {
            return true;
        }
        if segment.starts_with("kakaobank")
            || segment.starts_with("kakaopay")
            || segment.starts_with("shinhan")
            || segment.starts_with("kbcard")
            || segment.starts_with("lottecard")
            || segment.starts_with("hyundaicard")
            || segment.starts_with("samsungcard")
            || segment.starts_with("wooribank")
            || segment.starts_with("hanabank")
            || segment.starts_with("nonghyup")
        {
            return true;
        }
    }
    false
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
        if tokens.iter().any(|t| t.contains(keyword)) {
            return Some((*keyword).to_string());
        }
    }
    None
}

fn find_text_keyword(norm: &str) -> Option<String> {
    let tokens = tokenize(norm);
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

fn tokenize(norm: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_ascii: Option<bool> = None;

    for ch in norm.chars() {
        if !ch.is_alphanumeric() {
            flush_token(&mut tokens, &mut current, &mut current_ascii);
            continue;
        }
        if !ch.is_ascii() && !is_hangul(ch) {
            // Other scripts are treated as separators rather than keyword parts.
            flush_token(&mut tokens, &mut current, &mut current_ascii);
            continue;
        }
        let ascii = ch.is_ascii();
        if let Some(prev) = current_ascii {
            if prev != ascii {
                flush_token(&mut tokens, &mut current, &mut current_ascii);
            }
        }
        current_ascii = Some(ascii);
        if ascii {
            current.push(leet_lower(ch));
        } else {
            current.push(ch);
        }
    }
    flush_token(&mut tokens, &mut current, &mut current_ascii);
    tokens
}

fn flush_token(tokens: &mut Vec<String>, current: &mut String, current_ascii: &mut Option<bool>) {
    if !current.is_empty() {
        tokens.push(std::mem::take(current));
    }
    *current_ascii = None;
}

fn is_hangul(ch: char) -> bool {
    matches!(ch as u32, 0xAC00..=0xD7A3 | 0x1100..=0x11FF | 0x3130..=0x318F)
}

fn leet_lower(ch: char) -> char {
    match ch {
        '0' => 'o',
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '8' => 'b',
        '9' => 'g',
        other => other.to_ascii_lowercase(),
    }
}

fn is_invisible(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xE0100..=0xE01EF
    )
}

fn homoglyph(ch: char) -> Option<char> {
    Some(match ch {
        // Cyrillic
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'е' | 'Е' => 'e',
        'к' | 'К' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'о' | 'О' => 'o',
        'р' | 'Р' => 'p',
        'с' | 'С' => 'c',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        'і' | 'І' => 'i',
        'ј' | 'Ј' => 'j',
        'ѕ' | 'Ѕ' => 's',
        'ԁ' => 'd',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'ɡ' => 'g',
        // Greek
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ζ' | 'Ζ' => 'z',
        'η' => 'n',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' | 'Ν' => 'v',
        'ο' | 'Ο' => 'o',
        'ρ' | 'Ρ' => 'p',
        'σ' => 's',
        'τ' | 'Τ' => 't',
        'υ' | 'Υ' => 'u',
        'χ' | 'Χ' => 'x',
        'ω' => 'w',
        // Misc lookalikes
        'K' => 'k',
        'ℎ' => 'h',
        'Ⅰ' | 'ⅰ' => 'i',
        'ⅼ' | 'Ｌ' => 'l',
        _ => return None,
    })
}

/// Normalize text for keyword scanning: strip invisibles, fold fullwidth
/// ASCII, map common homoglyphs, and lowercase.
fn normalize_for_scan(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for raw in input.chars() {
        if is_invisible(raw) {
            continue;
        }
        let folded = match raw as u32 {
            0x3000 => ' ',
            0xFF01..=0xFF5E => char::from_u32(raw as u32 - 0xFEE0).unwrap_or(raw),
            _ => raw,
        };
        let mapped = homoglyph(folded).unwrap_or(folded);
        for lower in mapped.to_lowercase() {
            out.push(lower);
        }
    }
    out
}
