//! Fail-closed sensitive-screen guard.
//!
//! Any payment confirmation, PIN/password prompt, SMS or phone verification flow,
//! verification-code send action, CAPTCHA, "I'm not a robot" check, or biometric prompt
//! produces `HALT_HUMAN_REQUIRED` and must stop automation immediately.

use std::fmt;

use crate::diff::AxTreeNode;
use crate::normalize::normalize_for_matching;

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

/// A single keyword hit in normalized screen text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SensitiveMatch {
    pub category: SensitiveCategory,
    pub keyword: &'static str,
    /// Byte offset in the normalized (lowercased, whitespace-collapsed) text.
    pub byte_start: usize,
    /// Exclusive byte end offset in the normalized text.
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

/// Lowercase keyword table. Every entry is matched case-insensitively after folding.
const KEYWORDS: &[(SensitiveCategory, &[&str])] = &[
    (
        SensitiveCategory::Payment,
        &[
            "결제 확인",
            "결제확인",
            "결제 승인",
            "결제승인",
            "결제 진행",
            "결제진행",
            "결제하기",
            "결제하시겠습니까",
            "결제할까요",
            "결제를 진행",
            "결제를 완료",
            "payment confirmation",
            "confirm payment",
            "confirm your payment",
            "confirm purchase",
            "purchase confirmation",
            "complete payment",
            "complete purchase",
            "complete your payment",
            "payment details confirm",
            "pay now",
            "payment required",
        ],
    ),
    (
        SensitiveCategory::Pin,
        &[
            "pin",
            "pin 번호",
            "pin번호",
            "핀 번호",
            "핀번호",
            "비밀번호",
            "비밀 번호",
            "password",
            "passcode",
            "pass code",
            "간편 비밀번호",
            "간편비밀번호",
            "결제 비밀번호",
            "카드 비밀번호",
            "보안카드",
            "보안 카드",
        ],
    ),
    (
        SensitiveCategory::SmsAuth,
        &[
            "sms 인증",
            "sms인증",
            "sms 인증번호",
            "sms verification",
            "sms code",
            "sms authentication",
            "sms auth",
            "text message verification",
            "verification via text",
            "문자 인증",
            "문자인증",
            "문자 인증번호",
            "문자로 인증",
            "문자로 인증번호",
            "문자 메시지 인증",
        ],
    ),
    (
        SensitiveCategory::PhoneAuth,
        &[
            "휴대폰 인증",
            "휴대폰인증",
            "휴대폰 번호 인증",
            "휴대폰번호인증",
            "휴대전화 인증",
            "핸드폰 인증",
            "핸드폰인증",
            "전화번호 인증",
            "전화번호인증",
            "전화 인증",
            "phone verification",
            "phone number verification",
            "verify your phone",
            "verify phone number",
            "mobile verification",
            "mobile phone verification",
            "phone authentication",
            "phone auth",
            "sms phone verification",
        ],
    ),
    (
        SensitiveCategory::AuthCodeSend,
        &[
            "인증번호 발송",
            "인증번호발송",
            "인증번호 전송",
            "인증번호전송",
            "인증번호 보내기",
            "인증번호 재전송",
            "인증번호 받기",
            "인증번호 요청",
            "인증번호를 발송",
            "인증번호가 발송",
            "인증번호를 전송",
            "인증번호를 보내",
            "send verification code",
            "send auth code",
            "send authentication code",
            "send verification",
            "send code",
            "send otp",
            "resend code",
            "resend verification",
            "resend verification code",
            "request verification code",
            "request code",
            "get verification code",
            "verification code sent",
            "otp",
            "enter otp",
            "verification code",
            "인증번호",
            "인증번호를 입력",
        ],
    ),
    (
        SensitiveCategory::Captcha,
        &[
            "captcha",
            "recaptcha",
            "hcaptcha",
            "funcaptcha",
            "캡차",
            "캡챠",
            "보안 문자",
            "보안문자",
            "보안 문자 입력",
            "문자 이미지 인증",
            "security code image",
        ],
    ),
    (
        SensitiveCategory::RobotCheck,
        &[
            "로봇이 아닙니다",
            "로봇이아닙니다",
            "로봇이 아닌지",
            "로봇이 아닌가요",
            "로봇 확인",
            "로봇이 아님",
            "로봇이 아닌",
            "i'm not a robot",
            "i am not a robot",
            "im not a robot",
            "not a robot",
            "verify you are human",
            "verify that you are human",
            "human verification",
            "are you a robot",
            "robot check",
            "robot verification",
            "사람인지 확인",
        ],
    ),
    (
        SensitiveCategory::Biometric,
        &[
            "생체인증",
            "생체 인증",
            "생체 인식",
            "생체인식",
            "생체정보",
            "생체 정보",
            "지문 인식",
            "지문인식",
            "지문으로",
            "지문 등록",
            "지문을",
            "얼굴 인식",
            "얼굴인식",
            "안면 인식",
            "안면인식",
            "홍채 인식",
            "홍채인식",
            "fingerprint",
            "biometric",
            "biometrics",
            "face id",
            "face unlock",
            "touch id",
            "iris scan",
        ],
    ),
];

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn boundary_ok(hay: &str, start: usize, end: usize, keyword: &str) -> bool {
    let bytes = hay.as_bytes();
    let kb = keyword.as_bytes();
    if kb.first().is_some_and(|b| is_ascii_word_byte(*b))
        && start > 0
        && is_ascii_word_byte(bytes[start - 1])
    {
        return false;
    }
    if kb.last().is_some_and(|b| is_ascii_word_byte(*b))
        && end < bytes.len()
        && is_ascii_word_byte(bytes[end])
    {
        return false;
    }
    true
}

fn collect_matches(hay: &str, out: &mut Vec<SensitiveMatch>) {
    // Korean keywords with internal spaces match regardless of spacing variants, so a
    // whitespace-stripped view of the normalized text is scanned too.
    let compact_hay: String = hay.chars().filter(|c| *c != ' ').collect();
    let mut compact_map: Vec<(usize, usize)> = Vec::with_capacity(compact_hay.len());
    for (start, ch) in hay.char_indices() {
        if ch != ' ' {
            let range = (start, start + ch.len_utf8());
            // One entry per byte so byte offsets in the compact view map directly.
            compact_map.extend(std::iter::repeat_n(range, ch.len_utf8()));
        }
    }
    for (category, keywords) in KEYWORDS {
        for keyword in *keywords {
            let spaced_korean = keyword.contains(' ') && !keyword.is_ascii();
            let compact_keyword: Option<String> =
                spaced_korean.then(|| keyword.chars().filter(|c| *c != ' ').collect());
            let (target, source, map): (&str, &str, Option<&[(usize, usize)]>) =
                match compact_keyword.as_deref() {
                    Some(target) => (target, &compact_hay, Some(&compact_map)),
                    None => (keyword, hay, None),
                };
            let mut from = 0usize;
            while from <= source.len() {
                let Some(rel) = source[from..].find(target) else {
                    break;
                };
                let cstart = from + rel;
                let cend = cstart + target.len();
                let span = match map {
                    Some(map) => {
                        if cend > map.len() {
                            break;
                        }
                        Some((map[cstart].0, map[cend - 1].1))
                    }
                    None => Some((cstart, cend)),
                };
                if let Some((start, end)) = span {
                    let ok = map.is_some() || boundary_ok(hay, start, end, keyword);
                    if ok {
                        out.push(SensitiveMatch {
                            category: *category,
                            keyword,
                            byte_start: start,
                            byte_end: end,
                        });
                    }
                }
                let step = target
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(1)
                    .max(1);
                from = cstart + step;
            }
        }
    }
}

fn canonicalize(matches: &mut Vec<SensitiveMatch>) {
    matches.sort_by_key(|m| (m.category, m.byte_start, m.keyword));
    matches.dedup_by(|a, b| {
        a.category == b.category && a.keyword == b.keyword && a.byte_start == b.byte_start
    });
}

/// Stateless sensitive-screen scanner. Fail-closed: any keyword hit halts automation.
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
            let normalized = normalize_for_matching(signal);
            collect_matches(&normalized, &mut matches);
        }
        canonicalize(&mut matches);
        GuardVerdict { matches }
    }

    /// Scan every textual field of an AX tree (text, content-desc, label, resource-id).
    pub fn evaluate_tree(root: &AxTreeNode) -> GuardVerdict {
        let mut matches = Vec::new();
        collect_tree_signals(root, &mut matches);
        canonicalize(&mut matches);
        GuardVerdict { matches }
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

/// Finance/payment/auth app package prefixes; any package or class name bearing one of
/// these identities fail-closes automation even when the screen has no keyword.
const SENSITIVE_PACKAGE_PREFIXES: &[&str] = &[
    "com.kakaobank",
    "viva.republica.toss",
    "com.shinhan",
    "com.kbstar",
    "com.nhn.android.naverpay",
    "com.samsung.android.spay",
    "com.wooribank",
    "com.hanabank",
    "com.ibk",
    "com.kbankwith",
    "com.kakaopay",
    "com.kbcard",
    "com.shinhancard",
    "com.samsungcard",
    "com.hyundaicard",
    "com.google.android.apps.authenticator2",
    "com.azure.authenticator",
];

fn collect_package_signals(normalized: &str, out: &mut Vec<SensitiveMatch>) {
    let bytes = normalized.as_bytes();
    for pattern in SENSITIVE_PACKAGE_PREFIXES {
        let Some((pos, _)) = normalized.match_indices(pattern).next() else {
            continue;
        };
        let end = pos + pattern.len();
        let ok_after = end >= bytes.len() || bytes[end] == b'.' || !is_ascii_word_byte(bytes[end]);
        let ok_before = pos == 0 || bytes[pos - 1] == b'.' || !is_ascii_word_byte(bytes[pos - 1]);
        if ok_after && ok_before {
            out.push(SensitiveMatch {
                category: SensitiveCategory::Payment,
                keyword: pattern,
                byte_start: pos,
                byte_end: end,
            });
        }
    }
}

fn collect_node_signals(node: &AxTreeNode, out: &mut Vec<SensitiveMatch>) {
    for signal in [
        node.data.text.as_str(),
        node.data.content_desc.as_str(),
        node.data.label.as_str(),
        node.data.resource_id.as_str(),
        node.data.package.as_str(),
        node.data.class_name.as_str(),
    ] {
        if signal.is_empty() {
            continue;
        }
        let normalized = normalize_for_matching(signal);
        collect_matches(&normalized, out);
    }
    for signal in [node.data.package.as_str(), node.data.class_name.as_str()] {
        if signal.is_empty() {
            continue;
        }
        let normalized = normalize_for_matching(signal);
        collect_package_signals(&normalized, out);
    }
}

/// Iterative preorder traversal over an explicit heap stack (no recursion limit).
fn collect_tree_signals(root: &AxTreeNode, out: &mut Vec<SensitiveMatch>) {
    let mut stack: Vec<&AxTreeNode> = vec![root];
    while let Some(node) = stack.pop() {
        collect_node_signals(node, out);
        stack.extend(node.children.iter().rev());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::NodeData;

    fn assert_category(text: &str, category: SensitiveCategory) {
        let verdict = SensitiveScreenGuard::evaluate(text);
        assert!(verdict.is_halted(), "expected halt for {text:?}");
        assert!(
            verdict.categories().contains(&category),
            "expected {category:?} for {text:?}, got {:?}",
            verdict.categories()
        );
        assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
        assert!(SensitiveScreenGuard::check(text).is_err());
    }

    fn assert_safe(text: &str) {
        let verdict = SensitiveScreenGuard::evaluate(text);
        assert!(
            !verdict.is_halted(),
            "unexpected halt for {text:?}: {:?}",
            verdict.matches
        );
        assert_eq!(verdict.status_code(), GUARD_STATUS_OK);
        assert!(SensitiveScreenGuard::check(text).is_ok());
    }

    #[test]
    fn payment_confirmation_korean_and_english() {
        for text in [
            "결제 확인",
            "결제를 진행하시겠습니까?",
            "결제 승인 요청",
            "Payment Confirmation",
            "CONFIRM PAYMENT NOW",
            "Confirm your payment details",
        ] {
            assert_category(text, SensitiveCategory::Payment);
        }
    }

    #[test]
    fn pin_and_password_prompts() {
        for text in [
            "PIN 번호를 입력하세요",
            "PIN번호 입력",
            "핀 번호 4자리",
            "비밀번호 입력",
            "간편 비밀번호",
            "Payment password",
            "Enter your PIN",
            "Passcode required",
        ] {
            assert_category(text, SensitiveCategory::Pin);
        }
    }

    #[test]
    fn sms_auth_detection() {
        for text in [
            "SMS 인증",
            "sms인증번호 입력",
            "SMS verification code",
            "SMS authentication required",
            "문자 인증을 진행해주세요",
            "문자로 인증번호를 확인",
        ] {
            assert_category(text, SensitiveCategory::SmsAuth);
        }
    }

    #[test]
    fn phone_auth_detection() {
        for text in [
            "휴대폰 인증",
            "휴대폰번호 인증",
            "휴대전화 인증을 해주세요",
            "핸드폰 인증",
            "전화번호 인증",
            "Phone verification required",
            "Verify your phone number",
            "Phone authentication",
        ] {
            assert_category(text, SensitiveCategory::PhoneAuth);
        }
    }

    #[test]
    fn auth_code_send_detection() {
        for text in [
            "인증번호 발송",
            "인증번호 전송",
            "인증번호 보내기",
            "인증번호 재전송",
            "인증번호를 발송합니다",
            "Send verification code",
            "Send auth code",
            "Resend code",
            "Send OTP",
        ] {
            assert_category(text, SensitiveCategory::AuthCodeSend);
        }
    }

    #[test]
    fn captcha_detection() {
        for text in [
            "CAPTCHA",
            "reCAPTCHA 인증",
            "캡차를 풀어주세요",
            "캡챠 입력",
            "보안 문자를 입력하세요",
            "보안문자",
        ] {
            assert_category(text, SensitiveCategory::Captcha);
        }
    }

    #[test]
    fn robot_check_detection() {
        for text in [
            "로봇이 아닙니다",
            "로봇이 아닌지 확인해주세요",
            "I'm not a robot",
            "I’m not a robot",
            "Confirm you are not a robot",
            "Verify you are human",
            "Human verification",
            "Are you a robot?",
        ] {
            assert_category(text, SensitiveCategory::RobotCheck);
        }
    }

    #[test]
    fn biometric_detection() {
        for text in [
            "생체인증",
            "생체 인증을 등록하세요",
            "생체 인식",
            "지문 인식",
            "지문으로 잠금 해제",
            "얼굴 인식",
            "안면 인식",
            "홍채 인식",
            "Fingerprint required",
            "Biometric login",
            "Face ID",
            "Touch ID",
        ] {
            assert_category(text, SensitiveCategory::Biometric);
        }
    }

    #[test]
    fn case_insensitive_english_detection() {
        for text in [
            "cApTcHa",
            "BiOmEtRiC",
            "pAyMeNt CoNfIrMaTiOn",
            "SEND VERIFICATION CODE",
        ] {
            assert!(SensitiveScreenGuard::evaluate(text).is_halted(), "{text}");
        }
    }

    #[test]
    fn fullwidth_and_zero_width_obfuscation_detected() {
        for text in [
            "ＣＡＰＴＣＨＡ",
            "로봇이\u{200B}아닙니다",
            "결제\u{00AD}확인",
            "생체\u{200D}인증",
            "ＰＩＮ 번호",
            "문자로\u{200B}인증",
        ] {
            assert!(SensitiveScreenGuard::evaluate(text).is_halted(), "{text}");
        }
    }

    #[test]
    fn multiple_spaces_collapsed_in_keyword_match() {
        assert_category("결제    확인", SensitiveCategory::Payment);
        assert_category("휴대폰   인증", SensitiveCategory::PhoneAuth);
    }

    #[test]
    fn safe_screens_do_not_halt() {
        for text in [
            "",
            "설정",
            "홈 화면",
            "알림 소리",
            "Wi-Fi 연결됨",
            "배터리 85%",
            "쇼핑 목록 보기",
            "계좌번호 12345-1234-0005",
            "주민등록번호",
            "로그인 화면",
            "비번 변경",
            "spin the wheel",
            "pinned message",
            "shipping address",
            "contact list",
        ] {
            assert_safe(text);
        }
    }

    #[test]
    fn boundary_rules_avoid_partial_ascii_word_hits() {
        // "pin" inside "spin"/"pinned"/"shipping" must not match.
        assert!(!SensitiveScreenGuard::evaluate("spin").is_halted());
        assert!(!SensitiveScreenGuard::evaluate("pinned").is_halted());
        assert!(!SensitiveScreenGuard::evaluate("shipping").is_halted());
        // Standalone "PIN" matches.
        assert!(SensitiveScreenGuard::evaluate("PIN").is_halted());
    }

    #[test]
    fn otp_and_verification_keywords_detected() {
        for text in [
            "OTP",
            "otp code",
            "Enter OTP",
            "enter otp",
            "Verification code",
            "인증번호",
            "인증번호를 입력하세요",
        ] {
            assert_category(text, SensitiveCategory::AuthCodeSend);
        }
        for text in [
            "보안카드",
            "보안카드 비밀번호",
            "간편비밀번호",
            "간편 비밀번호",
        ] {
            assert_category(text, SensitiveCategory::Pin);
        }
    }

    #[test]
    fn sensitive_package_or_class_fail_closes_tree() {
        for package in [
            "com.kakaobank.v2",
            "viva.republica.toss",
            "viva.republica.toss.home",
            "com.shinhan.sol",
            "com.kbstar.star",
            "com.nhn.android.naverpay",
            "com.samsung.android.spay",
            "com.wooribank.one",
            "com.hanabank.app",
            "com.ibk.ibkapp",
            "com.kbankwith.kbapp",
        ] {
            let tree = AxTreeNode::new(NodeData {
                package: package.to_string(),
                ..NodeData::new("홈")
            });
            let verdict = SensitiveScreenGuard::evaluate_tree(&tree);
            assert!(verdict.is_halted(), "package {package}");
            assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
            assert!(SensitiveScreenGuard::check_tree(&tree).is_err());
        }
        let class_tree = AxTreeNode::new(NodeData {
            class_name: "com.kbstar.SecureMainActivity".to_string(),
            ..NodeData::new("홈")
        });
        assert!(SensitiveScreenGuard::evaluate_tree(&class_tree).is_halted());
        let safe_tree = AxTreeNode::new(NodeData {
            package: "com.example.notes".to_string(),
            class_name: "com.example.notes.MainActivity".to_string(),
            ..NodeData::new("홈")
        });
        assert!(!SensitiveScreenGuard::evaluate_tree(&safe_tree).is_halted());
    }

    #[test]
    fn deep_tree_evaluate_does_not_overflow_stack() {
        let depth = 5_000;
        let mut node = AxTreeNode::new(NodeData {
            package: "com.kakaobank.app".to_string(),
            ..NodeData::new("leaf")
        });
        for _ in 0..depth {
            node = AxTreeNode::new(NodeData::new("node")).with_children(vec![node]);
        }
        let verdict = SensitiveScreenGuard::evaluate_tree(&node);
        assert!(verdict.is_halted());
        assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
        drop(node);
    }

    #[test]
    fn tree_scan_reads_text_content_desc_label_resource_id_children() {
        let tree = AxTreeNode::new(NodeData::new("홈")).with_children(vec![
            AxTreeNode::new(NodeData {
                content_desc: "Payment Confirmation".to_string(),
                ..NodeData::new("")
            })
            .with_children(vec![AxTreeNode::new(NodeData {
                resource_id: "checkout/captcha".to_string(),
                ..NodeData::new("")
            })]),
        ]);
        let verdict = SensitiveScreenGuard::evaluate_tree(&tree);
        assert!(verdict.is_halted());
        let categories = verdict.categories();
        assert!(categories.contains(&SensitiveCategory::Payment));
        assert!(categories.contains(&SensitiveCategory::Captcha));
        assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
        let halt = SensitiveScreenGuard::check_tree(&tree).expect_err("halt");
        assert!(halt.to_string().starts_with(HALT_HUMAN_REQUIRED));
    }

    #[test]
    fn signals_scan_multiple_fields() {
        let verdict = SensitiveScreenGuard::evaluate_signals(&["홈", "생체인증", "확인"]);
        assert_eq!(verdict.categories(), vec![SensitiveCategory::Biometric]);
        let safe = SensitiveScreenGuard::evaluate_signals(&["홈", "확인"]);
        assert!(!safe.is_halted());
    }

    #[test]
    fn categories_are_deduplicated_in_stable_order() {
        let verdict = SensitiveScreenGuard::evaluate("결제 확인 후 생체인증, CAPTCHA");
        assert_eq!(
            verdict.categories(),
            vec![
                SensitiveCategory::Payment,
                SensitiveCategory::Captcha,
                SensitiveCategory::Biometric,
            ]
        );
        let payment_hits = verdict
            .matches
            .iter()
            .filter(|m| m.category == SensitiveCategory::Payment)
            .count();
        assert_eq!(payment_hits, 1);
    }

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
    fn matched_keyword_reports_normalized_byte_offsets() {
        let verdict = SensitiveScreenGuard::evaluate("앞 결제 확인 뒤");
        let first = verdict.first_match().expect("match");
        assert_eq!(first.keyword, "결제 확인");
        let normalized = normalize_for_matching("앞 결제 확인 뒤");
        assert_eq!(&normalized[first.byte_start..first.byte_end], "결제 확인");
    }

    #[test]
    fn halt_error_lists_categories_and_first_keyword() {
        let verdict = SensitiveScreenGuard::evaluate("CAPTCHA와 PIN 번호");
        let halt = verdict.require_human().expect_err("halt");
        assert!(halt.to_string().contains("PIN"));
        assert!(halt.to_string().contains("CAPTCHA"));
        assert!(halt.first_keyword.is_some());
        assert_eq!(
            halt.categories,
            vec![SensitiveCategory::Pin, SensitiveCategory::Captcha]
        );
    }
}
