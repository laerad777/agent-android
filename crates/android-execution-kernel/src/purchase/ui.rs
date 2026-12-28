//! Zero-copy Android accessibility UI stream classifier.
//!
//! The scanner walks `&str` slices in place and returns field slices pointing
//! into the caller's input. Visible text is scanned a second time in the folded
//! form shared with the screen policy, so decomposed, fullwidth, zero-width or
//! letter-spaced wording is recognized too. Only screen signals come from that
//! pass; amounts and card details are always read from the text as shown.
//!
//! Supported inputs:
//! * XML: standard `uiautomator dump` `<node ... />` tags.
//! * Plain: one node per line, optional tab-separated fields
//!   `text<TAB>content-desc<TAB>id=...<TAB>checked=true|false`,
//!   plus `selected=true|false`.

use std::collections::HashMap;
use std::sync::LazyLock;

use android_core_platform::normalize::{fold_confusables, rejoin_spaced_letters};

/// Classified screen kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenKind {
    /// Product detail page.
    ProductPage,
    /// Option/SKU selector sheet.
    OptionSelector,
    /// Shopping cart.
    Cart,
    /// Order form (shipping/orderer fields).
    OrderForm,
    /// Payment method sheet with card/discount controls.
    PaymentSheet,
    /// CAPTCHA, biometric, password, or identity verification screen.
    CaptchaOrAuthBlock,
    /// Sold-out product state.
    SoldOut,
    /// Order/payment completion page.
    OrderComplete,
    /// No recognizable screen signal.
    Unknown,
}

impl ScreenKind {
    /// Stable string code used by CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProductPage => "PRODUCT_PAGE",
            Self::OptionSelector => "OPTION_SELECTOR",
            Self::Cart => "CART",
            Self::OrderForm => "ORDER_FORM",
            Self::PaymentSheet => "PAYMENT_SHEET",
            Self::CaptchaOrAuthBlock => "CAPTCHA_OR_AUTH_BLOCK",
            Self::SoldOut => "SOLD_OUT",
            Self::OrderComplete => "ORDER_COMPLETE",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Triage action returned by the classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageAction {
    /// Continue with the purchase state machine.
    Proceed,
    /// Human must take over; never attempt to bypass CAPTCHA/auth.
    HaltHumanRequired,
}

impl TriageAction {
    /// Stable string code used by CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proceed => "PROCEED",
            Self::HaltHumanRequired => "HALT_HUMAN_REQUIRED",
        }
    }
}

/// Input format selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiFormat {
    /// Auto-detect XML when the input contains `<node`, otherwise plain.
    Auto,
    /// Accessibility XML `<node>` tags.
    Xml,
    /// One plain node per line.
    Plain,
}

/// Classification result. Every string slice borrows from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiClassification<'a> {
    /// Classified screen.
    pub screen: ScreenKind,
    /// Triage action; `HaltHumanRequired` for CAPTCHA/auth screens.
    pub action: TriageAction,
    /// Parsed pay-button amount in won, if found.
    pub pay_amount_won: Option<i128>,
    /// Raw zero-copy slice of the parsed amount text, if found.
    pub pay_amount_text: Option<&'a str>,
    /// Card label/issuer slice, if found.
    pub card_label: Option<&'a str>,
    /// Card last-4 digit slice, if found.
    pub card_last4: Option<&'a str>,
    /// Whether the safe-number (안심번호) checkbox is checked.
    pub safe_number_checked: bool,
    /// Signal that decided the screen classification: a slice of the input, or
    /// the matched keyword itself when only the folded text matched.
    pub matched_signal: Option<&'a str>,
}

/// Fast zero-copy UI screen classifier.
#[derive(Debug, Clone, Copy, Default)]
pub struct UiScreenClassifier;

const AUTH_KEYWORDS: &[&str] = &[
    "보안문자",
    "캡차",
    "캡챠",
    "자동입력 방지",
    "자동입력방지",
    "captcha",
    "생체인증",
    "생체 인증",
    "지문 인증",
    "지문인증",
    "지문",
    "face id",
    "얼굴 인식",
    "홍채",
    "본인인증",
    "본인 인증",
    "휴대폰 인증",
    "휴대폰인증",
    "인증번호 입력",
    "인증번호를 입력",
    "인증번호 발송",
    "로봇이 아닙니다",
    "결제 비밀번호",
    "sms 인증",
    "otp",
    "2단계 인증",
    "two-factor",
    "비밀번호",
    "password",
    "passcode",
    "pin 번호",
    "pin번호",
];

const AUTH_RESOURCE_KEYWORDS: &[&str] = &[
    "password",
    "passcode",
    "captcha",
    "biometric",
    "fingerprint",
    "pin_input",
    "verify_identity",
];

const COMPLETE_KEYWORDS: &[&str] = &[
    "주문완료",
    "주문 완료",
    "결제완료",
    "결제 완료",
    "구매완료",
    "구매 완료",
    "주문이 완료",
    "결제가 완료",
    "order complete",
    "payment complete",
    "주문번호",
];

const SOLD_OUT_KEYWORDS: &[&str] = &[
    "품절",
    "일시품절",
    "일시 품절",
    "재고없음",
    "재고 없음",
    "sold out",
    "soldout",
    "구매불가",
    "구매 불가",
    "out of stock",
    "재입고 알림",
];

const STRONG_PAYMENT_KEYWORDS: &[&str] = &[
    "결제수단",
    "결제 수단",
    "카드선택",
    "카드 선택",
    "신용/체크",
    "결제 금액",
    "결제금액",
    "최종 결제",
    "최종결제",
    "payment method",
    "card number",
    "pay now",
];

const ORDER_FORM_KEYWORDS: &[&str] = &[
    "주문서",
    "주문/결제",
    "주문 / 결제",
    "배송지",
    "배송 주소",
    "수령인",
    "받는 사람",
    "주문자",
    "배송정보 입력",
    "checkout",
    "shipping address",
    "order form",
];

const GENERIC_PAYMENT_KEYWORDS: &[&str] = &["결제하기", "결제 하기", "결제 진행", "place order"];

const CART_KEYWORDS: &[&str] = &[
    "cart",
    "전체선택",
    "전체 선택",
    "장바구니",
    "장바구니에서",
    "장바구니 목록",
    "장바구니에 담긴",
    "주문하기",
];

const OPTION_KEYWORDS: &[&str] = &[
    "옵션 선택",
    "옵션을 선택",
    "옵션",
    "색상",
    "용량",
    "저장 용량",
    "select option",
    "option",
    "color",
    "storage",
    "모델 선택",
    "구매 옵션",
];

const PRODUCT_KEYWORDS: &[&str] = &[
    "상품정보",
    "상품 정보",
    "상품 상세",
    "구매하기",
    "바로구매",
    "바로 구매",
    "장바구니 담기",
    "리뷰",
    "배송정보",
    "배송 정보",
    "무료배송",
    "무료 배송",
    "add to cart",
    "buy now",
    "product details",
];

const PAY_TIER3_KEYWORDS: &[&str] = &["결제하기", "결제 하기", "pay now", "place order"];
const PAY_TIER2_KEYWORDS: &[&str] = &[
    "최종 결제",
    "최종결제",
    "결제 금액",
    "결제금액",
    "총 결제",
    "총결제",
    "구매하기",
    "바로구매",
    "바로 구매",
    "buy now",
];
const PAY_TIER1_KEYWORDS: &[&str] = &["합계", "총액", "결제"];

const CARD_ISSUERS: &[&str] = &[
    "현대카드",
    "삼성카드",
    "신한카드",
    "KB국민카드",
    "국민카드",
    "롯데카드",
    "하나카드",
    "우리카드",
    "BC카드",
    "NH농협카드",
    "농협카드",
    "씨티카드",
    "카카오뱅크",
    "토스뱅크",
    "케이뱅크",
    "마스터카드",
    "비자카드",
    "아멕스",
    "hyundai card",
    "samsung card",
    "shinhan card",
    "lotte card",
    "hana card",
    "woori card",
    "visa",
    "mastercard",
    "amex",
];

const GENERIC_CARD_LABELS: &[&str] = &[
    "카드 선택",
    "카드선택",
    "카드 종류",
    "신용/체크카드",
    "신용/체크 카드",
    "신용카드",
    "체크카드",
    "결제수단",
    "카드번호",
    "카드 번호",
];

const SAFE_NUMBER_KEYWORDS: &[&str] = &["안심번호", "safe number", "safe_number"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeywordKind {
    Auth,
    Complete,
    SoldOut,
    StrongPayment,
    OrderForm,
    GenericPayment,
    Cart,
    Option,
    Product,
    PayTier(u8),
    Issuer,
}

#[derive(Debug, Clone, Copy)]
struct KeywordEntry {
    text: &'static str,
    kind: KeywordKind,
}

/// Keywords without inner spaces, for text whose spacing cannot be trusted.
#[derive(Debug)]
struct SqueezedKeyword {
    text: String,
    entry: KeywordEntry,
    /// Long enough that two unrelated neighbouring words cannot spell it, unlike
    /// `지문` in "페이지 문의".
    matches_across_words: bool,
}

static SQUEEZED_INDEX: LazyLock<HashMap<char, Vec<SqueezedKeyword>>> = LazyLock::new(|| {
    let mut buckets: HashMap<char, Vec<SqueezedKeyword>> = HashMap::new();
    for entry in SIGNAL_INDEX.values().flatten() {
        // A folded issuer name must not stand in for the card label on screen.
        if entry.kind == KeywordKind::Issuer {
            continue;
        }
        let text = entry.text.replace(' ', "").to_ascii_lowercase();
        let Some(first) = text.chars().next() else {
            continue;
        };
        buckets.entry(first).or_default().push(SqueezedKeyword {
            matches_across_words: !text.is_ascii()
                && text.chars().count() >= 4
                && entry.kind != KeywordKind::Complete,
            text,
            entry: *entry,
        });
    }
    buckets
});

static SIGNAL_INDEX: LazyLock<HashMap<char, Vec<KeywordEntry>>> = LazyLock::new(|| {
    let mut buckets: HashMap<char, Vec<KeywordEntry>> = HashMap::new();
    let mut add = |keywords: &[&'static str], kind: KeywordKind| {
        for &keyword in keywords {
            if let Some(first) = keyword.chars().next() {
                let key = first.to_ascii_lowercase();
                buckets.entry(key).or_default().push(KeywordEntry {
                    text: keyword,
                    kind,
                });
            }
        }
    };
    add(AUTH_KEYWORDS, KeywordKind::Auth);
    add(COMPLETE_KEYWORDS, KeywordKind::Complete);
    add(SOLD_OUT_KEYWORDS, KeywordKind::SoldOut);
    add(STRONG_PAYMENT_KEYWORDS, KeywordKind::StrongPayment);
    add(ORDER_FORM_KEYWORDS, KeywordKind::OrderForm);
    add(GENERIC_PAYMENT_KEYWORDS, KeywordKind::GenericPayment);
    add(CART_KEYWORDS, KeywordKind::Cart);
    add(OPTION_KEYWORDS, KeywordKind::Option);
    add(PRODUCT_KEYWORDS, KeywordKind::Product);
    add(PAY_TIER3_KEYWORDS, KeywordKind::PayTier(3));
    add(PAY_TIER2_KEYWORDS, KeywordKind::PayTier(2));
    add(PAY_TIER1_KEYWORDS, KeywordKind::PayTier(1));
    add(CARD_ISSUERS, KeywordKind::Issuer);
    buckets
});

fn match_keyword_at<'a>(text: &'a str, index: usize, entry: &KeywordEntry) -> Option<&'a str> {
    let tail = &text[index..];
    let bytes = tail.as_bytes();
    let keyword = entry.text.as_bytes();
    if bytes.len() < keyword.len() {
        return None;
    }
    // `eq_ignore_ascii_case` folds only ASCII bytes and leaves UTF-8 bytes
    // untouched, so mixed Hangul+ASCII keywords match regardless of ASCII case.
    if bytes[..keyword.len()].eq_ignore_ascii_case(keyword) {
        Some(&tail[..keyword.len()])
    } else {
        None
    }
}

/// Find `needle` in `haystack`, ignoring ASCII case for ASCII needles.
pub(crate) fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if !needle.is_ascii() {
        return haystack.find(needle);
    }
    if let Some(pos) = haystack.find(needle) {
        return Some(pos);
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.len() > hb.len() {
        return None;
    }
    let first = nb[0].to_ascii_lowercase();
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        if hb[i].to_ascii_lowercase() == first
            && hb[i..i + nb.len()]
                .iter()
                .zip(nb)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_in_slice<'a>(haystack: Option<&'a str>, needle: &str) -> Option<&'a str> {
    let haystack = haystack?;
    let index = find_ignore_ascii_case(haystack, needle)?;
    Some(&haystack[index..index + needle.len()])
}

fn find_resource_keyword<'a>(node: &NodePiece<'a>, keywords: &[&str]) -> Option<&'a str> {
    for keyword in keywords {
        if let Some(found) = find_in_slice(node.resource_id, keyword) {
            return Some(found);
        }
    }
    None
}

fn contains_keyword(text: &str, keywords: &[&str]) -> bool {
    keywords
        .iter()
        .any(|keyword| find_ignore_ascii_case(text, keyword).is_some())
}

#[derive(Debug, Clone, Copy, Default)]
struct NodePiece<'a> {
    text: Option<&'a str>,
    desc: Option<&'a str>,
    resource_id: Option<&'a str>,
    checked: bool,
    selected: bool,
    password: bool,
}

fn parse_xml_tag<'a>(tag: &'a str) -> NodePiece<'a> {
    let bytes = tag.as_bytes();
    let mut piece = NodePiece::default();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_alphabetic() && bytes[i] != b'_' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let value_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let value = &tag[value_start..i];
        if i < bytes.len() {
            i += 1;
        }
        match name {
            "text" => piece.text = Some(value),
            "content-desc" => piece.desc = Some(value),
            "resource-id" => piece.resource_id = Some(value),
            "checked" => {
                piece.checked = value.eq_ignore_ascii_case("true") || value == "1";
            }
            "selected" => {
                piece.selected = value.eq_ignore_ascii_case("true") || value == "1";
            }
            "password" => {
                piece.password = value.eq_ignore_ascii_case("true") || value == "1";
            }
            _ => {}
        }
    }
    piece
}

fn parse_plain_line(line: &str) -> Option<NodePiece<'_>> {
    let trimmed = line.strip_suffix('\r').unwrap_or(line).trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('\t');
    let text = parts.next().map(str::trim).filter(|v| !v.is_empty());
    let mut piece = NodePiece {
        text,
        ..NodePiece::default()
    };
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(value) = part.strip_prefix("checked=") {
            piece.checked = value.eq_ignore_ascii_case("true") || value == "1";
        } else if let Some(value) = part.strip_prefix("selected=") {
            piece.selected = value.eq_ignore_ascii_case("true") || value == "1";
        } else if let Some(value) = part.strip_prefix("id=") {
            piece.resource_id = Some(value.trim());
        } else if piece.desc.is_none() {
            piece.desc = Some(part);
        }
    }
    Some(piece)
}

fn find_won_amount(text: &str) -> Option<(&str, i128)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b',') {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i;
        let mut has_comma = false;
        while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b',') {
            if bytes[j] == b',' {
                has_comma = true;
            }
            j += 1;
        }
        let run = &text[start..j];
        if let Ok(value) = crate::purchase::amount::parse_won(run) {
            let after = &text[j..];
            let after_trimmed = after.trim_start();
            let suffix_won = starts_with_won(after_trimmed);
            let suffix_currency = after_trimmed.starts_with('원') || suffix_won;
            let prefix_currency = text[..start].trim_end().ends_with('₩');
            let followed_by_alpha = after
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic());
            let qualified = has_comma || suffix_currency || prefix_currency;
            if qualified && (!followed_by_alpha || suffix_won) && value > 0 {
                return Some((run, value));
            }
        }
        i = j.max(i + 1);
    }
    None
}

fn starts_with_won(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || !bytes[..3].eq_ignore_ascii_case(b"won") {
        return false;
    }
    bytes.len() == 3 || !bytes[3].is_ascii_alphanumeric()
}

fn find_amount_in_node<'a>(node: &NodePiece<'a>) -> Option<(&'a str, i128)> {
    if let Some(text) = node.text {
        if let Some(found) = find_won_amount(text) {
            return Some(found);
        }
    }
    if let Some(desc) = node.desc {
        if let Some(found) = find_won_amount(desc) {
            return Some(found);
        }
    }
    None
}

fn is_standalone_amount(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 40 {
        return false;
    }
    let has_currency_marker = trimmed.contains('원')
        || trimmed.contains('₩')
        || trimmed.contains(',')
        || find_ignore_ascii_case(trimmed, "won").is_some();
    has_currency_marker && crate::purchase::amount::parse_won(trimmed).is_ok()
}

fn find_card_last4(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let masked = text.contains('*');
    let mut found = None;
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let run = &text[start..i];
        if run.len() == 4 {
            let after = text[i..].trim_start();
            if after.starts_with('원')
                || after.starts_with('년')
                || after.starts_with('월')
                || after.starts_with('일')
            {
                continue;
            }
            found = Some(run);
            if !masked {
                return found;
            }
        }
    }
    found
}

fn find_card_last4_in_node<'a>(node: &NodePiece<'a>) -> Option<&'a str> {
    if let Some(text) = node.text {
        if let Some(found) = find_card_last4(text) {
            return Some(found);
        }
    }
    if let Some(desc) = node.desc {
        if let Some(found) = find_card_last4(desc) {
            return Some(found);
        }
    }
    None
}

fn text_has_card_context(text: &str) -> bool {
    text.contains("카드") || text.contains('*') || find_ignore_ascii_case(text, "card").is_some()
}

fn has_card_context(node: &NodePiece<'_>) -> bool {
    let text_ctx = node.text.is_some_and(text_has_card_context);
    let desc_ctx = node.desc.is_some_and(text_has_card_context);
    let id_ctx = node
        .resource_id
        .is_some_and(|id| find_ignore_ascii_case(id, "card").is_some());
    text_ctx || desc_ctx || id_ctx
}

fn clean_card_label_text(text: &str) -> &str {
    let trimmed = text.trim();
    let mut end = trimmed.len();
    if let Some(position) = trimmed.find('*') {
        end = position;
    } else {
        let bytes = trimmed.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index].is_ascii_digit() {
                let start = index;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
                if index - start >= 4 {
                    end = start;
                    break;
                }
            } else {
                index += 1;
            }
        }
    }
    let mut cleaned = trimmed[..end]
        .trim_end_matches(|ch: char| {
            ch.is_whitespace() || matches!(ch, '-' | '(' | '/' | ':' | ',' | '[' | '*')
        })
        .trim_end();
    for suffix in ["선택됨", "선택", "적용됨", "적용"] {
        if let Some(rest) = cleaned.strip_suffix(suffix) {
            let rest = rest
                .trim_end_matches(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '·' | '-'));
            if !rest.is_empty() {
                cleaned = rest;
                break;
            }
        }
    }
    cleaned
}

fn label_candidate_from_text(text: &str, has_issuer: bool, selected: bool) -> Option<(u8, &str)> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 60 {
        return None;
    }
    if !(trimmed.contains("카드") || has_issuer) || GENERIC_CARD_LABELS.contains(&trimmed) {
        return None;
    }
    let cleaned = clean_card_label_text(trimmed);
    if cleaned.is_empty() || GENERIC_CARD_LABELS.contains(&cleaned) {
        return None;
    }
    let priority = if selected {
        4
    } else if has_issuer || find_card_last4(trimmed).is_some() {
        3
    } else {
        2
    };
    Some((priority, cleaned))
}

fn card_label_candidate<'a>(
    node: &NodePiece<'a>,
    text_issuer: Option<&'a str>,
    desc_issuer: Option<&'a str>,
) -> Option<(u8, &'a str)> {
    if let Some(found) = node
        .text
        .and_then(|text| label_candidate_from_text(text, text_issuer.is_some(), node.selected))
    {
        return Some(found);
    }
    if let Some(found) = node
        .desc
        .and_then(|desc| label_candidate_from_text(desc, desc_issuer.is_some(), node.selected))
    {
        return Some(found);
    }
    text_issuer.or(desc_issuer).map(|issuer| (3, issuer))
}

#[derive(Debug, Clone, Copy)]
struct ScanOutcome<'a> {
    auth: Option<&'a str>,
    pay: Option<(u8, &'a str)>,
    issuer: Option<&'a str>,
}

fn halt_classification<'a>(signal: &'a str) -> UiClassification<'a> {
    UiClassification {
        screen: ScreenKind::CaptchaOrAuthBlock,
        action: TriageAction::HaltHumanRequired,
        pay_amount_won: None,
        pay_amount_text: None,
        card_label: None,
        card_last4: None,
        safe_number_checked: false,
        matched_signal: Some(signal),
    }
}

struct Scanner<'a> {
    complete: Option<&'a str>,
    sold_out: Option<&'a str>,
    strong_payment: Option<&'a str>,
    generic_payment: Option<&'a str>,
    order_form: Option<&'a str>,
    cart: Option<&'a str>,
    option: Option<&'a str>,
    product: Option<&'a str>,
    pay_amount_won: Option<i128>,
    pay_amount_text: Option<&'a str>,
    pay_priority: u8,
    fallback_amount: Option<(i128, &'a str)>,
    card_label: Option<&'a str>,
    card_priority: u8,
    card_last4: Option<&'a str>,
    safe_number_checked: bool,
}

impl<'a> Scanner<'a> {
    fn new() -> Self {
        Self {
            complete: None,
            sold_out: None,
            strong_payment: None,
            generic_payment: None,
            order_form: None,
            cart: None,
            option: None,
            product: None,
            pay_amount_won: None,
            pay_amount_text: None,
            pay_priority: 0,
            fallback_amount: None,
            card_label: None,
            card_priority: 0,
            card_last4: None,
            safe_number_checked: false,
        }
    }

    fn scan_text(&mut self, text: Option<&'a str>) -> ScanOutcome<'a> {
        let mut outcome = ScanOutcome {
            auth: None,
            pay: None,
            issuer: None,
        };
        let Some(text) = text else {
            return outcome;
        };
        for (index, ch) in text.char_indices() {
            let Some(entries) = SIGNAL_INDEX.get(&ch.to_ascii_lowercase()) else {
                continue;
            };
            for entry in entries {
                if let Some(slice) = match_keyword_at(text, index, entry) {
                    self.record(entry, slice, &text[index..], &mut outcome);
                    if outcome.auth.is_some() {
                        return outcome;
                    }
                }
            }
        }
        self.scan_folded(text, &mut outcome);
        outcome
    }

    /// Repeat the scan on the folded text, then without trusting its spacing.
    fn scan_folded(&mut self, text: &str, outcome: &mut ScanOutcome<'a>) {
        let folded = fold_confusables(text);
        if !folded.eq_ignore_ascii_case(text) {
            for (index, ch) in folded.char_indices() {
                for entry in SIGNAL_INDEX.get(&ch).into_iter().flatten() {
                    if entry.kind != KeywordKind::Issuer
                        && match_keyword_at(&folded, index, entry).is_some()
                    {
                        self.record(entry, entry.text, &folded[index..], outcome);
                    }
                }
            }
        }
        let rejoined = rejoin_spaced_letters(&folded);
        self.scan_squeezed(&rejoined, false, outcome);
        if !folded.is_ascii() && folded.contains(char::is_whitespace) {
            let squeezed: String = folded.split_whitespace().collect();
            self.scan_squeezed(&squeezed, true, outcome);
        }
    }

    fn scan_squeezed(&mut self, view: &str, across_words: bool, outcome: &mut ScanOutcome<'a>) {
        for (index, ch) in view.char_indices() {
            for keyword in SQUEEZED_INDEX.get(&ch).into_iter().flatten() {
                if (keyword.matches_across_words || !across_words)
                    && view[index..].starts_with(&keyword.text)
                {
                    self.record(&keyword.entry, keyword.entry.text, &view[index..], outcome);
                }
            }
        }
    }

    /// Keep the first signal of each kind. `tail` is the scanned text from the
    /// match onwards.
    fn record(
        &mut self,
        entry: &KeywordEntry,
        signal: &'a str,
        tail: &str,
        outcome: &mut ScanOutcome<'a>,
    ) {
        let slot = match entry.kind {
            KeywordKind::Auth => &mut outcome.auth,
            KeywordKind::Complete => &mut self.complete,
            KeywordKind::SoldOut => &mut self.sold_out,
            KeywordKind::StrongPayment => &mut self.strong_payment,
            KeywordKind::OrderForm => &mut self.order_form,
            KeywordKind::GenericPayment => &mut self.generic_payment,
            KeywordKind::Cart => {
                let is_add_button = entry.text == "장바구니"
                    && tail.strip_prefix(entry.text).is_some_and(|after| {
                        let after = after.trim_start();
                        let after = after.strip_prefix('에').unwrap_or(after).trim_start();
                        after.starts_with("담기")
                    });
                if is_add_button {
                    return;
                }
                &mut self.cart
            }
            KeywordKind::Option => &mut self.option,
            KeywordKind::Product => &mut self.product,
            KeywordKind::PayTier(tier) => {
                if outcome.pay.is_none_or(|(current, _)| current < tier) {
                    outcome.pay = Some((tier, signal));
                }
                return;
            }
            KeywordKind::Issuer => &mut outcome.issuer,
        };
        slot.get_or_insert(signal);
    }

    /// Consume one node. Returns `Some(halt)` immediately on auth screens.
    fn consume(&mut self, node: NodePiece<'a>) -> Option<UiClassification<'a>> {
        if node.password {
            return Some(halt_classification("password"));
        }
        let text_scan = self.scan_text(node.text);
        if let Some(signal) = text_scan.auth {
            return Some(halt_classification(signal));
        }
        let desc_scan = self.scan_text(node.desc);
        if let Some(signal) = desc_scan.auth {
            return Some(halt_classification(signal));
        }
        if let Some(signal) = find_resource_keyword(&node, AUTH_RESOURCE_KEYWORDS) {
            return Some(halt_classification(signal));
        }
        let pay_match = match (text_scan.pay, desc_scan.pay) {
            (Some(left), Some(right)) => Some(if left.0 >= right.0 { left } else { right }),
            (Some(entry), None) | (None, Some(entry)) => Some(entry),
            (None, None) => None,
        };
        if node.checked {
            let mentions_safe = node
                .text
                .is_some_and(|text| contains_keyword(text, SAFE_NUMBER_KEYWORDS))
                || node
                    .desc
                    .is_some_and(|desc| contains_keyword(desc, SAFE_NUMBER_KEYWORDS))
                || node.resource_id.is_some_and(|id| {
                    find_ignore_ascii_case(id, "safe").is_some()
                        && (find_ignore_ascii_case(id, "number").is_some()
                            || find_ignore_ascii_case(id, "phone").is_some()
                            || find_ignore_ascii_case(id, "num").is_some())
                });
            if mentions_safe {
                self.safe_number_checked = true;
            }
        }

        if let Some((priority, _)) = pay_match {
            if let Some((amount_text, value)) = find_amount_in_node(&node) {
                if priority > self.pay_priority
                    || (priority == self.pay_priority && self.pay_amount_won.is_none())
                {
                    self.pay_priority = priority;
                    self.pay_amount_won = Some(value);
                    self.pay_amount_text = Some(amount_text);
                }
            }
        } else if self.fallback_amount.is_none() {
            if let Some((amount_text, value)) = find_amount_in_node(&node) {
                let context = node.text.is_some_and(|text| {
                    contains_keyword(text, &["결제", "총액", "합계", "최종", "총 "])
                }) || node.desc.is_some_and(|desc| {
                    contains_keyword(desc, &["결제", "총액", "합계", "최종", "총 "])
                }) || node.text.is_some_and(is_standalone_amount)
                    || node.desc.is_some_and(is_standalone_amount);
                if context {
                    self.fallback_amount = Some((value, amount_text));
                }
            }
        }

        if let Some((priority, label)) =
            card_label_candidate(&node, text_scan.issuer, desc_scan.issuer)
        {
            if priority > self.card_priority
                || (priority == self.card_priority && self.card_label.is_none())
            {
                self.card_priority = priority;
                self.card_label = Some(label);
            }
        }
        if self.card_last4.is_none() && has_card_context(&node) {
            self.card_last4 = find_card_last4_in_node(&node);
        }
        None
    }

    fn finish(self) -> UiClassification<'a> {
        let (screen, matched_signal) = if self.complete.is_some() {
            (ScreenKind::OrderComplete, self.complete)
        } else if self.sold_out.is_some() {
            (ScreenKind::SoldOut, self.sold_out)
        } else if self.strong_payment.is_some() {
            (ScreenKind::PaymentSheet, self.strong_payment)
        } else if self.order_form.is_some() {
            (ScreenKind::OrderForm, self.order_form)
        } else if self.generic_payment.is_some() {
            (ScreenKind::PaymentSheet, self.generic_payment)
        } else if self.cart.is_some() {
            (ScreenKind::Cart, self.cart)
        } else if self.option.is_some() {
            (ScreenKind::OptionSelector, self.option)
        } else if self.product.is_some() {
            (ScreenKind::ProductPage, self.product)
        } else {
            (ScreenKind::Unknown, None)
        };
        let (pay_amount_won, pay_amount_text) = match (self.pay_amount_won, self.pay_amount_text) {
            (Some(value), Some(text)) => (Some(value), Some(text)),
            _ => match self.fallback_amount {
                Some((value, text)) => (Some(value), Some(text)),
                None => (None, None),
            },
        };
        UiClassification {
            screen,
            action: TriageAction::Proceed,
            pay_amount_won,
            pay_amount_text,
            card_label: self.card_label,
            card_last4: self.card_last4,
            safe_number_checked: self.safe_number_checked,
            matched_signal,
        }
    }
}

impl UiScreenClassifier {
    /// Classify with auto-detected input format.
    pub fn classify(input: &str) -> UiClassification<'_> {
        Self::classify_with(input, UiFormat::Auto)
    }

    /// Classify with an explicit input format.
    pub fn classify_with(input: &str, format: UiFormat) -> UiClassification<'_> {
        let mut scanner = Scanner::new();
        let is_xml = match format {
            UiFormat::Xml => true,
            UiFormat::Plain => false,
            UiFormat::Auto => input.contains("<node"),
        };
        if is_xml {
            let mut pos = 0;
            while let Some(relative) = input[pos..].find("<node") {
                let start = pos + relative;
                let after = start + "<node".len();
                let next = input.as_bytes().get(after).copied();
                let valid_boundary =
                    matches!(next, Some(b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>'));
                if !valid_boundary {
                    pos = after;
                    continue;
                }
                let Some(end_relative) = input[after..].find('>') else {
                    break;
                };
                let end = after + end_relative;
                let node = parse_xml_tag(&input[start..=end]);
                if let Some(halt) = scanner.consume(node) {
                    return halt;
                }
                pos = end + 1;
            }
        } else {
            for line in input.split('\n') {
                if let Some(node) = parse_plain_line(line) {
                    if let Some(halt) = scanner.consume(node) {
                        return halt;
                    }
                }
            }
        }
        scanner.finish()
    }
}
