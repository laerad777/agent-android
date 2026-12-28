//! Fail-closed screen safety evaluation.
//!
//! Any screen that may involve payment, money transfer, credentials, OTP/PIN
//! entry, CAPTCHA/robot-check or explicit human verification, or a biometric
//! prompt halts and requires a human decision. The matcher normalizes common
//! Unicode evasion tricks (fullwidth forms, homoglyphs, zero-width characters,
//! leetspeak, and spaced-out letters) before deciding, and never echoes
//! untrusted input strings in diagnostic reasons.

use std::borrow::Cow;
use std::fmt;

use crate::normalize::{compose_hangul, fold_confusables, tokenize_with_leet};

/// Why a screen was halted.
///
/// Contains only static rule/keyword identifiers so untrusted screen text or
/// package strings are never echoed into diagnostic outputs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Package belongs to a restricted financial / card / authentication app.
    RestrictedPackage(&'static str),
    /// Activity name suggests a sensitive flow.
    RestrictedActivity(Keyword),
    /// On-screen text contains a sensitive keyword after normalization.
    SensitiveKeyword(Keyword),
}

/// What a matched keyword protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveKind {
    /// Payment, purchase, order placement, or money movement.
    Payment,
    /// Password, PIN, or security card.
    Credential,
    /// One-time code, second factor, or identity verification.
    Otp,
    /// Fingerprint, face, iris, or passkey prompt.
    Biometric,
    /// CAPTCHA image challenge.
    Captcha,
    /// "I am not a robot" style check.
    RobotCheck,
}

/// A static keyword rule and what it protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Keyword {
    /// Rule identifier; never derived from screen text.
    pub name: &'static str,
    /// Category of the rule.
    pub kind: SensitiveKind,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RestrictedPackage(rule) => write!(f, "restricted package rule: {rule}"),
            Self::RestrictedActivity(keyword) => write!(f, "restricted activity: {}", keyword.name),
            Self::SensitiveKeyword(keyword) => write!(f, "sensitive keyword: {}", keyword.name),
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

use self::SensitiveKind::{Biometric, Captcha, Credential, Otp, Payment, RobotCheck};

/// Korean keywords matched anywhere in the compacted text.
const KOREAN_KEYWORDS: &[(&str, SensitiveKind)] = &[
    ("일회용비밀번호", Otp),
    ("일회용코드", Otp),
    ("결제", Payment),
    ("송금", Payment),
    ("이체", Payment),
    ("충전하기", Payment),
    ("카드등록", Payment),
    ("구독하기", Payment),
    ("비밀번호", Credential),
    ("보안카드", Credential),
    ("간편비밀번호", Credential),
    ("패스워드", Credential),
    ("패스코드", Credential),
    ("핀번호", Credential),
    ("비번", Credential),
    ("생체인증", Biometric),
    ("지문", Biometric),
    ("홍채", Biometric),
    ("얼굴인식", Biometric),
    ("안면인식", Biometric),
    ("인증번호", Otp),
    ("보안코드", Otp),
    ("인증", Otp),
    ("캡차", Captcha),
    ("캡챠", Captcha),
    ("보안문자", Captcha),
    ("로봇이아닙니다", RobotCheck),
    ("로봇이아닌", RobotCheck),
    ("로봇이아님", RobotCheck),
    ("로봇확인", RobotCheck),
    ("사람인지확인", RobotCheck),
];

/// A Korean word that is sensitive by default but also appears in harmless
/// navigation or status labels. Every occurrence halts unless it is part of one
/// of the `benign` compounds, or the whole label is one of `benign_labels`.
struct AmbiguousStem {
    stem: &'static str,
    kind: SensitiveKind,
    benign: &'static [&'static str],
    benign_labels: &'static [&'static str],
}

const AMBIGUOUS_KOREAN_STEMS: &[AmbiguousStem] = &[
    AmbiguousStem {
        stem: "구매",
        kind: Payment,
        benign: &[
            "구매내역",
            "구매후기",
            "구매리뷰",
            "구매평",
            "구매목록",
            "구매이력",
            "구매기록",
            "구매일자",
            "구매건수",
            "구매가이드",
            "구매중",
            "구매했",
            "구매한상품",
            "구매하신상품",
            "구매자리뷰",
            "구매자평",
        ],
        benign_labels: &["내구매", "최근구매", "지난구매"],
    },
    AmbiguousStem {
        stem: "주문",
        kind: Payment,
        benign: &[
            "주문내역",
            "주문목록",
            "주문이력",
            "주문기록",
            "주문번호",
            "주문일자",
            "주문일시",
            "주문건수",
            "주문현황",
            "주문상태",
            "주문상세",
            "주문조회",
            "주문배송조회",
            "주문배송현황",
            "주문배송내역",
            "주문배송상태",
            "주문했",
            "주문한상품",
            "주문하신상품",
        ],
        benign_labels: &["내주문", "나의주문", "최근주문", "지난주문", "이전주문", "주문배송"],
    },
    AmbiguousStem {
        stem: "입금",
        kind: Payment,
        benign: &["수입금"],
        benign_labels: &[],
    },
    AmbiguousStem {
        stem: "출금",
        kind: Payment,
        benign: &["매출금", "지출금"],
        benign_labels: &[],
    },
    AmbiguousStem {
        stem: "포인트충전",
        kind: Payment,
        benign: &["포인트충전내역", "포인트충전이력", "포인트충전안내", "포인트충전방법"],
        benign_labels: &[],
    },
    // Moves the value of the voucher into the account and cannot be undone.
    AmbiguousStem {
        stem: "상품권등록",
        kind: Payment,
        benign: &["상품권등록내역", "상품권등록이력", "상품권등록안내", "상품권등록방법"],
        benign_labels: &[],
    },
    AmbiguousStem {
        stem: "암호",
        kind: Credential,
        benign: &[
            "암호화폐",
            "암호화된",
            "암호화됨",
            "암호화설정",
            "암호화통신",
            "암호화연결",
        ],
        // Only the whole label: "암호화 사용 안 함" gives protection up.
        benign_labels: &["암호화", "종단간암호화", "암호화사용"],
    },
    AmbiguousStem {
        stem: "얼굴",
        kind: Biometric,
        benign: &["얼굴필터", "얼굴보정", "얼굴사진", "얼굴스티커"],
        benign_labels: &[],
    },
    AmbiguousStem {
        stem: "생체",
        kind: Biometric,
        benign: &["생체리듬", "생체시계", "생체신호"],
        benign_labels: &[],
    },
];

/// Longer ASCII keywords may be matched as substrings of a token so that
/// forms such as `PaymentActivity` or `password_reset` are caught.
const ASCII_SUBSTRING_KEYWORDS: &[(&str, SensitiveKind)] = &[
    ("password", Credential),
    ("passcode", Credential),
    ("passwd", Credential),
    ("payment", Payment),
    ("transfer", Payment),
    ("verification", Otp),
    ("biometric", Biometric),
    ("fingerprint", Biometric),
    ("captcha", Captcha),
];

/// Like [`ASCII_SUBSTRING_KEYWORDS`], but only inside a single token: joined
/// across words these would hit phrases such as "check out our news".
const ASCII_IN_TOKEN_KEYWORDS: &[(&str, SensitiveKind)] = &[
    ("checkout", Payment),
    ("buynow", Payment),
    ("placeorder", Payment),
    ("sendmoney", Payment),
    ("passphrase", Credential),
    ("authenticator", Otp),
    ("twofactor", Otp),
    ("multifactor", Otp),
    ("passkey", Biometric),
];

/// Phrases matched against runs of whole tokens, so "face id", "face-id", and
/// "f a c e i d" hit `faceid` while "surface id" does not.
const ASCII_PHRASES: &[(&str, SensitiveKind)] = &[
    ("onetimepassword", Otp),
    ("onetimecode", Otp),
    ("smscode", Otp),
    ("smsauth", Otp),
    ("smsauthentication", Otp),
    ("phoneauth", Otp),
    ("phoneauthentication", Otp),
    ("verifyphonenumber", Otp),
    ("verifyyourphone", Otp),
    ("verifycode", Otp),
    ("verifyidentity", Otp),
    ("verifyyouridentity", Otp),
    ("verifymyidentity", Otp),
    ("confirmyouridentity", Otp),
    ("authcode", Otp),
    ("authenticationcode", Otp),
    ("sendcode", Otp),
    ("resendcode", Otp),
    ("requestcode", Otp),
    ("2fa", Otp),
    ("twofactor", Otp),
    ("multifactor", Otp),
    ("buy", Payment),
    ("buynow", Payment),
    ("paynow", Payment),
    ("purchase", Payment),
    ("checkout", Payment),
    ("ordernow", Payment),
    ("placeorder", Payment),
    ("placeanorder", Payment),
    ("placemyorder", Payment),
    ("placeyourorder", Payment),
    ("confirmorder", Payment),
    ("confirmyourorder", Payment),
    ("submitorder", Payment),
    ("submityourorder", Payment),
    ("completeorder", Payment),
    ("completeyourorder", Payment),
    ("sendmoney", Payment),
    ("withdraw", Payment),
    ("withdrawal", Payment),
    ("deposit", Payment),
    ("topup", Payment),
    ("billing", Payment),
    // Not "add a card", which adds a note to a board.
    ("addcard", Payment),
    ("addnewcard", Payment),
    ("addcreditcard", Payment),
    ("adddebitcard", Payment),
    ("subscribe", Payment),
    ("donate", Payment),
    ("enterpin", Credential),
    ("yourpin", Credential),
    ("faceid", Biometric),
    ("faceunlock", Biometric),
    ("facerecognition", Biometric),
    ("facialrecognition", Biometric),
    ("touchid", Biometric),
    ("iris", Biometric),
    ("passkey", Biometric),
    ("passkeys", Biometric),
];

/// Multi-word human-verification and robot-check cues matched in compacted
/// normalized form so benign single words like "robot" or "human" do not halt.
const HUMAN_VERIFICATION_PHRASES: &[(&str, SensitiveKind)] = &[
    ("notarobot", RobotCheck),
    ("verifyyouarehuman", RobotCheck),
    ("verifythatyouarehuman", RobotCheck),
    ("confirmyouarehuman", RobotCheck),
    ("confirmyourehuman", RobotCheck),
    ("proveyouarehuman", RobotCheck),
    ("proveyourehuman", RobotCheck),
    ("humanverification", RobotCheck),
    ("areyouarobot", RobotCheck),
    ("robotcheck", RobotCheck),
    ("robotverification", RobotCheck),
    ("securitycodeimage", Captcha),
];

/// Short ASCII keywords are matched as whole tokens (or as consecutive
/// one-letter tokens) to avoid false positives such as `shipping`.
const ASCII_TOKEN_KEYWORDS: &[(&str, SensitiveKind)] =
    &[("pin", Credential), ("otp", Otp), ("pay", Payment)];

const ACTIVITY_EXTRA_KEYWORDS: &[(&str, SensitiveKind)] = &[
    ("checkout", Payment),
    ("purchase", Payment),
    ("signin", Otp),
    ("login", Otp),
    ("auth", Otp),
    ("verify", Otp),
];

const RESTRICTED_PACKAGE_PREFIXES: &[&str] = &[
    "com.kakaobank",
    "com.shinhan",
    "com.kbcard",
    "com.samsung.android.spay",
    "com.samsung.android.samsungpass",
    "com.kakaopay",
    "com.toss",
    "viva.republica.toss",
    // Post office banking, pay and insurance. The postal service apps are
    // published separately under `kr.go.epost`.
    "com.epost.psf",
    "com.epost.insu",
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
    "paisa",
    "stripe",
    "chime",
];

const PACKAGE_SEGMENT_SUBSTRINGS: &[&str] = &[
    "bank",
    "card",
    "pay",
    "wallet",
    "finance",
    "securities",
    "insurance",
    "fintech",
    "authenticator",
];

/// Everyday words that contain `card`, `pass`, `pay` or `bank`. They are taken
/// out before the substring rules, so `flashcardpay` still counts as `pay`.
const HARMLESS_PACKAGE_WORDS: &[&str] = &[
    "flashcard",
    "postcard",
    "scorecard",
    "greetingcard",
    "businesscard",
    "wildcard",
    "cardboard",
    "cardio",
    "cardinal",
    "discard",
    "passenger",
    "passport",
    "passage",
    "passion",
    "passive",
    "bypass",
    "compass",
    "payload",
    "powerbank",
    "foodbank",
    "bloodbank",
];

const PACKAGE_SEGMENT_PREFIXES: &[&str] = &[
    "kbstar",
    "woori",
    "scfirst",
    "revolut",
    "monzo",
    "phonepe",
    "paytm",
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

    if let Some(rule) = matched_restricted_package_rule(&pkg) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedPackage(rule));
    }

    if let Some(keyword) = find_activity_keyword(&activity_norm) {
        return ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedActivity(keyword));
    }

    for text in texts {
        if let Some(keyword) = find_text_keyword(text) {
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
                NHN_SEARCH_PACKAGE,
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
        let mut rest = Cow::Borrowed(segment);
        for word in HARMLESS_PACKAGE_WORDS {
            if rest.contains(word) {
                rest = Cow::Owned(rest.replace(word, "_"));
            }
        }
        if rest.contains("pass") {
            return Some("pass");
        }
        if let Some(matched) = PACKAGE_SEGMENT_SUBSTRINGS
            .iter()
            .find(|&&sub| rest.contains(sub))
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

fn first_match(
    rules: &'static [(&'static str, SensitiveKind)],
    mut hit: impl FnMut(&str) -> bool,
) -> Option<Keyword> {
    rules
        .iter()
        .find(|(name, _)| hit(name))
        .map(|&(name, kind)| Keyword { name, kind })
}

fn find_activity_keyword(activity_norm: &str) -> Option<Keyword> {
    find_keyword(activity_norm).or_else(|| {
        let compact = tokenize_with_leet(activity_norm).concat();
        first_match(ACTIVITY_EXTRA_KEYWORDS, |k| compact.contains(k))
    })
}

/// Find the payment, credential or verification keyword in a single piece of
/// screen text, if any. This is the text check of [`evaluate_screen_safety`].
pub fn match_sensitive_text(text: &str) -> Option<Keyword> {
    find_text_keyword(text)
}

/// One node of a screen, for [`find_split_labels`].
#[derive(Debug, Clone, Copy)]
pub struct TextPiece<'a> {
    pub depth: usize,
    pub clickable: bool,
    pub text: &'a str,
    /// `(x, y, width, height)`, all zero when unknown.
    pub bounds: (i32, i32, i32, i32),
}

/// A keyword that several nodes spell only together, like a button drawn as "결" and "제".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitLabel {
    pub keyword: Keyword,
    /// The button all the pieces belong to.
    pub button: Option<usize>,
    pub pieces: Vec<usize>,
}

/// Longer texts are sentences, not pieces of a label.
const MAX_PIECE_CHARS: usize = 24;

/// Without positions, a parent of more texts than this is a list of the whole screen.
const MAX_UNPLACED_PIECES: usize = 8;

/// Find keywords that neighbouring nodes spell only together. `nodes` is the screen in document
/// order. Pieces are joined inside one button, or among the children of one parent that stand next
/// to each other on one line; anything wider would turn unrelated words into keywords.
pub fn find_split_labels(nodes: &[TextPiece<'_>]) -> Vec<SplitLabel> {
    // `(button, parent, pieces)`. Without a button the parent holds the pieces together.
    let mut groups: Vec<(Option<usize>, usize, Vec<usize>)> = Vec::new();
    let mut group_of: std::collections::HashMap<(Option<usize>, usize), usize> =
        std::collections::HashMap::new();
    let mut ancestors: Vec<(usize, usize, Option<usize>)> = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        while ancestors.last().is_some_and(|&(depth, ..)| depth >= node.depth) {
            ancestors.pop();
        }
        let (parent, outer) = ancestors.last().map_or((usize::MAX, None), |&(_, i, b)| (i, b));
        let button = if node.clickable { Some(index) } else { outer };
        ancestors.push((node.depth, index, button));
        if node.text.trim().is_empty() || node.text.chars().count() > MAX_PIECE_CHARS {
            continue;
        }
        let key = (button, if button.is_some() { 0 } else { parent });
        let group = *group_of.entry(key).or_insert_with(|| {
            groups.push((key.0, key.1, Vec::new()));
            groups.len() - 1
        });
        groups[group].2.push(index);
    }

    let mut found = Vec::new();
    for (button, _, pieces) in groups {
        let placed = nodes[pieces[0]].bounds != (0, 0, 0, 0);
        if button.is_none() && !placed && pieces.len() > MAX_UNPLACED_PIECES {
            continue;
        }
        let runs = pieces.chunk_by(|&a, &b| {
            button.is_some() || side_by_side(nodes[a].bounds, nodes[b].bounds)
        });
        for run in runs.filter(|run| run.len() > 1) {
            let texts: Vec<&str> = run.iter().map(|&i| nodes[i].text).collect();
            if let Some(keyword) = match_split_text(&texts) {
                found.push(SplitLabel { keyword, button, pieces: run.to_vec() });
            }
        }
    }
    found
}

/// Whether two texts read as one line without a gap wider than a letter.
fn side_by_side(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    let empty = (0, 0, 0, 0);
    if a == empty || b == empty {
        return a == b;
    }
    let height = a.3.min(b.3);
    let overlap = (a.1.saturating_add(a.3)).min(b.1.saturating_add(b.3)) - a.1.max(b.1);
    let (left, right) = if a.0 <= b.0 { (a, b) } else { (b, a) };
    let gap = right.0.saturating_sub(left.0.saturating_add(left.2));
    height > 0 && overlap.saturating_mul(2) >= height && gap <= height / 2
}

/// The keyword that `pieces` spell across their borders. A keyword inside one piece is the business
/// of [`match_sensitive_text`].
fn match_split_text(pieces: &[&str]) -> Option<Keyword> {
    let folded: Vec<String> = pieces.iter().map(|p| fold_confusables(p)).collect();
    let by_piece: Vec<Vec<String>> = folded.iter().map(|p| tokenize_with_leet(p)).collect();
    let mut borders = Vec::with_capacity(pieces.len());
    let mut at = 0;
    for tokens in &by_piece {
        borders.push(at);
        at += tokens.iter().map(String::len).sum::<usize>();
    }
    let tokens = by_piece.concat();
    let joined = CompactText::new(&tokens);
    // The word must end with a piece or a word. "이" beside "체중" is not 이체.
    let spelled = |keyword: &str| {
        joined.text.match_indices(keyword).any(|(start, _)| {
            let end = start + keyword.len();
            let Some(words) = &joined.word_starts else {
                return true;
            };
            borders.iter().any(|&border| border > start && border < end)
                && (end == joined.text.len()
                    || words.binary_search(&end).is_ok()
                    || joined.text[end..].starts_with('하'))
        })
    };
    first_match(KOREAN_KEYWORDS, |k| spelled(k))
        .or_else(|| {
            let stem = AMBIGUOUS_KOREAN_STEMS.iter().any(|rule| spelled(rule.stem));
            stem.then(|| find_ambiguous_korean(&folded.join(" "), &joined)).flatten()
        })
        .or_else(|| {
            let whole = folded.iter().any(|piece| find_keyword(piece).is_some());
            (!whole).then(|| find_ascii_keyword(&tokens, &joined.text)).flatten()
        })
}

/// Scan the text as shown, then the readings an attacker or an identifier could
/// hide a keyword behind: in-word symbols (`p@y`) and camelCase (`btnFaceId`).
fn find_text_keyword(text: &str) -> Option<Keyword> {
    let norm = fold_confusables(text);
    find_keyword(&norm)
        .or_else(|| find_keyword(&fold_symbol_leet(&norm)?))
        .or_else(|| {
            let has_camel = text
                .chars()
                .zip(text.chars().skip(1))
                .any(|(a, b)| is_camel_boundary(a, b));
            if !has_camel {
                return None;
            }
            find_keyword(&fold_confusables(&expand_camel_case(text)))
        })
}

fn find_keyword(norm: &str) -> Option<Keyword> {
    let tokens = tokenize_with_leet(norm);
    // Composed again so that jamo spaced apart still meet here.
    let joined = CompactText::new(&tokens);
    first_match(KOREAN_KEYWORDS, |k| joined.spells(k))
        .or_else(|| find_ambiguous_korean(norm, &joined))
        .or_else(|| find_ascii_keyword(&tokens, &joined.text))
}

fn find_ascii_keyword(tokens: &[String], compact: &str) -> Option<Keyword> {
    let letter_runs = single_letter_runs(tokens);

    first_match(ASCII_PHRASES, |k| has_sensitive_phrase(tokens, k))
        .or_else(|| {
            first_match(ASCII_IN_TOKEN_KEYWORDS, |k| {
                tokens.iter().chain(&letter_runs).any(|t| t.contains(k))
            })
        })
        // The compacted form also catches spaced letters with mixed separators.
        .or_else(|| first_match(ASCII_SUBSTRING_KEYWORDS, |k| compact.contains(k)))
        .or_else(|| {
            // Includes one-character token runs such as "P I N" or "O.T.P".
            first_match(ASCII_TOKEN_KEYWORDS, |k| {
                compact == k
                    || letter_runs.iter().any(|run| run == k)
                    || tokens.iter().any(|t| token_is_keyword(t, k))
            })
        })
        .or_else(|| first_match(HUMAN_VERIFICATION_PHRASES, |k| compact.contains(k)))
        // "order" is too common inside sentences, but alone it is a button.
        .or_else(|| {
            (compact == "order").then_some(Keyword {
                name: "order",
                kind: Payment,
            })
        })
}

/// Screen text with everything between words removed, remembering where the
/// words began.
struct CompactText {
    text: String,
    /// Sorted byte offsets of word starts. `None` when joining the words built
    /// new syllables, which only happens for letters spaced apart on purpose.
    word_starts: Option<Vec<usize>>,
}

impl CompactText {
    fn new(tokens: &[String]) -> Self {
        let joined = tokens.concat();
        let joined_len = joined.len();
        let text = compose_hangul(joined);
        let word_starts = (text.len() == joined_len).then(|| {
            tokens
                .iter()
                .scan(0, |next, token| {
                    let start = *next;
                    *next += token.len();
                    Some(start)
                })
                .collect()
        });
        Self { text, word_starts }
    }

    /// For each occurrence of `keyword`, whether it was meant as that word
    /// rather than spelled by two neighbours, like 송금 in "배송 금액".
    fn occurrences<'a>(&'a self, keyword: &'a str) -> impl Iterator<Item = bool> + 'a {
        self.text.match_indices(keyword).map(move |(start, _)| {
            let end = start + keyword.len();
            let Some(starts) = &self.word_starts else {
                return true;
            };
            let first_inside = starts.partition_point(|&at| at <= start);
            let is_word_start = |at: usize| starts.binary_search(&at).is_ok();
            starts.get(first_inside).is_none_or(|&at| at >= end)
                || is_word_start(start)
                || is_word_start(end)
                || end == self.text.len()
                || keyword.chars().nth(3).is_some()
                || self.text[end..].starts_with('하')
        })
    }

    fn spells(&self, keyword: &str) -> bool {
        self.occurrences(keyword).any(|meant| meant)
    }
}

fn find_ambiguous_korean(norm: &str, compact: &CompactText) -> Option<Keyword> {
    let mut squeezed: Option<String> = None;
    for rule in AMBIGUOUS_KOREAN_STEMS {
        let meant: Vec<bool> = compact.occurrences(rule.stem).collect();
        if !meant.contains(&true) {
            continue;
        }
        // Only spacing and list separators may sit inside a benign compound, so
        // a stem split by other punctuation is found in `compact` alone.
        let squeezed = squeezed.get_or_insert_with(|| {
            compose_hangul(
                norm.chars()
                    .filter(|c| !c.is_whitespace() && !matches!(c, '/' | '·' | '・' | '&'))
                    .collect(),
            )
        });
        if rule.benign_labels.contains(&squeezed.as_str()) {
            continue;
        }
        let benign: Vec<bool> = squeezed
            .match_indices(rule.stem)
            .map(|(at, _)| {
                rule.benign.iter().any(|compound| {
                    compound
                        .find(rule.stem)
                        .and_then(|offset| at.checked_sub(offset))
                        .and_then(|start| squeezed.get(start..))
                        .is_some_and(|tail| tail.starts_with(compound))
                })
            })
            .collect();
        let excused = benign.len() == meant.len()
            && meant
                .iter()
                .zip(&benign)
                .all(|(&meant, &benign)| benign || !meant);
        if !excused {
            return Some(Keyword {
                name: rule.stem,
                kind: rule.kind,
            });
        }
    }
    None
}

/// Whether consecutive whole tokens spell `phrase` in a sensitive use.
fn has_sensitive_phrase(tokens: &[String], phrase: &str) -> bool {
    (0..tokens.len()).any(|start| {
        let mut rest = phrase;
        for (index, token) in tokens.iter().enumerate().skip(start) {
            let Some(tail) = rest.strip_prefix(token.as_str()) else {
                return false;
            };
            rest = tail;
            if rest.is_empty() {
                let next = tokens.get(index + 1).map(String::as_str);
                return !is_benign_phrase_use(phrase, index > start, next);
            }
        }
        false
    })
}

/// Harmless readings of otherwise sensitive phrases: "Purchase history", and
/// the verb in "Check out our ...".
fn is_benign_phrase_use(phrase: &str, multi_word: bool, next: Option<&str>) -> bool {
    match (phrase, next) {
        ("purchase", Some(next)) => {
            matches!(next, "history" | "date" | "dates" | "record" | "records")
        }
        ("checkout", Some(next)) if multi_word => {
            matches!(next, "our" | "these" | "how" | "what" | "whats" | "new")
        }
        _ => false,
    }
}

/// Read `@`, `$`, and `!` inside a word as the letters they imitate. Returns
/// `None` when the text has no such symbol.
fn fold_symbol_leet(norm: &str) -> Option<String> {
    let chars: Vec<char> = norm.chars().collect();
    let in_word = |i: Option<usize>| {
        i.and_then(|i| chars.get(i))
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '@' | '$' | '!'))
    };
    let mut changed = false;
    let folded = chars
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let letter = match c {
                '@' => 'a',
                '$' => 's',
                '!' => 'i',
                _ => return c,
            };
            if in_word(i.checked_sub(1)) && in_word(Some(i + 1)) {
                changed = true;
                letter
            } else {
                c
            }
        })
        .collect();
    changed.then_some(folded)
}

fn token_is_keyword(token: &str, keyword: &str) -> bool {
    match keyword {
        "pin" | "otp" => token == keyword,
        "pay" => {
            token == keyword
                || token.ends_with("pay")
                || (token.starts_with("pay") && !is_ordinary_pay_word(token))
        }
        _ => token.contains(keyword),
    }
}

/// Words of another meaning that begin with `pay`. Every other word that begins with it still
/// counts, so that `paybutton` and `paynow` do.
fn is_ordinary_pay_word(token: &str) -> bool {
    matches!(
        token,
        "payload"
            | "pays"
            | "paysage"
            | "paysages"
            | "payne"
            | "payton"
            | "payas"
            | "payung"
            | "payasam"
            | "payudara"
            | "paylas"
    ) || token.starts_with("paylaş")
        || token.starts_with("paylasim")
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
            if is_camel_boundary(p, ch) {
                out.push(' ');
            }
        }
        out.push(ch);
        prev = Some(ch);
    }
    out
}

fn is_camel_boundary(prev: char, next: char) -> bool {
    (prev.is_lowercase() || prev.is_ascii_digit()) && next.is_uppercase()
}
