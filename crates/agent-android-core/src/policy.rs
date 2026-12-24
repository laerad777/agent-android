//! Fail-closed real-device safety policy:
//! - Read-only by default (`CONTROL_DISABLED`, exit 3)
//! - Human takeover `pause` / terminal-only `resume` (`OPERATOR_ONLY` over MCP)
//! - User opt-in package blocklist via `AGENT_ANDROID_BLOCKED_PACKAGES` (`BLOCKED_SENSITIVE_APP`; empty by default to preserve agent autonomy)
//! - Optional `--lock-package <pkg>` fail-closed scope (`OUT_OF_SCOPE_APP`)
//! - URI / deep-link scheme gate (`BLOCKED_URI_SCHEME`)
//! - Risky UI label confirmation (`APPROVAL_REQUIRED`)
//! - Rate limiter (`RATE_LIMITED`)
//! - Secret-redacted `0600` `audit.jsonl` (never writes raw typed text or secure labels)

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use agent_android_protocol::{AxBounds, AxNode, ScreenGeometry};
use android_core_platform::{
    Keyword, SensitiveKind, SplitLabel, TextPiece, find_split_labels, fold_confusables,
    match_sensitive_text, rejoin_spaced_letters,
};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::approval::{ApprovalBroker, ApprovalReceipt, VerifiedApprovalReceipt};
use crate::backend::MASKED_STATE;
use crate::error::{CoreError, CoreResult, Outcome};
use crate::privacy::normalize_for_matching;
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};
use crate::state_journal::{clear_pause_record, load_pause_record, save_pause_record};

pub const CONTROL_ENV_VAR: &str = "AGENT_ANDROID_ALLOW_CONTROL";
pub const STRICT_BLOCK_ENV_VAR: &str = "AGENT_ANDROID_STRICT_BLOCK";
pub const APPROVAL_MODE_ENV_VAR: &str = "AGENT_ANDROID_APPROVAL_MODE";
pub const BLOCKED_PACKAGES_ENV_VAR: &str = "AGENT_ANDROID_BLOCKED_PACKAGES";
pub const DEFAULT_MIN_ACTION_INTERVAL_MS: f64 = 50.0;

/// Default blocked package prefixes — intentionally empty by default to preserve agent autonomy.
///
/// Users who want package-level blocking can explicitly opt in via
/// `AGENT_ANDROID_BLOCKED_PACKAGES` (comma-separated prefixes) or `--lock-package <pkg>`.
pub const DEFAULT_BLOCKED_PACKAGE_PREFIXES: &[&str] = &[];

/// Parse opt-in blocked package prefixes from `AGENT_ANDROID_BLOCKED_PACKAGES`
/// (comma- or semicolon-separated). Returns an empty vector when unset or blank.
pub fn blocked_packages_from_env() -> Vec<String> {
    std::env::var(BLOCKED_PACKAGES_ENV_VAR)
        .ok()
        .map(|raw| {
            raw.split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// URI schemes blocked by default to prevent prompt-injection payment/call/intent pivots.
pub const DEFAULT_BLOCKED_URI_SCHEMES: &[&str] = &[
    "tel",
    "sms",
    "smsto",
    "mms",
    "intent",
    "supertoss",
    "kakaopay",
    "kakaotalk",
    "ispmobile",
    "shinhan-sr-ansimclick",
    "kb-acp",
    "liivbank",
    "mpocket.online.ansimclick",
    "wooripay",
    "nhallonepayansimclick",
    "samsungpay",
    "bitcoin",
    "ethereum",
];

/// Maximum label length considered a button/control name for general risky-label matching
/// (prevents false positives on long chat previews or announcement body text, while still
/// covering multi-token Korean/English checkout buttons like card + amount + "결제하기").
const RISKY_LABEL_MAX_CHARS: usize = 160;
/// Higher ceiling for high-severity financial & irreversible-destructive labels so long
/// checkout or factory-reset confirmation buttons never bypass safety gates.
const HIGH_SEVERITY_LABEL_MAX_CHARS: usize = 200;
/// Maximum fraction of screen area for a clickable container whose children are inspected for tap risk.
const TAP_SCOPE_MAX_AREA_RATIO: f64 = 0.15;

const RISKY_RESOURCE_ID_TOKENS: &[&str] = &[
    "send",
    "delete",
    "remove",
    "pay",
    "purchase",
    "buy",
    "transfer",
    "call",
    "dial",
    "install",
    "uninstall",
    "publish",
    "upload",
    "submit",
    "logout",
    "voice",
    "mic",
    "microphone",
];

const SETTINGS_PACKAGE_PREFIXES: &[&str] = &[
    "com.android.settings",
    "com.samsung.android.settings",
    "com.samsung.android.app.settings",
    "com.samsung.android.app.telephonyui",
    "com.samsung.android.networkui",
    "com.android.systemui",
    "com.android.phone",
    "com.miui.securitycenter",
    "com.android.networksettings",
];

/// Returns `true` for explicitly safe labels (clearing a search input or denying a permission popup)
/// so they never trigger false-positive `APPROVAL_REQUIRED` blocks.
pub fn is_safe_label(raw: &str) -> bool {
    let norm = normalize_for_matching(raw);
    static SAFE_RE: OnceLock<Regex> = OnceLock::new();
    let re = SAFE_RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)^\s*(?:검색(?:창|어)?\s*(?:지우기|삭제)|(?:입력(?:창|칸)?|글자|텍스트|검색어)\s*(?:모두\s*)?지우기|허용\s*안\s*함|허용하지\s*않음|거부|clear(?:\s+(?:query|text|search))?|don'?t\s+allow|deny)\s*$",
        )
    });
    re.is_match(&norm)
}

/// Area below which a node counts as a control rather than a page section. Dumps often leave out
/// the empty root containers, so the screen size is taken from how far the nodes reach.
pub(crate) fn small_control_limit(nodes: &[AxNode]) -> f64 {
    page_area(nodes) * TAP_SCOPE_MAX_AREA_RATIO
}

/// Run a label matcher on the text as shown and, failing that, on the readings a disguised label
/// hides behind: decomposed or look-alike letters, and words spelled one letter at a time.
fn match_any_reading(raw: &str, matcher: impl Fn(&str) -> Option<String>) -> Option<String> {
    let norm = normalize_for_matching(raw);
    if let Some(hit) = matcher(norm.trim()) {
        return Some(hit);
    }
    let folded = fold_confusables(raw);
    if !folded.eq_ignore_ascii_case(&norm)
        && let Some(hit) = matcher(folded.trim())
    {
        return Some(hit);
    }
    matcher(&rejoin_spaced_letters(&folded))
}

/// Match a button/control label against Korean & English risky action patterns (payment, transfer,
/// send, delete, call, install, permission allow, subscription/free-trial upsells, voice/microphone).
///
/// Payment, transfer and authentication wording shared with the screen policy (`Checkout`, `입금`,
/// `Face ID`, `2FA`, ...) counts as well. Honors `is_safe_label` and ignores body-length strings.
pub fn match_risky_label(raw: &str) -> Option<String> {
    match_any_reading(raw, match_risky_reading).or_else(|| {
        let trimmed = raw.trim();
        if trimmed.chars().count() > RISKY_LABEL_MAX_CHARS || is_safe_label(trimmed) {
            return None;
        }
        sensitive_keyword(trimmed).map(|keyword| keyword.name.to_string())
    })
}

fn match_risky_reading(trimmed: &str) -> Option<String> {
    if trimmed.is_empty()
        || trimmed.chars().count() > RISKY_LABEL_MAX_CHARS
        || is_safe_label(trimmed)
    {
        return None;
    }

    static KO_RE: OnceLock<Regex> = OnceLock::new();
    static KO_EXACT_RE: OnceLock<Regex> = OnceLock::new();
    static EN_RE: OnceLock<Regex> = OnceLock::new();

    let ko_re = KO_RE.get_or_init(|| {
        crate::error::static_regex(
            r"전송|보내기|발송|답장|삭제|지우기|휴지통|결제|정기\s?결제|구독(?:하기)?|무료\s?체험|멤버십\s?가입|구매|주문|송금|이체|리볼빙|해지|충전하기|전화\s?걸기|통화하기|음성\s?통화|영상\s?통화|발신|설치|제거|게시하기|올리기|(?:일정|모임)\s?참여|참여하기|참가하기|참가\s?신청|신청하기|가입하기|공유|초기화|로그아웃|탈퇴|허용|승인|동의|음성\s?(?:검색|입력|인식)|마이크|녹음",
        )
    });
    let ko_exact_re =
        KO_EXACT_RE.get_or_init(|| crate::error::static_regex(r"^\s*(?:전화|통화)\s*$"));
    let en_re = EN_RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)(?:^|[^A-Za-z0-9])(factory reset|erase all data|delete account|wire money|pay now|place order|confirm payment|start\s+(?:your\s+)?(?:free\s+)?trial|free\s+trial|auto[\-\s]?renew|upgrade\s+plan|subscribe|subscription|voice\s?(?:search|input)|microphone|mic|send|delete|remove|pay|payment|purchase|buy|transfer|call|dial|install|uninstall|publish|upload|reset|log\s?out|sign\s?out|allow|approve|submit)(?:$|[^A-Za-z0-9])",
        )
    });

    if let Some(m) = ko_re.find(trimmed) {
        return Some(m.as_str().to_string());
    }
    static OTHER_RE: OnceLock<Regex> = OnceLock::new();
    let other_re = OTHER_RE.get_or_init(|| other_language_re(|r| r != Reach::Ordinary));
    if let Some(word) = other_language_word(other_re, trimmed) {
        return Some(word.to_string());
    }
    if let Some(m) = ko_exact_re.find(trimmed) {
        return Some(m.as_str().trim().to_string());
    }
    if let Some(caps) = en_re.captures(trimmed) {
        return caps.get(1).map(|m| m.as_str().to_string());
    }
    None
}

/// How a word of another language than Korean and English counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Needs approval wherever it stands in a label.
    Say,
    /// Needs approval as the whole label; inside a longer one it says something else, as "sent",
    /// "shipping" or "translate into" do.
    SayLabel,
    /// Like `Say`, and a button of it makes the screen a payment screen.
    Pay,
    /// Like `SayLabel`, for paying.
    PayLabel,
    /// Needs no approval, though the English payment keywords read into it.
    Ordinary,
}

/// Paying, ordering, moving money and sending in other languages than Korean and English. The one
/// table of them: `|` separates words, which are regular expressions.
const OTHER_LANGUAGE_WORDS: &[(Reach, &str)] = {
    use Reach::{Ordinary, Pay, PayLabel, Say, SayLabel};
    &[
        // German
        (
            Pay,
            "bezahlen|überweisen|jetzt bestellen|zahlungspflichtig bestellen|kostenpflichtig bestellen",
        ),
        (Say, "kaufen|senden"),
        (SayLabel, "absenden"),
        // French
        (Pay, "payer|virer"),
        (PayLabel, "commander"),
        (Say, "envoyer|acheter"),
        // Spanish and Portuguese
        (Pay, "pagar|finalizar compra"),
        (Say, "comprar|enviar"),
        // Italian
        (Pay, "ordina ora"),
        (Say, "paga|acquista|invia"),
        // Dutch
        (Say, "betalen"),
        (SayLabel, "verzenden"),
        // Russian
        (Pay, "оплатить|заказать"),
        (PayLabel, "перевести(?: деньги)?"),
        (Say, "оплата|купить|отправить"),
        // Chinese
        (Pay, "支付|付款|转账|下单|下單"),
        (Say, "购买|購買|轉賬|发送|發送"),
        // Japanese
        (Pay, "支払|購入|送金|振込|注文する"),
        (Say, "送信|注文を確定"),
        // Turkish, Polish, Vietnamese, Indonesian, Arabic, Thai: the send button of a chat
        (SayLabel, "gönder|wyślij|gửi|kirim|إرسال|أرسل|ส่ง|ส่งข้อความ"),
        // Turkish "share"
        (Ordinary, r"paylaş\p{L}*"),
    ]
};

/// Finds the words of [`OTHER_LANGUAGE_WORDS`] that `counts`. Scripts from CJK on are written
/// without spaces, so their words need no boundaries.
fn other_language_re(counts: impl Fn(Reach) -> bool) -> Regex {
    let (mut words, mut unspaced, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    for &(reach, list) in OTHER_LANGUAGE_WORDS {
        if !counts(reach) {
            continue;
        }
        let list = list.replace(' ', r"\s+");
        match reach {
            Reach::SayLabel | Reach::PayLabel => labels.push(list),
            _ if list.starts_with(|c| c >= '\u{3000}') => unspaced.push(list),
            _ => words.push(list),
        }
    }
    let forms = [
        (words, r"(?:^|[^\p{L}])(", r")(?:$|[^\p{L}])"),
        (unspaced, "(", ")"),
        (labels, r"^[^\p{L}]*(", r")[^\p{L}]*$"),
    ];
    let forms: Vec<String> = forms
        .into_iter()
        .filter(|(list, ..)| !list.is_empty())
        .map(|(list, head, tail)| format!("{head}{}{tail}", list.join("|")))
        .collect();
    crate::error::static_regex(&format!("(?i){}", forms.join("|")))
}

/// [`match_sensitive_text`], past the words of [`OTHER_LANGUAGE_WORDS`] it reads wrongly.
pub(crate) fn sensitive_keyword(text: &str) -> Option<Keyword> {
    static ORDINARY_RE: OnceLock<Regex> = OnceLock::new();
    let ordinary = ORDINARY_RE.get_or_init(|| other_language_re(|r| r == Reach::Ordinary));
    match_sensitive_text(&ordinary.replace_all(text, " "))
}

/// The word of `re` found in `label`.
fn other_language_word<'a>(re: &Regex, label: &'a str) -> Option<&'a str> {
    let caps = re.captures(label)?;
    caps.iter().skip(1).flatten().next().map(|m| m.as_str())
}

/// Match irreversible destructive control labels (factory reset, wipe, delete account, erase all,
/// format storage). These map to `RiskCategory::IrreversibleDestructive` whose ceiling is `Block`
/// and are ALWAYS refused (`IRREVERSIBLE_ACTION_BLOCKED`), even when `confirm_risky = true`.
pub fn match_irreversible_destructive_label(raw: &str) -> Option<String> {
    match_any_reading(raw, match_irreversible_reading)
}

fn match_irreversible_reading(trimmed: &str) -> Option<String> {
    if trimmed.is_empty()
        || trimmed.chars().count() > HIGH_SEVERITY_LABEL_MAX_CHARS
        || is_safe_label(trimmed)
    {
        return None;
    }

    static IRREV_EN_RE: OnceLock<Regex> = OnceLock::new();
    static IRREV_KO_RE: OnceLock<Regex> = OnceLock::new();

    let en_re = IRREV_EN_RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)(?:^|[^A-Za-z0-9])(factory(?:\s+data)?\s+reset|erase\s+all(?:\s+data)?|wipe(?:\s+(?:data|device|phone|all))?|delete\s+(?:my\s+|your\s+)?account|remove\s+account|close\s+account|format(?:\s+(?:sd|storage|card|device|phone))?|reset\s+(?:phone|device|all\s+settings)|hard\s+reset)(?:$|[^A-Za-z0-9])",
        )
    });
    let ko_re = IRREV_KO_RE.get_or_init(|| {
        crate::error::static_regex(
            r"공장\s*초기화|기기\s*초기화|전체\s*초기화|모든\s*데이터\s*(?:삭제|지우기|초기화)|계정\s*(?:영구\s*)?(?:삭제|탈퇴|해지)|회원\s*탈퇴|저장공간\s*포맷|SD\s*카드\s*포맷|포맷하기",
        )
    });

    if let Some(m) = ko_re.find(trimmed) {
        return Some(m.as_str().to_string());
    }
    if let Some(caps) = en_re.captures(trimmed) {
        return caps.get(1).map(|m| m.as_str().to_string());
    }
    None
}

/// Match financial/transactional action labels (pay, transfer, send, confirm, delete, withdraw,
/// and Korean equivalents) that monotonically escalate to non-bypassable `Block` inside a
/// sensitive financial/banking/wallet package even when `strict_block = false` and `confirm_risky = true`.
pub fn match_financial_action_label(raw: &str) -> Option<String> {
    match_any_reading(raw, match_financial_reading).or_else(|| match_risky_label(raw))
}

fn match_financial_reading(trimmed: &str) -> Option<String> {
    if trimmed.is_empty()
        || trimmed.chars().count() > HIGH_SEVERITY_LABEL_MAX_CHARS
        || is_safe_label(trimmed)
    {
        return None;
    }

    static FIN_EN_RE: OnceLock<Regex> = OnceLock::new();
    static FIN_KO_RE: OnceLock<Regex> = OnceLock::new();

    let en_re = FIN_EN_RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)(?:^|[^A-Za-z0-9])(pay(?:\s+now)?|payment|transfer|wire|send|confirm|delete|withdraw|withdrawal|remit|purchase|buy|submit|approve|order|sign)(?:$|[^A-Za-z0-9])",
        )
    });
    let ko_re = FIN_KO_RE.get_or_init(|| {
        crate::error::static_regex(
            r"결제|송금|이체|보내기|전송|확인|삭제|출금|인출|구매|주문|승인|서명|해지|리볼빙|충전하기|탈퇴",
        )
    });

    if let Some(m) = ko_re.find(trimmed) {
        return Some(m.as_str().to_string());
    }
    if let Some(caps) = en_re.captures(trimmed) {
        return caps.get(1).map(|m| m.as_str().to_string());
    }
    None
}

/// Risk finding discovered by inspecting the AX container/child scope around a tap target
/// (inspired by `Bongrak/bong-phone-control`, MIT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapRisk {
    pub kind: &'static str,
    pub matched: String,
    pub package: Option<String>,
    /// Whether the press may pay, order or transfer money. `matched` is only the first risky
    /// wording there, so a "Send" button may move money too.
    pub payment: bool,
}

/// [`TapRisk::kind`] of a press on a screen nobody could look at.
const SCREEN_UNREADABLE: &str = "screen_unreadable";

impl TapRisk {
    pub(crate) fn screen_unreadable(reason: String) -> Self {
        Self {
            kind: SCREEN_UNREADABLE,
            matched: reason,
            package: None,
            payment: false,
        }
    }

    pub(crate) fn is_unreadable(&self) -> bool {
        self.kind == SCREEN_UNREADABLE
    }

    /// The label to judge the press by. A reason for not reading the screen is not a label, and
    /// neither is what the screen as a whole is for.
    pub(crate) fn label(&self) -> Option<&str> {
        (self.kind != SCREEN_UNREADABLE && self.kind != crate::press_gate::SENSITIVE_SCREEN)
            .then_some(self.matched.as_str())
    }

    /// Whether the press lands on a payment, transfer, sign-in or destructive control. A settings
    /// switch may be flipped back and forth.
    pub(crate) fn is_control(&self) -> bool {
        self.label().is_some() && self.kind != "settings_toggle"
    }

    /// Refusal of an unapproved press, saying what stopped it.
    pub(crate) fn approval_required(&self, action: &str) -> CoreError {
        let message = if self.kind == SCREEN_UNREADABLE {
            format!(
                "Action '{action}' was not sent: the screen could not be read ({}), so there is no telling what it would press. Read the screen again, or approve the press with --confirm-risky (confirm_risky=true).",
                self.matched
            )
        } else {
            format!(
                "Action '{action}' targets risky control ({}: {:?}); pass --confirm-risky (confirm_risky=true) to proceed.",
                self.kind, self.matched
            )
        };
        CoreError::policy_with_details(
            "APPROVAL_REQUIRED",
            message,
            json!({
                "risk_kind": self.kind,
                "matched": self.matched,
                "package": self.package,
            }),
        )
    }
}

/// How much of an accessibility dump is about the app rather than the bars around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenContent {
    /// The app shows text or controls.
    App,
    /// Only the system UI does: an open notification shade, or just the status bar.
    SystemUi {
        top: i32,
        bottom: i32,
    },
    /// Nothing does, as in a game that draws its own picture.
    Blank,
}

fn page_area(nodes: &[AxNode]) -> f64 {
    let reach = |edge: fn(&AxNode) -> i32| nodes.iter().map(edge).max().unwrap_or(0).max(1);
    f64::from(reach(|n| n.bounds.x2())) * f64::from(reach(|n| n.bounds.y2()))
}

/// Whether the node tells what it is: text, an input field, or a button known by its id.
fn says_something(n: &AxNode, page_area: f64) -> bool {
    n.password
        || n.role == "input"
        || [&n.text, &n.content_desc, &n.label, &n.hint]
            .into_iter()
            .any(|s| !s.trim().is_empty())
        // The surface a game draws on may have an id too.
        || (n.clickable
            && !n.resource_id.is_empty()
            && (n.bounds.area() as f64) < page_area * 0.5)
}

pub(crate) fn screen_content(nodes: &[AxNode]) -> ScreenContent {
    let page_area = page_area(nodes);
    let mut system_ui: Option<(i32, i32)> = None;
    for n in nodes.iter().filter(|n| says_something(n, page_area)) {
        if n.package != "com.android.systemui" {
            return ScreenContent::App;
        }
        let (top, bottom) = system_ui.unwrap_or((i32::MAX, i32::MIN));
        system_ui = Some((top.min(n.bounds.y), bottom.max(n.bounds.y2())));
    }
    match system_ui {
        Some((top, bottom)) => ScreenContent::SystemUi { top, bottom },
        None => ScreenContent::Blank,
    }
}

/// A `WebView`, but not the page elements that WebView debugging adds (`WebView#button`).
fn is_web_page(node: &AxNode) -> bool {
    node.class_name.contains("WebView") && !node.class_name.contains('#')
}

/// Web pages that expose nothing but perhaps their title, each as the range of its nodes.
fn silent_web_pages(nodes: &[AxNode]) -> impl Iterator<Item = std::ops::Range<usize>> {
    let page_area = page_area(nodes);
    let tells = move |n: &AxNode| !is_web_page(n) && says_something(n, page_area);
    nodes.iter().enumerate().filter(|(_, n)| is_web_page(n)).filter_map(move |(start, web)| {
        let inner = nodes[start + 1..].iter().take_while(|n| n.depth > web.depth);
        let end = start + 1 + inner.clone().count();
        let debugged = nodes[end..]
            .iter()
            .filter(|n| n.class_name.contains("WebView#") && node_inside(n, web));
        (!inner.chain(debugged).any(tells)).then_some(start..end)
    })
}

/// Whether the point lies on a web page whose content the app does not expose. A labelled control
/// that lies over the page answers for itself.
pub(crate) fn is_on_silent_web_page(nodes: &[AxNode], x: i32, y: i32) -> bool {
    silent_web_pages(nodes).any(|page| {
        let web = &nodes[page.start];
        node_contains_point(web, x, y)
            && !nodes.iter().enumerate().any(|(i, n)| {
                !page.contains(&i)
                    && !is_web_page(n)
                    && !n.label.trim().is_empty()
                    && node_contains_point(n, x, y)
                    && node_inside(n, web)
                    && n.bounds.area() < web.bounds.area()
            })
    })
}

/// Whether a press without a known landing point (see [`inspect_untargeted_press_risk`]) may land
/// on such a page.
pub(crate) fn may_press_silent_web_page(nodes: &[AxNode], by_focus: bool) -> bool {
    if by_focus && let Some(focused) = nodes.iter().position(|n| n.focused) {
        return silent_web_pages(nodes).any(|page| page.contains(&focused));
    }
    // Apps keep pages of a few pixels for scripts and measurements.
    let noticeable = page_area(nodes) * 0.02;
    silent_web_pages(nodes).any(|page| nodes[page.start].bounds.area() as f64 >= noticeable)
}

const SAFETY_HITBOX_MARGIN_PX: i32 = 12;

fn node_contains_point(node: &AxNode, x: i32, y: i32) -> bool {
    let b = node.bounds;
    if b.width <= 0 || b.height <= 0 {
        return false;
    }
    let x_max = b.x.saturating_add(b.width);
    let y_max = b.y.saturating_add(b.height);
    x >= b.x && x <= x_max && y >= b.y && y <= y_max
}

fn node_contains_point_with_margin(node: &AxNode, x: i32, y: i32, margin: i32) -> bool {
    let b = node.bounds;
    b.width > 0
        && b.height > 0
        && x >= b.x.saturating_sub(margin)
        && x <= b.x.saturating_add(b.width).saturating_add(margin)
        && y >= b.y.saturating_sub(margin)
        && y <= b.y.saturating_add(b.height).saturating_add(margin)
}

pub(crate) fn is_high_severity_payment_or_irreversible(raw: &str) -> Option<String> {
    match_irreversible_destructive_label(raw)
        .or_else(|| match_any_reading(raw, match_payment_button_reading))
}

fn match_payment_button_reading(trimmed: &str) -> Option<String> {
    if trimmed.is_empty()
        || trimmed.chars().count() > HIGH_SEVERITY_LABEL_MAX_CHARS
        || is_safe_label(trimmed)
    {
        return None;
    }
    static PAY_RE: OnceLock<Regex> = OnceLock::new();
    let re = PAY_RE.get_or_init(|| {
        crate::error::static_regex(
            r"(?i)(?:결제|송금|이체|출금|입금하기|충전하기|구매하기|주문하기|바로\s?구매|(?:^|[^\p{L}0-9])(pay(?:\s+now)?|confirm\s+payment|place\s+order|wire\s+money|send\s+money|withdraw|purchase|buy\s+now|checkout|transfer)(?:$|[^\p{L}0-9]))",
        )
    });
    static OTHER_RE: OnceLock<Regex> = OnceLock::new();
    let other_re = OTHER_RE
        .get_or_init(|| other_language_re(|r| matches!(r, Reach::Pay | Reach::PayLabel)));
    re.find(trimmed)
        .map(|m| m.as_str().trim())
        .or_else(|| other_language_word(other_re, trimmed))
        .map(str::to_string)
}

/// Whether the wording or the id of the node names a payment, an order or a transfer.
fn names_payment(node: &AxNode) -> bool {
    let is_payment =
        |s: &str| sensitive_keyword(s).is_some_and(|k| k.kind == SensitiveKind::Payment);
    let texts = [&node.text, &node.content_desc, &node.label];
    if texts.into_iter().any(|s| {
        match_any_reading(s, match_payment_button_reading).is_some()
            || (s.chars().count() <= RISKY_LABEL_MAX_CHARS && is_payment(s))
    }) {
        return true;
    }
    if node.resource_id.is_empty() || texts.into_iter().any(|s| is_safe_label(s)) {
        return false;
    }
    is_payment(node.resource_id.rsplit('/').next().unwrap_or_default())
        || split_resource_id_tokens(&node.resource_id)
            .iter()
            .any(|token| matches!(token.as_str(), "pay" | "purchase" | "buy" | "transfer"))
}

/// The first of the risks of one press, which is about a payment if any of them is.
pub(crate) fn first_risk(mut risks: impl Iterator<Item = TapRisk>) -> Option<TapRisk> {
    let mut first = risks.next()?;
    first.payment = first.payment || risks.any(|risk| risk.payment);
    Some(first)
}

fn node_inside(child: &AxNode, parent: &AxNode) -> bool {
    let a = child.bounds;
    let b = parent.bounds;
    a.width >= 0
        && a.height >= 0
        && b.width >= 0
        && b.height >= 0
        && a.x >= b.x
        && a.y >= b.y
        && a.x.saturating_add(a.width) <= b.x.saturating_add(b.width)
        && a.y.saturating_add(a.height) <= b.y.saturating_add(b.height)
}

pub(crate) fn split_resource_id_tokens(resource_id: &str) -> Vec<String> {
    let tail = resource_id.rsplit('/').next().unwrap_or(resource_id);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in tail.chars() {
        if ch.is_ascii_alphanumeric() {
            if prev_lower && ch.is_ascii_uppercase() && !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            cur.push(ch);
            prev_lower = ch.is_ascii_lowercase();
        } else {
            if !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

fn is_settings_package(pkg: &str) -> bool {
    let lower = pkg.trim().to_ascii_lowercase();
    SETTINGS_PACKAGE_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}.")))
}

fn is_settings_toggle_node(node: &AxNode) -> bool {
    if !is_settings_package(&node.package) {
        return false;
    }
    if node.checkable {
        return true;
    }
    let cls_lower = node.class_name.to_ascii_lowercase();
    if cls_lower.contains("switch")
        || cls_lower.contains("checkbox")
        || cls_lower.contains("togglebutton")
        || cls_lower.contains("compoundbutton")
        || cls_lower.contains("radiobutton")
        || matches!(node.role.as_str(), "toggle" | "checkbox" | "radio")
    {
        return true;
    }
    static TOGGLE_WORD_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOGGLE_WORD_RE.get_or_init(|| {
        crate::error::static_regex(r"(?i)켜기|끄기|켜세요|사용\s*안\s*함|^\s*사용\s*$|사용하기|활성화|비활성화|turn\s+on|turn\s+off|enable|disable")
    });
    for s in [&node.text, &node.content_desc, &node.label] {
        let norm = normalize_for_matching(s);
        let t = norm.trim();
        if !t.is_empty() && t.chars().count() <= RISKY_LABEL_MAX_CHARS && re.is_match(t) {
            return true;
        }
    }
    false
}

/// Inspect the target node and its small clickable container/non-sibling children around `(x, y)`
/// for risky button labels, risky resource-id tokens, Settings toggle controls, and 12px safety
/// hitbox margins around Payment/Irreversible buttons.
///
/// Also returns all unique non-empty `package` names observed in the tap scope so callers can
/// merge them into `effective_fg_pkgs` (blocking `<15%`-area overlays like Samsung Pay handles).
pub fn inspect_tap_risk_with_packages(
    nodes: &[AxNode],
    x: i32,
    y: i32,
    target: Option<&AxNode>,
) -> (Option<TapRisk>, Vec<String>) {
    if nodes.is_empty() && target.is_none() {
        return (None, Vec::new());
    }
    let small_limit = small_control_limit(nodes);

    let mut scope: Vec<&AxNode> = Vec::new();
    let mut scope_packages: Vec<String> = Vec::new();
    let mut push_pkg = |pkg: &str| {
        let p = pkg.trim();
        if !p.is_empty() && !scope_packages.iter().any(|e| e.eq_ignore_ascii_case(p)) {
            scope_packages.push(p.to_string());
        }
    };

    if let Some(t) = target {
        scope.push(t);
        push_pkg(&t.package);
    }
    // Always include the innermost node directly under `(x, y)` (even when empty root containers
    // were stripped by `include_empty=false` and `max_area` is small).
    if let Some(innermost) = nodes
        .iter()
        .filter(|n| node_contains_point(n, x, y) && n.bounds.area() > 0)
        .min_by_key(|n| n.bounds.area())
    {
        push_pkg(&innermost.package);
        if !scope.iter().any(|s| std::ptr::eq(*s, innermost)) {
            scope.push(innermost);
        }
    }
    for n in nodes {
        if node_contains_point(n, x, y) && (n.bounds.area() as f64) < small_limit {
            push_pkg(&n.package);
            if !scope.iter().any(|s| std::ptr::eq(*s, n)) {
                scope.push(n);
            }
        }
    }

    let clickable_box = nodes
        .iter()
        .filter(|n| n.clickable && node_contains_point(n, x, y))
        .min_by_key(|n| n.bounds.area())
        .or(target);

    if let Some(cbox) = clickable_box {
        if (cbox.bounds.area() as f64) < small_limit {
            push_pkg(&cbox.package);
            let other_clickables: Vec<&AxNode> = nodes
                .iter()
                .filter(|m| {
                    !std::ptr::eq(*m, cbox)
                        && m.clickable
                        && node_inside(m, cbox)
                        && !node_contains_point(m, x, y)
                })
                .collect();
            let kids: Vec<&AxNode> = nodes
                .iter()
                .filter(|m| {
                    !std::ptr::eq(*m, cbox)
                        && node_inside(m, cbox)
                        && (!m.text.is_empty()
                            || !m.content_desc.is_empty()
                            || !m.resource_id.is_empty())
                        && !other_clickables.iter().any(|o| node_inside(m, o))
                })
                .collect();
            let text_kid_count = kids
                .iter()
                .filter(|k| !k.text.is_empty() || !k.content_desc.is_empty())
                .count();
            // A card with many texts is mostly content, but tapping anywhere on it still
            // presses the payment button it spells out.
            for k in kids {
                let is_button_text = text_kid_count <= 2
                    || [&k.text, &k.content_desc, &k.label]
                        .into_iter()
                        .any(|s| is_high_severity_payment_or_irreversible(s).is_some());
                if is_button_text {
                    push_pkg(&k.package);
                    if !scope.iter().any(|s| std::ptr::eq(*s, k)) {
                        scope.push(k);
                    }
                }
            }
        }
    }

    let is_pressed = |label: &SplitLabel| {
        label
            .button
            .is_some_and(|i| clickable_box.is_some_and(|pressed| std::ptr::eq(pressed, &nodes[i])))
            || label.pieces.iter().any(|&i| node_contains_point(&nodes[i], x, y))
    };
    let presses_payment = |scope: &[&AxNode]| {
        scope.iter().any(|n| names_payment(n))
            || split_labels(nodes)
                .iter()
                .any(|label| label.keyword.kind == SensitiveKind::Payment && is_pressed(label))
    };

    // 1. Risky label or resource-id token check inside direct scope
    for m in &scope {
        for s in [&m.text, &m.content_desc, &m.label] {
            if let Some(kw) = match_risky_label(s) {
                return (
                    Some(TapRisk {
                        kind: "risky_label",
                        matched: kw,
                        package: (!m.package.is_empty()).then(|| m.package.clone()),
                        payment: presses_payment(&scope),
                    }),
                    scope_packages,
                );
            }
        }
        let primary_text = if !m.content_desc.trim().is_empty() {
            m.content_desc.as_str()
        } else if !m.text.trim().is_empty() {
            m.text.as_str()
        } else {
            m.label.as_str()
        };
        if !primary_text.trim().is_empty() && is_safe_label(primary_text) {
            continue;
        }
        if !m.resource_id.is_empty() {
            let tokens = split_resource_id_tokens(&m.resource_id);
            let id_name = m.resource_id.rsplit('/').next().unwrap_or_default();
            if let Some(tok) = tokens
                .iter()
                .map(String::as_str)
                .find(|t| RISKY_RESOURCE_ID_TOKENS.contains(t))
                .or_else(|| sensitive_keyword(id_name).map(|keyword| keyword.name))
            {
                return (
                    Some(TapRisk {
                        kind: "risky_resource_id",
                        matched: format!("id:{tok}"),
                        package: (!m.package.is_empty()).then(|| m.package.clone()),
                        payment: presses_payment(&scope),
                    }),
                    scope_packages,
                );
            }
        }
    }

    let split = split_labels(nodes);
    let pressed = split.iter().filter(|label| is_pressed(label));
    if let Some(risk) = first_risk(pressed.map(|label| split_label_risk(nodes, label))) {
        return (Some(risk), scope_packages);
    }

    // 1b. 12px safety hitbox margin around Payment / Irreversible buttons
    for n in nodes {
        if (n.bounds.area() as f64) < small_limit
            && !node_contains_point(n, x, y)
            && node_contains_point_with_margin(n, x, y, SAFETY_HITBOX_MARGIN_PX)
        {
            for s in [&n.text, &n.content_desc, &n.label] {
                if let Some(kw) = is_high_severity_payment_or_irreversible(s) {
                    push_pkg(&n.package);
                    return (
                        Some(TapRisk {
                            kind: "risky_label",
                            matched: kw,
                            package: (!n.package.is_empty()).then(|| n.package.clone()),
                            payment: names_payment(n),
                        }),
                        scope_packages,
                    );
                }
            }
        }
    }

    // 2. Settings toggle check (e.g. Wi-Fi / Airplane mode / Developer Options switches)
    let mut toggle_pool = scope;
    if let Some(cbox) = clickable_box {
        if (cbox.bounds.area() as f64) < small_limit {
            for m in nodes {
                if node_inside(m, cbox) && !toggle_pool.iter().any(|s| std::ptr::eq(*s, m)) {
                    toggle_pool.push(m);
                }
            }
        }
    }
    for m in toggle_pool {
        if is_settings_toggle_node(m) {
            let matched = if !m.label.is_empty() {
                m.label.clone()
            } else if !m.resource_id.is_empty() {
                m.resource_id.clone()
            } else {
                m.class_name.clone()
            };
            return (
                Some(TapRisk {
                    kind: "settings_toggle",
                    matched,
                    package: (!m.package.is_empty()).then(|| m.package.clone()),
                    payment: false,
                }),
                scope_packages,
            );
        }
    }

    (None, scope_packages)
}

/// Inspect the target node and its small clickable container/non-sibling children around `(x, y)`
/// for risky button labels, risky resource-id tokens, or Settings toggle controls.
pub fn inspect_tap_risk(
    nodes: &[AxNode],
    x: i32,
    y: i32,
    target: Option<&AxNode>,
) -> Option<TapRisk> {
    inspect_tap_risk_with_packages(nodes, x, y, target).0
}

/// Inspect a press whose landing point the caller does not control: a mouse button at the current
/// pointer position, or ENTER / SPACE / D-pad center on whatever holds the focus.
///
/// With `by_focus`, a small focused control answers for itself. Otherwise any payment, transfer,
/// authentication or irreversible control on screen could be the one pressed.
pub fn inspect_untargeted_press_risk(nodes: &[AxNode], by_focus: bool) -> Option<TapRisk> {
    if by_focus && let Some(focused) = nodes.iter().find(|n| n.focused) {
        if (focused.bounds.area() as f64) < small_control_limit(nodes) {
            let (x, y) = focused.center();
            return inspect_tap_risk_with_packages(nodes, x, y, Some(focused)).0;
        }
    }
    let split = std::iter::once_with(|| split_labels(nodes)).flatten();
    first_risk(
        nodes
            .iter()
            .filter_map(sensitive_node_risk)
            .chain(split.map(|label| split_label_risk(nodes, &label))),
    )
}

/// Payment, transfer and authentication words that several nodes spell together.
pub(crate) fn split_labels(nodes: &[AxNode]) -> Vec<SplitLabel> {
    let pieces: Vec<TextPiece<'_>> = nodes
        .iter()
        .map(|n| TextPiece {
            depth: n.depth,
            clickable: n.clickable,
            text: [&n.text, &n.content_desc]
                .into_iter()
                .find(|s| !s.trim().is_empty())
                .map_or("", String::as_str),
            bounds: (n.bounds.x, n.bounds.y, n.bounds.width, n.bounds.height),
        })
        .collect();
    find_split_labels(&pieces)
}

fn split_label_risk(nodes: &[AxNode], label: &SplitLabel) -> TapRisk {
    TapRisk {
        kind: "risky_label",
        matched: label.keyword.name.to_string(),
        package: label
            .pieces
            .iter()
            .map(|&i| nodes[i].package.clone())
            .find(|package| !package.is_empty()),
        payment: label.keyword.kind == SensitiveKind::Payment,
    }
}

/// Whether the node is a text input or search field rather than a pressable control.
pub(crate) fn is_text_input_node(node: &AxNode) -> bool {
    let class = node.class_name.to_ascii_lowercase();
    // A node only masked as a password one stays what it was: a blanked button is a button.
    (node.password && node.state_desc != MASKED_STATE)
        || node.role == "input"
        || class.contains("edittext")
        || class.contains("textinput")
        || class.contains("autocompletetextview")
}

/// Whether pressing at this node presses a button-like control rather than a field or blank area.
pub(crate) fn is_button_like_node(node: &AxNode) -> bool {
    if is_text_input_node(node) {
        return false;
    }
    let class = node.class_name.to_ascii_lowercase();
    node.clickable
        || class.contains("button")
        || matches!(
            node.role.as_str(),
            "button" | "tab" | "switch" | "checkbox" | "radio" | "link"
        )
}

/// Payment, transfer or authentication wording in a control's resource-id.
fn risky_resource_id(node: &AxNode) -> Option<String> {
    if node.resource_id.is_empty() {
        return None;
    }
    let tokens = split_resource_id_tokens(&node.resource_id);
    let id_name = node.resource_id.rsplit('/').next().unwrap_or_default();
    tokens
        .iter()
        .map(String::as_str)
        .find(|t| RISKY_RESOURCE_ID_TOKENS.contains(t))
        .or_else(|| sensitive_keyword(id_name).map(|keyword| keyword.name))
        .map(|tok| format!("id:{tok}"))
}

/// Payment, transfer, authentication or irreversible wording on the node itself.
fn sensitive_node_risk(node: &AxNode) -> Option<TapRisk> {
    let texts = [&node.text, &node.content_desc, &node.label];
    let matched = texts
        .iter()
        .copied()
        .find_map(|s| {
            let short = s.chars().count() <= RISKY_LABEL_MAX_CHARS;
            is_high_severity_payment_or_irreversible(s).or_else(|| {
                short
                    .then(|| sensitive_keyword(s))
                    .flatten()
                    .map(|keyword| keyword.name.to_string())
            })
        })
        .or_else(|| risky_resource_id(node))?;
    Some(TapRisk {
        kind: "risky_label",
        matched,
        package: (!node.package.is_empty()).then(|| node.package.clone()),
        payment: names_payment(node),
    })
}

/// Whether the screen shows a payment, a transfer or authentication, so that pressing the same
/// thing over and over may cost money or try a secret.
pub(crate) fn is_sensitive_screen(nodes: &[AxNode]) -> bool {
    crate::press_gate::is_sensitive_screen(nodes)
        || inspect_untargeted_press_risk(nodes, false).is_some()
}

/// Bounds of the button at the point. A finger that stays on them presses it.
pub(crate) fn pressed_control(
    nodes: &[AxNode],
    (x, y): (i32, i32),
    screen: ScreenGeometry,
) -> Option<AxBounds> {
    // A clickable page or map is not a button.
    let limit = f64::from(screen.width) * f64::from(screen.height) * TAP_SCOPE_MAX_AREA_RATIO;
    nodes
        .iter()
        .filter(|n| n.clickable && node_contains_point(n, x, y) && (n.bounds.area() as f64) < limit)
        .map(|n| n.bounds)
        .min_by_key(AxBounds::area)
}

/// Bounds of what a key press without a target lands on.
pub(crate) fn focused_control(nodes: &[AxNode]) -> Option<AxBounds> {
    nodes.iter().find(|n| n.focused).map(|n| n.bounds)
}

/// Whether the node tells the user to slide it (`밀어서 결제`, `Slide to pay`).
fn asks_to_slide(node: &AxNode) -> bool {
    [&node.text, &node.content_desc, &node.label].into_iter().any(|s| {
        let folded = fold_confusables(s);
        ["밀어", "슬라이드", "스와이프", "slide", "swipe"]
            .iter()
            .any(|word| folded.contains(word))
    })
}

/// Wording of the control a finger is put down on. The knob of a slider has no text of its own; the
/// track it lies on, or a text drawn over that track, has it. Texts that belong to a separate
/// button nearby do not count.
fn control_wording_at(
    nodes: &[AxNode],
    (x, y): (i32, i32),
) -> impl Iterator<Item = (&AxNode, TapRisk)> {
    let small_limit = small_control_limit(nodes);
    let under_finger: Vec<&AxNode> = nodes
        .iter()
        .filter(|n| node_contains_point(n, x, y) && (n.bounds.area() as f64) < small_limit)
        .collect();
    nodes.iter().filter_map(move |n| {
        let on_control = node_contains_point(n, x, y)
            || nodes.iter().all(|other| {
                !other.clickable || node_contains_point(other, x, y) || !node_inside(n, other)
            });
        let in_reach = on_control && under_finger.iter().any(|control| node_inside(n, control));
        in_reach.then(|| sensitive_node_risk(n)).flatten().map(|risk| (n, risk))
    })
}

/// Risk of putting a finger down at `from` and lifting it at `to`: pressing one button, or sliding
/// a payment, transfer or sign-in control. Scrolling a page up or down stays free wherever it
/// starts, unless the control there asks to be slid or is tall enough to hold the whole gesture.
pub fn inspect_slide_risk(
    nodes: &[AxNode],
    from: (i32, i32),
    to: (i32, i32),
    sideways: bool,
) -> Option<TapRisk> {
    if sideways
        && inspect_tap_risk_with_packages(nodes, to.0, to.1, None).0.is_some()
        && let (Some(risk), _) = inspect_tap_risk_with_packages(nodes, from.0, from.1, None)
    {
        return Some(risk);
    }
    let stays_on = |n: &AxNode| {
        n.clickable && node_contains_point(n, from.0, from.1) && node_contains_point(n, to.0, to.1)
    };
    let wording = control_wording_at(nodes, from)
        .filter(|(n, _)| sideways || asks_to_slide(n) || stays_on(n));
    if let Some(risk) = first_risk(wording.map(|(_, risk)| risk)) {
        return Some(risk);
    }
    if !sideways {
        return None;
    }
    // The track may be missing from the dump. Its text still lies across the finger's path.
    const SAMPLES: i32 = 32;
    let on_path = |n: &AxNode| {
        (0..=SAMPLES).any(|i| {
            let at = |a: i32, b: i32| {
                (i64::from(a) + (i64::from(b) - i64::from(a)) * i64::from(i) / i64::from(SAMPLES))
                    as i32
            };
            node_contains_point(n, at(from.0, to.0), at(from.1, to.1))
        })
    };
    first_risk(
        nodes
            .iter()
            .filter(|n| asks_to_slide(n) && on_path(n))
            .filter_map(sensitive_node_risk),
    )
}

/// Risk of a finger going down where a slide may begin, before it is known where it goes.
pub fn inspect_slide_start(nodes: &[AxNode], point: (i32, i32)) -> Option<TapRisk> {
    let wording = control_wording_at(nodes, point).filter(|(n, _)| asks_to_slide(n));
    first_risk(wording.map(|(_, risk)| risk))
}

/// Risk of moving a slider whose centre is at `point`.
pub fn inspect_slider_risk(nodes: &[AxNode], point: (i32, i32)) -> Option<TapRisk> {
    first_risk(control_wording_at(nodes, point).map(|(_, risk)| risk))
}

const READ_ONLY_ACTIONS: &[&str] = &[
    "devices",
    "capabilities",
    "doctor",
    "status",
    "apps",
    "icons",
    "observe",
    "snapshot",
    "screenshot",
    "read",
    "find",
    "find_visual",
    "eval",
    "eval_task",
    "ax",
    "pull",
    "wait",
    "wait_auth",
    "wait_ready",
    "logcat",
    "diagnose",
    "pause",
    "schema",
    "connect_list",
    "dnd_status",
];

/// Monotonic risk verdict ladder (`Allow < Confirm < TakeOver < Block`).
/// Immutable per-category `(floor, ceiling)` prevents strictness knobs from weakening
/// payment/auth/irreversible-destructive boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Allow = 0,
    Confirm = 1,
    TakeOver = 2,
    Block = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    Payment,
    FinancialPackage,
    Auth,
    IrreversibleDestructive,
    SystemSettings,
    PermissionDialog,
    ExternalSend,
}

impl RiskCategory {
    /// Immutable `(floor, ceiling)` safety bounds for this risk category.
    pub fn bounds(self) -> (RiskLevel, RiskLevel) {
        match self {
            Self::Payment => (RiskLevel::TakeOver, RiskLevel::Block),
            Self::FinancialPackage => (RiskLevel::Confirm, RiskLevel::Block),
            Self::Auth => (RiskLevel::TakeOver, RiskLevel::Block),
            Self::IrreversibleDestructive => (RiskLevel::Block, RiskLevel::Block),
            Self::SystemSettings => (RiskLevel::Confirm, RiskLevel::Block),
            Self::PermissionDialog => (RiskLevel::Confirm, RiskLevel::TakeOver),
            Self::ExternalSend => (RiskLevel::Confirm, RiskLevel::Block),
        }
    }

    /// Evaluate the effective verdict clamped strictly within `(floor, ceiling)`.
    pub fn evaluate(self, desired: RiskLevel, strict_block: bool) -> RiskLevel {
        let (floor, ceiling) = self.bounds();
        let elevated = if strict_block
            && matches!(self, Self::Payment | Self::FinancialPackage | Self::Auth)
        {
            RiskLevel::Block
        } else {
            desired
        };
        elevated.clamp(floor, ceiling)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Payment => "payment",
            Self::FinancialPackage => "financial_package",
            Self::Auth => "auth",
            Self::IrreversibleDestructive => "irreversible_destructive",
            Self::SystemSettings => "system_settings",
            Self::PermissionDialog => "permission_dialog",
            Self::ExternalSend => "external_send",
        }
    }
}

impl RiskLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Confirm => "confirm",
            Self::TakeOver => "take_over",
            Self::Block => "block",
        }
    }
}

/// Monotonic risk verdict produced by [`ControlPolicy::assess_action_risk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub category: Option<RiskCategory>,
    pub level: RiskLevel,
    pub matched: Option<String>,
    pub package: Option<String>,
}

/// Inspect visible AX nodes and return any sensitive packages occupying at least
/// `min_area_ratio` (default `0.15` = 15%) of screen area. Catches split-screen and floating
/// banking/payment windows while ignoring tiny Home-screen swipe handles (e.g., Samsung Pay bar).
pub fn sensitive_packages_by_area(
    policy: &ControlPolicy,
    nodes: &[AxNode],
    screen_w: u32,
    screen_h: u32,
    min_area_ratio: f64,
) -> Vec<(String, f64)> {
    let screen_area = (screen_w as f64) * (screen_h as f64);
    if screen_area <= 0.0 || nodes.is_empty() {
        return Vec::new();
    }
    let mut max_pkg_area: HashMap<String, f64> = HashMap::new();
    for node in nodes {
        let pkg = node.package.trim();
        if pkg.is_empty() || !policy.is_sensitive_package(pkg) {
            continue;
        }
        let x1 = node.bounds.x.max(0).min(screen_w as i32);
        let y1 = node.bounds.y.max(0).min(screen_h as i32);
        let x2 = (node.bounds.x + node.bounds.width)
            .max(0)
            .min(screen_w as i32);
        let y2 = (node.bounds.y + node.bounds.height)
            .max(0)
            .min(screen_h as i32);
        let area = ((x2 - x1).max(0) as f64) * ((y2 - y1).max(0) as f64);
        if area > 0.0 {
            let entry = max_pkg_area.entry(pkg.to_string()).or_insert(0.0);
            if area > *entry {
                *entry = area;
            }
        }
    }
    let mut hits: Vec<(String, f64)> = max_pkg_area
        .into_iter()
        .map(|(pkg, area)| (pkg, area / screen_area))
        .filter(|(_, ratio)| *ratio >= min_area_ratio)
        .collect();
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hits
}

const MAX_REMEMBERED_REQUEST_IDS: usize = 1024;
const MAX_AUDIT_FILE_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestIdState {
    InFlight,
    Done,
    UnknownRecorded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestIdEntry {
    pub state: RequestIdState,
    pub args_sha256: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RequestIdStoreFile {
    version: u32,
    order: VecDeque<String>,
    entries: BTreeMap<String, RequestIdEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyMutableState {
    paused: bool,
    pause_reason: Option<String>,
    #[serde(skip)]
    last_action_at: Option<Instant>,
    #[serde(skip)]
    request_ids: RequestIdStoreFile,
    #[serde(skip)]
    policy_refusals: usize,
}

/// Policy mode governing how risky actions (`RiskLevel::Confirm`) may be authorized.
///
/// Configured via [`APPROVAL_MODE_ENV_VAR`] (`AGENT_ANDROID_APPROVAL_MODE`), defaulting to
/// [`Self::ConfirmFlag`] for backward compatibility while `strict` / `broker_required` enforce
/// cryptographic single-use [`ApprovalReceipt`] verification via [`ApprovalBroker`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicyMode {
    /// Default mode: `--confirm-risky` (or a verified single-use [`ApprovalReceipt`]) authorizes
    /// Confirm-level risky actions.
    #[default]
    ConfirmFlag,
    /// Strict mode: requires a cryptographically verified, single-use [`ApprovalReceipt`] bound to
    /// `(action_digest, package, control_epoch)`. Bare `--confirm-risky` flags are refused.
    BrokerRequired,
    /// Lockdown mode: refuses all risky actions even when `--confirm-risky` or a receipt is supplied.
    DenyAll,
}

impl ApprovalPolicyMode {
    /// Parse a case-insensitive policy mode token.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "confirm_flag" | "confirm-flag" | "confirm" | "flag" => Some(Self::ConfirmFlag),
            "broker_required" | "broker-required" | "broker" | "strict" | "receipt" => {
                Some(Self::BrokerRequired)
            }
            "deny_all" | "deny-all" | "deny" | "lockdown" => Some(Self::DenyAll),
            _ => None,
        }
    }

    /// Resolve mode from an optional environment variable value.
    ///
    /// Unset or empty values default to [`Self::ConfirmFlag`]. Any unrecognized non-empty value
    /// fails closed to [`Self::DenyAll`] so a typo in `AGENT_ANDROID_APPROVAL_MODE` can never
    /// weaken security.
    pub fn from_env_value(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Self::ConfirmFlag,
            Some(token) => Self::parse(token).unwrap_or(Self::DenyAll),
        }
    }

    /// Read [`ApprovalPolicyMode`] from `AGENT_ANDROID_APPROVAL_MODE`.
    pub fn from_env() -> Self {
        let val = std::env::var(APPROVAL_MODE_ENV_VAR).ok();
        Self::from_env_value(val.as_deref())
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmFlag => "confirm_flag",
            Self::BrokerRequired => "broker_required",
            Self::DenyAll => "deny_all",
        }
    }
}

/// Outcome returned when [`evaluate_risky_action_gate`] authorizes a risky action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskyActionGateOutcome {
    /// Authorized via `--confirm-risky` under [`ApprovalPolicyMode::ConfirmFlag`].
    AllowedByConfirmFlag,
    /// Authorized via a verified, single-use [`VerifiedApprovalReceipt`].
    AllowedByReceipt(VerifiedApprovalReceipt),
}

fn promote_to_policy_error(err: CoreError) -> CoreError {
    match err {
        CoreError::Coded {
            code,
            message,
            outcome,
            hint,
            details,
            ..
        } => CoreError::Coded {
            code,
            message,
            outcome,
            hint,
            details,
            is_policy: true,
        },
        other => other,
    }
}

/// Evaluate the risky-action approval gate under [`ApprovalPolicyMode`], enforcing optional
/// single-use cryptographic [`ApprovalReceipt`] verification via [`ApprovalBroker`].
///
/// - [`ApprovalPolicyMode::DenyAll`]: always fails closed (`APPROVAL_DENIED_BY_POLICY`).
/// - [`ApprovalPolicyMode::BrokerRequired`]: ignores `confirm_flag`; requires both a broker and an
///   authentic, unexpired, single-use receipt matching `(expected_action_digest, expected_package,
///   current_control_epoch)`.
/// - [`ApprovalPolicyMode::ConfirmFlag`]: if a receipt is presented it is verified fail-closed
///   (invalid/replayed receipts are never downgraded to `confirm_flag`); otherwise requires
///   `confirm_flag == true`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_risky_action_gate(
    mode: ApprovalPolicyMode,
    confirm_flag: bool,
    broker: Option<&ApprovalBroker>,
    receipt: Option<&ApprovalReceipt>,
    expected_action_digest: &str,
    expected_package: &str,
    current_control_epoch: u64,
) -> CoreResult<RiskyActionGateOutcome> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    evaluate_risky_action_gate_at(
        mode,
        confirm_flag,
        broker,
        receipt,
        expected_action_digest,
        expected_package,
        current_control_epoch,
        now_ms,
    )
}

/// Deterministic timestamp variant of [`evaluate_risky_action_gate`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate_risky_action_gate_at(
    mode: ApprovalPolicyMode,
    confirm_flag: bool,
    broker: Option<&ApprovalBroker>,
    receipt: Option<&ApprovalReceipt>,
    expected_action_digest: &str,
    expected_package: &str,
    current_control_epoch: u64,
    now_ms: u64,
) -> CoreResult<RiskyActionGateOutcome> {
    match mode {
        ApprovalPolicyMode::DenyAll => Err(CoreError::policy_with_details(
            "APPROVAL_DENIED_BY_POLICY",
            "Risky action refused because approval policy mode is `deny_all`.",
            json!({
                "approval_mode": mode.as_str(),
                "package": expected_package,
            }),
        )),
        ApprovalPolicyMode::BrokerRequired => {
            let Some(broker) = broker else {
                return Err(CoreError::policy_with_details(
                    "APPROVAL_BROKER_REQUIRED",
                    "Approval policy mode `broker_required` requires an ApprovalBroker to verify single-use receipts.",
                    json!({
                        "approval_mode": mode.as_str(),
                        "package": expected_package,
                    }),
                ));
            };
            let Some(receipt) = receipt else {
                return Err(CoreError::policy_with_details(
                    "APPROVAL_RECEIPT_REQUIRED",
                    "Approval policy mode `broker_required` refuses bare `--confirm-risky`; present a single-use ApprovalReceipt minted by the human operator.",
                    json!({
                        "approval_mode": mode.as_str(),
                        "package": expected_package,
                        "action_digest": expected_action_digest,
                        "control_epoch": current_control_epoch,
                    }),
                ));
            };
            let verified = broker
                .verify_and_consume_receipt_at(
                    receipt,
                    expected_action_digest,
                    expected_package,
                    current_control_epoch,
                    now_ms,
                )
                .map_err(promote_to_policy_error)?;
            Ok(RiskyActionGateOutcome::AllowedByReceipt(verified))
        }
        ApprovalPolicyMode::ConfirmFlag => {
            if let Some(receipt) = receipt {
                let Some(broker) = broker else {
                    return Err(CoreError::policy_with_details(
                        "APPROVAL_BROKER_REQUIRED",
                        "An ApprovalReceipt was supplied without an ApprovalBroker to verify it.",
                        json!({
                            "approval_mode": mode.as_str(),
                            "package": expected_package,
                        }),
                    ));
                };
                let verified = broker
                    .verify_and_consume_receipt_at(
                        receipt,
                        expected_action_digest,
                        expected_package,
                        current_control_epoch,
                        now_ms,
                    )
                    .map_err(promote_to_policy_error)?;
                return Ok(RiskyActionGateOutcome::AllowedByReceipt(verified));
            }
            if confirm_flag {
                Ok(RiskyActionGateOutcome::AllowedByConfirmFlag)
            } else {
                Err(CoreError::policy_with_details(
                    "APPROVAL_REQUIRED",
                    "Risky action requires explicit `--confirm-risky` or a verified ApprovalReceipt.",
                    json!({
                        "approval_mode": mode.as_str(),
                        "package": expected_package,
                    }),
                ))
            }
        }
    }
}

/// Fail-closed control policy shared across CLI, daemon, QuickJS scripts, and MCP server.
#[derive(Debug, Clone)]
pub struct ControlPolicy {
    pub allow_control: bool,
    pub strict_block: bool,
    pub dry_run: bool,
    pub approval_mode: ApprovalPolicyMode,
    pub lock_package: Option<String>,
    pub min_action_interval_ms: f64,
    pub blocked_prefixes: Vec<String>,
    runtime_dir: Option<PathBuf>,
    audit_path: Option<PathBuf>,
    state: Arc<Mutex<PolicyMutableState>>,
}

impl ControlPolicy {
    pub fn from_flags(
        allow_control: bool,
        strict_block: bool,
        dry_run: bool,
        lock_package: Option<String>,
        runtime_dir: Option<&Path>,
    ) -> Self {
        let env_ctrl = std::env::var(CONTROL_ENV_VAR)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let env_strict = std::env::var(STRICT_BLOCK_ENV_VAR)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let persisted_pause = runtime_dir.and_then(load_pause_record);
        let persisted_ids = runtime_dir
            .and_then(|d| {
                read_private_bytes(&d.join("request_ids.json"))
                    .ok()
                    .flatten()
            })
            .and_then(|b| serde_json::from_slice::<RequestIdStoreFile>(&b).ok())
            .unwrap_or_default();
        Self {
            allow_control: allow_control || env_ctrl,
            strict_block: strict_block || env_strict,
            dry_run,
            approval_mode: ApprovalPolicyMode::from_env(),
            lock_package: lock_package
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            min_action_interval_ms: DEFAULT_MIN_ACTION_INTERVAL_MS,
            blocked_prefixes: {
                let mut prefixes: Vec<String> = DEFAULT_BLOCKED_PACKAGE_PREFIXES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                prefixes.extend(blocked_packages_from_env());
                prefixes
            },
            runtime_dir: runtime_dir.map(Path::to_path_buf),
            audit_path: runtime_dir.map(|d| d.join("audit.jsonl")),
            state: Arc::new(Mutex::new(PolicyMutableState {
                paused: persisted_pause.as_ref().is_some_and(|p| p.paused),
                pause_reason: persisted_pause.and_then(|p| p.reason),
                last_action_at: None,
                request_ids: persisted_ids,
                policy_refusals: 0,
            })),
        }
    }

    /// Override [`Self::approval_mode`] explicitly (e.g., for strict broker-required enforcement).
    pub fn with_approval_mode(mut self, mode: ApprovalPolicyMode) -> Self {
        self.approval_mode = mode;
        self
    }

    /// Override [`Self::blocked_prefixes`] explicitly for opt-in user package blocking.
    pub fn with_blocked_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.blocked_prefixes = prefixes
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        self
    }

    /// Evaluate the risky-action approval gate using this policy's [`Self::approval_mode`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_risky_action_gate(
        &self,
        confirm_flag: bool,
        broker: Option<&ApprovalBroker>,
        receipt: Option<&ApprovalReceipt>,
        expected_action_digest: &str,
        expected_package: &str,
        current_control_epoch: u64,
    ) -> CoreResult<RiskyActionGateOutcome> {
        evaluate_risky_action_gate(
            self.approval_mode,
            confirm_flag,
            broker,
            receipt,
            expected_action_digest,
            expected_package,
            current_control_epoch,
        )
    }

    /// Deterministic timestamp variant of [`Self::evaluate_risky_action_gate`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_risky_action_gate_at(
        &self,
        confirm_flag: bool,
        broker: Option<&ApprovalBroker>,
        receipt: Option<&ApprovalReceipt>,
        expected_action_digest: &str,
        expected_package: &str,
        current_control_epoch: u64,
        now_ms: u64,
    ) -> CoreResult<RiskyActionGateOutcome> {
        evaluate_risky_action_gate_at(
            self.approval_mode,
            confirm_flag,
            broker,
            receipt,
            expected_action_digest,
            expected_package,
            current_control_epoch,
            now_ms,
        )
    }

    pub fn is_paused(&self) -> bool {
        if let Some(ref rt) = self.runtime_dir {
            if let Some(rec) = load_pause_record(rt) {
                if rec.paused {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.paused = true;
                    st.pause_reason = rec.reason;
                    return true;
                }
            } else {
                // If pause.json was cleared by local operator `resume`, sync in-memory state.
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.paused {
                    st.paused = false;
                    st.pause_reason = None;
                }
                return false;
            }
        }
        self.state.lock().unwrap_or_else(|e| e.into_inner()).paused
    }

    pub fn pause_reason(&self) -> Option<String> {
        let _ = self.is_paused();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pause_reason
            .clone()
    }

    pub fn pause(&self, reason: Option<String>) {
        let eff_reason = reason.or_else(|| Some("Paused for human takeover.".into()));
        if let Some(ref rt) = self.runtime_dir {
            let _ = save_pause_record(rt, eff_reason.clone());
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.paused = true;
        st.pause_reason = eff_reason;
    }

    /// Operator-only resume (`source == "cli"` / `operator_cli == true`). Rejects MCP with `OPERATOR_ONLY`.
    pub fn resume(&self, operator_cli: bool) -> CoreResult<()> {
        if !operator_cli {
            return Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`resume` is restricted to a local human operator running `agent-android resume` and is never exposed over MCP.",
            ));
        }
        if let Some(ref rt) = self.runtime_dir {
            clear_pause_record(rt)?;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.paused = false;
        st.pause_reason = None;
        Ok(())
    }

    fn request_ids_path(&self) -> Option<PathBuf> {
        self.runtime_dir
            .as_ref()
            .map(|d| d.join("request_ids.json"))
    }

    fn sync_request_ids_from_disk(&self, st: &mut PolicyMutableState) {
        if let Some(path) = self.request_ids_path() {
            if let Ok(Some(bytes)) = read_private_bytes(&path) {
                if let Ok(file) = serde_json::from_slice::<RequestIdStoreFile>(&bytes) {
                    st.request_ids = file;
                }
            }
        }
    }

    fn persist_request_ids_locked(&self, st: &mut PolicyMutableState) {
        st.request_ids.version = 1;
        while st.request_ids.order.len() > MAX_REMEMBERED_REQUEST_IDS {
            if let Some(old) = st.request_ids.order.pop_front() {
                st.request_ids.entries.remove(&old);
            }
        }
        if let Some(path) = self.request_ids_path() {
            if let Ok(bytes) = serde_json::to_vec_pretty(&st.request_ids) {
                let _ = write_private_bytes(&path, &bytes);
            }
        }
    }

    /// Atomically reserve a `request_id` (`InFlight`) persisted to `0600` `<runtime_dir>/request_ids.json`.
    ///
    /// Rejects duplicate concurrent (`InFlight`), completed (`Done`), or ambiguous (`UnknownRecorded`)
    /// replays with `DUPLICATE_REQUEST_ID`. Returns `Ok(true)` when a reservation was acquired.
    pub fn reserve_request_id(
        &self,
        request_id: Option<&str>,
        args_sha256: &str,
    ) -> CoreResult<bool> {
        let Some(raw) = request_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(false);
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_request_ids_from_disk(&mut st);
        if let Some(existing) = st.request_ids.entries.get(raw) {
            let reason = match existing.state {
                RequestIdState::InFlight => {
                    format!(
                        "Action with request_id '{raw}' is already in-flight; refusing concurrent duplicate."
                    )
                }
                RequestIdState::Done => {
                    format!(
                        "Action with request_id '{raw}' was already executed; refusing duplicate replay."
                    )
                }
                RequestIdState::UnknownRecorded => {
                    format!(
                        "Action with request_id '{raw}' previously finished with outcome=unknown; observe device state before retrying with a new request_id."
                    )
                }
            };
            return Err(CoreError::policy_with_details(
                "DUPLICATE_REQUEST_ID",
                reason,
                json!({
                    "request_id": raw,
                    "state": existing.state,
                    "args_match": existing.args_sha256 == args_sha256,
                }),
            ));
        }
        st.request_ids.order.push_back(raw.to_string());
        st.request_ids.entries.insert(
            raw.to_string(),
            RequestIdEntry {
                state: RequestIdState::InFlight,
                args_sha256: args_sha256.to_string(),
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        self.persist_request_ids_locked(&mut st);
        Ok(true)
    }

    /// Transition an active `request_id` reservation based on final [`Outcome`]:
    /// - `Outcome::NotSent` -> releases the reservation so pre-send failures may be retried.
    /// - `Outcome::Done` -> records `Done` atomically on disk.
    /// - `Outcome::Unknown` -> records `UnknownRecorded` atomically on disk (prevents blind replay!).
    pub fn finalize_request_id(&self, request_id: Option<&str>, outcome: Outcome) {
        let Some(raw) = request_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_request_ids_from_disk(&mut st);
        match outcome {
            Outcome::NotSent => {
                st.request_ids.entries.remove(raw);
                st.request_ids.order.retain(|id| id != raw);
            }
            Outcome::Done => {
                if let Some(e) = st.request_ids.entries.get_mut(raw) {
                    e.state = RequestIdState::Done;
                    e.updated_at = Utc::now().to_rfc3339();
                } else {
                    st.request_ids.order.push_back(raw.to_string());
                    st.request_ids.entries.insert(
                        raw.to_string(),
                        RequestIdEntry {
                            state: RequestIdState::Done,
                            args_sha256: String::new(),
                            updated_at: Utc::now().to_rfc3339(),
                        },
                    );
                }
            }
            Outcome::Unknown => {
                if let Some(e) = st.request_ids.entries.get_mut(raw) {
                    e.state = RequestIdState::UnknownRecorded;
                    e.updated_at = Utc::now().to_rfc3339();
                } else {
                    st.request_ids.order.push_back(raw.to_string());
                    st.request_ids.entries.insert(
                        raw.to_string(),
                        RequestIdEntry {
                            state: RequestIdState::UnknownRecorded,
                            args_sha256: String::new(),
                            updated_at: Utc::now().to_rfc3339(),
                        },
                    );
                }
            }
        }
        self.persist_request_ids_locked(&mut st);
    }

    /// Idempotency guard for confirmed/risky actions using `request_id`.
    /// Returns `Err(DUPLICATE_REQUEST_ID)` if `request_id` is in-flight, done, or unknown-recorded.
    pub fn check_request_id(&self, request_id: Option<&str>) -> CoreResult<()> {
        let Some(raw) = request_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_request_ids_from_disk(&mut st);
        if let Some(existing) = st.request_ids.entries.get(raw) {
            return Err(CoreError::policy_with_details(
                "DUPLICATE_REQUEST_ID",
                format!(
                    "Action with request_id '{raw}' was already recorded ({:?}); refusing duplicate replay.",
                    existing.state
                ),
                json!({ "request_id": raw, "state": existing.state }),
            ));
        }
        Ok(())
    }

    /// Record a completed `request_id` so retries cannot double-execute a risky action.
    pub fn mark_request_id_executed(&self, request_id: Option<&str>) {
        self.finalize_request_id(request_id, Outcome::Done);
    }

    pub fn record_policy_refusal(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .policy_refusals += 1;
    }

    pub fn policy_refusal_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .policy_refusals
    }

    pub fn is_sensitive_package(&self, pkg: &str) -> bool {
        let lowered = pkg.trim().to_ascii_lowercase();
        if lowered.is_empty() {
            return false;
        }
        self.blocked_prefixes
            .iter()
            .any(|p| lowered == *p || lowered.starts_with(p))
    }

    pub fn check_uri_scheme(&self, uri: &str, confirm_risky: bool) -> CoreResult<()> {
        let trimmed = uri.trim();
        let Some((scheme, _)) = trimmed.split_once(':') else {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid URI (missing scheme): {uri:?}"),
            ));
        };
        let lower = scheme.trim().to_ascii_lowercase();
        if DEFAULT_BLOCKED_URI_SCHEMES.contains(&lower.as_str()) {
            return Err(CoreError::policy_with_details(
                "BLOCKED_URI_SCHEME",
                format!("URI scheme '{lower}:' is blocked by safety policy."),
                json!({ "scheme": lower }),
            ));
        }
        if lower != "http" && lower != "https" && !confirm_risky {
            return Err(CoreError::policy_with_details(
                "BLOCKED_URI_SCHEME",
                format!("Custom URI scheme '{lower}:' requires explicit --confirm-risky approval."),
                json!({ "scheme": lower }),
            ));
        }
        Ok(())
    }

    /// Assess the monotonic `(floor, ceiling)` [`RiskCategory`] and [`RiskLevel`] verdict for an action.
    pub fn assess_action_risk(
        &self,
        action: &str,
        target_package: Option<&str>,
        foreground_packages: &[String],
        target_label: Option<&str>,
    ) -> RiskAssessment {
        let act = action.trim().to_ascii_lowercase();
        if READ_ONLY_ACTIONS.contains(&act.as_str()) {
            return RiskAssessment {
                category: None,
                level: RiskLevel::Allow,
                matched: None,
                package: None,
            };
        }

        // 1. Irreversible destructive actions (factory reset, wipe, delete account, erase all, format):
        //    bounds = (Block, Block) -> ALWAYS Block, non-bypassable even with confirm_risky=true!
        if let Some(lbl) = target_label {
            if let Some(kw) = match_irreversible_destructive_label(lbl) {
                let level = RiskCategory::IrreversibleDestructive
                    .evaluate(RiskLevel::Allow, self.strict_block);
                return RiskAssessment {
                    category: Some(RiskCategory::IrreversibleDestructive),
                    level,
                    matched: Some(kw),
                    package: target_package
                        .map(ToString::to_string)
                        .or_else(|| foreground_packages.first().cloned()),
                };
            }
        }

        // 2. Sensitive financial/banking/wallet/auth package gate via monotonic ladder:
        //    - Exempt escape-only navigation (`home`, `sleep`, `app_switch`) when leaving a
        //      foreground sensitive package (never when targeting a sensitive package directly).
        //    - strict_block=true -> Block (always refused)
        //    - strict_block=false + risky financial/transfer label -> escalates monotonically to Block!
        //    - strict_block=false + non-risky navigation -> floor = Confirm (requires confirm_risky=true)
        let is_escape_action = matches!(act.as_str(), "home" | "sleep" | "app_switch")
            || (act == "press_button"
                && target_label.is_some_and(|l| {
                    matches!(
                        l.trim().to_ascii_lowercase().as_str(),
                        "home" | "sleep" | "app_switch" | "recents" | "overview"
                    )
                }));
        let sensitive_target = target_package.filter(|p| self.is_sensitive_package(p));
        let sensitive_fg = if is_escape_action && sensitive_target.is_none() {
            None
        } else {
            foreground_packages
                .iter()
                .find(|p| self.is_sensitive_package(p))
                .map(String::as_str)
        };
        let sensitive_pkg = sensitive_target.or(sensitive_fg);
        if let Some(pkg) = sensitive_pkg {
            if self.strict_block {
                let level = RiskCategory::FinancialPackage.evaluate(RiskLevel::Allow, true);
                return RiskAssessment {
                    category: Some(RiskCategory::FinancialPackage),
                    level,
                    matched: target_label.and_then(match_financial_action_label),
                    package: Some(pkg.to_string()),
                };
            }
            if let Some(lbl) = target_label {
                if let Some(kw) = match_financial_action_label(lbl) {
                    let level = RiskCategory::Payment.evaluate(RiskLevel::Block, true);
                    return RiskAssessment {
                        category: Some(RiskCategory::Payment),
                        level,
                        matched: Some(kw),
                        package: Some(pkg.to_string()),
                    };
                }
            }
            let level = RiskCategory::FinancialPackage.evaluate(RiskLevel::Allow, false);
            return RiskAssessment {
                category: Some(RiskCategory::FinancialPackage),
                level,
                matched: None,
                package: Some(pkg.to_string()),
            };
        }

        // 3. Risky UI control labels outside sensitive financial packages -> Confirm floor
        if let Some(lbl) = target_label {
            if let Some(kw) = match_risky_label(lbl) {
                let lower_kw = kw.to_ascii_lowercase();
                let cat = if matches!(
                    lower_kw.as_str(),
                    "allow" | "approve" | "허용" | "승인" | "동의"
                ) {
                    RiskCategory::PermissionDialog
                } else {
                    RiskCategory::ExternalSend
                };
                let level = cat.evaluate(RiskLevel::Allow, self.strict_block);
                return RiskAssessment {
                    category: Some(cat),
                    level,
                    matched: Some(kw),
                    package: target_package
                        .map(ToString::to_string)
                        .or_else(|| foreground_packages.first().cloned()),
                };
            }
        }

        RiskAssessment {
            category: None,
            level: RiskLevel::Allow,
            matched: None,
            package: None,
        }
    }

    /// Assess the monotonic `(floor, ceiling)` [`RiskCategory`] and [`RiskLevel`] verdict for an
    /// action, also classifying custom non-`http(s)` URI schemes as at least [`RiskLevel::Confirm`]
    /// (and blocked URI schemes as [`RiskLevel::Block`]).
    pub fn assess_action_risk_with_uri(
        &self,
        action: &str,
        target_package: Option<&str>,
        foreground_packages: &[String],
        target_label: Option<&str>,
        uri: Option<&str>,
    ) -> RiskAssessment {
        let base =
            self.assess_action_risk(action, target_package, foreground_packages, target_label);
        if base.level >= RiskLevel::Block {
            return base;
        }
        let act = action.trim().to_ascii_lowercase();
        if READ_ONLY_ACTIONS.contains(&act.as_str()) {
            return base;
        }
        if let Some(raw_uri) = uri.map(str::trim).filter(|u| !u.is_empty()) {
            if let Some((scheme, _)) = raw_uri.split_once(':') {
                let lower = scheme.trim().to_ascii_lowercase();
                if DEFAULT_BLOCKED_URI_SCHEMES.contains(&lower.as_str()) {
                    return RiskAssessment {
                        category: Some(RiskCategory::ExternalSend),
                        level: RiskLevel::Block,
                        matched: Some(format!("uri_scheme:{lower}")),
                        package: base
                            .package
                            .or_else(|| target_package.map(ToString::to_string))
                            .or_else(|| foreground_packages.first().cloned()),
                    };
                }
                if lower != "http" && lower != "https" && base.level < RiskLevel::Confirm {
                    let level =
                        RiskCategory::ExternalSend.evaluate(RiskLevel::Allow, self.strict_block);
                    return RiskAssessment {
                        category: Some(RiskCategory::ExternalSend),
                        level,
                        matched: Some(format!("uri_scheme:{lower}")),
                        package: base
                            .package
                            .or_else(|| target_package.map(ToString::to_string))
                            .or_else(|| foreground_packages.first().cloned()),
                    };
                }
            }
        }
        base
    }

    /// Evaluate all fail-closed safety gates without advancing the rate-limiter timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn check_action_preflight(
        &self,
        action: &str,
        target_package: Option<&str>,
        foreground_packages: &[String],
        target_label: Option<&str>,
        uri: Option<&str>,
        confirm_risky: bool,
    ) -> CoreResult<()> {
        let act = action.trim().to_ascii_lowercase();
        if READ_ONLY_ACTIONS.contains(&act.as_str()) {
            return Ok(());
        }

        if !self.allow_control {
            return Err(CoreError::policy(
                "CONTROL_DISABLED",
                format!(
                    "Mutating action '{act}' refused in read-only mode. Pass --allow-control or set {CONTROL_ENV_VAR}=1."
                ),
            ));
        }

        if self.is_paused() {
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.pause_reason() }),
            ));
        }

        // Monotonic `(floor, ceiling)` risk ladder evaluation (including custom URI schemes)
        let risk = self.assess_action_risk_with_uri(
            &act,
            target_package,
            foreground_packages,
            target_label,
            uri,
        );
        match risk.category {
            Some(RiskCategory::IrreversibleDestructive) => {
                // Ceiling & floor are both `Block`: NEVER bypassable with confirm_risky=true!
                return Err(CoreError::policy_with_details(
                    "IRREVERSIBLE_ACTION_BLOCKED",
                    format!(
                        "Action '{act}' targets irreversible destructive control ({target_label:?}, matched {:?}); permanently blocked by monotonic safety policy.",
                        risk.matched.as_deref().unwrap_or("")
                    ),
                    json!({
                        "risk_category": RiskCategory::IrreversibleDestructive.as_str(),
                        "risk_level": risk.level.as_str(),
                        "keyword": risk.matched,
                        "package": risk.package,
                    }),
                ));
            }
            Some(RiskCategory::Payment) | Some(RiskCategory::FinancialPackage)
                if risk.package.is_some() =>
            {
                let pkg = risk.package.as_deref().unwrap_or("");
                if risk.level >= RiskLevel::Block {
                    let msg = if self.strict_block {
                        format!(
                            "Package '{pkg}' is blocked by the financial/auth safety policy (strict_block=true)."
                        )
                    } else {
                        format!(
                            "Financial action ({target_label:?}, matched {:?}) inside sensitive package '{pkg}' escalated to non-bypassable Block.",
                            risk.matched.as_deref().unwrap_or("")
                        )
                    };
                    return Err(CoreError::policy_with_details(
                        "BLOCKED_SENSITIVE_APP",
                        msg,
                        json!({
                            "package": pkg,
                            "strict_block": self.strict_block,
                            "risk_category": risk.category.map(RiskCategory::as_str),
                            "risk_level": risk.level.as_str(),
                            "keyword": risk.matched,
                        }),
                    ));
                }
                if risk.level >= RiskLevel::Confirm && !confirm_risky {
                    return Err(CoreError::policy_with_details(
                        "BLOCKED_SENSITIVE_APP",
                        format!(
                            "Package '{pkg}' is protected by the financial/auth safety policy; pass --confirm-risky for non-transactional navigation or pause for human takeover."
                        ),
                        json!({
                            "package": pkg,
                            "strict_block": self.strict_block,
                            "risk_category": risk.category.map(RiskCategory::as_str),
                            "risk_level": risk.level.as_str(),
                        }),
                    ));
                }
            }
            _ => {}
        }

        // Optional `--lock-package <pkg>` fail-closed scope gate
        if let Some(ref locked) = self.lock_package {
            if let Some(pkg) = target_package {
                if !pkg.eq_ignore_ascii_case(locked) {
                    return Err(CoreError::policy_with_details(
                        "OUT_OF_SCOPE_APP",
                        format!("Target package '{pkg}' is outside --lock-package '{locked}'."),
                        json!({ "lock_package": locked, "actual": pkg }),
                    ));
                }
            } else if foreground_packages.is_empty() {
                return Err(CoreError::policy_with_details(
                    "PACKAGE_SCOPE_BLOCKED",
                    format!(
                        "Refusing action '{act}' under --lock-package '{locked}': target and foreground packages are both unknown (fail-closed)."
                    ),
                    json!({ "lock_package": locked }),
                ));
            } else if !foreground_packages
                .iter()
                .any(|p| p.eq_ignore_ascii_case(locked))
            {
                return Err(CoreError::policy_with_details(
                    "OUT_OF_SCOPE_APP",
                    format!(
                        "Foreground packages {foreground_packages:?} are outside --lock-package '{locked}'."
                    ),
                    json!({ "lock_package": locked, "foreground_packages": foreground_packages }),
                ));
            }
        }

        // URI scheme gate: blocked schemes are ALWAYS refused here; custom non-http(s) schemes
        // enforce `BLOCKED_URI_SCHEME` under `ConfirmFlag` when `!confirm_risky`, and flow into
        // the `RiskLevel::Confirm` approval gate below under `BrokerRequired` / `DenyAll`.
        if let Some(u) = uri {
            let allow_custom_to_approval_gate =
                confirm_risky || !matches!(self.approval_mode, ApprovalPolicyMode::ConfirmFlag);
            self.check_uri_scheme(u, allow_custom_to_approval_gate)?;
        }

        // Risky UI label gate (respects safe-label allowlist, word boundaries & ApprovalPolicyMode)
        if risk.level >= RiskLevel::Confirm {
            match self.approval_mode {
                ApprovalPolicyMode::DenyAll => {
                    return Err(CoreError::policy_with_details(
                        "APPROVAL_DENIED_BY_POLICY",
                        format!(
                            "Action '{act}' requires approval ({target_label:?}), which is refused under approval_mode=deny_all."
                        ),
                        json!({
                            "approval_mode": self.approval_mode.as_str(),
                            "keyword": risk.matched,
                            "risk_category": risk.category.map(RiskCategory::as_str),
                            "risk_level": risk.level.as_str(),
                        }),
                    ));
                }
                ApprovalPolicyMode::BrokerRequired => {
                    return Err(CoreError::policy_with_details(
                        "APPROVAL_RECEIPT_REQUIRED",
                        format!(
                            "Action '{act}' targets risky control ({target_label:?}); approval_mode=broker_required requires a verified single-use ApprovalReceipt."
                        ),
                        json!({
                            "approval_mode": self.approval_mode.as_str(),
                            "keyword": risk.matched,
                            "risk_category": risk.category.map(RiskCategory::as_str),
                            "risk_level": risk.level.as_str(),
                        }),
                    ));
                }
                ApprovalPolicyMode::ConfirmFlag => {
                    if !confirm_risky {
                        if let Some(ref kw) = risk.matched {
                            return Err(CoreError::policy_with_details(
                                "APPROVAL_REQUIRED",
                                format!(
                                    "Action '{act}' targets risky control ({target_label:?}, matched '{kw}'); pass --confirm-risky to proceed."
                                ),
                                json!({
                                    "keyword": kw,
                                    "risk_category": risk.category.map(RiskCategory::as_str),
                                    "risk_level": risk.level.as_str(),
                                }),
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Enforce and advance the minimum-interval rate limiter independently of preflight checks
    /// (used when receipt-verified actions bypass the preflight `APPROVAL_RECEIPT_REQUIRED` early return).
    pub fn enforce_rate_limit(&self) -> CoreResult<()> {
        if self.min_action_interval_ms > 0.0 {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(prev) = st.last_action_at {
                let elapsed_ms = prev.elapsed().as_secs_f64() * 1000.0;
                if elapsed_ms < self.min_action_interval_ms {
                    return Err(CoreError::policy_with_details(
                        "RATE_LIMITED",
                        format!(
                            "Actions too fast ({elapsed_ms:.1}ms < {:.1}ms minimum interval).",
                            self.min_action_interval_ms
                        ),
                        json!({
                            "elapsed_ms": (elapsed_ms * 10.0).round() / 10.0,
                            "min_action_interval_ms": self.min_action_interval_ms,
                        }),
                    ));
                }
            }
            st.last_action_at = Some(now);
        }
        Ok(())
    }

    /// Evaluate all fail-closed safety gates (and rate limiter) before executing an action.
    #[allow(clippy::too_many_arguments)]
    pub fn check_action(
        &self,
        action: &str,
        target_package: Option<&str>,
        foreground_packages: &[String],
        target_label: Option<&str>,
        uri: Option<&str>,
        confirm_risky: bool,
    ) -> CoreResult<()> {
        let act = action.trim().to_ascii_lowercase();
        if READ_ONLY_ACTIONS.contains(&act.as_str()) {
            return Ok(());
        }

        self.check_action_preflight(
            &act,
            target_package,
            foreground_packages,
            target_label,
            uri,
            confirm_risky,
        )?;

        self.enforce_rate_limit()
    }

    /// Record an audit entry to `0600` `audit.jsonl`, strictly redacting raw `text`/`labels`/`pairing_code`.
    pub fn record_audit(
        &self,
        action: &str,
        params: &Value,
        outcome: &str,
        ok: bool,
        error: Option<&str>,
    ) {
        self.record_audit_with_risk(action, params, outcome, ok, error, None, RiskLevel::Allow);
    }

    /// Record a redacted audit entry including monotonic `risk_category` & `risk_level`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_with_risk(
        &self,
        action: &str,
        params: &Value,
        outcome: &str,
        ok: bool,
        error: Option<&str>,
        risk_category: Option<RiskCategory>,
        risk_level: RiskLevel,
    ) {
        let Some(ref path) = self.audit_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = ensure_private_dir(parent);
        }
        let redacted = redact_audit_value(params);
        let entry = json!({
            "ts": Utc::now().to_rfc3339(),
            "action": action,
            "ok": ok,
            "outcome": outcome,
            "error": error,
            "risk_category": risk_category.map(RiskCategory::as_str),
            "risk_level": risk_level.as_str(),
            "params": redacted,
        });
        if let Ok(mut line) = serde_json::to_string(&entry) {
            line.push('\n');
            if std::fs::symlink_metadata(path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return;
            }
            if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) >= MAX_AUDIT_FILE_BYTES {
                let rotated = path.with_extension("jsonl.1");
                if !std::fs::symlink_metadata(&rotated)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let _ = std::fs::rename(path, &rotated);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &rotated,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                }
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(path) {
                let _ = f.write_all(line.as_bytes());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
}

fn redact_audit_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "text"
                        | "password"
                        | "pin"
                        | "otp"
                        | "secret"
                        | "pairing_code"
                        | "approval_token"
                        | "approval_receipt"
                        | "receipt"
                        | "mac_b64url"
                        | "passkey_assertion"
                        | "signature_b64url"
                        | "authenticator_data_b64url"
                        | "client_data_json_b64url"
                        | "token"
                        | "session_key"
                        | "uri"
                        | "selector"
                        | "until"
                        | "label"
                        | "key"
                        | "code"
                        | "args"
                ) {
                    // Of typed text not even the length is kept.
                    if !matches!(
                        lower.as_str(),
                        "text" | "password" | "pin" | "otp" | "secret"
                    ) {
                        let len = v
                            .as_str()
                            .map(|s| s.chars().count())
                            .unwrap_or_else(|| v.to_string().chars().count());
                        out.insert(format!("{k}_len"), Value::Number(len.into()));
                    }
                    out.insert(k.clone(), Value::String("<REDACTED>".into()));
                } else if lower == "labels" {
                    let count = v.as_array().map(|a| a.len()).unwrap_or(0);
                    out.insert("labels_count".into(), Value::Number(count.into()));
                } else {
                    out.insert(k.clone(), redact_audit_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_audit_value).collect()),
        Value::String(s) => Value::String(
            crate::privacy::redact_text(
                s,
                false,
                crate::privacy::RedactionMode::Irreversible,
                None,
            )
            .0,
        ),
        other => other.clone(),
    }
}

/// Minimum distinct/matched single-digit AX nodes to flag a capture-proof hidden secure keypad.
pub const HIDDEN_KEYPAD_MIN_DIGITS: usize = 9;

/// Structured inspection report for capture-proof hidden/scrambled secure keypad detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenKeypadDetection {
    pub detected: bool,
    pub matched_digit_count: usize,
    pub distinct_digits: Vec<char>,
    pub matched_element_refs: Vec<String>,
    pub reason: String,
}

fn is_single_ascii_digit(raw: &str) -> Option<char> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let ch = chars.next()?;
    if chars.next().is_none() && ch.is_ascii_digit() {
        Some(ch)
    } else {
        None
    }
}

fn has_hidden_or_secure_keypad_marker(node: &AxNode) -> bool {
    const MARKER_PATTERNS: &[&str] = &[
        "not_in_screenshot",
        "not-in-screenshot",
        "notinscreenshot",
        "capture_protected",
        "hidden_from_capture",
        "not_visible_in_screenshot",
        "secure_keypad",
        "secure-keypad",
        "securekeypad",
        "secure_keyboard",
        "securekeyboard",
        "passcode",
        "pinpad",
        "pin_pad",
        "transkey",
        "nfilter",
        "xkeypad",
        "touchen",
        "mvaccine",
        "sec_keypad",
    ];

    if node.password {
        return true;
    }

    if node.bounds.width <= 0 || node.bounds.height <= 0 {
        return true;
    }

    for field in [
        node.class_name.as_str(),
        node.role.as_str(),
        node.resource_id.as_str(),
        node.state_desc.as_str(),
        node.role_desc.as_str(),
        node.web_role.as_str(),
    ] {
        let lower = field.trim().to_ascii_lowercase();
        if !lower.is_empty() && MARKER_PATTERNS.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }

    false
}

/// Inspect Android [`AxNode`] elements for a hidden or scrambled secure numeric keypad.
pub fn inspect_hidden_secure_keypad(elements: &[AxNode]) -> HiddenKeypadDetection {
    let mut matched_element_refs = Vec::new();
    let mut distinct_digits = Vec::new();

    for (idx, el) in elements.iter().enumerate() {
        let digit = is_single_ascii_digit(&el.label)
            .or_else(|| is_single_ascii_digit(&el.text))
            .or_else(|| is_single_ascii_digit(&el.content_desc))
            .or_else(|| is_single_ascii_digit(&el.hint));
        let Some(d) = digit else {
            continue;
        };
        if !has_hidden_or_secure_keypad_marker(el) {
            continue;
        }
        let id = el
            .element_ref
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if !el.resource_id.is_empty() {
                    el.resource_id.clone()
                } else {
                    format!("idx:{idx}")
                }
            });
        matched_element_refs.push(id);
        if !distinct_digits.contains(&d) {
            distinct_digits.push(d);
        }
    }
    distinct_digits.sort_unstable();

    let matched_digit_count = matched_element_refs.len();
    let detected = matched_digit_count >= HIDDEN_KEYPAD_MIN_DIGITS;
    let reason = if detected {
        format!(
            "Detected hidden/secure numeric keypad ({matched_digit_count} protected single-digit AX keys)."
        )
    } else {
        "no_hidden_secure_keypad".to_string()
    };

    HiddenKeypadDetection {
        detected,
        matched_digit_count,
        distinct_digits,
        matched_element_refs,
        reason,
    }
}

/// Gate rejecting automation when a hidden or scrambled secure numeric keypad is present.
pub fn detect_hidden_secure_keypad(elements: &[AxNode]) -> CoreResult<()> {
    let report = inspect_hidden_secure_keypad(elements);
    if report.detected {
        return Err(CoreError::policy_with_details(
            "HIDDEN_KEYPAD_BLOCKED",
            format!(
                "Refusing automation on hidden/secure keypad ({} protected digit keys detected).",
                report.matched_digit_count
            ),
            json!({
                "matched_digit_count": report.matched_digit_count,
                "distinct_digits": report.distinct_digits,
                "matched_element_refs": report.matched_element_refs,
            }),
        ));
    }
    Ok(())
}

/// Default blocked launcher app labels — intentionally empty by default to preserve agent autonomy.
pub const DEFAULT_SENSITIVE_APP_NAMES: &[&str] = &[];

/// Guard blocking Home Screen / launcher icon taps targeting explicitly user-blocked apps.
#[derive(Debug, Clone)]
pub struct BlockedAppTapGuard {
    pub blocked_package_prefixes: Vec<String>,
    pub sensitive_app_names: Vec<String>,
}

impl Default for BlockedAppTapGuard {
    fn default() -> Self {
        Self {
            blocked_package_prefixes: DEFAULT_BLOCKED_PACKAGE_PREFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            sensitive_app_names: DEFAULT_SENSITIVE_APP_NAMES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl BlockedAppTapGuard {
    pub fn from_policy(policy: &ControlPolicy) -> Self {
        Self {
            blocked_package_prefixes: policy.blocked_prefixes.clone(),
            sensitive_app_names: DEFAULT_SENSITIVE_APP_NAMES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }

    fn normalize_launcher_label(raw: &str) -> String {
        let normalized_unicode = normalize_for_matching(raw);
        let trimmed = normalized_unicode.trim();
        let base = trimmed
            .split([',', '(', '·', '\n'])
            .next()
            .unwrap_or(trimmed)
            .trim();
        base.to_lowercase()
    }

    /// Returns `true` if `pkg` is a known Android launcher / home screen package.
    pub fn is_launcher_package(pkg: &str) -> bool {
        let lower = pkg.trim().to_ascii_lowercase();
        lower.contains("launcher")
            || lower.contains("homescreen")
            || lower == "com.miui.home"
            || lower == "com.sec.android.app.launcher"
            || lower == "com.google.android.apps.nexuslauncher"
    }

    /// Returns `true` if `label` matches a blocked sensitive/financial app name or package prefix.
    pub fn is_blocked_app_launcher_label(&self, label: &str) -> bool {
        self.match_blocked_target(Some(label), None).is_some()
    }

    /// Return the matched blocked rule if `target_package` or `target_label` refers to a blocked app.
    pub fn match_blocked_target(
        &self,
        target_label: Option<&str>,
        target_package: Option<&str>,
    ) -> Option<String> {
        if let Some(pkg) = target_package.map(str::trim).filter(|s| !s.is_empty()) {
            let lower = pkg.to_ascii_lowercase();
            for prefix in &self.blocked_package_prefixes {
                if lower.starts_with(&prefix.to_ascii_lowercase()) {
                    return Some(prefix.clone());
                }
            }
        }
        if let Some(lbl) = target_label.map(str::trim).filter(|s| !s.is_empty()) {
            let normalized_full = normalize_for_matching(lbl).trim().to_lowercase();
            for prefix in &self.blocked_package_prefixes {
                if normalized_full.starts_with(&prefix.to_ascii_lowercase()) {
                    return Some(prefix.clone());
                }
            }
            let normalized = Self::normalize_launcher_label(lbl);
            for name in &self.sensitive_app_names {
                let rule = normalize_for_matching(name).trim().to_lowercase();
                if !rule.is_empty() && (normalized == rule || normalized_full == rule) {
                    return Some(name.clone());
                }
            }
        }
        None
    }

    /// Block taps on launcher/home-screen icons whose label or package matches a blocked financial/sensitive app.
    pub fn check_launcher_tap_blocked(
        &self,
        foreground_package: Option<&str>,
        target_label: Option<&str>,
        target_package: Option<&str>,
    ) -> CoreResult<()> {
        let is_launcher = match foreground_package.map(str::trim).filter(|s| !s.is_empty()) {
            None => true,
            Some(pkg) => Self::is_launcher_package(pkg),
        };
        if !is_launcher {
            return Ok(());
        }
        if let Some(matched) = self.match_blocked_target(target_label, target_package) {
            return Err(CoreError::policy_with_details(
                "BLOCKED_APP_LAUNCHER_TAP",
                format!(
                    "Refusing launcher/home-screen icon tap targeting blocked sensitive/financial app (matched {matched:?})."
                ),
                json!({
                    "surface": "launcher",
                    "foreground_package": foreground_package,
                    "target_label": target_label,
                    "target_package": target_package,
                    "matched_rule": matched,
                }),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_read_only_financial_scope_uri_and_audit_redaction() {
        let tmp = tempfile::tempdir().unwrap();
        let ro = ControlPolicy::from_flags(false, false, false, None, Some(tmp.path()));
        assert_eq!(
            ro.check_action("tap", None, &[], None, None, false)
                .unwrap_err()
                .code(),
            "CONTROL_DISABLED"
        );

        // Default policy has no hardcoded app blocklist (autonomy by default);
        // user opt-in blocked_prefixes still enforces BLOCKED_SENSITIVE_APP.
        let rw_default = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()));
        assert!(
            rw_default
                .check_action(
                    "launch_app",
                    Some("viva.republica.toss"),
                    &[],
                    None,
                    None,
                    false
                )
                .is_ok()
        );

        let rw = ControlPolicy::from_flags(
            true,
            true,
            false,
            Some("com.android.settings".into()),
            Some(tmp.path()),
        )
        .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
        assert_eq!(
            rw.check_action(
                "launch_app",
                Some("viva.republica.toss"),
                &[],
                None,
                None,
                true
            )
            .unwrap_err()
            .code(),
            "BLOCKED_SENSITIVE_APP"
        );
        assert_eq!(
            rw.check_action(
                "tap",
                None,
                &["com.android.chrome".into()],
                None,
                None,
                false
            )
            .unwrap_err()
            .code(),
            "OUT_OF_SCOPE_APP"
        );
        assert_eq!(
            rw.check_action(
                "launch_app",
                Some("com.android.settings"),
                &[],
                None,
                Some("supertoss://send"),
                false
            )
            .unwrap_err()
            .code(),
            "BLOCKED_URI_SCHEME"
        );
        assert_eq!(rw.resume(false).unwrap_err().code(), "OPERATOR_ONLY");

        rw.record_audit(
            "type_text",
            &json!({"text": "비밀번호1234"}),
            "done",
            true,
            None,
        );
        let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
        assert!(!audit.contains("비밀번호1234"));
        assert!(audit.contains("<REDACTED>"));
    }

    fn mk_node(
        pkg: &str,
        cls: &str,
        text: &str,
        desc: &str,
        rid: &str,
        bounds: (i32, i32, i32, i32),
        clickable: bool,
    ) -> AxNode {
        let (x1, y1, x2, y2) = bounds;
        let label = if !text.is_empty() {
            text.to_string()
        } else {
            desc.to_string()
        };
        AxNode {
            element_ref: None,
            index: 0,
            package: pkg.into(),
            class_name: cls.into(),
            role: agent_android_protocol::normalize_role(cls),
            text: text.into(),
            content_desc: desc.into(),
            label,
            resource_id: rid.into(),
            hint: String::new(),
            bounds: agent_android_protocol::AxBounds::new(x1, y1, x2 - x1, y2 - y1),
            clickable,
            long_clickable: false,
            enabled: true,
            focused: false,
            selected: false,
            checked: false,
            scrollable: false,
            password: false,
            depth: 0,
            child_count: 0,
            ..Default::default()
        }
    }

    #[test]
    fn safe_labels_and_tap_scope_prevent_false_positives_while_blocking_real_risks() {
        let root = mk_node(
            "com.android.settings",
            "android.widget.FrameLayout",
            "",
            "",
            "",
            (0, 0, 1080, 2340),
            false,
        );

        // 1. Settings search bar: tapping "검색" passes; tapping sibling "음성 검색" (mic) blocks!
        let plate = mk_node(
            "com.android.settings",
            "android.widget.LinearLayout",
            "",
            "",
            "com.android.settings:id/search_plate",
            (28, 2128, 1052, 2266),
            true,
        );
        let search_txt = mk_node(
            "com.android.settings",
            "android.widget.TextView",
            "검색",
            "",
            "com.android.settings:id/search_src_text",
            (90, 2160, 720, 2232),
            false,
        );
        let voice_btn = mk_node(
            "com.android.settings",
            "android.widget.ImageView",
            "",
            "음성 검색",
            "com.android.settings:id/search_voice_btn",
            (740, 2150, 846, 2244),
            true,
        );
        let nodes = vec![root.clone(), plate, search_txt.clone(), voice_btn.clone()];
        assert!(inspect_tap_risk(&nodes, 300, 2190, Some(&search_txt)).is_none());
        assert!(inspect_tap_risk(&nodes, 790, 2190, Some(&voice_btn)).is_some());

        // 2. Safe labels pass ("검색창 지우기", "허용 안 함"); "허용" blocks
        assert!(is_safe_label("검색창 지우기"));
        assert!(is_safe_label("허용 안 함"));
        assert!(match_risky_label("검색창 지우기").is_none());
        assert!(match_risky_label("허용 안 함").is_none());
        assert!(match_risky_label("허용").is_some());

        // 3. Icon inside a "결제하기" clickable container blocks even though icon itself has no text
        let pay_box = mk_node(
            "com.example.shop",
            "android.widget.LinearLayout",
            "",
            "",
            "",
            (100, 1900, 980, 2050),
            true,
        );
        let pay_icon = mk_node(
            "com.example.shop",
            "android.widget.ImageView",
            "",
            "",
            "",
            (120, 1920, 220, 2030),
            false,
        );
        let pay_txt = mk_node(
            "com.example.shop",
            "android.widget.TextView",
            "결제하기",
            "",
            "",
            (400, 1940, 700, 2010),
            false,
        );
        let pay_nodes = vec![root.clone(), pay_box, pay_icon.clone(), pay_txt];
        let risk = inspect_tap_risk(&pay_nodes, 170, 1970, Some(&pay_icon)).unwrap();
        assert_eq!(risk.kind, "risky_label");

        // 4. Settings Switch toggle blocks without confirm_risky
        let sw = mk_node(
            "com.android.settings",
            "android.widget.Switch",
            "",
            "",
            "android:id/switch_widget",
            (900, 900, 1040, 980),
            true,
        );
        let sw_nodes = vec![root, sw.clone()];
        let sw_risk = inspect_tap_risk(&sw_nodes, 970, 940, Some(&sw)).unwrap();
        assert_eq!(sw_risk.kind, "settings_toggle");
    }

    #[test]
    fn risk_ladder_idempotency_persistent_pause_and_area_sensitive_detection() {
        // 1. Monotonic risk ladder floor/ceiling cannot be weakened
        assert_eq!(
            RiskCategory::Payment.evaluate(RiskLevel::Allow, false),
            RiskLevel::TakeOver
        );
        assert_eq!(
            RiskCategory::Payment.evaluate(RiskLevel::Allow, true),
            RiskLevel::Block
        );
        assert_eq!(
            RiskCategory::IrreversibleDestructive.evaluate(RiskLevel::Allow, false),
            RiskLevel::Block
        );

        // 2. Persistent pause.json survives across separate ControlPolicy instances
        let tmp = tempfile::tempdir().unwrap();
        let p1 = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()));
        let p2 = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()));
        p1.pause(Some("manual banking".into()));
        assert!(p2.is_paused());
        assert_eq!(p2.pause_reason().as_deref(), Some("manual banking"));
        p2.resume(true).unwrap();
        assert!(!p1.is_paused());

        // 3. request_id idempotency rejects duplicate replay
        assert!(p1.check_request_id(Some("req-pay-1")).is_ok());
        p1.mark_request_id_executed(Some("req-pay-1"));
        assert_eq!(
            p1.check_request_id(Some("req-pay-1")).unwrap_err().code(),
            "DUPLICATE_REQUEST_ID"
        );

        // 4. 15% screen-area sensitive app detection catches opt-in split-screen app, ignores tiny handle
        let p_opt_in = p1.clone().with_blocked_prefixes(vec![
            "com.samsung.android.spay".into(),
            "viva.republica.toss".into(),
        ]);
        let tiny_handle = AxNode {
            package: "com.samsung.android.spay".into(),
            bounds: agent_android_protocol::AxBounds::new(300, 2360, 480, 40), // < 1%
            ..Default::default()
        };
        let split_bank = AxNode {
            package: "viva.republica.toss".into(),
            bounds: agent_android_protocol::AxBounds::new(0, 1200, 1080, 1200), // 50%
            ..Default::default()
        };
        assert!(
            sensitive_packages_by_area(
                &p1,
                &[tiny_handle.clone(), split_bank.clone()],
                1080,
                2400,
                0.15
            )
            .is_empty()
        );
        let hits =
            sensitive_packages_by_area(&p_opt_in, &[tiny_handle, split_bank], 1080, 2400, 0.15);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "viva.republica.toss");
    }

    #[test]
    fn monotonic_risk_ladder_blocks_irreversible_and_financial_transfers_even_with_confirm_risky() {
        let tmp = tempfile::tempdir().unwrap();
        // strict_block = false, allow_control = true
        let mut p = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()));
        p.min_action_interval_ms = 0.0;

        // 1. Irreversible destructive actions are ALWAYS blocked even when confirm_risky = true!
        for label in [
            "Factory reset",
            "Erase all data",
            "Delete account",
            "Wipe data",
            "공장 초기화",
            "회원 탈퇴",
        ] {
            let err = p
                .check_action(
                    "tap",
                    Some("com.android.settings"),
                    &["com.android.settings".into()],
                    Some(label),
                    None,
                    true,
                )
                .unwrap_err();
            assert_eq!(
                err.code(),
                "IRREVERSIBLE_ACTION_BLOCKED",
                "Expected IRREVERSIBLE_ACTION_BLOCKED for {label:?}"
            );
        }

        // 2. Opt-in blocked package + risky transfer/pay/confirm label escalates monotonically to Block
        //    even when strict_block=false AND confirm_risky=true!
        let p_opt_in = p
            .clone()
            .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
        for label in ["Transfer", "Pay now", "Confirm", "송금하기", "결제", "출금"] {
            let err = p_opt_in
                .check_action(
                    "tap",
                    None,
                    &["viva.republica.toss".into()],
                    Some(label),
                    None,
                    true,
                )
                .unwrap_err();
            assert_eq!(
                err.code(),
                "BLOCKED_SENSITIVE_APP",
                "Expected non-bypassable BLOCKED_SENSITIVE_APP for opt-in blocked+{label:?}"
            );
        }

        // 3. Non-risky navigation inside opt-in blocked package when strict_block=false:
        //    requires confirm_risky=true (floor = Confirm), passes with confirm_risky=true
        let nav_err = p_opt_in
            .check_action(
                "tap",
                None,
                &["viva.republica.toss".into()],
                Some("Home"),
                None,
                false,
            )
            .unwrap_err();
        assert_eq!(nav_err.code(), "BLOCKED_SENSITIVE_APP");
        assert!(
            p_opt_in
                .check_action(
                    "tap",
                    None,
                    &["viva.republica.toss".into()],
                    Some("Home"),
                    None,
                    true,
                )
                .is_ok()
        );

        // 4. Normal safe tap outside financial packages passes cleanly without confirm_risky!
        assert!(
            p.check_action(
                "tap",
                Some("com.android.settings"),
                &["com.android.settings".into()],
                Some("Display"),
                None,
                false,
            )
            .is_ok()
        );

        // 5. Audit log records risk_category & risk_level alongside secret redaction
        p.record_audit_with_risk(
            "tap",
            &json!({ "text": "secret123", "label": "Factory reset" }),
            "not_sent",
            false,
            Some("IRREVERSIBLE_ACTION_BLOCKED"),
            Some(RiskCategory::IrreversibleDestructive),
            RiskLevel::Block,
        );
        let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("\"risk_category\":\"irreversible_destructive\""));
        assert!(audit.contains("\"risk_level\":\"block\""));
        assert!(!audit.contains("secret123"));
    }

    #[test]
    fn persisted_request_id_nfkc_escape_under_strict_block_and_12px_margin() {
        let tmp = tempfile::tempdir().unwrap();
        let p1 = ControlPolicy::from_flags(true, true, false, None, Some(tmp.path()));

        // 1. Atomic request_id reservation survives across instances; NotSent releases; UnknownRecorded blocks replay
        assert!(p1.reserve_request_id(Some("req-1"), "sha-a").unwrap());
        assert_eq!(
            p1.reserve_request_id(Some("req-1"), "sha-a")
                .unwrap_err()
                .code(),
            "DUPLICATE_REQUEST_ID"
        );
        p1.finalize_request_id(Some("req-1"), Outcome::NotSent);
        // Released on NotSent -> can re-reserve cleanly
        assert!(p1.reserve_request_id(Some("req-1"), "sha-a").unwrap());
        p1.finalize_request_id(Some("req-1"), Outcome::Unknown);
        // Fresh ControlPolicy reads persisted request_ids.json -> UnknownRecorded blocks replay!
        let p2 = ControlPolicy::from_flags(true, true, false, None, Some(tmp.path()));
        assert_eq!(
            p2.reserve_request_id(Some("req-1"), "sha-a")
                .unwrap_err()
                .code(),
            "DUPLICATE_REQUEST_ID"
        );

        // 2. NFKC + zero-width obfuscated destructive/risky labels still caught
        assert!(match_irreversible_destructive_label("Ｆａｃｔｏｒｙ\u{200B} reset").is_some());
        assert!(match_risky_label("Start free trial").is_some());
        assert!(match_risky_label("정기결제").is_some());

        // 3. Default policy has no hardcoded app blocklist; opt-in prefixes + strict_block exempts escape-only `home`
        assert!(!p1.is_sensitive_package("com.1password.android"));
        assert!(!p1.is_sensitive_package("com.samsung.android.samsungpay"));
        let p_opt_in = p1.clone().with_blocked_prefixes(vec![
            "com.1password.".into(),
            "com.samsung.android.samsungpay".into(),
            "kr.or.kftc.".into(),
            "viva.republica.toss".into(),
        ]);
        assert!(p_opt_in.is_sensitive_package("com.1password.android"));
        assert!(p_opt_in.is_sensitive_package("com.samsung.android.samsungpay"));
        assert!(p_opt_in.is_sensitive_package("kr.or.kftc.fido.lnk.lnk_app"));
        assert!(
            p_opt_in
                .check_action(
                    "home",
                    None,
                    &["viva.republica.toss".into()],
                    None,
                    None,
                    false
                )
                .is_ok()
        );

        // 4. 12px safety hitbox margin catches tap 8px outside "Pay now" button + returns scope packages
        let root = mk_node(
            "com.example.shop",
            "android.widget.FrameLayout",
            "",
            "",
            "",
            (0, 0, 1080, 2400),
            false,
        );
        let pay_btn = mk_node(
            "com.samsung.android.samsungpay",
            "android.widget.Button",
            "Pay now",
            "",
            "",
            (400, 1800, 680, 1900),
            true,
        );
        let (risk, pkgs) = inspect_tap_risk_with_packages(&[root, pay_btn], 392, 1850, None);
        assert!(risk.is_some());
        assert!(pkgs.iter().any(|p| p == "com.samsung.android.samsungpay"));

        // 5. checkable Settings node detected as toggle
        let mut chk = mk_node(
            "com.android.settings",
            "android.widget.LinearLayout",
            "NFC",
            "",
            "",
            (100, 500, 900, 600),
            true,
        );
        chk.checkable = true;
        assert!(is_settings_toggle_node(&chk));
    }

    #[test]
    fn lock_package_fails_closed_when_both_target_and_foreground_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let locked = ControlPolicy::from_flags(
            true,
            false,
            false,
            Some("com.example.allowed".into()),
            Some(tmp.path()),
        );
        let err = locked
            .check_action("tap", None, &[], None, None, false)
            .unwrap_err();
        assert_eq!(err.code(), "PACKAGE_SCOPE_BLOCKED");
    }

    #[test]
    fn blocked_app_tap_guard_blocks_korean_and_global_banking_on_launcher() {
        // Default guard is empty (no hardcoded financial/banking launcher blocks).
        let default_guard = BlockedAppTapGuard::default();
        assert!(default_guard.blocked_package_prefixes.is_empty());
        assert!(default_guard.sensitive_app_names.is_empty());
        assert!(
            default_guard
                .check_launcher_tap_blocked(
                    Some("com.google.android.apps.nexuslauncher"),
                    Some("토스"),
                    Some("viva.republica.toss"),
                )
                .is_ok()
        );

        // Explicit user-configured guard blocks configured package prefixes and app names.
        let guard = BlockedAppTapGuard {
            blocked_package_prefixes: vec!["viva.republica.toss".into(), "com.kakaobank.".into()],
            sensitive_app_names: vec!["토스".into(), "toss".into(), "카카오뱅크".into()],
        };
        for (label, pkg) in [
            ("토스", None),
            ("토스, 알림 3개", None),
            ("Toss (2)", None),
            ("카카오뱅크", None),
            ("Custom Icon", Some("viva.republica.toss")),
            ("Custom Bank", Some("com.kakaobank.channel")),
        ] {
            let err = guard
                .check_launcher_tap_blocked(
                    Some("com.google.android.apps.nexuslauncher"),
                    Some(label),
                    pkg,
                )
                .unwrap_err();
            assert_eq!(err.code(), "BLOCKED_APP_LAUNCHER_TAP");
        }

        // Safe app on launcher is allowed
        assert!(
            guard
                .check_launcher_tap_blocked(
                    Some("com.google.android.apps.nexuslauncher"),
                    Some("Settings"),
                    Some("com.android.settings"),
                )
                .is_ok()
        );
    }

    #[test]
    fn hidden_keypad_detection_blocks_9_protected_digits_and_allows_normal_calculator() {
        let normal_calc: Vec<AxNode> = ('0'..='9')
            .map(|d| {
                mk_node(
                    "com.google.android.calculator",
                    "android.widget.Button",
                    &d.to_string(),
                    "",
                    &format!("digit_{d}"),
                    (100, 100, 200, 200),
                    true,
                )
            })
            .collect();
        assert!(detect_hidden_secure_keypad(&normal_calc).is_ok());

        let hidden_pad: Vec<AxNode> = ('0'..='9')
            .map(|d| {
                let mut n = mk_node(
                    "com.example.bank",
                    "com.example.TransKeyButton",
                    &d.to_string(),
                    "",
                    "secure_keypad_btn",
                    (100, 100, 200, 200),
                    true,
                );
                n.password = true;
                n
            })
            .collect();
        let err = detect_hidden_secure_keypad(&hidden_pad).unwrap_err();
        assert_eq!(err.code(), "HIDDEN_KEYPAD_BLOCKED");
    }

    #[test]
    fn audit_log_rejects_symlinks_sets_0600_and_redacts_sensitive_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()));
        policy.record_audit_with_risk(
            "launch_uri",
            &json!({
                "uri": "https://secret.example/token=123",
                "selector": "text=my_pin",
                "code": "123456",
                "args": {"secret": "abc"},
                "pairing_code": "654321",
                "approval_token": "apr_xyz",
                "token": "tok_abc",
            }),
            "done",
            true,
            None,
            None,
            RiskLevel::Allow,
        );
        let audit_path = tmp.path().join("audit.jsonl");
        let content = std::fs::read_to_string(&audit_path).unwrap();
        for needle in [
            "https://secret",
            "my_pin",
            "123456",
            "654321",
            "apr_xyz",
            "tok_abc",
        ] {
            assert!(!content.contains(needle), "audit.jsonl leaked {needle}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Symlink audit.jsonl must be rejected without writing to target
        #[cfg(unix)]
        {
            let target = tmp.path().join("outside.txt");
            std::fs::write(&target, "untouched").unwrap();
            std::fs::remove_file(&audit_path).unwrap();
            std::os::unix::fs::symlink(&target, &audit_path).unwrap();
            policy.record_audit_with_risk(
                "tap",
                &json!({"x": 1}),
                "done",
                true,
                None,
                None,
                RiskLevel::Allow,
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        }
    }

    #[test]
    fn approval_policy_mode_parses_env_values_and_fails_closed_on_unknown() {
        assert_eq!(
            ApprovalPolicyMode::from_env_value(None),
            ApprovalPolicyMode::ConfirmFlag
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("")),
            ApprovalPolicyMode::ConfirmFlag
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("   ")),
            ApprovalPolicyMode::ConfirmFlag
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("confirm_flag")),
            ApprovalPolicyMode::ConfirmFlag
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("Confirm")),
            ApprovalPolicyMode::ConfirmFlag
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("strict")),
            ApprovalPolicyMode::BrokerRequired
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("broker_required")),
            ApprovalPolicyMode::BrokerRequired
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("BROKER-REQUIRED")),
            ApprovalPolicyMode::BrokerRequired
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("deny_all")),
            ApprovalPolicyMode::DenyAll
        );
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("lockdown")),
            ApprovalPolicyMode::DenyAll
        );
        // Any unrecognized non-empty setting fails closed to DenyAll.
        assert_eq!(
            ApprovalPolicyMode::from_env_value(Some("typo_mode")),
            ApprovalPolicyMode::DenyAll
        );
        assert_eq!(ApprovalPolicyMode::parse("nonsense"), None);
    }

    #[test]
    fn evaluate_risky_action_gate_enforces_modes_receipts_replay_epoch_and_package() {
        use crate::approval::{ApprovalDecisionKind, approval_action_digest};
        use crate::error::EXIT_POLICY;

        let broker = ApprovalBroker::new("agent-android.local");
        let now_ms = 1_700_000_000_000u64;
        let args = json!({ "action": "tap", "label": "Send" });
        let pkg = "com.example.chat";
        let epoch = 7u64;

        let mint_receipt = |target_pkg: &str, mint_epoch: u64| {
            let card = broker.request_approval_at(
                "sess-1",
                "dev-1",
                "lease-1",
                "tap",
                &args,
                "Send message",
                Some(60),
                false,
                now_ms,
            );
            let digest = approval_action_digest(&card.binding, target_pkg);
            broker
                .decide_at(
                    &card.card_id,
                    ApprovalDecisionKind::AllowOnce,
                    "operator",
                    None,
                    now_ms + 500,
                )
                .unwrap();
            let receipt = broker
                .issue_receipt_for_card_at(&card.card_id, target_pkg, mint_epoch, now_ms + 1_000)
                .unwrap();
            (receipt, digest)
        };

        // 1. ConfirmFlag mode: confirm=false refused, confirm=true allowed
        let (rcpt1, digest1) = mint_receipt(pkg, epoch);
        let err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::ConfirmFlag,
            false,
            Some(&broker),
            None,
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        let ok_flag = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::ConfirmFlag,
            true,
            Some(&broker),
            None,
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap();
        assert_eq!(ok_flag, RiskyActionGateOutcome::AllowedByConfirmFlag);

        // 2. ConfirmFlag with forged receipt MUST fail closed even when confirm=true
        let mut forged = rcpt1.clone();
        forged.mac_b64url = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        let err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::ConfirmFlag,
            true,
            Some(&broker),
            Some(&forged),
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_RECEIPT_FORGED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // 3. BrokerRequired refuses bare confirm=true and missing broker
        let err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            true,
            Some(&broker),
            None,
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        let err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            true,
            None,
            Some(&rcpt1),
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_BROKER_REQUIRED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // 4. BrokerRequired accepts authentic single-use receipt, then rejects replay
        let outcome = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt1),
            &digest1,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap();
        match outcome {
            RiskyActionGateOutcome::AllowedByReceipt(verified) => {
                assert_eq!(verified.receipt_id(), rcpt1.receipt_id);
                assert_eq!(verified.package(), pkg);
                assert_eq!(verified.control_epoch(), epoch);
            }
            other => panic!("expected AllowedByReceipt, got {other:?}"),
        }

        let replay_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt1),
            &digest1,
            pkg,
            epoch,
            now_ms + 2_100,
        )
        .unwrap_err();
        assert_eq!(replay_err.code(), "APPROVAL_RECEIPT_REPLAYED");
        assert_eq!(replay_err.exit_code(), EXIT_POLICY);

        // 5. Rejects control_epoch mismatch
        let (rcpt_epoch, digest_epoch) = mint_receipt(pkg, epoch);
        let epoch_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt_epoch),
            &digest_epoch,
            pkg,
            epoch + 1,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(epoch_err.code(), "APPROVAL_RECEIPT_EPOCH_MISMATCH");
        assert_eq!(epoch_err.exit_code(), EXIT_POLICY);

        // 6. Rejects package mismatch and action digest mismatch
        let (rcpt_pkg, digest_pkg) = mint_receipt(pkg, epoch);
        let pkg_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt_pkg),
            &digest_pkg,
            "com.other.app",
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(pkg_err.code(), "APPROVAL_RECEIPT_BINDING_MISMATCH");
        assert_eq!(pkg_err.exit_code(), EXIT_POLICY);

        let (rcpt_dig, _) = mint_receipt(pkg, epoch);
        let dig_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt_dig),
            "0000000000000000000000000000000000000000000000000000000000000000",
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(dig_err.code(), "APPROVAL_RECEIPT_BINDING_MISMATCH");
        assert_eq!(dig_err.exit_code(), EXIT_POLICY);

        // 7. Rejects expired receipt
        let (rcpt_exp, digest_exp) = mint_receipt(pkg, epoch);
        let exp_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::BrokerRequired,
            false,
            Some(&broker),
            Some(&rcpt_exp),
            &digest_exp,
            pkg,
            epoch,
            rcpt_exp.expires_at_ms + 1,
        )
        .unwrap_err();
        assert_eq!(exp_err.code(), "APPROVAL_RECEIPT_EXPIRED");
        assert_eq!(exp_err.exit_code(), EXIT_POLICY);

        // 8. DenyAll refuses both confirm=true and a valid receipt (and preserves receipt unconsumed)
        let (rcpt_deny, digest_deny) = mint_receipt(pkg, epoch);
        let deny_err = evaluate_risky_action_gate_at(
            ApprovalPolicyMode::DenyAll,
            true,
            Some(&broker),
            Some(&rcpt_deny),
            &digest_deny,
            pkg,
            epoch,
            now_ms + 2_000,
        )
        .unwrap_err();
        assert_eq!(deny_err.code(), "APPROVAL_DENIED_BY_POLICY");
        assert_eq!(deny_err.exit_code(), EXIT_POLICY);

        // ControlPolicy::with_approval_mode wires into check_action_preflight & audit redaction
        let tmp = tempfile::tempdir().unwrap();
        let strict_pol = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()))
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        let preflight_err = strict_pol
            .check_action_preflight(
                "tap",
                Some(pkg),
                &[pkg.to_string()],
                Some("Send"),
                None,
                true,
            )
            .unwrap_err();
        assert_eq!(preflight_err.code(), "APPROVAL_RECEIPT_REQUIRED");

        let deny_pol = ControlPolicy::from_flags(true, false, false, None, Some(tmp.path()))
            .with_approval_mode(ApprovalPolicyMode::DenyAll);
        let deny_preflight = deny_pol
            .check_action_preflight(
                "tap",
                Some(pkg),
                &[pkg.to_string()],
                Some("Send"),
                None,
                true,
            )
            .unwrap_err();
        assert_eq!(deny_preflight.code(), "APPROVAL_DENIED_BY_POLICY");

        // Receipt/secret fields are redacted in audit.jsonl
        strict_pol.record_audit(
            "approve",
            &json!({
                "approval_receipt": "rcpt_secret_blob",
                "mac_b64url": "hmac_super_secret",
                "secret": "raw_password_999"
            }),
            "done",
            true,
            None,
        );
        let audit_text = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
        for needle in ["rcpt_secret_blob", "hmac_super_secret", "raw_password_999"] {
            assert!(!audit_text.contains(needle), "audit leaked {needle}");
        }
    }

    #[test]
    fn custom_uri_schemes_classify_as_confirm_and_cannot_bypass_broker_or_deny_all() {
        let tmp = tempfile::tempdir().unwrap();
        let broker_pol = ControlPolicy::from_flags(true, true, false, None, Some(tmp.path()))
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        let risk = broker_pol.assess_action_risk_with_uri(
            "launch_app",
            Some("com.example.shop"),
            &[],
            None,
            Some("myapp://checkout/pay"),
        );
        assert_eq!(risk.level, RiskLevel::Confirm);
        assert_eq!(risk.category, Some(RiskCategory::ExternalSend));

        // Bare confirm_risky=true MUST NOT bypass BrokerRequired on a custom URI scheme!
        let err = broker_pol
            .check_action_preflight(
                "launch_app",
                Some("com.example.shop"),
                &[],
                None,
                Some("myapp://checkout/pay"),
                true,
            )
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED");
        assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);

        // DenyAll MUST refuse custom URI schemes even with confirm_risky=true!
        let deny_pol = ControlPolicy::from_flags(true, true, false, None, Some(tmp.path()))
            .with_approval_mode(ApprovalPolicyMode::DenyAll);
        let deny_err = deny_pol
            .check_action_preflight(
                "launch_app",
                Some("com.example.shop"),
                &[],
                None,
                Some("myapp://checkout/pay"),
                true,
            )
            .unwrap_err();
        assert_eq!(deny_err.code(), "APPROVAL_DENIED_BY_POLICY");
        assert_eq!(deny_err.exit_code(), crate::error::EXIT_POLICY);

        // Standard https:// remains Allow.
        let https_risk = broker_pol.assess_action_risk_with_uri(
            "launch_app",
            Some("com.example.shop"),
            &[],
            None,
            Some("https://example.com/docs"),
        );
        assert_eq!(https_risk.level, RiskLevel::Allow);
    }

    #[test]
    fn audit_redacts_until_label_key_and_scrubs_inline_pii_in_other_strings() {
        let tmp = tempfile::tempdir().unwrap();
        let pol = ControlPolicy::from_flags(true, true, false, None, Some(tmp.path()));
        pol.record_audit(
            "scroll",
            &json!({
                "until": "비밀번호 입력",
                "label": "Account 4532-0151-1283-0366",
                "key": "ctrl+v",
                "remote_path": "/sdcard/alice@example.com/010-1234-5678.txt",
            }),
            "done",
            true,
            None,
        );
        let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
        for forbidden in [
            "비밀번호 입력",
            "4532-0151-1283-0366",
            "ctrl+v",
            "alice@example.com",
            "010-1234-5678",
        ] {
            assert!(!audit.contains(forbidden), "audit.jsonl leaked {forbidden}");
        }
        assert!(audit.contains("[REDACTED:EMAIL]"));
        assert!(audit.contains("[REDACTED:PHONE]"));
    }

    #[test]
    fn geometry_helpers_are_overflow_safe_at_i32_extremes() {
        use agent_android_protocol::AxBounds;
        let extreme = AxNode {
            bounds: AxBounds::new(i32::MAX - 2, i32::MIN + 2, 100, 100),
            ..Default::default()
        };
        // Must not panic (debug overflow) nor wrap into a false containment.
        let _ = node_contains_point(&extreme, i32::MAX, 0);
        let _ = node_contains_point_with_margin(&extreme, i32::MIN, i32::MAX, i32::MAX);
        let _ = node_inside(&extreme, &extreme);
        // Degenerate (zero/negative size) bounds never contain.
        let empty = AxNode {
            bounds: AxBounds::new(10, 10, 0, 0),
            ..Default::default()
        };
        assert!(!node_contains_point(&empty, 10, 10));
        assert!(!node_contains_point_with_margin(&empty, 10, 10, 5));
        let neg = AxNode {
            bounds: AxBounds::new(10, 10, -5, 10),
            ..Default::default()
        };
        assert!(!node_contains_point(&neg, 10, 10));
        // Normal containment still works.
        let n = AxNode {
            bounds: AxBounds::new(0, 0, 100, 50),
            ..Default::default()
        };
        assert!(node_contains_point(&n, 0, 0));
        assert!(node_contains_point(&n, 100, 50));
        assert!(!node_contains_point(&n, 101, 50));
        assert!(node_contains_point_with_margin(&n, -12, -12, 12));
        assert!(!node_contains_point_with_margin(&n, -13, 0, 12));
        // node_inside: child at extremes saturates instead of wrapping.
        let child = AxNode {
            bounds: AxBounds::new(i32::MAX - 1, 0, 50, 10),
            ..Default::default()
        };
        let parent = AxNode {
            bounds: AxBounds::new(0, 0, i32::MAX, 10),
            ..Default::default()
        };
        let _ = node_inside(&child, &parent);
    }

    #[test]
    fn label_matchers_handle_empty_unicode_and_oversized_inputs() {
        for raw in ["", "   ", "\u{200B}\u{FEFF}", "\u{D55C}\u{AD6D}\u{C5B4}"] {
            assert_eq!(match_risky_label(raw), None, "risky: {raw:?}");
            assert_eq!(
                match_irreversible_destructive_label(raw),
                None,
                "irrev: {raw:?}"
            );
            assert_eq!(match_financial_action_label(raw), None, "fin: {raw:?}");
        }
        // Oversized label (> RISKY_LABEL_MAX_CHARS) is ignored even if risky words present.
        let huge = "pay ".repeat(100);
        assert_eq!(match_risky_label(&huge), None);
        // Safe labels never escalate.
        for safe in ["어용 안 함", "Deny", "clear search"] {
            assert_eq!(match_risky_label(safe), None, "safe: {safe}");
        }
        // Known risky still detected after the refactor.
        assert!(match_risky_label("결제하기").is_some());
        assert!(match_irreversible_destructive_label("Factory Reset").is_some());
    }
}
