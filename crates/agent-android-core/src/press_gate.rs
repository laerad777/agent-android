//! The press gate. On a payment, transfer, sign-in or destructive screen every effective press
//! needs approval, one approved request presses once, and the same control is pressed at most
//! twice in a row however the two calls are spelled.
//!
//! Each route that injects input says what it is about to press ([`PressAt`]), asks [`inspect`]
//! before the approval checks and [`ScreenPresses::admit`] right before it injects.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use agent_android_protocol::{AxNode, TouchAction, TouchPlan};
use android_core_platform::{SensitiveKind, match_sensitive_text};
use regex::Regex;

use crate::error::{CoreError, CoreResult, static_regex};
use crate::policy::{
    TapRisk, is_button_like_node, is_high_severity_payment_or_irreversible, is_text_input_node,
    match_irreversible_destructive_label, small_control_limit, split_labels,
    split_resource_id_tokens,
};
use crate::privacy::normalize_for_matching;

/// [`TapRisk::kind`] of a press that needs approval because of the screen it is on. Its `matched`
/// is the screen's wording, not the pressed control's, so it never feeds the label ladder.
pub(crate) const SENSITIVE_SCREEN: &str = "sensitive_screen";

/// A finger that moves no further than this still taps.
const TOUCH_SLOP_PX: u32 = 24;
/// Longer text is body copy, not the name of a screen or a control.
const SCREEN_TEXT_MAX_CHARS: usize = 80;
/// Longer sign-in wording is an advertisement or an explanation.
const SIGN_IN_TEXT_MAX_CHARS: usize = 40;
const CONTROL_TEXT_MAX_CHARS: usize = 30;

/// One thing a call would press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PressAt {
    /// A finger going from `from` to `to`; a tap when both are the same.
    Touch { from: (i32, i32), to: (i32, i32) },
    /// The submit key of the field at this point.
    Submit(i32, i32),
    /// ENTER and its twins on whatever holds the focus.
    Focus,
    /// SPACE typed among other text: it presses only outside a text field.
    Space,
    /// A mouse button, wherever the pointer is.
    Pointer,
}

impl PressAt {
    pub(crate) fn tap(x: i32, y: i32) -> Self {
        Self::Touch {
            from: (x, y),
            to: (x, y),
        }
    }
}

/// Keys typed by `text`, followed by the IME action when `submit` is set.
pub(crate) fn text_presses(presses: &mut Vec<PressAt>, text: &str, submit: Option<(i32, i32)>) {
    let at = submit.map_or(PressAt::Focus, |(x, y)| PressAt::Submit(x, y));
    let mut previous = ' ';
    for c in text.chars() {
        // `\r\n` types one ENTER.
        if c == '\r' || (c == '\n' && previous != '\r') {
            presses.push(at);
        }
        previous = c;
    }
    let blank = text.trim().is_empty();
    for _ in text.chars().filter(|&c| c == ' ') {
        presses.push(if blank {
            PressAt::Focus
        } else {
            PressAt::Space
        });
    }
}

/// The fingers of a touch plan, each as where it went down and where it ended.
pub(crate) fn touch_plan_presses(plan: &TouchPlan) -> Vec<PressAt> {
    let steps = &plan.steps;
    steps
        .iter()
        .enumerate()
        .filter(|(_, down)| matches!(down.action, TouchAction::Down))
        .map(|(i, down)| {
            let end = steps[i + 1..]
                .iter()
                .take_while(|s| {
                    s.pointer_id != down.pointer_id || !matches!(s.action, TouchAction::Down)
                })
                .filter(|s| s.pointer_id == down.pointer_id)
                .last()
                .unwrap_or(down);
            PressAt::Touch {
                from: (down.x, down.y),
                to: (end.x, end.y),
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScreenClass {
    Payment,
    Transfer,
    SignIn,
    Destructive,
}

impl ScreenClass {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Payment => "payment",
            Self::Transfer => "transfer",
            Self::SignIn => "sign_in",
            Self::Destructive => "destructive",
        }
    }
}

/// Wording of history and review pages, or of something already done ("송금했어요"), which names
/// a payment without asking for one.
static PAST_RE: LazyLock<Regex> =
    LazyLock::new(|| static_regex(r"(?i)내역|이력|기록|후기|리뷰|혜택|했|history|reviews?\b"));
/// Rows that lead to a settings page.
static SETTINGS_ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| static_regex(r"(?i)수단|관리|설정|settings|manage|methods?\b"));
static SEARCH_RE: LazyLock<Regex> = LazyLock::new(|| static_regex(r"(?i)검색|search|query"));
static DESTRUCTIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)삭제\s*(?:하시겠|할까)|초기화\s*(?:하시겠|할까)|탈퇴|permanently\s+delete|delete\s+(?:this|your|all)\b|\berase\b",
    )
});
static TRANSFER_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)송금|이체|출금|보내(?:는|실)?\s*금액|보낼\s*금액|보낼까|보내시겠|받는\s*(?:분|사람|계좌)|\b(?:transfer|send\s+money|recipient|withdraw(?:al)?|remit)\b",
    )
});
static SIGN_IN_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(r"(?i)로그인|\b(?:log\s?in|sign\s?in|verification\s+code|verify\s+code)\b")
});
static PAYMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)결제|주문서|상품\s*금액|카드\s*번호|\b(?:checkout|payment|order\s+(?:summary|total)|card\s+number)\b",
    )
});

/// What a title, label or field hint says the screen is for.
fn wording_class(raw: &str) -> Option<ScreenClass> {
    let chars = raw.chars().count();
    if chars == 0 || chars > SCREEN_TEXT_MAX_CHARS {
        return None;
    }
    let text = normalize_for_matching(raw);
    if PAST_RE.is_match(&text) {
        return None;
    }
    if DESTRUCTIVE_RE.is_match(&text) || match_irreversible_destructive_label(raw).is_some() {
        Some(ScreenClass::Destructive)
    } else if TRANSFER_RE.is_match(&text) {
        Some(ScreenClass::Transfer)
    } else if SIGN_IN_RE.is_match(&text) {
        (chars <= SIGN_IN_TEXT_MAX_CHARS).then_some(ScreenClass::SignIn)
    } else if PAYMENT_RE.is_match(&text) {
        Some(ScreenClass::Payment)
    } else if let Some(keyword) = match_sensitive_text(raw) {
        Some(match keyword.kind {
            SensitiveKind::Payment => ScreenClass::Payment,
            _ => ScreenClass::SignIn,
        })
    } else {
        is_high_severity_payment_or_irreversible(raw).map(|_| ScreenClass::Payment)
    }
}

/// What a resource id says, whatever the node shows. Only words that name the screen's business:
/// `send`, `call` or `voice` ids are on every other screen.
fn id_class(resource_id: &str) -> Option<ScreenClass> {
    let tokens = split_resource_id_tokens(resource_id);
    let has = |words: &[&str]| tokens.iter().any(|t| words.contains(&t.as_str()));
    if has(&["history", "review", "reviews", "list", "search"]) {
        None
    } else if has(&["transfer", "remit"]) {
        Some(ScreenClass::Transfer)
    } else if has(&["pay", "payment", "checkout", "purchase"]) {
        Some(ScreenClass::Payment)
    } else if has(&["password", "passwd", "passcode", "otp"]) {
        Some(ScreenClass::SignIn)
    } else {
        None
    }
}

/// Whether the node is something to press, or a part of one (the text inside a list row).
fn in_control(node: &AxNode, nodes: &[AxNode], small: f64) -> bool {
    is_button_like_node(node)
        || nodes.iter().any(|row| {
            row.clickable && (row.bounds.area() as f64) < small && contains(row, node.center())
        })
}

fn contains(node: &AxNode, (x, y): (i32, i32)) -> bool {
    let b = node.bounds;
    b.width > 0
        && b.height > 0
        && x >= b.x
        && x <= b.x.saturating_add(b.width)
        && y >= b.y
        && y <= b.y.saturating_add(b.height)
}

fn is_tab(node: &AxNode) -> bool {
    node.role == "tab" || node.role_desc.eq_ignore_ascii_case("tab")
}

/// Payment, transfer, sign-in or destructive screen, with what gave it away.
///
/// Structure first (a password field, a resource id), then the wording of titles, labels and field
/// hints. A control only counts when it commits to something ("결제하기", "Transfer"), so links,
/// tabs and ordinary "확인" or "Send" buttons leave a screen ordinary.
fn classify_screen(nodes: &[AxNode]) -> Option<(ScreenClass, &AxNode)> {
    let small = small_control_limit(nodes);
    let shown = || nodes.iter().filter(|n| !n.is_ime);
    let has_field = shown().any(|n| is_text_input_node(n) && !is_search_field(n));
    let spelled_out = shown().find_map(|node| {
        if node.password {
            return Some((ScreenClass::SignIn, node));
        }
        let texts = [&node.text, &node.content_desc, &node.label, &node.hint];
        let class = if is_text_input_node(node) {
            if is_search_field(node) {
                return None;
            }
            id_class(&node.resource_id).or_else(|| texts.into_iter().find_map(|s| wording_class(s)))
        } else if in_control(node, nodes, small) {
            if is_tab(node) {
                return None;
            }
            id_class(&node.resource_id).or_else(|| {
                texts.into_iter().find_map(|raw| {
                    if raw.chars().count() > CONTROL_TEXT_MAX_CHARS
                        || PAST_RE.is_match(raw)
                        || SETTINGS_ROW_RE.is_match(raw)
                    {
                        return None;
                    }
                    if match_irreversible_destructive_label(raw).is_some() {
                        Some(ScreenClass::Destructive)
                    } else if is_high_severity_payment_or_irreversible(raw).is_some() {
                        Some(if TRANSFER_RE.is_match(raw) {
                            ScreenClass::Transfer
                        } else {
                            ScreenClass::Payment
                        })
                    } else {
                        // A sign-in button belongs to a form; alone it only leads to one.
                        (has_field && SIGN_IN_RE.is_match(raw)).then_some(ScreenClass::SignIn)
                    }
                })
            })
        } else {
            id_class(&node.resource_id).or_else(|| texts.into_iter().find_map(|s| wording_class(s)))
        };
        class.map(|class| (class, node))
    });
    // Words drawn one tile at a time.
    spelled_out.or_else(|| {
        split_labels(nodes).into_iter().find_map(|label| {
            let class = match label.keyword.kind {
                SensitiveKind::Payment => ScreenClass::Payment,
                _ => ScreenClass::SignIn,
            };
            label.pieces.first().map(|&i| (class, &nodes[i]))
        })
    })
}

/// Whether the screen itself asks for a payment, a transfer, a sign-in or a destructive choice.
pub(crate) fn is_sensitive_screen(nodes: &[AxNode]) -> bool {
    classify_screen(nodes).is_some()
}

/// The wording of a node without its numbers, so that countdowns and amounts keep the identity.
/// A text that is only a number (a keypad key) stays as it is.
fn hash_wording(raw: &str, state: &mut DefaultHasher) {
    if raw.chars().any(char::is_alphabetic) {
        raw.chars()
            .filter(|c| !c.is_numeric())
            .for_each(|c| c.hash(state));
    } else {
        raw.hash(state);
    }
    0xff_u8.hash(state);
}

/// Identity of what the screen offers. Bounds, focus and typed text are left out, so that
/// scrolling a little or typing does not make it a new screen; so are the numbers outside buttons,
/// which countdowns and totals keep changing.
fn screen_id(nodes: &[AxNode]) -> u64 {
    let mut state = DefaultHasher::new();
    for node in nodes
        .iter()
        .filter(|n| !n.is_ime && n.package != "com.android.systemui")
    {
        node.package.hash(&mut state);
        node.class_name.hash(&mut state);
        node.resource_id.hash(&mut state);
        if is_button_like_node(node) {
            hash_wording(&node.text, &mut state);
            hash_wording(&node.content_desc, &mut state);
        } else if !is_text_input_node(node) {
            for text in [&node.text, &node.content_desc] {
                text.chars()
                    .filter(|c| !c.is_numeric())
                    .for_each(|c| c.hash(&mut state));
                0xff_u8.hash(&mut state);
            }
        }
    }
    state.finish()
}

fn control_id(node: &AxNode) -> u64 {
    let mut state = DefaultHasher::new();
    node.class_name.hash(&mut state);
    node.resource_id.hash(&mut state);
    if !is_text_input_node(node) {
        hash_wording(&node.text, &mut state);
        hash_wording(&node.content_desc, &mut state);
    }
    if is_text_input_node(node)
        || (node.resource_id.is_empty() && node.text.is_empty() && node.content_desc.is_empty())
    {
        let b = node.bounds;
        (b.x, b.y, b.width, b.height).hash(&mut state);
    }
    state.finish()
}

fn smallest_at(
    nodes: &[AxNode],
    point: (i32, i32),
    wanted: impl Fn(&AxNode) -> bool,
) -> Option<&AxNode> {
    nodes
        .iter()
        .filter(|n| wanted(n) && contains(n, point))
        .min_by_key(|n| n.bounds.area())
}

fn is_slider(node: &AxNode) -> bool {
    node.role == "slider" || node.class_name.ends_with("SeekBar")
}

fn is_pressable(node: &AxNode) -> bool {
    is_button_like_node(node) || is_slider(node)
}

/// A field whose submit key runs a search.
fn is_search_field(node: &AxNode) -> bool {
    is_text_input_node(node)
        && !node.password
        && [
            &node.text,
            &node.hint,
            &node.content_desc,
            &node.resource_id,
        ]
        .into_iter()
        .any(|s| SEARCH_RE.is_match(s))
}

/// The control a press lands on: `None` outside when the press does nothing to the screen (a
/// scroll, a search, a tap that only focuses a field), `Some(None)` when nobody can tell which
/// it is.
fn effect(nodes: &[AxNode], press: PressAt, height: i32) -> Option<Option<u64>> {
    let focused = || nodes.iter().find(|n| n.focused);
    match press {
        PressAt::Touch { from, to } => {
            let dx = from.0.abs_diff(to.0);
            let dy = from.1.abs_diff(to.1);
            let control = smallest_at(nodes, from, is_pressable);
            if dx <= TOUCH_SLOP_PX && dy <= TOUCH_SLOP_PX {
                if control.is_none() && smallest_at(nodes, from, is_text_input_node).is_some() {
                    return None;
                }
                Some(control.map(control_id))
            } else if dy > (height / 10).unsigned_abs()
                || (smallest_at(nodes, from, |n| n.scrollable).is_some()
                    && !control.is_some_and(is_slider))
            {
                // A scroll or a swipe through a list or pager.
                None
            } else {
                control.map(|c| Some(control_id(c)))
            }
        }
        PressAt::Submit(x, y) => {
            let field = smallest_at(nodes, (x, y), is_text_input_node);
            (!field.is_some_and(is_search_field)).then(|| field.map(control_id))
        }
        PressAt::Focus => {
            let focus = focused();
            (!focus.is_some_and(is_search_field)).then(|| focus.map(control_id))
        }
        PressAt::Space => focused()
            .filter(|n| !is_text_input_node(n))
            .map(|n| Some(control_id(n))),
        PressAt::Pointer => Some(None),
    }
}

/// A press on a payment, transfer, sign-in or destructive screen.
#[derive(Debug, Clone)]
pub(crate) struct SensitivePress {
    pub(crate) risk: TapRisk,
    screen: u64,
    target: Option<u64>,
    count: usize,
}

/// What a call's presses amount to on the screen it sees.
#[derive(Debug, Clone)]
pub(crate) enum ScreenPress {
    /// Nothing is pressed (navigation, typing, focusing a field), or there is no screen to judge.
    Nothing,
    /// Pressed on a screen that needs nothing extra.
    Ordinary,
    Sensitive(SensitivePress),
    /// Pressed on a screen nobody could read, so possibly a sensitive one. Counts the presses.
    Unseen(usize),
}

impl ScreenPress {
    pub(crate) fn risk(&self) -> Option<&TapRisk> {
        match self {
            Self::Sensitive(press) => Some(&press.risk),
            _ => None,
        }
    }

    /// Refuse a call that would press a sensitive screen more than once.
    pub(crate) fn single(&self) -> CoreResult<()> {
        let count = match self {
            Self::Sensitive(press) => press.count,
            Self::Unseen(count) => *count,
            Self::Nothing | Self::Ordinary => 0,
        };
        if count > 1 {
            return Err(CoreError::policy(
                "ACTION_GUARD_BLOCKED",
                "One call can press a sensitive screen only once. Look at the screen, then press again in a call of its own.",
            ));
        }
        Ok(())
    }

    /// The screen could not be read well enough to say what `presses` land on. Without nodes a
    /// tap that only focuses a field cannot be told from a key, so whichever is more counts.
    pub(crate) fn unseen(&mut self, presses: &[PressAt]) {
        let touches = presses
            .iter()
            .filter(|p| matches!(p, PressAt::Touch { .. }))
            .count();
        let count = touches.max(presses.len() - touches);
        if count > 0 && !matches!(self, Self::Sensitive(_)) {
            *self = Self::Unseen(count);
        }
    }
}

pub(crate) fn inspect(nodes: &[AxNode], presses: &[PressAt]) -> ScreenPress {
    if presses.is_empty() || nodes.is_empty() {
        return ScreenPress::Nothing;
    }
    let height = nodes.iter().map(|n| n.bounds.y2()).max().unwrap_or(0);
    let mut count = 0;
    let mut target = None;
    for &press in presses {
        if let Some(control) = effect(nodes, press, height) {
            target = if count == 0 || target == control {
                control
            } else {
                None
            };
            count += 1;
        }
    }
    if count == 0 {
        return ScreenPress::Nothing;
    }
    let Some((class, node)) = classify_screen(nodes) else {
        return ScreenPress::Ordinary;
    };
    ScreenPress::Sensitive(SensitivePress {
        risk: TapRisk {
            kind: SENSITIVE_SCREEN,
            matched: class.as_str().to_string(),
            package: (!node.package.is_empty()).then(|| node.package.clone()),
            payment: false,
        },
        screen: screen_id(nodes),
        target,
        count,
    })
}

/// Sensitive presses made in a row on one screen of one device.
#[derive(Debug, Clone, Default)]
pub(crate) struct ScreenPresses {
    screen: u64,
    pressed: Vec<Option<u64>>,
}

impl ScreenPresses {
    /// Count a press that is about to be injected, or refuse it.
    pub(crate) fn admit(&mut self, press: &ScreenPress) -> CoreResult<()> {
        let (screen, target) = match press {
            ScreenPress::Nothing => return Ok(()),
            ScreenPress::Ordinary => {
                self.pressed.clear();
                return Ok(());
            }
            ScreenPress::Sensitive(press) => (press.screen, press.target),
            ScreenPress::Unseen(_) => (0, None),
        };
        let refuse = |message: &str| Err(CoreError::policy("ACTION_GUARD_BLOCKED", message));
        press.single()?;
        if self.screen != screen {
            self.screen = screen;
            self.pressed.clear();
        }
        let alike = self
            .pressed
            .iter()
            .filter(|&&p| p.is_none() || target.is_none() || p == target)
            .count();
        if alike >= 2 {
            return refuse(
                "This control was pressed twice on this screen and the screen has not changed. Look at it, or hand over to a person.",
            );
        }
        if REQUEST.try_with(|r| r.0.swap(true, Ordering::SeqCst)) == Ok(true) {
            return refuse(
                "This request has already pressed a sensitive screen once. Look at the screen, then press again in a request of its own.",
            );
        }
        self.pressed.push(target);
        Ok(())
    }
}

/// Whether the request has spent its one sensitive press.
#[derive(Debug, Clone, Default)]
pub(crate) struct Request(Arc<AtomicBool>);

tokio::task_local! {
    static REQUEST: Request;
}

/// The request being served, or a new one.
fn current_request() -> Request {
    REQUEST.try_with(Request::clone).unwrap_or_default()
}

/// Run a batch, flow, replay or plan as one request: however many actions it makes, they share
/// one sensitive press. A nested one keeps the outer request.
pub(crate) async fn one_request<F: Future>(work: F) -> F::Output {
    REQUEST.scope(current_request(), work).await
}

/// [`one_request`] for work that leaves the async task, such as a script thread.
pub(crate) fn one_blocking_request<T>(
    work: impl FnOnce() -> T + Send + 'static,
) -> impl FnOnce() -> T + Send + 'static {
    let request = current_request();
    move || REQUEST.sync_scope(request, work)
}
