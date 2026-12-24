//! The press gate: the one place that decides what a call presses and whether that needs
//! approval. Every route that injects input turns its verb into [`PressAt`]s here, asks
//! [`inspect`] before the approval checks and [`ScreenPresses::admit`] right before it injects.
//!
//! What a verb can activate:
//!
//! | verb | activates |
//! |---|---|
//! | `tap`, `double_tap`, `long_press`, `set_slider` | what is at the point |
//! | `fill` | what is at the point, then as typed text |
//! | `swipe`, `drag`, `scroll`, `pinch`, `multi_touch`, `input_fast` touches | per finger, see below |
//! | `press_key`, `uhid_key`, `type_text`, key events | the focused control (ENTER and twins, SPACE outside a field); digits on a code screen |
//! | `uhid_mouse`, OTG mouse | with a button, whatever the pointer is on; wheel and pan, the fallback finger |
//! | `home`, `back`, `press_button`, `rotate` and the other [`VERBS`] marked `Nothing` | nothing |
//! | any verb not listed | something unknown |
//!
//! A finger activates the control it goes down on when it barely moves, rests long enough for a
//! long press, or comes up on that control without a scroll container having taken the movement
//! over. A level or sideways movement off the control still counts (slide controls).
//!
//! An activation needs approval when the control's own label or id is risky, or when the screen is
//! a payment, transfer, sign-in or destructive one, or cannot be read at all. On such a screen one
//! request presses once, and the same control is pressed at most twice in a row. Digits on a code
//! screen need approval too but are typing, not presses: they are not counted, so that an approved
//! amount or code arrives whole.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use agent_android_protocol::{
    AxNode, HID_MOUSE_BTN_LEFT, HID_MOUSE_BTN_MIDDLE, HID_MOUSE_BTN_RIGHT,
    INPUT_FAST_ACTION_CANCEL, INPUT_FAST_ACTION_MOVE, INPUT_FAST_ACTION_UP, INPUT_FAST_KIND_KEY,
    INPUT_FAST_KIND_RELEASE_ALL, INPUT_FAST_KIND_TOUCH, InputFastEvent, ScreenGeometry,
    TouchAction, TouchPlan, pinch_plan, resolve_key_spec,
};
use android_core_platform::{SensitiveKind, match_sensitive_text};
use regex::Regex;

use crate::error::{CoreError, CoreResult, static_regex};
use crate::policy::{
    TapRisk, inspect_tap_risk_with_packages, inspect_untargeted_press_risk, is_button_like_node,
    is_high_severity_payment_or_irreversible, is_text_input_node,
    match_irreversible_destructive_label, small_control_limit, split_labels,
    split_resource_id_tokens,
};
use crate::privacy::normalize_for_matching;
use crate::service::AndroidAction;

/// [`TapRisk::kind`] of a press that needs approval because of the screen it is on. Its `matched`
/// is the screen's wording, not the pressed control's, so it never feeds the label ladder.
pub(crate) const SENSITIVE_SCREEN: &str = "sensitive_screen";

/// A finger that moves no further than this still taps.
const TOUCH_SLOP_PX: u32 = 24;
/// A scroll container has surely taken a gesture over once it moved this far along its axis.
const INTERCEPT_PX: u32 = 2 * TOUCH_SLOP_PX;
/// A finger resting this long long-presses. Android's default is 500 ms; this errs early.
const LONG_PRESS_MS: f64 = 400.0;
/// Screen height assumed when nothing on the screen could be read.
const UNREAD_HEIGHT: i32 = 2400;
/// Longer text is body copy, not the name of a screen or a control.
const SCREEN_TEXT_MAX_CHARS: usize = 80;
/// A dialog asking or announcing something may be a little longer.
const QUESTION_MAX_CHARS: usize = 160;
/// Longer sign-in wording is an advertisement or an explanation.
const SIGN_IN_TEXT_MAX_CHARS: usize = 40;
const CONTROL_TEXT_MAX_CHARS: usize = 30;

/// One thing a call would press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PressAt {
    /// A finger going from `from` to `to`; `held` when it rests long enough to long-press first.
    Touch {
        from: (i32, i32),
        to: (i32, i32),
        held: bool,
    },
    /// The other finger of a pinch, judged like [`PressAt::Touch`].
    SecondFinger {
        from: (i32, i32),
        to: (i32, i32),
        held: bool,
    },
    /// The submit key of the field at this point.
    Submit(i32, i32),
    /// ENTER and its twins on whatever holds the focus.
    Focus,
    /// SPACE typed among other text: it presses only outside a text field.
    Space,
    /// Digits, which a code entry screen may act on by itself.
    Digits,
    /// A mouse button, wherever the pointer is.
    Pointer,
    /// A verb this gate does not know.
    Unknown,
}

impl PressAt {
    pub(crate) fn tap(x: i32, y: i32) -> Self {
        Self::Touch {
            from: (x, y),
            to: (x, y),
            held: false,
        }
    }
}

/// How a verb reaches the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Point,
    Slider,
    Fill,
    Path,
    Pinch,
    Plan,
    Text,
    Key,
    Mouse,
    /// Navigation and device settings.
    Nothing,
}

/// Every `act` verb. One that is missing here is treated as pressing something unknown.
const VERBS: &[(&str, Reach)] = &[
    ("tap", Reach::Point),
    ("double_tap", Reach::Point),
    ("long_press", Reach::Point),
    ("set_slider", Reach::Slider),
    ("fill", Reach::Fill),
    ("swipe", Reach::Path),
    ("drag", Reach::Path),
    ("scroll", Reach::Path),
    ("pinch", Reach::Pinch),
    ("multi_touch", Reach::Plan),
    ("type_text", Reach::Text),
    ("press_key", Reach::Key),
    ("uhid_key", Reach::Key),
    ("uhid_mouse", Reach::Mouse),
    ("home", Reach::Nothing),
    ("back", Reach::Nothing),
    ("press_button", Reach::Nothing),
    ("rotate", Reach::Nothing),
    ("vdisplay", Reach::Nothing),
    ("launch_app", Reach::Nothing),
    ("terminate_app", Reach::Nothing),
    ("push_file", Reach::Nothing),
    ("dnd", Reach::Nothing),
    ("open_notifications", Reach::Nothing),
    ("display_power", Reach::Nothing),
];

/// Where the route resolved a verb to on the screen.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Resolved {
    /// Target of a point verb, centre of a pinch.
    pub(crate) point: Option<(i32, i32)>,
    /// Ends of a swipe, drag or scroll.
    pub(crate) path: Option<((i32, i32), (i32, i32))>,
    pub(crate) screen: Option<ScreenGeometry>,
}

/// What an `act` request would press. Double taps and key counts are one entry: on a sensitive
/// screen they run as one press.
pub(crate) fn presses_of(act_name: &str, req: &AndroidAction, at: Resolved) -> Vec<PressAt> {
    let Some(&(_, reach)) = VERBS.iter().find(|(verb, _)| *verb == act_name) else {
        return vec![PressAt::Unknown];
    };
    let text = req.text.as_deref().unwrap_or("");
    let mut presses = Vec::new();
    match reach {
        Reach::Point => presses.extend(at.point.map(|(x, y)| PressAt::tap(x, y))),
        // Without a target some slider on the screen moves.
        Reach::Slider => presses.push(
            at.point
                .map_or(PressAt::Pointer, |(x, y)| PressAt::tap(x, y)),
        ),
        Reach::Fill => {
            if let Some((x, y)) = at.point {
                presses.push(PressAt::tap(x, y));
                typed_presses(&mut presses, text, req.submit.then_some(PressAt::Submit(x, y)));
            }
        }
        Reach::Path => {
            if let Some((from, to)) = at.path {
                // `drag` and `scroll` rest on the first point before they move.
                let (hold_ms, duration) = match act_name {
                    "drag" => (160.0, req.duration.unwrap_or(0.55)),
                    "scroll" => (180.0, req.duration.unwrap_or(0.4)),
                    // The default swipe is far too quick to rest anywhere.
                    _ => (0.0, req.duration.unwrap_or(0.0)),
                };
                presses.push(finger(from, to, hold_ms, duration));
            }
        }
        Reach::Pinch => match (at.point, at.screen) {
            (Some((cx, cy)), Some(screen)) => {
                let path = pinch_plan(
                    cx,
                    cy,
                    req.scale.unwrap_or(1.5),
                    0.0,
                    screen,
                    req.steps.unwrap_or(16),
                );
                if let (Some(&(ax, ay, bx, by, _)), Some(&(cx, cy, dx, dy, _))) =
                    (path.first(), path.last())
                {
                    let duration = req.duration.unwrap_or(0.36);
                    presses.push(finger((ax, ay), (cx, cy), 0.0, duration));
                    presses.push(PressAt::SecondFinger {
                        from: (bx, by),
                        to: (dx, dy),
                        held: rests((bx, by), (dx, dy), 0.0, duration),
                    });
                }
            }
            _ => presses.push(PressAt::Unknown),
        },
        Reach::Plan => {
            if let Some(ref plan) = req.touch_plan {
                presses = touch_plan_presses(plan);
            }
        }
        Reach::Text => typed_presses(&mut presses, text, req.submit.then_some(PressAt::Focus)),
        Reach::Key => {
            if let Some(key) = req.key.as_deref() {
                key_presses(&mut presses, key);
            }
        }
        Reach::Mouse => {
            let buttons = mouse_buttons(req);
            if buttons & (HID_MOUSE_BTN_LEFT | HID_MOUSE_BTN_RIGHT | HID_MOUSE_BTN_MIDDLE) != 0 {
                presses.push(PressAt::Pointer);
            } else {
                let step = |v: Option<i32>| v.unwrap_or(0).clamp(-127, 127) as i8;
                let (dx, dy) = (step(req.dx), step(req.dy));
                let (wheel, pan) = (step(req.wheel), step(req.pan));
                match at.screen {
                    Some(screen) => presses.extend(
                        mouse_fallback_touch(buttons, dx, dy, wheel, pan, screen)
                            .map(|(from, to, duration)| finger(from, to, 0.0, duration)),
                    ),
                    None if (wheel, pan) != (0, 0) => presses.push(PressAt::Unknown),
                    None => {}
                }
            }
        }
        Reach::Nothing => {}
    }
    presses
}

/// Buttons of a `uhid_mouse` request.
pub(crate) fn mouse_buttons(req: &AndroidAction) -> u8 {
    use agent_android_protocol::{HID_MOUSE_BTN_BACK, HID_MOUSE_BTN_FORWARD};
    req.buttons.unwrap_or_else(|| {
        match req
            .button
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("left") => HID_MOUSE_BTN_LEFT,
            Some("right") => HID_MOUSE_BTN_RIGHT,
            Some("middle") => HID_MOUSE_BTN_MIDDLE,
            Some("back") => HID_MOUSE_BTN_BACK,
            Some("forward") => HID_MOUSE_BTN_FORWARD,
            _ => 0,
        }
    })
}

/// Where a finger goes down, where it comes up, and the seconds between.
pub(crate) type FallbackTouch = ((i32, i32), (i32, i32), f64);

/// The touch that stands in for a mouse report where UHID is unavailable: from, to and seconds.
/// Moving the pointer without a button is a hover and touches nothing.
pub(crate) fn mouse_fallback_touch(
    buttons: u8,
    dx: i8,
    dy: i8,
    wheel: i8,
    pan: i8,
    screen: ScreenGeometry,
) -> Option<FallbackTouch> {
    let center = ((screen.width / 2) as i32, (screen.height / 2) as i32);
    let shifted = |x: i32, y: i32| {
        (
            (center.0 + x).clamp(0, screen.width.saturating_sub(1) as i32),
            (center.1 + y).clamp(0, screen.height.saturating_sub(1) as i32),
        )
    };
    if (buttons & HID_MOUSE_BTN_LEFT) != 0 && dx == 0 && dy == 0 {
        Some((center, center, 0.04))
    } else if dx != 0 || dy != 0 {
        (buttons != 0).then(|| {
            (
                center,
                shifted(i32::from(dx) * 4, i32::from(dy) * 4),
                0.15,
            )
        })
    } else if wheel != 0 {
        Some((center, shifted(0, i32::from(wheel) * 40), 0.18))
    } else if pan != 0 {
        Some((center, shifted(i32::from(pan) * 40, 0), 0.18))
    } else {
        None
    }
}

/// A finger that waits `hold_ms` and then moves evenly for `duration` seconds.
fn finger(from: (i32, i32), to: (i32, i32), hold_ms: f64, duration: f64) -> PressAt {
    PressAt::Touch {
        from,
        to,
        held: rests(from, to, hold_ms, duration),
    }
}

/// Whether such a finger stays within the touch slop long enough to long-press.
fn rests(from: (i32, i32), to: (i32, i32), hold_ms: f64, duration: f64) -> bool {
    let distance = f64::from(from.0.abs_diff(to.0)).hypot(f64::from(from.1.abs_diff(to.1)));
    let within_slop = (f64::from(TOUCH_SLOP_PX) / distance).min(1.0);
    hold_ms + duration * 1000.0 * within_slop >= LONG_PRESS_MS
}

/// Text holding digits and no letters: an amount, a passcode, a one-time code.
fn digits(text: &str) -> Option<PressAt> {
    (text.chars().any(char::is_numeric) && !text.chars().any(char::is_alphabetic))
        .then_some(PressAt::Digits)
}

/// Keys typed by `text`, followed by the IME action `submit` when there is one.
pub(crate) fn typed_presses(presses: &mut Vec<PressAt>, text: &str, submit: Option<PressAt>) {
    let at = submit.unwrap_or(PressAt::Focus);
    let before = presses.len();
    let mut previous = ' ';
    for c in text.chars() {
        // `\r\n` types one ENTER.
        if c == '\r' || (c == '\n' && previous != '\r') {
            presses.push(at);
        }
        previous = c;
    }
    presses.extend(submit);
    // Where ENTER is pressed too, that press is the one to judge.
    if presses.len() == before {
        presses.extend(digits(text));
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

/// One named key.
pub(crate) fn key_presses(presses: &mut Vec<PressAt>, key: &str) {
    if let Ok(stroke) = resolve_key_spec(key) {
        keycode_presses(presses, stroke.keycode);
    } else if key.contains(['\n', '\r']) || (!key.is_empty() && key.trim().is_empty()) {
        presses.push(PressAt::Focus);
    }
}

pub(crate) fn keycode_presses(presses: &mut Vec<PressAt>, keycode: i32) {
    if crate::service::is_press_keycode(keycode) {
        presses.push(PressAt::Focus);
    } else if let 7..=16 | 144..=153 = keycode {
        presses.push(PressAt::Digits);
    }
}

/// Presses in one `input_fast` batch: each finger that goes down and each key.
pub(crate) fn input_fast_presses(events: &[InputFastEvent]) -> Vec<PressAt> {
    let is_down = |e: &InputFastEvent| {
        !matches!(
            e.action,
            INPUT_FAST_ACTION_MOVE | INPUT_FAST_ACTION_UP | INPUT_FAST_ACTION_CANCEL
        )
    };
    let at = |e: &InputFastEvent| (e.x.round() as i32, e.y.round() as i32);
    let mut presses = Vec::new();
    for (i, down) in events.iter().enumerate().filter(|(_, e)| is_down(e)) {
        match down.kind {
            INPUT_FAST_KIND_KEY => keycode_presses(&mut presses, down.pointer_id),
            INPUT_FAST_KIND_TOUCH => {
                let same_finger = |e: &&InputFastEvent| {
                    (e.kind, e.display_id, e.pointer_id)
                        == (down.kind, down.display_id, down.pointer_id)
                };
                let end = events[i + 1..]
                    .iter()
                    .take_while(|e| e.kind != INPUT_FAST_KIND_RELEASE_ALL)
                    .filter(same_finger)
                    .take_while(|e| !is_down(e))
                    .last()
                    .unwrap_or(down);
                presses.push(PressAt::Touch {
                    from: at(down),
                    to: at(end),
                    held: false,
                });
            }
            INPUT_FAST_KIND_RELEASE_ALL => {}
            _ => presses.push(PressAt::Unknown),
        }
    }
    presses
}

/// Presses in OTG key text: one key name, or characters typed one by one.
pub(crate) fn otg_key_presses(text: &str) -> Vec<PressAt> {
    let mut presses = Vec::new();
    if resolve_key_spec(text).is_ok() {
        key_presses(&mut presses, text);
    } else {
        typed_presses(&mut presses, text, None);
    }
    presses
}

/// The fingers of a touch plan: where each went down and ended, and whether it rested first.
fn touch_plan_presses(plan: &TouchPlan) -> Vec<PressAt> {
    let steps = &plan.steps;
    steps
        .iter()
        .enumerate()
        .filter(|(_, down)| matches!(down.action, TouchAction::Down))
        .map(|(i, down)| {
            let own = steps[i + 1..]
                .iter()
                .filter(|s| s.pointer_id == down.pointer_id)
                .take_while(|s| !matches!(s.action, TouchAction::Down));
            let mut end = down;
            let mut left_at = None;
            for step in own {
                let far = down.x.abs_diff(step.x) > TOUCH_SLOP_PX
                    || down.y.abs_diff(step.y) > TOUCH_SLOP_PX;
                if far && left_at.is_none() {
                    left_at = Some(step.t_ms);
                }
                end = step;
            }
            PressAt::Touch {
                from: (down.x, down.y),
                to: (end.x, end.y),
                held: left_at
                    .is_some_and(|t| f64::from(t.saturating_sub(down.t_ms)) >= LONG_PRESS_MS),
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
/// A search placeholder. Whole words, so that "Research fee" and "검색비" are not one.
static SEARCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(r"(?i)\b(?:search|query)\b|검색(?:$|[^가-힣]|어|창|하기|해)")
});
/// Asking or announcing that something gets deleted.
static DELETE_QUESTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)(?:삭제|제거|초기화|탈퇴|해지)\s*(?:하시겠|하겠|할까|할게|합니다|해요|하면|됩니다|돼요|해도)|지우시겠|지울까|지웁니다|지워(?:집니다|져요)|(?:복구|되돌)(?:할|될|릴)\s*수\s*없|\b(?:delete|remove|erase|discard|wipe)\b[^.!?\n]{0,60}\?|\b(?:cannot|can\W?t)\s+be\s+(?:undone|recovered)|\bwill\s+be\s+(?:permanently\s+)?(?:deleted|removed|erased)",
    )
});
/// Asking or announcing that something, often money, gets sent.
static SEND_QUESTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)보낼까|보내시겠|보낼게|보내겠|보냅니다|(?:송금|이체|전송|발송)\s*(?:하시겠|하겠|할까|할게|합니다|해요)|\bsend\b[^.!?\n]{0,60}\?|\b(?:send|sending)\b[^\n]{0,40}(?:[$€£₩]\s?\d|\d[\d,.]*\s?(?:원|만원|dollars?\b|usd\b|krw\b))",
    )
});
/// A total to agree to.
static ORDER_QUESTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(r"(?i)\btotal\b[^\n]{0,24}[$€£₩]\s?\d|주문\s*(?:내역\s*)?확인\s*$")
});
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
/// A secret code, which some screens act on as soon as its last digit is typed.
static CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)\bPIN\b|passcode|password|\bOTP\b|(?:verification|verify|security)\s+code|one[- ]time|인증\s*(?:번호|코드)|비밀\s*번호|핀\s*번호",
    )
});
/// A whole label that answers a dialog or moves a form on.
static ANSWER_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)^\W*(?:ok(?:ay)?|yes|no|confirm|cancel|continue|next|done|submit|proceed|agree|allow|accept|delete|remove|erase|send|pay|verify|sign\s?in|log\s?in|확인|네|예|아니[오요]|취소|다음|계속|완료|동의|삭제|제거|보내기|송금|이체|결제|로그인)\W*$",
    )
});
/// Wording that moves a form on or commits it, unlike that of an entry that leads to a page.
static COMMIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)다음|계속|완료|동의|보내기|신청|진행|제출|(?:하기|확인)\s*[>›→]?$|바로\s?(?:결제|구매)|\b(?:continue|next|confirm|proceed|submit|done|agree|verify|send|pay|place\s+order|buy\s+now)\b",
    )
});
/// Buttons of the frame around a page.
static CHROME_RE: LazyLock<Regex> = LazyLock::new(|| {
    static_regex(
        r"(?i)^\s*(?:navigate up|back|close|more(?: options)?|menu|search(?: settings)?|share|help|뒤로(?:\s*가기)?|위로\s*이동|닫기|메뉴|검색|공유|더\s*보기|도움말)\s*$",
    )
});

/// What a title, label or field hint says the screen is for.
fn wording_class(raw: &str) -> Option<ScreenClass> {
    let chars = raw.chars().count();
    if chars == 0 || chars > QUESTION_MAX_CHARS {
        return None;
    }
    let text = normalize_for_matching(raw);
    if DELETE_QUESTION_RE.is_match(&text) {
        return Some(ScreenClass::Destructive);
    } else if SEND_QUESTION_RE.is_match(&text) {
        return Some(ScreenClass::Transfer);
    } else if ORDER_QUESTION_RE.is_match(&text) {
        return Some(ScreenClass::Payment);
    }
    if chars > SCREEN_TEXT_MAX_CHARS || PAST_RE.is_match(&text) {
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

/// The control a node is, or is a part of (the text inside a list row).
fn control_of<'a>(node: &'a AxNode, nodes: &'a [AxNode], small: f64) -> Option<&'a AxNode> {
    if is_button_like_node(node) {
        return Some(node);
    }
    nodes
        .iter()
        .filter(|row| {
            row.clickable && (row.bounds.area() as f64) < small && contains(row, node.center())
        })
        .min_by_key(|row| row.bounds.area())
}

/// The control's own wording and that of the texts drawn inside it.
fn wording_in<'a>(control: &'a AxNode, nodes: &'a [AxNode]) -> impl Iterator<Item = &'a str> {
    nodes
        .iter()
        .filter(move |n| {
            std::ptr::eq(*n, control)
                || (!is_button_like_node(n) && contains(control, n.center()))
        })
        .flat_map(|n| [n.text.as_str(), n.content_desc.as_str()])
        .filter(|s| !s.trim().is_empty())
}

fn is_toggle(node: &AxNode) -> bool {
    node.checkable
        || matches!(node.role.as_str(), "switch" | "checkbox" | "radio")
        || ["Switch", "CheckBox", "RadioButton"]
            .iter()
            .any(|class| node.class_name.ends_with(class))
}

/// An entry of a list or menu, which leads somewhere: a clickable block that is no button and
/// stands among its likes, in a list, or across the whole screen above the bottom quarter. Answers,
/// keypad keys and buttons that commit are never entries.
fn is_row(control: &AxNode, nodes: &[AxNode]) -> bool {
    if control.class_name.contains("Button") || control.role == "button" || is_slider(control) {
        return false;
    }
    let b = control.bounds;
    let reach = |edge: fn(&AxNode) -> i32| i64::from(nodes.iter().map(edge).max().unwrap_or(0));
    let width = reach(|n| n.bounds.x2());
    let narrow = i64::from(b.width) * 2 < width;
    if wording_in(control, nodes).any(|s| {
        let s = s.trim();
        (narrow && s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
            || ANSWER_RE.is_match(s)
            || COMMIT_RE.is_match(s)
    }) {
        return false;
    }
    let alike = nodes.iter().any(|other| {
        let o = other.bounds;
        !std::ptr::eq(other, control)
            && other.clickable
            && other.class_name == control.class_name
            && o.width.abs_diff(b.width) <= 8
            && ((o.x.abs_diff(b.x) <= 8 && o.y != b.y) || (o.y.abs_diff(b.y) <= 8 && o.x != b.x))
    });
    let listed = || {
        nodes.iter().any(|list| {
            (list.class_name.ends_with("RecyclerView") || list.class_name.ends_with("ListView"))
                && !std::ptr::eq(list, control)
                && contains(list, control.center())
        })
    };
    // A button pinned to the bottom of a page stands there alone, whatever it says.
    let across = || {
        i64::from(b.width) * 100 >= width * 95
            && i64::from(b.y2()) * 4 <= reach(|n| n.bounds.y2()) * 3
            && !wording_in(control, nodes)
                .any(|s| match_irreversible_destructive_label(s).is_some())
    };
    alike || listed() || across()
}

/// Whether the screen has something that answers it: a field, or any control beyond list rows,
/// tabs, switches and the buttons of the frame. A screen with none of those only leads elsewhere,
/// so what its headings and lines mention asks for nothing. A screen with no controls at all may
/// draw its own.
fn answerable(nodes: &[AxNode]) -> bool {
    let shown = || nodes.iter().filter(|n| !n.is_ime);
    if shown().any(|n| is_text_input_node(n) && !is_search_field(n)) {
        return true;
    }
    let page = nodes
        .iter()
        .map(|n| i64::from(n.bounds.x2()) * i64::from(n.bounds.y2()))
        .max()
        .unwrap_or(0);
    let mut controls = shown()
        .filter(|n| {
            is_pressable(n) && !n.scrollable && n.bounds.area() < page / 2
        })
        .peekable();
    controls.peek().is_none()
        || controls.any(|n| {
            !(is_tab(n)
                || is_toggle(n)
                || [&n.text, &n.content_desc]
                    .into_iter()
                    .any(|s| CHROME_RE.is_match(s))
                || is_row(n, nodes))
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
/// Structure first (a password field, a resource id), then the wording of titles, questions, field
/// hints and committing buttons ("결제하기", "Transfer"). Links, tabs, list rows and ordinary "확인"
/// or "Send" buttons say nothing about the screen, and neither do headings and lines of a screen
/// that nothing answers.
fn classify_screen(nodes: &[AxNode]) -> Option<(ScreenClass, &AxNode)> {
    let small = small_control_limit(nodes);
    let shown = || nodes.iter().filter(|n| !n.is_ime);
    let has_field = shown().any(|n| is_text_input_node(n) && !is_search_field(n));
    let answerable = answerable(nodes);
    let spelled_out = shown().find_map(|node| {
        if node.password {
            return Some((ScreenClass::SignIn, node));
        }
        let texts = [&node.text, &node.content_desc, &node.label, &node.hint];
        let named =
            || id_class(&node.resource_id).or_else(|| texts.into_iter().find_map(|s| wording_class(s)));
        let class = if is_text_input_node(node) {
            if is_search_field(node) {
                return None;
            }
            named()
        } else if let Some(control) = control_of(node, nodes, small) {
            if is_tab(node) || is_toggle(control) || is_row(control, nodes) {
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
        } else if answerable {
            named()
        } else {
            None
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

/// Whether the screen asks for a secret code.
fn asks_for_code(nodes: &[AxNode]) -> bool {
    nodes.iter().filter(|n| !n.is_ime).any(|n| {
        n.password
            || (!is_button_like_node(n)
                && [&n.text, &n.content_desc, &n.label, &n.hint]
                    .into_iter()
                    .any(|s| CODE_RE.is_match(s)))
    })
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

/// A field whose submit key runs a search, told by its placeholder or id. What has been typed
/// into it says nothing about what the field is.
fn is_search_field(node: &AxNode) -> bool {
    is_text_input_node(node)
        && !node.password
        && ([&node.hint, &node.content_desc]
            .into_iter()
            .any(|s| SEARCH_RE.is_match(s))
            || split_resource_id_tokens(&node.resource_id).iter().any(|t| {
                matches!(t.as_str(), "search" | "query" | "searchbox" | "searchbar")
            }))
}

/// Whether a scroll container under the finger takes the movement over, so that nothing under it
/// is clicked. Containers whose direction the dump does not tell are not counted on.
fn scroll_takes(nodes: &[AxNode], control: &AxNode, from: (i32, i32), dx: u32, dy: u32) -> bool {
    nodes
        .iter()
        .filter(|n| n.scrollable && contains(n, from) && contains(n, control.center()))
        .any(|n| {
            let class = n.class_name.as_str();
            if class.contains("HorizontalScrollView") || class.contains("ViewPager") {
                dx > INTERCEPT_PX && dx > dy
            } else if ["ScrollView", "ListView", "GridView"]
                .iter()
                .any(|end| class.ends_with(end))
            {
                dy > INTERCEPT_PX && dy > dx
            } else {
                false
            }
        })
}

/// Controls that follow a finger themselves, whatever contains them.
fn takes_drag(node: &AxNode) -> bool {
    is_slider(node) || node.role == "switch" || node.class_name.ends_with("Switch")
}

/// The control a press lands on: `None` outside when the press does nothing to the screen (a
/// scroll, a search, a tap that only focuses a field), `Some(None)` when nobody can tell which
/// it is.
fn effect(nodes: &[AxNode], press: PressAt, height: i32) -> Option<Option<u64>> {
    let focused = || nodes.iter().find(|n| n.focused);
    match press {
        PressAt::Touch { from, to, held } | PressAt::SecondFinger { from, to, held } => {
            let dx = from.0.abs_diff(to.0);
            let dy = from.1.abs_diff(to.1);
            let control = smallest_at(nodes, from, is_pressable);
            if held || (dx <= TOUCH_SLOP_PX && dy <= TOUCH_SLOP_PX) {
                if control.is_none() && smallest_at(nodes, from, is_text_input_node).is_some() {
                    return None;
                }
                return Some(control.map(control_id));
            }
            let control = control?;
            if !takes_drag(control) && scroll_takes(nodes, control, from, dx, dy) {
                return None;
            }
            // Up or down off the control only scrolls; level, it may slide the control.
            let level = dy <= (height / 10).unsigned_abs()
                && (dx >= dy || smallest_at(nodes, from, |n| n.scrollable).is_none());
            (level || contains(control, to)).then(|| Some(control_id(control)))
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
        // Typing, not a press: see [`typing_risk`].
        PressAt::Digits => None,
        PressAt::Pointer | PressAt::Unknown => Some(None),
    }
}

/// Risk of the pressed control itself, on any screen.
fn target_risk(nodes: &[AxNode], press: PressAt) -> Option<TapRisk> {
    match press {
        PressAt::Touch { from, .. } | PressAt::SecondFinger { from, .. } => {
            inspect_tap_risk_with_packages(nodes, from.0, from.1, None).0
        }
        PressAt::Submit(..) | PressAt::Focus | PressAt::Space => {
            inspect_untargeted_press_risk(nodes, true)
        }
        PressAt::Pointer | PressAt::Unknown => inspect_untargeted_press_risk(nodes, false),
        PressAt::Digits => None,
    }
}

/// A press on a payment, transfer, sign-in or destructive screen, or on an unreadable one.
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
    /// Nothing is pressed (navigation, typing, focusing a field).
    Nothing,
    /// Pressed on a screen that needs nothing extra, with the risk of the control itself.
    Ordinary(Option<TapRisk>),
    Sensitive(SensitivePress),
    /// Pressed on a screen nobody could read, so possibly a sensitive one. Counts the presses.
    Unseen(usize, TapRisk),
    /// Digits and nothing else, on a screen that may act on them: needs approval, counts nowhere.
    Typing(TapRisk),
}

impl ScreenPress {
    pub(crate) fn risk(&self) -> Option<&TapRisk> {
        match self {
            Self::Sensitive(press) => Some(&press.risk),
            Self::Ordinary(risk) => risk.as_ref(),
            Self::Unseen(_, risk) => Some(risk),
            Self::Typing(risk) => Some(risk),
            Self::Nothing => None,
        }
    }

    /// The risk that stops a gesture from being repeated by the same call. An approval covers the
    /// control that was seen, never a further press on a sensitive screen.
    pub(crate) fn repeat_risk(&self, approved: bool) -> Option<&TapRisk> {
        match self {
            Self::Sensitive(press) => Some(&press.risk),
            Self::Unseen(_, risk) => Some(risk),
            _ => self.risk().filter(|_| !approved),
        }
    }

    /// Refuse a call that would press a sensitive screen more than once.
    pub(crate) fn single(&self) -> CoreResult<()> {
        let count = match self {
            Self::Sensitive(press) => press.count,
            Self::Unseen(count, _) => *count,
            Self::Nothing | Self::Ordinary(_) | Self::Typing(_) => 0,
        };
        if count > 1 {
            return Err(CoreError::policy(
                "ACTION_GUARD_BLOCKED",
                "One call can press a sensitive screen only once. Look at the screen, then press again in a call of its own.",
            ));
        }
        Ok(())
    }

    /// The screen could not be read well enough to say what `presses` land on. All of them count
    /// but a long scroll; digits need approval without counting. Without nodes a tap that only focuses a field cannot be told from a key,
    /// so whichever is more counts. A pinch counts once: nobody can tell what its fingers are on,
    /// and an approval has to be able to send it.
    pub(crate) fn unseen(&mut self, presses: &[PressAt], reason: &str) {
        let mut touches = 0;
        let mut others = 0;
        for press in presses {
            match *press {
                PressAt::Touch { from, to, held } => {
                    let dy = from.1.abs_diff(to.1);
                    if held
                        || dy <= (UNREAD_HEIGHT / 10).unsigned_abs()
                        || from.0.abs_diff(to.0) >= dy
                    {
                        touches += 1;
                    }
                }
                PressAt::SecondFinger { .. } | PressAt::Digits => {}
                _ => others += 1,
            }
        }
        let count = touches.max(others);
        if count > 0 && !matches!(self, Self::Sensitive(_)) {
            *self = Self::Unseen(count, TapRisk::screen_unreadable(reason.to_string()));
        } else if count == 0 && presses.contains(&PressAt::Digits) && matches!(self, Self::Nothing)
        {
            *self = Self::Typing(TapRisk::screen_unreadable(reason.to_string()));
        }
    }
}

pub(crate) fn inspect(nodes: &[AxNode], presses: &[PressAt]) -> ScreenPress {
    if presses.is_empty() {
        return ScreenPress::Nothing;
    }
    if nodes.is_empty() {
        let mut unread = ScreenPress::Nothing;
        unread.unseen(presses, "nothing on the screen could be read");
        return unread;
    }
    let height = nodes.iter().map(|n| n.bounds.y2()).max().unwrap_or(0);
    let screen = classify_screen(nodes);
    let mut count = 0;
    let mut target = None;
    let mut risk = None;
    for &press in presses {
        if let Some(control) = effect(nodes, press, height) {
            target = if count == 0 || target == control {
                control
            } else {
                None
            };
            count += 1;
            risk = risk.or_else(|| target_risk(nodes, press));
        }
    }
    let Some((class, node)) = screen else {
        return if count == 0 {
            ScreenPress::Nothing
        } else {
            ScreenPress::Ordinary(risk)
        };
    };
    let screen_risk = || TapRisk {
        kind: SENSITIVE_SCREEN,
        matched: class.as_str().to_string(),
        package: (!node.package.is_empty()).then(|| node.package.clone()),
        payment: false,
    };
    if count == 0 {
        let code = presses.contains(&PressAt::Digits)
            && asks_for_code(nodes)
            && !nodes.iter().any(|n| n.focused && is_search_field(n));
        return if code {
            ScreenPress::Typing(screen_risk())
        } else {
            ScreenPress::Nothing
        };
    }
    ScreenPress::Sensitive(SensitivePress {
        risk: risk.unwrap_or_else(|| TapRisk {
            kind: SENSITIVE_SCREEN,
            matched: class.as_str().to_string(),
            package: (!node.package.is_empty()).then(|| node.package.clone()),
            payment: false,
        }),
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
            ScreenPress::Nothing | ScreenPress::Typing(_) => return Ok(()),
            ScreenPress::Ordinary(_) => {
                self.pressed.clear();
                return Ok(());
            }
            ScreenPress::Sensitive(press) => (press.screen, press.target),
            ScreenPress::Unseen(..) => (0, None),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn request(verb: &str) -> AndroidAction {
        serde_json::from_value(serde_json::json!({
            "action": verb,
            "text": "1234",
            "key": "ENTER",
            "buttons": 1,
            "touch_plan": { "steps": [
                { "pointer_id": 0, "action": "down", "x": 500, "y": 900, "t_ms": 0 },
                { "pointer_id": 0, "action": "up", "x": 500, "y": 900, "t_ms": 40 }
            ] }
        }))
        .unwrap()
    }

    #[test]
    fn every_verb_of_the_table_presses_exactly_when_it_says_so() {
        let at = Resolved {
            point: Some((540, 1100)),
            path: Some(((500, 1100), (540, 1100))),
            screen: Some(ScreenGeometry::new(1080, 2400, 420, 0)),
        };
        for &(verb, reach) in VERBS {
            let presses = presses_of(verb, &request(verb), at);
            assert_eq!(presses.is_empty(), reach == Reach::Nothing, "{verb}: {presses:?}");
        }
    }

    #[test]
    fn a_verb_missing_from_the_table_is_a_press_on_something_unknown() {
        assert_eq!(
            presses_of("flick", &request("flick"), Resolved::default()),
            [PressAt::Unknown]
        );
    }

    #[test]
    fn the_mouse_fallback_never_touches_the_screen_for_a_hover() {
        let screen = ScreenGeometry::new(1080, 2400, 420, 0);
        assert_eq!(mouse_fallback_touch(0, 5, -3, 0, 0, screen), None);
        assert_eq!(mouse_fallback_touch(2, 0, 0, 0, 0, screen), None);
        let center = (540, 1200);
        assert_eq!(
            mouse_fallback_touch(1, 0, 0, 0, 0, screen),
            Some((center, center, 0.04))
        );
        assert_eq!(
            mouse_fallback_touch(0, 0, 0, 1, 0, screen),
            Some((center, (540, 1240), 0.18))
        );
    }
}
