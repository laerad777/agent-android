//! Independent review probes: approve, swap the mock Android screen, and assert both the policy result and input count.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
};
use agent_android_protocol::ScreenGeometry;
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";
const W: [i32; 4] = [40, 900, 1040, 1000];

fn node_of(package: &str, class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{package}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn node(class: &str, attrs: &str, bounds: [i32; 4]) -> String {
    node_of(APP, class, attrs, bounds)
}

fn text(label: &str, y: i32) -> String {
    node(
        "TextView",
        &format!(r#"text="{label}""#),
        [40, y, 640, y + 80],
    )
}

fn screen(extra: &str) -> String {
    extra.to_string()
        + &text("받는 분 김민수", 300)
        + &text("₩50,000", 500)
        + &node("Button", r#"text="송금" clickable="true""#, W)
}

fn system_ui(class: &str, attrs: &str, bounds: [i32; 4]) -> String {
    node_of("com.android.systemui", class, attrs, bounds)
}

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

impl Device {
    fn new() -> Self {
        let runtime = TempDir::new().unwrap();
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("REVIEW-INT-2-FOLLOWUP".into()),
            true,
            false,
            false,
            None,
            runtime.path().to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        Self {
            client,
            backend,
            _runtime: runtime,
        }
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }

    fn presses(&self) -> usize {
        self.backend
            .state
            .lock()
            .unwrap()
            .action_log
            .iter()
            .filter(|sent| sent["action"] != "collapse_statusbar" && sent["keycode"] != 111)
            .count()
    }

    async fn act(&self, value: &Value, receipt: Option<&ApprovalReceipt>) -> Result<(), Value> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut value = value.clone();
        value["session_key"] = json!("sess");
        if let Some(r) = receipt {
            value["approval_receipt"] = serde_json::to_value(r).unwrap();
        }
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        self.client
            .act(&action)
            .await
            .map(drop)
            .map_err(|e| e.to_json_envelope())
    }

    async fn ask(&self, value: &Value) -> String {
        let r = self.act(value, None).await.unwrap_err();
        r["details"]["card_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no card: {r}"))
            .to_string()
    }

    fn approve(&self, card: &str) -> ApprovalReceipt {
        let b = self.client.approval_broker();
        b.decide(card, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        b.issue_receipt_for_card(card, APP, 0).unwrap()
    }

    async fn swapped(&self, value: &Value, a: &str, b: &str) -> Result<(), Value> {
        self.show(a);
        let receipt = self.approve(&self.ask(value).await);
        self.show(b);
        self.act(value, Some(&receipt)).await
    }
}

/// Pairs written before running; `true` = the press may go out on the old approval.
#[tokio::test]
async fn independent_pairs() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let cases: &[(&str, &str, &str, bool)] = &[
        // product and option names that look like seconds
        ("TextView", "아이폰 | 5s", "아이폰 | 6s", false),
        ("TextView", "모델 · 4S", "모델 · 5S", false),
        ("TextView", "5s", "6s", false),
        ("TextView", "이체 지연 · 30초", "이체 지연 · 10초", false),
        ("TextView", "광고 길이 | 15초", "광고 길이 | 30초", false),
        (
            "TextView",
            "취소 가능 · 3일 전",
            "취소 가능 · 7일 전",
            false,
        ),
        (
            "TextView",
            "예약 변경 | 1시간 전",
            "예약 변경 | 24시간 전",
            false,
        ),
        // real tickers
        ("TextView", "김민수 · 5분 전", "김민수 · 6분 전", true),
        ("TextView", "4분 전", "5분 전", true),
        ("TextView", "01:10 남음", "01:09 남음", true),
        ("SeekBar", "0:10 / 3:00", "0:12 / 3:00", true),
        // everything a person decides on
        ("SeekBar", "0:10 / 3:00", "0:10 / 4:00", false),
        ("SeekBar", "50", "80", false),
        ("TextView", "00:15 출발", "00:45 출발", false),
        ("TextView", "00:15", "00:45", false),
        ("TextView", "오후 3:00", "오후 4:00", false),
        ("TextView", "1:00 / 2:00", "3:00 / 4:00", false),
        ("TextView", "수량 2", "수량 3", false),
        (
            "TextView",
            "계좌 110-123-456789",
            "계좌 110-123-456780",
            false,
        ),
        ("TextView", "5분 전 예약 마감", "3분 전 예약 마감", false),
        ("TextView", "KTX 101", "KTX 103", false),
        ("TextView", "3 m", "5 m", false),
        ("TextView", "2h", "3h", false),
        // Longer ages are deliberately retained by the review's approval rule.
        ("TextView", "1 week ago", "2 weeks ago", false),
    ];
    let mut wrong = Vec::new();
    for (class, a, b, press) in cases {
        let device = Device::new();
        let s = |said: &str| {
            screen(&node(
                class,
                &format!(r#"text="{said}""#),
                [40, 160, 800, 250],
            ))
        };
        let out = device.swapped(&value, &s(a), &s(b)).await;
        if out.is_ok() != *press || device.presses() != usize::from(*press) {
            wrong.push(format!(
                "{class}: {a:?} -> {b:?} expected press={press} got {} presses={}",
                out.is_ok(),
                device.presses()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}

/// Codes are gone whole, numbers a person decides on stay.
#[test]
fn independent_masks() {
    use agent_android_core::approval::masked_screen;
    let mut wrong = Vec::new();
    for (cue, code) in [
        ("OTP번호", "1234"),
        ("OTP번호", "123456"),
        ("PIN번호", "4821"),
        ("OTP를 입력하세요", "482913"),
        ("인증번호", "4 8 2 9"),
        ("인증 번호", "482 913"),
        ("본인확인번호", "482913"),
        ("승인번호", "482913"),
        ("비밀번호", "4821"),
        ("Verification code", "48-29-13"),
        ("Your PIN", "4821"),
        ("security code", "482"),
        ("인증번호를 입력하세요", "482913 5000원 결제"),
    ] {
        let digits: Vec<&str> = code.split("원").next().unwrap().split(' ').collect();
        for lines in [
            vec![cue.to_string(), code.to_string()],
            vec![format!("{cue} {code}")],
        ] {
            let m = masked_screen(&lines).join("|");
            if m.contains(code)
                || m.contains("482913")
                || m.contains("2913")
                || (digits.len() == 1 && m.contains(digits[0]))
            {
                wrong.push(format!("LEAK {lines:?} -> {m}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(
        masked_screen(&[
            "OTP를 입력하세요".into(),
            "482913\u{2009}5000원 결제".into()
        ]),
        ["OTP를 입력하세요", "****\u{2009}5000원 결제"]
    );
}

#[test]
fn ordinary_numbers_remain_visible() {
    use agent_android_core::approval::masked_screen;
    let mut wrong = Vec::new();
    for (cue, keep) in [
        ("상품코드 A-12", "수량 2"),
        ("QR코드 결제", "수량 3개"),
        ("쿠폰코드 입력", "2명"),
        ("우편번호 코드", "3월 2일"),
        ("할인코드", "옵션 128GB"),
        ("QR코드 결제", "KTX 101"),
        ("바코드", "총 5000원"),
        ("Promo code", "Qty 2"),
        ("Zip code", "Seat 14"),
        ("인증번호", "50,000원"),
        ("인증번호", "2026-12-28 14:00"),
    ] {
        let m = masked_screen(&[cue.to_string(), keep.to_string()]);
        if m[1] != keep {
            wrong.push(format!("HIDDEN {cue:?} + {keep:?} -> {:?}", m[1]));
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn review_masks_keep_only_numbers_safe_to_show() {
    use agent_android_core::approval::masked_screen;
    let mut count = 0;
    let mut mismatches = Vec::new();
    for row in include_str!("review_masks.tsv")
        .lines()
        .filter(|row| !row.starts_with('#'))
    {
        let fields: Vec<_> = row.split('\t').collect();
        let [cue, input, expected] = fields[..] else {
            panic!("bad mask row: {row}")
        };
        let masked = masked_screen(&[cue.into(), input.into()]);
        count += 1;
        if masked[1] != expected {
            mismatches.push(format!(
                "{cue:?} / {input:?}: expected {expected:?}, got {:?}",
                masked[1]
            ));
        }
    }
    assert_eq!(count, 30);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// A person must be able to see from the message what changed.
#[tokio::test]
async fn a_changed_quantity_is_named_on_a_page_with_a_product_code() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let s = |n: &str| screen(&(text("상품코드 A-12", 120) + &text(&format!("수량 {n}"), 210)));
    let device = Device::new();
    let err = device.swapped(&value, &s("2"), &s("30")).await.unwrap_err();
    let msg = err["message"].as_str().unwrap();
    assert_eq!(device.presses(), 0);
    assert!(msg.contains("수량 2") && msg.contains("수량 30"), "{msg}");
}

#[tokio::test]
async fn a_hidden_number_change_names_its_line_without_showing_its_digits() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let s =
        |n: &str| screen(&(text("OTP번호", 120) + &text(&format!("문자로 받은 {n} 확인"), 210)));
    let device = Device::new();
    let err = device
        .swapped(&value, &s("246813"), &s("135792"))
        .await
        .unwrap_err();
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("a hidden number changed") && msg.contains("문자로 받은 **** 확인"),
        "{msg}"
    );
    assert_eq!(device.presses(), 0);
    let state: Value = serde_json::from_slice(
        &std::fs::read(device._runtime.path().join("approvals.json")).unwrap(),
    )
    .unwrap();
    let texts = [
        err.to_string(),
        state["cards"].to_string(),
        state["shown_screens"].to_string(),
    ];
    for said in texts {
        assert!(!said.contains("246813") && !said.contains("135792"));
    }
    assert!(!err.to_string().contains("masked="));
}

/// Settles again on the picture that was refused first.
#[tokio::test]
async fn returning_to_the_first_picture_gets_a_card() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let badge = |n| screen(&text(&format!("알림 {n}"), 200));
    let device = Device::new();
    let mut receipt = None;
    device.show(&badge(1));
    receipt.replace(device.approve(&device.ask(&value).await));
    device.show(&badge(2));
    let e = device.act(&value, receipt.as_ref()).await.unwrap_err();
    let second = device.approve(e["details"]["card_id"].as_str().unwrap());
    device.show(&badge(1));
    let e = device.act(&value, Some(&second)).await.unwrap_err();
    assert_eq!(e["details"]["keeps_changing"], true, "{e}");
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let third = device.approve(&device.ask(&value).await);
    device.act(&value, Some(&third)).await.unwrap();
    assert_eq!(device.presses(), 1);
}

/// System UI words that are not a clock count in the bar area, on both displays.
#[tokio::test]
async fn system_words_in_the_bar_area_count() {
    for display in [0u32, 2] {
        for (class, attrs, a, b) in [
            ("Button", r#"clickable="true""#, "허용", "거부"),
            (
                "TextView",
                r#"resource-id="com.android.systemui:id/notification_title""#,
                "입금 5만원",
                "출금 5만원",
            ),
            (
                "TextView",
                r#"resource-id="com.android.systemui:id/clock" clickable="true""#,
                "12:30",
                "12:31",
            ),
            (
                "TextView",
                r#"resource-id="com.android.systemui:id/clock""#,
                "12:30 거부",
                "12:30 허용",
            ),
        ] {
            let device = Device::new();
            device
                .backend
                .state
                .lock()
                .unwrap()
                .vdisplay_geometries
                .insert(2, ScreenGeometry::new(1080, 2400, 480, 0));
            let mut value = json!({"action": "tap", "x": 540, "y": 950});
            if display != 0 {
                value["display_id"] = json!(display);
            }
            let s = |said: &str| {
                screen("")
                    + &system_ui(
                        class,
                        &format!(r#"text="{said}" {attrs}"#),
                        [40, 4, 400, 90],
                    )
            };
            assert!(
                device.swapped(&value, &s(a), &s(b)).await.is_err(),
                "{display} {a}->{b}"
            );
            assert_eq!(device.presses(), 0);
        }
    }
}
