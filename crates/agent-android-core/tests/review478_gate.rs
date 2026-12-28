//! Review 478 regressions: screen context, resource-id-only controls,
//! one approved press per call, and effect-only press fingerprints.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::{AndroidAction, AndroidClient, MockAndroidBackend};
use agent_android_protocol::{InputFastEvent, TouchAction, TouchPlan, TouchPlanStep};
use serde_json::json;
use tempfile::TempDir;

const SERIAL: &str = "REVIEW-478";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

fn device_with_body(body: &str) -> Device {
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.foreground_package = "com.example.shop".into();
        state.custom_ax_xml = Some(format!(
            r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">{body}</node></hierarchy>"#
        ));
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some(SERIAL.into()),
        true,
        true,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    Device {
        client,
        backend,
        _runtime: runtime,
    }
}

fn device_showing(title: &str, attrs: &str) -> Device {
    device_with_body(&format!(
        r#"<node text="{title}" class="android.widget.TextView" package="com.example.shop" bounds="[40,100][1040,200]"/>
        <node {attrs} class="android.widget.Button" clickable="true" focused="true" package="com.example.shop" bounds="[40,900][1040,1100]"/>
        <node text="안내" class="android.widget.TextView" package="com.example.shop" bounds="[40,2300][1040,2400]"/>"#
    ))
}

async fn tick() {
    tokio::time::sleep(Duration::from_millis(60)).await;
}

fn sent(device: &Device) -> usize {
    device.backend.state.lock().unwrap().action_log.len()
}

fn tap_at(x: f64, y: f64, confirm_risky: bool) -> AndroidAction {
    AndroidAction {
        action: "tap".into(),
        x: Some(x),
        y: Some(y),
        confirm_risky,
        ..Default::default()
    }
}

#[tokio::test]
async fn generic_control_on_a_sensitive_screen_needs_approval_but_an_ordinary_one_does_not() {
    for (title, label) in [
        ("이체 금액", "다음"),
        ("인증번호 입력", "확인"),
        ("주문서", "다음"),
        ("받는 분 확인", "확인"),
    ] {
        let device = device_showing(title, &format!(r#"text="{label}""#));
        tick().await;
        let err = device
            .client
            .act(&tap_at(540.0, 1000.0, false))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{title} / {label}: {err}");
        assert_eq!(sent(&device), 0, "{title} / {label}");

        tick().await;
        let approved = device.client.act(&tap_at(540.0, 1000.0, true)).await;
        assert!(approved.is_ok(), "{title} / {label}: {approved:?}");
        assert_eq!(sent(&device), 1, "{title} / {label}");

        let device = device_showing(title, &format!(r#"text="{label}""#));
        tick().await;
        let err = device
            .client
            .act(&AndroidAction {
                action: "press_key".into(),
                key: Some("ENTER".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "ENTER on {title} / {label}: {err}");
        assert_eq!(sent(&device), 0, "ENTER on {title} / {label}");
    }

    // Filling a field and pressing submit presses the focused/IME control of the screen.
    let device = device_with_body(
        r#"<node text="상품 정보" class="android.widget.TextView" package="com.example.shop" bounds="[40,100][1040,200]"/>
        <node text="쿠폰 코드" class="android.widget.EditText" clickable="true" focused="true" package="com.example.shop" bounds="[40,300][1040,400]"/>
        <node text="결제하기" class="android.widget.Button" clickable="true" package="com.example.shop" bounds="[40,900][1040,1100]"/>"#,
    );
    tick().await;
    let fill_submit = |submit, confirm_risky| AndroidAction {
        action: "fill".into(),
        x: Some(540.0),
        y: Some(350.0),
        text: Some("CODE".into()),
        submit,
        confirm_risky,
        ..Default::default()
    };
    let err = device
        .client
        .act(&fill_submit(true, false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "fill+submit: {err}");
    assert_eq!(sent(&device), 0);
    tick().await;
    assert!(device.client.act(&fill_submit(true, true)).await.is_ok());

    // A generic button and its focused ENTER on an ordinary screen stay free, and fill without
    // submit presses nothing on the payment screen.
    let ordinary = device_showing("메모", r#"text="확인""#);
    tick().await;
    assert!(ordinary.client.act(&tap_at(540.0, 1000.0, false)).await.is_ok());
    tick().await;
    assert!(
        ordinary
            .client
            .act(&AndroidAction {
                action: "press_key".into(),
                key: Some("ENTER".into()),
                ..Default::default()
            })
            .await
            .is_ok()
    );
    tick().await;
    assert!(
        device
            .client
            .act(&fill_submit(false, false))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn resource_id_only_controls_need_approval_for_untargeted_mouse_and_batch() {
    for attrs in [
        r#"text="100" resource-id="com.example.notes:id/pay_100""#,
        r#"text="1" resource-id="com.example.notes:id/btnTransfer""#,
        r#"text="" content-desc="50" resource-id="com.example.notes:id/purchase""#,
        r#"text="7" resource-id="com.example.notes:id/checkout_7""#,
    ] {
        let device = device_showing("메모", attrs);
        tick().await;
        let err = device
            .client
            .act(&AndroidAction {
                action: "uhid_mouse".into(),
                buttons: Some(1),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{attrs}: {err}");
        assert_eq!(sent(&device), 0, "{attrs}");

        let click = json!({ "action": "uhid_mouse", "buttons": 1 });
        let steps = vec![
            json!({ "action": "sleep", "duration": 0.06 }),
            click.clone(),
            json!({ "action": "sleep", "duration": 0.06 }),
            click.clone(),
            json!({ "action": "sleep", "duration": 0.06 }),
            click,
        ];
        tick().await;
        let report = device
            .client
            .batch(&steps, None, false, false, false, None, None)
            .await
            .unwrap();
        let clicks = device
            .backend
            .state
            .lock()
            .unwrap()
            .action_log
            .iter()
            .filter(|e| e["action"] == "uhid_mouse")
            .count();
        assert_eq!(clicks, 0, "{attrs}: {report}");
        let refused = report["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["error"] == "APPROVAL_REQUIRED")
            .count();
        assert!(refused >= 1, "{attrs}: {report}");
    }
}

#[tokio::test]
async fn one_approved_sensitive_call_presses_at_most_once() {
    let device = device_showing("주문서", r#"text="결제하기""#);
    tick().await;
    let err = device
        .client
        .act(&AndroidAction {
            action: "double_tap".into(),
            x: Some(540.0),
            y: Some(1000.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED");
    tick().await;
    let approved = device
        .client
        .act(&AndroidAction {
            action: "double_tap".into(),
            x: Some(540.0),
            y: Some(1000.0),
            confirm_risky: true,
            ..Default::default()
        })
        .await;
    assert!(approved.is_ok(), "{approved:?}");
    let log = device.backend.state.lock().unwrap().action_log.clone();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["double_tap"], false);

    let device = device_showing("인증번호 입력", r#"text="확인""#);
    for action in ["press_key", "uhid_key"] {
        tick().await;
        let err = device
            .client
            .act(&AndroidAction {
                action: action.into(),
                key: Some("ENTER".into()),
                count: Some(2),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{action}");
        tick().await;
        let approved = device
            .client
            .act(&AndroidAction {
                action: action.into(),
                key: Some("ENTER".into()),
                count: Some(2),
                confirm_risky: true,
                ..Default::default()
            })
            .await;
        assert!(approved.is_ok(), "{action}: {approved:?}");
        let log = device.backend.state.lock().unwrap().action_log.clone();
        assert_eq!(log.last().unwrap()["count"], 1, "{action}: {log:?}");
    }
    assert_eq!(sent(&device), 2);

    let device = device_showing("주문서", r#"text="결제하기""#);
    let step = |t_ms, action| TouchPlanStep {
        t_ms,
        pointer_id: 0,
        action,
        x: 540,
        y: 1000,
    };
    let plan = TouchPlan {
        steps: vec![
            step(0, TouchAction::Down),
            step(40, TouchAction::Up),
            step(200, TouchAction::Down),
            step(240, TouchAction::Up),
        ],
        display_id: None,
    };
    tick().await;
    let err = device
        .client
        .act(&AndroidAction {
            action: "multi_touch".into(),
            touch_plan: Some(plan.clone()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED");
    tick().await;
    let err = device
        .client
        .act(&AndroidAction {
            action: "multi_touch".into(),
            touch_plan: Some(plan),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ACTION_GUARD_BLOCKED");
    assert_eq!(sent(&device), 0);

    // Ordinary screens keep plain double taps.
    let ordinary = device_showing("메모", r#"text="확인""#);
    tick().await;
    let ok = ordinary
        .client
        .act(&AndroidAction {
            action: "double_tap".into(),
            x: Some(540.0),
            y: Some(1000.0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok["ok"], true);
    assert_eq!(ordinary.backend.state.lock().unwrap().action_log[0]["double_tap"], true);
}

#[tokio::test]
async fn ignored_arguments_do_not_change_the_press_fingerprint() {
    // Varying count, hold, key spelling or input_fast metadata presses the same key/point and
    // must still stop at the third press.
    let device = device_showing("주문서", r#"text="결제하기""#);
    for (index, key) in ["ENTER", "enter", "Return"].into_iter().enumerate() {
        tick().await;
        let result = device
            .client
            .act(&AndroidAction {
                action: "press_key".into(),
                key: Some(key.into()),
                hold: Some(0.03 + index as f64 * 0.01),
                confirm_risky: true,
                ..Default::default()
            })
            .await;
        if index < 2 {
            assert!(result.is_ok(), "key {key} #{index}: {result:?}");
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.code(), "ACTION_GUARD_BLOCKED", "key {key} #{index}: {err}");
        }
    }

    let device = device_showing("주문서", r#"text="결제하기""#);
    for (index, (hold, count)) in [(0.01, 1u32), (0.02, 2), (0.03, 3)].into_iter().enumerate() {
        tick().await;
        let result = device
            .client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(540.0),
                y: Some(1000.0),
                confirm_risky: true,
                hold: Some(hold),
                count: Some(count),
                ..Default::default()
            })
            .await;
        if index < 2 {
            assert!(result.is_ok(), "tap #{index}: {result:?}");
        } else {
            assert_eq!(result.unwrap_err().code(), "ACTION_GUARD_BLOCKED");
        }
    }

    let device = device_showing("메모", r#"text="확인""#);
    for (index, meta) in [0, 1, 2].into_iter().enumerate() {
        tick().await;
        let events = [
            InputFastEvent::key(0, 66, 0, meta, 0),
            InputFastEvent::key(0, 66, 1, meta, 0),
        ];
        let result = device
            .client
            .send_input_fast(&events, None, None, None, false)
            .await;
        if index < 2 {
            assert!(result.is_ok(), "meta {meta} #{index}: {result:?}");
        } else {
            assert_eq!(
                result.unwrap_err().code(),
                "ACTION_GUARD_BLOCKED",
                "meta {meta}"
            );
        }
    }
}

#[tokio::test]
async fn varying_input_fast_meta_cannot_add_presses_on_a_sensitive_screen() {
    let device = device_showing("인증번호 입력", r#"text="확인""#);
    let events: Vec<InputFastEvent> = (0..4)
        .flat_map(|meta| {
            [
                InputFastEvent::key(0, 66, 0, meta, 0),
                InputFastEvent::key(0, 66, 1, meta, 0),
            ]
        })
        .collect();
    tick().await;
    let err = device
        .client
        .send_input_fast(&events, None, None, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "{err}");
    tick().await;
    let err = device
        .client
        .send_input_fast(&events, None, None, None, true)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "ACTION_GUARD_BLOCKED", "{err}");
    let delivered = device
        .backend
        .state
        .lock()
        .unwrap()
        .action_log
        .iter()
        .filter_map(|e| e["events"].as_array())
        .flatten()
        .count();
    assert_eq!(delivered, 0);
}
