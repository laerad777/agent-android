//! Integration probes that were outside the first review.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
};
use agent_android_protocol::ScreenGeometry;
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    dir: TempDir,
}

impl Device {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("REVIEW-REMAINING".into()),
            true,
            false,
            false,
            None,
            dir.path().to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        Self {
            client,
            backend,
            dir,
        }
    }

    fn show(&self, extra: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
            r#"<hierarchy rotation="0">{extra}
            <node class="android.widget.Button" package="{APP}" text="송금" clickable="true" enabled="true" bounds="[40,900][1040,1000]" />
            <node class="android.widget.Button" package="{APP}" text="결제" clickable="true" enabled="true" bounds="[40,1050][1040,1150]" />
            </hierarchy>"#
        ));
    }

    fn presses(&self) -> usize {
        self.backend
            .state
            .lock()
            .unwrap()
            .action_log
            .iter()
            .filter(|a| a.get("double_tap").is_some())
            .count()
    }

    async fn act(&self, action: &Value, receipt: Option<&ApprovalReceipt>) -> Result<(), Value> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut action = action.clone();
        if let Some(receipt) = receipt {
            action["approval_receipt"] = json!(receipt);
        }
        let action: AndroidAction = serde_json::from_value(action).unwrap();
        self.client
            .act(&action)
            .await
            .map(drop)
            .map_err(|e| e.to_json_envelope())
    }

    fn approve(&self, card: &str) -> ApprovalReceipt {
        let broker = self.client.approval_broker();
        broker
            .decide(card, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        broker.issue_receipt_for_card(card, APP, 0).unwrap()
    }
}

fn tap(selector: &str) -> Value {
    json!({"action": "tap", "selector": selector, "session_key": "sess"})
}

fn card(error: &Value) -> &str {
    assert_eq!(error["error"], "APPROVAL_RECEIPT_REQUIRED", "{error}");
    error["details"]["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no card: {error}"))
}

fn displayed(label: &str) -> String {
    format!(
        r#"<node class="android.widget.TextView" package="{APP}" text="{label}" bounds="[40,200][840,280]" />"#
    )
}

#[tokio::test]
async fn a_clickable_seekbar_keeps_playback_text_in_the_approved_screen() {
    for (clickable, presses) in [(true, 0), (false, 1)] {
        let device = Device::new();
        let row = |position| {
            format!(
                r#"<node class="android.widget.SeekBar" package="{APP}" clickable="{clickable}" enabled="true" text="0:{position} / 2:00" bounds="[40,300][840,400]" />"#
            )
        };
        let action = tap("송금");
        device.show(&row(15));
        let receipt = device.approve(card(&device.act(&action, None).await.unwrap_err()));
        device.show(&row(16));
        let result = device.act(&action, Some(&receipt)).await;
        if clickable {
            card(&result.unwrap_err());
        } else {
            result.unwrap();
        }
        assert_eq!(device.presses(), presses);
    }
}

#[tokio::test]
async fn two_waiting_actions_keep_their_own_screen_and_instability() {
    let device = Device::new();
    let (a, b) = (tap("송금"), tap("결제"));
    device.show(&displayed("수량 2"));
    let (ask_a, ask_b) = tokio::join!(device.act(&a, None), device.act(&b, None));
    let (ask_a, ask_b) = (ask_a.unwrap_err(), ask_b.unwrap_err());
    assert_ne!(card(&ask_a), card(&ask_b));
    let (a1, b1) = (device.approve(card(&ask_a)), device.approve(card(&ask_b)));
    device.show(&displayed("수량 3"));
    let wrong = device.act(&b, Some(&a1)).await.unwrap_err();
    assert_eq!(
        wrong["error"], "APPROVAL_RECEIPT_BINDING_MISMATCH",
        "{wrong}"
    );
    assert!(wrong["details"]["card_id"].is_null());
    let e = device.act(&a, Some(&a1)).await.unwrap_err();
    let a2 = device.approve(card(&e));
    assert!(e["message"].as_str().unwrap().contains("수량 2"));
    device.show(&displayed("수량 4"));
    assert_eq!(
        device.act(&a, Some(&a2)).await.unwrap_err()["details"]["keeps_changing"],
        true
    );
    let e = device.act(&b, Some(&b1)).await.unwrap_err();
    assert!(e["message"].as_str().unwrap().contains("수량 2"));
    assert_eq!(device.presses(), 0);
    let b2 = device.approve(card(&e));
    device.act(&b, Some(&b2)).await.unwrap();
    assert_eq!(device.presses(), 1);
    assert_eq!(
        device.act(&a, None).await.unwrap_err()["details"]["keeps_changing"],
        true
    );
}

#[tokio::test]
async fn the_live_counter_refusal_gives_the_operator_a_way_out() {
    let device = Device::new();
    let action = tap("송금");
    let show = |n| device.show(&displayed(&format!("{n}명 보는 중")));
    show(3);
    let first = device.approve(card(&device.act(&action, None).await.unwrap_err()));
    show(4);
    let second = device.approve(card(&device.act(&action, Some(&first)).await.unwrap_err()));
    for (n, receipt) in [(5, Some(&second)), (6, None), (7, None)] {
        show(n);
        let err = device.act(&action, receipt).await.unwrap_err();
        assert_eq!(err["details"]["keeps_changing"], true, "{err}");
        assert!(err["details"]["card_id"].is_null(), "{err}");
        let message = err["message"].as_str().unwrap().to_lowercase();
        assert!(
            message.contains("still") && message.contains("do it on the phone"),
            "{err}"
        );
    }
    assert_eq!(device.presses(), 0);
}

#[tokio::test]
async fn previous_versions_cards_load_without_reusing_an_unbound_screen() {
    for had_screen in [false, true] {
        let device = Device::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let action: AndroidAction = serde_json::from_value(tap("송금")).unwrap();
        let binding = device.client.approval_broker().bind(
            "sess",
            "REVIEW-REMAINING",
            "",
            "tap",
            &json!(action),
        );
        let mut old = json!({"card_id": "legacy", "binding_digest": binding.compute_digest(), "binding": binding, "summary": "OTP번호 246813", "created_at_ms": now, "expires_at_ms": now + 60_000, "status": "pending", "requires_passkey": false});
        let shown = if had_screen {
            old["screen_digest"] = json!("legacy-screen");
            json!({"legacy-screen": ["OTP번호", "246813", "수량 3"], "orphan": ["135792"]})
        } else {
            Value::Null
        };
        let mut state = json!({"cards": {"legacy": old}});
        if had_screen {
            state["shown_screens"] = shown;
        }
        let path = device.dir.path().join("approvals.json");
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        let broker = agent_android_core::ApprovalBroker::default().with_disk_path(path.clone());
        let loaded = broker.get_card("legacy").unwrap();
        assert!(loaded.summary.contains("OTP번호") && !loaded.summary.contains("246813"));
        let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(!state["cards"].to_string().contains("246813"));
        assert!(!state["shown_screens"].to_string().contains("246813"));
        assert!(state["shown_screens"]["orphan"].is_null());
        if had_screen {
            assert_eq!(
                broker.shown_for("legacy-screen").unwrap(),
                ["OTP번호", "****", "수량 3"]
            );
        }
        let receipt = device.approve("legacy");
        device.show(&displayed("수량 7"));
        let err = device.act(&tap("송금"), Some(&receipt)).await.unwrap_err();
        if had_screen {
            card(&err);
        } else {
            assert_eq!(err["error"], "APPROVAL_RECEIPT_NO_SCREEN", "{err}");
        }
        assert_eq!(device.presses(), 0);
    }
}

#[tokio::test]
async fn one_missing_secondary_geometry_read_never_hides_app_changes() {
    for changed in [false, true] {
        let device = Device::new();
        let mut action = tap("송금");
        action["display_id"] = json!(2);
        device
            .backend
            .state
            .lock()
            .unwrap()
            .vdisplay_geometries
            .insert(2, ScreenGeometry::new(1080, 2000, 480, 0));
        let show = |clock, amount| {
            device.show(&format!(r#"<node class="android.widget.TextView" package="com.android.systemui" resource-id="com.android.systemui:id/clock" display-id="2" text="{clock}" bounds="[30,4][220,86]" />{}"#, displayed(amount)))
        };
        show("12:34", "₩50,000");
        let receipt = device.approve(card(&device.act(&action, None).await.unwrap_err()));
        show("12:35", if changed { "₩60,000" } else { "₩50,000" });
        device.backend.state.lock().unwrap().mock_geometry_fail_once = Some(2);
        let result = device.act(&action, Some(&receipt)).await;
        if changed {
            card(&result.unwrap_err());
        } else {
            result.unwrap();
        }
        assert_eq!(device.presses(), usize::from(!changed));
    }
}
