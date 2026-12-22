#![forbid(unsafe_code)]

use std::sync::Arc;

use agent_android_core::{AndroidAction, AndroidClient, MockAndroidBackend};
use agent_android_protocol::InputFastEvent;
use android_execution_kernel::replay::{ActionEvent, ActionKind, ScreenContext};
use serde_json::json;
use tempfile::TempDir;

#[tokio::test]
async fn denied_actions_never_call_transport_and_devices_fence_independently() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());

    // 1. Read-only client (allow_control = false) never calls backend transport on act()
    let ro_client = AndroidClient::with_backend(
        backend.clone(),
        None,
        false,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let err = ro_client
        .act(&AndroidAction {
            action: "tap".to_string(),
            serial: Some("SYNTH-1".to_string()),
            x: Some(100.0),
            y: Some(200.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);

    // 2. Per-device ActionGuard fencing isolates distinct device serials
    let rw_client = AndroidClient::with_backend(
        backend.clone(),
        None,
        true,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let screen = ScreenContext::new("com.example.shop");
    let ev1 = ActionEvent::new(1, 100, ActionKind::Tap { x: 10, y: 20 });
    let ev2 = ActionEvent::new(2, 200, ActionKind::Tap { x: 10, y: 20 });
    let ev3 = ActionEvent::new(3, 300, ActionKind::Tap { x: 10, y: 20 });

    assert!(rw_client.fence_device_action("SYNTH-1", &ev1, &screen, None).is_ok());
    assert!(rw_client.fence_device_action("SYNTH-1", &ev2, &screen, None).is_ok());
    // 3rd identical tap on SYNTH-1 is blocked by loop breaker
    let blocked = rw_client
        .fence_device_action("SYNTH-1", &ev3, &screen, None)
        .unwrap_err();
    assert_eq!(blocked.code(), "ACTION_GUARD_BLOCKED");
    // SYNTH-2 remains unaffected and independent
    assert!(rw_client.fence_device_action("SYNTH-2", &ev1, &screen, None).is_ok());
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);
}

#[tokio::test]
async fn production_act_batch_and_hid_otg_routes_enforce_action_guard_without_double_consume() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some("SYNTH-PROD-1".to_string()),
        true,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. Batch with 2 identical taps succeeds (no double-consumption on batch delegation)
    let batch_res = client
        .batch(
            &[
                json!({ "action": "tap", "x": 120.0, "y": 240.0 }),
                json!({ "action": "sleep", "seconds": 0.07 }),
                json!({ "action": "tap", "x": 120.0, "y": 240.0 }),
            ],
            None,
            true,
            false,
            false,
            Some("SYNTH-PROD-1"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(batch_res["ok"], true, "batch_res={batch_res}");
    let logs_after_batch = backend.state.lock().unwrap().action_log.len();
    assert_eq!(logs_after_batch, 2);

    // 2. 3rd identical tap via act() hits the same per-device ActionGuard loop breaker BEFORE transport
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let loop_err = client
        .act(&AndroidAction {
            action: "tap".to_string(),
            serial: Some("SYNTH-PROD-1".to_string()),
            x: Some(120.0),
            y: Some(240.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(loop_err.code(), "ACTION_GUARD_BLOCKED");
    assert_eq!(backend.state.lock().unwrap().action_log.len(), logs_after_batch);

    // 3. type_text metadata never leaks raw text into ActionGuard errors
    let secret_text = "SuperSecretValue999";
    for _ in 0..2 {
        tokio::time::sleep(std::time::Duration::from_millis(70)).await;
        let ok = client
            .act(&AndroidAction {
                action: "type_text".to_string(),
                serial: Some("SYNTH-PROD-2".to_string()),
                text: Some(secret_text.to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ok"], true);
    }
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let text_loop_err = client
        .act(&AndroidAction {
            action: "type_text".to_string(),
            serial: Some("SYNTH-PROD-2".to_string()),
            text: Some(secret_text.to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(text_loop_err.code(), "ACTION_GUARD_BLOCKED");
    assert!(!text_loop_err.to_string().contains(secret_text));

    // 4. HID/OTG routes (send_input_fast & otg_op) are fenced per-device before transport
    let fast_ev = [InputFastEvent::touch(0, 0, 0, 50.0, 60.0, 1.0, 0)];
    for _ in 0..2 {
        tokio::time::sleep(std::time::Duration::from_millis(70)).await;
        assert!(
            client
                .send_input_fast(&fast_ev, Some("SYNTH-HID-1"), None, None)
                .await
                .is_ok()
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let fast_err = client
        .send_input_fast(&fast_ev, Some("SYNTH-HID-1"), None, None)
        .await
        .unwrap_err();
    assert_eq!(fast_err.code(), "ACTION_GUARD_BLOCKED");

    for _ in 0..2 {
        tokio::time::sleep(std::time::Duration::from_millis(70)).await;
        assert!(
            client
                .otg_op("tap", Some("1000,2000"), 0, 0, 0, Some("SYNTH-OTG-1"))
                .await
                .is_ok()
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    let otg_err = client
        .otg_op("tap", Some("1000,2000"), 0, 0, 0, Some("SYNTH-OTG-1"))
        .await
        .unwrap_err();
    assert_eq!(otg_err.code(), "ACTION_GUARD_BLOCKED");

    // 5. Unknown foreground package fails closed via ActionGuard before transport
    tokio::time::sleep(std::time::Duration::from_millis(70)).await;
    backend.state.lock().unwrap().foreground_package = String::new();
    let logs_before_unknown = backend.state.lock().unwrap().action_log.len();
    let unknown_err = client
        .act(&AndroidAction {
            action: "tap".to_string(),
            serial: Some("SYNTH-PROD-3".to_string()),
            x: Some(300.0),
            y: Some(400.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(unknown_err.code(), "ACTION_GUARD_BLOCKED");
    assert_eq!(
        backend.state.lock().unwrap().action_log.len(),
        logs_before_unknown
    );
}

#[tokio::test]
async fn paging_and_backing_out_repeat_freely_while_repeated_clicks_stay_blocked() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());
    backend.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy><node text="Home" class="android.widget.TextView" bounds="[0,0][1080,2400]"/></hierarchy>"#
            .to_string(),
    );
    let client = AndroidClient::with_backend(
        backend,
        Some("SYNTH-NAV-1".to_string()),
        true,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let run = |action: AndroidAction| {
        let client = &client;
        async move {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            client.act(&action).await
        }
    };
    let act = |name: &str| AndroidAction {
        action: name.to_string(),
        serial: Some("SYNTH-NAV-1".to_string()),
        ..Default::default()
    };

    for _ in 0..4 {
        run(act("scroll")).await.unwrap();
    }
    for _ in 0..4 {
        run(AndroidAction {
            x: Some(500.0),
            y: Some(1500.0),
            x2: Some(500.0),
            y2: Some(600.0),
            ..act("swipe")
        })
        .await
        .unwrap();
    }
    for _ in 0..4 {
        run(act("back")).await.unwrap();
    }

    let click = || AndroidAction {
        buttons: Some(1),
        ..act("uhid_mouse")
    };
    run(click()).await.unwrap();
    run(click()).await.unwrap();
    let err = run(click()).await.unwrap_err();
    assert_eq!(err.code(), "ACTION_GUARD_BLOCKED");
}

#[tokio::test]
async fn mux_lease_op_denies_mutations_on_estop_and_pause_while_status_stays_readable() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        backend,
        Some("SYNTH-ESTOP".to_string()),
        true,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // Trigger E-STOP
    client
        .estop_trigger(Some("emergency test".to_string()), "test-harness", None)
        .await
        .unwrap();

    // Mutating mux_lease_op is denied with ESTOP_ACTIVE
    let err = client
        .mux_lease_op(
            "acquire",
            "SYNTH-ESTOP",
            Some("worker-1"),
            30_000,
            None,
            Some("sess-estop-1"),
            true,
            true,
        )
        .unwrap_err();
    assert_eq!(err.code(), "ESTOP_ACTIVE");

    // Read-only status remains allowed
    let st = client
        .mux_lease_op(
            "status",
            "SYNTH-ESTOP",
            None,
            30_000,
            None,
            None,
            true,
            true,
        )
        .unwrap();
    assert!(st.ok);
}
