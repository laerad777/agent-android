//! Unit tests for `AndroidClient`.

use std::sync::Arc;
use std::time::Duration;

use agent_android_protocol::ScreenGeometry;
use agent_android_vision::{BBox, CoordinateSpace, UiElement, logical_to_physical_point};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::backend::MockAndroidBackend;
use crate::error::{CoreError, EXIT_POLICY};
use crate::eval::TaskEvalSpec;
use crate::ipc::RpcDispatcher;
use crate::runtime_paths::write_private_bytes;
use crate::secrets::InMemorySecretProvider;

// Public test-only CA + localhost leaf P-256 certificate & PKCS8 key (CN=localhost, SAN=127.0.0.1).
const TEST_HTTPS_CA_DER: &[u8] = &[
    48, 130, 1, 112, 48, 130, 1, 22, 160, 3, 2, 1, 2, 2, 20, 67, 102, 65, 44, 47, 222, 16, 9, 54,
    63, 220, 14, 170, 15, 246, 204, 35, 42, 48, 140, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2,
    48, 21, 49, 19, 48, 17, 6, 3, 85, 4, 3, 12, 10, 84, 101, 115, 116, 82, 111, 111, 116, 67, 65,
    48, 32, 23, 13, 50, 54, 49, 50, 48, 56, 49, 53, 48, 54, 50, 52, 90, 24, 15, 50, 49, 48, 48, 49,
    49, 49, 48, 49, 53, 48, 54, 50, 52, 90, 48, 21, 49, 19, 48, 17, 6, 3, 85, 4, 3, 12, 10, 84,
    101, 115, 116, 82, 111, 111, 116, 67, 65, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6,
    8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 86, 72, 178, 71, 149, 28, 78, 124, 231, 40, 97,
    55, 11, 158, 118, 53, 89, 26, 225, 17, 160, 3, 180, 34, 201, 8, 77, 6, 28, 118, 61, 227, 93,
    49, 185, 56, 97, 129, 201, 120, 198, 91, 106, 234, 180, 234, 91, 87, 172, 238, 62, 233, 203,
    252, 129, 113, 19, 216, 191, 27, 66, 201, 49, 233, 163, 66, 48, 64, 48, 15, 6, 3, 85, 29, 19,
    1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 1, 6, 48,
    29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 1, 203, 57, 13, 99, 233, 207, 95, 167, 60, 59, 42, 107,
    119, 229, 150, 91, 114, 148, 200, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48,
    69, 2, 32, 67, 64, 79, 71, 87, 243, 85, 150, 178, 231, 95, 135, 56, 244, 196, 76, 35, 117, 231,
    243, 120, 79, 137, 34, 170, 193, 31, 215, 68, 176, 72, 55, 2, 33, 0, 225, 201, 36, 164, 170,
    45, 52, 239, 162, 48, 63, 96, 226, 209, 83, 228, 189, 143, 36, 180, 15, 164, 65, 48, 196, 100,
    229, 132, 174, 180, 247, 200,
];
const TEST_HTTPS_LEAF_DER: &[u8] = &[
    48, 130, 1, 192, 48, 130, 1, 102, 160, 3, 2, 1, 2, 2, 20, 74, 238, 86, 171, 95, 228, 245, 16,
    200, 49, 29, 217, 95, 106, 109, 251, 48, 234, 15, 134, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4,
    3, 2, 48, 21, 49, 19, 48, 17, 6, 3, 85, 4, 3, 12, 10, 84, 101, 115, 116, 82, 111, 111, 116, 67,
    65, 48, 32, 23, 13, 50, 54, 49, 50, 48, 56, 49, 53, 48, 54, 50, 52, 90, 24, 15, 50, 49, 48, 48,
    49, 49, 49, 48, 49, 53, 48, 54, 50, 52, 90, 48, 20, 49, 18, 48, 16, 6, 3, 85, 4, 3, 12, 9, 108,
    111, 99, 97, 108, 104, 111, 115, 116, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8,
    42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 100, 239, 80, 39, 183, 240, 17, 233, 80, 71, 219,
    45, 238, 33, 110, 74, 69, 230, 138, 92, 73, 175, 134, 59, 150, 33, 15, 63, 154, 7, 9, 238, 71,
    171, 54, 247, 133, 255, 54, 167, 180, 247, 252, 141, 11, 11, 26, 182, 213, 83, 8, 134, 170, 19,
    152, 29, 202, 15, 124, 143, 155, 33, 14, 220, 163, 129, 146, 48, 129, 143, 48, 12, 6, 3, 85,
    29, 19, 1, 1, 255, 4, 2, 48, 0, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 7, 128, 48,
    19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48, 26, 6, 3, 85, 29, 17,
    4, 19, 48, 17, 130, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 135, 4, 127, 0, 0, 1, 48, 29,
    6, 3, 85, 29, 14, 4, 22, 4, 20, 205, 211, 149, 103, 151, 114, 127, 117, 255, 104, 100, 110,
    128, 233, 69, 139, 56, 5, 172, 243, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22, 128, 20, 1, 203,
    57, 13, 99, 233, 207, 95, 167, 60, 59, 42, 107, 119, 229, 150, 91, 114, 148, 200, 48, 10, 6, 8,
    42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48, 69, 2, 33, 0, 169, 111, 141, 41, 228, 242, 148,
    123, 100, 29, 124, 3, 4, 16, 163, 178, 92, 214, 251, 15, 133, 93, 93, 175, 25, 169, 28, 197, 8,
    231, 231, 92, 2, 32, 96, 112, 28, 21, 164, 34, 218, 58, 122, 160, 71, 84, 213, 80, 96, 118, 77,
    39, 101, 80, 34, 227, 145, 85, 43, 229, 205, 9, 105, 175, 153, 26,
];
const TEST_HTTPS_LEAF_KEY_DER: &[u8] = &[
    48, 129, 135, 2, 1, 0, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3,
    1, 7, 4, 109, 48, 107, 2, 1, 1, 4, 32, 146, 19, 161, 101, 24, 131, 177, 182, 228, 33, 33, 249,
    250, 77, 52, 198, 60, 243, 244, 101, 61, 174, 211, 183, 127, 2, 5, 253, 183, 61, 95, 67, 161,
    68, 3, 66, 0, 4, 100, 239, 80, 39, 183, 240, 17, 233, 80, 71, 219, 45, 238, 33, 110, 74, 69,
    230, 138, 92, 73, 175, 134, 59, 150, 33, 15, 63, 154, 7, 9, 238, 71, 171, 54, 247, 133, 255,
    54, 167, 180, 247, 252, 141, 11, 11, 26, 182, 213, 83, 8, 134, 170, 19, 152, 29, 202, 15, 124,
    143, 155, 33, 14, 220,
];

#[tokio::test]
async fn wait_ready_zero_screenshots_and_sensitive_app_departure() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    let client = Arc::new(
        AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            true,
            false,
            None,
            tmp.path().to_path_buf(),
        )
        .with_blocked_prefixes(vec!["viva.republica.toss".into()]),
    );

    let m2 = mock.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        m2.state.lock().unwrap().foreground_package = "com.android.settings".into();
    });

    let res = client
        .wait_ready(&WaitReadyOptions {
            session_key: Some("w1".into()),
            owner: Some("qa".into()),
            reason: Some("after banking".into()),
            auto_acquire: true,
            timeout: Some(3.0),
            interval: Some(0.05),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["ready"], true);
    assert_eq!(res["screenshots_taken"], 0);
    assert_eq!(res["acquired"], true);
    assert_eq!(res["foreground_package"], "com.android.settings");
}

#[tokio::test]
async fn observe_delta_cache_hit_false_then_true_across_clients() {
    // Two separate AndroidClient instances sharing one runtime_dir simulate
    // separate CLI processes: first observe must miss, second (unchanged
    // frame) must hit via the disk-backed ObservationDeltaCache.
    let tmp = tempfile::tempdir().unwrap();
    let opts = ObserveOptions {
        elements_mode: Some("vision".into()),
        ..Default::default()
    };
    let c1 = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let (obs1, _) = c1.observe(&opts).await.unwrap();
    assert_eq!(obs1["ok"], true, "{obs1}");
    assert!(obs1["element_count"].as_u64().unwrap_or(0) > 0, "{obs1}");
    assert_eq!(obs1["cache_hit"], false, "first observe: {obs1}");

    let c2 = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let (obs2, _) = c2.observe(&opts).await.unwrap();
    assert_eq!(obs2["ok"], true, "{obs2}");
    assert_eq!(obs2["cache_hit"], true, "unchanged second observe must hit: {obs2}");
    assert_eq!(obs2["element_count"], obs1["element_count"]);
}

#[tokio::test]
async fn observe_delta_cache_same_client_second_call_hits() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let opts = ObserveOptions {
        elements_mode: Some("vision".into()),
        ..Default::default()
    };
    let (o1, _) = client.observe(&opts).await.unwrap();
    assert_eq!(o1["cache_hit"], false, "{o1}");
    let (o2, _) = client.observe(&opts).await.unwrap();
    assert_eq!(o2["cache_hit"], true, "{o2}");
}

#[tokio::test]
async fn mock_observe_read_find_batch_and_korean_typing() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

    let (obs, img) = client
        .observe(&ObserveOptions {
            som: true,
            grid: true,
            include_image: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs["ok"], true);
    assert!(obs["element_count"].as_u64().unwrap() > 0);
    assert_eq!(img.unwrap().mime_type, "image/jpeg");

    let found = client
        .find(
            &Value::String(r#"role=toggle checked=true"#.into()),
            None,
            false,
            None,
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(found["count"], 1);

    let typed = client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("안녕하세요 러스트 QA 🚀".into()),
            clear: true,
            verify: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(typed["ok"], true);
    assert_eq!(typed["verified"], true);
}

#[tokio::test]
async fn swipe_dismisses_open_ime_and_launch_supports_clear_task_and_toggle_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().keyboard_shown = true;
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. Swipe with keyboard_shown=true sends BACK first and reports ime_dismissed=true.
    let sw1 = client
        .act(&AndroidAction {
            action: "swipe".into(),
            direction: Some("up".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sw1["ok"], true);
    assert_eq!(sw1["ime_dismissed"], true);
    assert!(!mock.state.lock().unwrap().keyboard_shown);

    // Wait past rate limiter (50ms) and swipe again with keyboard hidden -> NO BACK sent.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let log_before = mock.state.lock().unwrap().action_log.len();
    let sw2 = client
        .act(&AndroidAction {
            action: "swipe".into(),
            direction: Some("up".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sw2["ime_dismissed"], false);
    assert_eq!(mock.state.lock().unwrap().action_log.len(), log_before + 1);

    // 2. launch_app with clear_task=true reports clear_task=true.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let launched = client
        .act(&AndroidAction {
            action: "launch_app".into(),
            package: Some("com.android.settings".into()),
            clear_task: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(launched["ok"], true);
    assert_eq!(launched["clear_task"], true);

    // 3. Tapping Settings Switch requires confirm_risky (APPROVAL_REQUIRED).
    tokio::time::sleep(Duration::from_millis(60)).await;
    let err = client
        .act(&AndroidAction {
            action: "tap".into(),
            selector: Some(Value::String(r#"role=toggle"#.into())),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED");

    tokio::time::sleep(Duration::from_millis(60)).await;
    let ok_toggle = client
        .act(&AndroidAction {
            action: "tap".into(),
            selector: Some(Value::String(r#"role=toggle"#.into())),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok_toggle["ok"], true);
}

#[tokio::test]
async fn p0_p1_p2_dnd_restore_pinned_refs_pinch_vdisplay_privacy_and_composable_wait() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. DND on -> sleep_session() ACTUALLY restores prior zen_mode!
    let _ = client.dnd("on", None, None).await.unwrap();
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("global".into(), "zen_mode".into()))
            .map(String::as_str),
        Some("1")
    );
    let slept = client.sleep_session().await;
    assert_eq!(slept["ok"], true);
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("global".into(), "zen_mode".into()))
            .map(String::as_str),
        Some("0")
    );

    // 2. Generation-pinned ref succeeds on gen 1, fails with STALE_REF_GENERATION after gen 2
    let (obs1, _) = client
        .observe(&ObserveOptions {
            include_diff: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let g1 = obs1["refs_generation"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let tap_ok = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some(format!("@e1-s{g1}")),
            confirm_risky: true,
            request_id: Some("idemp-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tap_ok["ok"], true);

    // Replaying same request_id is rejected idempotently!
    let dup_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some(format!("@e1-s{g1}")),
            confirm_risky: true,
            request_id: Some("idemp-1".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(dup_err.code(), "DUPLICATE_REQUEST_ID");

    // Second observe increments generation -> old pinned ref rejected!
    let _ = client.observe(&ObserveOptions::default()).await.unwrap();
    let stale_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some(format!("@e1-s{g1}")),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stale_err.code(), "STALE_REF_GENERATION");

    // 3. Native multi-touch pinch & smooth drag + headless VirtualDisplay
    tokio::time::sleep(Duration::from_millis(60)).await;
    let pinch_res = client
        .act(&AndroidAction {
            action: "pinch".into(),
            scale: Some(1.6),
            steps: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(pinch_res["ok"], true);
    assert_eq!(pinch_res["transport"], "mock_multitouch");

    tokio::time::sleep(Duration::from_millis(60)).await;
    let vd = client
        .vdisplay("create", None, 1080, 1920, 320, None)
        .await
        .unwrap();
    assert_eq!(vd["ok"], true);
    let vd_id = vd["display_id"].as_u64().unwrap() as u32;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let vd_off = client
        .vdisplay("destroy", Some(vd_id), 1080, 1920, 320, None)
        .await
        .unwrap();
    assert_eq!(vd_off["ok"], true);

    // 4. Privacy mode refuses writing irreversible [REDACTED:*] placeholders
    tokio::time::sleep(Duration::from_millis(60)).await;
    let red_err = client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("card [REDACTED:CARD]".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(red_err.code(), "REDACTED_TOKEN_REFUSED");

    // 5. Composable AND/OR wait condition succeeds immediately on mock foreground + text
    let wait_res = client
        .wait(&WaitOptions {
            condition: Some(Postcondition::All {
                conditions: vec![
                    Postcondition::ForegroundPackage {
                        package: "com.android.settings".into(),
                    },
                    Postcondition::TextContains {
                        text: "Wi-Fi".into(),
                    },
                ],
            }),
            timeout: Some(2.0),
            interval: Some(0.1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(wait_res["matched"], true);
}

#[tokio::test]
async fn wait_shorthand_tagged_malformed_rejection_eval_task_vdisplay_toasts_rotation_and_find_visual()
 {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().toasts = vec!["Saved successfully".into()];
    // Custom 64x64 mock PNG with a bright Cobalt (#3A5CFF) patch at (16..32, 20..36)
    // and a high-contrast 12x12 checkerboard template at (40..52, 8..20).
    let mut screen_img = image::RgbaImage::from_pixel(64, 64, image::Rgba([240, 240, 240, 255]));
    for y in 20..36u32 {
        for x in 16..32u32 {
            screen_img.put_pixel(x, y, image::Rgba([58, 92, 255, 255]));
        }
    }
    let mut tmpl_img = image::RgbaImage::new(12, 12);
    for y in 0..12u32 {
        for x in 0..12u32 {
            let c = if ((x + y) & 1) == 0 { 20u8 } else { 235u8 };
            let px = image::Rgba([c, c, c, 255]);
            tmpl_img.put_pixel(x, y, px);
            screen_img.put_pixel(40 + x, 8 + y, px);
        }
    }
    let mut screen_png = Vec::new();
    image::DynamicImage::ImageRgba8(screen_img)
        .write_to(
            &mut std::io::Cursor::new(&mut screen_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    let mut tmpl_png = Vec::new();
    image::DynamicImage::ImageRgba8(tmpl_img)
        .write_to(
            &mut std::io::Cursor::new(&mut tmpl_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    let tmpl_path = tmp.path().join("checker.png");
    write_private_bytes(&tmpl_path, &tmpl_png).unwrap();
    mock.state.lock().unwrap().mock_png_override = Some(screen_png);

    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. Toasts surface in both observe() and read()
    let (obs, _) = client
        .observe(&ObserveOptions {
            display_id: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs["toasts"], json!(["Saved successfully"]));
    assert_eq!(obs["display_id"], 2);
    let rd = client
        .read(None, false, false, false, false, None, Some(2))
        .await
        .unwrap();
    assert_eq!(rd["toasts"], json!(["Saved successfully"]));
    assert_eq!(rd["display_id"], 2);

    // 2. Wait RPC: shorthand AND tagged both succeed, malformed {"bogus":123} -> INVALID_PARAMS!
    let sh_res = client
        .dispatch(
            "wait",
            json!({
                "condition": { "all": [{ "foreground": "com.android.settings" }, { "text": "Wi-Fi" }] },
                "timeout": 2.0,
                "interval": 0.05
            }),
        )
        .await
        .unwrap();
    assert_eq!(sh_res["matched"], true);

    let tag_res = client
        .dispatch(
            "wait",
            json!({
                "condition": { "op": "all", "conditions": [
                    { "op": "foreground_package", "package": "com.android.settings" },
                    { "op": "text_contains", "text": "Saved successfully" }
                ]},
                "timeout": 2.0,
                "interval": 0.05
            }),
        )
        .await
        .unwrap();
    assert_eq!(tag_res["matched"], true);

    let bad_err = client
        .dispatch(
            "wait",
            json!({ "condition": { "bogus": 123 }, "timeout": 1.0 }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.code(), "INVALID_PARAMS");

    // 3. TaskEval RPC end-to-end
    let eval_res = client
        .dispatch(
            "eval_task",
            json!({
                "spec": {
                    "task_id": "settings_smoke",
                    "assertions": [
                        { "name": "fg_settings", "condition": { "foreground": "com.android.settings" } },
                        { "name": "has_wifi", "condition": { "text": "Wi-Fi" } }
                    ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(eval_res["ok"], true);
    assert_eq!(eval_res["all_passed"], true);
    assert_eq!(eval_res["score"], 1.0);

    // 4. act(action="vdisplay") works without Unsupported action 'vdisplay' + display_id plumbing
    tokio::time::sleep(Duration::from_millis(60)).await;
    let vd_act = client
        .act(&AndroidAction {
            action: "vdisplay".into(),
            direction: Some("create".into()),
            width: Some(720),
            height: Some(1280),
            dpi: Some(280),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(vd_act["ok"], true);
    assert_eq!(vd_act["width"], 720);
    assert_eq!(vd_act["height"], 1280);
    assert_eq!(vd_act["dpi"], 280);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let launch_vd = client
        .act(&AndroidAction {
            action: "launch_app".into(),
            package: Some("com.android.settings".into()),
            display_id: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(launch_vd["display_id"], 2);

    // 5. find_visual (template + color) & MCP template path confinement
    let tmpl_res = client
        .find_visual(
            None,
            Some("checker.png"),
            None,
            None,
            Some(0.9),
            Some(3),
            None,
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tmpl_res["mode"], "template");
    assert_eq!(tmpl_res["count"], 1);
    assert_eq!(tmpl_res["matches"][0]["bounds"]["x"], 40);
    assert_eq!(tmpl_res["matches"][0]["bounds"]["y"], 8);

    let color_res = client
        .find_visual(
            None,
            None,
            Some("#3A5CFF"),
            Some(8),
            None,
            None,
            None,
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(color_res["mode"], "color");
    assert_eq!(color_res["count"], 1);
    assert_eq!(color_res["matches"][0]["bounds"]["x"], 16);
    assert_eq!(color_res["matches"][0]["bounds"]["y"], 20);

    let esc_err = client
        .find_visual(
            None,
            Some("../escape.png"),
            None,
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(esc_err.code(), "UNSAFE_OUTPUT_PATH");

    // 6. Rotation settings journaled before rotate & recovered by a fresh client after simulated SIGKILL
    mock.state.lock().unwrap().settings.insert(
        ("system".into(), "accelerometer_rotation".into()),
        "1".into(),
    );
    mock.state
        .lock()
        .unwrap()
        .settings
        .insert(("system".into(), "user_rotation".into()), "0".into());
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = client
        .act(&AndroidAction {
            action: "rotate".into(),
            direction: Some("landscape".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    // Simulate process crash (do NOT call sleep_session) -> fresh client recovers journal!
    let fresh_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    // Simulate device left in rotated state before crash recovery
    mock.state.lock().unwrap().settings.insert(
        ("system".into(), "accelerometer_rotation".into()),
        "0".into(),
    );
    mock.state
        .lock()
        .unwrap()
        .settings
        .insert(("system".into(), "user_rotation".into()), "1".into());
    let rec = fresh_client.recover_orphaned_settings().await;
    assert_eq!(rec["ok"], true);
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("system".into(), "accelerometer_rotation".into()))
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("system".into(), "user_rotation".into()))
            .map(String::as_str),
        Some("0")
    );

    // 7. Rotated coordinate resolution roundtrips cleanly
    let landscape = ScreenGeometry::new(2400, 1080, 420, 90);
    let ((lx, ly), (px, py)) =
        resolve_rotated_point(500.0, 500.0, CoordinateSpace::Vlm1000, landscape).unwrap();
    assert_eq!((lx, ly), (1200, 540));
    assert_eq!(
        (px, py),
        logical_to_physical_point(1200, 540, 1080, 2400, 90)
    );

    // 8. Honest capabilities report
    let caps = client.capabilities().await;
    assert_eq!(
        caps["vision"]["macos_vision_available"],
        cfg!(target_os = "macos")
    );
    assert_eq!(caps["vision"]["pure_rust_template_color_matcher"], true);
    assert_eq!(caps["vision"]["pure_rust_feature_matcher"], true);
    assert_eq!(caps["vision"]["frame_ocr_cache"], true);
    assert_eq!(caps["features"]["pure_rust_direct_adb"], true);
    assert_eq!(caps["features"]["scrcpy_builtin_h264_decoder"], true);
    assert_eq!(caps["features"]["contextual_ner_pii"], true);
    assert_eq!(caps["features"]["deep_sqlite_fs_content_eval"], true);
    assert!(caps.get("scrcpy_live_stream_ready").is_some());
}

#[tokio::test]
async fn android_client_captures_frames_from_attached_loopback_scrcpy_stream() {
    use agent_android_protocol::{
        SCRCPY_CODEC_ID_H264, ScrcpyStreamClient, TYPE_INJECT_TOUCH_EVENT, TYPE_SET_CLIPBOARD,
        find_ffmpeg_bin,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let Some(ffmpeg) = find_ffmpeg_bin() else {
        // Host lacks ffmpeg; skip live H.264 decode portion cleanly.
        return;
    };

    // Generate a tiny 2-frame offline Annex-B H.264 bitstream via host ffmpeg (zero device/network)
    let enc = tokio::process::Command::new(&ffmpeg)
        .args([
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=size=64x64:rate=10",
            "-frames:v",
            "2",
            "-pix_fmt",
            "yuv420p",
            "-c:v",
            "libx264",
            "-profile:v",
            "baseline",
            "-tune",
            "zerolatency",
            "-f",
            "h264",
            "pipe:1",
        ])
        .output()
        .await
        .unwrap();
    if !enc.status.success() || enc.stdout.is_empty() {
        return;
    }
    let h264_bytes = enc.stdout;

    let video_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let video_addr = video_listener.local_addr().unwrap();
    let control_addr = control_listener.local_addr().unwrap();

    let video_srv = tokio::spawn(async move {
        let (mut sock, _) = video_listener.accept().await.unwrap();
        let mut hs = [0u8; 77];
        hs[0] = 0x00;
        hs[1..13].copy_from_slice(b"LoopbackDev1");
        hs[65..69].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
        hs[69..73].copy_from_slice(&64u32.to_be_bytes());
        hs[73..77].copy_from_slice(&64u32.to_be_bytes());
        sock.write_all(&hs).await.unwrap();

        // Send Annex-B H.264 stream as a keyframe packet
        let mut hdr = [0u8; 12];
        hdr[0..8].copy_from_slice(&((1u64 << 61) | 10_000u64).to_be_bytes());
        hdr[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
        sock.write_all(&hdr).await.unwrap();
        sock.write_all(&h264_bytes).await.unwrap();
        sock.flush().await.unwrap();
        // Keep socket open briefly so ffmpeg decodes cleanly
        tokio::time::sleep(Duration::from_millis(800)).await;
    });

    let control_srv = tokio::spawn(async move {
        let (mut sock, _) = control_listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert!(
            !received.is_empty(),
            "Expected scrcpy control packets on loopback control socket"
        );
        assert!(
            received[0] == TYPE_INJECT_TOUCH_EVENT || received[0] == TYPE_SET_CLIPBOARD,
            "Unexpected scrcpy control packet type: {}",
            received[0]
        );
    });

    let stream = Arc::new(
        ScrcpyStreamClient::connect_sockets_with_ffmpeg(
            video_addr,
            control_addr,
            Some(ffmpeg),
            Duration::from_secs(4),
        )
        .await
        .unwrap(),
    );

    // Wait until ffmpeg decodes at least 1 frame into PNG
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while stream.latest_frame_png().await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for loopback scrcpy ffmpeg PNG frame"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let tmp = tempfile::tempdir().unwrap();
    // Supply the primary geometry to the press path without connecting to any phone.
    let adb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adb_port = adb_listener.local_addr().unwrap().port();
    let adb_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = adb_listener.accept().await {
            tokio::spawn(async move {
                let mut len = [0; 4];
                while sock.read_exact(&mut len).await.is_ok() {
                    let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
                    let mut buf = vec![0; n];
                    sock.read_exact(&mut buf).await.unwrap();
                    let req = String::from_utf8(buf).unwrap();
                    sock.write_all(b"OKAY").await.unwrap();
                    if req.starts_with("host:transport:") { continue; }
                    if req.ends_with(":features") {
                        sock.write_all(b"0008shell_v2").await.unwrap();
                    } else if req.starts_with("shell,v2") {
                        let text = if req.contains("wm size") { "Physical size: 1080x2400\n" }
                            else if req.contains("wm density") { "Physical density: 420\n" }
                            else if req.contains("dumpsys display") { "mCurrentOrientation=0\n" }
                            else { "" };
                        let mut data = vec![1];
                        data.extend_from_slice(&(text.len() as u32).to_le_bytes());
                        data.extend_from_slice(text.as_bytes());
                        data.extend_from_slice(&[3, 1, 0, 0, 0, 0]);
                        let _ = sock.write_all(&data).await;
                    }
                    break;
                }
            });
        }
    });
    let offline_adb = AdbClient::with_rpc(
        Some(PathBuf::from("/nonexistent-adb-offline-test")),
        agent_android_protocol::AdbServerRpc::new("127.0.0.1", adb_port),
    );
    let backend = Arc::new(AdbBackend::new(
        offline_adb,
        tmp.path().to_path_buf(),
        false,
    ));
    backend.attach_scrcpy_stream("LOOPBACK-SCRCPY-1", Arc::clone(&stream));

    let client = AndroidClient::with_backend(
        backend.clone(),
        Some("LOOPBACK-SCRCPY-1".into()),
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // Observe MUST capture directly from the live loopback scrcpy stream!
    let (obs, _) = client
        .observe(&ObserveOptions {
            elements_mode: Some("none".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs["ok"], true);
    assert_eq!(obs["capture_format"], "scrcpy_live_h264");
    // Physical display geometry stays authoritative even when the live H.264 stream is downscaled.
    assert_eq!(obs["width"], 1080);
    assert_eq!(obs["height"], 2400);
    let saved_png = obs["image_path"].as_str().unwrap();
    assert!(Path::new(saved_png).is_file());
    assert_eq!(image::image_dimensions(saved_png).unwrap(), (64, 64));

    // Pinch fast path routes directly through scrcpy_multitouch!
    let pinch_res = client
        .act(&AndroidAction {
            action: "pinch".into(),
            // Nothing can be read from this device, so the gate wants an approval.
            confirm_risky: true,
            scale: Some(1.4),
            steps: Some(4),
            duration: Some(0.08),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(pinch_res["transport"], "scrcpy_multitouch");

    // sleep_session() closes all attached scrcpy streams cleanly
    let _ = client.sleep_session().await;
    assert_eq!(backend.capabilities()["scrcpy_active_streams"], 0);
    adb_server.abort();

    let _ = control_srv.await;
    let _ = video_srv.await;
}

#[tokio::test]
async fn wave2_safety_gates_record_ipc_resume_dangerous_keys_messenger_and_samsung_pay_handle() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());

    // 1. P0-CO-03: record("start") blocked in read-only mode; status/stop still allowed
    let ro_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    assert_eq!(
        ro_client
            .record("start", None, None, 10.0, false)
            .await
            .unwrap_err()
            .code(),
        "CONTROL_DISABLED"
    );
    assert!(
        ro_client
            .record("status", None, None, 10.0, false)
            .await
            .is_ok()
    );

    let rw_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec![
        "viva.republica.toss".into(),
        "com.samsung.android.spay".into(),
    ])
    .with_skip_lineage_check_for_test(true);
    // Paused blocks record("start")
    rw_client.pause(Some("human check".into()));
    assert_eq!(
        rw_client
            .record("start", None, None, 10.0, false)
            .await
            .unwrap_err()
            .code(),
        "PAUSED_BY_HUMAN"
    );

    // 2. P0-CO-07: daemon IPC `resume` rejects unconditionally EVEN with `operator_cli: true`!
    let ipc_err = rw_client
        .dispatch("resume", json!({ "operator_cli": true }))
        .await
        .unwrap_err();
    assert_eq!(ipc_err.code(), "OPERATOR_ONLY");
    assert!(rw_client.policy().is_paused());
    // Local CLI resume clears pause.json cleanly
    rw_client.resume_local().unwrap();
    assert!(!rw_client.policy().is_paused());

    // Sensitive foreground package blocks record("start")
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    assert_eq!(
        rw_client
            .record("start", None, None, 10.0, false)
            .await
            .unwrap_err()
            .code(),
        "BLOCKED_SENSITIVE_APP"
    );
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();

    // 3. P0-CO-06: Dangerous hardware keys require confirm_risky=true
    let pwr_err = rw_client
        .act(&AndroidAction {
            action: "press_button".into(),
            button: Some("power".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(pwr_err.code(), "APPROVAL_REQUIRED");
    tokio::time::sleep(Duration::from_millis(60)).await;
    let call_key_err = rw_client
        .act(&AndroidAction {
            action: "press_key".into(),
            key: Some("5".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(call_key_err.code(), "APPROVAL_REQUIRED");

    // Messenger ENTER and type_text(submit=true) require confirm_risky=true
    mock.state.lock().unwrap().foreground_package = "com.kakao.talk".into();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let msg_enter_err = rw_client
        .act(&AndroidAction {
            action: "press_key".into(),
            key: Some("enter".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(msg_enter_err.code(), "APPROVAL_REQUIRED");
    tokio::time::sleep(Duration::from_millis(60)).await;
    let msg_submit_err = rw_client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("hi".into()),
            submit: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(msg_submit_err.code(), "APPROVAL_REQUIRED");
    // With confirm_risky=true it passes!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let msg_submit_ok = rw_client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("hi".into()),
            submit: true,
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(msg_submit_ok["ok"], true);
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();

    // 4. P0-CO-05: Tapping a tiny (<15% area) Samsung Pay handle merges its package into effective_fg_pkgs
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
<node index="0" text="" resource-id="com.samsung.android.spay:id/handle" class="android.view.View" package="com.samsung.android.spay" content-desc="Samsung Wallet" clickable="true" enabled="true" bounds="[340,2350][740,2400]" />
  </node>
</hierarchy>"#
            .into(),
    );
    let _ = rw_client.observe(&ObserveOptions::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let spay_err = rw_client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(540.0),
            y: Some(2375.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(spay_err.code(), "BLOCKED_SENSITIVE_APP");

    // 5. P1-CO-07: Default call_guard=true aborts mutating action when in_call=true
    mock.state.lock().unwrap().custom_ax_xml = None;
    mock.state.lock().unwrap().in_call = true;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let call_err = rw_client
        .act(&AndroidAction {
            action: "home".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(call_err.code(), "INCOMING_CALL_ACTIVE");
    mock.state.lock().unwrap().in_call = false;
}

#[tokio::test]
async fn wave2_ime_occlusion_vdisplay_geometry_privacy_scroll_stagnation_and_helpers() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. P0-CO-01: Privacy mode masks empty password=true bounds + redacts observe.toasts
    mock.state.lock().unwrap().toasts = vec!["OTP 인증번호: 739104 for alice@example.com".into()];
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
<node index="0" text="" resource-id="com.android.settings:id/empty_pw" class="android.widget.EditText" package="com.android.settings" content-desc="" password="true" clickable="true" enabled="true" bounds="[48,900][800,1000]" />
<node index="1" text="Bluetooth" resource-id="com.android.settings:id/bt" class="android.widget.TextView" package="com.android.settings" content-desc="Bluetooth" clickable="true" enabled="true" bounds="[48,580][800,680]" />
  </node>
</hierarchy>"#
            .into(),
    );
    let (obs_priv, _) = client
        .observe(&ObserveOptions {
            privacy_redact: Some(true),
            include_image: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(obs_priv["privacy_masked_regions"].as_u64().unwrap() >= 1);
    let toast_str = obs_priv["toasts"][0].as_str().unwrap();
    assert!(!toast_str.contains("739104"));
    assert!(!toast_str.contains("alice@example.com"));
    // P1-CO-10: inline_image_size, coordinate_mapping, ax_tree_quality, screen_state emitted
    assert!(obs_priv.get("inline_image_size").is_some());
    assert!(obs_priv.get("coordinate_mapping").is_some());
    assert!(obs_priv.get("ax_tree_quality").is_some());
    assert_eq!(obs_priv["screen_state"], "normal");
    mock.state.lock().unwrap().custom_ax_xml = None;
    mock.state.lock().unwrap().toasts.clear();

    // 2. P0-CO-11: VirtualDisplay coordinate scaling uses display_id's geometry (720x1280), NOT Display 0 (1080x2400)!
    let _ = client
        .vdisplay("create", Some(2), 720, 1280, 280, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let vd_tap = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(500.0),
            y: Some(500.0),
            coord_space: Some("vlm1000".into()),
            display_id: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(vd_tap["x"], 360);
    assert_eq!(vd_tap["y"], 640);

    // 3. A swipe on another display closes the keyboard on that display, then goes. A raw tap
    // inside the keyboard is still refused.
    mock.state.lock().unwrap().keyboard_shown = true;
    mock.state.lock().unwrap().ime_bounds = Some(AxBounds::new(0, 1500, 1080, 900));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let vd_sw = client
        .act(&AndroidAction {
            action: "swipe".into(),
            direction: Some("up".into()),
            display_id: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(vd_sw["ime_dismissed"], true);
    assert_eq!(vd_sw["display_id"], 2);
    assert!(!mock.state.lock().unwrap().keyboard_shown);

    // The swipe closed the keyboard. Put it back, so a tap inside it is still refused.
    mock.state.lock().unwrap().keyboard_shown = true;
    mock.state.lock().unwrap().ime_bounds = Some(AxBounds::new(0, 1500, 1080, 900));
    let _ = client.observe(&ObserveOptions::default()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let occ_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(500.0),
            y: Some(1800.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(occ_err.code(), "IME_OCCLUDED_TARGET");
    mock.state.lock().unwrap().keyboard_shown = false;
    mock.state.lock().unwrap().ime_bounds = None;

    // 4. P1-CO-11: scroll --until stagnation breaks early with SCROLL_END_REACHED
    tokio::time::sleep(Duration::from_millis(60)).await;
    let scroll_res = client
        .act(&AndroidAction {
            action: "scroll".into(),
            direction: Some("down".into()),
            until: Some(Value::String("NonExistentItemXYZ".into())),
            max_steps: Some(8),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(scroll_res["error"], "SCROLL_END_REACHED");
    assert_eq!(scroll_res["end_reached"], true);
    assert!(scroll_res["steps_taken"].as_u64().unwrap() < 8);

    // 5. P1-CO-03: pick_unoccluded_tap_point avoids higher-drawing_order overlapping sibling
    let target_node = AxNode {
        label: "Card".into(),
        bounds: AxBounds::new(100, 100, 400, 200),
        clickable: true,
        drawing_order: Some(1),
        window_id: Some(1),
        ..Default::default()
    };
    let overlay_btn = AxNode {
        label: "Close".into(),
        bounds: AxBounds::new(250, 150, 120, 100), // covers center (300, 200)
        clickable: true,
        drawing_order: Some(2),
        window_id: Some(1),
        ..Default::default()
    };
    let pt = pick_unoccluded_tap_point(&[target_node, overlay_btn], 0);
    assert!(
        !(pt.0 >= 250 && pt.0 < 370 && pt.1 >= 150 && pt.1 < 250),
        "picked occluded point {pt:?}"
    );

    // 6. P1-CO-08 & P2-CO-10: keep-awake = "7", heartbeat lock-aware, portrait_reversed, open_notifications, adaptive swipe
    let _ = client
        .control_lock_op(
            "acquire",
            Some("s-ka"),
            Some("qa"),
            Some("test"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("global".into(), "stay_on_while_plugged_in".into()))
            .map(String::as_str),
        Some("7")
    );
    let hb_ok = client.keep_awake_heartbeat(None).await.unwrap();
    assert_eq!(hb_ok["heartbeat_sent"], true);
    mock.state.lock().unwrap().locked = true;
    let hb_locked = client.keep_awake_heartbeat(None).await.unwrap();
    assert_eq!(hb_locked["heartbeat_sent"], false);
    mock.state.lock().unwrap().locked = false;

    tokio::time::sleep(Duration::from_millis(60)).await;
    let rot180 = client
        .act(&AndroidAction {
            action: "rotate".into(),
            direction: Some("portrait_reversed".into()),
            session_key: Some("s-ka".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rot180["rotation"], 180);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let notif = client
        .act(&AndroidAction {
            action: "open_notifications".into(),
            session_key: Some("s-ka".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(notif["opened"], true);
    assert!(mock.state.lock().unwrap().shade_expanded);

    // Banner guard collapses expanded shade via collapse_statusbar
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = client
        .act(&AndroidAction {
            action: "home".into(),
            banner_guard: true,
            session_key: Some("s-ka".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!mock.state.lock().unwrap().shade_expanded);

    // P1-CO-14: connect_op enable-tcpip / switch-usb / structured wifi_devices.json
    let _ = client
        .control_lock_op("release", Some("s-ka"), None, None, None, false)
        .await
        .unwrap();
    let tcpip = client.connect_op("enable-tcpip", None).await.unwrap();
    assert_eq!(tcpip["port"], 5555);
    let conn = client
        .connect_op("connect", Some("192.168.1.50:5555"))
        .await
        .unwrap();
    assert_eq!(conn["connected"], "192.168.1.50:5555");
    assert!(conn["records"].as_array().unwrap().len() == 1);

    // P1-CO-15: wait_auth with expect_text
    let wa = client
        .wait_auth(&WaitAuthOptions {
            expect_text: Some("Wi-Fi".into()),
            timeout: Some(2.0),
            interval: Some(0.05),
            settle: Some(0.1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(wa["authenticated"], true);

    // Adaptive swipe duration stays in [0.20, 0.65]
    let d_short =
        adaptive_swipe_duration(500, 500, 500, 600, ScreenGeometry::new(1080, 2400, 420, 0));
    let d_long = adaptive_swipe_duration(0, 0, 1080, 2400, ScreenGeometry::new(1080, 2400, 420, 0));
    assert!((0.20..=0.65).contains(&d_short));
    assert!((0.20..=0.65).contains(&d_long));
    assert!(d_long > d_short);
}

#[tokio::test]
async fn wave2_display_power_feature_match_setup_boot_count_deep_eval_ner_mask_and_qa() {
    use agent_android_protocol::NotificationEntry;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());

    // 1. display_power fails closed when read-only, and auto-restores power_on = true on sleep_session & crash recovery
    let ro_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let ro_err = ro_client
        .act(&AndroidAction {
            action: "display_power".into(),
            power_on: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(ro_err.code(), "CONTROL_DISABLED");

    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let off_res = client
        .act(&AndroidAction {
            action: "display_power".into(),
            power_on: Some(false),
            display_id: Some(0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(off_res["power_on"], false);
    assert!(!mock.state.lock().unwrap().display_power_on);
    let _ = client.sleep_session().await;
    assert!(
        mock.state.lock().unwrap().display_power_on,
        "sleep_session must restore display power ON"
    );

    // Crash recovery path: turn display OFF then recover via fresh client
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = client
        .act(&AndroidAction {
            action: "display_power".into(),
            direction: Some("off".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!mock.state.lock().unwrap().display_power_on);
    let fresh = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let _ = fresh.recover_orphaned_settings().await;
    assert!(
        mock.state.lock().unwrap().display_power_on,
        "recover_orphaned_settings must restore display power ON"
    );

    // 2. find_visual method="feature" (ORB/FAST-9 match_feature_png) on textured icon
    let mut screen = image::RgbaImage::from_pixel(320, 320, image::Rgba([240, 240, 240, 255]));
    let mut tmpl = image::RgbaImage::from_pixel(110, 110, image::Rgba([240, 240, 240, 255]));
    // Draw deterministic multi-scale corner-rich pattern inside tmpl and at (90, 70) on screen
    for row in 0..5u32 {
        for col in 0..5u32 {
            let x0 = 20 + col * 14;
            let y0 = 20 + row * 14;
            let color = if ((row + col) & 1) == 0 {
                image::Rgba([20, 40, 180, 255])
            } else {
                image::Rgba([220, 180, 30, 255])
            };
            for dy in 0..9u32 {
                for dx in 0..9u32 {
                    tmpl.put_pixel(x0 + dx, y0 + dy, color);
                    screen.put_pixel(90 + x0 + dx, 70 + y0 + dy, color);
                }
            }
        }
    }
    let mut screen_png = Vec::new();
    image::DynamicImage::ImageRgba8(screen)
        .write_to(
            &mut std::io::Cursor::new(&mut screen_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    let mut tmpl_png = Vec::new();
    image::DynamicImage::ImageRgba8(tmpl)
        .write_to(
            &mut std::io::Cursor::new(&mut tmpl_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    mock.state.lock().unwrap().mock_png_override = Some(screen_png);
    let tmpl_path = tmp.path().join("feature_icon.png");
    write_private_bytes(&tmpl_path, &tmpl_png).unwrap();

    let fv_feat = client
        .dispatch(
            "find_visual",
            json!({
                "template_path": "feature_icon.png",
                "method": "feature",
                "restrict_output": true,
            }),
        )
        .await
        .unwrap();
    assert_eq!(fv_feat["mode"], "feature");
    assert_eq!(fv_feat["count"], 1);
    let cx = fv_feat["matches"][0]["center"][0].as_i64().unwrap();
    let cy = fv_feat["matches"][0]["center"][1].as_i64().unwrap();
    assert!((cx - 145).abs() <= 6, "unexpected feature center x={cx}");
    assert!((cy - 125).abs() <= 6, "unexpected feature center y={cy}");

    let bad_method = client
        .find_visual(
            None,
            None,
            Some("#000000"),
            None,
            None,
            None,
            None,
            false,
            Some("bogus"),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_method.code(), "INVALID_PARAMS");
    mock.state.lock().unwrap().mock_png_override = None;

    // 3. setup_component (scrcpy + vision) zero-network offline check
    let setup_vision = client
        .dispatch(
            "setup",
            json!({ "component": "vision", "allow_download": false }),
        )
        .await
        .unwrap();
    assert_eq!(setup_vision["ok"], true);
    assert_eq!(setup_vision["component"], "vision");
    assert!(setup_vision["manifest_count"].as_u64().unwrap() >= 5);

    let setup_scrcpy = client.setup_component("scrcpy", false).await.unwrap();
    assert_eq!(setup_scrcpy["ok"], true);
    assert_eq!(setup_scrcpy["component"], "scrcpy");

    // 4. boot_count-keyed wifi_devices.json auto-eviction & service.adb.tls.port parser
    assert_eq!(parse_adb_tls_port("37845\n"), Some(37845));
    assert_eq!(parse_adb_tls_port("0"), None);
    let mut recs = vec![
        WifiDeviceRecord {
            address: "192.168.1.50:39123".into(),
            physical_serial: Some("PHYS123".into()),
            boot_count: Some(4),
            last_connected: "t1".into(),
        },
        WifiDeviceRecord {
            address: "192.168.1.50:5555".into(),
            physical_serial: Some("PHYS123".into()),
            boot_count: Some(4),
            last_connected: "t0".into(),
        },
    ];
    let evicted =
        evict_stale_wifi_records_by_boot_count(&mut recs, Some("PHYS123"), Some("192.168.1.50"), 5);
    assert_eq!(evicted, 1);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].address, "192.168.1.50:5555");

    // 5. Deep TaskEval with real binary SQLite3 fixture, DeviceFileExists, ContentProviderQuery, AppInstalled, NotificationMatches
    // Build a minimal valid 2-page SQLite3 DB in pure Rust
    let db_bytes = {
        fn enc_vi(mut v: u64) -> Vec<u8> {
            let mut b = [0u8; 9];
            let mut idx = 8;
            b[idx] = (v & 0x7f) as u8;
            v >>= 7;
            while v > 0 && idx > 0 {
                idx -= 1;
                b[idx] = ((v & 0x7f) as u8) | 0x80;
                v >>= 7;
            }
            b[idx..].to_vec()
        }
        fn enc_rec(texts: &[&str], ints: &[(usize, i64)]) -> Vec<u8> {
            let total = texts.len() + ints.len();
            let mut sts = Vec::new();
            let mut data = Vec::new();
            let mut t_i = 0usize;
            for col in 0..total {
                if let Some((_, val)) = ints.iter().find(|(pos, _)| *pos == col) {
                    sts.extend(enc_vi(1));
                    data.push(*val as i8 as u8);
                } else {
                    let s = texts[t_i];
                    t_i += 1;
                    sts.extend(enc_vi((s.len() * 2 + 13) as u64));
                    data.extend_from_slice(s.as_bytes());
                }
            }
            let hdr_len = 1 + sts.len();
            let mut out = enc_vi(hdr_len as u64);
            out.extend(sts);
            out.extend(data);
            out
        }
        fn leaf_page(ps: usize, p1: bool, cells: &[(i64, Vec<u8>)]) -> Vec<u8> {
            let mut p = vec![0u8; ps];
            let off = if p1 {
                p[0..16].copy_from_slice(b"SQLite format 3\0");
                p[16..18].copy_from_slice(&(ps as u16).to_be_bytes());
                p[18] = 1;
                p[19] = 1;
                p[56..60].copy_from_slice(&1u32.to_be_bytes());
                100
            } else {
                0
            };
            p[off] = 0x0D;
            p[off + 3..off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
            let mut end = ps;
            for (i, (rowid, rec)) in cells.iter().enumerate() {
                let mut c = Vec::new();
                c.extend(enc_vi(rec.len() as u64));
                c.extend(enc_vi(*rowid as u64));
                c.extend(rec);
                end -= c.len();
                p[end..end + c.len()].copy_from_slice(&c);
                p[off + 8 + i * 2..off + 10 + i * 2].copy_from_slice(&(end as u16).to_be_bytes());
            }
            p[off + 5..off + 7].copy_from_slice(&(end as u16).to_be_bytes());
            p
        }
        let p1 = leaf_page(
            4096,
            true,
            &[(
                1,
                enc_rec(
                    &[
                        "table",
                        "tasks",
                        "tasks",
                        "CREATE TABLE tasks (name TEXT, done INTEGER)",
                    ],
                    &[(3, 2)],
                ),
            )],
        );
        let p2 = leaf_page(4096, false, &[(1, enc_rec(&["Pay rent"], &[(1, 1)]))]);
        let mut db = p1;
        db.extend(p2);
        db
    };

    {
        let mut st = mock.state.lock().unwrap();
        st.mock_device_files
            .insert("/sdcard/tasks.db".into(), db_bytes);
        st.mock_device_files
            .insert("/sdcard/result.txt".into(), b"status=completed".to_vec());
        st.mock_content_rows.insert(
            "content://com.example.tasks/items".into(),
            vec!["Row: 0 name=Pay rent".into()],
        );
        st.mock_notifications.push(NotificationEntry {
            package: "com.example.tasks".into(),
            key: "0|com.example.tasks|1".into(),
            title: "Task Complete".into(),
            text: "Pay rent finished".into(),
            posted_at_ms: Some(100),
            ongoing: false,
            category: "status".into(),
        });
    }

    let eval_spec: TaskEvalSpec = serde_json::from_value(json!({
        "task_id": "deep_eval_suite",
        "assertions": [
            { "name": "sqlite_row", "condition": { "sqlite_query": { "db_path": "/sdcard/tasks.db", "query": "SELECT name FROM tasks WHERE done = 1", "expect_contains": "Pay rent", "expect_row_count": 1 } } },
            { "name": "device_file", "condition": { "device_file_exists": { "path": "/sdcard/result.txt", "expect_contains": "completed", "min_bytes": 10 } } },
            { "name": "content_provider", "condition": { "content_provider_query": { "uri": "content://com.example.tasks/items", "expect_contains": "Pay rent", "min_rows": 1 } } },
            { "name": "app_installed", "condition": { "app_installed": "com.android.chrome" } },
            { "name": "notif", "condition": { "notification_matches": { "package": "com.example.tasks", "regex": "Pay rent" } } }
        ]
    }))
    .unwrap();
    let eval_res = client.eval_task(&eval_spec, None).await.unwrap();
    assert_eq!(eval_res["all_passed"], true);
    assert_eq!(eval_res["score"], 1.0);

    // Write SQL injection MUST fail with SQLITE_WRITE_FORBIDDEN
    let bad_sql_spec: TaskEvalSpec = serde_json::from_value(json!({
        "task_id": "sql_inject",
        "assertions": [{ "name": "bad", "condition": { "sqlite_query": { "db_path": "/sdcard/tasks.db", "query": "DELETE FROM tasks" } } }]
    }))
    .unwrap();
    assert_eq!(
        client
            .eval_task(&bad_sql_spec, None)
            .await
            .unwrap_err()
            .code(),
        "SQLITE_WRITE_FORBIDDEN"
    );

    // 6. NER contextual PII redaction + coordinated opaque PNG masking in observe()
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="수취인: 홍길동" resource-id="com.bank:id/recv" class="android.widget.TextView" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[20,20][400,80]" />
  <node index="1" text="서울특별시 강남구 테헤란로 152" resource-id="com.bank:id/addr" class="android.widget.TextView" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[20,100][500,160]" />
  <node index="2" text="신한 110-123-456789" resource-id="com.bank:id/acct" class="android.widget.TextView" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[20,180][450,240]" />
</hierarchy>"#.into(),
    );
    let (obs_ner, _) = client
        .observe(&ObserveOptions {
            privacy_redact: Some(true),
            privacy_pseudonymize: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs_ner["privacy_redacted"], true);
    assert_eq!(obs_ner["privacy_masked_regions"], 3);
    let elems_json = obs_ner["elements"].to_string();
    assert!(!elems_json.contains("홍길동"));
    assert!(!elems_json.contains("테헤란로 152"));
    assert!(!elems_json.contains("110-123-456789"));
    assert!(elems_json.contains("<PER#"));
    assert!(elems_json.contains("<ADDR#"));
    assert!(elems_json.contains("<ACCT#"));
    // Verify PNG screenshot was actually masked black inside [20, 20]..[400, 80]
    let saved_png = std::fs::read(obs_ner["image_path"].as_str().unwrap()).unwrap();
    let decoded = image::load_from_memory(&saved_png).unwrap().to_rgba8();
    assert_eq!(decoded.get_pixel(50, 50).0, [20, 24, 34, 255]);
    mock.state.lock().unwrap().custom_ax_xml = None;

    // 7. diagnose surfaces helper_startup_timings + adbd_pid
    let diag = client.diagnose(true, None, None, true).await.unwrap();
    assert_eq!(diag["ok"], true);
    assert_eq!(diag["mode"], "0600");
    assert_eq!(diag["adbd_pid"], "1001");
    assert_eq!(diag["helper_startup_timings"]["watchdog_active"], true);

    // 8. RPC "qa" runs zero-mutation QA matrix cleanly
    let qa = client.dispatch("qa", json!({})).await.unwrap();
    assert_eq!(qa["ok"], true);
    assert_eq!(qa["read_only"], true);
    assert_eq!(qa["summary"]["failed"], 0);
}

// ---------------------------------------------------------------------------------------------
// v0.4.0: session taint, control_epoch fencing, zero-touch secrets, Vision Council, diagnose HTML
// ---------------------------------------------------------------------------------------------

const TEST_SECRET: &str = "S3cr3t-Pa55w0rd!-zq9";

fn rw_client(tmp: &std::path::Path) -> (Arc<MockAndroidBackend>, AndroidClient) {
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.to_path_buf(),
    );
    (mock, client)
}

#[tokio::test]
async fn unknown_outcome_taints_session_until_fresh_observe_and_journal_never_stores_text() {
    let tmp = tempfile::tempdir().unwrap();
    let (_mock, client) = rw_client(tmp.path());
    assert!(!client.taint().state().tainted);
    let flag = client.taint_abort_flag();
    assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));

    // Typed text must never reach the execution journal.
    let typed = client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("hunter2-private-text".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(typed["ok"], true);
    let journal_json = serde_json::to_string(&client.journal().recent(64)).unwrap();
    assert!(journal_json.contains("type_text"));
    assert!(!journal_json.contains("hunter2"));
    assert!(!client.taint().state().tainted);

    // Err(Unknown) taints the session and flips the lock-free abort flag.
    client.finish_mutation(
        "tap",
        None,
        None,
        None,
        Instant::now(),
        &Err(CoreError::unknown(
            "INPUT_TRANSPORT_ERROR",
            "tap failed mid-flight",
        )),
    );
    assert!(client.taint().state().tainted);
    assert!(flag.load(std::sync::atomic::Ordering::SeqCst));

    tokio::time::sleep(Duration::from_millis(60)).await;
    let err = client
        .act(&AndroidAction {
            action: "home".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SESSION_TAINTED");
    assert_eq!(err.exit_code(), EXIT_POLICY);
    let refused = client.journal().recent(1);
    assert_eq!(refused[0].error_code.as_deref(), Some("SESSION_TAINTED"));

    let st = client.status(None, None).await.unwrap();
    assert_eq!(st["taint"]["tainted"], true);

    // A successful fresh observe clears the taint.
    client.observe(&ObserveOptions::default()).await.unwrap();
    assert!(!client.taint().state().tainted);
    assert!(!flag.load(std::sync::atomic::Ordering::SeqCst));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let ok = client
        .act(&AndroidAction {
            action: "home".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok["ok"], true);

    // `Ok` payloads that report `outcome: unknown` also taint.
    client.finish_mutation(
        "swipe",
        None,
        None,
        None,
        Instant::now(),
        &Ok(json!({ "ok": false, "outcome": "unknown" })),
    );
    assert!(client.taint().state().tainted);
    let st = client.status(None, None).await.unwrap();
    assert_eq!(st["taint"]["action"], "swipe");
}

#[tokio::test]
async fn control_epoch_fencing_rejects_stale_epoch_and_supports_renew_and_preempt() {
    let tmp = tempfile::tempdir().unwrap();
    let (_mock, client) = rw_client(tmp.path());

    let acquired = client
        .control_lock_op(
            "acquire",
            Some("sess-a"),
            Some("agent-a"),
            Some("test"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let epoch = acquired
        .control_epoch
        .expect("acquire returns control_epoch");

    let ok = client
        .act(&AndroidAction {
            action: "home".into(),
            session_key: Some("sess-a".into()),
            control_epoch: Some(epoch),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok["ok"], true);
    assert_eq!(client.journal().recent(1)[0].control_epoch, Some(epoch));

    tokio::time::sleep(Duration::from_millis(60)).await;
    let stale = client
        .act(&AndroidAction {
            action: "home".into(),
            session_key: Some("sess-a".into()),
            control_epoch: Some(epoch + 41),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stale.code(), "EPOCH_MISMATCH");
    assert_eq!(stale.exit_code(), EXIT_POLICY);

    let renewed = client
        .control_lock_op("renew", Some("sess-a"), None, None, Some(120), false)
        .await
        .unwrap();
    assert_eq!(
        renewed.control_epoch,
        Some(epoch),
        "renew preserves the epoch"
    );

    let preempted = client
        .control_lock_op(
            "preempt",
            Some("sess-b"),
            Some("agent-b"),
            Some("takeover"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let new_epoch = preempted
        .control_epoch
        .expect("preempt returns control_epoch");
    assert!(new_epoch > epoch);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let fenced = client
        .act(&AndroidAction {
            action: "home".into(),
            session_key: Some("sess-a".into()),
            control_epoch: Some(epoch),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(fenced.code(), "EPOCH_MISMATCH");

    // RPC accepts `control_epoch` on `act` as well.
    let rpc_err = client
        .dispatch(
            "act",
            json!({ "action": "home", "session_key": "sess-b", "control_epoch": epoch }),
        )
        .await
        .unwrap_err();
    assert_eq!(rpc_err.code(), "EPOCH_MISMATCH");
}

async fn observe_search_ref(client: &AndroidClient) -> (String, String) {
    let (obs, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let obs_id = obs["observation_id"].as_str().unwrap().to_string();
    let target = obs["elements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "Search settings")
        .expect("mock settings screen exposes the search field");
    (target["ref"].as_str().unwrap().to_string(), obs_id)
}

/// A login field and a notes field of `package`; `focused_password` says which holds focus.
fn secret_screen(package: &str, focused_password: bool) -> String {
    let node = |label: &str, password: bool, focused: bool, top: u32| {
        format!(
            r#"<node text="" class="android.widget.EditText" package="{package}" content-desc="{label}" password="{password}" focused="{focused}" clickable="true" enabled="true" bounds="[48,{top}][1032,{}]" />"#,
            top + 120
        )
    };
    format!(
        r#"<hierarchy rotation="0">{}{}</hierarchy>"#,
        node("Search settings", true, focused_password, 240),
        node("Note", false, !focused_password, 480),
    )
}

#[tokio::test]
async fn fill_secret_needs_a_bound_package_and_a_focused_password_field() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, client) = rw_client(tmp.path());
    let provider = Arc::new(InMemorySecretProvider::new());
    provider.insert("login_pw", TEST_SECRET).unwrap();
    let client = client.with_secret_provider(provider.clone());
    client
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(60), false)
        .await
        .unwrap();
    let show = |package: &str, focused_password: bool| {
        mock.state.lock().unwrap().custom_ax_xml = Some(secret_screen(package, focused_password));
    };
    show("com.android.settings", true);
    let (target_ref, _) = observe_search_ref(&client).await;
    let req = FillSecretRequest {
        alias: "login_pw".into(),
        allow_any_non_sensitive: true,
        target_ref: Some(target_ref),
        session_key: Some("sess".into()),
        ..Default::default()
    };
    let refused = |want: &'static str| {
        let attempt = client.fill_secret(req.clone());
        let mock = mock.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let err = attempt.await.expect_err(want);
            assert_eq!(err.code(), want, "{err}");
            assert_eq!(err.exit_code(), EXIT_POLICY);
            assert!(!err.to_string().contains(TEST_SECRET));
            assert!(mock.state.lock().unwrap().typed_text.is_empty());
            err.to_string()
        }
    };

    // No binding: the request cannot grant one, and the error says what to set.
    let message = refused("SECRET_SCOPE_DENIED").await;
    assert!(
        message.contains("AGENT_ANDROID_ALIAS_PACKAGES_LOGIN_PW=com.example.app"),
        "{message}"
    );
    provider.bind("login_pw", &["com.example.bank"]).unwrap();
    refused("SECRET_SCOPE_DENIED").await;

    provider
        .bind("login_pw", &["com.android.settings"])
        .unwrap();
    // The tap left the notes field focused.
    show("com.android.settings", false);
    refused("SECRET_FIELD_REQUIRED").await;
    // The tap opened another app's password field.
    show("com.example.other", true);
    refused("SECRET_FIELD_REQUIRED").await;

    show("com.android.settings", true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(client.fill_secret(req.clone()).await.unwrap()["ok"], true);
    assert_eq!(mock.state.lock().unwrap().typed_text, TEST_SECRET);

    // The mock now echoes the value into the notes field, as a revealed password would, and a
    // toast repeats it. No later dump shows it.
    mock.state.lock().unwrap().toasts = vec![format!("saved {TEST_SECRET}")];
    let (observed, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    assert!(!observed.to_string().contains(TEST_SECRET), "{observed}");
    let read = client
        .dispatch("read", json!({ "include_xml": true }))
        .await
        .unwrap();
    assert!(!read.to_string().contains(TEST_SECRET), "{read}");
}

/// One node of an app's screen.
fn ui_node(package: &str, class: &str, text: &str, extra: &str, top: u32) -> String {
    format!(
        r#"<node text="{text}" class="android.widget.{class}" package="{package}" {extra} enabled="true" bounds="[48,{top}][1032,{}]" />"#,
        top + 100
    )
}

/// The process that types a secret (the daemon), bound to `com.example.shop`, and another one on
/// the same device and runtime directory that never sees the value (an MCP server).
async fn filled_secret(
    runtime_dir: &Path,
    value: &str,
) -> (Arc<MockAndroidBackend>, AndroidClient, AndroidClient) {
    let (mock, filler) = rw_client(runtime_dir);
    let filler = fill_shop_secret(&mock, filler, value).await;
    let reader = shop_reader(&mock, runtime_dir);
    (mock, filler, reader)
}

/// Fill `value`, bound to `com.example.shop`, into the focused password field of its screen.
async fn fill_shop_secret(
    mock: &MockAndroidBackend,
    filler: AndroidClient,
    value: &str,
) -> AndroidClient {
    let provider = Arc::new(InMemorySecretProvider::new());
    provider.insert("shop", value).unwrap();
    provider.bind("shop", &["com.example.shop"]).unwrap();
    let filler = filler.with_secret_provider(provider);
    filler
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(60), false)
        .await
        .unwrap();
    {
        let mut st = mock.state.lock().unwrap();
        st.foreground_package = "com.example.shop".into();
        st.custom_ax_xml = Some(format!(
            r#"<hierarchy rotation="0">{}{}</hierarchy>"#,
            ui_node(
                "com.example.shop",
                "EditText",
                "",
                r#"content-desc="Entry box" password="true" focused="true" clickable="true""#,
                240,
            ),
            ui_node("com.example.shop", "TextView", "Welcome", "", 720),
        ));
    }
    let (observed, _) = filler.observe(&ObserveOptions::default()).await.unwrap();
    let req = FillSecretRequest {
        alias: "shop".into(),
        allow_any_non_sensitive: true,
        selector: Some("Entry box".into()),
        observation_id: observed["observation_id"].as_str().map(str::to_string),
        session_key: Some("sess".into()),
        // A PIN typed on a code screen needs the user's approval.
        confirm_risky: true,
        ..Default::default()
    };
    assert_eq!(filler.fill_secret(req).await.unwrap()["ok"], true);
    filler
}

/// Another process on the same device and runtime directory, which never sees the value.
fn shop_reader(mock: &MockAndroidBackend, runtime_dir: &Path) -> AndroidClient {
    let mut other = MockAndroidBackend::new();
    other.state = Arc::clone(&mock.state);
    AndroidClient::with_backend(
        Arc::new(other),
        None,
        true,
        false,
        false,
        None,
        runtime_dir.to_path_buf(),
    )
}

/// A screen of the app that no longer has the field the secret was typed into.
fn next_screen(mock: &MockAndroidBackend, label: &str) {
    let mut st = mock.state.lock().unwrap();
    st.typed_text.clear();
    st.custom_ax_xml = Some(format!(
        r#"<hierarchy rotation="0">{}</hierarchy>"#,
        ui_node("com.example.shop", "TextView", label, "", 720),
    ));
}

#[tokio::test]
async fn a_short_text_secret_is_masked_wherever_its_field_is_on_screen() {
    const SHORT: &str = "ab!x9";
    let tmp = tempfile::tempdir().unwrap();
    let (mock, filler, reader) = filled_secret(tmp.path(), SHORT).await;
    let (filler, reader) = (Arc::new(filler), Arc::new(reader));
    for client in [&filler, &reader] {
        // Echoed by the field, a note field, a label and a toast.
        after_fill(&mock, SHORT, "", "Too weak: ab!x9");
        mock.state.lock().unwrap().toasts = vec!["Wrong password ab!x9".into()];
        let seen = read_every_way(client).await;
        assert!(!seen.contains(SHORT), "{seen}");
        let read = client.dispatch("read", json!({})).await.unwrap();
        assert!(!read.to_string().contains(SHORT), "{read}");
        mock.state.lock().unwrap().toasts.clear();

        // Whether a guess is right does not show, and the app's unchanged label stays readable.
        let mut answers = Vec::new();
        for guesses in ["zz,ab!x9", "zz,qq"] {
            after_fill(&mock, "", guesses, "Welcome");
            let read = client.dispatch("read", json!({})).await.unwrap();
            answers.push(read["elements"].to_string());
        }
        assert_eq!(answers[0], answers[1]);
        assert!(answers[0].contains("Welcome"), "{}", answers[0]);
    }
}

/// A button that shows up only after the value was typed is new text, so it is masked.
#[tokio::test]
async fn masking_a_button_does_not_hide_from_the_press_gate_what_it_does() {
    for (secret, label, rest) in [
        ("ab!x9", "Confirm payment for order", "for order"),
        ("4821", "10000원 결제", "10000"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mock, filler, _) = filled_secret(tmp.path(), secret).await;
        mock.state.lock().unwrap().typed_text.clear();
        mock.state.lock().unwrap().custom_ax_xml = Some(format!(
            r#"<hierarchy rotation="0">{}{}</hierarchy>"#,
            ui_node(
                "com.example.shop",
                "EditText",
                "",
                r#"content-desc="Entry box" password="true" clickable="true""#,
                240,
            ),
            ui_node(
                "com.example.shop",
                "Button",
                label,
                r#"clickable="true""#,
                960
            ),
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;
        let read = filler.dispatch("read", json!({})).await.unwrap();
        assert!(!read.to_string().contains(rest), "{read}");
        let err = filler
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(540.0),
                y: Some(1010.0),
                session_key: Some("sess".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{label}: {err}");
    }
}

#[tokio::test]
async fn a_three_digit_code_echoed_beside_its_field_is_masked() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, _filler, reader) = filled_secret(tmp.path(), "739").await;
    after_fill(&mock, "", "", "Card code 739");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(!read.to_string().contains("739"), "{read}");
}

/// Make every recorded fill older than the time in which it covers screens without its field.
fn age_secret_records(runtime_dir: &Path) {
    for session in std::fs::read_dir(runtime_dir.join("agent-android-sessions")).unwrap() {
        let list = session.unwrap().path().join("secret_fields.json");
        let Ok(bytes) = std::fs::read(&list) else {
            continue;
        };
        let mut fields: Value = serde_json::from_slice(&bytes).unwrap();
        for field in fields.as_array_mut().unwrap() {
            field["at"] = json!(0);
        }
        std::fs::write(&list, fields.to_string()).unwrap();
    }
}

#[tokio::test]
async fn an_old_record_masks_only_while_its_field_is_on_screen() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, _filler, reader) = filled_secret(tmp.path(), "4821").await;
    next_screen(&mock, "Order 90210 shipped");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(!read.to_string().contains("90210"), "{read}");
    age_secret_records(tmp.path());
    next_screen(&mock, "Order 90210 shipped");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(read.to_string().contains("Order 90210 shipped"), "{read}");
    // The field comes back, as after a dialog closes.
    after_fill(&mock, "4821", "", "Welcome");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    for element in read["elements"].as_array().unwrap() {
        if element["package"] == "com.example.shop" {
            assert!(!element.to_string().contains("4821"), "{read}");
        }
    }
}

/// The field may still be on the screen, or its echo, when the server that typed it has ended.
#[tokio::test]
async fn a_resident_servers_record_outlives_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, mut filler) = rw_client(tmp.path());
    let session = filler.start_resident_session().await.unwrap();
    let filler = fill_shop_secret(&mock, filler, "ab!x9").await;
    let reader = shop_reader(&mock, tmp.path());
    after_fill(&mock, "", "a note", "Welcome");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(!read.to_string().contains("a note"), "{read}");

    filler.close_resident_session(session).await.unwrap();
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(!read.to_string().contains("a note"), "{read}");
    age_secret_records(tmp.path());
    next_screen(&mock, "a note");
    let read = reader.dispatch("read", json!({})).await.unwrap();
    assert!(read.to_string().contains("a note"), "{read}");
}

#[tokio::test]
async fn device_log_lines_are_withheld_while_a_server_knows_a_short_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, mut filler) = rw_client(tmp.path());
    let session = filler.start_resident_session().await.unwrap();
    filler
        .logcat("start", None, &Default::default(), None, false)
        .await
        .unwrap();
    let filler = fill_shop_secret(&mock, filler, "ab!x9").await;
    let read = filler
        .logcat("read", None, &Default::default(), None, false)
        .await
        .unwrap();
    assert!(read.to_string().contains("ActivityTaskManager"), "{read}");
    assert!(!read.to_string().contains("Wi-Fi scan throttled"), "{read}");
    // A pattern would tell which withheld lines hold a guess.
    let probe = agent_android_protocol::LogcatFilter {
        grep: Some("Wi-Fi".into()),
        ..Default::default()
    };
    let err = filler
        .logcat("read", None, &probe, None, false)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SECRET_ON_SCREEN", "{err}");
    filler.close_resident_session(session).await.unwrap();
}

#[tokio::test]
async fn screenshots_cover_the_field_a_secret_was_typed_into() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, _filler, reader) = filled_secret(tmp.path(), "ab!x9").await;
    after_fill(&mock, "ab!x9", "", "Welcome");
    // The mock frame is half the display's size.
    let pixel = |png: &[u8], y: u32| {
        let image = image::load_from_memory(png).unwrap().to_rgb8();
        image.get_pixel(270, y).0
    };
    let shot = || async { reader.backend.capture_screen(None, true, None, None).await };

    let png = shot().await.unwrap().png_bytes;
    let covered = [20, 24, 34];
    assert_eq!(pixel(&png, 145), covered, "the revealed field");
    assert_ne!(pixel(&png, 385), covered, "the app's own label");

    // Where the field is cannot be read: no screenshot of that app.
    mock.state.lock().unwrap().mock_ax_fail = true;
    assert_eq!(shot().await.unwrap_err().code(), "SECRET_ON_SCREEN");
    // Another app in front is not the one the secret went into.
    mock.state.lock().unwrap().foreground_package = "com.example.other".into();
    shot().await.unwrap();
}

/// Everything a caller can read of the screen: `read`, `observe` and `android_script`.
async fn read_every_way(client: &Arc<AndroidClient>) -> String {
    let read = client
        .dispatch("read", json!({ "include_xml": true }))
        .await
        .unwrap();
    let (observed, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let script = crate::scripting::run_script(
        Arc::clone(client),
        "({ read: android.read(), observed: android.observe() });".into(),
        Default::default(),
    )
    .await
    .unwrap();
    format!(
        "{}{}{}",
        read["elements"],
        observed["elements"],
        serde_json::to_value(script).unwrap()["result"]
    )
}

/// A revealed password field, a note field, a label and another app's label.
fn after_fill(mock: &MockAndroidBackend, revealed: &str, note: &str, label: &str) {
    let mut st = mock.state.lock().unwrap();
    st.typed_text.clear();
    st.custom_ax_xml = Some(format!(
        r#"<hierarchy rotation="0">{}{}{}{}</hierarchy>"#,
        ui_node(
            "com.example.shop",
            "EditText",
            revealed,
            r#"content-desc="Entry box" clickable="true""#,
            240,
        ),
        ui_node(
            "com.example.shop",
            "EditText",
            note,
            r#"content-desc="Note" clickable="true""#,
            480,
        ),
        ui_node("com.example.shop", "TextView", label, "", 720),
        ui_node("com.example.other", "TextView", "Order 4821-XZ", "", 960),
    ));
}

#[tokio::test]
async fn a_pin_filled_by_another_process_cannot_be_read_guessed_or_measured() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, filler, reader) = filled_secret(tmp.path(), "4821").await;
    let (filler, reader) = (Arc::new(filler), Arc::new(reader));
    for client in [&filler, &reader] {
        // Echoed by the field itself and by a label.
        after_fill(&mock, "4821", "", "Your code is 4821");
        let seen = read_every_way(client).await;
        assert!(!seen.contains("your code is 4821"), "{seen}");
        assert!(!seen.contains("Your code is 4821"), "{seen}");
        assert_eq!(
            seen.matches("4821").count(),
            seen.matches("Order 4821-XZ").count()
        );
        // Another app's text is not the secret's echo.
        assert!(seen.contains("Order 4821-XZ"), "{seen}");

        // Guesses typed into a plain field read the same whether one is right or not.
        let mut answers = Vec::new();
        for guesses in ["1111,2222,4821", "1111,2222,3333", "7"] {
            after_fill(&mock, "", guesses, "Welcome");
            let read = client.dispatch("read", json!({})).await.unwrap();
            answers.push(read["elements"].to_string());
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], answers[2]);
        assert!(answers[0].contains("Welcome"), "{}", answers[0]);
    }
}

#[tokio::test]
async fn a_password_echoed_by_its_field_is_masked_for_every_reader() {
    const PASSWORD: &str = "Zq9-SYNTHETIC-pw!42";
    let tmp = tempfile::tempdir().unwrap();
    let (mock, filler, reader) = filled_secret(tmp.path(), PASSWORD).await;
    let (filler, reader) = (Arc::new(filler), Arc::new(reader));
    after_fill(&mock, PASSWORD, "", "Signed in");
    for client in [&filler, &reader] {
        let seen = read_every_way(client).await;
        assert!(!seen.contains(PASSWORD), "{seen}");
        assert!(seen.contains("Signed in"), "{seen}");
    }
    // The process that knows the value also finds it outside the fields.
    after_fill(&mock, "", "", PASSWORD);
    let seen = read_every_way(&filler).await;
    assert!(!seen.contains(PASSWORD), "{seen}");
}

#[tokio::test]
async fn a_plain_field_masked_after_a_fill_does_not_pass_for_a_password_field() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, filler, _) = filled_secret(tmp.path(), "4821").await;
    mock.state.lock().unwrap().typed_text.clear();
    mock.state.lock().unwrap().custom_ax_xml = Some(secret_screen("com.example.shop", false));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (observed, _) = filler.observe(&ObserveOptions::default()).await.unwrap();
    let err = filler
        .fill_secret(FillSecretRequest {
            alias: "shop".into(),
            allow_any_non_sensitive: true,
            selector: Some("Search settings".into()),
            observation_id: observed["observation_id"].as_str().map(str::to_string),
            session_key: Some("sess".into()),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SECRET_FIELD_REQUIRED", "{err}");
    assert!(mock.state.lock().unwrap().typed_text.is_empty());
}

#[tokio::test]
async fn the_plain_field_refusal_is_readable_for_a_password_that_shares_its_words() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, client) = rw_client(tmp.path());
    let provider = Arc::new(InMemorySecretProvider::new());
    provider.insert("login_pw", "MyPassword-SYNTH-1").unwrap();
    provider
        .bind("login_pw", &["com.android.settings"])
        .unwrap();
    let client = client.with_secret_provider(provider);
    client
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(60), false)
        .await
        .unwrap();
    mock.state.lock().unwrap().custom_ax_xml = Some(secret_screen("com.android.settings", false));
    let (target_ref, _) = observe_search_ref(&client).await;
    let err = client
        .fill_secret(FillSecretRequest {
            alias: "login_pw".into(),
            allow_any_non_sensitive: true,
            target_ref: Some(target_ref),
            session_key: Some("sess".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SECRET_FIELD_REQUIRED");
    assert!(
        err.to_string().contains("password field of a package"),
        "{err}"
    );
}

#[tokio::test]
async fn fill_secret_injects_alias_without_leaking_value_and_enforces_scope() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, client) = rw_client(tmp.path());
    let provider = InMemorySecretProvider::new();
    provider.insert("login_pw", TEST_SECRET).unwrap();
    provider
        .bind("login_pw", &["com.android.settings"])
        .unwrap();
    mock.state.lock().unwrap().custom_ax_xml = Some(secret_screen("com.android.settings", true));
    let client = client
        .with_blocked_prefixes(vec![
            "viva.republica.toss".into(),
            "com.kakaobank.".into(),
            "com.samsung.android.spay".into(),
            "com.google.android.apps.walletnfcrel".into(),
            "com.onepassword.".into(),
        ])
        .with_secret_provider(Arc::new(provider));
    client
        .control_lock_op(
            "acquire",
            Some("sess"),
            Some("qa"),
            Some("secret"),
            Some(60),
            false,
        )
        .await
        .unwrap();

    // No observation yet -> OBSERVATION_REQUIRED.
    let base = |target: &str| FillSecretRequest {
        alias: "login_pw".into(),
        allow_any_non_sensitive: true,
        target_ref: Some(target.into()),
        clear: true,
        session_key: Some("sess".into()),
        ..Default::default()
    };
    let err = client.fill_secret(base("@e1")).await.unwrap_err();
    assert_eq!(err.code(), "OBSERVATION_REQUIRED");

    let (target_ref, obs_id) = observe_search_ref(&client).await;

    // Stale pinned observation.
    let mut stale = base(&target_ref);
    stale.observation_id = Some("obs_999_deadbeef".into());
    assert_eq!(
        client.fill_secret(stale).await.unwrap_err().code(),
        "STALE_OBSERVATION"
    );

    // Scope: neither allowlist nor allow_any_non_sensitive -> SECRET_SCOPE_DENIED.
    let mut no_scope = base(&target_ref);
    no_scope.allow_any_non_sensitive = false;
    assert_eq!(
        client.fill_secret(no_scope).await.unwrap_err().code(),
        "SECRET_SCOPE_DENIED"
    );
    let mut wrong_pkg = base(&target_ref);
    wrong_pkg.allow_any_non_sensitive = false;
    wrong_pkg.allowed_packages = vec!["com.example.other".into()];
    assert_eq!(
        client.fill_secret(wrong_pkg).await.unwrap_err().code(),
        "SECRET_SCOPE_DENIED"
    );

    // Unknown alias.
    let mut missing = base(&target_ref);
    missing.alias = "nope".into();
    assert_eq!(
        client.fill_secret(missing).await.unwrap_err().code(),
        "SECRET_NOT_FOUND"
    );

    // Success path: redacted response, typed on-device, never in audit/journal/response.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut req = base(&target_ref);
    req.allow_any_non_sensitive = false;
    req.allowed_packages = vec!["com.android.settings".into()];
    req.observation_id = Some(obs_id);
    let res = client.fill_secret(req).await.unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["outcome"], "done");
    assert_eq!(res["alias"], "login_pw");
    assert_eq!(res["provider"], client.secret_provider.name());
    assert_eq!(res["redacted"], true);
    assert!(res.get("length").is_none(), "{res}");
    assert_eq!(res["package"], "com.android.settings");
    assert!(!res.to_string().contains(TEST_SECRET));
    assert_eq!(mock.state.lock().unwrap().typed_text, TEST_SECRET);

    let journal_json = serde_json::to_string(&client.journal().recent(64)).unwrap();
    assert!(journal_json.contains("fill_secret"));
    assert!(!journal_json.contains(TEST_SECRET));
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap_or_default();
    assert!(
        !audit.contains(TEST_SECRET),
        "audit log must not contain the secret"
    );

    // Explicit unknown provider is refused without resolving anything.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut bad_provider = base(&target_ref);
    bad_provider.provider = Some("keychain".into());
    assert_eq!(
        client.fill_secret(bad_provider).await.unwrap_err().code(),
        "SECRET_DENIED"
    );

    // RPC wiring accepts the `ref` alias and returns the same redacted shape.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let rpc = client
        .dispatch(
            "fill_secret",
            json!({
                "alias": "login_pw",
                "allow_any_non_sensitive": true,
                "ref": target_ref,
                "session_key": "sess",
            }),
        )
        .await
        .unwrap();
    assert_eq!(rpc["redacted"], true);
    assert!(!rpc.to_string().contains(TEST_SECRET));
}

#[tokio::test]
async fn fill_secret_refuses_financial_auth_secure_paused_and_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, client) = rw_client(tmp.path());
    let provider = InMemorySecretProvider::new();
    provider.insert("login_pw", TEST_SECRET).unwrap();
    let client = client
        .with_blocked_prefixes(vec![
            "viva.republica.toss".into(),
            "com.kakaobank.".into(),
            "com.samsung.android.spay".into(),
            "com.google.android.apps.walletnfcrel".into(),
            "com.onepassword.".into(),
        ])
        .with_secret_provider(Arc::new(provider));
    client
        .control_lock_op(
            "acquire",
            Some("sess"),
            Some("qa"),
            Some("secret"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let (target_ref, _) = observe_search_ref(&client).await;
    let req = FillSecretRequest {
        alias: "login_pw".into(),
        allow_any_non_sensitive: true,
        target_ref: Some(target_ref.clone()),
        session_key: Some("sess".into()),
        ..Default::default()
    };

    // Banking / wallet / auth / SystemUI / keyguard are ALWAYS refused (no PIN bypass).
    for pkg in [
        "viva.republica.toss",
        "com.kakaobank.channel",
        "com.samsung.android.spay",
        "com.google.android.apps.walletnfcrel",
        "com.android.systemui",
        "com.android.keyguard",
        "com.onepassword.android",
    ] {
        mock.state.lock().unwrap().foreground_package = pkg.into();
        let mut r = req.clone();
        r.allowed_packages = vec![pkg.into()];
        let err = client.fill_secret(r).await.unwrap_err();
        assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "{pkg}");
        assert_eq!(err.exit_code(), EXIT_POLICY);
        assert!(!err.to_string().contains(TEST_SECRET));
    }
    assert!(mock.state.lock().unwrap().typed_text.is_empty());

    // FLAG_SECURE windows are handed to the human.
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();
    mock.state.lock().unwrap().flag_secure = true;
    assert_eq!(
        client.fill_secret(req.clone()).await.unwrap_err().code(),
        "SECURE_WINDOW_ACTIVE"
    );
    mock.state.lock().unwrap().flag_secure = false;

    // Paused by human.
    client.pause(Some("human takeover".into()));
    assert_eq!(
        client.fill_secret(req.clone()).await.unwrap_err().code(),
        "PAUSED_BY_HUMAN"
    );

    // Tainted session.
    let tmp2 = tempfile::tempdir().unwrap();
    let (_m2, c2) = rw_client(tmp2.path());
    c2.taint().mark_tainted("tap", "unknown", None);
    assert_eq!(
        c2.fill_secret(req.clone()).await.unwrap_err().code(),
        "SESSION_TAINTED"
    );

    // Read-only default fails closed with CONTROL_DISABLED (exit code 3).
    let tmp3 = tempfile::tempdir().unwrap();
    let ro = AndroidClient::mock(false, false, false, None, Some(tmp3.path()));
    let err = ro.fill_secret(req).await.unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert_eq!(err.exit_code(), EXIT_POLICY);
}

#[tokio::test]
async fn vision_council_demerges_ocr_box_spanning_two_ax_buttons_in_hybrid_observe() {
    let tmp = tempfile::tempdir().unwrap();
    let (mock, client) = rw_client(tmp.path());
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    <node index="0" text="Home" resource-id="com.android.settings:id/home_btn" class="android.widget.Button" package="com.android.settings" content-desc="Home" clickable="true" enabled="true" bounds="[100,500][300,600]" />
    <node index="1" text="Search" resource-id="com.android.settings:id/search_btn" class="android.widget.Button" package="com.android.settings" content-desc="Search" clickable="true" enabled="true" bounds="[320,500][520,600]" />
  </node>
</hierarchy>"#
            .into(),
    );

    // Pre-seed the per-frame OCR cache with one merged text box spanning both AX buttons.
    let cap = client
        .backend()
        .capture_screen(None, true, None, None)
        .await
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&cap.png_bytes);
    let frame_sha = format!("{:x}", hasher.finalize());
    let merged_bounds = BBox::new(100, 500, 420, 100);
    let merged = UiElement {
        element_ref: "@e1".into(),
        label: "Home Search".into(),
        role: "text".into(),
        source: "onnx_ocr".into(),
        bounds: merged_bounds,
        center: merged_bounds.center(),
        resource_id: None,
        package: None,
        clickable: false,
        enabled: true,
        confidence: Some(93.0),
        focused: false,
        selected: false,
        checked: false,
    };
    client
        .ocr_cache
        .lock()
        .unwrap()
        .insert(&frame_sha, "eng", BBox::new(0, 0, 0, 0), vec![merged]);

    let (obs, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    assert!(
        obs["elements_source"].as_str().unwrap().contains("hybrid"),
        "expected hybrid source, got {}",
        obs["elements_source"]
    );
    let elements = obs["elements"].as_array().unwrap();
    let labels: Vec<&str> = elements
        .iter()
        .filter_map(|e| e["label"].as_str())
        .collect();
    assert!(labels.contains(&"Home"), "{labels:?}");
    assert!(labels.contains(&"Search"), "{labels:?}");
    assert!(
        !labels.contains(&"Home Search"),
        "merged OCR box must be de-merged: {labels:?}"
    );
}

#[tokio::test]
async fn diagnose_with_options_renders_private_html_with_taint_and_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let (_mock, client) = rw_client(tmp.path());
    client
        .act(&AndroidAction {
            action: "home".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    client.taint().mark_tainted("tap", "outcome unknown", None);

    let json_path = tmp.path().join("diag.json");
    let html_path = tmp.path().join("diag.html");
    let res = client
        .diagnose_with_options(false, None, json_path.to_str(), html_path.to_str())
        .await
        .unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["html_path"], html_path.display().to_string());

    let bundle: Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(bundle["taint"]["tainted"], true);
    assert!(
        bundle["journal"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "home")
    );

    let html = std::fs::read_to_string(&html_path).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("<script"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&html_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Legacy `diagnose` stays HTML-free and backwards compatible.
    let legacy = client.diagnose(false, None, None, false).await.unwrap();
    assert!(legacy.get("html_path").is_none());

    // Restricted HTML output must stay inside the runtime directory.
    let escape = client
        .diagnose_full(false, None, None, Some("/tmp/escape.html"), true)
        .await
        .unwrap_err();
    assert_eq!(escape.code(), "UNSAFE_OUTPUT_PATH");
}

#[tokio::test]
async fn setup_vision_skips_local_only_prototype_bank_when_computing_readiness() {
    let tmp = tempfile::tempdir().unwrap();
    let (_mock, client) = rw_client(tmp.path());
    let val = client.setup_vision(false, false).await.unwrap();
    let models = val["models"].as_array().unwrap();
    let proto = models
        .iter()
        .find(|m| m["id"] == "icon_cls_prototypes")
        .expect("local-only prototype bank is listed");
    assert_eq!(proto["local_only"], true);
    assert!(proto["url"].is_null());
    assert_eq!(proto["sha256_verified"], false);
    assert_eq!(
        val["required_count"].as_u64().unwrap() + 1,
        val["manifest_count"].as_u64().unwrap()
    );
}

#[tokio::test]
async fn wave2_preflight_closes_vdisplay_record_dnd_epoch_and_taint_bypasses() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    // Default production construction (`with_backend`) does NOT skip process-lineage check.
    let prod_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    assert!(!prod_client.skip_lineage_check_for_test);
    prod_client.pause(Some("human gate".into()));
    // Deterministic anti-self-approval checks (passes identically on clean CI runners AND AI-agent hosts):
    let dirty_env = std::collections::HashMap::from([("ANTIGRAVITY_AGENT".into(), "1".into())]);
    assert_eq!(
        crate::anti_self_approval::evaluate_lineage_from_inputs(&dirty_env, &[])
            .unwrap_err()
            .code(),
        "AGENT_SELF_APPROVAL_BLOCKED"
    );
    assert_eq!(
        crate::anti_self_approval::evaluate_lineage_from_inputs(
            &std::collections::HashMap::new(),
            &[(9001, "/usr/local/bin/claude".into())]
        )
        .unwrap_err()
        .code(),
        "AGENT_SELF_APPROVAL_BLOCKED"
    );
    assert!(
        crate::anti_self_approval::evaluate_lineage_from_inputs(
            &std::collections::HashMap::new(),
            &[(9001, "/bin/bash".into())]
        )
        .unwrap()
        .allowed
    );
    match crate::anti_self_approval::verify_current_process_not_agent_descendant() {
        Ok(_) => {
            let resumed = prod_client.resume(true).unwrap();
            assert_eq!(resumed["resumed"], true);
        }
        Err(_) => {
            let resume_err = prod_client.resume(true).unwrap_err();
            assert_eq!(resume_err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        }
    }

    // Mock client skips lineage check so tests running inside an agent harness can acquire/resume.
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_skip_lineage_check_for_test(true);
    client.resume_local().unwrap();

    // Acquire exclusive control lock with control_epoch = 1.
    let lease = client
        .control_lock_op(
            "acquire",
            Some("w2"),
            Some("qa"),
            Some("test"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let epoch = lease.control_epoch.unwrap();
    let wrong_epoch = epoch + 99;

    // 1. Stale/wrong epoch fails closed on vdisplay, record("start"), dnd, display_power, push_file.
    assert_eq!(
        client
            .vdisplay_with_options(
                "create",
                None,
                720,
                1280,
                240,
                None,
                Some("w2"),
                Some(wrong_epoch)
            )
            .await
            .unwrap_err()
            .code(),
        "EPOCH_MISMATCH"
    );
    assert_eq!(
        client
            .record_with_options(
                "start",
                None,
                None,
                5.0,
                false,
                Some("w2"),
                Some(wrong_epoch)
            )
            .await
            .unwrap_err()
            .code(),
        "EPOCH_MISMATCH"
    );
    assert_eq!(
        client
            .dnd_with_epoch("on", None, Some("w2"), Some(wrong_epoch))
            .await
            .unwrap_err()
            .code(),
        "EPOCH_MISMATCH"
    );

    // 2. Session taint blocks vdisplay, record("start"), and dnd until a fresh observe() clears taint.
    client
        .taint()
        .mark_tainted("probe", "unknown_outcome_probe", None);
    assert_eq!(
        client
            .vdisplay_with_options(
                "create",
                None,
                720,
                1280,
                240,
                None,
                Some("w2"),
                Some(epoch)
            )
            .await
            .unwrap_err()
            .code(),
        "SESSION_TAINTED"
    );
    assert_eq!(
        client
            .record_with_options("start", None, None, 5.0, false, Some("w2"), Some(epoch))
            .await
            .unwrap_err()
            .code(),
        "SESSION_TAINTED"
    );
    assert_eq!(
        client
            .dnd_with_epoch("on", None, Some("w2"), Some(epoch))
            .await
            .unwrap_err()
            .code(),
        "SESSION_TAINTED"
    );

    // Observe clears taint; matching control_epoch succeeds and writes ExecutionJournal entries.
    client.observe(&ObserveOptions::default()).await.unwrap();
    let vd = client
        .vdisplay_with_options(
            "create",
            None,
            720,
            1280,
            240,
            None,
            Some("w2"),
            Some(epoch),
        )
        .await
        .unwrap();
    assert_eq!(vd["ok"], true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let rec = client
        .record_with_options("start", None, None, 5.0, false, Some("w2"), Some(epoch))
        .await
        .unwrap();
    assert_eq!(rec["ok"], true);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let dnd_res = client
        .dnd_with_epoch("on", None, Some("w2"), Some(epoch))
        .await
        .unwrap();
    assert_eq!(dnd_res["ok"], true);

    let entries = client.journal().recent(20);
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"vdisplay"), "actions={actions:?}");
    assert!(actions.contains(&"record_start"), "actions={actions:?}");
    assert!(actions.contains(&"dnd"), "actions={actions:?}");
}

#[tokio::test]
async fn wave2_ax_slider_multi_touch_uhid_and_webview_cdp() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_skip_lineage_check_for_test(true);

    // 1. Custom AX XML containing a SeekBar + an empty WebView node.
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy rotation="0">
          <node index="0" text="" resource-id="com.app:id/vol" class="android.widget.SeekBar" package="com.android.settings" content-desc="Volume" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[100,400][900,460]" />
          <node index="1" text="" resource-id="com.app:id/wv" class="android.webkit.WebView" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="true" focused="false" scrollable="true" long-clickable="false" password="false" selected="false" bounds="[0,600][1080,1800]" />
        </hierarchy>"#.into(),
    );
    mock.state.lock().unwrap().mock_webview_cdp_eval_json = Some(
        r#"[{"tag":"button","role":"button","label":"Checkout Now","x":40,"y":120,"width":220,"height":64}]"#
            .into(),
    );

    // interactive_only=true must NOT strip the WebView before CDP DOM nodes are probed/fused!
    let read_res = client
        .read(None, true, true, false, false, Some(100), None)
        .await
        .unwrap();
    let elems = read_res["elements"].as_array().unwrap();
    assert!(
        elems
            .iter()
            .any(|e| e["label"] == "Checkout Now"
                && e["class_name"] == "android.webkit.WebView#button"),
        "expected webview_cdp node to survive interactive_only=true: {elems:?}"
    );

    // 2. set_slider via helper set_progress (happy path)
    let slider_ok = client
        .act(&AndroidAction {
            action: "set_slider".into(),
            x: Some(500.0),
            y: Some(430.0),
            text: Some("65".into()),
            // The page offers "Checkout Now".
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(slider_ok["ok"], true);
    assert_eq!(slider_ok["method"], "helper_set_progress");

    // 3. set_slider closed-loop SliderController drag fallback (0.5% tolerance)
    tokio::time::sleep(Duration::from_millis(60)).await;
    mock.state.lock().unwrap().mock_set_progress_fail = true;
    let slider_fb = client
        .act(&AndroidAction {
            action: "slider".into(),
            selector: Some(Value::String("Volume".into())),
            text: Some("80".into()),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(slider_fb["ok"], true);
    assert_eq!(slider_fb["method"], "slider_controller_drag");
    assert_eq!(slider_fb["tolerance_pct"], 0.5);

    // 4. multi_touch (TouchPlan steps)
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mt = client
        .act(&AndroidAction {
            action: "multi_touch".into(),
            touch_plan: Some(agent_android_protocol::TouchPlan {
                display_id: None,
                steps: vec![
                    agent_android_protocol::TouchPlanStep {
                        t_ms: 0,
                        pointer_id: 0,
                        action: agent_android_protocol::TouchAction::Down,
                        x: 200,
                        y: 1000,
                    },
                    agent_android_protocol::TouchPlanStep {
                        t_ms: 0,
                        pointer_id: 1,
                        action: agent_android_protocol::TouchAction::Down,
                        x: 800,
                        y: 1000,
                    },
                    agent_android_protocol::TouchPlanStep {
                        t_ms: 120,
                        pointer_id: 0,
                        action: agent_android_protocol::TouchAction::Up,
                        x: 350,
                        y: 1000,
                    },
                    agent_android_protocol::TouchPlanStep {
                        t_ms: 120,
                        pointer_id: 1,
                        action: agent_android_protocol::TouchAction::Up,
                        x: 650,
                        y: 1000,
                    },
                ],
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(mt["ok"], true);
    assert_eq!(mt["transport"], "mock_touch_plan");
    assert_eq!(mt["pointers"], 2);

    // 5. uhid_key & uhid_mouse happy path + UHID_UNAVAILABLE fallback
    // A new page: the two sensitive presses of the last one are spent on the slider.
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy><node text="" resource-id="com.app:id/wv" class="android.webkit.WebView" package="com.android.settings" scrollable="true" bounds="[0,600][1080,1800]" /></hierarchy>"#
            .into(),
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    let enter = AndroidAction {
        action: "uhid_key".into(),
        key: Some("enter".into()),
        ..Default::default()
    };
    // ENTER could press the Checkout button on this page.
    assert_eq!(
        client.act(&enter).await.unwrap_err().code(),
        "APPROVAL_REQUIRED"
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    let uk = client
        .act(&AndroidAction {
            confirm_risky: true,
            ..enter
        })
        .await
        .unwrap();
    assert_eq!(uk["ok"], true);
    assert_eq!(uk["transport"], "mock_uhid_keyboard");
    assert_eq!(uk["uhid_fallback"], false);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let um = client
        .act(&AndroidAction {
            action: "uhid_mouse".into(),
            dx: Some(12),
            dy: Some(-6),
            buttons: Some(1),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(um["ok"], true);

    tokio::time::sleep(Duration::from_millis(60)).await;
    mock.state.lock().unwrap().mock_uhid_unavailable = true;
    let uk_fb = client
        .act(&AndroidAction {
            action: "uhid_key".into(),
            key: Some("escape".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(uk_fb["ok"], true);
    assert_eq!(uk_fb["uhid_fallback"], true);
    assert_eq!(uk_fb["fallback_reason"], "UHID_UNAVAILABLE");

    tokio::time::sleep(Duration::from_millis(60)).await;
    let um_err = client
        .act(&AndroidAction {
            action: "uhid_mouse".into(),
            dx: Some(5),
            dy: Some(5),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(um_err.code(), "UHID_UNAVAILABLE");
}

#[tokio::test]
async fn wave2_vision_council_budget_wireframe_prototypes_and_capabilities() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_skip_lineage_check_for_test(true);

    // 1. Capabilities exposes all Wave 2 keys.
    let caps = client.capabilities().await;
    assert!(caps.get("ort_runtime_available").is_some());
    assert!(caps.get("execution_provider").is_some());
    assert!(caps.get("aoa_otg").is_some());
    assert!(caps.get("uhid_available").is_some());
    assert!(caps.get("audio_capture_supported").is_some());
    assert!(caps.get("video_channel_b").is_some());

    // 2. setup_vision_in_dir(..., build_prototypes = true) writes 0600 icon_prototypes.json
    let model_dir = tmp.path().join("models");
    std::fs::create_dir_all(&model_dir).unwrap();
    let setup = client
        .setup_vision_in_dir(&model_dir, false, true)
        .await
        .unwrap();
    assert_eq!(
        setup["prototypes_encoder"],
        agent_android_vision::PROTOTYPE_ENCODER_PROCEDURAL
    );
    assert!(setup["prototypes_built"].as_u64().unwrap() > 0);
    let proto_path = model_dir.join(agent_android_vision::ICON_CLS_PROTOTYPES_FILENAME);
    assert!(proto_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&proto_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. Unlabeled ImageButton + blank screenshot synthesizes wireframe with [PRIVATE] masking
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy rotation="0">
          <node index="0" text="" resource-id="com.app:id/btn" class="android.widget.ImageButton" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[40,120][104,184]" />
          <node index="1" text="secret123" resource-id="com.app:id/pw" class="android.widget.EditText" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="true" selected="false" bounds="[40,300][500,380]" />
        </hierarchy>"#.into(),
    );
    // Black blank screenshot -> triggers wireframe synthesis safely (never on FLAG_SECURE)
    let black_img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([0, 0, 0, 255]));
    let mut black_png = Vec::new();
    image::DynamicImage::ImageRgba8(black_img)
        .write_to(
            &mut std::io::Cursor::new(&mut black_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    mock.state.lock().unwrap().mock_png_override = Some(black_png);
    let (obs_wf, wf_img) = client
        .observe(&ObserveOptions {
            include_image: true,
            include_base64: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs_wf["wireframe_synthesized"], true);
    assert_eq!(obs_wf["screen_blank"], true);
    assert!(wf_img.is_some());

    // FLAG_SECURE must NEVER synthesize wireframe or leak screenshot
    mock.state.lock().unwrap().flag_secure = true;
    let (obs_sec, sec_img) = client
        .observe(&ObserveOptions {
            include_image: true,
            wireframe: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs_sec["capture_blocked"], true);
    assert_ne!(obs_sec["wireframe_synthesized"], true);
    assert!(sec_img.is_none());
    mock.state.lock().unwrap().flag_secure = false;

    // 4. Huge noisy image enforces < 2 MiB inline base64 budget
    let mut big_img = image::RgbaImage::new(2160, 2400);
    let mut rng_state: u32 = 0x1234_5678;
    for px in big_img.pixels_mut() {
        rng_state = rng_state.wrapping_mul(1664525).wrapping_add(1013904223);
        px.0 = [
            (rng_state >> 24) as u8,
            (rng_state >> 16) as u8,
            (rng_state >> 8) as u8,
            255,
        ];
    }
    let mut big_png = Vec::new();
    image::DynamicImage::ImageRgba8(big_img)
        .write_to(
            &mut std::io::Cursor::new(&mut big_png),
            image::ImageFormat::Png,
        )
        .unwrap();
    mock.state.lock().unwrap().mock_png_override = Some(big_png);
    let (obs_budget, img_budget) = client
        .observe(&ObserveOptions {
            include_image: true,
            include_base64: true,
            prefer_png: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let b64_str = obs_budget["image_base64"].as_str().unwrap();
    assert!(
        b64_str.len() < agent_android_vision::ImageBudgetConfig::default().max_b64_bytes,
        "inline image base64 {} must stay under budget",
        b64_str.len()
    );
    assert!(
        img_budget.unwrap().data.len()
            <= agent_android_vision::ImageBudgetConfig::default().max_b64_bytes
    );
}

#[tokio::test]
async fn wave2_vlm_audio_flow_bench_and_diagnose_timeline_otel() {
    use crate::flow::{FlowRunOptions, parse_flow_str};
    use crate::vlm::VlmConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()])
    .with_skip_lineage_check_for_test(true);

    // 1. VLM fails closed by default (`allow_vlm = false` -> VLM_NOT_CONFIGURED)
    assert_eq!(
        client
            .visual_assert("Is Wi-Fi shown?", false, None, None)
            .await
            .unwrap_err()
            .code(),
        "VLM_NOT_CONFIGURED"
    );
    assert_eq!(
        client
            .visual_query("Read header", false, None, None)
            .await
            .unwrap_err()
            .code(),
        "VLM_NOT_CONFIGURED"
    );

    // Loopback VLM server test + FLAG_SECURE / BLOCKED_SENSITIVE_APP fail-closed checks
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = Vec::new();
            let mut tmp_buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = sock.read(&mut tmp_buf).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp_buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&req_buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if req_buf.len() >= hend + content_len {
                        break;
                    }
                }
            }
            let body = r#"{"choices":[{"message":{"content":"{\"pass\":true,\"thought\":\"ok\",\"message\":\"verified\"}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    let vlm_cfg = VlmConfig {
        base_url: format!("http://{addr}"),
        model: "qwen2.5-vl-mock".into(),
        api_key: None,
        allow_vlm: true,
        timeout_secs: 5,
    };
    mock.state.lock().unwrap().flag_secure = true;
    assert_eq!(
        client
            .visual_assert_with_config("Check", &vlm_cfg, None, None)
            .await
            .unwrap_err()
            .code(),
        "FLAG_SECURE_BLOCKED"
    );
    mock.state.lock().unwrap().flag_secure = false;

    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    assert_eq!(
        client
            .visual_query_with_config("Read", &vlm_cfg, None, None)
            .await
            .unwrap_err()
            .code(),
        "BLOCKED_SENSITIVE_APP"
    );
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();

    let vlm_ok = client
        .visual_assert_with_config("Is settings open?", &vlm_cfg, None, None)
        .await
        .unwrap();
    assert_eq!(vlm_ok["ok"], true);
    assert_eq!(vlm_ok["pass"], true);
    assert_eq!(vlm_ok["untrusted"], true);
    assert_eq!(vlm_ok["privacy_redacted"], true);

    // 2. audio_listen honest AUDIO_UNSUPPORTED on API < 30 and RMS capture on API 35
    mock.state.lock().unwrap().mock_api_level = 29;
    assert_eq!(
        client
            .audio_listen(500, false, None, None)
            .await
            .unwrap_err()
            .code(),
        "AUDIO_UNSUPPORTED"
    );
    mock.state.lock().unwrap().mock_api_level = 35;
    let pcm_sample = vec![0u8; 3200]; // 100ms 16kHz mono silence
    mock.state.lock().unwrap().mock_audio_pcm = Some(pcm_sample);
    let audio_ok = client.audio_listen(200, false, None, None).await.unwrap();
    assert_eq!(audio_ok["ok"], true);
    assert_eq!(audio_ok["speech_detected"], false);
    assert!(std::path::Path::new(audio_ok["wav_path"].as_str().unwrap()).is_file());

    // 3. run_flow & run_bench
    let spec = parse_flow_str("appId: com.android.settings\n---\n- assertVisible: \"Settings\"\n")
        .unwrap();
    let flow_rep = client
        .run_flow(&spec, FlowRunOptions::default())
        .await
        .unwrap();
    assert!(flow_rep.ok);

    let junit_out = tmp.path().join("bench.xml");
    let bench_res = client
        .run_bench("all", Some(&junit_out), None)
        .await
        .unwrap();
    assert_eq!(bench_res["ok"], true);
    assert!(junit_out.is_file());

    // 4. diagnose_full_with_exports writes 0600 timeline HTML + OTLP JSON inside runtime_dir
    let tl_path = tmp.path().join("timeline.html");
    let otel_path = tmp.path().join("otel.json");
    let diag = client
        .diagnose_full_with_exports(
            true,
            None,
            None,
            None,
            Some(tl_path.to_str().unwrap()),
            Some(otel_path.to_str().unwrap()),
            true,
        )
        .await
        .unwrap();
    assert_eq!(diag["ok"], true);
    let tl_html = std::fs::read_to_string(&tl_path).unwrap();
    assert!(tl_html.contains("timeline-data"));
    assert!(!tl_html.contains("http://") && !tl_html.contains("https://"));
    let otel_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&otel_path).unwrap()).unwrap();
    assert!(otel_val["resourceSpans"].is_array());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&tl_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&otel_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn banner_guard_and_ime_refuse_before_backend_mutations() {
    let tmp_ro = tempfile::tempdir().unwrap();
    let tmp_paused = tempfile::tempdir().unwrap();
    let tmp_rw = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    {
        let mut st = mock.state.lock().unwrap();
        st.has_banner = true;
        st.keyboard_shown = true;
        st.ime_bounds = Some(agent_android_protocol::AxBounds::new(0, 1400, 1080, 2400));
        st.foreground_package = "com.android.settings".into();
        st.action_log.clear();
    }

    let make_action = || AndroidAction {
        action: "tap".into(),
        x: Some(500.0),
        y: Some(1800.0),
        banner_guard: true,
        ..Default::default()
    };

    // 1) Read-only client must fail BEFORE banner collapse / IME dismissal.
    let ro_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp_ro.path().to_path_buf(),
    );
    let err = ro_client.act(&make_action()).await.unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert!(
        mock.state.lock().unwrap().action_log.is_empty(),
        "read-only refusal must happen before banner_guard/IME backend calls: {:?}",
        mock.state.lock().unwrap().action_log
    );

    // 2) Paused client must fail BEFORE banner collapse / IME dismissal.
    let paused_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        true,
        false,
        None,
        tmp_paused.path().to_path_buf(),
    );
    paused_client.pause(Some("operator".to_string()));
    let err = paused_client.act(&make_action()).await.unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");
    assert!(
        mock.state.lock().unwrap().action_log.is_empty(),
        "paused refusal must happen before banner_guard/IME backend calls"
    );

    // 3) User opt-in blocked app must fail BEFORE banner collapse / IME dismissal.
    let rw_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        true,
        false,
        None,
        tmp_rw.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    let err = rw_client.act(&make_action()).await.unwrap_err();
    assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP");
    assert!(
        mock.state.lock().unwrap().action_log.is_empty(),
        "sensitive-app refusal must happen before banner_guard/IME backend calls"
    );

    // 4) IME-occluded tap on allowed app must fail BEFORE banner_guard collapse!
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();
    let err = rw_client.act(&make_action()).await.unwrap_err();
    assert_eq!(err.code(), "IME_OCCLUDED_TARGET");
    assert!(
        mock.state.lock().unwrap().action_log.is_empty(),
        "IME occlusion check must happen before banner_guard collapse: {:?}",
        mock.state.lock().unwrap().action_log
    );
}

#[tokio::test]
async fn control_lock_op_gates_mutations_on_control_and_pause() {
    use crate::control_lock::WaitLockOptions;

    let tmp_ro = tempfile::tempdir().unwrap();
    let tmp_paused = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());

    // Read-only client: status & passive wait stay allowed; mutating ops fail closed!
    let ro = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp_ro.path().to_path_buf(),
    );
    let status = ro
        .control_lock_op("status", Some("s1"), Some("qa"), None, Some(60), false)
        .await
        .unwrap();
    assert!(status.ok);
    let passive_wait = ro
        .wait_control_lock(&WaitLockOptions {
            session_key: Some("s1".into()),
            owner: Some("qa".into()),
            reason: None,
            ttl: Some(60),
            auto_acquire: false,
            timeout: Some(0.1),
            interval: None,
        })
        .await
        .unwrap();
    assert!(passive_wait.ok);

    for op in ["acquire", "preempt", "renew"] {
        let err = ro
            .control_lock_op(op, Some("s1"), Some("qa"), None, Some(60), false)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "CONTROL_DISABLED", "op={op}");
    }
    let err = ro
        .control_lock_op("release", Some("s1"), Some("qa"), None, Some(60), true)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    let err = ro
        .wait_control_lock(&WaitLockOptions {
            session_key: Some("s1".into()),
            owner: Some("qa".into()),
            reason: None,
            ttl: Some(60),
            auto_acquire: true,
            timeout: Some(0.1),
            interval: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert_eq!(
        mock.state
            .lock()
            .unwrap()
            .settings
            .get(&("global".into(), "stay_on_while_plugged_in".into()))
            .map(String::as_str),
        Some("0"),
        "read-only control_lock_op must not write stay_on_while_plugged_in"
    );

    // Paused client: mutating ops fail closed with PAUSED_BY_HUMAN!
    let rw = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        true,
        false,
        None,
        tmp_paused.path().to_path_buf(),
    );
    rw.pause(Some("operator".to_string()));
    for op in ["acquire", "preempt", "renew"] {
        let err = rw
            .control_lock_op(op, Some("s1"), Some("qa"), None, Some(60), false)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "PAUSED_BY_HUMAN", "op={op}");
    }
    let err = rw
        .control_lock_op("release", Some("s1"), Some("qa"), None, Some(60), true)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");
    let err = rw
        .wait_control_lock(&WaitLockOptions {
            session_key: Some("s1".into()),
            owner: Some("qa".into()),
            reason: None,
            ttl: Some(60),
            auto_acquire: true,
            timeout: Some(0.1),
            interval: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");
}

#[tokio::test]
async fn strict_epoch_fencing() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let c1 = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let c2 = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // c1 acquires lease (epoch = e1) and remembers observed epoch for session "alpha".
    let acq = c1
        .control_lock_op(
            "acquire",
            Some("alpha"),
            Some("agent-1"),
            None,
            Some(60),
            false,
        )
        .await
        .unwrap();
    let e1 = acq.control_epoch.unwrap();
    assert!(e1 >= 1);

    // c2 preempts ("beta", bumps epoch to e2) and releases.
    let pre = c2
        .control_lock_op(
            "preempt",
            Some("beta"),
            Some("agent-2"),
            Some("urgent"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let e2 = pre.control_epoch.unwrap();
    assert!(e2 > e1);
    c2.control_lock_op("release", Some("beta"), None, None, Some(60), false)
        .await
        .unwrap();

    // Even after c2 released, stale client c1 omitting control_epoch MUST be rejected with EPOCH_MISMATCH!
    let err = c1
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(120.0),
            y: Some(240.0),
            session_key: Some("alpha".into()),
            control_epoch: None,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "EPOCH_MISMATCH", "got {err:?}");

    // Cross-process regression: a brand-new AndroidClient (zero in-memory last_seen_epoch)
    // acting as preempted session "alpha" and omitting control_epoch MUST STILL be rejected!
    let c1_fresh_process = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let cross_proc_err = c1_fresh_process
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(120.0),
            y: Some(240.0),
            session_key: Some("alpha".into()),
            control_epoch: None,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        cross_proc_err.code(),
        "EPOCH_MISMATCH",
        "cross-process omitted control_epoch bypass: {cross_proc_err:?}"
    );

    // Strict client configured with with_require_control_epoch(true) rejects omitted epoch even cleanly.
    let strict_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_require_control_epoch(true);
    let err = strict_client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(120.0),
            y: Some(240.0),
            session_key: None,
            control_epoch: None,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "EPOCH_MISMATCH", "got {err:?}");
}

#[tokio::test]
async fn vlm_redaction_fails_closed_on_ax_error_and_masks_ocr_pii() {
    use crate::vlm::VlmConfig;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let cfg = VlmConfig {
        allow_vlm: true,
        base_url: "https://127.0.0.1:8443/v1".into(),
        model: "test-vlm".into(),
        api_key: Some(crate::secrets::ZeroizingSecret::new("sk-test")),
        ..VlmConfig::default()
    };

    // 1) When dump_ax_tree fails, collect_vlm_inputs MUST fail closed (never send unredacted pixels).
    mock.state.lock().unwrap().mock_ax_fail = true;
    let err = client.collect_vlm_inputs(&cfg, None).await.unwrap_err();
    assert_eq!(err.code(), "VLM_REDACTION_UNAVAILABLE", "got {err:?}");
    mock.state.lock().unwrap().mock_ax_fail = false;

    // 2) OCR PII/NER boxes are detected and included in VLM redaction boxes even if AX tree is clean.
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Welcome" resource-id="com.android.settings:id/title" class="android.widget.TextView" package="com.android.settings" clickable="false" enabled="true" bounds="[40,80][400,140]" />
</hierarchy>"#
            .into(),
    );
    let cap = mock.capture_screen(None, true, None, None).await.unwrap();
    let mut h = Sha256::new();
    h.update(&cap.png_bytes);
    let frame_sha = format!("{:x}", h.finalize());
    let pii_bounds = BBox::new(100, 300, 420, 48);
    let ner_bounds = BBox::new(100, 360, 420, 48);
    let ocr_pii = UiElement {
        element_ref: "@ocr1".into(),
        label: "Email alice@example.com Card 4111-1111-1111-1111".into(),
        role: "text".into(),
        source: "onnx_ocr".into(),
        bounds: pii_bounds,
        center: pii_bounds.center(),
        resource_id: None,
        package: None,
        clickable: false,
        enabled: true,
        confidence: Some(95.0),
        focused: false,
        selected: false,
        checked: false,
    };
    let ocr_ner = UiElement {
        element_ref: "@ocr2".into(),
        label: "Recipient: Kim Minjun, 123 Gangnam-daero".into(),
        role: "text".into(),
        source: "onnx_ocr".into(),
        bounds: ner_bounds,
        center: ner_bounds.center(),
        resource_id: None,
        package: None,
        clickable: false,
        enabled: true,
        confidence: Some(94.0),
        focused: false,
        selected: false,
        checked: false,
    };
    client.ocr_cache.lock().unwrap().insert(
        &frame_sha,
        "eng",
        BBox::new(0, 0, 0, 0),
        vec![ocr_pii, ocr_ner],
    );

    let (_png, redact_boxes, flag_secure, _fg, _w, _h, _elems) =
        client.collect_vlm_inputs(&cfg, None).await.unwrap();
    assert!(!flag_secure);
    assert!(
        redact_boxes.contains(&pii_bounds),
        "expected OCR PII box {pii_bounds:?} in VLM redaction list: {redact_boxes:?}"
    );
    assert!(
        redact_boxes.contains(&ner_bounds),
        "expected OCR NER box {ner_bounds:?} in VLM redaction list: {redact_boxes:?}"
    );
}

#[tokio::test]
async fn medium_security_gates_multitouch_uhid_slider_dnd_vdisplay_audio_connect() {
    let tmp_rw = tempfile::tempdir().unwrap();
    let tmp_ro = tempfile::tempdir().unwrap();
    let tmp_paused = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Delete account" resource-id="com.android.settings:id/del" class="android.widget.Button" package="com.android.settings" clickable="true" enabled="true" bounds="[100,300][500,420]" />
  <node index="1" text="Pay 50,000" resource-id="com.android.settings:id/pay" class="android.widget.SeekBar" package="com.android.settings" clickable="true" enabled="true" bounds="[100,500][600,600]" />
</hierarchy>"#
            .into(),
    );

    let rw = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp_rw.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
    let ro = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp_ro.path().to_path_buf(),
    );
    let paused = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp_paused.path().to_path_buf(),
    );
    paused.pause(Some("human".to_string()));

    // 1) multi_touch, uhid_mouse, set_slider resolve AX nodes & enforce irreversible / financial risk gates.
    let err = rw
        .act(&AndroidAction {
            action: "multi_touch".into(),
            label: Some("Delete account".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "IRREVERSIBLE_ACTION_BLOCKED", "got {err:?}");

    let err = rw
        .act(&AndroidAction {
            action: "uhid_mouse".into(),
            x: Some(250.0),
            y: Some(360.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "IRREVERSIBLE_ACTION_BLOCKED", "got {err:?}");

    let err = rw
        .act(&AndroidAction {
            action: "set_slider".into(),
            label: Some("Pay 50,000".into()),
            percent: Some(50.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "got {err:?}");

    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    let err = rw
        .act(&AndroidAction {
            action: "set_slider".into(),
            label: Some("Pay 50,000".into()),
            percent: Some(50.0),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "got {err:?}");
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();

    // 2) dnd_with_epoch must NOT persist prior_zen/settings_journal when read-only or paused!
    let err = ro.dnd_with_epoch("on", None, None, None).await.unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert!(
        ro.settings_journal.pending().is_empty(),
        "read-only dnd refusal must not write prior_zen to settings_journal"
    );

    // 3) vdisplay capture refuses FLAG_SECURE and sensitive foreground packages.
    mock.state.lock().unwrap().flag_secure = true;
    let err = rw
        .vdisplay_with_options("capture", None, 720, 1280, 320, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "FLAG_SECURE_BLOCKED");
    mock.state.lock().unwrap().flag_secure = false;

    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    let err = rw
        .vdisplay_with_options("capture", None, 720, 1280, 320, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP");

    // 4) audio_listen enforces !paused, !in_call, !flag_secure, !sensitive.
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    let err = rw.audio_listen(200, false, None, None).await.unwrap_err();
    assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP");

    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();
    mock.state.lock().unwrap().flag_secure = true;
    let err = rw.audio_listen(200, false, None, None).await.unwrap_err();
    assert_eq!(err.code(), "FLAG_SECURE_BLOCKED");
    mock.state.lock().unwrap().flag_secure = false;

    mock.state.lock().unwrap().in_call = true;
    let err = rw.audio_listen(200, false, None, None).await.unwrap_err();
    assert_eq!(err.code(), "INCOMING_CALL_ACTIVE");
    mock.state.lock().unwrap().in_call = false;

    let err = paused
        .audio_listen(200, false, None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");

    // 5) connect_op & pair_wifi gate mutations on allow_control and !is_paused(); list stays read-only.
    let list = ro.connect_op("list", None).await.unwrap();
    assert_eq!(list["ok"], true);
    for op in [
        "connect",
        "disconnect",
        "remove",
        "enable-tcpip",
        "switch-usb",
    ] {
        let err = ro.connect_op(op, Some("127.0.0.1:5555")).await.unwrap_err();
        assert_eq!(err.code(), "CONTROL_DISABLED", "connect op={op}");
    }
    let err = ro.pair_wifi("127.0.0.1:37000", "123456").await.unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");

    let err = paused.connect_op("enable-tcpip", None).await.unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");
    let err = paused
        .pair_wifi("127.0.0.1:37000", "123456")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "PAUSED_BY_HUMAN");
}

#[tokio::test]
async fn wired_v51_channel_b_input_fast_otg_vision_dag_batch_feature_https_wireframe_corpus() {
    use crate::backend::AdbBackend;
    use agent_android_protocol::{
        AdbClient, AxBounds, AxNode, BoxedAdbStream, HELPER_VIDEO_FLAG_KEYFRAME,
        HELPER_VIDEO_HEADER_LEN, HELPER_VIDEO_SECRET_LEN, HelperVideoClient, InputFastEvent,
        SCRCPY_CODEC_ID_H264, find_ffmpeg_bin,
    };
    use agent_android_vision::{MatchOrder, RecognitionSpec, VisionDag, VisionNode};
    use image::{ImageFormat, Rgba, RgbaImage};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{RootCertStore, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let rw = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
    let ro = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()]);

    // 1) send_input_fast gating & happy path + RPC dispatch
    let events = vec![
        InputFastEvent::touch(0, 1, 0, 300.0, 500.0, 1.0, 0),
        InputFastEvent::touch(0, 1, 1, 300.0, 500.0, 0.0, 0),
    ];
    assert_eq!(
        ro.send_input_fast(&events, None, None, None, false)
            .await
            .unwrap_err()
            .code(),
        "CONTROL_DISABLED"
    );
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    assert_eq!(
        rw.send_input_fast(&events, None, None, None, false)
            .await
            .unwrap_err()
            .code(),
        "BLOCKED_SENSITIVE_APP"
    );
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();
    let fast_res = rw.send_input_fast(&events, None, None, None, false).await.unwrap();
    assert_eq!(fast_res["ok"], true);
    assert_eq!(fast_res["transport"], "helper_input_fast");
    assert_eq!(fast_res["event_count"], 2);

    tokio::time::sleep(Duration::from_millis(65)).await;
    let rpc_fast = rw
        .dispatch("send_input_fast", json!({ "events": events }))
        .await
        .unwrap();
    assert_eq!(rpc_fast["event_count"], 2);

    // 2) otg_op: probe read-only succeeds; key/mouse obey read-only/sensitive gates
    let probe = ro.otg_op("probe", None, 0, 0, 0, None).await.unwrap();
    assert_eq!(probe["ok"], true);
    assert_eq!(probe["action"], "probe");
    assert_eq!(
        ro.otg_op("key", Some("ENTER"), 0, 0, 0, None)
            .await
            .unwrap_err()
            .code(),
        "CONTROL_DISABLED"
    );
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    assert_eq!(
        rw.otg_op("mouse", None, 5, -3, 1, None)
            .await
            .unwrap_err()
            .code(),
        "BLOCKED_SENSITIVE_APP"
    );
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();

    // 3) VisionDag execution + FLAG_SECURE / sensitive-app refusal
    let mut dag = VisionDag::new();
    dag.insert(
        VisionNode::new(
            "entry",
            RecognitionSpec::OcrTextMatch {
                text: "Wi-Fi".into(),
                exact: false,
                case_sensitive: false,
                min_confidence: None,
            },
        )
        .with_next(vec!["done".into()]),
    );
    dag.insert(VisionNode::new("done", RecognitionSpec::DirectHit));
    let dag_json = dag.to_json_pretty().unwrap();

    mock.state.lock().unwrap().flag_secure = true;
    assert_eq!(
        ro.run_vision_dag(&dag_json, Some("entry"), 10, None, None)
            .await
            .unwrap_err()
            .code(),
        "FLAG_SECURE_BLOCKED"
    );
    mock.state.lock().unwrap().flag_secure = false;
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    assert_eq!(
        ro.run_vision_dag(&dag_json, Some("entry"), 10, None, None)
            .await
            .unwrap_err()
            .code(),
        "BLOCKED_SENSITIVE_APP"
    );
    mock.state.lock().unwrap().foreground_package = "com.android.settings".into();
    let dag_res = ro
        .run_vision_dag(&dag_json, Some("entry"), 10, None, None)
        .await
        .unwrap();
    assert_eq!(dag_res["ok"], true);
    assert_eq!(dag_res["final_node"], "done");
    let rpc_dag = ro
        .dispatch("vision_dag", json!({ "dag_json": dag_json }))
        .await
        .unwrap();
    assert_eq!(rpc_dag["final_node"], "done");

    // 4) find_visual_with_options batch template + multi-feature routing
    let mut screen_img = RgbaImage::from_pixel(160, 160, Rgba([20, 30, 40, 255]));
    for y in 20..52 {
        for x in 20..52 {
            screen_img.put_pixel(
                x,
                y,
                Rgba([((x * 7) % 255) as u8, ((y * 11) % 255) as u8, 180, 255]),
            );
        }
    }
    let mut screen_png = Vec::new();
    screen_img
        .write_to(&mut std::io::Cursor::new(&mut screen_png), ImageFormat::Png)
        .unwrap();
    mock.state.lock().unwrap().mock_png_override = Some(screen_png);

    let tmpl_hit = image::imageops::crop_imm(&screen_img, 20, 20, 32, 32).to_image();
    let tmpl_miss = RgbaImage::from_pixel(24, 24, Rgba([250, 240, 230, 255]));
    let mut tmpl1_bytes = Vec::new();
    tmpl_hit
        .write_to(
            &mut std::io::Cursor::new(&mut tmpl1_bytes),
            ImageFormat::Png,
        )
        .unwrap();
    let mut tmpl2_bytes = Vec::new();
    tmpl_miss
        .write_to(
            &mut std::io::Cursor::new(&mut tmpl2_bytes),
            ImageFormat::Png,
        )
        .unwrap();
    let t1_path = tmp.path().join("t1.png");
    let t2_path = tmp.path().join("t2.png");
    write_private_bytes(&t1_path, &tmpl1_bytes).unwrap();
    write_private_bytes(&t2_path, &tmpl2_bytes).unwrap();

    let batch_res = ro
        .find_visual_with_options(&FindVisualOptions {
            template_paths: vec![t1_path.display().to_string(), t2_path.display().to_string()],
            min_score: Some(0.9),
            max_matches: Some(2),
            order_by: MatchOrder::Vertical,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(batch_res["mode"], "template_batch");
    assert_eq!(batch_res["count"], 1);
    assert_eq!(batch_res["matches"][0]["template_index"], 0);

    let multi_feat = ro
        .find_visual_with_options(&FindVisualOptions {
            template_path: Some(t1_path.display().to_string()),
            method: Some("feature".into()),
            multi: true,
            max_matches: Some(2),
            scale_ref_width: Some(160),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(multi_feat["mode"], "feature");
    assert_eq!(multi_feat["multi"], true);
    mock.state.lock().unwrap().mock_png_override = None;

    // 5) Real pure-Rust HTTPS downloader: rejects http://, verifies TLS + 302 redirect + SHA-256!
    let payload = b"MODEL_ONNX_PAYLOAD_OK".to_vec();
    let mut ph = Sha256::new();
    ph.update(&payload);
    let good_sha = format!("{:x}", ph.finalize());

    let ca_cert = CertificateDer::from(TEST_HTTPS_CA_DER.to_vec());
    let leaf_cert = CertificateDer::from(TEST_HTTPS_LEAF_DER.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_HTTPS_LEAF_KEY_DER.to_vec()));
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).unwrap();
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert], key)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(srv_cfg);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let payload_srv = payload.clone();
    let tls_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let p = payload_srv.clone();
            tokio::spawn(async move {
                let mut stream = acc.accept(tcp).await.unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redirect ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /model.onnx\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        p.len()
                    );
                    stream.write_all(hdr.as_bytes()).await.unwrap();
                    stream.write_all(&p).await.unwrap();
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    assert_eq!(
        super::observe::download_https_with_roots(
            "http://127.0.0.1:80/bad.onnx",
            &good_sha,
            roots.clone(),
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err()
        .code(),
        "VISION_DOWNLOAD_ERROR"
    );
    let downloaded = super::observe::download_https_with_roots(
        &format!("https://127.0.0.1:{}/redirect", tls_addr.port()),
        &good_sha,
        roots.clone(),
        1024,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(downloaded, payload);
    assert_eq!(
        super::observe::download_https_with_roots(
            &format!("https://127.0.0.1:{}/model.onnx", tls_addr.port()),
            &"0".repeat(64),
            roots,
            1024,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err()
        .code(),
        "VISION_SHA256_MISMATCH"
    );
    tls_task.abort();

    // 6) Wireframe element sensitivity checks element directly + overlapping password AxNode (not raw_ax_nodes index!)
    let non_sensitive_ax = AxNode {
        package: "com.android.settings".into(),
        role: "text".into(),
        label: "Settings".into(),
        bounds: AxBounds::new(0, 0, 200, 60),
        enabled: true,
        ..AxNode::default()
    };
    let password_ax = AxNode {
        index: 1,
        package: "com.android.settings".into(),
        role: "input".into(),
        resource_id: "com.android.settings:id/pin".into(),
        bounds: AxBounds::new(10, 100, 300, 40),
        password: true,
        enabled: true,
        ..AxNode::default()
    };
    let misaligned_ocr_el = UiElement {
        element_ref: "@e0".into(),
        label: "Enter PIN 1234".into(),
        role: "input".into(),
        source: "onnx_ocr".into(),
        bounds: BBox::new(10, 100, 300, 40),
        center: (160, 120),
        resource_id: None,
        package: None,
        clickable: false,
        enabled: true,
        confidence: None,
        focused: false,
        selected: false,
        checked: false,
    };
    assert!(super::observe::is_sensitive_wireframe_element(
        &misaligned_ocr_el,
        &[non_sensitive_ax.clone(), password_ax]
    ));
    let safe_el = UiElement {
        element_ref: "@e1".into(),
        label: "Wi-Fi".into(),
        role: "text".into(),
        source: "ax".into(),
        bounds: BBox::new(0, 0, 200, 60),
        center: (100, 30),
        resource_id: None,
        package: None,
        clickable: true,
        enabled: true,
        confidence: None,
        focused: false,
        selected: false,
        checked: false,
    };
    assert!(!super::observe::is_sensitive_wireframe_element(
        &safe_el,
        &[non_sensitive_ax]
    ));

    // 7) Bench corpus output includes honest offline metadata
    let corpus = ro.run_bench("corpus", None, None).await.unwrap();
    assert_eq!(corpus["mode"], "offline_eval_self_check");
    assert_eq!(corpus["live_emulator_harness"], false);

    // 8) Honest capabilities on unprobed AdbBackend (null instead of false positive true)
    let adb_backend = AdbBackend::new(
        AdbClient::new(Some(std::path::PathBuf::from(
            "/nonexistent-adb-offline-test",
        ))),
        tmp.path().to_path_buf(),
        true,
    );
    let adb_client = AndroidClient::with_backend(
        Arc::new(adb_backend),
        None,
        false,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let adb_caps = adb_client.capabilities().await;
    assert_eq!(adb_caps["device"]["uhid_available"], Value::Null);
    assert_eq!(adb_caps["device"]["audio_capture_supported"], Value::Null);
    assert_eq!(adb_caps["vision"]["video_channel_supported"], Value::Null);

    // 9) HelperVideoClient Channel B loopback integration when ffmpeg is present
    if let Some(ffmpeg) = find_ffmpeg_bin() {
        let enc = tokio::process::Command::new(&ffmpeg)
            .args([
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc=size=64x64:rate=10",
                "-frames:v",
                "2",
                "-pix_fmt",
                "yuv420p",
                "-c:v",
                "libx264",
                "-profile:v",
                "baseline",
                "-tune",
                "zerolatency",
                "-f",
                "h264",
                "pipe:1",
            ])
            .output()
            .await
            .unwrap();
        if enc.status.success() && !enc.stdout.is_empty() {
            let h264_bytes = enc.stdout;
            let secret = [0x42u8; HELPER_VIDEO_SECRET_LEN];
            let hv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hv_addr = hv_listener.local_addr().unwrap();
            let srv_task = tokio::spawn(async move {
                let (mut sock, _) = hv_listener.accept().await.unwrap();
                let mut rx_secret = [0u8; HELPER_VIDEO_SECRET_LEN];
                sock.read_exact(&mut rx_secret).await.unwrap();
                assert_eq!(rx_secret, secret);
                let mut hdr = [0u8; HELPER_VIDEO_HEADER_LEN];
                hdr[0..4].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
                hdr[4..8].copy_from_slice(&64u32.to_be_bytes());
                hdr[8..12].copy_from_slice(&64u32.to_be_bytes());
                sock.write_all(&hdr).await.unwrap();
                let mut pkt = [0u8; 12];
                pkt[0..8].copy_from_slice(&(HELPER_VIDEO_FLAG_KEYFRAME | 10_000).to_be_bytes());
                pkt[8..12].copy_from_slice(&(h264_bytes.len() as u32).to_be_bytes());
                sock.write_all(&pkt).await.unwrap();
                sock.write_all(&h264_bytes).await.unwrap();
                sock.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(600)).await;
            });
            let stream = tokio::net::TcpStream::connect(hv_addr).await.unwrap();
            let hv_client = Arc::new(
                HelperVideoClient::from_stream(
                    BoxedAdbStream::new(stream),
                    &secret,
                    Duration::from_secs(3),
                )
                .await
                .unwrap(),
            );
            let hv_backend = Arc::new(AdbBackend::new(
                AdbClient::new(Some(std::path::PathBuf::from(
                    "/nonexistent-adb-offline-test",
                ))),
                tmp.path().to_path_buf(),
                false,
            ));
            hv_backend
                .attach_helper_video_stream("LOOPBACK_HV", Arc::clone(&hv_client))
                .await;
            let mut captured = None;
            for _ in 0..20 {
                if let Ok(cap) = hv_backend
                    .capture_screen(
                        Some("LOOPBACK_HV"),
                        true,
                        None,
                        Some(Duration::from_secs(2)),
                    )
                    .await
                {
                    captured = Some(cap);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let cap = captured.expect("expected HelperVideoClient frame capture");
            assert_eq!(cap.capture_format, "helper_video_channel_b");
            assert!(!cap.png_bytes.is_empty());
            hv_client.close().await;
            let _ = srv_task.await;
        }
    }
}

#[tokio::test]
async fn wave2_hid_quarantine_persists_across_client_restarts_and_blocks_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path();

    let client1 = AndroidClient::mock(true, false, false, None, Some(rt));
    // Simulate an Outcome::Unknown on a mutating input action (`uhid_mouse`)
    client1.finish_mutation(
        "uhid_mouse",
        Some("mouse".into()),
        None,
        None,
        std::time::Instant::now(),
        &Err(CoreError::unknown("TIMEOUT", "HID write timed out")),
    );
    assert!(client1.taint().state().tainted);
    let q_st = client1.quarantine_status(None).unwrap();
    assert_eq!(q_st["quarantined"], true);

    // Fresh AndroidClient instance (simulates process/daemon restart)
    let client2 = AndroidClient::mock(true, false, false, None, Some(rt));
    // Even after a fresh observe clears in-memory session taint, disk quarantine persists!
    let _ = client2.observe(&ObserveOptions::default()).await.unwrap();
    assert!(!client2.taint().state().tainted);

    let st2 = client2.status(None, None).await.unwrap();
    assert_eq!(st2["quarantine"]["quarantined"], true);

    let act_err = client2
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(100.0),
            y: Some(200.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(act_err.code(), "INPUT_QUARANTINED");
    assert_eq!(act_err.exit_code(), EXIT_POLICY);

    let otg_err = client2
        .otg_op("key", Some("a"), 0, 0, 0, None)
        .await
        .unwrap_err();
    assert_eq!(otg_err.code(), "INPUT_QUARANTINED");

    let rpc_clear_err = client2
        .dispatch("quarantine_clear", json!({}))
        .await
        .unwrap_err();
    assert_eq!(rpc_clear_err.code(), "OPERATOR_ONLY");

    let cleared = client2.quarantine_clear_local(None).unwrap();
    assert_eq!(cleared["cleared"], true);
    assert_eq!(cleared["quarantined"], false);

    let ok_tap = client2
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(100.0),
            y: Some(200.0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok_tap["ok"], true);
}

#[tokio::test]
async fn wave2_estop_trigger_pauses_releases_lock_releases_inputs_and_blocks_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_skip_lineage_check_for_test(true);

    let lock = client
        .control_lock_op(
            "acquire",
            Some("sess_a"),
            Some("agent"),
            Some("test"),
            Some(60),
            false,
        )
        .await
        .unwrap();
    let old_epoch = lock.control_epoch.unwrap();

    let (obs, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let old_obs_id = obs["observation_id"].as_str().unwrap().to_string();

    let estop_res = client
        .estop_trigger(Some("runaway loop".into()), "operator", None)
        .await
        .unwrap();
    assert_eq!(estop_res["ok"], true);
    assert_eq!(estop_res["paused"], true);
    assert_eq!(estop_res["inputs_released"], true);
    assert!(estop_res["control_epoch"].as_u64().unwrap() > old_epoch);

    assert!(
        mock.state
            .lock()
            .unwrap()
            .action_log
            .iter()
            .any(|e| e["action"] == "release_all_inputs")
    );

    let st = client.status(None, None).await.unwrap();
    assert_eq!(st["estop"]["active"], true);
    assert_eq!(st["paused"], true);
    assert!(st["control_lock"].is_null());

    for err in [
        client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(50.0),
                y: Some(50.0),
                session_key: Some("sess_a".into()),
                control_epoch: Some(old_epoch),
                ..Default::default()
            })
            .await
            .unwrap_err(),
        client.connect_op("enable-tcpip", None).await.unwrap_err(),
        client
            .vdisplay("create", None, 720, 1280, 320, None)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(err.code(), "ESTOP_ACTIVE");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    let rpc_clear_err = client.dispatch("estop_clear", json!({})).await.unwrap_err();
    assert_eq!(rpc_clear_err.code(), "OPERATOR_ONLY");

    let cleared = client.estop_clear_local().unwrap();
    assert_eq!(cleared["cleared"], true);
    assert_eq!(cleared["active"], false);

    // Resuming locally after estop clear still invalidates pre-takeover observation and old epoch!
    client.resume_local().unwrap();
    let stale_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some("@e1".into()),
            observation_id: Some(old_obs_id),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stale_err.code(), "STALE_OBSERVATION");

    let epoch_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(50.0),
            y: Some(50.0),
            session_key: Some("sess_a".into()),
            control_epoch: Some(old_epoch),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(epoch_err.code(), "EPOCH_MISMATCH");
}

#[tokio::test]
async fn wave2_steering_queue_and_takeover_guard_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

    let (obs1, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let obs1_id = obs1["observation_id"].as_str().unwrap().to_string();

    // Pause + human steering + resume_local invalidates obs1!
    client.pause(Some("human check".into()));
    client
        .steering_push("tap Settings next", "operator_cli")
        .unwrap();
    let peek = client.steering_peek().unwrap();
    assert_eq!(peek["count"], 1);
    let st = client.status(None, None).await.unwrap();
    assert_eq!(st["pending_steering"]["count"], 1);
    assert_eq!(
        st["pending_steering"]["messages"][0]["text"],
        "tap Settings next"
    );

    client.resume_local().unwrap();

    // Both observation_id and @eN from obs1 are invalidated by TakeoverObservationGuard!
    let stale_id_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(100.0),
            y: Some(200.0),
            observation_id: Some(obs1_id),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stale_id_err.code(), "STALE_OBSERVATION");

    let stale_ref_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some("@e1".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stale_ref_err.code(), "STALE_OBSERVATION");

    // Failed act must NOT drain steering! Observe drains it into `human_said`.
    let (obs2, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    assert_eq!(obs2["human_said"].as_array().unwrap().len(), 1);
    assert_eq!(obs2["human_said"][0]["text"], "tap Settings next");
    assert_eq!(client.steering_peek().unwrap()["count"], 0);

    // Push another steering message and verify act() drains it into `human_said` even with observe_after!
    client.steering_push("scroll slowly", "mcp").unwrap();
    let act_res = client
        .act(&AndroidAction {
            action: "tap".into(),
            element_ref: Some("@e1".into()),
            observation_id: Some(obs2["observation_id"].as_str().unwrap().to_string()),
            observe_after: true,
            observe_delay: Some(0.0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(act_res["human_said"][0]["text"], "scroll slowly");
    assert!(act_res["observation"].get("human_said").is_none());
    assert_eq!(client.steering_peek().unwrap()["count"], 0);
}

#[tokio::test]
async fn wave2_connect_op_and_pair_wifi_enforce_taint_lock_and_epoch() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

    // 1. SESSION_TAINTED blocks mutating connect_op and pair_wifi while list remains allowed.
    client.finish_mutation(
        "tap",
        Some("x".into()),
        None,
        None,
        std::time::Instant::now(),
        &Err(CoreError::unknown("TIMEOUT", "uncertain")),
    );
    assert!(client.taint().state().tainted);
    assert!(client.connect_op("list", None).await.is_ok());

    for op in [
        "enable-tcpip",
        "switch-usb",
        "connect",
        "disconnect",
        "remove",
    ] {
        let err = client
            .connect_op(op, Some("192.168.1.50:5555"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SESSION_TAINTED", "connect_op({op})");
    }
    let pair_err = client
        .pair_wifi("127.0.0.1:37000", "123456")
        .await
        .unwrap_err();
    assert_eq!(pair_err.code(), "SESSION_TAINTED");

    // Clear taint via observe
    let _ = client.observe(&ObserveOptions::default()).await.unwrap();

    // 2. Control lock admission + epoch fencing work on connect_op_with_options & pair_wifi_with_options
    let lock = client
        .control_lock_op("acquire", Some("owner_a"), None, None, Some(60), false)
        .await
        .unwrap();
    let ep = lock.control_epoch.unwrap();

    let locked_err = client
        .connect_op_with_options("enable-tcpip", None, Some("other_b"), None)
        .await
        .unwrap_err();
    assert_eq!(locked_err.code(), "CONTROL_LOCKED");

    let epoch_err = client
        .pair_wifi_with_options("127.0.0.1:37000", "123456", Some("owner_a"), Some(ep + 99))
        .await
        .unwrap_err();
    assert_eq!(epoch_err.code(), "EPOCH_MISMATCH");

    let ok_conn = client
        .connect_op_with_options("enable-tcpip", None, Some("owner_a"), Some(ep))
        .await
        .unwrap();
    assert_eq!(ok_conn["ok"], true);
}

#[tokio::test]
async fn wave2_ipv6_url_parser_and_streaming_https_sha256_to_file() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{RootCertStore, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // 1. IPv6 + IPv4 + hostname URL parser cases
    assert_eq!(
        super::observe::parse_https_url_parts("https://[::1]:8443/models/ner_pii.onnx").unwrap(),
        ("::1".to_string(), 8443, "/models/ner_pii.onnx".to_string())
    );
    assert_eq!(
        super::observe::parse_https_url_parts("https://[::1]/a/b").unwrap(),
        ("::1".to_string(), 443, "/a/b".to_string())
    );
    assert_eq!(
        super::observe::parse_https_url_parts("https://[2001:db8::1]:9443").unwrap(),
        ("2001:db8::1".to_string(), 9443, "/".to_string())
    );
    assert_eq!(
        super::observe::parse_https_url_parts("https://[::1/bad")
            .unwrap_err()
            .code(),
        "VISION_DOWNLOAD_ERROR"
    );
    assert_eq!(
        super::observe::parse_https_url_parts("https://::1:8443/bad")
            .unwrap_err()
            .code(),
        "VISION_DOWNLOAD_ERROR"
    );
    assert_eq!(
        super::observe::parse_https_url_parts("https://127.0.0.1:0/bad")
            .unwrap_err()
            .code(),
        "VISION_DOWNLOAD_ERROR"
    );

    // 2. Streaming chunked HTTPS download directly to 0600 temp file + atomic rename
    let payload: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
    let mut ph = Sha256::new();
    ph.update(&payload);
    let good_sha = format!("{:x}", ph.finalize());

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TEST_HTTPS_CA_DER.to_vec()))
        .unwrap();
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_HTTPS_LEAF_DER.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_HTTPS_LEAF_KEY_DER.to_vec())),
            )
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(srv_cfg);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let payload_srv = payload.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let p = payload_srv.clone();
            tokio::spawn(async move {
                let mut stream = acc.accept(tcp).await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await.unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                for part in p.chunks(16_384) {
                    let hdr = format!("{:x}\r\n", part.len());
                    stream.write_all(hdr.as_bytes()).await.unwrap();
                    stream.write_all(part).await.unwrap();
                    stream.write_all(b"\r\n").await.unwrap();
                }
                stream.write_all(b"0\r\n\r\n").await.unwrap();
                let _ = stream.shutdown().await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let dest_ok = tmp.path().join("streamed.onnx");
    let n = super::observe::download_https_to_file_with_roots(
        &format!("https://127.0.0.1:{}/streamed.onnx", tls_addr.port()),
        &dest_ok,
        &good_sha,
        roots.clone(),
        256 * 1024,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(n, payload.len());
    assert_eq!(std::fs::read(&dest_ok).unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest_ok).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let dest_bad = tmp.path().join("bad.onnx");
    let bad_err = super::observe::download_https_to_file_with_roots(
        &format!("https://127.0.0.1:{}/bad.onnx", tls_addr.port()),
        &dest_bad,
        &"0".repeat(64),
        roots,
        256 * 1024,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_err.code(), "VISION_SHA256_MISMATCH");
    assert!(!dest_bad.exists());
    srv_task.abort();
}

#[tokio::test]
async fn wave2_list_cameras_screenshot_fast_and_codec_observe_options() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    );

    // 1. list_cameras via AndroidClient and RPC
    let cams = client.list_cameras(None).await.unwrap();
    assert_eq!(cams["ok"], true);
    assert_eq!(cams["count"], 2);
    assert_eq!(cams["cameras"][0]["facing"], "back");
    assert_eq!(cams["cameras"][1]["facing"], "front");

    let rpc_cams = client.dispatch("list_cameras", json!({})).await.unwrap();
    assert_eq!(rpc_cams["count"], 2);

    // 2. screenshot_fast produces downscaled JPEG within budget and respects FLAG_SECURE
    let fast_out = tmp.path().join("fast.jpg");
    let fast = client
        .screenshot_fast(360, 10_000, Some(fast_out.to_str().unwrap()), None)
        .await
        .unwrap();
    assert_eq!(fast["ok"], true);
    assert_eq!(fast["format"], "jpeg");
    assert_eq!(fast["mime_type"], "image/jpeg");
    assert_eq!(fast["within_budget"], true);
    assert!(
        fast["width"]
            .as_u64()
            .unwrap()
            .max(fast["height"].as_u64().unwrap())
            <= 360
    );
    assert!(fast["size_bytes"].as_u64().unwrap() > 0);
    assert!(fast_out.is_file());

    let rpc_fast = client
        .dispatch(
            "screenshot_fast",
            json!({ "max_dim": 240, "budget_ms": 10000 }),
        )
        .await
        .unwrap();
    assert_eq!(rpc_fast["within_budget"], true);

    mock.state.lock().unwrap().flag_secure = true;
    let sec_err = client
        .screenshot_fast(360, 5000, None, None)
        .await
        .unwrap_err();
    assert_eq!(sec_err.code(), "FLAG_SECURE_BLOCKED");
    mock.state.lock().unwrap().flag_secure = false;

    // 3. ObserveOptions validates video_codec, decoder_preference, and camera_facing cleanly
    let (obs_h265, _) = client
        .observe(&ObserveOptions {
            video_codec: Some("h265".into()),
            decoder_preference: Some("vaapi".into()),
            camera_facing: Some("back".into()),
            camera_id: Some("0".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs_h265["ok"], true);

    let bad_codec = client
        .observe(&ObserveOptions {
            video_codec: Some("vp9".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(bad_codec.code(), "INVALID_PARAMS");
}

#[tokio::test]
async fn wave2_persistent_taint_survives_client_restart_until_observe() {
    let tmp = tempfile::tempdir().unwrap();
    let client1 = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    client1.finish_mutation(
        "tap",
        Some("x".into()),
        None,
        None,
        std::time::Instant::now(),
        &Err(CoreError::unknown("TIMEOUT", "uncertain")),
    );
    assert!(client1.taint().state().tainted);
    assert!(tmp.path().join("taint.json").is_file());

    // A brand-new client instance pointing at the same runtime_dir inherits the disk taint!
    let client2 = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    assert!(client2.taint().state().tainted);
    let err = client2
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(10.0),
            y: Some(20.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SESSION_TAINTED");

    // Fresh observe clears the persisted taint.
    client2.observe(&ObserveOptions::default()).await.unwrap();
    assert!(!client2.taint().state().tainted);
}

#[cfg(unix)]
#[tokio::test]
async fn a_taint_that_cannot_be_saved_blocks_across_restarts_until_it_is_saved() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let start = || AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let tap = || AndroidAction {
        action: "tap".into(),
        x: Some(10.0),
        y: Some(20.0),
        ..Default::default()
    };
    let writable = |yes: bool| {
        let mode = std::fs::Permissions::from_mode(if yes { 0o700 } else { 0o500 });
        std::fs::set_permissions(tmp.path(), mode).unwrap();
    };

    // The disk takes the write-ahead record and then fails before the outcome is known.
    let client = start();
    let dispatch = client.preflight_mutation(None, None).await.unwrap();
    writable(false);
    client.finish_mutation(
        "tap",
        None,
        None,
        None,
        std::time::Instant::now(),
        &Err(CoreError::unknown("TIMEOUT", "uncertain")),
    );
    client.taint().end_dispatch(dispatch);
    assert!(!tmp.path().join("taint.json").exists());

    // Neither a check nor an observation lifts a taint that is nowhere on disk.
    assert_eq!(
        client.act(&tap()).await.unwrap_err().code(),
        "SESSION_TAINTED"
    );
    assert!(client.taint().clear_on_observe("obs_1").tainted);
    drop(client);

    // Restarted while the disk still fails, and again after it has recovered.
    for recovered in [false, true] {
        writable(recovered);
        let client = start();
        assert!(client.taint().state().tainted, "recovered={recovered}");
        assert_eq!(
            client.act(&tap()).await.unwrap_err().code(),
            "SESSION_TAINTED"
        );
        assert_eq!(client.taint().clear_on_observe("obs_2").tainted, !recovered);
    }
    assert_eq!(start().act(&tap()).await.unwrap()["ok"], true);
    // A finished action leaves no record behind.
    start().taint().assert_clean().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_quarantine_that_cannot_be_saved_blocks_across_restarts_until_it_is_saved() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let start = || rw_client(tmp.path());
    async fn key(client: &AndroidClient) -> CoreResult<Value> {
        // Past the minimum interval between actions.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let action = AndroidAction {
            action: "uhid_key".into(),
            key: Some("a".into()),
            ..Default::default()
        };
        client.act(&action).await
    }
    let writable = |yes: bool| {
        let mode = std::fs::Permissions::from_mode(if yes { 0o700 } else { 0o500 });
        std::fs::set_permissions(tmp.path(), mode).unwrap();
    };
    let recorded = || std::fs::read_dir(tmp.path().join("quarantine")).is_ok();

    let (mock, client) = start();
    // A HID input with a known outcome owes nothing.
    assert_eq!(key(&client).await.unwrap()["ok"], true);
    assert_eq!(key(&client).await.unwrap()["ok"], true);

    mock.state.lock().unwrap().mock_hid_lost = true;
    writable(false);
    key(&client).await.unwrap_err();
    assert_eq!(key(&client).await.unwrap_err().code(), "INPUT_QUARANTINED");
    drop(client);
    assert_eq!(
        key(&start().1).await.unwrap_err().code(),
        "INPUT_QUARANTINED"
    );
    assert!(!recorded());

    // Once the disk recovers, an observation lifts the taint and keeps the quarantine.
    writable(true);
    let (_, client) = start();
    client.observe(&ObserveOptions::default()).await.unwrap();
    assert!(recorded());
    assert_eq!(key(&client).await.unwrap_err().code(), "INPUT_QUARANTINED");
    crate::quarantine::HIDInputQuarantine::new(tmp.path().to_path_buf())
        .with_skip_lineage_check_for_test(true)
        .clear_operator_only(crate::backend::MOCK_DEVICE_SERIAL)
        .unwrap();
    client.observe(&ObserveOptions::default()).await.unwrap();
    assert_eq!(key(&client).await.unwrap()["ok"], true);
}

#[tokio::test]
async fn an_action_abandoned_mid_dispatch_taints_the_next_start_only() {
    let tmp = tempfile::tempdir().unwrap();
    let start = || AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let client = start();
    let in_flight = client.preflight_mutation(None, None).await.unwrap();
    // While its sender is alive it blocks nobody.
    start().taint().assert_clean().unwrap();

    drop(in_flight);
    assert_eq!(
        start().taint().assert_clean().unwrap_err().code(),
        "SESSION_TAINTED"
    );
}

#[tokio::test]
async fn wave2_control_lock_op_and_keep_awake_heartbeat_enforce_estop_and_lease() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()))
        .with_skip_lineage_check_for_test(true);

    // Acquire lease for sess_a; anonymous caller (None, None) MUST be rejected by preflight!
    let acq = client
        .control_lock_op(
            "acquire",
            Some("sess_a"),
            Some("owner_a"),
            None,
            Some(60),
            false,
        )
        .await
        .unwrap();
    assert!(acq.ok);

    let anon_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(10.0),
            y: Some(20.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(anon_err.code(), "CONTROL_LOCKED");

    let client2 = AndroidClient::mock(true, false, false, None, Some(tmp.path()))
        .with_skip_lineage_check_for_test(true);
    let hb_err = client2.keep_awake_heartbeat(None).await.unwrap_err();
    assert_eq!(hb_err.code(), "CONTROL_LOCKED");

    // Trigger E-STOP: control_lock_op mutating ops and keep_awake_heartbeat must fail closed.
    client
        .estop_trigger(Some("panic".into()), "test", None)
        .await
        .unwrap();
    let lock_err = client
        .control_lock_op("renew", Some("sess_a"), None, None, Some(60), false)
        .await
        .unwrap_err();
    assert_eq!(lock_err.code(), "ESTOP_ACTIVE");

    let hb_estop = client.keep_awake_heartbeat(None).await.unwrap_err();
    assert_eq!(hb_estop.code(), "ESTOP_ACTIVE");

    // Read-only client refuses keep_awake_heartbeat with CONTROL_DISABLED.
    let tmp_ro = tempfile::tempdir().unwrap();
    let ro = AndroidClient::mock(false, false, false, None, Some(tmp_ro.path()));
    let ro_err = ro.keep_awake_heartbeat(None).await.unwrap_err();
    assert_eq!(ro_err.code(), "CONTROL_DISABLED");
}

#[tokio::test]
async fn wave2_blocked_app_tap_guard_blocks_toss_launcher_tap_and_hidden_keypad() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::default());
    {
        let mut st = mock.state.lock().unwrap();
        st.foreground_package = "com.sec.android.app.launcher".into();
        st.custom_ax_xml = Some(
            r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.sec.android.app.launcher" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    <node index="0" text="viva.republica.toss" resource-id="" class="android.widget.TextView" package="com.sec.android.app.launcher" content-desc="viva.republica.toss" clickable="true" enabled="true" bounds="[100,300][250,450]" />
  </node>
</hierarchy>"#
                .into(),
        );
    }
    // Default policy has no hardcoded launcher app blocks (autonomy by default).
    let default_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().join("default_rt"),
    );
    let (obs_def, _) = default_client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    let ok_def = default_client
        .act(&AndroidAction {
            action: "tap".into(),
            label: Some("viva.republica.toss".into()),
            x: Some(175.0),
            y: Some(375.0),
            observation_id: obs_def["observation_id"].as_str().map(ToString::to_string),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ok_def["ok"], true);

    // Explicit opt-in blocked_prefixes still enforces BLOCKED_APP_LAUNCHER_TAP.
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
    let (obs, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let err = client
        .act(&AndroidAction {
            action: "tap".into(),
            label: Some("viva.republica.toss".into()),
            x: Some(175.0),
            y: Some(375.0),
            observation_id: obs["observation_id"].as_str().map(ToString::to_string),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "BLOCKED_APP_LAUNCHER_TAP");

    // Now simulate a hidden/scrambled secure keypad (6+ protected digit keys).
    {
        let mut st = mock.state.lock().unwrap();
        st.foreground_package = "com.example.app".into();
        let mut nodes_xml = String::new();
        for i in 0..10 {
            let x1 = 100 + (i % 5) * 120;
            let x2 = x1 + 100;
            let y1 = 1400 + (i / 5) * 120;
            let y2 = y1 + 100;
            nodes_xml.push_str(&format!(
                r#"<node index="{i}" text="{i}" resource-id="com.example.app:id/pinpad_{i}" class="android.widget.Button" package="com.example.app" content-desc="" clickable="true" enabled="true" bounds="[{x1},{y1}][{x2},{y2}]" />"#
            ));
        }
        st.custom_ax_xml = Some(format!(
            r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.example.app" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    {nodes_xml}
  </node>
</hierarchy>"#
        ));
    }
    let (obs2, _) = client.observe(&ObserveOptions::default()).await.unwrap();
    let kp_err = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(150.0),
            y: Some(1450.0),
            observation_id: obs2["observation_id"].as_str().map(ToString::to_string),
            confirm_risky: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(kp_err.code(), "HIDDEN_KEYPAD_BLOCKED");
}

#[tokio::test]
async fn wave2_rpc_steering_push_and_approvals_decide_are_operator_only() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

    for (method, params) in [
        ("steering_push", json!({ "text": "tap Pay" })),
        ("steer", json!({ "text": "tap Pay" })),
        ("steering", json!({ "action": "push", "text": "tap Pay" })),
        (
            "approvals_decide",
            json!({ "card_id": "c1", "decision": "allow_once" }),
        ),
    ] {
        let err = client.dispatch(method, params).await.unwrap_err();
        assert_eq!(err.code(), "OPERATOR_ONLY", "method={method}");
    }

    let peek = client.dispatch("steering_peek", json!({})).await.unwrap();
    assert_eq!(peek["ok"], true);
    let list = client.dispatch("approvals_list", json!({})).await.unwrap();
    assert_eq!(list["ok"], true);
    assert_eq!(list["count"], 0);
}

#[tokio::test]
async fn wave2_restrict_output_to_runtime_in_batch_and_script() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = std::env::temp_dir().join("outside_runtime_probe.png");
    let client = Arc::new(AndroidClient::mock(
        true,
        false,
        false,
        None,
        Some(tmp.path()),
    ));

    // Batch RPC with restrict_output_to_runtime=true must reject outside output_path in observe step
    let batch_res = client
        .dispatch(
            "batch",
            json!({
                "restrict_output_to_runtime": true,
                "stop_on_error": true,
                "steps": [
                    { "action": "observe", "output_path": outside.display().to_string() }
                ]
            }),
        )
        .await
        .unwrap();
    assert_eq!(batch_res["ok"], false);
    assert_eq!(batch_res["results"][0]["error"], "UNSAFE_OUTPUT_PATH");

    // QuickJS script with restrict_output_to_runtime=true must reject outside output_path
    #[cfg(feature = "scripting")]
    {
        let opts = crate::scripting::ScriptRunOptions {
            restrict_output_to_runtime: true,
            ..Default::default()
        };
        let script_code = format!(
            "android.observe({{ output_path: {:?} }});",
            outside.display().to_string()
        );
        let err = crate::scripting::run_script(client, script_code, opts)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("UNSAFE_OUTPUT_PATH"),
            "unexpected script err: {err}"
        );
    }
}

#[tokio::test]
async fn wave2_approval_broker_token_flow_and_replay_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

    let mut action = AndroidAction {
        action: "tap".into(),
        x: Some(120.0),
        y: Some(240.0),
        session_key: Some("sess_tok".into()),
        ..Default::default()
    };
    let args_val = serde_json::to_value(&action).unwrap();
    let dev_id = client.effective_quarantine_serial(None);
    let card = client.approval_broker().request_approval(
        "sess_tok",
        &dev_id,
        "",
        "tap",
        &args_val,
        "Confirm tap",
        None,
        false,
    );
    let pending = client.dispatch("approvals_list", json!({})).await.unwrap();
    assert_eq!(pending["count"], 1);

    let decided = client
        .approval_broker()
        .decide(
            &card.card_id,
            crate::ApprovalDecisionKind::AllowOnce,
            "operator_cli",
            None,
        )
        .unwrap();
    let token = decided.approval_token.unwrap();
    action.approval_token = Some(token.clone());

    let res = client.act(&action).await.unwrap();
    assert_eq!(res["ok"], true);

    // Replaying the single-use approval_token must fail closed.
    let replay_err = client.act(&action).await.unwrap_err();
    assert_ne!(replay_err.code(), "OK");
}

#[test]
fn wave2_scrub_secret_from_error_redacts_4char_chunks() {
    let err = CoreError::coded("TYPE_FAIL", "ADB failed near chunk 's3cr' at index 0");
    let scrubbed = super::helpers::scrub_secret_from_error(err, "my-s3cr3t-pass");
    assert!(!format!("{scrubbed:?}").contains("s3cr"));
    assert_eq!(scrubbed.code(), "TYPE_FAIL");
}

#[tokio::test]
async fn wave2_virtual_display_type_text_preserves_display_id_and_audio_source_rpc() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    let typed = client
        .act(&AndroidAction {
            action: "type_text".into(),
            text: Some("hello vd".into()),
            display_id: Some(7),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(typed["display_id"], 7);

    let audio = client
        .dispatch(
            "audio_listen",
            json!({ "duration_ms": 150, "source": "playback" }),
        )
        .await
        .unwrap();
    assert_eq!(audio["ok"], true);
}

#[tokio::test]
async fn v081_end_to_end_wiring_approval_mode_visual_ground_reactive_dag_otg_live_bench_and_cdp() {
    use crate::policy::ApprovalPolicyMode;
    use crate::vlm::VlmConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Wi-Fi" resource-id="com.android.settings:id/wifi" class="android.widget.TextView" package="com.android.settings" clickable="true" enabled="true" bounds="[40,120][400,220]" />
  <node index="1" text="Confirm purchase" resource-id="com.android.settings:id/buy" class="android.widget.Button" package="com.android.settings" clickable="true" enabled="true" bounds="[40,300][500,420]" />
</hierarchy>"#
            .into(),
    );

    // 1. ApprovalPolicyMode::DenyAll and BrokerRequired enforced inside client.act()
    let deny_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().join("deny"),
    )
    .with_approval_mode(ApprovalPolicyMode::DenyAll);
    let risky_act = AndroidAction {
        action: "tap".into(),
        label: Some("Confirm purchase".into()),
        confirm_risky: true,
        ..Default::default()
    };
    let deny_err = deny_client.act(&risky_act).await.unwrap_err();
    assert_eq!(deny_err.code(), "APPROVAL_DENIED_BY_POLICY");

    let broker_client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().join("broker"),
    )
    .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
    // Bare confirm_risky=true MUST fail closed under BrokerRequired
    let bare_err = broker_client.act(&risky_act).await.unwrap_err();
    assert_eq!(bare_err.code(), "APPROVAL_RECEIPT_REQUIRED");

    // The card the ask above opened already carries the screen it judged.
    let card_id = bare_err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .expect("card_id")
        .to_string();
    broker_client
        .approval_broker()
        .decide(
            &card_id,
            crate::ApprovalDecisionKind::AllowOnce,
            "operator_cli",
            None,
        )
        .unwrap();
    let receipt = broker_client
        .approval_broker()
        .issue_receipt_for_card(&card_id, "com.android.settings", 0)
        .unwrap();
    let mut act_with_receipt = risky_act.clone();
    act_with_receipt.approval_receipt = Some(receipt);
    let ok_receipt = broker_client.act(&act_with_receipt).await.unwrap();
    assert_eq!(ok_receipt["ok"], true);
    // Replaying the exact same single-use receipt MUST fail closed!
    let replay_err = broker_client.act(&act_with_receipt).await.unwrap_err();
    assert_ne!(replay_err.code(), "OK");

    // 2. visual_ground (aiAct): read-only planning & control-gated execution over mock VLM HTTP server
    // The same Wi-Fi row without "Confirm purchase", beside which any tap would need approval.
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy><node text="Wi-Fi" resource-id="com.android.settings:id/wifi" class="android.widget.TextView" package="com.android.settings" clickable="true" bounds="[40,120][400,220]" /></hierarchy>"#
            .into(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vlm_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let _ = s.read(&mut buf).await;
                let body = json!({
                    "choices": [{
                        "message": {
                            "content": "{\"action\":\"tap\",\"x\":220,\"y\":170,\"confidence\":0.94,\"rationale\":\"Wi-Fi row\"}"
                        }
                    }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    let cfg = VlmConfig {
        allow_vlm: true,
        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        model: "test-vlm".into(),
        api_key: Some(crate::secrets::ZeroizingSecret::new("sk-test")),
        ..VlmConfig::default()
    };
    let ro = AndroidClient::with_backend(
        mock.clone(),
        None,
        false,
        false,
        false,
        None,
        tmp.path().join("ro"),
    );
    let rw = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().join("rw"),
    );
    // Read-only planning succeeds; execute=true refused on read-only client
    let plan = ro
        .visual_ground_with_config("Tap Wi-Fi", &cfg, false, None, None)
        .await
        .unwrap();
    assert_eq!(plan["ok"], true);
    assert_eq!(plan["executed"], false);
    assert_eq!(plan["action"]["kind"], "tap");
    assert_eq!(plan["action"]["x"], 220);
    assert_eq!(plan["action"]["y"], 170);

    let ro_exec_err = ro
        .visual_ground_with_config("Tap Wi-Fi", &cfg, true, None, None)
        .await
        .unwrap_err();
    assert_eq!(ro_exec_err.code(), "CONTROL_DISABLED");

    let executed = rw
        .visual_ground_with_config("Tap Wi-Fi", &cfg, true, None, None)
        .await
        .unwrap();
    assert_eq!(executed["ok"], true);
    assert_eq!(executed["executed"], true);
    assert_eq!(executed["execution_result"]["ok"], true);
    vlm_srv.abort();

    // 3. Reactive multi-frame Vision DAG (`execute: true`): gated on read-only, runs loop when allowed
    let mut reactive_dag = agent_android_vision::VisionDag::new();
    reactive_dag.insert(
        agent_android_vision::VisionNode::new(
            "entry",
            agent_android_vision::RecognitionSpec::OcrTextMatch {
                text: "Wi-Fi".into(),
                exact: false,
                case_sensitive: false,
                min_confidence: None,
            },
        )
        .with_action(agent_android_vision::DagAction::Tap { x: None, y: None })
        .with_next(vec!["done".into()]),
    );
    reactive_dag.insert(
        agent_android_vision::VisionNode::new(
            "done",
            agent_android_vision::RecognitionSpec::DirectHit,
        )
        .with_action(agent_android_vision::DagAction::Stop),
    );
    let dag_json = reactive_dag.to_json_pretty().unwrap();
    let ro_dag_err = ro
        .run_vision_dag_with_options(&dag_json, Some("entry"), 4, true, None, None)
        .await
        .unwrap_err();
    assert_eq!(ro_dag_err.code(), "CONTROL_DISABLED");

    tokio::time::sleep(Duration::from_millis(65)).await;
    let rw_dag = rw
        .run_vision_dag_with_options(&dag_json, Some("entry"), 4, true, None, None)
        .await
        .unwrap();
    assert_eq!(rw_dag["ok"], true);
    assert_eq!(rw_dag["mode"], "reactive_loop");
    assert_eq!(rw_dag["final_node"], "done");

    // 4. OTG start_accessory & abs_touch/tap via RPC & AoaHidSessionPool
    assert_eq!(
        ro.otg_op("start_accessory", None, 0, 0, 0, None)
            .await
            .unwrap_err()
            .code(),
        "CONTROL_DISABLED"
    );
    assert_eq!(
        ro.otg_op("abs_touch", Some("16384,16384"), 0, 0, 0, None)
            .await
            .unwrap_err()
            .code(),
        "CONTROL_DISABLED"
    );
    tokio::time::sleep(Duration::from_millis(65)).await;
    let acc_ok = rw
        .otg_op("start_accessory", None, 0, 0, 0, None)
        .await
        .unwrap();
    assert_eq!(acc_ok["ok"], true);
    tokio::time::sleep(Duration::from_millis(65)).await;
    let touch_ok = rw
        .dispatch(
            "otg",
            json!({ "action": "abs_touch", "x": 16384, "y": 8192 }),
        )
        .await
        .unwrap();
    assert_eq!(touch_ok["ok"], true);

    // 5. LiveCorpusRunner wired into run_bench("corpus_live", ...) + JUnit XML output
    let junit_path = tmp.path().join("corpus_live.xml");
    let live_bench = ro
        .run_bench(
            "corpus_live",
            Some(&junit_path),
            Some(crate::BenchCategory::CrossApp),
        )
        .await
        .unwrap();
    assert_eq!(live_bench["ok"], true);
    assert_eq!(live_bench["mode"], "mock_corpus_harness");
    assert_eq!(live_bench["live_emulator_harness"], false);
    assert_eq!(live_bench["mutating_setup_executed"], false);
    assert!(junit_path.is_file());
    let xml = std::fs::read_to_string(&junit_path).unwrap();
    assert!(xml.contains("agent-android.android_world.live"));

    // 6. parse_webview_cdp_dom_eval_json redacts password inputs and PII tokens
    let dom_eval = r#"[{"tag":"input","type":"password","label":"secret123","x":10,"y":20,"width":200,"height":40},{"tag":"div","role":"button","label":"Email bob@example.com","x":10,"y":80,"width":200,"height":40}]"#;
    let dom_nodes =
        crate::backend::parse_webview_cdp_dom_eval_json(dom_eval, "com.example.web", None);
    assert_eq!(dom_nodes.len(), 2);
    assert!(dom_nodes[0].password);
    assert_eq!(dom_nodes[0].label, "[REDACTED:CREDENTIAL]");
    assert!(!dom_nodes[0].label.contains("secret123"));
    assert!(!dom_nodes[1].label.contains("bob@example.com"));
}

#[tokio::test]
async fn v082_regression_vlm_no_stale_pii_dag_policy_codes_aoa_pool_reuse_act_thumb_and_mpa_channel()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    let client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_blocked_prefixes(vec!["viva.republica.toss".into()])
    .with_skip_lineage_check_for_test(true);

    // 1. Live MPA video channel attachment (P0-1)
    assert!(
        client
            .video_mpa_channel(None, agent_android_protocol::VideoCodec::H264)
            .await
            .is_none()
    );
    let hub = agent_android_protocol::mpa_pipe::MpaPipeHub::new();
    let ch = hub.channel(agent_android_protocol::mpa_pipe::MPA_CHANNEL_VIDEO);
    mock.attach_video_mpa_channel(ch.clone());
    assert!(
        client
            .video_mpa_channel(None, agent_android_protocol::VideoCodec::H264)
            .await
            .is_some()
    );

    // 2. visual_ground_with_config NEVER leaks stale unredacted last_obs PII to external VLM (P0-3)
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy rotation="0"><node text="Call 010-5555-7777" class="android.widget.Button" package="com.example.app" clickable="true" enabled="true" bounds="[10,10][300,100]" /></hierarchy>"#
            .to_string(),
    );
    let _ = client
        .observe(&ObserveOptions {
            privacy_redact: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    // Change live AX to a clean screen with a different PII token; VLM request must NOT see either raw phone number!
    mock.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy rotation="0"><node text="Support 010-9999-8888" class="android.widget.Button" package="com.example.app" clickable="true" enabled="true" bounds="[10,10][300,100]" /></hierarchy>"#
            .to_string(),
    );
    let captured_body = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_body);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let mut acc = Vec::new();
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                let s = String::from_utf8_lossy(&acc);
                if let Some(pos) = s.find("\r\n\r\n") {
                    let hdr = &s[..pos];
                    let cl = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if acc.len() >= pos + 4 + cl {
                        *captured_clone.lock().unwrap() =
                            String::from_utf8_lossy(&acc[pos + 4..pos + 4 + cl]).to_string();
                        break;
                    }
                }
            }
            let body = r#"{"choices":[{"message":{"content":"{\"action\":\"tap\",\"x\":150,\"y\":50,\"confidence\":0.95,\"thought\":\"support\"}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let cfg = crate::vlm::VlmConfig {
        base_url: format!("http://127.0.0.1:{port}/v1/chat/completions"),
        model: "mock-vlm".into(),
        api_key: None,
        allow_vlm: true,
        timeout_secs: 5,
    };
    let grounded = client
        .visual_ground_with_config("tap support", &cfg, false, None, None)
        .await
        .unwrap();
    let _ = srv.await;
    assert_eq!(grounded["ok"], true);
    let sent = captured_body.lock().unwrap().clone();
    assert!(
        !sent.contains("010-5555-7777"),
        "stale last_obs PII leaked: {sent}"
    );
    assert!(
        !sent.contains("010-9999-8888"),
        "live AX PII leaked: {sent}"
    );

    // 3. Reactive Vision DAG preserves exact policy error code & EXIT_POLICY=3 (P1-6)
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".to_string();
    let mut sens_dag = agent_android_vision::VisionDag::new();
    sens_dag.insert(
        agent_android_vision::VisionNode::new(
            "entry",
            agent_android_vision::RecognitionSpec::DirectHit,
        )
        .with_action(agent_android_vision::DagAction::Stop),
    );
    let dag_json = sens_dag.to_json_pretty().unwrap();
    let dag_err = client
        .run_vision_dag_with_options(&dag_json, Some("entry"), 4, true, None, None)
        .await
        .unwrap_err();
    assert_eq!(dag_err.code(), "BLOCKED_SENSITIVE_APP");
    assert_eq!(dag_err.exit_code(), crate::error::EXIT_POLICY);
    mock.state.lock().unwrap().foreground_package = "com.example.app".to_string();

    // 4. Persistent AoaHidSessionPool reused across consecutive otg abs_touch calls (P1-7)
    let t1 = client
        .otg_op("abs_touch", Some("1000,2000"), 0, 0, 0, None)
        .await
        .unwrap();
    assert_eq!(t1["pool_reused"], false);
    tokio::time::sleep(Duration::from_millis(65)).await;
    let t2 = client
        .otg_op("abs_touch", Some("3000,4000"), 0, 0, 0, None)
        .await
        .unwrap();
    assert_eq!(t2["pool_reused"], true);
    assert_eq!(t2["pool_stats"]["registrations"], 1);
    assert!(t2["pool_stats"]["events_sent"].as_u64().unwrap_or(0) >= 4);

    // 5. act(observe_after: true) populates journal thumbnail_b64 on clean screen (P2-8)
    tokio::time::sleep(Duration::from_millis(65)).await;
    let act_res = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(120.0),
            y: Some(240.0),
            observe_after: true,
            observe_delay: Some(0.0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(act_res["observation"]["thumbnail_b64"].as_str().is_some());
    let last_j = client.journal().recent(1).pop().unwrap();
    assert_eq!(last_j.action, "tap");
    assert!(last_j.thumbnail_b64.is_some());

    // 6. RPC bench honors `category` parameter (P2-8)
    let rpc_bench = client
        .dispatch(
            "bench",
            json!({ "suite": "corpus_live", "category": "cross_app" }),
        )
        .await
        .unwrap();
    assert_eq!(rpc_bench["ok"], true);
    assert_eq!(rpc_bench["mode"], "mock_corpus_harness");
    assert_eq!(rpc_bench["live_emulator_harness"], false);
    assert!(rpc_bench["report"]["total_tasks"].as_u64().unwrap_or(0) < 116);
}

#[tokio::test]
async fn v091_default_autonomy_allows_apps_without_hardcoded_blocklist() {
    use agent_android_protocol::InputFastEvent;
    use agent_android_vision::{RecognitionSpec, VisionDag, VisionNode};

    let tmp = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
    mock.state.lock().unwrap().mock_api_level = 35;

    let mut client = AndroidClient::with_backend(
        mock.clone(),
        None,
        true,
        false,
        false,
        None,
        tmp.path().to_path_buf(),
    )
    .with_skip_lineage_check_for_test(true);
    client.policy.min_action_interval_ms = 0.0;

    // Default blocked_prefixes is empty (no hardcoded financial/banking/wallet blocklist).
    assert!(client.policy().blocked_prefixes.is_empty());
    assert!(crate::DEFAULT_BLOCKED_PACKAGE_PREFIXES.is_empty());
    assert!(crate::DEFAULT_SENSITIVE_APP_NAMES.is_empty());

    // 1. observe + thumbnail works on Toss / KakaoBank by default (when not FLAG_SECURE).
    let (obs, _) = client
        .observe(&ObserveOptions {
            include_thumbnail: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(obs["ok"], true);
    assert!(obs.get("thumbnail_b64").is_some());

    // 2. act(tap), send_input_fast, otg, vdisplay, audio_listen, vision_dag all succeed under --allow-control.
    let tap = client
        .act(&AndroidAction {
            action: "tap".into(),
            x: Some(500.0),
            y: Some(500.0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tap["ok"], true);

    let events = vec![
        InputFastEvent::touch(0, 1, 0, 300.0, 500.0, 1.0, 0),
        InputFastEvent::touch(0, 1, 1, 300.0, 500.0, 0.0, 0),
    ];
    let fast = client
        .send_input_fast(&events, None, None, None, false)
        .await
        .unwrap();
    assert_eq!(fast["ok"], true);

    let otg = client.otg_op("mouse", None, 4, -2, 0, None).await.unwrap();
    assert_eq!(otg["ok"], true);

    let vdisp = client
        .vdisplay_with_options("capture", None, 720, 1280, 320, None, None, None)
        .await
        .unwrap();
    assert_eq!(vdisp["ok"], true);

    let audio = client.audio_listen(200, false, None, None).await.unwrap();
    assert_eq!(audio["ok"], true);

    let mut dag = VisionDag::new();
    dag.insert(VisionNode::new("entry", RecognitionSpec::DirectHit));
    let dag_res = client
        .run_vision_dag(&dag.to_json_pretty().unwrap(), Some("entry"), 4, None, None)
        .await
        .unwrap();
    assert_eq!(dag_res["ok"], true);

    // 3. Genuine OS/control-plane safety remains fail-closed: FLAG_SECURE still blocks vdisplay/audio/dag.
    mock.state.lock().unwrap().flag_secure = true;
    assert_eq!(
        client
            .vdisplay_with_options("capture", None, 720, 1280, 320, None, None, None)
            .await
            .unwrap_err()
            .code(),
        "FLAG_SECURE_BLOCKED"
    );
    assert_eq!(
        client
            .audio_listen(200, false, None, None)
            .await
            .unwrap_err()
            .code(),
        "FLAG_SECURE_BLOCKED"
    );
    assert_eq!(
        client
            .run_vision_dag(&dag.to_json_pretty().unwrap(), Some("entry"), 4, None, None)
            .await
            .unwrap_err()
            .code(),
        "FLAG_SECURE_BLOCKED"
    );
}

/// D7: a person cannot be told from a detached program, so every lifted quarantine shows.
#[tokio::test]
async fn a_cleared_quarantine_is_audited_and_announced() {
    let tmp = tempfile::tempdir().unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
    client.finish_mutation(
        "uhid_mouse",
        None,
        None,
        None,
        std::time::Instant::now(),
        &Err(CoreError::unknown("TIMEOUT", "HID write timed out")),
    );
    assert_eq!(
        client.quarantine_clear_local(None).unwrap()["cleared"],
        true
    );
    let notices = client.steering_peek().unwrap().to_string();
    assert!(notices.contains("quarantine_clear"), "{notices}");
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""action":"quarantine_clear""#), "{audit}");
}
