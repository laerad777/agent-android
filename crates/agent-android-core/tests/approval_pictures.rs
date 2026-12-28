//! Synthetic, pixel-only changes must prevent an approved press unless the operator was warned.

use std::{io::Cursor, sync::Arc};

use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalPolicyMode, ApprovalReceipt,
    MockAndroidBackend,
};
use agent_android_protocol::{AxBounds, ScreenGeometry};
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.bank";
const PAY: &str = r#"<node package="com.example.bank" class="android.widget.Button" text="송금" clickable="true" enabled="true" bounds="[180,440][340,490]"/>"#;
const NAMED_IMAGE: &str = r#"<node package="com.example.bank" class="android.widget.ImageButton" content-desc="송금" clickable="true" enabled="true" bounds="[180,440][340,490]"/>"#;

struct Bank {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    dir: TempDir,
}

impl Bank {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let backend = Arc::new(MockAndroidBackend::new());
        {
            let mut st = backend.state.lock().unwrap();
            st.foreground_package = APP.into();
            st.geometry = ScreenGeometry::new(360, 640, 160, 0);
        }
        let client = Self::client_for(&dir, &backend);
        let bank = Self {
            client,
            backend,
            dir,
        };
        bank.nodes(PAY);
        bank.frame(png(360, 640, &[]));
        bank
    }

    fn client_for(dir: &TempDir, backend: &Arc<MockAndroidBackend>) -> AndroidClient {
        AndroidClient::with_backend(
            backend.clone(),
            Some("picture-bank".into()),
            true,
            false,
            false,
            None,
            dir.path().to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired)
    }

    fn nodes(&self, body: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!("<hierarchy>{body}</hierarchy>"));
    }

    fn frame(&self, frame: Vec<u8>) {
        self.backend.state.lock().unwrap().mock_png_override = Some(frame);
    }

    fn frames(&self, frames: impl IntoIterator<Item = Vec<u8>>) {
        self.backend.state.lock().unwrap().next_approval_png = frames.into_iter().collect();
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

    async fn press(&self, receipt: Option<&ApprovalReceipt>) -> Result<Value, Value> {
        self.send(json!({"action":"tap", "selector":"송금"}), receipt)
            .await
    }

    async fn send(
        &self,
        mut action: Value,
        receipt: Option<&ApprovalReceipt>,
    ) -> Result<Value, Value> {
        action["session_key"] = json!("bank");
        if let Some(receipt) = receipt {
            action["approval_receipt"] = json!(receipt);
        }
        self.client
            .act(&serde_json::from_value::<AndroidAction>(action).unwrap())
            .await
            .map_err(|e| e.to_json_envelope())
    }

    fn approve(&self, refusal: &Value) -> (ApprovalReceipt, String) {
        assert_eq!(refusal["error"], "APPROVAL_RECEIPT_REQUIRED", "{refusal}");
        let id = refusal["details"]["card_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no card: {refusal}"));
        let broker = self.client.approval_broker();
        let summary = broker.get_card(id).unwrap().summary;
        broker
            .decide(id, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        (broker.issue_receipt_for_card(id, APP, 0).unwrap(), summary)
    }
}

fn png(w: u32, h: u32, marks: &[(u32, u32, u32, u32)]) -> Vec<u8> {
    let mut frame = RgbaImage::from_pixel(w, h, Rgba([248, 249, 252, 255]));
    for &(x, y, width, height) in marks {
        for yy in y..y + height {
            for xx in x..x + width {
                frame.put_pixel(xx, yy, Rgba([18, 44, 75, 255]));
            }
        }
    }
    encoded(frame)
}

fn encoded(frame: RgbaImage) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(frame)
        .write_to(&mut out, ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

#[tokio::test]
async fn twenty_drawn_amount_recipient_option_and_button_changes_need_a_new_card() {
    // The old normal_changes cases only changed the asserted category, not the actual pixels.
    let canvas = |extra, class, label| {
        format!(
            r#"<node package="{APP}" class="android.widget.FrameLayout" content-desc="Payment details" bounds="[0,0][360,640]"><node package="{APP}" class="{class}" {label} bounds="[20,60][350,330]"/>{extra}</node>"#
        )
    };
    for (kind, xml, (x, y)) in [
        ("amount", canvas(PAY, "android.view.View", ""), (35, 130)),
        (
            "recipient",
            canvas(PAY, "android.webkit.WebView", ""),
            (65, 190),
        ),
        (
            "option",
            canvas(PAY, "io.flutter.embedding.android.FlutterView", ""),
            (95, 270),
        ),
        ("image button", NAMED_IMAGE.to_string(), (210, 460)),
    ] {
        for i in 0..5 {
            let bank = Bank::new();
            bank.nodes(&xml);
            bank.frame(png(360, 640, &[(x + i * 2, y, 12, 8)]));
            let (old, _) = bank.approve(&bank.press(None).await.unwrap_err());
            bank.frame(png(360, 640, &[(x + i * 2, y, 18, 8)]));
            let err = bank.press(Some(&old)).await.unwrap_err();
            assert!(
                err["message"].as_str().unwrap().contains("picture changed"),
                "{kind}: {err}"
            );
            assert_eq!(bank.presses(), 0, "{kind}");
            let (fresh, _) = bank.approve(&err);
            assert_ne!(old.card_id, fresh.card_id);
            bank.press(Some(&fresh)).await.unwrap();
            assert_eq!(bank.presses(), 1, "{kind}");
        }
    }
}

async fn assert_fresh_picture_approval(bank: &Bank, original: &ApprovalReceipt, case: &str) {
    let err = bank.press(Some(original)).await.unwrap_err();
    assert!(
        err["message"].as_str().unwrap().contains("picture changed"),
        "{case}: {err}"
    );
    assert_eq!(bank.presses(), 0, "{case}");
    let (fresh, _) = bank.approve(&err);
    assert_ne!(original.card_id, fresh.card_id, "{case}");
    bank.press(Some(&fresh)).await.unwrap();
    assert_eq!(bank.presses(), 1, "{case}");
}

#[tokio::test]
async fn a_leaf_label_does_not_explain_drawn_pixels() {
    for (class, attr) in [
        ("android.view.View", r#"content-desc="Payment details""#),
        ("android.view.View", r#"text="Payment details""#),
        (
            "com.example.bank.AmountCanvas",
            r#"content-desc="Payment details""#,
        ),
        ("android.widget.TextView", r#"text="Payment details""#),
        ("android.view.View", ""),
        (
            "androidx.compose.ui.platform.ComposeView",
            r#"content-desc="Payment details""#,
        ),
        (
            "io.flutter.embedding.android.FlutterView",
            r#"content-desc="Payment details""#,
        ),
    ] {
        let bank = Bank::new();
        bank.nodes(&format!(r#"<node package="{APP}" class="android.widget.FrameLayout" bounds="[0,0][360,640]"><node package="{APP}" class="{class}" {attr} bounds="[0,30][360,430]"/>{PAY}</node>"#));
        bank.frame(png(360, 640, &[(60, 200, 12, 8)]));
        let (old, summary) = bank.approve(&bank.press(None).await.unwrap_err());
        assert!(!summary.contains("not checked"), "{summary}");
        bank.frame(png(360, 640, &[(60, 200, 60, 8)]));
        assert_fresh_picture_approval(&bank, &old, class).await;
    }
}

#[tokio::test]
async fn an_ime_window_covering_the_button_does_not_explain_the_app_picture() {
    for top in [0, 180] {
        let bank = Bank::new();
        {
            let mut state = bank.backend.state.lock().unwrap();
            state.ime_bounds = Some(AxBounds::new(0, top, 360, 640 - top));
            state.keyboard_shown = true;
        }
        bank.frame(png(360, 640, &[(60, 200, 12, 8)]));
        let (old, _) = bank.approve(&bank.press(None).await.unwrap_err());
        bank.frame(png(360, 640, &[(60, 200, 60, 8)]));
        assert_fresh_picture_approval(&bank, &old, "occluding IME window").await;
    }
}

#[tokio::test]
async fn still_text_and_a_small_countdown_need_only_one_approval() {
    for ticks in [false, true] {
        let bank = Bank::new();
        let xml = |text| {
            format!(
                r#"<node package="{APP}" class="android.widget.TextView" text="{text}" bounds="[20,110][145,145]"/>{PAY}"#
            )
        };
        bank.nodes(&xml(if ticks {
            "Ends in 14s"
        } else {
            "Payment details"
        }));
        bank.frame(png(360, 640, &[(28, 118, 70, 8)]));
        let (old, summary) = bank.approve(&bank.press(None).await.unwrap_err());
        assert!(!summary.contains("not checked"), "{summary}");
        if ticks {
            bank.nodes(&xml("Ends in 13s"));
            bank.frame(png(360, 640, &[(28, 118, 71, 8)]));
        }
        bank.press(Some(&old)).await.unwrap();
        assert_eq!(bank.presses(), 1);
    }
}

#[tokio::test]
async fn a_countdown_on_a_canvas_does_not_explain_the_drawing() {
    let bank = Bank::new();
    let xml = |text| {
        format!(
            r#"<node package="{APP}" class="android.view.View" text="{text}" bounds="[0,30][360,430]"/>{PAY}"#
        )
    };
    let frame = |width| png(360, 640, &[(45, 200, width, 8)]);
    bank.nodes(&xml("Ends in 14s"));
    bank.frame(frame(12));
    let (old, _) = bank.approve(&bank.press(None).await.unwrap_err());
    bank.nodes(&xml("Ends in 13s"));
    bank.frames([frame(32), frame(50)]);
    let err = bank.press(Some(&old)).await.unwrap_err();
    assert_eq!(bank.presses(), 0);
    let (fresh, summary) = bank.approve(&err);
    assert_ne!(old.card_id, fresh.card_id);
    assert!(summary.contains("moving picture"), "{summary}");
    bank.frame(frame(32));
    bank.press(Some(&fresh)).await.unwrap();
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn a_filled_field_may_blink_but_a_changed_character_needs_new_approval() {
    let bank = Bank::new();
    let xml = |text| {
        format!(
            r#"<node package="{APP}" class="android.widget.EditText" focused="true" enabled="true" text="{text}" bounds="[12,350][240,394]"/>{PAY}"#
        )
    };
    let frame = |caret| {
        let mut marks = vec![(20, 366, 86, 10)];
        if caret {
            marks.push((109, 361, 2, 19));
        }
        png(360, 640, &marks)
    };
    bank.nodes(&xml("Checking 42"));
    bank.frames([frame(false), frame(true)]);
    let (blink, summary) = bank.approve(&bank.press(None).await.unwrap_err());
    assert!(!summary.contains("not checked"), "{summary}");
    bank.frame(frame(false));
    bank.press(Some(&blink)).await.unwrap();
    assert_eq!(bank.presses(), 1);
    let (old, _) = bank.approve(&bank.press(None).await.unwrap_err());
    bank.nodes(&xml("Checking 43"));
    bank.frame(png(360, 640, &[(20, 366, 88, 10)]));
    let err = bank.press(Some(&old)).await.unwrap_err();
    assert_eq!(bank.presses(), 1);
    let (fresh, _) = bank.approve(&err);
    assert_ne!(old.card_id, fresh.card_id);
    bank.frame(png(360, 640, &[(20, 366, 88, 10), (110, 361, 2, 19)]));
    bank.press(Some(&fresh)).await.unwrap();
    assert_eq!(bank.presses(), 2);
}

#[tokio::test]
async fn button_highlights_and_field_rendering_are_bound_even_with_the_same_words() {
    let edit = |attrs| {
        format!(
            r#"<node package="{APP}" class="android.widget.EditText" focused="true" enabled="true" text="sample text" {attrs} bounds="[12,350][240,394]"/>{PAY}"#
        )
    };
    for (case, xml, before, after) in [
        (
            "pressed or focus highlight",
            PAY.to_string(),
            (181, 441, 150, 3),
            (181, 441, 150, 6),
        ),
        (
            "selection handle",
            edit(""),
            (109, 377, 7, 7),
            (120, 378, 8, 8),
        ),
        (
            "scrolled text",
            edit(""),
            (20, 361, 43, 19),
            (29, 361, 43, 19),
        ),
        (
            "revealed password character",
            edit(r#"password="true""#),
            (63, 367, 8, 8),
            (65, 361, 2, 19),
        ),
    ] {
        let bank = Bank::new();
        bank.nodes(&xml);
        bank.frame(png(360, 640, &[before]));
        let (old, _) = bank.approve(&bank.press(None).await.unwrap_err());
        bank.frame(png(360, 640, &[after]));
        assert_fresh_picture_approval(&bank, &old, case).await;
    }
}

#[tokio::test]
async fn a_still_picture_presses_once_and_spent_receipts_fail_after_restart() {
    let mut bank = Bank::new();
    let (r, summary) = bank.approve(&bank.press(None).await.unwrap_err());
    assert!(!summary.contains("not checked"));
    // Independently re-encode the same pixels.
    bank.frame(png(360, 640, &[]));
    bank.press(Some(&r)).await.unwrap();
    assert_eq!(
        bank.press(Some(&r)).await.unwrap_err()["error"],
        "APPROVAL_RECEIPT_REPLAYED"
    );
    bank.client = Bank::client_for(&bank.dir, &bank.backend);
    assert_eq!(
        bank.press(Some(&r)).await.unwrap_err()["error"],
        "APPROVAL_RECEIPT_REPLAYED"
    );
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn a_clock_battery_caret_keyboard_and_passive_track_can_change_pixels() {
    let bank = Bank::new();
    let xml = |time, battery| {
        format!(
            r#"
        <node package="com.android.systemui" class="android.widget.TextView" resource-id="com.android.systemui:id/clock" text="{time}" bounds="[4,2][55,21]"/>
        <node package="com.android.systemui" class="android.widget.TextView" resource-id="com.android.systemui:id/battery" text="{battery}" bounds="[292,2][350,24]"/>
        <node package="{APP}" class="android.widget.EditText" focused="true" enabled="true" bounds="[12,350][143,394]"/>
        <node package="{APP}" class="android.widget.SeekBar" enabled="true" bounds="[20,150][350,186]"/>
        <node package="{APP}" class="android.widget.ProgressBar" enabled="true" bounds="[20,200][350,230]"/>
        {PAY}"#
        )
    };
    bank.nodes(&xml("12:34", "81%"));
    bank.backend.state.lock().unwrap().ime_bounds = Some(AxBounds::new(0, 530, 360, 110));
    bank.frame(png(
        360,
        640,
        &[
            (7, 4, 15, 6),
            (324, 9, 14, 6),
            (25, 361, 2, 19),
            (50, 160, 10, 10),
            (60, 210, 10, 10),
            (100, 580, 40, 30),
        ],
    ));
    let (r, _) = bank.approve(&bank.press(None).await.unwrap_err());
    bank.nodes(&xml("12:35", "80%"));
    bank.frame(png(
        360,
        640,
        &[
            (7, 4, 16, 6),
            (324, 9, 13, 6),
            (110, 160, 10, 10),
            (120, 210, 10, 10),
            (130, 580, 40, 30),
        ],
    ));
    bank.press(Some(&r)).await.unwrap();
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn moving_banner_is_disclosed_and_excludes_only_its_approved_tiles() {
    let bank = Bank::new();
    let banner = |w| png(360, 640, &[(24, 65, w, 22)]);
    bank.frames([banner(45), banner(70)]);
    let (r, summary) = bank.approve(&bank.press(None).await.unwrap_err());
    assert!(
        summary.contains("moving picture at the top was not checked"),
        "{summary}"
    );
    bank.frame(banner(50));
    bank.press(Some(&r)).await.unwrap();
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn three_second_banner_gets_at_most_two_cards() {
    let bank = Bank::new();
    let banner = |w| png(360, 640, &[(35, 250, w, 22)]);
    bank.frames([banner(44), banner(44)]);
    let (first, summary) = bank.approve(&bank.press(None).await.unwrap_err());
    assert!(!summary.contains("moving"));
    // Same across the short span but different on the longer dwell sample.
    bank.frames([banner(65), banner(65), banner(65), banner(44)]);
    let (second, summary) = bank.approve(&bank.press(Some(&first)).await.unwrap_err());
    assert!(
        summary.contains("moving picture at the middle was not checked"),
        "{summary}"
    );
    assert_eq!(bank.presses(), 0);
    bank.frame(banner(65));
    bank.press(Some(&second)).await.unwrap();
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn motion_on_or_near_the_button_or_over_too_much_area_is_refused() {
    for rect in [(220, 460, 15, 25), (165, 438, 8, 8), (3, 40, 350, 190)] {
        let bank = Bank::new();
        bank.nodes(NAMED_IMAGE);
        bank.frames([png(360, 640, &[]), png(360, 640, &[rect])]);
        let err = bank.press(None).await.unwrap_err();
        assert_eq!(err["details"]["keeps_changing"], true, "{rect:?}: {err}");
        assert!(err["details"]["card_id"].is_null());
        assert_eq!(bank.presses(), 0);
    }
}

#[tokio::test]
async fn protected_black_and_bad_captures_are_disclosed_and_bound_to_text() {
    for unavailable in ["secure", "decode", "black", "geometry"] {
        let bank = Bank::new();
        match unavailable {
            "secure" => bank.backend.state.lock().unwrap().flag_secure = true,
            "decode" => bank.frame(Vec::new()),
            "black" => bank.frame(encoded(RgbaImage::from_pixel(
                360,
                640,
                Rgba([0, 0, 0, 255]),
            ))),
            _ => {
                bank.backend
                    .state
                    .lock()
                    .unwrap()
                    .mock_approval_geometry_missing = true
            }
        }
        let (r, summary) = bank.approve(&bank.press(None).await.unwrap_err());
        assert!(
            summary.contains("picture could not be checked"),
            "{summary}"
        );
        bank.nodes(&format!(r#"<node class="android.widget.TextView" package="{APP}" text="₩900,000" bounds="[30,200][160,240]"/>{PAY}"#));
        let err = bank.press(Some(&r)).await.unwrap_err();
        assert_eq!(bank.presses(), 0);
        let (second, summary) = bank.approve(&err);
        assert!(summary.contains("picture could not be checked"));
        bank.press(Some(&second)).await.unwrap();
        assert_eq!(bank.presses(), 1);
    }
}

fn dark_png(w: u32, h: u32, marks: &[(u32, u32, u32, u32)], gray: u8) -> Vec<u8> {
    let mut frame = RgbaImage::from_pixel(w, h, Rgba([0, 0, 0, 255]));
    for &(x, y, width, height) in marks {
        for y in y..y + height {
            for x in x..x + width {
                frame.put_pixel(x, y, Rgba([gray, gray, gray, 255]));
            }
        }
    }
    encoded(frame)
}

#[tokio::test]
async fn black_with_only_status_or_navigation_icons_is_not_a_picture_of_the_app() {
    for (scale, landscape) in [(1, false), (3, false), (1, true), (3, true)] {
        let (w, h) = if landscape { (640, 360) } else { (360, 640) };
        let bank = Bank::new();
        bank.backend.state.lock().unwrap().geometry = ScreenGeometry::new(
            w * scale,
            h * scale,
            160 * scale,
            if landscape { 90 } else { 0 },
        );
        let pay = format!(
            r#"<node package="{APP}" class="android.widget.Button" text="송금" clickable="true" enabled="true" bounds="[{},{}][{},{}]"/>"#,
            180 * scale,
            (h - 180) * scale,
            340 * scale,
            (h - 130) * scale
        );
        let side = if scale == 3 { 8 } else { w - 10 };
        let bars: &[&[_]] = &[
            &[(8, 6, 20, 9), (w - 40, 7, 9, 8), (w - 25, 7, 14, 8)],
            &[(w / 2 - 26, h - 13, 52, 4)],
            &[(side, h / 2 - 26, 4, 52)],
        ];
        for (i, marks) in bars.iter().enumerate() {
            if i == 2 && !landscape {
                continue;
            }
            let marks: Vec<_> = marks
                .iter()
                .map(|&(x, y, w, h)| (x * scale, y * scale, w * scale, h * scale))
                .collect();
            bank.frame(dark_png(w * scale, h * scale, &marks, 240));
            for xml in [
                String::new(),
                format!(
                    r#"<node package="{APP}" class="android.webkit.WebView" bounds="[0,0][{},{}]"/>"#,
                    w * scale,
                    h * scale
                ),
            ] {
                bank.nodes(&xml);
                let e = bank.send(json!({"action":"tap","x":260 * scale,"y":(h - 155) * scale,"label":"송금","confirm_risky":true}), None).await.unwrap_err();
                assert_eq!(
                    e["error"], "SCREEN_UNREADABLE",
                    "{scale}x landscape={landscape} strip={i}: {e}"
                );
                assert!(e["details"]["card_id"].is_null(), "{e}");
                assert_eq!(bank.presses(), 0);
            }
            bank.nodes(&pay);
            let e = bank.press(None).await.unwrap_err();
            let card_id = e["details"]["card_id"].as_str().unwrap();
            let card = bank.client.approval_broker().get_card(card_id).unwrap();
            assert!(
                card.summary.contains("picture could not be checked"),
                "{}",
                card.summary
            );
        }
        let (receipt, _) = bank.approve(&bank.press(None).await.unwrap_err());
        bank.press(Some(&receipt)).await.unwrap();
        assert_eq!(bank.presses(), 1);
    }
}

#[tokio::test]
async fn small_grey_text_at_the_top_of_a_dark_app_counts_and_unknown_chrome_stays_bound() {
    for (window, top) in [("", 24), (r#"window-bounds="[0,0][360,18]""#, 18)] {
        for change_app in [true, false] {
            if !change_app && !window.is_empty() {
                continue;
            }
            let bank = Bank::new();
            if !window.is_empty() {
                bank.nodes(&format!(r#"<node package="com.android.systemui" class="android.widget.TextView" resource-id="com.android.systemui:id/clock" text="12:34" bounds="[4,2][32,16]" {window}/>{PAY}"#));
            }
            let app_line = (55, top, 20, 6);
            // The second mark is in an *unidentified* status strip, so it is bound too.
            let frame = |text, edge| dark_png(360, 640, &[text, edge, (12, 6, 12, 8)], 16);
            bank.frame(frame(app_line, (290, 6, 8, 7)));
            let (old, summary) = bank.approve(&bank.press(None).await.unwrap_err());
            assert!(!summary.contains("not checked"), "{summary}");
            if change_app {
                bank.frame(frame((55, top, 21, 6), (290, 6, 8, 7)));
            } else {
                bank.frame(frame(app_line, (290, 6, 9, 7)));
            }
            assert_fresh_picture_approval(&bank, &old, "dark app").await;
        }
    }
}

#[tokio::test]
async fn measured_navigation_windows_set_the_app_edge() {
    for (w, h, bounds, window, mark) in [
        (
            360,
            640,
            "[130,622][230,636]",
            "[0,616][360,640]",
            (100, 610, 20, 6),
        ),
        (
            640,
            500,
            "[628,200][637,300]",
            "[616,0][640,500]",
            (608, 95, 8, 6),
        ),
    ] {
        let bank = Bank::new();
        bank.backend.state.lock().unwrap().geometry = ScreenGeometry::new(w, h, 160, 0);
        bank.nodes(&format!(r#"<node package="com.android.systemui" class="android.view.View" resource-id="com.android.systemui:id/navigation_handle" bounds="{bounds}" window-bounds="{window}"/>{PAY}"#));
        let nav = if w > h {
            (630, 240, 4, 15)
        } else {
            (150, 625, 15, 4)
        };
        bank.frame(dark_png(w, h, &[nav], 110));
        let (old, summary) = bank.approve(&bank.press(None).await.unwrap_err());
        assert!(
            summary.contains("picture could not be checked"),
            "{summary}"
        );
        bank.frame(dark_png(w, h, &[nav, mark], 16));
        let err = bank.press(Some(&old)).await.unwrap_err();
        assert_eq!(bank.presses(), 0);
        let (fresh, summary) = bank.approve(&err);
        assert_ne!(old.card_id, fresh.card_id);
        assert!(!summary.contains("not checked"), "{summary}");
        bank.press(Some(&fresh)).await.unwrap();
        assert_eq!(bank.presses(), 1);
    }
}

#[tokio::test]
async fn either_direction_of_picture_availability_change_needs_a_new_card() {
    for starts_secure in [true, false] {
        let bank = Bank::new();
        bank.backend.state.lock().unwrap().flag_secure = starts_secure;
        let (r, _) = bank.approve(&bank.press(None).await.unwrap_err());
        bank.backend.state.lock().unwrap().flag_secure = !starts_secure;
        let err = bank.press(Some(&r)).await.unwrap_err();
        assert_eq!(bank.presses(), 0);
        let (second, summary) = bank.approve(&err);
        assert_eq!(
            summary.contains("picture could not be checked"),
            !starts_secure
        );
        bank.press(Some(&second)).await.unwrap();
        assert_eq!(bank.presses(), 1);
    }
}

#[tokio::test]
async fn rotated_secondary_picture_is_checked_in_its_logical_coordinates() {
    let bank = Bank::new();
    bank.backend
        .state
        .lock()
        .unwrap()
        .vdisplay_geometries
        .insert(12, ScreenGeometry::new(640, 500, 160, 90));
    let act = json!({"action":"tap", "selector":"송금", "display_id":12});
    bank.frame(png(640, 500, &[(550, 150, 20, 20)]));
    let (r, summary) = bank.approve(&bank.send(act.clone(), None).await.unwrap_err());
    assert!(!summary.contains("could not be checked"));
    bank.frame(png(640, 500, &[(550, 150, 30, 20)]));
    let err = bank.send(act.clone(), Some(&r)).await.unwrap_err();
    assert_eq!(bank.presses(), 0);
    let (fresh, _) = bank.approve(&err);
    bank.send(act, Some(&fresh)).await.unwrap();
    assert_eq!(bank.presses(), 1);
    assert_eq!(
        bank.backend
            .state
            .lock()
            .unwrap()
            .action_log
            .last()
            .unwrap()["display_id"],
        12
    );
}

#[tokio::test]
async fn picture_change_on_pre_dispatch_reread_cannot_press() {
    let bank = Bank::new();
    let act = json!({"action":"tap", "selector":"송금", "banner_guard":true});
    bank.backend.state.lock().unwrap().shade_expanded = true;
    let (r, _) = bank.approve(&bank.send(act.clone(), None).await.unwrap_err());
    bank.frames([png(360, 640, &[]), png(360, 640, &[(31, 230, 22, 20)])]);
    let err = bank.send(act, Some(&r)).await.unwrap_err();
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .contains("read again before the press"),
        "{err}"
    );
    assert_eq!(bank.presses(), 0);
}

#[tokio::test]
async fn legacy_approval_with_no_picture_record_asks_again() {
    let mut bank = Bank::new();
    let (r, _) = bank.approve(&bank.press(None).await.unwrap_err());
    let path = bank.dir.path().join("approvals.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file.as_object_mut()
        .unwrap()
        .remove("approval_pictures")
        .unwrap();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    bank.client = Bank::client_for(&bank.dir, &bank.backend);
    let err = bank.press(Some(&r)).await.unwrap_err();
    assert_eq!(bank.presses(), 0);
    let (fresh, _) = bank.approve(&err);
    assert_ne!(r.card_id, fresh.card_id);
    bank.press(Some(&fresh)).await.unwrap();
    assert_eq!(bank.presses(), 1);
}

#[tokio::test]
async fn picture_metadata_stays_out_of_user_outputs_and_safe_taps_take_no_picture() {
    let bank = Bank::new();
    bank.nodes(&PAY.replace("송금", "Continue"));
    bank.send(json!({"action":"tap","selector":"Continue"}), None)
        .await
        .unwrap();
    assert_eq!(bank.backend.state.lock().unwrap().approval_capture_count, 0);
    bank.nodes(PAY);
    bank.frames([
        png(360, 640, &[(22, 80, 20, 10)]),
        png(360, 640, &[(22, 80, 28, 10)]),
    ]);
    let err = bank.press(None).await.unwrap_err();
    let (r, _) = bank.approve(&err);
    let file: Value =
        serde_json::from_slice(&std::fs::read(bank.dir.path().join("approvals.json")).unwrap())
            .unwrap();
    let picture = &file["approval_pictures"][&r.screen_digest]["Checked"];
    let digest = picture["digest"].as_str().unwrap();
    for output in [
        err.to_string(),
        file["cards"].to_string(),
        file["shown_screens"].to_string(),
    ] {
        assert!(
            !output.contains(digest)
                && !output.contains("mock_approval_png")
                && !output.contains("iVBORw0KGgo")
                && !output.contains("\"moving\""),
            "{output}"
        );
    }
}
