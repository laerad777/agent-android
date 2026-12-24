//! Findings of the fix4 and fix5 reviews, and what only the merge of fix4 (secret masking) and fix6
//! (press gate) can get wrong. All screens are synthetic and run on the mock backend.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, CoreError, FillSecretRequest,
    FlowRunOptions, InMemorySecretProvider, MockAndroidBackend, ObserveOptions, RpcDispatcher,
    ScriptRunOptions, execute_flow, parse_flow_str, run_script,
};
use agent_android_protocol::{AxBounds, InputFastEvent, parse_uiautomator_dump};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    runtime: TempDir,
}

fn node(class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{APP}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn text(label: &str, y: i32) -> String {
    node(
        "TextView",
        &format!(r#"text="{label}""#),
        [40, y, 640, y + 100],
    )
}

fn button(label: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    node(
        "Button",
        &format!(r#"text="{label}" clickable="true""#),
        [x1, y1, x2, y2],
    )
}

/// The login field a secret was typed into, still on the screen.
fn secret_field() -> String {
    node(
        "EditText",
        r#"content-desc="Entry box" password="true" focused="true" clickable="true""#,
        [40, 200, 1040, 300],
    )
}

/// A client as one process makes it.
fn client_on(backend: &Arc<MockAndroidBackend>, runtime: &TempDir) -> AndroidClient {
    AndroidClient::with_backend(
        backend.clone(),
        Some("REVIEW-FIX4".into()),
        true,
        false,
        false,
        None,
        runtime.path().to_path_buf(),
    )
}

impl Device {
    fn new() -> Self {
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let runtime = TempDir::new().unwrap();
        let client = client_on(&backend, &runtime);
        Self {
            client,
            backend,
            runtime,
        }
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }

    /// The screen a banner reads first: the one queued ahead of the screen it closes onto.
    fn first_queued_screen(&self) -> Option<Vec<String>> {
        let xml = self.backend.state.lock().unwrap().next_ax_xml.front().cloned()?;
        let nodes = parse_uiautomator_dump(&xml, false, true).ok()?.nodes;
        Some(agent_android_core::screen_of(&nodes, None))
    }

    /// Fill `value` into the field of a login screen.
    async fn fill(&mut self, value: &str) {
        let secrets = InMemorySecretProvider::new();
        secrets.insert("shop", value).unwrap();
        secrets.bind("shop", &[APP]).unwrap();
        let placeholder = AndroidClient::mock(false, false, false, None, None);
        let client = std::mem::replace(&mut self.client, placeholder);
        self.client = client.with_secret_provider(Arc::new(secrets));
        self.client
            .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(600), false)
            .await
            .unwrap();
        self.show(&(secret_field() + &text("Welcome", 2000)));
        let observed = self.observe().await;
        let request: FillSecretRequest = serde_json::from_value(json!({
            "alias": "shop",
            "allow_any_non_sensitive": true,
            "selector": "Entry box",
            "observation_id": observed["observation_id"],
            "session_key": "sess",
            "confirm_risky": true,
        }))
        .unwrap();
        assert_eq!(self.client.fill_secret(request).await.unwrap()["ok"], true);
        self.backend.state.lock().unwrap().typed_text.clear();
    }

    async fn observe(&self) -> Value {
        // The mock's screenshot never changes, so ask for the tree alone, which is not cached.
        self.client
            .observe(&ObserveOptions {
                elements_mode: Some("ax".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .0
    }

    async fn act(&self, mut value: Value) -> Result<Value, String> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        value["session_key"] = json!("sess");
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        self.client
            .act(&action)
            .await
            .map_err(|e| e.code().to_string())
    }

    fn presses(&self) -> usize {
        self.backend.state.lock().unwrap().action_log.len()
    }

    /// Expect `value` to be refused with `code` without anything reaching the device.
    async fn refused(&self, value: Value, code: &str) {
        let before = self.presses();
        let got = self.act(value.clone()).await;
        assert_eq!(
            got.as_ref().err().map(String::as_str),
            Some(code),
            "{value}: {got:?}"
        );
        assert_eq!(self.presses(), before, "{value} was sent");
    }
}

/// The `@eN` of the element with `label`, the `nth` of that name.
fn reference(observed: &Value, label: &str, nth: usize) -> String {
    observed["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["label"] == label)
        .nth(nth)
        .unwrap_or_else(|| panic!("no element {nth} labelled {label}: {observed}"))["ref"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A tap by ref that looks at the screen again, as on a real device.
fn tap_ref(element_ref: &str) -> Value {
    json!({"action": "tap", "ref": element_ref, "display_id": 0, "confirm_risky": true})
}

const WIDE: [i32; 4] = [40, 900, 1040, 1000];
const AT_WIDE: (i32, i32) = (540, 950);

fn tap(confirm_risky: bool) -> Value {
    json!({"action": "tap", "x": AT_WIDE.0, "y": AT_WIDE.1, "confirm_risky": confirm_risky})
}

#[tokio::test]
async fn a_masked_amount_button_on_a_sign_in_screen_still_needs_approval() {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(&(secret_field() + &button("₩12,000 ▶", WIDE)));
    device.refused(tap(false), "APPROVAL_REQUIRED").await;
}

#[tokio::test]
async fn one_batch_presses_one_of_two_masked_buttons() {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(
        &(secret_field()
            + &button("Delete draft 100", WIDE)
            + &button("Send 200", [40, 1100, 1040, 1200])),
    );
    let before = device.presses();
    let steps = [
        json!({"action": "tap", "x": 540, "y": 950, "confirm_risky": true}),
        json!({"action": "sleep", "duration": 0.1}),
        json!({"action": "tap", "x": 540, "y": 1150, "confirm_risky": true}),
    ];
    let result = device
        .client
        .batch(&steps, None, false, false, false, None, Some("sess"))
        .await
        .unwrap();
    assert_eq!(result["halted_reason"], "ACTION_GUARD_BLOCKED", "{result}");
    assert_eq!(device.presses(), before + 1);
}

/// D1: two buttons that mask to the same word are not the same button.
#[tokio::test]
async fn a_ref_does_not_follow_a_masked_name_to_another_button() {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(&(secret_field() + &button("Send 100 to Kim", WIDE)));
    let send = reference(&device.observe().await, "Send", 0);
    device.show(&(secret_field() + &button("Send 999999 to Park", WIDE)));
    device.refused(tap_ref(&send), "STALE_REF").await;
    device.show(&(secret_field() + &button("Send 100 to Kim", WIDE)));
    device.act(tap_ref(&send)).await.unwrap();
}

/// D2: without a fresh look nothing is pressed where the element was.
#[tokio::test]
async fn a_ref_is_not_pressed_when_the_screen_cannot_be_read() {
    let device = Device::new();
    device.show(&button("Cancel", WIDE));
    let cancel = reference(&device.observe().await, "Cancel", 0);
    device.show(&button("Pay now", WIDE));
    device.backend.state.lock().unwrap().mock_ax_fail = true;
    device.refused(tap_ref(&cancel), "STALE_REF").await;
}

/// D5: the same name in another row is another button.
#[tokio::test]
async fn a_ref_does_not_move_to_the_next_row_of_a_list() {
    let device = Device::new();
    let row = |name: &str, y: i32| text(name, y) + &button("Open", [760, y, 1040, y + 90]);
    device.show(&(row("Kim", 300) + &row("Park", 400)));
    let observed = device.observe().await;
    let (kim, park) = (
        reference(&observed, "Open", 0),
        reference(&observed, "Open", 1),
    );
    // Kim's row is gone and Park's moved up into its place.
    device.show(&row("Park", 300));
    device.refused(tap_ref(&kim), "STALE_REF").await;
    // Park's row is the same one, a row further up.
    device.act(tap_ref(&park)).await.unwrap();
}

/// D5 without any text to tell the rows apart.
#[tokio::test]
async fn a_ref_to_one_of_two_equal_buttons_is_stale_once_they_move() {
    let device = Device::new();
    let open = |y: i32| button("Open", [760, y, 1040, y + 90]);
    device.show(&(open(300) + &open(400)));
    let second = reference(&device.observe().await, "Open", 1);
    device.act(tap_ref(&second)).await.unwrap();
    // Scrolled by one row: what is at the second button's place now is the first one.
    device.show(&(open(400) + &open(500)));
    device.refused(tap_ref(&second), "STALE_REF").await;
}

/// Hiding a number after a fill does not turn an ordinary screen into one that needs approval.
#[tokio::test]
async fn an_ordinary_screen_stays_free_after_a_fill_hid_its_numbers() {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(&(text("Order 90210 shipped", 200) + &button("Details", WIDE)));
    let observed = device.observe().await.to_string();
    assert!(!observed.contains("90210"), "{observed}");
    device.act(tap(false)).await.unwrap();
}

/// D3: an empty screen and a control that says nothing need approval.
#[tokio::test]
async fn a_screen_that_tells_nothing_needs_approval() {
    let device = Device::new();
    device.show("");
    device.refused(tap(false), "APPROVAL_REQUIRED").await;
    device.show(&node("ImageButton", r#"clickable="true""#, WIDE));
    device.refused(tap(false), "APPROVAL_REQUIRED").await;
}

/// D4: paying is asked for in other languages too.
#[tokio::test]
async fn a_payment_button_in_another_language_needs_approval() {
    for label in [
        "Payer maintenant",
        "Jetzt bezahlen",
        "Pagar ahora",
        "立即支付",
        "支払う",
        "購入する",
        "Оплатить",
        "Checkout 1000",
    ] {
        let device = Device::new();
        device.show(&button(label, WIDE));
        let got = device.act(tap(false)).await;
        assert_eq!(got.err().as_deref(), Some("APPROVAL_REQUIRED"), "{label}");
    }
}

/// Every file the client wrote.
fn everything_under(dir: &std::path::Path, out: &mut Vec<u8>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            everything_under(&path, out);
        } else {
            out.extend(std::fs::read(&path).unwrap_or_default());
        }
    }
}

/// A secret echoed by a button, a line and a toast, then met by the gate, a refusal, the journal
/// and the caches.
#[tokio::test]
async fn a_typed_secret_stays_out_of_refusals_approvals_journal_and_caches() {
    const SECRET: &str = "Synthetic-Passw0rd-91";
    let mut device = Device::new();
    device.fill(SECRET).await;
    device.show(
        &(secret_field()
            + &button(&format!("Send {SECRET}"), WIDE)
            + &text(&format!("Pay with {SECRET}"), 1100)),
    );
    device.backend.state.lock().unwrap().toasts = vec![format!("saved {SECRET}")];
    let mut seen = device.observe().await.to_string();
    for request in [
        tap(false),
        tap(true),
        json!({"action": "tap", "selector": "text=nothing-here"}),
        json!({"action": "tap", "label": "Send", "confirm_risky": true, "request_id": "r-1"}),
    ] {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut request = request;
        request["session_key"] = json!("sess");
        let action: AndroidAction = serde_json::from_value(request).unwrap();
        match device.client.act(&action).await {
            Ok(done) => seen += &done.to_string(),
            Err(err) => seen += &err.to_json_envelope().to_string(),
        }
    }
    seen += &device
        .client
        .read(None, false, false, false, false, None, None)
        .await
        .unwrap()
        .to_string();
    assert!(!seen.contains(SECRET), "{seen}");
    let mut stored = Vec::new();
    everything_under(device.runtime.path(), &mut stored);
    assert!(!String::from_utf8_lossy(&stored).contains(SECRET));
}

/// D8: a short secret shown after its field is gone, grouped or one digit to a box, is hidden.
#[tokio::test]
async fn a_short_code_stays_hidden_once_its_field_is_gone() {
    let mut device = Device::new();
    device.fill("4821").await;
    let boxes: String = ["4", "8", "2", "1"]
        .iter()
        .zip(0..)
        .map(|(digit, i)| {
            node(
                "TextView",
                &format!(r#"text="{digit}""#),
                [40 + i * 200, 600, 140 + i * 200, 700],
            )
        })
        .collect();
    device.show(&(text("Code 4821", 200) + &text("48 21", 400) + &boxes));
    let observed = device.observe().await;
    for element in observed["elements"].as_array().unwrap() {
        let label = element["label"].as_str().unwrap();
        assert!(!label.contains(|c: char| c.is_ascii_digit()), "{observed}");
    }
}

/// The keys of a keypad are not the boxes of a code.
#[tokio::test]
async fn a_keypad_stays_readable_after_a_pin_was_filled() {
    let mut device = Device::new();
    device.fill("4821").await;
    let keys: String = (0..10)
        .map(|digit| {
            let x = 40 + digit * 100;
            node(
                "TextView",
                &format!(r#"text="{digit}""#),
                [x, 600, x + 90, 700],
            )
        })
        .collect();
    device.show(&keys);
    let observed = device.observe().await.to_string();
    for digit in 0..10 {
        assert!(
            observed.contains(&format!(r#""label":"{digit}""#)),
            "{observed}"
        );
    }
}

/// A screen with a password field and nothing that says log in: after a fill recorded the field,
/// the field is masked, and it has to stay the thing that makes this a sign-in screen.
async fn filled_sign_in() -> Device {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(&(secret_field() + &button("Continue", WIDE)));
    device
}

/// The error code of a press sent over `route`, or what came of it instead.
async fn over(route: &str, device: &mut Device) -> String {
    tokio::time::sleep(Duration::from_millis(60)).await;
    let (x, y) = (f64::from(AT_WIDE.0), f64::from(AT_WIDE.1));
    let events = [
        InputFastEvent::touch(0, 0, 0, x as f32, y as f32, 1.0, 0),
        InputFastEvent::touch(0, 0, 1, x as f32, y as f32, 0.0, 0),
    ];
    // The same point in the 0..=32767 space of OTG, on the 1080x2400 screen of the mock.
    let otg_point = "16383,12970";
    let act = |value: Value| {
        let mut value = value;
        value["session_key"] = json!("sess");
        value
    };
    let result = match route {
        "fill_secret submit" | "rpc fill_secret submit" => {
            let observed = device.observe().await;
            let request = json!({
                "alias": "shop",
                "allow_any_non_sensitive": true,
                "selector": "Entry box",
                "submit": true,
                "observation_id": observed["observation_id"],
                "session_key": "sess",
            });
            if route.starts_with("rpc") {
                device.client.dispatch("fill_secret", request).await
            } else {
                let request: FillSecretRequest = serde_json::from_value(request).unwrap();
                device.client.fill_secret(request).await
            }
        }
        "type_text submit" | "press_key enter" | "tap point" | "tap selector" | "tap label"
        | "tap ref" | "type digits" => {
            let value = match route {
                "type_text submit" => json!({"action": "type_text", "text": "x", "submit": true}),
                "press_key enter" => json!({"action": "press_key", "key": "enter"}),
                "tap point" => tap(false),
                "tap selector" => json!({"action": "tap", "selector": "Continue"}),
                "tap label" => json!({"action": "tap", "label": "Continue"}),
                "tap ref" => {
                    let observed = device.observe().await;
                    let found = reference(&observed, "Continue", 0);
                    json!({"action": "tap", "ref": found, "display_id": 0})
                }
                _ => json!({"action": "type_text", "text": "9999"}),
            };
            let action: AndroidAction = serde_json::from_value(act(value)).unwrap();
            device.client.act(&action).await
        }
        "send_input_fast" => {
            device
                .client
                .send_input_fast(&events, None, Some("sess"), None, false)
                .await
        }
        "batch" | "rpc batch" => {
            let steps = vec![tap(false)];
            let done = if route == "batch" {
                device
                    .client
                    .batch(&steps, None, true, false, false, None, Some("sess"))
                    .await
            } else {
                let request = json!({"steps": steps, "session_key": "sess"});
                device.client.dispatch("batch", request).await
            };
            return match done {
                Ok(done) => done["halted_reason"].as_str().unwrap_or("done").to_string(),
                Err(err) => err.code().to_string(),
            };
        }
        "otg tap" | "otg enter" => {
            let (name, text) = match route {
                "otg tap" => ("tap", otg_point),
                _ => ("key", "ENTER"),
            };
            device
                .client
                .otg_op_with_options(name, Some(text), 0, 0, 0, None, Some("sess"), None, false)
                .await
        }
        "rpc act tap" => device.client.dispatch("act", act(tap(false))).await,
        "rpc act enter" => {
            let value = json!({"action": "press_key", "key": "enter"});
            device.client.dispatch("act", act(value)).await
        }
        "rpc send_input_fast" => {
            let touch = |action: u8| json!({"action": action, "x": x, "y": y});
            let request = json!({"events": [touch(0), touch(1)], "session_key": "sess"});
            device.client.dispatch("send_input_fast", request).await
        }
        "rpc otg tap" => {
            let request = json!({"action": "tap", "text": otg_point, "session_key": "sess"});
            device.client.dispatch("otg", request).await
        }
        "flow tapOn" | "flow pressKey" | "flow inputText" => {
            let step = match route {
                "flow tapOn" => "tapOn: \"Continue\"",
                "flow pressKey" => "pressKey: Enter",
                _ => "inputText: \"9999\"",
            };
            let spec = parse_flow_str(&format!("appId: {APP}\n---\n- {step}\n")).unwrap();
            let opts = FlowRunOptions {
                session_key: Some("sess".into()),
                ..Default::default()
            };
            let report = execute_flow(&device.client, &spec, &opts).await;
            let report = serde_json::to_string(&report).unwrap();
            return refusal_in(report);
        }
        "script tap" | "script key" | "script type" => {
            let code = match route {
                "script tap" => "android.tap({x: 540, y: 950});",
                "script key" => "android.key('enter');",
                _ => "android.type('9999');",
            };
            let placeholder = AndroidClient::mock(false, false, false, None, None);
            let client = Arc::new(std::mem::replace(&mut device.client, placeholder));
            let opts = ScriptRunOptions {
                session_key: Some("sess".into()),
                ..Default::default()
            };
            return match run_script(client, code.into(), opts).await {
                Ok(done) => refusal_in(serde_json::to_string(&done).unwrap()),
                Err(err) => refusal_in(err.to_json_envelope().to_string()),
            };
        }
        other => unreachable!("{other}"),
    };
    match result {
        Ok(done) => format!("done: {done}"),
        Err(err) => err.code().to_string(),
    }
}

/// A flow or script report names the refusal somewhere inside.
fn refusal_in(report: String) -> String {
    if report.contains("APPROVAL_REQUIRED") {
        "APPROVAL_REQUIRED".into()
    } else {
        report
    }
}

/// F1: after a fill, a password field still asks for approval on every way to press.
#[tokio::test]
async fn a_password_field_still_asks_for_approval_after_a_fill() {
    let mut through = Vec::new();
    for route in [
        "fill_secret submit",
        "type_text submit",
        "press_key enter",
        "tap point",
        "tap selector",
        "tap label",
        "tap ref",
        "type digits",
        "send_input_fast",
        "batch",
        "otg tap",
        "otg enter",
        "flow tapOn",
        "flow pressKey",
        "flow inputText",
        "script tap",
        "script key",
        "script type",
    ] {
        let mut device = filled_sign_in().await;
        let before = device.presses();
        let got = over(route, &mut device).await;
        if got != "APPROVAL_REQUIRED" || device.presses() != before {
            through.push(format!("{route}: {got}"));
        }
    }
    assert!(through.is_empty(), "{through:#?}");
}

/// F1: the routes of a resident server.
#[tokio::test]
async fn a_resident_server_asks_for_approval_after_a_fill_too() {
    let mut through = Vec::new();
    for route in [
        "rpc fill_secret submit",
        "rpc act tap",
        "rpc act enter",
        "rpc batch",
        "rpc send_input_fast",
        "rpc otg tap",
    ] {
        let mut device = Device::new();
        let session = device.client.start_resident_session().await.unwrap();
        device.fill("4821").await;
        device.show(&(secret_field() + &button("Continue", WIDE)));
        let before = device.presses();
        let got = over(route, &mut device).await;
        if got != "APPROVAL_REQUIRED" || device.presses() != before {
            through.push(format!("{route}: {got}"));
        }
        device.client.close_resident_session(session).await.unwrap();
    }
    assert!(through.is_empty(), "{through:#?}");
}

/// F1: a later process, long after the fill, still sees the field on the screen.
#[tokio::test]
async fn an_old_secret_record_keeps_its_password_field_a_sign_in() {
    let mut device = filled_sign_in().await;
    let record = device
        .runtime
        .path()
        .join("agent-android-sessions/one-shot/secret_fields.json");
    let mut fields: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    for field in fields.as_array_mut().unwrap() {
        field["at"] = json!(0);
    }
    std::fs::write(&record, serde_json::to_vec(&fields).unwrap()).unwrap();
    device.client = client_on(&device.backend, &device.runtime);
    for route in ["tap point", "press_key enter"] {
        assert_eq!(
            over(route, &mut device).await,
            "APPROVAL_REQUIRED",
            "{route}"
        );
    }
}

/// F1: with the screen read as a sign-in, the repeat guard holds one approved press in a batch.
#[tokio::test]
async fn one_batch_presses_one_button_under_a_filled_password_field() {
    let mut device = Device::new();
    device.fill("4821").await;
    device.show(
        &(secret_field() + &button("Continue", WIDE) + &button("Next", [40, 1100, 1040, 1200])),
    );
    let before = device.presses();
    let steps = [
        json!({"action": "tap", "x": 540, "y": 950, "confirm_risky": true}),
        json!({"action": "sleep", "duration": 0.1}),
        json!({"action": "tap", "x": 540, "y": 1150, "confirm_risky": true}),
    ];
    let result = device
        .client
        .batch(&steps, None, false, false, false, None, Some("sess"))
        .await
        .unwrap();
    assert_eq!(result["halted_reason"], "ACTION_GUARD_BLOCKED", "{result}");
    assert_eq!(device.presses(), before + 1);
}

/// A tap by ref that needs no approval of its own, after a fresh look.
fn follow(element_ref: &str) -> Value {
    json!({"action": "tap", "ref": element_ref, "display_id": 0})
}

fn list(entries: &str) -> String {
    format!(
        r#"<node class="androidx.recyclerview.widget.RecyclerView" package="{APP}" scrollable="true" bounds="[0,250][1080,2200]">{entries}</node>"#
    )
}

/// Observe `before`, tap the `nth` element named `label` once the screen reads `after`.
async fn ref_across(
    before: &str,
    after: &str,
    label: &str,
    nth: usize,
) -> Result<Value, CoreError> {
    let device = Device::new();
    device.show(before);
    let element = reference(&device.observe().await, label, nth);
    device.show(after);
    let action: AndroidAction = serde_json::from_value(follow(&element)).unwrap();
    let result = device.client.act(&action).await;
    assert_eq!(device.presses(), usize::from(result.is_ok()));
    result
}

/// F2: what ticks or retitles itself beside the only element of a name does not make it stale.
#[tokio::test]
async fn a_ref_stays_good_while_the_screen_around_it_moves_on() {
    let back = button("Back", [0, 60, 200, 160]);
    let title = |said: &str| {
        node(
            "TextView",
            &format!(r#"text="{said}""#),
            [220, 60, 900, 160],
        )
    };
    let row = |said: &str, name: &str| text(said, 900) + &button(name, [760, 900, 1040, 1000]);
    let card = |left: &str| {
        format!(
            r#"<node class="android.widget.Button" package="{APP}" clickable="true" content-desc="Flash sale" bounds="[40,900][1040,1200]">{}</node>"#,
            node(
                "TextView",
                &format!(r#"text="{left}""#),
                [60, 920, 700, 1000]
            )
        )
    };
    let cases = [
        (
            "clock",
            back.clone() + &title("9:41"),
            back.clone() + &title("9:42"),
            "Back",
        ),
        (
            "typing",
            back.clone() + &title("Mina"),
            back.clone() + &title("Mina is typing..."),
            "Back",
        ),
        (
            "age",
            row("1 min ago", "Reply"),
            row("2 min ago", "Reply"),
            "Reply",
        ),
        (
            "age in a list",
            list(&row("Kim · 1분 전", "Reply")),
            list(&row("Kim · 2분 전", "Reply")),
            "Reply",
        ),
        (
            "playback",
            list(&row("0:12 / 4:10", "Play")),
            list(&row("0:13 / 4:10", "Play")),
            "Play",
        ),
        (
            "countdown",
            list(&card("00:59 left")),
            list(&card("00:58 left")),
            "Flash sale",
        ),
    ];
    for (case, before, after, label) in cases {
        let result = ref_across(&before, &after, label, 0).await;
        assert!(result.is_ok(), "{case}: {result:?}");
    }
}

/// F2: rows of one name, told apart by who they are about, while their ages tick.
#[tokio::test]
async fn a_ref_keeps_its_row_of_a_list_while_the_ages_tick() {
    let row = |who: &str, y: i32| text(who, y) + &button("Reply", [760, y, 1040, y + 90]);
    let before = list(&(row("Kim · 1 min ago", 300) + &row("Park · 2 min ago", 400)));
    let after = list(&(row("Kim · 2 min ago", 300) + &row("Park · 3 min ago", 400)));
    let result = ref_across(&before, &after, "Reply", 1).await;
    assert!(result.is_ok(), "{result:?}");
    // Rows that differ by nothing but their time are still told apart by it.
    let before = list(&(row("07:00", 300) + &row("08:00", 400)));
    let after = list(&(row("08:00", 300) + &row("09:00", 400)));
    let err = ref_across(&before, &after, "Reply", 0).await.unwrap_err();
    assert_eq!(err.code(), "STALE_REF");
}

/// F2: the only button of its name still goes stale once its row is about another person or
/// amount, and the error says what changed and what else works.
#[tokio::test]
async fn a_ref_is_stale_once_its_row_is_about_someone_else_or_another_sum() {
    let row = |said: &str| text(said, 900) + &button("Accept", [760, 900, 1040, 1000]);
    for (before, after, gone, new) in [
        (list(&row("Kim")), list(&row("Park")), "Kim", "Park"),
        (
            row("Total ₩12,000"),
            row("Total ₩99,000"),
            "₩12,000",
            "₩99,000",
        ),
        (row("Kim"), row("Park"), "Kim", "Park"),
        (row("1 000 €"), row("2 000 €"), "1 000", "2 000"),
        (row("5만 3천원"), row("7만 3천원"), "5만", "7만"),
        (row("Rp500.000"), row("Rp900.000"), "Rp500", "Rp900"),
    ] {
        let err = ref_across(&before, &after, "Accept", 0).await.unwrap_err();
        let envelope = err.to_json_envelope().to_string();
        assert_eq!(err.code(), "STALE_REF", "{envelope}");
        for said in [gone, new, "row_changed", "--selector"] {
            assert!(envelope.contains(said), "{said}: {envelope}");
        }
        assert!(!envelope.contains("no longer present"), "{envelope}");
    }
}

/// F3: with privacy redaction an unchanged row is still the same row, and another address is not.
#[tokio::test]
async fn a_ref_from_a_redacted_observation_compares_redacted_with_redacted() {
    let row = |who: &str, y: i32| text(who, y) + &button("Open", [760, y, 1040, y + 90]);
    let own_name = |who: &str| button(who, WIDE);
    for (before, after, pressed) in [
        (
            row("jane@example.com", 900),
            row("jane@example.com", 900),
            true,
        ),
        (
            own_name("jane@example.com"),
            own_name("jane@example.com"),
            true,
        ),
        (
            row("jane@example.com", 900),
            row("bob@example.com", 900),
            false,
        ),
        (
            own_name("jane@example.com"),
            own_name("bob@example.com"),
            false,
        ),
        (
            list(&(row("jane@example.com", 300) + &row("bob@example.com", 400))),
            list(&row("bob@example.com", 300)),
            false,
        ),
    ] {
        let device = Device::new();
        device.show(&before);
        let options = ObserveOptions {
            elements_mode: Some("ax".into()),
            privacy_redact: Some(true),
            ..Default::default()
        };
        let observed = device.client.observe(&options).await.unwrap().0;
        assert!(!observed.to_string().contains("example.com"), "{observed}");
        let element = observed["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["role"] == "button")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_string();
        device.show(&after);
        let action: AndroidAction = serde_json::from_value(follow(&element)).unwrap();
        let result = device.client.act(&action).await;
        assert_eq!(result.is_ok(), pressed, "{after}: {result:?}");
        if let Err(err) = result {
            let envelope = err.to_json_envelope().to_string();
            assert_eq!(err.code(), "STALE_REF", "{envelope}");
            assert!(!envelope.contains("example.com"), "{envelope}");
        }
    }
}

/// How the screen is read again before a press: after closing a banner over a ref tap, or after
/// closing the keyboard over the button.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ReadAgain {
    Banner,
    Keyboard,
}

/// A device under `mode` whose screen reads `first` when the press is judged and `second` when it
/// is read again, with the tap that goes with it.
async fn read_twice(
    mode: ApprovalPolicyMode,
    how: ReadAgain,
    first: &str,
    second: &str,
) -> (Device, Value) {
    let mut device = Device::new();
    device.client = client_on(&device.backend, &device.runtime).with_approval_mode(mode);
    device.show(first);
    let element = reference(&device.observe().await, "Continue", 0);
    cover(&device, how, first, second);
    let value = match how {
        ReadAgain::Keyboard => json!({"action": "tap", "selector": "Continue"}),
        ReadAgain::Banner => {
            json!({"action": "tap", "ref": element, "display_id": 0, "banner_guard": true})
        }
    };
    (device, value)
}

fn cover(device: &Device, how: ReadAgain, first: &str, second: &str) {
    let hierarchy = |nodes: &str| format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#);
    let keyboard = how == ReadAgain::Keyboard;
    let mut state = device.backend.state.lock().unwrap();
    state.next_ax_xml = [hierarchy(first), hierarchy(second)].into();
    state.keyboard_shown = keyboard;
    state.shade_expanded = !keyboard;
    state.ime_bounds = keyboard.then(|| AxBounds::new(0, 800, 1080, 1600));
}

fn taps(device: &Device) -> usize {
    let log = device.backend.state.lock().unwrap().action_log.clone();
    log.iter()
        .filter(|sent| sent.get("double_tap").is_some())
        .count()
}

/// A receipt for `value` as it stands, approved by an operator. The card is the one the gate opened
/// when it was asked, so the receipt carries the screen that ask judged.
async fn receipt_for(device: &Device, value: &Value) -> Value {
    let queued = std::mem::take(&mut device.backend.state.lock().unwrap().next_ax_xml);
    let mut value = value.clone();
    value["session_key"] = json!("sess");
    let action: AndroidAction = serde_json::from_value(value).unwrap();
    let broker = device.client.approval_broker();
    let asked = device.client.act(&action).await;
    device.backend.state.lock().unwrap().next_ax_xml = queued;
    let Err(err) = asked else {
        // A screen that needs no approval has no card. The receipt is of the screen the press
        // judges first, which a banner reads from the queue.
        let card = broker.request_approval(
            "sess",
            "REVIEW-FIX4",
            "",
            &action.action,
            &serde_json::to_value(&action).unwrap(),
            "Approve",
            Some(60),
            false,
        );
        let screen = device.first_queued_screen().or_else(|| broker.last_asked_screen());
        if let Some(screen) = screen {
            broker.remember_screen(&card.card_id, &screen);
        }
        broker
            .decide(&card.card_id, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        return serde_json::to_value(
            broker.issue_receipt_for_card(&card.card_id, APP, 0).unwrap(),
        )
        .unwrap();
    };
    assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED", "{err}");
    let card_id = err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .expect("card_id")
        .to_string();
    broker
        .decide(&card_id, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    serde_json::to_value(broker.issue_receipt_for_card(&card_id, APP, 0).unwrap()).unwrap()
}

/// A risk that shows only when the screen is read again is judged as the approval mode says:
/// `--confirm-risky` covers it under `confirm_flag` alone.
#[tokio::test]
async fn a_screen_read_again_before_the_press_is_judged_again() {
    use ApprovalPolicyMode::{BrokerRequired, ConfirmFlag, DenyAll};
    let plain = button("Continue", WIDE);
    let secret = secret_field() + &button("Continue", WIDE);
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        for (mode, confirm_risky, refused) in [
            (ConfirmFlag, false, Some("APPROVAL_REQUIRED")),
            (ConfirmFlag, true, None),
            (BrokerRequired, false, Some("APPROVAL_RECEIPT_REQUIRED")),
            (BrokerRequired, true, Some("APPROVAL_RECEIPT_REQUIRED")),
            (DenyAll, false, Some("APPROVAL_DENIED_BY_POLICY")),
            (DenyAll, true, Some("APPROVAL_DENIED_BY_POLICY")),
        ] {
            let (device, mut value) = read_twice(mode, how, &plain, &secret).await;
            value["confirm_risky"] = json!(confirm_risky);
            let got = device.act(value).await;
            let case = format!("{how:?} {mode:?} confirm_risky={confirm_risky}");
            assert_eq!(got.as_ref().err().map(String::as_str), refused, "{case}");
            assert_eq!(taps(&device), usize::from(refused.is_none()), "{case}");
        }
    }
}

/// A receipt covers what was on the screen when it was given: the same risk on the second read,
/// and none that only that read shows.
#[tokio::test]
async fn a_receipt_covers_only_the_risk_the_first_read_showed() {
    let plain = button("Continue", WIDE);
    let secret = secret_field() + &button("Continue", WIDE);
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        for (first, pressed) in [(&plain, false), (&secret, true)] {
            let (device, mut value) =
                read_twice(ApprovalPolicyMode::BrokerRequired, how, first, &secret).await;
            value["approval_receipt"] = receipt_for(&device, &value).await;
            let before = taps(&device);
            let got = device.act(value).await;
            let want = (!pressed).then_some("APPROVAL_RECEIPT_REQUIRED");
            assert_eq!(
                got.as_ref().err().map(String::as_str),
                want,
                "{how:?}: {got:?}"
            );
            assert_eq!(taps(&device) - before, usize::from(pressed), "{how:?}");
        }
    }
}

/// A selector, label or point is looked at again once a banner is closed, and what the second read
/// shows is judged like the first: hidden keypads and web pages that tell nothing included.
#[tokio::test]
async fn the_second_read_judges_every_way_of_naming_a_target() {
    use ApprovalPolicyMode::{BrokerRequired, ConfirmFlag, DenyAll};
    let plain = button("Continue", WIDE);
    let secret = secret_field() + &plain;
    let web = format!(
        r#"<node class="android.webkit.WebView" package="{APP}" enabled="true" bounds="[0,100][1080,2300]" />"#
    );
    let keypad: String = (1..=9)
        .map(|d| {
            let (x, y) = (40 + (d - 1) % 3 * 340, 1100 + (d - 1) / 3 * 120);
            node(
                "Button",
                &format!(r#"text="{d}" resource-id="{APP}:id/secure_keypad_{d}" clickable="true""#),
                [x, y, x + 300, y + 100],
            )
        })
        .collect();
    let by_selector = json!({"action": "tap", "selector": "Continue"});
    let by_label = json!({"action": "tap", "label": "Continue"});
    for (mode, code) in [
        (ConfirmFlag, "APPROVAL_REQUIRED"),
        (BrokerRequired, "APPROVAL_RECEIPT_REQUIRED"),
        (DenyAll, "APPROVAL_DENIED_BY_POLICY"),
    ] {
        for (how, value, second, want) in [
            (ReadAgain::Banner, &by_selector, &secret, code),
            (ReadAgain::Banner, &by_label, &secret, code),
            (ReadAgain::Banner, &tap(false), &secret, code),
            // What the selector named is gone, so the old point is not pressed.
            (ReadAgain::Keyboard, &by_selector, &web, "ELEMENT_NOT_FOUND"),
            (ReadAgain::Banner, &tap(false), &web, code),
            (
                ReadAgain::Keyboard,
                &by_selector,
                &(keypad.clone() + &plain),
                "HIDDEN_KEYPAD_BLOCKED",
            ),
        ] {
            let mut device = Device::new();
            device.client = client_on(&device.backend, &device.runtime).with_approval_mode(mode);
            device.show(&plain);
            cover(&device, how, &plain, second);
            let mut value = value.clone();
            value["confirm_risky"] = json!(false);
            value["banner_guard"] = json!(how == ReadAgain::Banner);
            let got = device.act(value.clone()).await;
            let case = format!("{mode:?} {how:?} {value}");
            assert_eq!(got.err().as_deref(), Some(want), "{case}");
            assert_eq!(taps(&device), 0, "{case}");
        }
    }
}

/// A receipt for one amount is none for another that shows only on the second read.
#[tokio::test]
async fn a_receipt_does_not_cover_another_button_of_the_same_risk() {
    let device = {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        device
    };
    let (first, second) = (button("Pay ₩1,000", WIDE), button("Pay ₩900,000", WIDE));
    device.show(&first);
    cover(&device, ReadAgain::Keyboard, &first, &second);
    let mut value = json!({"action": "tap", "selector": "Pay"});
    value["approval_receipt"] = receipt_for(&device, &value).await;
    let got = device.act(value).await;
    assert_eq!(got.err().as_deref(), Some("APPROVAL_RECEIPT_REQUIRED"));
    assert_eq!(taps(&device), 0);
}

/// What a gate refuses on the first read it refuses on the second: irreversible controls even with
/// `--confirm-risky`, blocked app icons, a target that is gone, and gestures behind a banner.
#[tokio::test]
async fn the_second_read_runs_every_gate_of_the_first() {
    use ApprovalPolicyMode::{BrokerRequired, ConfirmFlag};
    let plain = button("Continue", WIDE);
    let launcher = "com.google.android.apps.nexuslauncher";
    let home = plain.replace(APP, launcher);
    let icon = plain.replace(APP, "com.blocked.bank");
    let secret = secret_field() + &plain;
    let multi = json!({"action": "multi_touch", "touch_plan": {"steps": [
        {"t_ms": 0, "pointer_id": 0, "action": "down", "x": AT_WIDE.0, "y": AT_WIDE.1},
        {"t_ms": 40, "pointer_id": 0, "action": "up", "x": AT_WIDE.0, "y": AT_WIDE.1},
    ]}});
    let by_selector = json!({"action": "tap", "selector": "Continue"});
    for (case, mode, how, first, second, value, want) in [
        (
            "irreversible",
            ConfirmFlag,
            ReadAgain::Banner,
            &plain,
            &button("Factory reset", WIDE),
            tap(true),
            "IRREVERSIBLE_ACTION_BLOCKED",
        ),
        (
            "launcher icon",
            ConfirmFlag,
            ReadAgain::Banner,
            &home,
            &icon,
            tap(true),
            "BLOCKED_APP_LAUNCHER_TAP",
        ),
        (
            "gone",
            ConfirmFlag,
            ReadAgain::Keyboard,
            &plain,
            &button("Cancel", WIDE),
            by_selector,
            "ELEMENT_NOT_FOUND",
        ),
        (
            "multi_touch",
            BrokerRequired,
            ReadAgain::Banner,
            &plain,
            &secret,
            multi,
            "APPROVAL_RECEIPT_REQUIRED",
        ),
    ] {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(mode)
            .with_blocked_prefixes(vec!["com.blocked".into()]);
        if case == "launcher icon" {
            device.backend.state.lock().unwrap().foreground_package = launcher.into();
        }
        device.show(first);
        cover(&device, how, first, second);
        let mut value = value;
        value["banner_guard"] = json!(how == ReadAgain::Banner);
        let got = device.act(value).await;
        assert_eq!(got.err().as_deref(), Some(want), "{case}");
        let log = device.backend.state.lock().unwrap().action_log.clone();
        assert!(
            log.iter()
                .all(|sent| sent.get("x").is_none() && sent.get("pointers").is_none()),
            "{case}: {log:?}"
        );
    }
}

/// A receipt for a gesture still covers it when nothing changed behind the banner, and a keyboard
/// over the point of a gesture is closed as before.
#[tokio::test]
async fn an_unchanged_gesture_keeps_its_receipt_and_its_point() {
    let secret = secret_field() + &button("Continue", WIDE);
    let multi = json!({"action": "multi_touch", "touch_plan": {"steps": [
        {"t_ms": 0, "pointer_id": 0, "action": "down", "x": AT_WIDE.0, "y": AT_WIDE.1},
        {"t_ms": 40, "pointer_id": 0, "action": "up", "x": AT_WIDE.0, "y": AT_WIDE.1},
    ]}});
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        device.show(&secret);
        cover(&device, how, &secret, &secret);
        let mut value = multi.clone();
        value["banner_guard"] = json!(how == ReadAgain::Banner);
        value["approval_receipt"] = receipt_for(&device, &value).await;
        let got = device.act(value).await;
        assert!(got.is_ok(), "{how:?}: {got:?}");
    }
}

/// A payment button that only the second read shows is pressed once by a double tap, and counts
/// against pressing it again.
#[tokio::test]
async fn a_press_approved_unseen_is_still_one_press() {
    let plain = button("Continue", WIDE);
    let pay = text("결제 금액 ₩5,000", 300) + &button("결제하기", WIDE);
    let device = Device::new();
    cover(&device, ReadAgain::Banner, &plain, &pay);
    let mut double = tap(true);
    double["action"] = json!("double_tap");
    double["banner_guard"] = json!(true);
    device.act(double).await.unwrap();
    let sent = device.backend.state.lock().unwrap().action_log.clone();
    assert!(sent.iter().all(|s| s["double_tap"] != true), "{sent:?}");
    device.backend.state.lock().unwrap().shade_expanded = false;
    device.show(&pay);
    let mut got = Vec::new();
    for _ in 0..2 {
        got.push(device.act(tap(true)).await.map(drop));
    }
    assert_eq!(got, [Ok(()), Err("ACTION_GUARD_BLOCKED".to_string())]);
}

/// A receipt given beside one sum is none for the same button beside another.
#[tokio::test]
async fn a_receipt_does_not_cover_the_same_button_beside_another_sum() {
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        let beside = |sum: &str| text(sum, 900) + &button("Pay", [760, 900, 1040, 1000]);
        let above = |sum: &str| text(sum, 300) + &button("Pay", WIDE);
        for (first, second) in [
            (beside("₩1,000"), beside("₩900,000")),
            (above("Total ₩1,000"), above("Total ₩900,000")),
        ] {
            let mut device = Device::new();
            device.client = client_on(&device.backend, &device.runtime)
                .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
            device.show(&first);
            cover(&device, how, &first, &second);
            let mut value = json!({"action": "tap", "selector": "Pay"});
            value["banner_guard"] = json!(how == ReadAgain::Banner);
            value["approval_receipt"] = receipt_for(&device, &value).await;
            let got = device.act(value).await;
            assert_eq!(
                got.err().as_deref(),
                Some("APPROVAL_RECEIPT_REQUIRED"),
                "{how:?}: {second}"
            );
        }
    }
}

/// An app on the block list that only the second read shows is judged as it is on the first.
#[tokio::test]
async fn a_blocked_app_shown_by_the_second_read_is_not_pressed() {
    let plain = button("Continue", WIDE);
    let other = plain.replace(APP, "com.blocked.bank");
    let block = |device: &mut Device| {
        let placeholder = AndroidClient::mock(false, false, false, None, None);
        let client = std::mem::replace(&mut device.client, placeholder);
        device.client = client.with_blocked_prefixes(vec!["com.blocked".into()]);
    };
    for (mode, confirm_risky, pressed) in [
        (ApprovalPolicyMode::ConfirmFlag, false, false),
        // `--confirm-risky` lets such an app be navigated, on either read.
        (ApprovalPolicyMode::ConfirmFlag, true, true),
        (ApprovalPolicyMode::BrokerRequired, false, false),
        (ApprovalPolicyMode::BrokerRequired, true, false),
        (ApprovalPolicyMode::DenyAll, true, false),
    ] {
        let (mut device, mut value) = read_twice(mode, ReadAgain::Keyboard, &plain, &other).await;
        block(&mut device);
        value["confirm_risky"] = json!(confirm_risky);
        let got = device.act(value).await;
        assert_eq!(
            got.as_ref().err().map(String::as_str),
            (!pressed).then_some("BLOCKED_SENSITIVE_APP"),
            "{mode:?} confirm_risky={confirm_risky}"
        );
        assert_eq!(taps(&device), usize::from(pressed));
    }
}

/// A sum is compared whole, however it is written, and so are the words around it.
#[tokio::test]
async fn a_ref_is_stale_once_any_part_of_a_sum_or_the_words_around_it_change() {
    let row = |said: &str| text(said, 900) + &button("Accept", [760, 900, 1040, 1000]);
    for (before, after) in [
        ("1 000 €", "2 000 €"),
        ("1\u{a0}500 ₽", "7\u{a0}500 ₽"),
        ("1 000,00 zł", "2 000,00 zł"),
        ("$1 000", "$1 500"),
        ("5만 3천원", "7만 3천원"),
        ("1억 5,000만원", "2억 5,000만원"),
        ("Rp500.000", "Rp900.000"),
        ("500.000đ", "900.000đ"),
        ("500 руб.", "900 руб."),
        ("CHF 500", "CHF 900"),
        ("-$500", "$500"),
        ("$5K", "$9K"),
        ("3万5000円", "4万5000円"),
        ("잔액 조회 100,000원", "잔액 조회 200,000원"),
        ("₩5,000 viewing fee", "₩9,000 viewing fee"),
        ("Kim ₩12,000", "Park ₩12,000"),
        ("Send ₩12,000", "Receive ₩12,000"),
        ("₩12,000 · 59s", "₩13,000 · 57s"),
        // A sum written against a word that reads like a viewer count.
        ("성인 1명 관람료:15,000원", "성인 1명 관람료:50,000원"),
        ("2명 관람(30,000원)", "2명 관람(90,000원)"),
        ("128人在看，限时价¥99", "128人在看，限时价¥999"),
        // The other numbers of a line with a sum.
        ("₩50,000 · 110-234-567890", "₩50,000 · 999-888-777777"),
        ("₩12,000 x 1", "₩12,000 x 10"),
        ("50000 · fee ₩500", "90000 · fee ₩500"),
        ("Fee ₩500 · Total ₩1,000", "Fee ₩1,000 · Total ₩500"),
        // What only looks as if it changed by itself.
        ("¥19秒杀", "¥99秒杀"),
        ("₩5,000 · 30초 광고", "₩5,000 · 60초 광고"),
        ("₩5,000 · 2명 관람권", "₩5,000 · 3명 관람권"),
        ("₩5,000 · 2개 남성용", "₩5,000 · 3개 남성용"),
        ("₩5,000 · Hits: 80s", "₩5,000 · Hits: 90s"),
        ("₩5,000 · 3人在看护服务", "₩5,000 · 4人在看护服务"),
        ("시청자 50,000원", "시청자 90,000원"),
        // Words after a sum are part of what is paid.
        ("Total ₩1,000", "Total ₩1,000 x 10"),
        ("₩50,000", "₩50,000 110-234-567890"),
        // A view count written like a sum may tick, but not take more words.
        ("조회수 9,177회", "조회수 9,177회 · 9/6"),
        // Counters, sizes, models and slot lengths.
        ("₩5,000 · 신용 조회 1회", "₩5,000 · 신용 조회 2회"),
        ("₩5,000 · Size: 4S", "₩5,000 · Size: 9S"),
        ("₩5,000 · (Model: 5s)", "₩5,000 · (Model: 6s)"),
        ("₩5,000 · 30초 (광고)", "₩5,000 · 60초 (광고)"),
        ("Views: 1,234 / month", "Views: 9,999 / month"),
    ] {
        let err = ref_across(&row(before), &row(after), "Accept", 0)
            .await
            .expect_err(&format!("{before} -> {after}"));
        assert_eq!(err.code(), "STALE_REF", "{before} -> {after}");
    }
}

/// Seconds, viewers and trailing dots change by themselves.
#[tokio::test]
async fn a_ref_stays_good_while_seconds_viewers_and_dots_tick() {
    let row = |said: &str| text(said, 900) + &button("Accept", [760, 900, 1040, 1000]);
    for (before, after) in [
        ("₩12,000 · 59s", "₩12,000 · 57s"),
        ("₩12,000 · 00분 59초", "₩12,000 · 00분 57초"),
        ("59秒", "57秒"),
        ("₩12,000 · 128명 보는 중", "₩12,000 · 131명 보는 중"),
        (
            "₩12,000 · 1,234명이 보고 있어요",
            "₩12,000 · 1,301명이 보고 있어요",
        ),
        ("1,234 watching", "1,301 watching"),
        (
            "$5 · 1,234 people are viewing",
            "$5 · 1,301 people are viewing",
        ),
        ("조회수 1,234회", "조회수 1,301회"),
        ("₩12,000 · 3개 남음", "₩12,000 · 2개 남음"),
        ("Searching.", "Searching.."),
        ("Searching...", "Searching"),
        ("₩12,000 · Ends in 59s", "₩12,000 · Ends in 57s"),
    ] {
        for screen in [false, true] {
            let show = |said: &str| if screen { list(&row(said)) } else { row(said) };
            // In a list a row is compared by all its text, counts of things included.
            if screen && before.contains("남음") {
                continue;
            }
            let result = ref_across(&show(before), &show(after), "Accept", 0).await;
            assert!(result.is_ok(), "{before} -> {after}: {result:?}");
        }
    }
}

/// A count may tick, but not come or go, and only the field with the focus is typed into.
#[tokio::test]
async fn a_ref_is_stale_once_a_count_leaves_or_another_field_changes() {
    let row = |texts: &str| texts.to_string() + &button("Accept", [760, 900, 1040, 1000]);
    let viewers = node("TextView", r#"text="9명 시청 중""#, [650, 900, 750, 1000]);
    let field = |said: &str| {
        node(
            "EditText",
            &format!(r#"text="{said}" clickable="true" focused="false""#),
            [40, 900, 740, 1000],
        )
    };
    for (case, before, after) in [
        (
            "viewers gone",
            list(&row(&(text("방송", 900) + &viewers))),
            list(&row(&text("방송", 900))),
        ),
        ("recipient", row(&field("Kim")), row(&field("Lee"))),
        (
            "a countdown where viewers were",
            list(&row(&text("6 watching", 900))),
            list(&row(&text("15秒", 900))),
        ),
        (
            "another name beside a count",
            row(&text("Kim · 3 watching", 900)),
            row(&text("Park · 3 watching", 900)),
        ),
    ] {
        let err = ref_across(&before, &after, "Accept", 0)
            .await
            .expect_err(case);
        assert_eq!(err.code(), "STALE_REF", "{case}");
    }
}

/// A message field and a button on one line, the field reading `typed`.
fn composer(typed: &str, name: &str) -> String {
    node(
        "EditText",
        &format!(r#"text="{typed}" clickable="true" focused="true""#),
        [40, 900, 740, 1000],
    ) + &button(name, [760, 900, 1040, 1000])
}

/// Look at the field reading `hint`, type `typed` into it, press the button by the ref from before.
async fn type_then_press(
    screen: fn(&str) -> String,
    (hint, typed): (&str, &str),
    name: &str,
) -> Result<(), String> {
    let device = Device::new();
    device.show(&screen(hint));
    let element = reference(&device.observe().await, name, 0);
    device
        .act(json!({"action": "type_text", "text": typed}))
        .await?;
    device.show(&screen(typed));
    let mut tap = follow(&element);
    tap["confirm_risky"] = json!(true);
    device.act(tap).await.map(drop)
}

/// The case, its screen by what the field reads, what it reads before and after typing, the button
/// and whether that is pressed.
type Typing = (
    &'static str,
    fn(&str) -> String,
    (&'static str, &'static str),
    &'static str,
    bool,
);

/// What is typed into a field does not make the button beside it stale, unless the button is a
/// risky one and a sum changed.
#[tokio::test]
async fn a_ref_stays_good_across_typing_into_the_field_beside_it() {
    let send = |typed: &str| composer(typed, "Send");
    let go = |typed: &str| composer(typed, "Go");
    let post = |typed: &str| list(&composer(typed, "Post"));
    let next = |typed: &str| composer(typed, "Next");
    let pay = |typed: &str| composer(typed, "Pay");
    let transfer = |typed: &str| text("송금", 200) + &composer(typed, "다음");
    let cases: [Typing; 11] = [
        ("chat", send, ("Message", "see you at 5"), "Send", true),
        ("search", go, ("Search", "shoes 42"), "Go", true),
        ("in a list", post, ("Comment", "Nice"), "Post", true),
        ("plain button", next, ("Amount", "50,000"), "Next", true),
        ("pay", pay, ("Amount", "50000"), "Pay", false),
        ("pay another sum", pay, ("10,000", "90,000"), "Pay", false),
        ("pay the same sum", pay, ("50000", "50,000"), "Pay", true),
        ("pay a memo", pay, ("Memo", "lunch"), "Pay", true),
        ("send a sum", send, ("Message", "₩50,000"), "Send", false),
        (
            "transfer screen",
            transfer,
            ("Amount", "50000"),
            "다음",
            false,
        ),
        (
            "transfer screen, no number",
            transfer,
            ("Memo", "lunch"),
            "다음",
            true,
        ),
    ];
    for (case, screen, typed, name, pressed) in cases {
        let got = type_then_press(screen, typed, name).await;
        let want = (!pressed).then_some("STALE_REF");
        assert_eq!(got.as_ref().err().map(String::as_str), want, "{case}");
    }
}

/// A sum typed beside a payment button keeps its decimal point, unit and currency.
#[tokio::test]
async fn a_typed_sum_is_not_compared_by_its_digits_alone() {
    let pay = |typed: &str| composer(typed, "Pay");
    for typed in [
        ("$1.50", "$150"),
        ("5만원", "5억원"),
        ("$500", "€500"),
        ("-500", "500"),
    ] {
        let got = type_then_press(pay, typed, "Pay").await;
        assert_eq!(got, Err("STALE_REF".to_string()), "{typed:?}");
    }
}

/// Entries told apart by what their fields read swap places: the ref does not press the other one.
#[tokio::test]
async fn a_ref_does_not_stay_at_its_place_once_the_entries_swapped() {
    let line = |typed: &str, y: i32, focused: bool| {
        node(
            "EditText",
            &format!(r#"text="{typed}" clickable="true" focused="{focused}""#),
            [40, y, 740, y + 100],
        ) + &button("Delete", [760, y, 1040, y + 100])
    };
    let screen = |top: &str, low: &str| list(&(line(top, 300, true) + &line(low, 900, false)));
    let got = ref_across(
        &screen("buy milk", "pay rent"),
        &screen("pay rent", "buy milk"),
        "Delete",
        0,
    )
    .await;
    assert_eq!(got.expect_err("another entry").code(), "STALE_REF");
}

/// Inline replies: of two buttons of one name, the ref still finds its own after typing beside it.
#[tokio::test]
async fn one_of_two_equal_buttons_stays_good_across_typing_beside_it() {
    let line = |typed: &str, y: i32, focused: bool| {
        node(
            "EditText",
            &format!(r#"text="{typed}" clickable="true" focused="{focused}""#),
            [40, y, 740, y + 100],
        ) + &button("Reply", [760, y, 1040, y + 100])
    };
    let screen = |typed: &str| list(&(line("Comment", 300, false) + &line(typed, 900, true)));
    let device = Device::new();
    device.show(&screen("Comment"));
    let second = reference(&device.observe().await, "Reply", 1);
    device.show(&screen("Nice"));
    let got = device.act(follow(&second)).await;
    assert!(got.is_ok(), "{got:?}");
}

/// F4: paying, ordering, transferring and sending buttons of other languages need approval.
#[tokio::test]
async fn a_pay_order_or_send_button_of_another_language_needs_approval() {
    let mut pressed = Vec::new();
    for label in [
        "Zahlungspflichtig bestellen",
        "Jetzt bestellen",
        "Überweisen",
        "Absenden",
        "Virer",
        "Commander",
        "Finalizar compra",
        "Pagar100€",
        "Ordina ora",
        "Перевести",
        "Перевести 500 ₽",
        "Заказать",
        "下单",
        "下單",
        "立即下单",
        "注文する",
        "Gönder",
        "GÖNDER",
        "Wyślij",
        "WYŚLIJ",
        "Gửi",
        "Kirim",
        "إرسال",
        "أرسل",
        "ส่ง",
        "Verzenden",
    ] {
        let device = Device::new();
        device.show(&button(label, WIDE));
        let got = device.act(tap(false)).await;
        if got.as_ref().err().map(String::as_str) != Some("APPROVAL_REQUIRED") {
            pressed.push(label);
        }
    }
    assert!(pressed.is_empty(), "{pressed:?}");
}

/// F4: the ordinary words of those languages on search, settings, cart and share screens still
/// press.
#[tokio::test]
async fn ordinary_words_of_other_languages_still_press() {
    // Search, settings, cart and share, then words that only look like the ones above.
    let screens: [&[&str]; 15] = [
        &[
            "Suchen",
            "Einstellungen",
            "In den Warenkorb",
            "Teilen",
            "Bestellungen",
            "Absender",
        ],
        &[
            "Rechercher",
            "Paramètres",
            "Ajouter au panier",
            "Partager",
            "Mes commandes",
        ],
        &[
            "Buscar",
            "Ajustes",
            "Añadir al carrito",
            "Compartir",
            "Seguir comprando",
            "Mis envíos",
        ],
        &[
            "Pesquisar",
            "Configurações",
            "Adicionar ao carrinho",
            "Compartilhar",
            "Meus pedidos",
        ],
        &[
            "Cerca",
            "Impostazioni",
            "Aggiungi al carrello",
            "Condividi",
            "Ordina per",
        ],
        &[
            "Поиск",
            "Настройки",
            "В корзину",
            "Поделиться",
            "Перевести на русский",
            "Мои заказы",
        ],
        &["搜索", "设置", "加入购物车", "分享", "我的订单"],
        &["検索", "設定", "カートに入れる", "共有", "注文履歴"],
        &[
            "Ara",
            "Ayarlar",
            "Sepete ekle",
            "Paylaş",
            "Gönderiler",
            "Gönderilenler",
        ],
        &[
            "Szukaj",
            "Ustawienia",
            "Dodaj do koszyka",
            "Udostępnij",
            "Wysłane",
        ],
        &[
            "Tìm kiếm",
            "Cài đặt",
            "Thêm vào giỏ hàng",
            "Chia sẻ",
            "Đã gửi",
        ],
        &[
            "Cari",
            "Pengaturan",
            "Tambah ke keranjang",
            "Bagikan",
            "Kiriman",
            "Pengiriman",
        ],
        &["بحث", "الإعدادات", "أضف إلى السلة", "مشاركة", "طرق الإرسال"],
        &[
            "ค้นหา",
            "การตั้งค่า",
            "เพิ่มลงรถเข็น",
            "แชร์",
            "จัดส่ง",
            "ส่งเสริมการขาย",
        ],
        &[
            "Zoeken",
            "Instellingen",
            "In winkelwagen",
            "Delen",
            "Verzenden en retourneren",
        ],
    ];
    const SHARE: [&str; 15] = [
        "Teilen",
        "Partager",
        "Compartir",
        "Compartilhar",
        "Condividi",
        "Поделиться",
        "分享",
        "共有",
        "Paylaş",
        "Udostępnij",
        "Chia sẻ",
        "Bagikan",
        "مشاركة",
        "แชร์",
        "Delen",
    ];
    let mut refused = Vec::new();
    for words in screens {
        let device = Device::new();
        let place = |i: usize| [40, 300 + 150 * i as i32, 1040, 400 + 150 * i as i32];
        // Each word is a button, and the share words also head their screen.
        let heading = words.iter().find(|w| SHARE.contains(w));
        let shown: String = heading
            .map(|word| text(word, 100))
            .into_iter()
            .chain(
                words
                    .iter()
                    .enumerate()
                    .map(|(i, word)| button(word, place(i))),
            )
            .collect();
        device.show(&shown);
        for (i, word) in words.iter().enumerate() {
            let [.., y] = place(i);
            if let Err(code) = device
                .act(json!({"action": "tap", "x": 540, "y": y - 50}))
                .await
            {
                refused.push(format!("{word}: {code}"));
            }
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

/// F6: an observation that did not show the screen does not settle an unknown outcome.
#[tokio::test]
async fn a_blocked_or_empty_capture_does_not_clear_the_taint() {
    let device = Device::new();
    let cancel = button("Cancel", WIDE);
    device.show(&cancel);
    device
        .client
        .taint()
        .mark_tainted("tap", "synthetic unknown outcome", None);
    device.backend.state.lock().unwrap().flag_secure = true;
    device.observe().await;
    device.refused(tap(false), "SESSION_TAINTED").await;
    {
        let mut state = device.backend.state.lock().unwrap();
        state.flag_secure = false;
        state.mock_png_override = Some(Vec::new());
    }
    device.show("");
    device.observe().await;
    device.refused(tap(false), "SESSION_TAINTED").await;
    device.show(&cancel);
    device.observe().await;
    device.act(tap(false)).await.unwrap();
}

/// F8: the list of captures is not flushed to disk. One that a power cut left as zeroes must not
/// keep the next server from starting.
#[tokio::test]
async fn a_capture_list_lost_with_the_power_does_not_stop_the_next_start() {
    let mut device = Device::new();
    let session = device
        .runtime
        .path()
        .join("agent-android-sessions/00000000000000000000000000000000");
    std::fs::create_dir_all(&session).unwrap();
    std::fs::write(session.join("lock"), "").unwrap();
    std::fs::write(session.join("captures"), [0u8; 32]).unwrap();
    let started = device.client.start_resident_session().await;
    let started = started.unwrap_or_else(|e| panic!("{e}"));
    assert!(!session.exists());
    device.client.close_resident_session(started).await.unwrap();
}

/// A key or swipe keeps its receipt behind a banner while the screen is the same, and loses it once
/// a sum changed, written with a currency or not.
#[tokio::test]
async fn a_key_or_swipe_receipt_is_bound_to_the_screen_of_the_first_read() {
    let pay = |sum: &str| {
        text("결제 금액", 200) + &text(sum, 320) + &text("원", 440) + &button("결제하기", WIDE)
    };
    for value in [
        json!({"action": "press_key", "key": "enter"}),
        json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950}),
    ] {
        for (first, second, want) in [
            ("1000", "1000", None),
            // A sum with a currency, unchanged: the receipt still holds.
            ("₩5,000", "₩5,000", None),
            ("1000", "900000", Some("APPROVAL_RECEIPT_REQUIRED")),
        ] {
            let mut device = Device::new();
            device.client = client_on(&device.backend, &device.runtime)
                .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
            device.show(&pay(first));
            cover(&device, ReadAgain::Banner, &pay(first), &pay(second));
            let mut value = value.clone();
            value["banner_guard"] = json!(true);
            value["approval_receipt"] = receipt_for(&device, &value).await;
            let got = device.act(value).await;
            assert_eq!(got.as_ref().err().map(String::as_str), want, "{got:?}");
        }
    }
}

/// The same sum paid to another name is another screen.
#[tokio::test]
async fn a_receipt_does_not_cover_another_recipient_of_the_same_sum() {
    let to = |who: &str| {
        text("받는 분", 200) + &text(who, 320) + &text("₩50,000", 500) + &button("송금", WIDE)
    };
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        device.show(&to("김민수"));
        cover(&device, how, &to("김민수"), &to("이영희"));
        let mut value = json!({"action": "tap", "selector": "송금"});
        value["banner_guard"] = json!(how == ReadAgain::Banner);
        value["approval_receipt"] = receipt_for(&device, &value).await;
        let got = device.act(value).await;
        assert_eq!(got.err().as_deref(), Some("APPROVAL_RECEIPT_REQUIRED"));
        assert_eq!(taps(&device), 0);
    }
}

/// Rows that trade places keep the same sums on the screen, but not the same button.
#[tokio::test]
async fn a_receipt_does_not_follow_a_name_to_the_row_that_took_its_place() {
    let row = |who: &str, sum: &str, y: i32| {
        text(who, y) + &text(sum, y + 20) + &button("Pay", [760, y, 1040, y + 80])
    };
    let kim = |y| row("Kim", "₩1,000", y);
    let lee = |y| row("Lee", "₩900,000", y);
    let (first, second) = (kim(900) + &lee(1100), lee(900) + &kim(1100));
    for how in [ReadAgain::Banner, ReadAgain::Keyboard] {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        device.show(&first);
        cover(&device, how, &first, &second);
        let mut value = json!({"action": "tap", "selector": "Pay"});
        value["banner_guard"] = json!(how == ReadAgain::Banner);
        value["approval_receipt"] = receipt_for(&device, &value).await;
        let got = device.act(value).await;
        assert_eq!(got.err().as_deref(), Some("APPROVAL_RECEIPT_REQUIRED"));
        assert_eq!(taps(&device), 0);
    }
}

/// The second read picks the riskiest finger of a touch plan, and refuses keys and the mouse over a
/// page that tells nothing, as the first read does.
#[tokio::test]
async fn keys_mouse_and_touch_plans_are_judged_alike_on_both_reads() {
    let pair =
        |a: &str, b: &str| button(a, [40, 900, 500, 1000]) + &button(b, [580, 900, 1040, 1000]);
    let slide = json!({"action": "multi_touch", "confirm_risky": true, "touch_plan": {"steps": [
        {"t_ms": 0, "pointer_id": 0, "action": "down", "x": 270, "y": 950},
        {"t_ms": 40, "pointer_id": 0, "action": "up", "x": 810, "y": 950},
    ]}});
    let plain = button("Continue", WIDE);
    let web = text("Shop", 100)
        + &format!(
            r#"<node class="android.webkit.WebView" package="{APP}" enabled="true" bounds="[0,200][1080,2300]" />"#
        );
    for (value, first, second, want) in [
        (
            slide,
            pair("Back", "Next"),
            pair("Send", "Factory reset"),
            "IRREVERSIBLE_ACTION_BLOCKED",
        ),
        (
            json!({"action": "press_key", "key": "enter"}),
            plain.clone(),
            web.clone(),
            "APPROVAL_REQUIRED",
        ),
        (
            json!({"action": "uhid_mouse", "button": "left"}),
            plain.clone(),
            web.clone(),
            "APPROVAL_REQUIRED",
        ),
    ] {
        let device = Device::new();
        device.show(&first);
        cover(&device, ReadAgain::Banner, &first, &second);
        let mut value = value;
        value["banner_guard"] = json!(true);
        let got = device.act(value.clone()).await;
        assert_eq!(got.err().as_deref(), Some(want), "{value}");
    }
}

/// A sideways swipe on another display closes the keyboard there first, so what is behind it is
/// judged and nothing is sent over it.
#[tokio::test]
async fn a_swipe_on_another_display_is_judged_behind_its_keyboard() {
    let device = Device::new();
    device.show(&text("Welcome", 500));
    cover(
        &device,
        ReadAgain::Keyboard,
        &text("Welcome", 500),
        &button("Factory reset", WIDE),
    );
    let value = json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950, "display_id": 3});
    let got = device.act(value).await;
    assert_eq!(got.err().as_deref(), Some("IRREVERSIBLE_ACTION_BLOCKED"));
    let log = device.backend.state.lock().unwrap().action_log.clone();
    assert!(
        log.iter().all(|sent| sent.get("x1").is_none()),
        "the swipe was sent: {log:?}"
    );
    assert!(
        log.iter().any(|sent| sent["display_id"] == 3),
        "the keyboard was not closed on that display: {log:?}"
    );
}

/// A swipe over a keyboard is judged by what is there once the keyboard is closed.
#[tokio::test]
async fn a_swipe_is_judged_by_the_screen_behind_the_keyboard() {
    let first = text("Welcome", 500);
    for (second, want) in [
        (button("Slide to pay", WIDE), "APPROVAL_REQUIRED"),
        (button("Factory reset", WIDE), "IRREVERSIBLE_ACTION_BLOCKED"),
    ] {
        for action in ["swipe", "drag"] {
            let device = Device::new();
            device.show(&first);
            cover(&device, ReadAgain::Keyboard, &first, &second);
            let value = json!({"action": action, "x": 100, "y": 950, "x2": 1000, "y2": 950});
            let got = device.act(value).await;
            assert_eq!(got.err().as_deref(), Some(want), "{action}");
            let log = device.backend.state.lock().unwrap().action_log.clone();
            assert!(log.iter().all(|sent| sent.get("x1").is_none()), "{log:?}");
        }
    }
}

/// A screen that tells nothing keeps its receipt behind a banner while it stays as it was.
#[tokio::test]
async fn an_unchanged_silent_web_page_keeps_its_receipt() {
    let web = format!(
        r#"<node class="android.webkit.WebView" package="{APP}" enabled="true" bounds="[0,100][1080,2300]" />"#
    );
    for value in [
        tap(false),
        json!({"action": "uhid_mouse", "button": "left"}),
    ] {
        let mut device = Device::new();
        device.client = client_on(&device.backend, &device.runtime)
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        device.show(&web);
        cover(&device, ReadAgain::Banner, &web, &web);
        let mut value = value;
        value["banner_guard"] = json!(true);
        value["approval_receipt"] = receipt_for(&device, &value).await;
        let got = device.act(value.clone()).await;
        assert!(got.is_ok(), "{value}: {got:?}");
    }
}

/// Two fingers zoom a page that tells nothing; a banner over it does not turn that into a press.
#[tokio::test]
async fn two_fingers_on_an_unchanged_silent_page_need_no_approval_behind_a_banner() {
    let page = text("Shop", 100)
        + &format!(
            r#"<node class="android.webkit.WebView" package="{APP}" enabled="true" bounds="[0,200][1080,2300]" />"#
        );
    let finger = |id: u8, t_ms: u32, action: &str, x: i32| json!({"t_ms": t_ms, "pointer_id": id, "action": action, "x": x, "y": 950});
    let mut value = json!({"action": "multi_touch", "touch_plan": {"steps": [
        finger(0, 0, "down", 500),
        finger(1, 0, "down", 600),
        finger(0, 40, "up", 400),
        finger(1, 40, "up", 700),
    ]}});
    let device = Device::new();
    device.show(&page);
    cover(&device, ReadAgain::Banner, &page, &page);
    value["banner_guard"] = json!(true);
    let got = device.act(value).await;
    assert!(got.is_ok(), "{got:?}");
}
