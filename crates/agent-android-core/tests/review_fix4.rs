//! Findings of the fix4 review, and what only the merge of fix4 (secret masking) and fix6 (press
//! gate) can get wrong. All screens are synthetic and run on the mock backend.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::{
    AndroidAction, AndroidClient, FillSecretRequest, InMemorySecretProvider, MockAndroidBackend,
    ObserveOptions,
};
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

impl Device {
    fn new() -> Self {
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let runtime = TempDir::new().unwrap();
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("REVIEW-FIX4".into()),
            true,
            false,
            false,
            None,
            runtime.path().to_path_buf(),
        );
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
