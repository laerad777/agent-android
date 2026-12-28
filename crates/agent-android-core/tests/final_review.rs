//! Independent approval contract: use live UI through the service, an actual receipt, and count dispatches.
use agent_android_core::approval::masked_screen;
use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend};
use std::sync::Arc;
use tempfile::TempDir;

const APP: &str = "com.synthetic.finalreview";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    dir: TempDir,
}

impl Device {
    fn new() -> Self {
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let dir = TempDir::new().unwrap();
        let client = AndroidClient::with_backend(backend.clone(), Some("SYNTH-FINAL".into()), true, false, false, None, dir.path().to_owned())
            .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        Self { client, backend, dir }
    }
    fn show(&self, xml: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml = Some(format!("<hierarchy>{xml}</hierarchy>"));
    }
    fn presses(&self) -> usize {
        self.backend.state.lock().unwrap().action_log.iter().filter(|a| a.get("double_tap").is_some()).count()
    }
    fn approve(&self, card: &str) -> ApprovalReceipt {
        let broker = self.client.approval_broker();
        broker.decide(card, ApprovalDecisionKind::AllowOnce, "operator", None).unwrap();
        broker.issue_receipt_for_card(card, APP, 0).unwrap()
    }
    fn persisted(&self) -> String {
        let value: serde_json::Value = serde_json::from_slice(&std::fs::read(self.dir.path().join("approvals.json")).unwrap()).unwrap();
        let summaries = value["cards"].as_object().unwrap().values().filter_map(|card| card["summary"].as_str());
        let screens = value["shown_screens"].as_object().unwrap().values().filter_map(|screen| screen.as_array()).flatten().filter_map(|line| line.as_str());
        summaries.chain(screens.flat_map(|line| line.split('\u{1f}').enumerate().filter_map(|(index, text)| matches!(index, 0 | 1 | 4).then_some(text))))
            .collect::<Vec<_>>().join("\n")
    }
}

fn node(class: &str, pkg: &str, bounds: &str, attributes: &str) -> String {
    format!(r#"<node class="android.widget.{class}" package="{pkg}" enabled="true" bounds="{bounds}" {attributes}/>"#)
}

fn content(kind: &str, label: &str) -> String {
    let field = match kind { "desc" | "bar-clock-desc" | "pwdesc" => "content-desc", "state" | "pwstate" => "state-description", _ => "text" };
    let mut attrs = format!(r#"{field}="{label}""#);
    let mut class = "TextView";
    let mut pkg = APP;
    let mut bounds = "[40,240][650,330]";
    match kind {
        "target" => { class = "Button"; bounds = "[40,900][1040,1000]"; attrs.push_str(r#" clickable="true""#); }
        "control" | "seek-option" => attrs.push_str(r#" clickable="true""#),
        "bar-clock" | "bar-clock-desc" | "bar-battery" | "bar-notice" => {
            pkg = "com.android.systemui";
            bounds = "[20,0][200,60]";
            let id = match kind { "bar-battery" => "battery", "bar-notice" => "notification_text", _ => "clock" };
            attrs.push_str(&format!(r#" resource-id="com.android.systemui:id/{id}" window-bounds="[0,0][1080,70]""#));
            if kind == "bar-clock-desc" { attrs.push_str(r#" text="4:35""#); }
        }
        "pwdesc" | "pwstate" => { class = "EditText"; attrs.push_str(r#" password="true""#); }
        _ => {}
    }
    if matches!(kind, "seek" | "seek-option") { class = "SeekBar"; }
    node(class, pkg, bounds, &attrs)
}

#[tokio::test]
async fn receipt_is_single_use_across_callers_and_restart() {
    let device = Device::new();
    device.show(&content("target", "Transfer funds"));
    let client_at = |serial: &str| AndroidClient::with_backend(device.backend.clone(), Some(serial.into()), true, false, false, None, device.dir.path().to_owned())
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
    for field in ["action", "package", "display", "device"] {
        let mut action = request();
        let card = approve_id(&device.client.act(&action).await.unwrap_err());
        action.approval_receipt = Some(device.approve(&card));
        let result = match field {
            "action" => { action.x = Some(615.0); device.client.act(&action).await }
            "package" => {
                device.backend.state.lock().unwrap().foreground_package = "com.synthetic.other".into();
                let result = device.client.act(&action).await;
                device.backend.state.lock().unwrap().foreground_package = APP.into();
                result
            }
            "display" => { action.display_id = Some(7); device.client.act(&action).await }
            "device" => client_at("OTHER-SYNTHETIC").act(&action).await,
            _ => unreachable!(),
        };
        assert!(result.is_err(), "{field}");
        assert_eq!(device.presses(), 0, "{field}");
    }
    let mut action = request();
    let card = approve_id(&device.client.act(&action).await.unwrap_err());
    action.approval_receipt = Some(device.approve(&card));
    let first = client_at("SYNTH-FINAL");
    let second = client_at("SYNTH-FINAL");
    let (a, b) = tokio::join!(first.act(&action), second.act(&action));
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert_eq!(device.presses(), 1);
    drop((first, second));
    assert!(client_at("SYNTH-FINAL").act(&action).await.is_err());
    assert_eq!(device.presses(), 1);
}

fn request() -> AndroidAction {
    AndroidAction { action: "tap".into(), x: Some(610.0), y: Some(940.0), session_key: Some("final-review".into()), ..Default::default() }
}

fn approve_id(error: &agent_android_core::CoreError) -> String {
    error.to_json_envelope()["details"]["card_id"].as_str().unwrap_or_else(|| panic!("No card: {}", error.code())).to_string()
}

#[tokio::test]
async fn independent_approval_screen_changes() {
    let mut failures = Vec::new();
    for line in include_str!("final_review_screens.tsv").lines().filter(|s| !s.starts_with('#')) {
        let [case, wanted, kind, before, after]: [&str; 5] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let device = Device::new();
        let screen = |text| {
            let element = content(kind, text);
            if kind == "target" { element } else { element + &content("target", "Transfer funds") }
        };
        let mut action = request();
        device.show(&screen(before));
        let first = device.client.act(&action).await.unwrap_err();
        action.approval_receipt = Some(device.approve(&approve_id(&first)));
        device.show(&screen(after));
        let result = device.client.act(&action).await;
        let actual = device.presses();
        if wanted == "ask" && (result.as_ref().err().is_none_or(|error| error.code() != "APPROVAL_RECEIPT_REQUIRED") || actual != 0)
            || wanted == "press" && (result.is_err() || actual != 1) {
            failures.push(format!("{case}: wanted {wanted}, saw {}, {actual} dispatch(es)", result.as_ref().err().map_or("success", |e| e.code())));
        }
    }
    // Outcomes are checked against table entries, not against the normalizer's digest.
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn independent_masks_cover_the_persisted_card_and_screen() {
    let mut failures = Vec::new();
    for line in include_str!("final_review_masks.tsv").lines().filter(|s| !s.starts_with('#')) {
        let [case, cue, payload, forbidden]: [&str; 4] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let device = Device::new();
        let mut state = content("text", cue);
        let mut lines = vec![cue.to_string()];
        let split = if matches!(case, "Split boxes" | "Split boxes interrupted" | "Split desc old focus") { payload.split('/').collect() } else { vec![payload] };
        for (i, item) in split.into_iter().enumerate() {
            let (kind, text) = item.strip_prefix("[[").and_then(|s| s.split_once("]]" )).unwrap_or(("text", item));
            let y = 340 + 100 * i;
            state.push_str(&content(kind, text).replace("[40,240][650,330]", &format!("[40,{y}][650,{}]", y + 90)));
            lines.push(match kind {
                "desc" => format!("\u{1f}{text}"),
                "state" => format!("\u{1f}\u{1f}0\u{1f}\u{1f}state: {text}"),
                "pwdesc" => format!("\u{1f}{text}\u{1f}0\u{1f}\u{1f}password field"),
                "pwstate" => format!("\u{1f}\u{1f}0\u{1f}\u{1f}password field state: {text}"),
                _ => text.into(),
            });
        }
        device.show(&(state + &content("target", "Transfer funds")));
        let error = device.client.act(&request()).await.unwrap_err();
        assert_eq!(error.code(), "APPROVAL_RECEIPT_REQUIRED", "{case}");
        let persisted = device.persisted();
        let plain = masked_screen(&lines).join("\n");
        let card = device.client.approval_broker().get_card(&approve_id(&error)).unwrap();
        if forbidden == "-" {
            if !persisted.contains(payload) { failures.push(format!("{case}: lost useful value")); }
            continue;
        }
        let forbidden: Vec<_> = forbidden.split('/').collect();
        // Opaque card IDs/digests and numeric expiry timestamps can coincidentally
        // contain a short synthetic code. Inspect only the human-facing error text.
        let human_error = error.to_string().replace(&card.card_id, "<card>");
        for (which, surface) in [("persisted file", persisted), ("card error", human_error), ("card summary", card.summary), ("mask", plain)] {
            if forbidden.iter().any(|token| surface.contains(token)) { failures.push(format!("{case}: exposed in {which}")); }
        }
        assert_eq!(device.presses(), 0, "{case}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
