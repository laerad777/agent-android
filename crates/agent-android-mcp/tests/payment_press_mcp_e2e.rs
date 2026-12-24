#![forbid(unsafe_code)]
//! MCP tools must not press a payment or authentication control unapproved.

use std::sync::Arc;

use agent_android_core::{AndroidClient, MockAndroidBackend};
use agent_android_mcp::{McpServer, SchemaProfile};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Server {
    mcp: McpServer,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

fn server(label: &str) -> Server {
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.foreground_package = "com.example.shop".to_string();
        state.custom_ax_xml = Some(format!(
            r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">
            <node text="고객센터" class="android.widget.TextView" package="com.example.shop" bounds="[40,2200][1040,2300]"/>
            <node text="{label}" class="android.widget.Button" package="com.example.shop" clickable="true" enabled="true" focused="true" bounds="[40,900][1040,1100]"/>
            </node></hierarchy>"#
        ));
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some("SYNTH-MCP-1".to_string()),
        true,
        true,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    Server {
        mcp: McpServer::new(Arc::new(client), "android_", None, SchemaProfile::Gemini),
        backend,
        _runtime: runtime,
    }
}

fn presses() -> Vec<(&'static str, Value)> {
    vec![
        ("android_act", json!({ "action": "tap", "x": 540, "y": 1000 })),
        (
            "android_act",
            json!({ "action": "tap", "x": 540, "y": 1000, "label": "닫기" }),
        ),
        ("android_act", json!({ "action": "tap", "selector": "role=button" })),
        ("android_act", json!({ "action": "press_key", "key": "ENTER" })),
        (
            "android_act",
            json!({ "action": "swipe", "x": 100, "y": 1000, "x2": 1000, "y2": 1000 }),
        ),
        ("android_act", json!({ "action": "uhid_mouse", "buttons": 1 })),
        (
            "android_batch",
            json!({ "steps": [{ "action": "tap", "x": 540, "y": 1000 }] }),
        ),
        ("android_otg", json!({ "action": "tap", "x": 16383, "y": 13653 })),
        ("android_otg", json!({ "action": "mouse", "buttons": 1 })),
        ("android_otg", json!({ "action": "key", "text": "ENTER" })),
        (
            "android_script",
            json!({ "code": "android.tap({ x: 540, y: 1000 });" }),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_stop_for_approval_on_payment_and_auth_controls() {
    for label in ["Checkout", "입금", "Face ID", "2FA", "구매하기"] {
        for (tool, args) in presses() {
            let server = server(label);
            let reply = server.mcp.call_tool(tool, args.clone()).await;
            let text = reply["content"][0]["text"].as_str().unwrap_or_default();
            assert!(text.contains("APPROVAL_REQUIRED"), "{label} {tool} {args}: {text}");
            assert!(
                server.backend.state.lock().unwrap().action_log.is_empty(),
                "{label} {tool} {args} reached the device"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_press_ordinary_controls_and_approved_payment_controls() {
    for (tool, args) in presses() {
        let server = server("장바구니");
        let reply = server.mcp.call_tool(tool, args.clone()).await;
        assert_eq!(reply["isError"], false, "{tool} {args}: {reply}");
    }
    let server = server("Checkout");
    let reply = server
        .mcp
        .call_tool(
            "android_act",
            json!({ "action": "tap", "x": 540, "y": 1000, "confirm_risky": true }),
        )
        .await;
    assert_eq!(reply["isError"], false, "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_say_when_the_screen_could_not_be_read_and_go_on_once_approved() {
    for (tool, args) in presses() {
        // A selector has nothing to match, and a script passes the flag itself.
        if args.get("selector").is_some() || tool == "android_script" {
            continue;
        }
        let server = server("장바구니");
        server.backend.state.lock().unwrap().mock_ax_fail = true;
        let reply = server.mcp.call_tool(tool, args.clone()).await;
        let text = reply["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.contains("APPROVAL_REQUIRED"), "{tool} {args}: {text}");
        assert!(text.contains("could not be read"), "{tool} {args}: {text}");
        assert!(server.backend.state.lock().unwrap().action_log.is_empty(), "{tool} {args}");

        let mut approved = args.clone();
        if tool == "android_batch" {
            approved["steps"][0]["confirm_risky"] = json!(true);
        } else {
            approved["confirm_risky"] = json!(true);
        }
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let reply = server.mcp.call_tool(tool, approved).await;
        assert_eq!(reply["isError"], false, "{tool} {args}: {reply}");
    }
}
