#![forbid(unsafe_code)]

use std::sync::Arc;

use agent_android_core::AndroidClient;
use agent_android_mcp::{McpServer, SchemaProfile};
use serde_json::{Value, json};
use tempfile::TempDir;

#[tokio::test]
async fn mcp_safety_kernel_tools_and_resources_e2e() {
    let tmp = TempDir::new().unwrap();

    // 1. Read-only server (allow_control = false)
    let ro_client = Arc::new(AndroidClient::mock(false, true, false, None, Some(tmp.path())));
    let ro_srv = McpServer::new(ro_client, "android_", None, SchemaProfile::Gemini);

    let list_resp: Value = ro_srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 47);

    let res_list: Value = ro_srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}"#)
        .await
        .unwrap();
    assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 3);

    // 2. android_mux_lease acquire denied on read-only server (CONTROL_DISABLED)
    let mux_denied = ro_srv
        .call_tool(
            "android_mux_lease",
            json!({ "operation": "acquire", "serial": "SYNTH-A" }),
        )
        .await;
    assert_eq!(mux_denied["isError"], true);
    let err_txt = mux_denied["content"][0]["text"].as_str().unwrap();
    assert!(err_txt.contains("CONTROL_DISABLED"), "got: {err_txt}");

    // 3. android_screen_guard halts on human verification / CAPTCHA (regression for item287-policy-human-halt)
    let guard_halt = ro_srv
        .call_tool(
            "android_screen_guard",
            json!({ "signals": ["Verify you are human", "CAPTCHA"] }),
        )
        .await;
    assert_eq!(guard_halt["isError"], true);
    let guard_txt = guard_halt["content"][0]["text"].as_str().unwrap();
    assert!(guard_txt.contains("HALT_HUMAN_REQUIRED"), "got: {guard_txt}");

    // 4. android_screen_diff rejects redact: false and redacts PII when redact: true
    let opt_out = ro_srv
        .call_tool(
            "android_screen_diff",
            json!({
                "before_json": { "text": "a" },
                "after_json": { "text": "b" },
                "redact": false
            }),
        )
        .await;
    assert_eq!(opt_out["isError"], true);
    assert!(opt_out["content"][0]["text"].as_str().unwrap().contains("REDACTION_REQUIRED"));

    let diff_ok = ro_srv
        .call_tool(
            "android_screen_diff",
            json!({
                "before_json": { "text": "Order 60249-9434-7809" },
                "after_json": { "text": "Order 60249-9434-7809 Phone 010-9876-5432" },
                "guard": false,
                "redact": true
            }),
        )
        .await;
    assert_eq!(diff_ok["isError"], false);
    let diff_txt = diff_ok["content"][0]["text"].as_str().unwrap();
    assert!(diff_txt.contains("60249-9434-7809"), "diff_txt: {diff_txt}");
    assert!(!diff_txt.contains("010-9876-5432"), "diff_txt: {diff_txt}");

    // 5. android_action_guard blocks A-B-A-B alternating loop
    let ag_block = ro_srv
        .call_tool(
            "android_action_guard",
            json!({
                "screen": { "package": "com.example.shop", "labels": [] },
                "events": [
                    { "sequence": 1, "timestamp_ms": 100, "kind": "tap", "x": 10, "y": 20 },
                    { "sequence": 2, "timestamp_ms": 200, "kind": "tap", "x": 90, "y": 90 },
                    { "sequence": 3, "timestamp_ms": 300, "kind": "tap", "x": 10, "y": 20 },
                    { "sequence": 4, "timestamp_ms": 400, "kind": "tap", "x": 90, "y": 90 },
                    { "sequence": 5, "timestamp_ms": 500, "kind": "tap", "x": 10, "y": 20 },
                    { "sequence": 6, "timestamp_ms": 600, "kind": "tap", "x": 90, "y": 90 }
                ]
            }),
        )
        .await;
    assert_eq!(ag_block["isError"], true);

    // 6. android_purchase_preflight exact won allows, ±1 won blocks, unknown secret field rejected without echoing
    let pp_ok = ro_srv
        .call_tool(
            "android_purchase_preflight",
            json!({
                "target_amount_won": 149000,
                "ui_pay_button_after_discount_won": 149000,
                "buyer_id": "owner",
                "device_serial": "S21-SYNTH",
                "card_last4": "9905",
                "card_label": "현대카드",
                "safe_number_checked": true,
                "quantity": 1,
                "expected_quantity": 1,
                "selected_option": "Black",
                "expected_option": "Black",
                "campaign_id": "camp-1",
                "sku_option": "sku-1",
                "line_seq": 1
            }),
        )
        .await;
    assert_eq!(pp_ok["isError"], false, "pp_ok: {pp_ok}");

    let pp_bad = ro_srv
        .call_tool(
            "android_purchase_preflight",
            json!({
                "target_amount_won": 149000,
                "ui_pay_button_after_discount_won": 149001,
                "buyer_id": "owner",
                "device_serial": "S21-SYNTH",
                "card_last4": "9905",
                "card_label": "현대카드",
                "safe_number_checked": true,
                "quantity": 1,
                "expected_quantity": 1,
                "selected_option": "Black",
                "expected_option": "Black",
                "campaign_id": "camp-1",
                "sku_option": "sku-1",
                "line_seq": 2,
                "raw_secret": "SUPER_SECRET_DO_NOT_ECHO"
            }),
        )
        .await;
    assert_eq!(pp_bad["isError"], true);
    assert!(!pp_bad["content"][0]["text"].as_str().unwrap().contains("SUPER_SECRET_DO_NOT_ECHO"));

    // 7. Read-only resources: mux/status and safety/audit-ring
    let mux_res: Value = ro_srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"agent-android://mux/status"}}"#)
        .await
        .unwrap();
    assert_eq!(mux_res["result"]["contents"][0]["uri"], "agent-android://mux/status");

    let audit_res: Value = ro_srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"agent-android://safety/audit-ring"}}"#)
        .await
        .unwrap();
    let entries: Value = serde_json::from_str(
        audit_res["result"]["contents"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert!(!entries.as_array().unwrap().is_empty());
}
