//! Malformed or hostile accessibility dumps must parse or fail cleanly.

use std::time::{Duration, Instant};

use agent_android_protocol::{
    AxBounds, parse_bounds, parse_helper_ax_dump, parse_uiautomator_dump,
};
use serde_json::json;

#[test]
fn extreme_bounds_do_not_overflow() {
    let full = parse_bounds("[-2147483648,-2147483648][2147483647,2147483647]").unwrap();
    assert_eq!(full.width, i32::MAX);

    let far = AxBounds::new(i32::MAX - 1, i32::MAX - 1, i32::MAX, i32::MAX);
    assert_eq!(far.center(), (i32::MAX, i32::MAX));
    assert!(!far.contains(&AxBounds::new(i32::MIN, i32::MIN, 1, 1), 10));

    let low = AxBounds::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX);
    let wide = AxBounds::new(-2, -2, i32::MAX, i32::MAX);
    assert!(low.iou(&wide) < 1e-9);
    assert_eq!(full.iou(&full), 1.0);
}

#[test]
fn helper_dump_with_maximum_depth_does_not_overflow() {
    let dump = parse_helper_ax_dump(
        &json!({ "ok": true, "nodes": [
            { "class_name": "android.view.View", "clickable": true, "depth": u64::MAX, "bounds": { "x": 0, "y": 0, "width": 10, "height": 10 } },
            { "class_name": "android.widget.Button", "text": "x", "depth": 0, "bounds": { "x": 0, "y": 0, "width": 5, "height": 5 } }
        ]}),
        false,
        true,
    )
    .unwrap();
    assert_eq!(dump.nodes.len(), 2);
}

#[test]
fn quotes_and_tags_inside_xml_comments_are_ignored() {
    let xml = r#"<hierarchy><!-- don't <node text="ghost" bounds="[0,0][9,9]"/> --><node text="OK" class="android.widget.Button" bounds="[0,0][10,10]"/><node text="Next" class="android.widget.Button" bounds="[0,20][10,30]"/></hierarchy>"#;
    let dump = parse_uiautomator_dump(xml, false, true).unwrap();
    let texts: Vec<_> = dump.nodes.iter().map(|n| n.text.as_str()).collect();
    assert_eq!(texts, ["OK", "Next"]);

    let unclosed = r#"<hierarchy><!-- <node text="OK" bounds="[0,0][10,10]"/></hierarchy>"#;
    assert_eq!(
        parse_uiautomator_dump(unclosed, false, true)
            .unwrap_err()
            .code(),
        "AX_ERROR"
    );
}

#[test]
fn stray_ampersands_keep_later_entities_and_stay_linear() {
    let node = |text: &str| {
        format!(r#"<hierarchy><node text="{text}" class="android.widget.TextView" bounds="[0,0][10,10]"/></hierarchy>"#)
    };
    let dump = parse_uiautomator_dump(&node("A & B &amp; C &#48148;"), false, true).unwrap();
    assert_eq!(dump.nodes[0].text, "A & B & C 바");

    let started = Instant::now();
    parse_uiautomator_dump(&node(&"&".repeat(400_000)), false, true).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
}
