//! Frame pixel diffing (status-bar aware), Myers canonical AX tree diff (`+`/`-`/context),
//! and 2-tier AX stability settling (`full` exact vs `struct` skeleton).

use std::collections::HashSet;

use image::imageops::FilterType;
use serde::{Deserialize, Serialize};

use crate::error::VisionResult;
use crate::ocr::UiElement;

/// Compute normalized pixel change ratio in `[0.0, 1.0]` between two PNG frames,
/// optionally ignoring the top status bar band (`ignore_top_ratio`, e.g. `0.06`).
pub fn frame_diff_ratio(
    png_a: &[u8],
    png_b: &[u8],
    ignore_top_ratio: f64,
    pixel_delta_threshold: u8,
) -> VisionResult<f64> {
    let a = image::load_from_memory(png_a)?
        .resize_exact(160, 320, FilterType::Nearest)
        .to_rgb8();
    let b = image::load_from_memory(png_b)?
        .resize_exact(160, 320, FilterType::Nearest)
        .to_rgb8();

    let start_y = ((320.0 * ignore_top_ratio.clamp(0.0, 0.5)).round() as u32).min(319);
    let mut changed = 0u64;
    let mut total = 0u64;
    for y in start_y..320 {
        for x in 0..160 {
            let pa = a.get_pixel(x, y);
            let pb = b.get_pixel(x, y);
            let diff = pa[0]
                .abs_diff(pb[0])
                .max(pa[1].abs_diff(pb[1]))
                .max(pa[2].abs_diff(pb[2]));
            if diff > pixel_delta_threshold {
                changed += 1;
            }
            total += 1;
        }
    }
    if total == 0 {
        Ok(0.0)
    } else {
        Ok(((changed as f64 / total as f64) * 10_000.0).round() / 10_000.0)
    }
}

/// Escape terminal control characters so untrusted on-screen text cannot inject ANSI escapes.
fn escape_line_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Canonical comparable key for an element capturing role, label, resource_id, state markers,
/// and quantized bounds bucket (so state-only or geometry changes always register in diffs).
pub fn canonical_element_key(el: &UiElement) -> String {
    let label = escape_line_text(el.label.trim());
    let rid = el.resource_id.as_deref().unwrap_or("");
    let bx = (el.bounds.x / 16) * 16;
    let by = (el.bounds.y / 16) * 16;
    let bw = (el.bounds.width / 16) * 16;
    let bh = (el.bounds.height / 16) * 16;
    let flags = format!(
        "{}{}{}{}{}",
        if el.clickable { "C" } else { "-" },
        if el.enabled { "E" } else { "-" },
        if el.focused { "F" } else { "-" },
        if el.selected { "S" } else { "-" },
        if el.checked { "K" } else { "-" }
    );
    format!(
        "{} \"{}\" id={} [{}] @({},{},{},{})",
        el.role, label, rid, flags, bx, by, bw, bh
    )
}

/// Structural skeleton signature (ignoring live ticking label text) for 2-tier AX settle.
pub fn structural_skeleton_key(el: &UiElement) -> String {
    let rid = el.resource_id.as_deref().unwrap_or("");
    let bx = (el.bounds.x / 24) * 24;
    let by = (el.bounds.y / 24) * 24;
    format!(
        "{} id={} clickable={} @({},{})",
        el.role, rid, el.clickable, bx, by
    )
}

/// Returns `true` when two element snapshots match identically on structure (ignoring ticking text).
pub fn structural_skeleton_equal(prev: &[UiElement], curr: &[UiElement]) -> bool {
    if prev.len() != curr.len() {
        return false;
    }
    prev.iter()
        .zip(curr.iter())
        .all(|(a, b)| structural_skeleton_key(a) == structural_skeleton_key(b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp {
    Equal,
    Delete,
    Insert,
}

/// Deterministic Myers-style LCS diff over two slices of canonical lines (bounded DP for O(NM)
/// simplicity & exact minimal edit script on UI trees up to 512 elements, with set fallback above).
fn compute_line_diff(prev: &[String], curr: &[String]) -> Vec<(DiffOp, usize)> {
    let n = prev.len();
    let m = curr.len();
    if !matches!(n.checked_mul(m), Some(p) if p <= 250_000) {
        let prev_set: HashSet<&str> = prev.iter().map(String::as_str).collect();
        let curr_set: HashSet<&str> = curr.iter().map(String::as_str).collect();
        let mut ops = Vec::with_capacity(n + m);
        for (i, line) in prev.iter().enumerate() {
            if !curr_set.contains(line.as_str()) {
                ops.push((DiffOp::Delete, i));
            }
        }
        for (j, line) in curr.iter().enumerate() {
            if prev_set.contains(line.as_str()) {
                ops.push((DiffOp::Equal, j));
            } else {
                ops.push((DiffOp::Insert, j));
            }
        }
        return ops;
    }

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if prev[i] == curr[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if prev[i] == curr[j] {
            ops.push((DiffOp::Equal, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push((DiffOp::Delete, i));
            i += 1;
        } else {
            ops.push((DiffOp::Insert, j));
            j += 1;
        }
    }
    while i < n {
        ops.push((DiffOp::Delete, i));
        i += 1;
    }
    while j < m {
        ops.push((DiffOp::Insert, j));
        j += 1;
    }
    ops
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObservationDiff {
    pub screen_changed: bool,
    pub added_labels: Vec<String>,
    pub removed_labels: Vec<String>,
    pub previous_count: usize,
    pub current_count: usize,
    pub additions: usize,
    pub removals: usize,
    pub unchanged: usize,
    /// Compact Myers diff lines (`+ @eN ...`, `- ...`, with 1-line context window).
    pub diff_lines: Vec<String>,
}

/// Package name of the Android system UI (status bar / navigation bar chrome).
pub const SYSTEMUI_PACKAGE: &str = "com.android.systemui";
/// Top fraction of the screen height treated as status-bar chrome.
pub const CHROME_TOP_RATIO: f64 = 0.05;
/// Bottom fraction of the screen height treated as navigation-bar chrome.
pub const CHROME_BOTTOM_RATIO: f64 = 0.035;

/// `true` when `el` is `com.android.systemui` chrome: its vertical center lies in the top
/// [`CHROME_TOP_RATIO`] or bottom [`CHROME_BOTTOM_RATIO`] band of a `screen_height`-tall screen
/// and it is no taller than twice that band (so full-screen shade/overlay windows are *not*
/// chrome). Elements without a package are never chrome. `screen_height <= 0` disables filtering.
pub fn is_systemui_chrome(el: &UiElement, screen_height: i32) -> bool {
    if screen_height <= 0 || el.package.as_deref() != Some(SYSTEMUI_PACKAGE) {
        return false;
    }
    let h = f64::from(screen_height);
    let top_band = h * CHROME_TOP_RATIO;
    let bottom_band = h * CHROME_BOTTOM_RATIO;
    let cy = f64::from(el.bounds.y) + f64::from(el.bounds.height) / 2.0;
    let height = f64::from(el.bounds.height);
    (cy < top_band && height <= top_band * 2.0)
        || (cy >= h - bottom_band && height <= bottom_band * 2.0)
}

/// Drop `com.android.systemui` status/navigation bar chrome (clock, battery, nav buttons) so
/// ticking chrome never registers as a screen change.
pub fn filter_systemui_chrome(elements: &[UiElement], screen_height: i32) -> Vec<UiElement> {
    elements
        .iter()
        .filter(|e| !is_systemui_chrome(e, screen_height))
        .cloned()
        .collect()
}

/// [`diff_elements`] after removing `com.android.systemui` chrome bands from both snapshots.
pub fn diff_elements_ignoring_chrome(
    prev: &[UiElement],
    curr: &[UiElement],
    screen_height: i32,
) -> ObservationDiff {
    diff_elements(
        &filter_systemui_chrome(prev, screen_height),
        &filter_systemui_chrome(curr, screen_height),
    )
}

/// [`structural_skeleton_equal`] after removing `com.android.systemui` chrome bands.
pub fn structural_skeleton_equal_ignoring_chrome(
    prev: &[UiElement],
    curr: &[UiElement],
    screen_height: i32,
) -> bool {
    structural_skeleton_equal(
        &filter_systemui_chrome(prev, screen_height),
        &filter_systemui_chrome(curr, screen_height),
    )
}

/// Compute a structured Myers canonical tree diff + label summary between consecutive snapshots.
pub fn diff_elements(prev: &[UiElement], curr: &[UiElement]) -> ObservationDiff {
    let prev_keys: Vec<String> = prev.iter().map(canonical_element_key).collect();
    let curr_keys: Vec<String> = curr.iter().map(canonical_element_key).collect();
    let ops = compute_line_diff(&prev_keys, &curr_keys);

    let mut additions = 0usize;
    let mut removals = 0usize;
    let mut unchanged = 0usize;
    for &(op, _) in &ops {
        match op {
            DiffOp::Insert => additions += 1,
            DiffOp::Delete => removals += 1,
            DiffOp::Equal => unchanged += 1,
        }
    }

    // Apply 1-line context window around changed entries for compact LLM output.
    let mut keep = vec![false; ops.len()];
    for (idx, &(op, _)) in ops.iter().enumerate() {
        if op != DiffOp::Equal {
            keep[idx] = true;
            if idx > 0 {
                keep[idx - 1] = true;
            }
            if idx + 1 < ops.len() {
                keep[idx + 1] = true;
            }
        }
    }

    let mut diff_lines = Vec::new();
    let mut last_kept = None::<usize>;
    for (idx, &(op, pos)) in ops.iter().enumerate() {
        if !keep[idx] {
            continue;
        }
        if let Some(prev_idx) = last_kept {
            if idx > prev_idx + 1 {
                diff_lines.push("...".to_string());
            }
        }
        last_kept = Some(idx);
        match op {
            DiffOp::Equal => {
                let el = &curr[pos];
                diff_lines.push(format!(
                    "  {} {} \"{}\"",
                    el.element_ref,
                    el.role,
                    escape_line_text(el.label.trim())
                ));
            }
            DiffOp::Insert => {
                let el = &curr[pos];
                diff_lines.push(format!(
                    "+ {} {} \"{}\"",
                    el.element_ref,
                    el.role,
                    escape_line_text(el.label.trim())
                ));
            }
            DiffOp::Delete => {
                let el = &prev[pos];
                diff_lines.push(format!(
                    "- {} \"{}\"",
                    el.role,
                    escape_line_text(el.label.trim())
                ));
            }
        }
    }

    let prev_set: HashSet<&str> = prev
        .iter()
        .map(|e| e.label.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let curr_set: HashSet<&str> = curr
        .iter()
        .map(|e| e.label.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let mut added: Vec<String> = curr_set
        .difference(&prev_set)
        .map(|s| (*s).to_string())
        .collect();
    let mut removed: Vec<String> = prev_set
        .difference(&curr_set)
        .map(|s| (*s).to_string())
        .collect();
    added.sort();
    removed.sort();

    let screen_changed = additions > 0 || removals > 0;
    ObservationDiff {
        screen_changed,
        added_labels: added,
        removed_labels: removed,
        previous_count: prev.len(),
        current_count: curr.len(),
        additions,
        removals,
        unchanged,
        diff_lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocr::BBox;

    fn mk(r: &str, role: &str, label: &str, enabled: bool) -> UiElement {
        UiElement {
            element_ref: r.into(),
            label: label.into(),
            role: role.into(),
            source: "ax".into(),
            center: (100, 100),
            bounds: BBox::new(50, 50, 100, 100),
            resource_id: None,
            package: None,
            clickable: true,
            enabled,
            confidence: None,
            focused: false,
            selected: false,
            checked: false,
        }
    }

    #[test]
    fn myers_diff_detects_insertions_deletions_and_state_changes() {
        let prev = vec![
            mk("@e1", "button", "Wi-Fi", true),
            mk("@e2", "button", "Bluetooth", true),
        ];
        let curr = vec![
            mk("@e1", "button", "Wi-Fi", false), // state change only!
            mk("@e2", "button", "Bluetooth", true),
            mk("@e3", "button", "Display", true),
        ];
        let d = diff_elements(&prev, &curr);
        assert!(d.screen_changed);
        assert_eq!(d.additions, 2);
        assert_eq!(d.removals, 1);
        assert_eq!(d.unchanged, 1);
        assert!(
            d.diff_lines
                .iter()
                .any(|l| l.starts_with("+ @e3 button \"Display\""))
        );
        assert!(
            d.diff_lines
                .iter()
                .any(|l| l.starts_with("- button \"Wi-Fi\""))
        );
    }

    #[test]
    fn structural_skeleton_ignores_ticking_text() {
        let a = vec![mk("@e1", "text", "12:00:01", true)];
        let b = vec![mk("@e1", "text", "12:00:02", true)];
        assert!(structural_skeleton_equal(&a, &b));
    }

    fn chrome(label: &str, y: i32, h: i32, pkg: &str) -> UiElement {
        let mut e = mk("@e9", "text", label, true);
        e.bounds = BBox::new(0, y, 200, h);
        e.package = Some(pkg.into());
        e
    }

    #[test]
    fn diff_registers_focus_selected_and_checked_transitions() {
        let base = mk("@e1", "checkbox", "Wi-Fi", true);
        for (name, mutate) in [
            (
                "focused",
                (|e: &mut UiElement| e.focused = true) as fn(&mut UiElement),
            ),
            ("selected", |e: &mut UiElement| e.selected = true),
            ("checked", |e: &mut UiElement| e.checked = true),
        ] {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_ne!(
                canonical_element_key(&base),
                canonical_element_key(&changed),
                "{name}"
            );
            let d = diff_elements(std::slice::from_ref(&base), std::slice::from_ref(&changed));
            assert!(d.screen_changed, "{name} toggle must change screen");
            assert_eq!((d.additions, d.removals), (1, 1), "{name}");
            let back = diff_elements(
                std::slice::from_ref(&changed),
                std::slice::from_ref(&changed),
            );
            assert!(!back.screen_changed);
        }
        // Structural skeleton intentionally ignores state flags.
        let mut checked = base.clone();
        checked.checked = true;
        assert!(structural_skeleton_equal(&[base], &[checked]));
    }

    #[test]
    fn ui_element_state_flags_default_when_absent_in_json() {
        let json = r#"{"ref":"@e1","label":"x","role":"button","source":"ax",
            "bounds":{"x":0,"y":0,"width":1,"height":1},"center":[0,0],
            "clickable":true,"enabled":true}"#;
        let el: UiElement = serde_json::from_str(json).unwrap();
        assert!(!el.focused && !el.selected && !el.checked);
        let out = serde_json::to_value(&el).unwrap();
        assert_eq!(out["checked"], false);
    }

    #[test]
    fn systemui_chrome_bands_are_ignored_in_diff_and_skeleton() {
        let h = 2000;
        let body = mk("@e1", "button", "Settings", true);
        let status_a = chrome("12:00", 10, 60, SYSTEMUI_PACKAGE);
        let status_b = chrome("12:01", 10, 60, SYSTEMUI_PACKAGE);
        let nav_a = chrome("Back", 1940, 60, SYSTEMUI_PACKAGE);
        let mut nav_b = nav_a.clone();
        nav_b.enabled = false;
        let prev = vec![status_a, body.clone(), nav_a];
        let curr = vec![status_b, body.clone(), nav_b];

        // Plain diff sees the chrome tick...
        assert!(diff_elements(&prev, &curr).screen_changed);
        // ...chrome-aware diff does not.
        let d = diff_elements_ignoring_chrome(&prev, &curr, h);
        assert!(!d.screen_changed);
        assert_eq!((d.previous_count, d.current_count), (1, 1));

        let mut p2 = prev.clone();
        p2.push(mk("@e2", "button", "extra", true));
        assert!(structural_skeleton_equal_ignoring_chrome(&prev, &curr, h));
        assert!(!structural_skeleton_equal_ignoring_chrome(&p2, &curr, h));
        let prev_extra_chrome: Vec<UiElement> = prev
            .iter()
            .cloned()
            .chain(std::iter::once(chrome("5G", 12, 50, SYSTEMUI_PACKAGE)))
            .collect();
        assert!(!structural_skeleton_equal(&prev_extra_chrome, &curr));
        assert!(structural_skeleton_equal_ignoring_chrome(
            &prev_extra_chrome,
            &curr,
            h
        ));
    }

    #[test]
    fn chrome_filter_keeps_non_systemui_shade_and_body_elements() {
        let h = 2000;
        // Same y-band but different package => not chrome.
        assert!(!is_systemui_chrome(
            &chrome("x", 10, 60, "com.example.app"),
            h
        ));
        // Full-screen systemui shade window => not chrome even though its center is mid-screen.
        assert!(!is_systemui_chrome(
            &chrome("shade", 0, 2000, SYSTEMUI_PACKAGE),
            h
        ));
        // Tall systemui element starting in the band but far taller than it => not chrome.
        assert!(!is_systemui_chrome(
            &chrome("panel", 0, 400, SYSTEMUI_PACKAGE),
            h
        ));
        // Mid-screen systemui heads-up notification => not chrome.
        assert!(!is_systemui_chrome(
            &chrome("hun", 800, 80, SYSTEMUI_PACKAGE),
            h
        ));
        // Band edges: top 5% = 100px, bottom 3.5% = 70px.
        assert!(is_systemui_chrome(
            &chrome("t", 20, 60, SYSTEMUI_PACKAGE),
            h
        ));
        assert!(!is_systemui_chrome(
            &chrome("t", 100, 60, SYSTEMUI_PACKAGE),
            h
        ));
        assert!(is_systemui_chrome(
            &chrome("b", 1935, 60, SYSTEMUI_PACKAGE),
            h
        ));
        assert!(!is_systemui_chrome(
            &chrome("b", 1800, 60, SYSTEMUI_PACKAGE),
            h
        ));
        // Disabled / unknown height.
        assert!(!is_systemui_chrome(
            &chrome("t", 20, 60, SYSTEMUI_PACKAGE),
            0
        ));
        let mut no_pkg = chrome("t", 20, 60, SYSTEMUI_PACKAGE);
        no_pkg.package = None;
        assert!(!is_systemui_chrome(&no_pkg, h));
        assert_eq!(filter_systemui_chrome(&[no_pkg.clone()], h).len(), 1);
    }

    #[test]
    fn escape_and_canonical_keys_handle_controls_unicode_and_extremes() {
        let mut el = UiElement { label: "hi\u{0007}\u{001b}[31mred\nnext\tend".into(), role: "text".into(), bounds: BBox::new(i32::MAX, i32::MIN, i32::MAX, i32::MAX), ..UiElement::default() };
        let k1 = canonical_element_key(&el);
        let k2 = structural_skeleton_key(&el);
        assert!(!k1.contains('\u{001b}'));
        assert!(!k2.contains('\u{001b}'));
        el.label = "카카오톡 😀 \u{202e}rtl".into();
        let _ = canonical_element_key(&el);
        let _ = structural_skeleton_key(&el);
        assert!(diff_elements(&[], &[]).diff_lines.is_empty());
        let many: Vec<UiElement> = (0..600)
            .map(|i| UiElement {
                label: format!("x{i}"),
                bounds: BBox::new(i, i, 10, 10),
                ..UiElement::default()
            })
            .collect();
        let d = diff_elements(&many, &many[..300]);
        assert_eq!(d.removals, 300);
        assert_eq!(d.unchanged, 300);
        assert!(!structural_skeleton_equal(&many, &many[..300]));
    }

    #[test]
    fn frame_diff_rejects_garbage_and_handles_ratio_extremes() {
        use std::io::Cursor; use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
        let a = { let mut v = Vec::new(); DynamicImage::ImageRgb8(RgbImage::from_pixel(8, 8, Rgb([0, 0, 0]))).write_to(&mut Cursor::new(&mut v), ImageFormat::Png).unwrap(); v };
        assert!(frame_diff_ratio(&a, &a, 0.0, 0).unwrap() == 0.0);
        assert!(frame_diff_ratio(&a, &a, f64::NAN, 0).unwrap() == 0.0);
        assert!(frame_diff_ratio(&a, &a, 99.0, 0).unwrap() == 0.0);
        assert!(frame_diff_ratio(b"junk", &a, 0.0, 0).is_err());
        let _ = frame_diff_ratio(&a, &a, f64::INFINITY, 255);
    }
}
