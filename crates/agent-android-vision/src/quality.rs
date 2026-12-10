//! Accessibility-tree quality assessment: decides whether an AX snapshot is trustworthy enough to
//! act on or whether the agent should fall back to OCR / vision (WebViews, games, canvases).

use serde::{Deserialize, Serialize};

use crate::ocr::{BBox, UiElement};

/// Blind-area ratio at or above which an AX tree is at best [`AxQuality::Partial`].
pub const BLIND_AREA_PARTIAL_RATIO: f64 = 0.20;
/// Blind-area ratio at or above which an AX tree is [`AxQuality::Unusable`].
pub const BLIND_AREA_UNUSABLE_RATIO: f64 = 0.80;
/// Elements covering at least this fraction of the screen are treated as window/root containers
/// and do not count as coverage.
const CONTAINER_AREA_RATIO: f64 = 0.90;
/// Upper bound on elements considered for coverage (keeps the sweep bounded).
const MAX_COVERAGE_ELEMENTS: usize = 2048;

/// Verdict of [`assess_ax_tree_quality`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AxQuality {
    /// AX tree can be trusted as the primary source.
    Adequate,
    /// AX tree is usable but incomplete; complement it with OCR / vision.
    Partial,
    /// AX tree carries no usable information; rely on OCR / vision.
    Unusable,
}

/// Structured AX-tree quality report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxTreeQuality {
    pub quality: AxQuality,
    pub element_count: usize,
    /// Clickable elements considered by the assessment.
    pub clickable_count: usize,
    /// Clickable elements with an empty label (blank text and content description).
    pub unlabeled_controls: usize,
    /// `true` when no element carries a non-empty label.
    pub no_text: bool,
    /// Fraction (`0.0..=1.0`) of the screen not covered by any informative (labeled or
    /// clickable) non-container element.
    pub blind_area_ratio: f64,
    /// Human/LLM readable reasons for a non-adequate verdict.
    pub reasons: Vec<String>,
}

/// Area of the union of `rects` clipped to `0..w x 0..h` (sweep over x-slabs).
fn union_area(rects: &[(i64, i64, i64, i64)]) -> i128 {
    let mut xs: Vec<i64> = rects.iter().flat_map(|r| [r.0, r.2]).collect();
    xs.sort_unstable();
    xs.dedup();
    let mut total: i128 = 0;
    let mut spans: Vec<(i64, i64)> = Vec::new();
    for pair in xs.windows(2) {
        let (x0, x1) = (pair[0], pair[1]);
        spans.clear();
        spans.extend(
            rects
                .iter()
                .filter(|r| r.0 <= x0 && r.2 >= x1)
                .map(|r| (r.1, r.3)),
        );
        spans.sort_unstable();
        let mut covered: i128 = 0;
        let mut cur_end = i64::MIN;
        for &(y0, y1) in spans.iter() {
            let start = y0.max(cur_end);
            if y1 > start {
                covered += i128::from(y1 - start);
                cur_end = y1;
            }
        }
        total += covered * i128::from(x1 - x0);
    }
    total
}

fn clip(b: &BBox, w: i64, h: i64) -> Option<(i64, i64, i64, i64)> {
    let x0 = i64::from(b.x).clamp(0, w);
    let y0 = i64::from(b.y).clamp(0, h);
    let x1 = (i64::from(b.x) + i64::from(b.width)).clamp(0, w);
    let y1 = (i64::from(b.y) + i64::from(b.height)).clamp(0, h);
    (x1 > x0 && y1 > y0).then_some((x0, y0, x1, y1))
}

/// Assess how trustworthy an AX snapshot is for a `width x height` screen.
///
/// * `unlabeled_controls` — clickable elements whose label is empty/whitespace.
/// * `no_text` — no element has a non-empty label.
/// * `blind_area_ratio` — share of the screen not covered by any labeled-or-clickable element
///   (full-screen container/root elements are excluded from coverage).
///
/// Verdict: `Unusable` for an empty tree, no informative elements, `no_text`, or
/// `blind_area_ratio >= 0.80`; `Partial` for `blind_area_ratio >= 0.20` or when at least 30% of
/// clickable controls are unlabeled; otherwise `Adequate`.
pub fn assess_ax_tree_quality(elements: &[UiElement], width: u32, height: u32) -> AxTreeQuality {
    let (w, h) = (i64::from(width), i64::from(height));
    let screen_area: i128 = i128::from(w) * i128::from(h);
    let element_count = elements.len();
    let clickable_count = elements.iter().filter(|e| e.clickable).count();
    let unlabeled_controls = elements
        .iter()
        .filter(|e| e.clickable && e.label.trim().is_empty())
        .count();
    let no_text = !elements.iter().any(|e| !e.label.trim().is_empty());

    let mut rects: Vec<(i64, i64, i64, i64)> = Vec::new();
    let mut informative = 0usize;
    for e in elements
        .iter()
        .filter(|e| e.clickable || !e.label.trim().is_empty())
    {
        informative += 1;
        if let Some(r) = clip(&e.bounds, w, h) {
            let area: i128 = i128::from(r.2 - r.0) * i128::from(r.3 - r.1);
            if (area as f64) < CONTAINER_AREA_RATIO * (screen_area as f64)
                && rects.len() < MAX_COVERAGE_ELEMENTS
            {
                rects.push(r);
            }
        }
    }
    let blind_area_ratio = if screen_area <= 0 {
        1.0
    } else {
        let covered = union_area(&rects) as f64;
        (1.0 - covered / (screen_area as f64)).clamp(0.0, 1.0)
    };
    let blind_area_ratio = (blind_area_ratio * 10_000.0).round() / 10_000.0;

    let mut reasons = Vec::new();
    if element_count == 0 {
        reasons.push("AX tree is empty".to_string());
    }
    if element_count > 0 && informative == 0 {
        reasons.push("no labeled or clickable elements".to_string());
    }
    if element_count > 0 && no_text {
        reasons.push("no element carries text or a content description".to_string());
    }
    if unlabeled_controls > 0 {
        reasons.push(format!(
            "{unlabeled_controls}/{clickable_count} clickable controls are unlabeled"
        ));
    }
    if blind_area_ratio >= BLIND_AREA_PARTIAL_RATIO {
        reasons.push(format!(
            "{:.0}% of the screen is not covered by any AX element",
            blind_area_ratio * 100.0
        ));
    }

    let unlabeled_heavy = unlabeled_controls > 0 && unlabeled_controls * 10 >= clickable_count * 3;
    let quality = if element_count == 0
        || informative == 0
        || no_text
        || blind_area_ratio >= BLIND_AREA_UNUSABLE_RATIO
    {
        AxQuality::Unusable
    } else if blind_area_ratio >= BLIND_AREA_PARTIAL_RATIO || unlabeled_heavy {
        AxQuality::Partial
    } else {
        AxQuality::Adequate
    };

    AxTreeQuality {
        quality,
        element_count,
        clickable_count,
        unlabeled_controls,
        no_text,
        blind_area_ratio,
        reasons: if quality == AxQuality::Adequate {
            Vec::new()
        } else {
            reasons
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(label: &str, clickable: bool, x: i32, y: i32, w: i32, h: i32) -> UiElement {
        UiElement {
            element_ref: "@e1".into(),
            label: label.into(),
            role: "view".into(),
            source: "ax".into(),
            bounds: BBox::new(x, y, w, h),
            center: (x + w / 2, y + h / 2),
            clickable,
            enabled: true,
            ..UiElement::default()
        }
    }

    #[test]
    fn empty_tree_is_unusable() {
        let q = assess_ax_tree_quality(&[], 1080, 2400);
        assert_eq!(q.quality, AxQuality::Unusable);
        assert!(q.no_text);
        assert_eq!(q.blind_area_ratio, 1.0);
        assert!(!q.reasons.is_empty());
        let zero = assess_ax_tree_quality(&[el("a", true, 0, 0, 10, 10)], 0, 0);
        assert_eq!(zero.quality, AxQuality::Unusable);
    }

    #[test]
    fn fully_covered_labeled_tree_is_adequate() {
        let elems = vec![
            el("Header", false, 0, 0, 100, 40),
            el("Body", false, 0, 40, 100, 50),
            el("OK", true, 0, 90, 100, 10),
            // Window root container is excluded from coverage and cannot mask blind areas.
            el("", false, 0, 0, 100, 100),
        ];
        let q = assess_ax_tree_quality(&elems, 100, 100);
        assert_eq!(q.quality, AxQuality::Adequate, "{q:?}");
        assert_eq!(q.unlabeled_controls, 0);
        assert!(!q.no_text);
        assert_eq!(q.blind_area_ratio, 0.0);
        assert!(q.reasons.is_empty());
    }

    #[test]
    fn blind_area_threshold_is_twenty_percent() {
        // Covers exactly 80% (blind 20%) => partial.
        let partial = vec![el("A", true, 0, 0, 100, 80)];
        let q = assess_ax_tree_quality(&partial, 100, 100);
        assert!((q.blind_area_ratio - 0.20).abs() < 1e-9);
        assert_eq!(q.quality, AxQuality::Partial);
        // Covers 85% => blind 15% => adequate.
        let ok = vec![el("A", true, 0, 0, 100, 85)];
        assert_eq!(
            assess_ax_tree_quality(&ok, 100, 100).quality,
            AxQuality::Adequate
        );
        // Covers 10% => blind 90% => unusable.
        let bad = vec![el("A", true, 0, 0, 100, 10)];
        assert_eq!(
            assess_ax_tree_quality(&bad, 100, 100).quality,
            AxQuality::Unusable
        );
    }

    #[test]
    fn overlapping_rects_are_not_double_counted_and_offscreen_is_clipped() {
        let elems = vec![
            el("A", true, 0, 0, 60, 100),
            el("B", true, 40, 0, 60, 100),
            el("Off", true, 500, 500, 50, 50),
            el("Neg", true, -50, -50, 60, 60), // clipped to 10x10 corner, already covered
        ];
        let q = assess_ax_tree_quality(&elems, 100, 100);
        assert_eq!(q.blind_area_ratio, 0.0);
        assert_eq!(q.quality, AxQuality::Adequate);
    }

    #[test]
    fn unlabeled_controls_and_no_text_are_detected() {
        // Game/canvas: only unlabeled clickables => no_text => unusable.
        let canvas = vec![
            el("", true, 0, 0, 100, 100 - 1),
            el("  ", true, 0, 0, 50, 50),
        ];
        let q = assess_ax_tree_quality(&canvas, 100, 100);
        assert!(q.no_text);
        assert_eq!(q.unlabeled_controls, 2);
        assert_eq!(q.quality, AxQuality::Unusable);

        // Mostly unlabeled icon buttons among labeled content => partial.
        let mut elems = vec![el("Title", false, 0, 0, 100, 20)];
        for i in 0..4 {
            elems.push(el("", true, i * 25, 20, 25, 80));
        }
        elems.push(el("Save", true, 0, 20, 10, 10));
        let q = assess_ax_tree_quality(&elems, 100, 100);
        assert_eq!(q.unlabeled_controls, 4);
        assert_eq!(q.clickable_count, 5);
        assert!(!q.no_text);
        assert_eq!(q.blind_area_ratio, 0.0);
        assert_eq!(q.quality, AxQuality::Partial);

        // One unlabeled out of ten clickables stays adequate.
        let mut many = vec![el("Title", false, 0, 0, 100, 10)];
        for i in 0..9 {
            many.push(el("Item", true, 0, 10 + i * 10, 100, 10));
        }
        many.push(el("", true, 0, 0, 10, 10));
        let q = assess_ax_tree_quality(&many, 100, 100);
        assert_eq!(q.unlabeled_controls, 1);
        assert_eq!(q.quality, AxQuality::Adequate, "{q:?}");
    }

    #[test]
    fn quality_serializes_lowercase() {
        let q = assess_ax_tree_quality(&[], 10, 10);
        let v = serde_json::to_value(&q).unwrap();
        assert_eq!(v["quality"], "unusable");
    }

    #[test]
    fn quality_handles_zero_huge_and_negative_bounds() {
        let zero = assess_ax_tree_quality(&[el("a", true, 0, 0, 10, 10)], 0, 0);
        assert_eq!(zero.quality, AxQuality::Unusable);
        assert_eq!(zero.blind_area_ratio, 1.0);
        let huge = assess_ax_tree_quality(&[el("A", true, 0, 0, 100, 100)], u32::MAX, u32::MAX);
        assert!((0.0..=1.0).contains(&huge.blind_area_ratio));
        let neg = assess_ax_tree_quality(&[el("N", true, i32::MIN, i32::MIN, i32::MAX, i32::MAX), el("M", true, -5, -5, 10, 10)], 100, 100);
        assert!((0.0..=1.0).contains(&neg.blind_area_ratio));
        let many: Vec<UiElement> = (0..5000).map(|i| el("x", true, i % 50, (i / 50) % 50, 1, 1)).collect();
        let q = assess_ax_tree_quality(&many, 100, 100);
        assert!((0.0..=1.0).contains(&q.blind_area_ratio));
        let uni = assess_ax_tree_quality(&[el("카카오 😀", false, 0, 0, 50, 50)], 100, 100);
        assert!(!uni.no_text);
    }
}
