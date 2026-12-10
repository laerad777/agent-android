//! Vision-AX fusion and de-merging.
//!
//! - [`fuse_text_and_icons`] merges OCR text elements and icon detections into one clean
//!   list: chrome / glyph noise is dropped, quiet icon rows survive via a horizontal-row
//!   confidence relaxation, counter badges stay separate from icons, and wrapped labels merge.
//! - [`enrich_vision_elements_with_ax`] names and anchors generic vision elements with the
//!   Accessibility tree, de-merges OCR boxes that span several AX buttons, and appends
//!   interactive AX nodes that vision missed.
//!
//! Everything is pure Rust, deterministic and offline.

use std::collections::HashSet;

use crate::ocr::{BBox, UiElement};

/// Default minimum icon confidence (`0.0..=1.0`).
pub const ICON_CONF_THRESHOLD: f64 = 0.26;
/// Relaxed icon confidence used for icons that sit in a horizontal row of `>= 3` detections.
pub const ICON_ROW_CONF_THRESHOLD: f64 = 0.10;
/// Minimum number of horizontally aligned detections that forms an icon row.
pub const ICON_ROW_MIN_COUNT: usize = 3;
/// Longest combined label (in chars) of a wrapped compact-button label.
pub const COMPACT_LABEL_MAX_CHARS: usize = 22;
/// Minimum IoU for an AX element to enrich a generic vision element.
pub const AX_ENRICH_MIN_IOU: f64 = 0.20;
/// Maximum AX / vision area ratio for the center-inside-hit-target enrichment rule.
pub const AX_HIT_TARGET_MAX_AREA_RATIO: f64 = 16.0;

const STATUS_BAR_BOTTOM_RATIO: f64 = 0.05;
const HOME_INDICATOR_TOP_RATIO: f64 = 0.965;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Confidence on the `0.0..=1.0` scale (`None` counts as fully confident; values above `1.0`
/// are treated as the 0-100 OCR scale).
fn conf_unit(c: Option<f64>) -> f64 {
    match c {
        None => 1.0,
        Some(v) if v > 1.0 => (v / 100.0).min(1.0),
        Some(v) => v.max(0.0),
    }
}

fn center_in(b: &BBox, p: (i32, i32)) -> bool {
    p.0 >= b.x && p.0 < b.x2() && p.1 >= b.y && p.1 < b.y2()
}

fn intersection_area(a: &BBox, b: &BBox) -> i64 {
    let ix1 = a.x.max(b.x);
    let iy1 = a.y.max(b.y);
    let ix2 = a.x2().min(b.x2());
    let iy2 = a.y2().min(b.y2());
    if ix2 <= ix1 || iy2 <= iy1 {
        0
    } else {
        i64::from(ix2 - ix1) * i64::from(iy2 - iy1)
    }
}

fn union_bbox(a: &BBox, b: &BBox) -> BBox {
    let x1 = a.x.min(b.x);
    let y1 = a.y.min(b.y);
    BBox::new(x1, y1, a.x2().max(b.x2()) - x1, a.y2().max(b.y2()) - y1)
}

fn has_alnum(label: &str) -> bool {
    label.chars().any(char::is_alphanumeric)
}

fn renumber(elements: &mut [UiElement]) {
    for (i, el) in elements.iter_mut().enumerate() {
        el.element_ref = format!("@e{}", i + 1);
    }
}

fn sort_reading_order(elements: &mut [UiElement]) {
    elements.sort_by_key(|e| (e.bounds.y, e.bounds.x));
}

// ---------------------------------------------------------------------------
// Text classification
// ---------------------------------------------------------------------------

/// `true` for short numeric / counter badges such as `42`, `3.5만`, `99+`, `1.2K`.
pub fn is_counter_badge(label: &str) -> bool {
    let t = label.trim();
    if t.is_empty() || t.chars().count() > 7 {
        return false;
    }
    let body = t.trim_end_matches(|c: char| {
        matches!(
            c,
            '+' | 'K' | 'k' | 'M' | 'm' | 'B' | 'b' | '만' | '천' | '억'
        )
    });
    if body.is_empty() || t.chars().count() - body.chars().count() > 2 {
        return false;
    }
    let dots = body.chars().filter(|&c| c == '.').count();
    body.chars()
        .all(|c| c.is_ascii_digit() || c == '.' || c == ',')
        && dots <= 1
        && body.chars().next().is_some_and(|c| c.is_ascii_digit())
        && body.chars().last().is_some_and(|c| c.is_ascii_digit())
}

fn is_clock_label(t: &str) -> bool {
    let stripped: String = t
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    let stripped = stripped
        .trim_start_matches("오전")
        .trim_start_matches("오후")
        .trim_start_matches("am")
        .trim_start_matches("pm")
        .trim_end_matches("am")
        .trim_end_matches("pm")
        .to_string();
    let Some((h, m)) = stripped.split_once(':') else {
        return false;
    };
    !h.is_empty()
        && h.len() <= 2
        && m.len() == 2
        && h.chars().all(|c| c.is_ascii_digit())
        && m.chars().all(|c| c.is_ascii_digit())
}

fn is_battery_label(t: &str) -> bool {
    t.strip_suffix('%')
        .is_some_and(|d| !d.is_empty() && d.len() <= 3 && d.chars().all(|c| c.is_ascii_digit()))
}

fn is_network_label(t: &str) -> bool {
    matches!(
        t.to_lowercase().as_str(),
        "lte" | "5g" | "4g" | "3g" | "wifi" | "wi-fi" | "volte" | "kt" | "skt" | "lgu+" | "5g+"
    )
}

/// Status-bar clock / battery / network text in the top strip, or symbol-only debris in the top
/// strip or at the bottom gesture / home-indicator strip.
fn is_chrome_text(el: &UiElement, screen_h: u32) -> bool {
    let h = f64::from(screen_h.max(1));
    let cy = f64::from(el.center.1);
    let t = el.label.trim();
    if cy < h * STATUS_BAR_BOTTOM_RATIO {
        return is_clock_label(t) || is_battery_label(t) || is_network_label(t) || !has_alnum(t);
    }
    cy > h * HOME_INDICATOR_TOP_RATIO && (!has_alnum(t) || t.chars().count() <= 1)
}

/// Single-glyph OCR hallucinations: stray punctuation, or one low-confidence Latin letter /
/// digit. Meaningful single glyphs (`<`, `>`, `+`, `×`, CJK / Hangul) are kept.
fn is_bogus_glyph(el: &UiElement) -> bool {
    let t = el.label.trim();
    let mut chars = t.chars();
    let (Some(c), None) = (chars.next(), chars.next()) else {
        return t.is_empty();
    };
    if matches!(
        c,
        '|' | '['
            | ']'
            | '('
            | ')'
            | '{'
            | '}'
            | '_'
            | '-'
            | '—'
            | '–'
            | '.'
            | ','
            | ';'
            | ':'
            | '\''
            | '"'
            | '`'
            | '~'
            | '·'
            | '•'
            | '*'
            | '='
            | '/'
            | '\\'
            | '!'
            | '¦'
    ) {
        return true;
    }
    c.is_ascii_alphanumeric() && conf_unit(el.confidence) < 0.5
}

// ---------------------------------------------------------------------------
// Row alignment
// ---------------------------------------------------------------------------

/// Vertical anchors (mean center y) of horizontal rows containing at least `min_count`
/// detections whose center y values stay within `tolerance_px` of the row mean.
pub fn row_anchor_ys(icons: &[UiElement], tolerance_px: i32, min_count: usize) -> Vec<i32> {
    let mut ys: Vec<i32> = icons.iter().map(|e| e.center.1).collect();
    ys.sort_unstable();
    let mut anchors = Vec::new();
    let mut group: Vec<i32> = Vec::new();
    let flush = |group: &mut Vec<i32>, anchors: &mut Vec<i32>| {
        if group.len() >= min_count.max(1) {
            let sum: i64 = group.iter().map(|&y| i64::from(y)).sum();
            anchors.push((sum / group.len() as i64) as i32);
        }
        group.clear();
    };
    for y in ys {
        if !group.is_empty() {
            let mean =
                (group.iter().map(|&v| i64::from(v)).sum::<i64>() / group.len() as i64) as i32;
            if (y - mean).abs() > tolerance_px {
                flush(&mut group, &mut anchors);
            }
        }
        group.push(y);
    }
    flush(&mut group, &mut anchors);
    anchors
}

fn median_height(icons: &[&UiElement]) -> i32 {
    let mut hs: Vec<i32> = icons.iter().map(|e| e.bounds.height).collect();
    hs.sort_unstable();
    hs.get(hs.len() / 2).copied().unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Text merging
// ---------------------------------------------------------------------------

fn horizontal_overlap_ratio(a: &BBox, b: &BBox) -> f64 {
    let ov = (a.x2().min(b.x2()) - a.x.max(b.x)).max(0);
    let narrow = a.width.min(b.width).max(1);
    f64::from(ov) / f64::from(narrow)
}

fn ends_sentence(label: &str) -> bool {
    label
        .trim_end()
        .chars()
        .last()
        .is_some_and(|c| matches!(c, '.' | '!' | '?' | '。' | '！' | '？' | ':'))
}

/// `true` when `b` (below `a`) is the wrapped continuation of `a`: either both lines form one
/// compact (`<= 22` chars) centred button label, or they are consecutive left-aligned lines of
/// a text block.
fn is_wrapped_continuation(a: &UiElement, b: &UiElement) -> bool {
    if is_counter_badge(&a.label) || is_counter_badge(&b.label) {
        return false;
    }
    let (ab, bb) = (&a.bounds, &b.bounds);
    if ab.height <= 0 || bb.height <= 0 || bb.y < ab.y {
        return false;
    }
    let line_h = f64::from(ab.height.min(bb.height));
    let max_h = f64::from(ab.height.max(bb.height));
    let gap = (i64::from(bb.y) - i64::from(ab.y2())) as f64;
    if gap < -line_h * 0.35 {
        return false;
    }
    let overlap = horizontal_overlap_ratio(ab, bb);
    let combined_chars = a.label.trim().chars().count() + 1 + b.label.trim().chars().count();

    // Compact centred button label wrapped onto two lines.
    if combined_chars <= COMPACT_LABEL_MAX_CHARS {
        let cx_diff = ((i64::from(a.center.0) - i64::from(b.center.0)) as f64).abs();
        let max_w = f64::from(ab.width.max(bb.width));
        return gap <= line_h * 0.6
            && max_h / line_h <= 1.6
            && overlap >= 0.4
            && cx_diff <= max_w * 0.35 + 4.0;
    }

    // Left-aligned wrapped text block.
    gap <= line_h * 0.5
        && max_h / line_h <= 1.15
        && overlap >= 0.5
        && ((i64::from(ab.x) - i64::from(bb.x)) as f64).abs() <= line_h * 0.6 + 2.0
        && !ends_sentence(&a.label)
        && a.label.trim().chars().count() >= 12
        && f64::from(bb.width) <= f64::from(ab.width) * 1.15
}

fn merge_wrapped_text(mut texts: Vec<UiElement>) -> Vec<UiElement> {
    sort_reading_order(&mut texts);
    let mut out: Vec<UiElement> = Vec::with_capacity(texts.len());
    for el in texts {
        let target = out
            .iter()
            .rposition(|prev| is_wrapped_continuation(prev, &el));
        match target {
            Some(i) => {
                let prev = &mut out[i];
                prev.label = format!("{} {}", prev.label.trim(), el.label.trim());
                prev.bounds = union_bbox(&prev.bounds, &el.bounds);
                prev.center = prev.bounds.center();
                prev.confidence = match (prev.confidence, el.confidence) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
            None => out.push(el),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// fuse_text_and_icons
// ---------------------------------------------------------------------------

/// Fuse OCR text elements and icon detections (see the module docs).
///
/// 1. Text: drop status-bar clock / battery / network text, gesture-bar debris and bogus
///    single-glyph artifacts, then merge wrapped multi-line labels.
/// 2. Icons: drop status-bar / home-indicator icons and implausible boxes; keep icons with
///    confidence `>= 0.26`, or `>= 0.10` when the icon sits in a horizontal row of at least
///    three detections; de-duplicate overlapping boxes.
/// 3. Icons covered by real text are dropped (the detector boxed glyphs), but counter badges
///    (`42`, `3.5만`, `99+`, `1.2K`) never absorb or overwrite an icon: both are kept.
///
/// The result is in reading order with `@e1..@eN` refs.
pub fn fuse_text_and_icons(
    text_elements: Vec<UiElement>,
    icon_elements: Vec<UiElement>,
    screen_w: u32,
    screen_h: u32,
) -> Vec<UiElement> {
    let texts: Vec<UiElement> = text_elements
        .into_iter()
        .filter(|e| !is_chrome_text(e, screen_h) && !is_bogus_glyph(e))
        .collect();
    let texts = merge_wrapped_text(texts);

    let screen_area = i64::from(screen_w.max(1)) * i64::from(screen_h.max(1));
    let h = f64::from(screen_h.max(1));
    let candidates: Vec<UiElement> = icon_elements
        .into_iter()
        .filter(|e| {
            let b = &e.bounds;
            b.width >= 4
                && b.height >= 4
                && b.area() * 2 <= screen_area
                && f64::from(b.y2()) > h * STATUS_BAR_BOTTOM_RATIO
                && f64::from(b.y) < h * HOME_INDICATOR_TOP_RATIO
                && conf_unit(e.confidence) >= ICON_ROW_CONF_THRESHOLD
        })
        .collect();
    let refs: Vec<&UiElement> = candidates.iter().collect();
    let tol = (median_height(&refs) / 2).clamp(6, 40);
    let anchors = row_anchor_ys(&candidates, tol, ICON_ROW_MIN_COUNT);

    let mut icons: Vec<UiElement> = candidates
        .into_iter()
        .filter(|e| {
            let c = conf_unit(e.confidence);
            c >= ICON_CONF_THRESHOLD || anchors.iter().any(|&a| (e.center.1 - a).abs() <= tol)
        })
        .collect();

    // De-duplicate overlapping icons, strongest first.
    icons.sort_by(|a, b| conf_unit(b.confidence).total_cmp(&conf_unit(a.confidence)));
    let mut kept: Vec<UiElement> = Vec::new();
    for ic in icons {
        if kept.iter().any(|k| k.bounds.iou(&ic.bounds) >= 0.6) {
            continue;
        }
        kept.push(ic);
    }

    // Drop icons that merely box real text; counter badges never swallow an icon.
    kept.retain(|ic| {
        let area = ic.bounds.area().max(1);
        !texts.iter().any(|t| {
            !is_counter_badge(&t.label)
                && intersection_area(&ic.bounds, &t.bounds) as f64 / area as f64 >= 0.5
        })
    });

    let mut out = texts;
    out.extend(kept);
    sort_reading_order(&mut out);
    renumber(&mut out);
    out
}

// ---------------------------------------------------------------------------
// enrich_vision_elements_with_ax
// ---------------------------------------------------------------------------

/// `ICON`, `icon_N` / `icon_cK_N`, an empty label, or a symbol-only label.
fn is_generic_vision_label(label: &str) -> bool {
    let t = label.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("icon")
        || t.to_ascii_lowercase().starts_with("icon_")
        || !has_alnum(t)
}

fn is_interactive_ax(ax: &UiElement) -> bool {
    if ax.clickable {
        return true;
    }
    let role = ax.role.to_lowercase();
    [
        "button", "tab", "checkbox", "switch", "radio", "menuitem", "edittext", "spinner",
        "toggle", "link", "chip",
    ]
    .iter()
    .any(|k| role.contains(k))
}

/// Human-readable name derived from an AX resource id (`pkg:id/btn_search` -> `btn search`).
fn resource_id_name(id: &str) -> String {
    let tail = id.rsplit(['/', ':']).next().unwrap_or(id);
    tail.replace(['_', '-'], " ").trim().to_string()
}

fn ax_name(ax: &UiElement) -> String {
    let l = ax.label.trim();
    if !l.is_empty() {
        return l.to_string();
    }
    ax.resource_id
        .as_deref()
        .map(resource_id_name)
        .unwrap_or_default()
}

fn dedupe_vision(vision: Vec<UiElement>) -> Vec<UiElement> {
    let mut order: Vec<usize> = (0..vision.len()).collect();
    order.sort_by(|&a, &b| {
        let (va, vb) = (&vision[a], &vision[b]);
        let (ga, gb) = (
            is_generic_vision_label(&va.label),
            is_generic_vision_label(&vb.label),
        );
        ga.cmp(&gb)
            .then(conf_unit(vb.confidence).total_cmp(&conf_unit(va.confidence)))
            .then(a.cmp(&b))
    });
    let mut kept: Vec<usize> = Vec::new();
    for i in order {
        let v = &vision[i];
        let gi = is_generic_vision_label(&v.label);
        let dup = kept.iter().any(|&k| {
            let kb = &vision[k];
            if kb.bounds.iou(&v.bounds) >= 0.6 {
                return true;
            }
            let min_area = kb.bounds.area().min(v.bounds.area()).max(1);
            gi == is_generic_vision_label(&kb.label)
                && intersection_area(&kb.bounds, &v.bounds) as f64 / min_area as f64 >= 0.85
        });
        if !dup {
            kept.push(i);
        }
    }
    kept.sort_unstable();
    let mut slots: Vec<Option<UiElement>> = vision.into_iter().map(Some).collect();
    kept.into_iter().filter_map(|i| slots[i].take()).collect()
}

/// Interactive AX leaf buttons whose centers lie inside a non-interactive OCR box.
fn merged_ax_buttons(v: &UiElement, ax: &[UiElement], consumed: &HashSet<usize>) -> Vec<usize> {
    let v_area = v.bounds.area().max(1);
    let cands: Vec<usize> = ax
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !consumed.contains(i)
                && is_interactive_ax(a)
                && a.bounds.area() > 0
                && center_in(&v.bounds, a.bounds.center())
                && a.bounds.area() <= v_area * 2
        })
        .map(|(i, _)| i)
        .collect();
    cands
        .iter()
        .copied()
        .filter(|&i| {
            !cands
                .iter()
                .any(|&j| j != i && center_in(&ax[i].bounds, ax[j].bounds.center()))
        })
        .collect()
}

fn pick_ax_for_generic(
    v: &UiElement,
    ax: &[UiElement],
    consumed: &HashSet<usize>,
) -> Option<usize> {
    let v_area = v.bounds.area().max(1);
    let mut best: Option<(usize, bool, f64, i64)> = None;
    for (i, a) in ax.iter().enumerate() {
        if consumed.contains(&i) || a.bounds.area() <= 0 {
            continue;
        }
        let iou = a.bounds.iou(&v.bounds);
        let inside = center_in(&a.bounds, v.center)
            && a.bounds.area() as f64 <= AX_HIT_TARGET_MAX_AREA_RATIO * v_area as f64;
        if iou < AX_ENRICH_MIN_IOU && !inside {
            continue;
        }
        let key = (i, is_interactive_ax(a), iou, a.bounds.area());
        let better = match &best {
            None => true,
            Some((_, bi, biou, barea)) => (key.1, key.2, -key.3)
                .partial_cmp(&(*bi, *biou, -*barea))
                .is_some_and(|o| o == std::cmp::Ordering::Greater),
        };
        if better {
            best = Some(key);
        }
    }
    best.map(|b| b.0)
}

fn labels_likely_same_control(ocr_label: &str, ax_label: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect()
    };
    let a = norm(ocr_label);
    let b = norm(ax_label);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || a.contains(&b) || b.contains(&a)
}

fn is_ax_covered(ax: &UiElement, vision: &[UiElement]) -> bool {
    vision.iter().any(|v| {
        let v_area = v.bounds.area().max(1);
        ax.bounds.iou(&v.bounds) >= AX_ENRICH_MIN_IOU
            || (center_in(&ax.bounds, v.center)
                && ax.bounds.area() as f64 <= AX_HIT_TARGET_MAX_AREA_RATIO * v_area as f64)
    })
}

/// Enrich Vision elements with the Accessibility tree.
///
/// 1. Overlapping Vision boxes are de-duplicated (IoU `>= 0.6`, or near-total containment between
///    two elements of the same kind), preferring named, then more confident, boxes.
/// 2. **De-merge**: a non-interactive OCR box whose area contains the centers of `>= 2` distinct
///    interactive AX leaf buttons is replaced by those buttons (labelled from AX, or from the
///    OCR words when the word count equals the button count).
/// 3. Generic elements (`ICON`, `icon_N`, empty / symbol-only labels) are enriched from the best
///    AX element by `IoU >= 0.20` or center-inside-hit-target (`ax_area <= 16 x vision_area`),
///    preferring interactive nodes. Interactive matches also adopt the AX hit-target bounds and
///    interaction state.
/// 4. Interactive AX nodes not covered by any Vision element are appended.
///
/// The result is in reading order with clean `@e1..@eN` refs.
pub fn enrich_vision_elements_with_ax(
    vision_elements: Vec<UiElement>,
    ax_elements: &[UiElement],
) -> Vec<UiElement> {
    let vision = dedupe_vision(vision_elements);
    let mut consumed: HashSet<usize> = HashSet::new();
    let mut out: Vec<UiElement> = Vec::with_capacity(vision.len());

    for mut v in vision {
        let generic = is_generic_vision_label(&v.label);

        // De-merge a text box spanning several distinct interactive AX buttons.
        if !generic && !v.clickable {
            let mut btns = merged_ax_buttons(&v, ax_elements, &consumed);
            if btns.len() >= 2 {
                btns.sort_by_key(|&i| (ax_elements[i].bounds.x, ax_elements[i].bounds.y));
                let words: Vec<&str> = v.label.split_whitespace().collect();
                let word_per_button = words.len() == btns.len();
                for (n, &i) in btns.iter().enumerate() {
                    consumed.insert(i);
                    let mut el = ax_elements[i].clone();
                    let mut name = ax_name(&el);
                    if name.is_empty() && word_per_button {
                        name = words[n].to_string();
                    }
                    if name.is_empty() {
                        name = el.role.clone();
                    }
                    el.label = name;
                    if el.confidence.is_none() {
                        el.confidence = v.confidence;
                    }
                    out.push(el);
                }
                continue;
            }
        }

        // Enrich generic icon-like elements from AX, AND upgrade OCR text boxes that sit directly
        // on an interactive leaf AX control (preserving `clickable`, `role`, `resource_id`, exact
        // hit-target bounds, and typo-free native AX labels instead of demoting them to static OCR).
        if generic {
            if let Some(i) = pick_ax_for_generic(&v, ax_elements, &consumed) {
                let a = &ax_elements[i];
                let name = ax_name(a);
                if !name.is_empty() {
                    v.label = name;
                }
                if a.resource_id.is_some() {
                    v.resource_id = a.resource_id.clone();
                }
                if a.package.is_some() {
                    v.package = a.package.clone();
                }
                v.source = "vision+ax".into();
                if is_interactive_ax(a) {
                    v.bounds = a.bounds;
                    v.center = a.bounds.center();
                    v.clickable = true;
                    v.enabled = a.enabled;
                    v.focused = a.focused;
                    v.selected = a.selected;
                    v.checked = a.checked;
                    consumed.insert(i);
                }
            }
        } else if !v.clickable
            && let Some(i) = pick_ax_for_generic(&v, ax_elements, &consumed)
        {
            let a = &ax_elements[i];
            if is_interactive_ax(a) {
                let nested = ax_elements
                    .iter()
                    .enumerate()
                    .filter(|(j, o)| {
                        *j != i && is_interactive_ax(o) && center_in(&a.bounds, o.bounds.center())
                    })
                    .count();
                if nested < 2 {
                    let name = ax_name(a);
                    if !name.is_empty() && labels_likely_same_control(&v.label, &name) {
                        v.label = name;
                    }
                    if !a.role.is_empty() && a.role != "container" {
                        v.role = a.role.clone();
                    }
                    if a.resource_id.is_some() {
                        v.resource_id = a.resource_id.clone();
                    }
                    if a.package.is_some() {
                        v.package = a.package.clone();
                    }
                    v.bounds = a.bounds;
                    v.center = a.bounds.center();
                    v.clickable = true;
                    v.enabled = a.enabled;
                    v.focused = a.focused;
                    v.selected = a.selected;
                    v.checked = a.checked;
                    v.source = "vision+ax".into();
                    consumed.insert(i);
                }
            }
        }
        out.push(v);
    }

    // Append interactive AX nodes that Vision did not cover.
    let vision_only: Vec<UiElement> = out.clone();
    for (i, a) in ax_elements.iter().enumerate() {
        if consumed.contains(&i) || !is_interactive_ax(a) || a.bounds.area() <= 0 {
            continue;
        }
        let nested = ax_elements
            .iter()
            .enumerate()
            .filter(|(j, o)| {
                *j != i && is_interactive_ax(o) && center_in(&a.bounds, o.bounds.center())
            })
            .count();
        let named = !ax_name(a).is_empty() || a.role.to_lowercase().contains("tab");
        if nested >= 2 || !named || is_ax_covered(a, &vision_only) {
            continue;
        }
        let mut el = a.clone();
        let name = ax_name(a);
        if !name.is_empty() {
            el.label = name;
        }
        out.push(el);
    }

    sort_reading_order(&mut out);
    renumber(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(label: &str, role: &str, source: &str, b: (i32, i32, i32, i32), conf: f64) -> UiElement {
        let bounds = BBox::new(b.0, b.1, b.2, b.3);
        UiElement {
            element_ref: "@e0".into(),
            label: label.into(),
            role: role.into(),
            source: source.into(),
            bounds,
            center: bounds.center(),
            resource_id: None,
            package: None,
            clickable: false,
            enabled: true,
            confidence: Some(conf),
            focused: false,
            selected: false,
            checked: false,
        }
    }

    fn text(label: &str, b: (i32, i32, i32, i32)) -> UiElement {
        el(label, "text", "onnx_ocr", b, 92.0)
    }

    fn icon(label: &str, b: (i32, i32, i32, i32), conf: f64) -> UiElement {
        let mut e = el(label, "icon", "onnx", b, conf);
        e.clickable = true;
        e
    }

    fn ax(label: &str, role: &str, b: (i32, i32, i32, i32), clickable: bool) -> UiElement {
        let mut e = el(label, role, "ax", b, 1.0);
        e.clickable = clickable;
        e.confidence = None;
        e
    }

    fn labels(v: &[UiElement]) -> Vec<&str> {
        v.iter().map(|e| e.label.as_str()).collect()
    }

    #[test]
    fn counter_badge_detection() {
        for l in ["42", "3.5만", "99+", "1.2K", " 7 ", "1,234", "12천"] {
            assert!(is_counter_badge(l), "{l}");
        }
        for l in [
            "", "abc", "K", "10:30", "1.2.3", "Home", "99++x", "12345678", "만",
        ] {
            assert!(!is_counter_badge(l), "{l}");
        }
    }

    #[test]
    fn filters_status_bar_home_indicator_and_bogus_glyphs() {
        let texts = vec![
            text("10:30", (20, 10, 80, 30)),
            text("오후 3:07", (20, 12, 80, 30)),
            text("85%", (900, 10, 60, 30)),
            text("LTE", (800, 10, 60, 30)),
            text("|", (500, 400, 6, 40)),
            text("—", (520, 400, 20, 6)),
            el("l", "text", "onnx_ocr", (540, 400, 8, 30), 30.0),
            text("Settings", (100, 300, 200, 50)),
            text("<", (20, 100, 30, 40)),
            text("---", (400, 2380, 200, 10)),
            text("확인", (300, 700, 80, 40)),
        ];
        let out = fuse_text_and_icons(texts, vec![], 1080, 2400);
        assert_eq!(labels(&out), ["<", "Settings", "확인"]);
        assert_eq!(out[0].element_ref, "@e1");
        assert_eq!(out[2].element_ref, "@e3");
    }

    #[test]
    fn horizontal_row_lowers_icon_threshold() {
        // Tab bar: four quiet icons in one row survive; a lone quiet icon elsewhere does not.
        let mut icons: Vec<UiElement> = (0..4)
            .map(|i| icon("icon", (60 + i * 250, 2200, 80, 80), 0.14))
            .collect();
        icons.push(icon("icon", (500, 900, 80, 80), 0.14));
        icons.push(icon("icon", (500, 1200, 80, 80), 0.40));
        icons.push(icon("icon", (500, 1500, 80, 80), 0.05));
        let out = fuse_text_and_icons(vec![], icons, 1080, 2400);
        assert_eq!(out.len(), 5, "{out:?}");
        assert_eq!(out.iter().filter(|e| e.bounds.y == 2200).count(), 4);
        assert!(out.iter().all(|e| e.bounds.y != 900 && e.bounds.y != 1500));

        // Only two aligned quiet icons: not a row, both dropped.
        let two = vec![
            icon("icon", (60, 2200, 80, 80), 0.14),
            icon("icon", (310, 2200, 80, 80), 0.14),
        ];
        assert!(fuse_text_and_icons(vec![], two, 1080, 2400).is_empty());
    }

    #[test]
    fn row_anchor_ys_groups_by_tolerance() {
        let icons: Vec<UiElement> = [(0, 100), (100, 104), (200, 98), (300, 600), (400, 900)]
            .iter()
            .map(|&(x, y)| icon("icon", (x, y, 20, 20), 0.5))
            .collect();
        let anchors = row_anchor_ys(&icons, 10, 3);
        assert_eq!(anchors.len(), 1);
        assert!((anchors[0] - 112).abs() <= 3, "{anchors:?}");
        assert!(row_anchor_ys(&icons, 10, 4).is_empty());
    }

    #[test]
    fn icons_in_chrome_or_covered_by_text_are_dropped_but_counters_kept() {
        let texts = vec![
            text("Search", (100, 500, 300, 60)),
            text("42", (180, 1000, 50, 36)),
        ];
        let icons = vec![
            icon("icon_1", (110, 505, 280, 50), 0.9), // boxes the "Search" text
            icon("icon_2", (150, 1000, 90, 90), 0.8), // heart icon with a "42" counter
            icon("icon_3", (900, 10, 40, 40), 0.9),   // status-bar icon
            icon("icon_4", (400, 2395, 200, 20), 0.9), // home indicator
        ];
        let out = fuse_text_and_icons(texts, icons, 1080, 2400);
        let l = labels(&out);
        assert!(l.contains(&"Search"));
        assert!(l.contains(&"42"), "counter kept as its own element");
        assert!(
            l.contains(&"icon_2"),
            "icon label not overwritten by counter"
        );
        assert!(!l.contains(&"icon_1") && !l.contains(&"icon_3") && !l.contains(&"icon_4"));
        let counter = out.iter().find(|e| e.label == "42").unwrap();
        let heart = out.iter().find(|e| e.label == "icon_2").unwrap();
        assert_eq!(counter.role, "text");
        assert_eq!(heart.role, "icon");
    }

    #[test]
    fn merges_wrapped_compact_button_and_text_blocks_but_not_neighbours() {
        let texts = vec![
            text("Sign in with", (300, 1000, 260, 44)),
            text("Google", (340, 1050, 180, 44)),
            // Side-by-side tab labels must stay separate.
            text("Home", (60, 2300, 100, 40)),
            text("Search", (260, 2300, 120, 40)),
            // Wrapped paragraph (left aligned, > 22 chars combined).
            text("This is a long sentence that wraps", (60, 400, 900, 40)),
            text("onto the next line", (60, 446, 500, 40)),
            // Far-away line must not merge.
            text("Footer", (60, 800, 200, 40)),
        ];
        let out = fuse_text_and_icons(texts, vec![], 1080, 2400);
        let l = labels(&out);
        assert!(l.contains(&"Sign in with Google"), "{l:?}");
        assert!(
            l.contains(&"This is a long sentence that wraps onto the next line"),
            "{l:?}"
        );
        assert!(l.contains(&"Home") && l.contains(&"Search") && l.contains(&"Footer"));
        let merged = out
            .iter()
            .find(|e| e.label == "Sign in with Google")
            .unwrap();
        assert_eq!(merged.bounds, BBox::new(300, 1000, 260, 94));
        assert_eq!(merged.center, merged.bounds.center());
        // Reading order and refs.
        assert!(out.windows(2).all(|w| w[0].bounds.y <= w[1].bounds.y));
        assert_eq!(out.last().unwrap().element_ref, format!("@e{}", out.len()));
    }

    #[test]
    fn counters_never_merge_into_labels() {
        let texts = vec![
            text("Likes", (100, 500, 120, 40)),
            text("42", (110, 545, 60, 40)),
        ];
        let out = fuse_text_and_icons(texts, vec![], 1080, 2400);
        assert_eq!(labels(&out), ["Likes", "42"]);
    }

    #[test]
    fn enrich_generic_icon_by_iou_and_by_hit_target() {
        let vision = vec![
            icon("icon_1", (100, 100, 40, 40), 0.9),
            icon("ICON", (500, 500, 30, 30), 0.9),
            {
                let mut sym = icon("▢", (900, 900, 30, 30), 0.9);
                sym.clickable = false;
                sym
            },
            icon("icon_4", (100, 1500, 20, 20), 0.9),
            text("Title", (300, 100, 200, 40)),
        ];
        let mut search = ax(
            "Search",
            "android.widget.ImageButton",
            (96, 96, 48, 48),
            true,
        );
        search.resource_id = Some("com.app:id/btn_search".into());
        let mut hit = ax("", "android.widget.ImageButton", (470, 470, 120, 120), true);
        hit.resource_id = Some("com.app:id/nav_home".into());
        let ax_els = vec![
            search,
            hit,
            ax(
                "Menu",
                "android.widget.ImageView",
                (880, 880, 70, 70),
                false,
            ),
            // Huge non-matching container: area ratio blocks center-inside rule.
            ax(
                "Container",
                "android.view.ViewGroup",
                (0, 1400, 1080, 800),
                false,
            ),
        ];
        let out = enrich_vision_elements_with_ax(vision, &ax_els);
        let find = |l: &str| out.iter().find(|e| e.label == l);
        let s = find("Search").expect("IoU enrichment");
        assert!(s.clickable);
        assert_eq!(
            s.bounds,
            BBox::new(96, 96, 48, 48),
            "adopts hit target bounds"
        );
        assert_eq!(s.resource_id.as_deref(), Some("com.app:id/btn_search"));
        assert_eq!(s.source, "vision+ax");
        let h = find("nav home").expect("hit-target enrichment via resource id");
        assert_eq!(h.bounds, BBox::new(470, 470, 120, 120));
        let m = find("Menu").expect("symbol-only label enriched by non-interactive AX");
        assert!(!m.clickable);
        assert_eq!(m.bounds, BBox::new(900, 900, 30, 30), "bounds unchanged");
        assert!(find("icon_4").is_some(), "container too large to enrich");
        assert!(find("Title").is_some());
        // Interactive AX nodes consumed by enrichment are not appended twice.
        assert_eq!(out.iter().filter(|e| e.label == "Search").count(), 1);
        assert_eq!(out.len(), 5);
    }

    #[test]
    fn dedupes_overlapping_vision_boxes_preferring_named() {
        let vision = vec![
            icon("icon_1", (100, 100, 40, 40), 0.95),
            text("Camera", (102, 101, 38, 38)),
            icon("icon_2", (104, 104, 36, 36), 0.5),
            icon("icon_3", (400, 400, 40, 40), 0.5),
        ];
        let out = enrich_vision_elements_with_ax(vision, &[]);
        let l = labels(&out);
        assert!(l.contains(&"Camera"));
        assert!(l.contains(&"icon_3"));
        assert_eq!(out.len(), 2, "{l:?}");
    }

    #[test]
    fn demerges_ocr_box_spanning_multiple_ax_buttons() {
        let vision = vec![text("Cancel OK", (200, 1000, 400, 60))];
        let ax_els = vec![
            ax("OK", "android.widget.Button", (420, 990, 180, 80), true),
            ax("", "android.widget.Button", (200, 990, 180, 80), true),
            // Container containing both centers must not count as a leaf button.
            ax(
                "Dialog",
                "android.widget.LinearLayout",
                (150, 900, 500, 250),
                true,
            ),
        ];
        let out = enrich_vision_elements_with_ax(vision, &ax_els);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(labels(&out), ["Cancel", "OK"]);
        assert!(out.iter().all(|e| e.clickable && e.source == "ax"));
        assert_eq!(out[0].bounds, BBox::new(200, 990, 180, 80));
        assert_eq!(out[1].element_ref, "@e2");
    }

    #[test]
    fn single_button_text_is_not_demerged_and_clickable_text_untouched() {
        let vision = vec![text("Continue", (200, 1000, 300, 60)), {
            let mut t = text("A B", (200, 1300, 300, 60));
            t.clickable = true;
            t
        }];
        let ax_els = vec![
            ax(
                "Continue",
                "android.widget.Button",
                (180, 980, 340, 100),
                true,
            ),
            ax("A", "android.widget.Button", (200, 1300, 140, 60), true),
            ax("B", "android.widget.Button", (360, 1300, 140, 60), true),
        ];
        let out = enrich_vision_elements_with_ax(vision, &ax_els);
        let l = labels(&out);
        assert!(l.contains(&"Continue") && l.contains(&"A B"), "{l:?}");
        // Clickable OCR text is kept; the two AX buttons it covers are not appended.
        assert_eq!(out.len(), 2, "{l:?}");
    }

    #[test]
    fn appends_missed_interactive_ax_nodes_only() {
        let vision = vec![text("Hello", (100, 100, 200, 40))];
        let ax_els = vec![
            ax(
                "Hello",
                "android.widget.TextView",
                (100, 100, 200, 40),
                false,
            ),
            ax(
                "Tab Two",
                "android.widget.TabWidget",
                (500, 2200, 200, 120),
                true,
            ),
            ax("Buy", "android.widget.Button", (50, 1000, 300, 100), true),
            ax("", "android.widget.FrameLayout", (0, 0, 1080, 2400), true),
            ax("Covered", "android.widget.Button", (90, 95, 220, 50), true),
            ax(
                "Disabled label",
                "android.widget.TextView",
                (50, 1400, 300, 60),
                false,
            ),
        ];
        let out = enrich_vision_elements_with_ax(vision, &ax_els);
        let l = labels(&out);
        assert_eq!(l, ["Hello", "Buy", "Tab Two"], "{l:?}");
        assert_eq!(out[1].source, "ax");
        assert!(
            out.iter()
                .enumerate()
                .all(|(i, e)| e.element_ref == format!("@e{}", i + 1))
        );
    }

    #[test]
    fn ocr_text_on_interactive_ax_button_preserves_clickable_role_and_clean_label() {
        let vision = vec![text("Add accountto device", (120, 1950, 840, 80))];
        let ax_els = vec![ax(
            "Add account to device",
            "button",
            (60, 1930, 960, 120),
            true,
        )];
        let out = enrich_vision_elements_with_ax(vision, &ax_els);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].label, "Add account to device");
        assert!(out[0].clickable);
        assert_eq!(out[0].role, "button");
        assert_eq!(out[0].source, "vision+ax");
        assert_eq!(out[0].bounds, BBox::new(60, 1930, 960, 120));
    }
}

/// Thread-safe delta observation cache keyed by `(serial, window_generation_hash, frame_hash)`.
/// Unchanged frames skip redundant OCR/fusion and report `cache_hit`.
#[derive(Debug)]
pub struct ObservationDeltaCache {
    ttl: std::time::Duration,
    cap: usize,
    inner: std::sync::Mutex<std::collections::HashMap<CacheKey, CacheEntry>>,
    order: std::sync::Mutex<std::collections::VecDeque<CacheKey>>,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
    disk_path: Option<std::path::PathBuf>,
    disk_lock: std::sync::Mutex<()>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub serial: String,
    pub window_generation_hash: String,
    pub frame_hash: String,
}

#[derive(Debug)]
struct CacheEntry {
    elements: Vec<UiElement>,
    expires: std::time::Instant,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
}

impl ObservationDeltaCache {
    pub fn new(ttl: std::time::Duration, cap: usize) -> Self {
        Self {
            ttl,
            cap: cap.max(1),
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
            order: std::sync::Mutex::new(std::collections::VecDeque::new()),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
            disk_path: None,
            disk_lock: std::sync::Mutex::new(()),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(std::time::Duration::from_secs(30), 128)
    }

    /// Attach a shared on-disk backing file (`<runtime_dir>/observe-delta-cache.json`).
    /// CLI invocations are separate processes, so the in-memory cache alone can
    /// never report `cache_hit` across two `observe` calls; the disk file (TTL'd)
    /// is consulted on miss and written on `put`.
    pub fn with_disk_path(mut self, path: std::path::PathBuf) -> Self {
        self.disk_path = Some(path);
        self
    }

    fn disk_load_entry(&self, key: &CacheKey) -> Option<Vec<UiElement>> {
        let path = self.disk_path.as_ref()?;
        let _guard = self.disk_lock.lock().ok()?;
        let text = std::fs::read_to_string(path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        let entries = v.get("entries")?.as_array()?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        for e in entries {
            if e.get("serial").and_then(serde_json::Value::as_str) == Some(&key.serial)
                && e.get("window_generation_hash").and_then(serde_json::Value::as_str) == Some(&key.window_generation_hash)
                && e.get("frame_hash").and_then(serde_json::Value::as_str) == Some(&key.frame_hash)
            {
                let exp = e.get("expires_unix_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
                if exp > now_ms {
                    if let Some(elems) = e.get("elements") {
                        return serde_json::from_value(elems.clone()).ok();
                    }
                }
                return None;
            }
        }
        None
    }

    fn disk_store(&self, key: &CacheKey, elements: &[UiElement]) {
        let path = match self.disk_path.as_ref() {
            Some(p) => p.clone(),
            None => return,
        };
        let _guard = match self.disk_lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let expires_ms = std::time::SystemTime::now()
            .checked_add(self.ttl)
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut entries: Vec<serde_json::Value> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(arr) = v.get("entries").and_then(serde_json::Value::as_array) {
                    entries = arr.clone();
                }
            }
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        entries.retain(|e| e.get("expires_unix_ms").and_then(serde_json::Value::as_u64).unwrap_or(0) > now_ms);
        entries.retain(|e| !(e.get("serial").and_then(serde_json::Value::as_str) == Some(&key.serial)
            && e.get("frame_hash").and_then(serde_json::Value::as_str) == Some(&key.frame_hash)));
        let elems = serde_json::to_value(elements).unwrap_or(serde_json::json!([]));
        entries.push(serde_json::json!({
            "serial": key.serial,
            "window_generation_hash": key.window_generation_hash,
            "frame_hash": key.frame_hash,
            "expires_unix_ms": expires_ms,
            "elements": elems,
        }));
        if entries.len() > self.cap {
            entries.drain(0..entries.len() - self.cap);
        }
        let doc = serde_json::json!({ "entries": entries });
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = atomic_write_best_effort(&path, serde_json::to_string(&doc).unwrap_or_default().as_bytes());
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(std::sync::atomic::Ordering::Relaxed),
            misses: self.misses.load(std::sync::atomic::Ordering::Relaxed),
            len: self.inner.lock().map(|g| g.len()).unwrap_or(0),
        }
    }

    pub fn get(&self, key: &CacheKey) -> Option<Vec<UiElement>> {
        let now = std::time::Instant::now();
        {
            let mut map = self.inner.lock().ok()?;
            match map.get(key) {
                Some(e) if e.expires > now => {
                    self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Some(e.elements.clone());
                }
                Some(_) => {
                    map.remove(key);
                }
                None => {}
            }
        }
        // Cross-process fallback: a previous CLI invocation may have stored
        // this frame in the shared runtime-dir cache file.
        if let Some(elems) = self.disk_load_entry(key) {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Promote to memory so subsequent in-process lookups stay fast.
            if let Ok(mut map) = self.inner.lock() {
                map.insert(
                    key.clone(),
                    CacheEntry {
                        elements: elems.clone(),
                        expires: std::time::Instant::now() + self.ttl,
                    },
                );
            }
            return Some(elems);
        }
        self.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        None
    }

    pub fn put(&self, key: CacheKey, elements: Vec<UiElement>) {
        let expires = std::time::Instant::now() + self.ttl;
        let disk_elems = elements.clone();
        let mut map = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let is_new = !map.contains_key(&key);
        map.insert(
            key.clone(),
            CacheEntry { elements, expires },
        );
        drop(map);
        if is_new {
            if let Ok(mut order) = self.order.lock() {
                order.push_back(key.clone());
                while order.len() > self.cap {
                    if let Some(old) = order.pop_front() {
                        if let Ok(mut m) = self.inner.lock() {
                            m.remove(&old);
                        }
                    }
                }
            }
        }
        self.disk_store(&key, &disk_elems);
    }

    /// Fast path: return cached fused elements on hit; otherwise run `compute`, store, return.
    /// The `bool` is `cache_hit`.
    pub fn get_or_compute<F: FnOnce() -> Vec<UiElement>>(
        &self,
        key: &CacheKey,
        compute: F,
    ) -> (Vec<UiElement>, bool) {
        if let Some(v) = self.get(key) {
            return (v, true);
        }
        let v = compute();
        self.put(key.clone(), v.clone());
        (v, false)
    }

    pub fn invalidate(&self, key: &CacheKey) {
        if let Ok(mut m) = self.inner.lock() {
            m.remove(key);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut m) = self.inner.lock() {
            m.clear();
        }
        if let Ok(mut o) = self.order.lock() {
            o.clear();
        }
    }
}

impl Default for ObservationDeltaCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}

fn atomic_write_best_effort(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod delta_cache_tests {
    use super::*;

    fn text(label: &str, b: (i32, i32, i32, i32)) -> UiElement {
        let bounds = BBox::new(b.0, b.1, b.2, b.3);
        UiElement {
            element_ref: "@e0".into(), label: label.into(), role: "text".into(),
            source: "onnx_ocr".into(), bounds, center: bounds.center(),
            resource_id: None, package: None, clickable: false, enabled: true,
            confidence: Some(92.0), focused: false, selected: false, checked: false,
        }
    }

    fn key(serial: &str, win: &str, frame: &str) -> CacheKey {
        CacheKey { serial: serial.into(), window_generation_hash: win.into(), frame_hash: frame.into() }
    }
    #[test]
    fn cache_hit_skips_compute() {
        let c = ObservationDeltaCache::new(std::time::Duration::from_secs(60), 4);
        let k = key("SYNTH_SERIAL_001", "winA", "frame1");
        let (v1, hit1) = c.get_or_compute(&k, || vec![text("Hello", (0, 0, 100, 20))]);
        assert!(!hit1);
        let (v2, hit2) = c.get_or_compute(&k, || panic!("compute must not run on hit"));
        assert!(hit2);
        assert_eq!(v1[0].label, v2[0].label);
        assert_eq!(c.stats().hits, 1);
    }
    #[test]
    fn cache_invalidates_on_frame_or_window_change() {
        let c = ObservationDeltaCache::new(std::time::Duration::from_secs(60), 8);
        let _ = c.get_or_compute(&key("S", "winA", "f1"), || vec![text("A", (0, 0, 10, 10))]);
        assert!(c.get(&key("S", "winB", "f1")).is_none());
        assert!(c.get(&key("S", "winA", "f2")).is_none());
        assert!(c.get(&key("S2", "winA", "f1")).is_none());
    }
    #[test]
    fn cache_ttl_expiry_and_lru_cap() {
        let c = ObservationDeltaCache::new(std::time::Duration::from_millis(30), 2);
        c.put(key("S", "w", "f1"), vec![text("A", (0, 0, 10, 10))]);
        std::thread::sleep(std::time::Duration::from_millis(45));
        assert!(c.get(&key("S", "w", "f1")).is_none());
        let c2 = ObservationDeltaCache::new(std::time::Duration::from_secs(60), 2);
        c2.put(key("S", "w", "f1"), vec![]);
        c2.put(key("S", "w", "f2"), vec![]);
        c2.put(key("S", "w", "f3"), vec![]);
        assert!(c2.get(&key("S", "w", "f1")).is_none());
        assert!(c2.get(&key("S", "w", "f3")).is_some());
    }

    #[test]
    fn fusion_helpers_handle_extremes() {
        assert!(!is_counter_badge(""));
        assert!(!is_counter_badge("😀😀😀"));
        assert!(is_counter_badge("99+"));
        assert!(!is_counter_badge("1.2.3"));
        assert!(!is_counter_badge(".5"));
        assert!(!is_counter_badge("5."));
        assert!(row_anchor_ys(&[], 10, 3).is_empty());
        let mut extreme = text("x", (i32::MIN, i32::MAX, 10, 10));
        extreme.center = (i32::MAX, i32::MIN);
        let anchors = row_anchor_ys(&[extreme.clone(), extreme], i32::MAX, 2);
        let _ = anchors;
        let _ = fuse_text_and_icons(vec![text("카카오 😀", (i32::MAX, i32::MAX, i32::MAX, i32::MAX))], vec![], 100, 100);
        let _ = enrich_vision_elements_with_ax(vec![text("v", (0, 0, 10, 10))], &[text("a", (i32::MIN, i32::MIN, i32::MAX, i32::MAX))]);
    }
}
