//! Pure-Rust PP-OCR (PaddleOCR v4/v5) pipeline: **DBNet** text detection + **CRNN/SVTR CTC**
//! recognition.
//!
//! All pre/post-processing is always compiled and has no native dependencies:
//!
//! - [`preprocess_dbnet_image`]: resize (multiple of 32), ImageNet normalization, NCHW `f32`.
//! - [`decode_dbnet_prob_map`]: threshold -> 8-connected components -> unclip -> rescale.
//! - [`preprocess_crnn_crop`]: height-48 aspect-preserving resize + padding, range `[-1, 1]`.
//! - [`decode_ctc_greedy`]: blank-0 collapse + confidence, English / Korean / CJK dictionaries.
//!
//! Only the ONNX Runtime session execution in [`run_onnx_ocr`] requires `--features onnx`;
//! without it the function returns [`VisionError::OcrUnavailable`].

use std::path::{Path, PathBuf};

use image::RgbImage;
use image::imageops::{self, FilterType};

use crate::error::{VisionError, VisionResult};
use crate::ocr::{BBox, OcrEngine, UiElement};

/// Default longest-side limit for DBNet input (PP-OCR `det_limit_side_len`).
pub const DEFAULT_DBNET_LIMIT_SIDE_LEN: u32 = 960;
/// Recognition input height (PP-OCRv4 / v5 `rec_image_shape = [3, 48, W]`).
pub const CRNN_INPUT_HEIGHT: u32 = 48;
/// Widest recognition input (crops wider than this after resizing are squeezed to fit).
pub const CRNN_MAX_WIDTH: u32 = 1600;
/// Default DBNet binarization threshold (`det_db_thresh`).
pub const DEFAULT_DBNET_THRESHOLD: f32 = 0.3;
/// Default mean-probability filter for a detected box (`det_db_box_thresh`).
pub const DEFAULT_DBNET_BOX_THRESHOLD: f32 = 0.6;
/// Default unclip ratio (`det_db_unclip_ratio`).
pub const DEFAULT_DBNET_UNCLIP_RATIO: f32 = 1.5;

/// ImageNet mean / std (RGB order) used by PP-OCR detection models.
const IMAGENET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const IMAGENET_STD: [f32; 3] = [0.229, 0.224, 0.225];

/// Filename of the OCR dictionary inside the model directory.
pub const OCR_DICT_FILENAME: &str = "ppocr_dict.txt";
/// Filename of the DBNet detection model inside the model directory.
pub const OCR_DET_MODEL_FILENAME: &str = "ppocr_det.onnx";
/// Filename of the CRNN recognition model inside the model directory.
pub const OCR_REC_MODEL_FILENAME: &str = "ppocr_rec.onnx";

// ---------------------------------------------------------------------------
// DBNet preprocessing
// ---------------------------------------------------------------------------

/// Detection tensor plus the geometry needed to map outputs back to the source image.
#[derive(Debug, Clone, PartialEq)]
pub struct DbnetInput {
    /// Contiguous `[1, 3, height, width]` `f32` tensor.
    pub data: Vec<f32>,
    /// Resized width (multiple of 32).
    pub width: u32,
    /// Resized height (multiple of 32).
    pub height: u32,
    pub orig_width: u32,
    pub orig_height: u32,
}

fn round_to_multiple_of_32(v: f32) -> u32 {
    (((v / 32.0).round() as u32).max(1)) * 32
}

/// Resize so the longest side is at most `limit_side_len`, round both sides to a multiple of 32
/// and apply ImageNet normalization, producing an NCHW `f32` tensor.
pub fn preprocess_dbnet_image(img: &RgbImage, limit_side_len: u32) -> VisionResult<DbnetInput> {
    let (ow, oh) = img.dimensions();
    if ow == 0 || oh == 0 {
        return Err(VisionError::InvalidArgs(
            "DBNet input image has zero size".into(),
        ));
    }
    let limit = limit_side_len.max(32);
    let max_side = ow.max(oh);
    let ratio = if max_side > limit {
        limit as f32 / max_side as f32
    } else {
        1.0
    };
    let nw = round_to_multiple_of_32(ow as f32 * ratio);
    let nh = round_to_multiple_of_32(oh as f32 * ratio);
    let resized;
    let src = if (nw, nh) == (ow, oh) {
        img
    } else {
        resized = imageops::resize(img, nw, nh, FilterType::Triangle);
        &resized
    };
    let plane = (nw * nh) as usize;
    let mut data = vec![0.0f32; 3 * plane];
    for (i, px) in src.pixels().enumerate() {
        for c in 0..3 {
            data[c * plane + i] = (f32::from(px.0[c]) / 255.0 - IMAGENET_MEAN[c]) / IMAGENET_STD[c];
        }
    }
    Ok(DbnetInput {
        data,
        width: nw,
        height: nh,
        orig_width: ow,
        orig_height: oh,
    })
}

// ---------------------------------------------------------------------------
// DBNet postprocessing
// ---------------------------------------------------------------------------

/// Post-processing parameters for [`decode_dbnet_prob_map`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DbnetDecodeOptions {
    /// Probability above which a pixel is text.
    pub threshold: f32,
    /// Minimum mean probability of a component.
    pub box_threshold: f32,
    /// Expansion ratio (`distance = area * ratio / perimeter`).
    pub unclip_ratio: f32,
    /// Minimum shortest side of a component in probability-map pixels.
    pub min_size: i32,
    /// Maximum number of boxes returned (highest score first when truncated).
    pub max_candidates: usize,
}

impl Default for DbnetDecodeOptions {
    fn default() -> Self {
        Self {
            threshold: DEFAULT_DBNET_THRESHOLD,
            box_threshold: DEFAULT_DBNET_BOX_THRESHOLD,
            unclip_ratio: DEFAULT_DBNET_UNCLIP_RATIO,
            min_size: 3,
            max_candidates: 1000,
        }
    }
}

/// A detected text region in source-image pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextBox {
    pub bounds: BBox,
    /// Mean DBNet probability of the component (`0.0..=1.0`).
    pub score: f32,
}

/// Decode a DBNet probability map (`map_w * map_h`, row-major, values in `0..=1`) into text
/// boxes in an `orig_w x orig_h` image: binarize with `opts.threshold`, label 8-connected
/// components, drop weak / tiny ones, unclip, and rescale. Boxes are sorted in reading order
/// (top-to-bottom, then left-to-right).
pub fn decode_dbnet_prob_map(
    prob: &[f32],
    map_w: usize,
    map_h: usize,
    orig_w: u32,
    orig_h: u32,
    opts: &DbnetDecodeOptions,
) -> VisionResult<Vec<TextBox>> {
    if map_w == 0 || map_h == 0 || prob.len() != map_w * map_h {
        return Err(VisionError::InvalidArgs(format!(
            "DBNet probability map has {} values but expected {map_w}x{map_h}",
            prob.len()
        )));
    }
    let mut visited = vec![false; prob.len()];
    let mut stack: Vec<usize> = Vec::new();
    let mut boxes: Vec<TextBox> = Vec::new();
    for start in 0..prob.len() {
        if visited[start] || prob[start] <= opts.threshold {
            continue;
        }
        visited[start] = true;
        stack.push(start);
        let (mut min_x, mut max_x) = (usize::MAX, 0usize);
        let (mut min_y, mut max_y) = (usize::MAX, 0usize);
        let (mut sum, mut count) = (0.0f64, 0usize);
        while let Some(idx) = stack.pop() {
            let (x, y) = (idx % map_w, idx / map_w);
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);
            sum += f64::from(prob[idx]);
            count += 1;
            for dy in -1i64..=1 {
                for dx in -1i64..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let (nx, ny) = (x as i64 + dx, y as i64 + dy);
                    if nx < 0 || ny < 0 || nx >= map_w as i64 || ny >= map_h as i64 {
                        continue;
                    }
                    let nidx = ny as usize * map_w + nx as usize;
                    if !visited[nidx] && prob[nidx] > opts.threshold {
                        visited[nidx] = true;
                        stack.push(nidx);
                    }
                }
            }
        }
        let comp_score = (sum / count as f64) as f32;
        let pieces = split_wide_component_x(
            prob,
            map_w,
            map_h,
            min_x,
            min_y,
            max_x + 1,
            max_y + 1,
            DEFAULT_WIDE_SPLIT_MIN_ASPECT,
            DEFAULT_WIDE_SPLIT_VALLEY_THRESH,
        );
        let split = pieces.len() > 1;
        for (k, &(px0, py0, px1, py1)) in pieces.iter().enumerate() {
            let (bw, bh) = ((px1 - px0) as f32, (py1 - py0) as f32);
            if bw.min(bh) < opts.min_size as f32 {
                continue;
            }
            let score = if split {
                mean_prob_above(prob, map_w, px0, py0, px1, py1, opts.threshold)
            } else {
                comp_score
            };
            if score < opts.box_threshold {
                continue;
            }
            // Unclip the shrunken DB kernel back to the text extent.
            let dist = bw * bh * opts.unclip_ratio / (2.0 * (bw + bh));
            // Never unclip a split piece past the middle of the valley shared with its sibling.
            let left_limit = if k > 0 {
                (pieces[k - 1].2 + px0) as f32 / 2.0
            } else {
                0.0
            };
            let right_limit = pieces
                .get(k + 1)
                .map_or(map_w as f32, |next| (px1 + next.0) as f32 / 2.0);
            let x1 = (px0 as f32 - dist).max(left_limit);
            let y1 = (py0 as f32 - dist).max(0.0);
            let x2 = (px1 as f32 + dist).min(right_limit);
            let y2 = (py1 as f32 + dist).min(map_h as f32);
            let sx = orig_w as f32 / map_w as f32;
            let sy = orig_h as f32 / map_h as f32;
            let ox1 = ((x1 * sx).floor() as i32).clamp(0, orig_w as i32);
            let oy1 = ((y1 * sy).floor() as i32).clamp(0, orig_h as i32);
            let ox2 = ((x2 * sx).ceil() as i32).clamp(0, orig_w as i32);
            let oy2 = ((y2 * sy).ceil() as i32).clamp(0, orig_h as i32);
            if ox2 <= ox1 || oy2 <= oy1 {
                continue;
            }
            boxes.push(TextBox {
                bounds: BBox::new(ox1, oy1, ox2 - ox1, oy2 - oy1),
                score,
            });
        }
    }
    let mut boxes = dedup_text_boxes(boxes);
    if boxes.len() > opts.max_candidates {
        boxes.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        boxes.truncate(opts.max_candidates);
    }
    sort_reading_order(&mut boxes);
    Ok(boxes)
}

// ---------------------------------------------------------------------------
// Reading order, de-duplication and mixed-script line merging
// ---------------------------------------------------------------------------

/// Minimum vertical overlap (fraction of the shorter box height) for two boxes to share a line.
pub const READING_ORDER_LINE_OVERLAP: f32 = 0.5;
/// [`dedup_text_boxes`] suppresses a lower-score box whose IoU with a kept box reaches this.
pub const DEDUP_IOU_THRESHOLD: f32 = 0.7;
/// [`dedup_text_boxes`] suppresses a lower-score box when this fraction of its own area lies
/// inside a kept box.
pub const DEDUP_CONTAINMENT_THRESHOLD: f32 = 0.9;
/// Default maximum horizontal gap, as a multiple of line height, bridged by
/// [`merge_script_boundary_items`].
pub const DEFAULT_SCRIPT_MERGE_MAX_GAP_RATIO: f32 = 0.6;

/// Vertical overlap of two boxes divided by the shorter box height (`0.0..=1.0`).
fn vertical_overlap_ratio(a: &BBox, b: &BBox) -> f32 {
    let top = a.y.max(b.y);
    let bottom = a.y2().min(b.y2());
    let shorter = a.height.min(b.height);
    if bottom <= top || shorter <= 0 {
        return 0.0;
    }
    (bottom - top) as f32 / shorter as f32
}

/// Group boxes into visual lines by vertical overlap. Returns, for every line (top to bottom), the
/// box indices ordered left to right. A box joins the first line whose anchor (its top-most box by
/// vertical centre) overlaps it by at least [`READING_ORDER_LINE_OVERLAP`] of the shorter height,
/// so 1-2 px detection jitter or mixed-size neighbours (a small Latin token beside a taller Hangul
/// one) no longer split a line, while the grouping stays deterministic.
pub fn group_boxes_into_lines(boxes: &[BBox]) -> Vec<Vec<usize>> {
    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by_key(|&i| {
        let b = &boxes[i];
        (b.y * 2 + b.height, b.x, b.width, b.height, i)
    });
    let mut lines: Vec<(usize, Vec<usize>)> = Vec::new();
    for i in order {
        let joined = lines
            .iter_mut()
            .find(|(anchor, _)| {
                vertical_overlap_ratio(&boxes[*anchor], &boxes[i]) >= READING_ORDER_LINE_OVERLAP
            })
            .map(|(_, members)| members.push(i))
            .is_some();
        if !joined {
            lines.push((i, vec![i]));
        }
    }
    for (_, members) in &mut lines {
        members.sort_by_key(|&i| (boxes[i].x, boxes[i].y, boxes[i].width, i));
    }
    lines.sort_by_key(|(anchor, members)| {
        let b = &boxes[*anchor];
        (b.y * 2 + b.height, boxes[members[0]].x, *anchor)
    });
    lines.into_iter().map(|(_, m)| m).collect()
}

/// Sort text boxes into reading order: lines top-to-bottom ([`group_boxes_into_lines`]), each line
/// left-to-right.
pub fn sort_reading_order(boxes: &mut Vec<TextBox>) {
    let bounds: Vec<BBox> = boxes.iter().map(|b| b.bounds).collect();
    let order: Vec<usize> = group_boxes_into_lines(&bounds)
        .into_iter()
        .flatten()
        .collect();
    let sorted: Vec<TextBox> = order.into_iter().map(|i| boxes[i]).collect();
    *boxes = sorted;
}

fn intersection_area(a: &BBox, b: &BBox) -> i64 {
    let w = (a.x2().min(b.x2()) - a.x.max(b.x)).max(0);
    let h = (a.y2().min(b.y2()) - a.y.max(b.y)).max(0);
    i64::from(w) * i64::from(h)
}

/// Non-maximum suppression for spurious text boxes: boxes are visited by descending score (ties:
/// larger area, then top-left position) and one is dropped when a kept box overlaps it with
/// IoU >= [`DEDUP_IOU_THRESHOLD`] or already contains >= [`DEDUP_CONTAINMENT_THRESHOLD`] of its
/// area. Adjacent (touching, non-overlapping) boxes - e.g. wide-chip split pieces - are untouched.
/// The result is in reading order.
pub fn dedup_text_boxes(boxes: Vec<TextBox>) -> Vec<TextBox> {
    let mut ranked = boxes;
    ranked.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.bounds.area().cmp(&a.bounds.area()))
            .then_with(|| (a.bounds.y, a.bounds.x).cmp(&(b.bounds.y, b.bounds.x)))
    });
    let mut kept: Vec<TextBox> = Vec::with_capacity(ranked.len());
    for cand in ranked {
        let area = cand.bounds.area();
        let suppressed = kept.iter().any(|k| {
            let inter = intersection_area(&k.bounds, &cand.bounds);
            if inter == 0 {
                return false;
            }
            let union = k.bounds.area() + area - inter;
            let iou = inter as f32 / union.max(1) as f32;
            let contained = inter as f32 / area.max(1) as f32;
            iou >= DEDUP_IOU_THRESHOLD || contained >= DEDUP_CONTAINMENT_THRESHOLD
        });
        if !suppressed {
            kept.push(cand);
        }
    }
    sort_reading_order(&mut kept);
    kept
}

/// Dominant script family of recognized text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptClass {
    /// Only Hangul / CJK / kana letters (plus punctuation / spaces).
    Cjk,
    /// Only Latin letters / digits (plus punctuation / spaces).
    Latin,
    /// Both Hangul/CJK and Latin/digit characters.
    Mixed,
    /// Neither (symbols, empty).
    Other,
}

/// Classify `text` by the scripts it contains.
pub fn script_class(text: &str) -> ScriptClass {
    let (mut cjk, mut latin) = (false, false);
    for c in text.chars() {
        if is_hangul_or_cjk(c) {
            cjk = true;
        } else if c.is_alphanumeric() {
            latin = true;
        }
    }
    match (cjk, latin) {
        (true, true) => ScriptClass::Mixed,
        (true, false) => ScriptClass::Cjk,
        (false, true) => ScriptClass::Latin,
        (false, false) => ScriptClass::Other,
    }
}

fn edge_is_cjk(text: &str, last: bool) -> Option<bool> {
    let mut chars = text.chars().filter(|c| c.is_alphanumeric());
    let c = if last {
        chars.next_back()
    } else {
        chars.next()
    }?;
    Some(is_hangul_or_cjk(c))
}

fn weight_chars(text: &str) -> f32 {
    text.chars().filter(|c| !c.is_whitespace()).count().max(1) as f32
}

/// Join recognized fragments that the detector split at a Hangul <-> Latin/digit boundary on the
/// same visual line (`"카카오"` + `"Talk"`, `"Wi-Fi"` + `"설정"`), so mixed-script labels become one
/// element. Only a script boundary merges (CJK next to CJK or Latin next to Latin stays separate),
/// the horizontal gap must be within `max_gap_ratio` x line height (a small overlap is tolerated),
/// and vertical overlap must be >= 0.6. Text joins with a single space when the gap is at least
/// 0.2 x line height, otherwise directly; confidence is character-weighted; chains
/// (`한글 English 한글`) collapse into one element. Output is in reading order.
pub fn merge_script_boundary_items(
    items: Vec<(TextBox, CtcDecoded)>,
    max_gap_ratio: f32,
) -> Vec<(TextBox, CtcDecoded)> {
    if items.len() < 2 {
        return items;
    }
    let bounds: Vec<BBox> = items.iter().map(|(tb, _)| tb.bounds).collect();
    let mut out: Vec<(TextBox, CtcDecoded)> = Vec::with_capacity(items.len());
    for line in group_boxes_into_lines(&bounds) {
        let mut cur: Option<(TextBox, CtcDecoded)> = None;
        for idx in line {
            let (tb, dec) = &items[idx];
            let Some((ctb, cdec)) = cur.as_mut() else {
                cur = Some((*tb, dec.clone()));
                continue;
            };
            let h = ctb.bounds.height.max(tb.bounds.height).max(1) as f32;
            let gap = (tb.bounds.x - ctb.bounds.x2()) as f32;
            let boundary = matches!(
                (edge_is_cjk(&cdec.text, true), edge_is_cjk(&dec.text, false)),
                (Some(a), Some(b)) if a != b
            );
            let mergeable = boundary
                && gap >= -0.25 * h
                && gap <= max_gap_ratio.max(0.0) * h
                && vertical_overlap_ratio(&ctb.bounds, &tb.bounds) >= 0.6;
            if !mergeable {
                if let Some(prev) = cur.take() {
                    out.push(prev);
                }
                cur = Some((*tb, dec.clone()));
                continue;
            }
            let (w1, w2) = (weight_chars(&cdec.text), weight_chars(&dec.text));
            let sep = if gap >= 0.2 * h { " " } else { "" };
            cdec.text = format!("{}{sep}{}", cdec.text.trim_end(), dec.text.trim_start());
            cdec.confidence = (cdec.confidence * w1 + dec.confidence * w2) / (w1 + w2);
            let x1 = ctb.bounds.x.min(tb.bounds.x);
            let y1 = ctb.bounds.y.min(tb.bounds.y);
            let x2 = ctb.bounds.x2().max(tb.bounds.x2());
            let y2 = ctb.bounds.y2().max(tb.bounds.y2());
            ctb.bounds = BBox::new(x1, y1, x2 - x1, y2 - y1);
            ctb.score = ctb.score.max(tb.score);
        }
        if let Some(last) = cur.take() {
            out.push(last);
        }
    }
    out
}

/// Default minimum width/height ratio before [`decode_dbnet_prob_map`] tries to split a
/// connected component along vertical probability valleys.
pub const DEFAULT_WIDE_SPLIT_MIN_ASPECT: f32 = 4.0;
/// Default column-maximum probability below which a column counts as a split valley.
pub const DEFAULT_WIDE_SPLIT_VALLEY_THRESH: f32 = 0.45;

fn mean_prob_above(
    prob: &[f32],
    map_w: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    threshold: f32,
) -> f32 {
    let (mut sum, mut n) = (0.0f64, 0usize);
    for y in y0..y1 {
        for &p in &prob[y * map_w + x0..y * map_w + x1] {
            if p > threshold {
                sum += f64::from(p);
                n += 1;
            }
        }
    }
    if n == 0 { 0.0 } else { (sum / n as f64) as f32 }
}

/// Split one wide (merged) DBNet component along vertical probability valleys.
///
/// The component rectangle is the half-open `[x0, x1) x [y0, y1)` in probability-map pixels.
/// When `width / height >= min_aspect`, every column whose maximum probability is below
/// `valley_thresh` is a valley; maximal valley runs separate the rectangle into sub-rectangles
/// (also half-open, returned as `(x0, y0, x1, y1)` left-to-right). Sub-rectangles narrower than
/// half the component height are merged into their neighbour so glyph-level dips never
/// over-split. Rectangles that are not wide enough, contain no valley, or fall outside the map
/// are returned unchanged as a single entry.
#[allow(clippy::too_many_arguments)]
pub fn split_wide_component_x(
    prob_map: &[f32],
    map_w: usize,
    map_h: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    min_aspect: f32,
    valley_thresh: f32,
) -> Vec<(usize, usize, usize, usize)> {
    let whole = vec![(x0, y0, x1, y1)];
    if x1 <= x0 || y1 <= y0 || x1 > map_w || y1 > map_h || prob_map.len() < map_w * map_h {
        return whole;
    }
    let (w, h) = (x1 - x0, y1 - y0);
    if (w as f32) < min_aspect * h as f32 {
        return whole;
    }
    let col_max: Vec<f32> = (x0..x1)
        .map(|x| {
            (y0..y1)
                .map(|y| prob_map[y * map_w + x])
                .fold(0.0f32, f32::max)
        })
        .collect();
    // Maximal runs of non-valley columns (relative to x0).
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &m) in col_max.iter().enumerate() {
        if m >= valley_thresh {
            start.get_or_insert(i);
        } else if let Some(st) = start.take() {
            segments.push((st, i));
        }
    }
    if let Some(st) = start {
        segments.push((st, w));
    }
    if segments.len() < 2 {
        return whole;
    }
    let min_seg = (h / 2).max(2);
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (sx0, sx1) in segments {
        match merged.last_mut() {
            Some(prev) if sx1 - sx0 < min_seg => prev.1 = sx1,
            _ => merged.push((sx0, sx1)),
        }
    }
    if merged.len() >= 2 && merged[0].1 - merged[0].0 < min_seg {
        let first = merged.remove(0);
        merged[0].0 = first.0;
    }
    if merged.len() < 2 {
        return whole;
    }
    merged
        .into_iter()
        .map(|(sx0, sx1)| (x0 + sx0, y0, x0 + sx1, y1))
        .collect()
}

// ---------------------------------------------------------------------------
// CRNN preprocessing
// ---------------------------------------------------------------------------

/// Recognition tensor `[1, 3, 48, width]`.
#[derive(Debug, Clone, PartialEq)]
pub struct CrnnInput {
    pub data: Vec<f32>,
    /// Padded tensor width (multiple of 8, at least 48).
    pub width: u32,
    /// Always [`CRNN_INPUT_HEIGHT`].
    pub height: u32,
    /// Width of the real (non-padding) content.
    pub content_width: u32,
}

/// Per-channel median colour of the image perimeter (top / bottom rows and left / right
/// columns). Used as a background estimate when padding recognition crops so padding blends in
/// with the text background instead of introducing a hard edge. An empty image yields mid-grey.
pub fn border_median_rgb(img: &RgbImage) -> [u8; 3] {
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return [127, 127, 127];
    }
    let mut chans: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut push = |x: u32, y: u32| {
        let px = img.get_pixel(x, y).0;
        for (c, v) in chans.iter_mut().zip(px) {
            c.push(v);
        }
    };
    for x in 0..w {
        push(x, 0);
        if h > 1 {
            push(x, h - 1);
        }
    }
    for y in 1..h.saturating_sub(1) {
        push(0, y);
        if w > 1 {
            push(w - 1, y);
        }
    }
    let mut out = [0u8; 3];
    for (o, c) in out.iter_mut().zip(chans.iter_mut()) {
        c.sort_unstable();
        let n = c.len();
        *o = if n.rem_euclid(2) == 1 {
            c[n / 2]
        } else {
            (u16::from(c[n / 2 - 1]) + u16::from(c[n / 2])).div_ceil(2) as u8
        };
    }
    out
}

/// Recognition batch size used by [`run_onnx_ocr_with_options`] (width-sorted chunks).
pub const CRNN_BATCH_SIZE: usize = 16;

fn crnn_norm(v: u8) -> f32 {
    (f32::from(v) / 255.0 - 0.5) / 0.5
}

fn crop_rgb(img: &RgbImage, bounds: BBox) -> VisionResult<RgbImage> {
    let (iw, ih) = (img.width() as i32, img.height() as i32);
    let x1 = bounds.x.clamp(0, iw);
    let y1 = bounds.y.clamp(0, ih);
    let x2 = bounds.x2().clamp(0, iw);
    let y2 = bounds.y2().clamp(0, ih);
    if x2 <= x1 || y2 <= y1 {
        return Err(VisionError::InvalidArgs(format!(
            "CRNN crop {bounds:?} lies outside image bounds {iw}x{ih}"
        )));
    }
    Ok(image::imageops::crop_imm(
        img,
        x1 as u32,
        y1 as u32,
        (x2 - x1) as u32,
        (y2 - y1) as u32,
    )
    .to_image())
}

/// Resize a crop to height 48 (aspect-preserving, width capped at [`CRNN_MAX_WIDTH`]) and
/// return it with its content width. Degenerate crops become one mid-grey column.
fn resize_for_crnn(crop: &RgbImage) -> (RgbImage, u32) {
    if crop.width() == 0 || crop.height() == 0 {
        let blank = RgbImage::from_pixel(1, CRNN_INPUT_HEIGHT, image::Rgb([127, 127, 127]));
        return (blank, 1);
    }
    let ratio = crop.width() as f32 / crop.height() as f32;
    let content_w = ((CRNN_INPUT_HEIGHT as f32 * ratio).ceil() as u32).clamp(1, CRNN_MAX_WIDTH);
    (
        imageops::resize(crop, content_w, CRNN_INPUT_HEIGHT, FilterType::Triangle),
        content_w,
    )
}

fn padded_crnn_width(content_w: u32) -> u32 {
    (content_w.div_ceil(8) * 8).max(48)
}

/// Fill a `[3, 48, padded_w]` plane block with the normalized `fill` colour, then draw `resized`.
fn write_crnn_plane(out: &mut [f32], resized: &RgbImage, padded_w: u32, fill: [u8; 3]) {
    let plane = (CRNN_INPUT_HEIGHT * padded_w) as usize;
    for (c, &f) in fill.iter().enumerate() {
        out[c * plane..(c + 1) * plane].fill(crnn_norm(f));
    }
    for (x, y, px) in resized.enumerate_pixels() {
        let i = (y * padded_w + x) as usize;
        for c in 0..3 {
            out[c * plane + i] = crnn_norm(px.0[c]);
        }
    }
}

/// Crop `bounds` from `img`, resize to height 48 preserving aspect ratio, normalize to
/// `[-1, 1]` (`(v / 255 - 0.5) / 0.5`) and right-pad to a multiple of 8 (min 48) with the
/// normalized [`border_median_rgb`] colour of the crop.
pub fn preprocess_crnn_crop(img: &RgbImage, bounds: BBox) -> VisionResult<CrnnInput> {
    let crop = crop_rgb(img, bounds)?;
    let (resized, content_w) = resize_for_crnn(&crop);
    let padded_w = padded_crnn_width(content_w);
    let mut data = vec![0.0f32; 3 * (CRNN_INPUT_HEIGHT * padded_w) as usize];
    write_crnn_plane(&mut data, &resized, padded_w, border_median_rgb(&resized));
    Ok(CrnnInput {
        data,
        width: padded_w,
        height: CRNN_INPUT_HEIGHT,
        content_width: content_w,
    })
}

/// One width-homogeneous recognition batch: `[batch, 3, 48, width]` `f32` tensor.
#[derive(Debug, Clone, PartialEq)]
pub struct CrnnBatchInput {
    pub data: Vec<f32>,
    /// Number of crops in the batch.
    pub batch: usize,
    /// Padded tensor width shared by the whole batch (multiple of 8, at least 48).
    pub width: u32,
    /// Always [`CRNN_INPUT_HEIGHT`].
    pub height: u32,
    /// Resized (pre-padding) content width of every crop, in batch order.
    pub resized_widths: Vec<u32>,
    /// Index of every crop in the slice passed to [`preprocess_crnn_batch`].
    pub indices: Vec<usize>,
}

/// Build width-sorted recognition batches of at most `max_batch_size` crops (`0` falls back to
/// [`CRNN_BATCH_SIZE`]). Crops are sorted by resized width so each batch pads little; each crop
/// is right-padded to the batch width with its own [`border_median_rgb`] colour.
pub fn preprocess_crnn_batch(crops: &[RgbImage], max_batch_size: usize) -> Vec<CrnnBatchInput> {
    let chunk = if max_batch_size == 0 {
        CRNN_BATCH_SIZE
    } else {
        max_batch_size
    };
    let mut resized: Vec<(usize, RgbImage, u32)> = crops
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let (r, w) = resize_for_crnn(c);
            (i, r, w)
        })
        .collect();
    resized.sort_by_key(|(i, _, w)| (*w, *i));
    resized
        .chunks(chunk)
        .map(|group| {
            let max_w = group.iter().map(|(_, _, w)| *w).max().unwrap_or(1);
            let width = padded_crnn_width(max_w);
            let per = 3 * (CRNN_INPUT_HEIGHT * width) as usize;
            let mut data = vec![0.0f32; per * group.len()];
            for (slot, (_, img, _)) in group.iter().enumerate() {
                write_crnn_plane(
                    &mut data[slot * per..(slot + 1) * per],
                    img,
                    width,
                    border_median_rgb(img),
                );
            }
            CrnnBatchInput {
                data,
                batch: group.len(),
                width,
                height: CRNN_INPUT_HEIGHT,
                resized_widths: group.iter().map(|(_, _, w)| *w).collect(),
                indices: group.iter().map(|(i, _, _)| *i).collect(),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// CTC decoding + dictionary
// ---------------------------------------------------------------------------

/// Parse a PaddleOCR dictionary (one token per line, UTF-8, English / Korean / CJK) into a CTC
/// vocabulary: index `0` is the CTC blank (`""`), indices `1..=N` are the dictionary lines, and
/// a trailing space token is appended (`use_space_char = true`).
pub fn parse_ocr_dictionary(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut vocab = vec![String::new()];
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        vocab.push(line.to_string());
    }
    vocab.push(" ".to_string());
    vocab
}

/// Read and parse a PaddleOCR dictionary file; see [`parse_ocr_dictionary`].
pub fn load_ocr_dictionary(path: &Path) -> VisionResult<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    let vocab = parse_ocr_dictionary(&text);
    if vocab.len() <= 2 {
        return Err(VisionError::InvalidArgs(format!(
            "OCR dictionary '{}' contains no tokens",
            path.display()
        )));
    }
    Ok(vocab)
}

/// Result of [`decode_ctc_greedy`].
#[derive(Debug, Clone, PartialEq)]
pub struct CtcDecoded {
    pub text: String,
    /// Mean per-token probability of emitted tokens (`0.0..=1.0`; `0.0` for empty text).
    pub confidence: f32,
}

/// Greedy CTC decode: per time-step argmax, collapse consecutive repeats, drop blank (class 0).
///
/// `logits` holds one row of class scores per time step. Rows that already look like a
/// probability distribution (non-negative, sum ~ 1, as exported by PP-OCR) are used directly;
/// otherwise a softmax is applied. Class ids beyond `vocab` are ignored.
pub fn decode_ctc_greedy(logits: &[Vec<f32>], vocab: &[String]) -> CtcDecoded {
    let mut text = String::new();
    let (mut conf_sum, mut conf_n) = (0.0f64, 0usize);
    let mut prev = 0usize;
    for row in logits {
        if row.is_empty() {
            continue;
        }
        let (mut best, mut best_v) = (0usize, f32::NEG_INFINITY);
        let (mut sum, mut non_negative) = (0.0f32, true);
        for (i, &v) in row.iter().enumerate() {
            if v > best_v {
                best = i;
                best_v = v;
            }
            sum += v;
            non_negative &= v >= 0.0;
        }
        let is_prob = non_negative && (sum - 1.0).abs() < 0.05;
        let prob = if is_prob {
            best_v
        } else {
            let denom: f32 = row.iter().map(|&v| (v - best_v).exp()).sum();
            1.0 / denom
        };
        if best != 0 && best != prev {
            if let Some(tok) = vocab.get(best) {
                text.push_str(tok);
                conf_sum += f64::from(prob);
                conf_n += 1;
            }
        }
        prev = best;
    }
    let confidence = if conf_n == 0 {
        0.0
    } else {
        (conf_sum / conf_n as f64) as f32
    };
    CtcDecoded { text, confidence }
}

/// Number of CTC time steps that cover real (non-padding) content for one crop in a batch:
/// `ceil(seq_len * crop_resized_w / batch_max_w)`, clamped to `1..=seq_len` (`0` when
/// `seq_len == 0`). Steps beyond it only see padding and must not be decoded.
pub fn ctc_valid_steps(crop_resized_w: u32, batch_max_w: u32, seq_len: usize) -> usize {
    if seq_len == 0 {
        return 0;
    }
    if batch_max_w == 0 {
        return seq_len;
    }
    let num = seq_len as u64 * u64::from(crop_resized_w);
    (num.div_ceil(u64::from(batch_max_w)) as usize).clamp(1, seq_len)
}

fn is_hangul_or_cjk(c: char) -> bool {
    matches!(c,
        '\u{1100}'..='\u{11FF}'
        | '\u{3130}'..='\u{318F}'
        | '\u{AC00}'..='\u{D7AF}'
        | '\u{3040}'..='\u{30FF}'
        | '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}')
}

/// Minimum recognition confidence (`0.0..=1.0`) for text containing Hangul / CJK characters.
pub const REC_MIN_CONF_CJK: f32 = 0.30;
/// Minimum recognition confidence for ordinary Latin text of three or more characters.
pub const REC_MIN_CONF_LATIN: f32 = 0.50;
/// Minimum recognition confidence for one- or two-character Latin / digit / symbol text.
pub const REC_MIN_CONF_SHORT: f32 = 0.80;

/// Decide whether a recognized token is trustworthy. Hangul / CJK text is accepted at the
/// lower [`REC_MIN_CONF_CJK`]; 1-2 character Latin / digit / symbol results (typical hallucinated
/// noise on icons) need [`REC_MIN_CONF_SHORT`]; longer Latin text needs [`REC_MIN_CONF_LATIN`].
/// `confidence` is on the `0.0..=1.0` scale of [`CtcDecoded::confidence`].
pub fn accept_rec_token(text: &str, confidence: f32) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || !confidence.is_finite() {
        return false;
    }
    if trimmed.chars().any(is_hangul_or_cjk) {
        return confidence >= REC_MIN_CONF_CJK;
    }
    if trimmed.chars().filter(|c| !c.is_whitespace()).count() <= 2 {
        confidence >= REC_MIN_CONF_SHORT
    } else {
        confidence >= REC_MIN_CONF_LATIN
    }
}

/// Decode one recognition batch output (`logits`: row-major `[batch, seq_len, classes]`) into
/// one [`CtcDecoded`] per crop (batch order), ignoring padding-only time steps via
/// [`ctc_valid_steps`].
pub fn decode_crnn_batch_logits(
    logits: &[f32],
    dims: [usize; 3],
    batch: &CrnnBatchInput,
    vocab: &[String],
) -> VisionResult<Vec<CtcDecoded>> {
    let [b, seq, classes] = dims;
    if b != batch.batch || classes == 0 || logits.len() < b * seq * classes {
        return Err(VisionError::Backend(format!(
            "unexpected CRNN batch output shape {dims:?} for batch of {}",
            batch.batch
        )));
    }
    Ok((0..b)
        .map(|i| {
            let valid = ctc_valid_steps(batch.resized_widths[i], batch.width, seq);
            let base = i * seq * classes;
            let rows: Vec<Vec<f32>> = (0..valid)
                .map(|t| logits[base + t * classes..base + (t + 1) * classes].to_vec())
                .collect();
            decode_ctc_greedy(&rows, vocab)
        })
        .collect())
}

/// Build normalized [`UiElement`]s (`source: "onnx_ocr"`, confidence normalized to `0.0..=1.0`
/// to match Tesseract and Apple Vision) from detected boxes and recognized text. Empty text is
/// dropped and elements below `min_confidence` (`0.0..=100.0` percentage scale) are filtered.
pub fn assemble_ocr_elements(
    items: &[(TextBox, CtcDecoded)],
    min_confidence: f64,
) -> Vec<UiElement> {
    let mut out = Vec::new();
    for (tb, dec) in items {
        let label = dec.text.trim();
        if label.is_empty() {
            continue;
        }
        let Some(conf) = crate::ocr::filter_and_normalize_unit_confidence(
            f64::from(dec.confidence),
            min_confidence,
        ) else {
            continue;
        };
        out.push(UiElement {
            element_ref: format!("@e{}", out.len() + 1),
            label: label.to_string(),
            role: "text".into(),
            source: "onnx_ocr".into(),
            bounds: tb.bounds,
            center: tb.bounds.center(),
            resource_id: None,
            package: None,
            clickable: false,
            enabled: true,
            confidence: Some(conf),
            focused: false,
            selected: false,
            checked: false,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/// Tunables for [`run_onnx_ocr_with_options`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OnnxOcrOptions {
    pub limit_side_len: u32,
    pub decode: DbnetDecodeOptions,
    /// Minimum recognition confidence on the 0-100 scale.
    pub min_confidence: f64,
    /// Merge fragments split at a Hangul <-> Latin boundary on one line
    /// ([`merge_script_boundary_items`]).
    pub merge_script_fragments: bool,
}

impl Default for OnnxOcrOptions {
    fn default() -> Self {
        Self {
            limit_side_len: DEFAULT_DBNET_LIMIT_SIDE_LEN,
            decode: DbnetDecodeOptions::default(),
            min_confidence: 35.0,
            merge_script_fragments: true,
        }
    }
}

#[cfg(feature = "onnx")]
pub(crate) fn load_session(
    path: &Path,
) -> VisionResult<std::sync::Arc<std::sync::Mutex<ort::session::Session>>> {
    crate::ort_runtime::cached_ort_session(path)
}

#[cfg(feature = "onnx")]
pub(crate) fn run_f32(
    session: &std::sync::Mutex<ort::session::Session>,
    dims: [usize; 4],
    data: Vec<f32>,
) -> VisionResult<(Vec<usize>, Vec<f32>)> {
    let mut session = session
        .lock()
        .map_err(|e| VisionError::LockPoisoned(format!("ONNX OCR session poisoned: {e}")))?;
    let input = ort::value::Tensor::from_array((dims, data))
        .map_err(|e| VisionError::Backend(format!("ONNX input tensor creation failed: {e}")))?;
    let outputs = session
        .run(ort::inputs![input])
        .map_err(|e| VisionError::Backend(format!("ONNX inference failed: {e}")))?;
    if outputs.len() == 0 {
        return Err(VisionError::Backend(
            "ONNX model produced zero output tensors.".into(),
        ));
    }
    let (shape, data) = outputs[0]
        .try_extract_tensor::<f32>()
        .map_err(|e| VisionError::Backend(format!("failed to extract f32 output tensor: {e}")))?;
    let mut out_dims = Vec::with_capacity(shape.len());
    for &d in shape.iter() {
        if d < 0 {
            return Err(VisionError::Backend(format!(
                "ONNX output tensor contains negative dimension: {d}"
            )));
        }
        out_dims.push(d as usize);
    }
    Ok((out_dims, data.to_vec()))
}

/// Run the full DBNet + CRNN pipeline with default options.
///
/// Without `--features onnx` this returns
/// `Err(VisionError::OcrUnavailable("ONNX OCR requires compiling with --features onnx"))`.
pub fn run_onnx_ocr(
    png_bytes: &[u8],
    det_model: &Path,
    rec_model: &Path,
    dict_path: &Path,
) -> VisionResult<Vec<UiElement>> {
    run_onnx_ocr_with_options(
        png_bytes,
        det_model,
        rec_model,
        dict_path,
        &OnnxOcrOptions::default(),
    )
}

/// Run the full DBNet + CRNN pipeline with explicit [`OnnxOcrOptions`].
pub fn run_onnx_ocr_with_options(
    png_bytes: &[u8],
    det_model: &Path,
    rec_model: &Path,
    dict_path: &Path,
    opts: &OnnxOcrOptions,
) -> VisionResult<Vec<UiElement>> {
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (png_bytes, det_model, rec_model, dict_path, opts);
        Err(VisionError::OcrUnavailable(
            "ONNX OCR requires compiling with --features onnx".into(),
        ))
    }

    #[cfg(feature = "onnx")]
    {
        let vocab = load_ocr_dictionary(dict_path)?;
        let det = load_session(det_model)?;
        let rec = load_session(rec_model)?;
        let rgb = image::load_from_memory(png_bytes)?.to_rgb8();

        let input = preprocess_dbnet_image(&rgb, opts.limit_side_len)?;
        let (h, w) = (input.height as usize, input.width as usize);
        let (dims, prob) = run_f32(&det, [1, 3, h, w], input.data.clone())?;
        if dims.len() < 2 {
            return Err(VisionError::Backend(format!(
                "unexpected DBNet output rank: {dims:?}"
            )));
        }
        let (map_h, map_w) = (dims[dims.len() - 2], dims[dims.len() - 1]);
        let boxes = decode_dbnet_prob_map(
            &prob,
            map_w,
            map_h,
            input.orig_width,
            input.orig_height,
            &opts.decode,
        )?;

        let mut crops = Vec::with_capacity(boxes.len());
        let mut crop_boxes = Vec::with_capacity(boxes.len());
        for tb in &boxes {
            if let Ok(crop) = crop_rgb(&rgb, tb.bounds) {
                crops.push(crop);
                crop_boxes.push(*tb);
            }
        }
        let mut decoded: Vec<Option<CtcDecoded>> = vec![None; crops.len()];
        for batch in preprocess_crnn_batch(&crops, CRNN_BATCH_SIZE) {
            let (rdims, logits) = run_f32(
                &rec,
                [batch.batch, 3, batch.height as usize, batch.width as usize],
                batch.data.clone(),
            )?;
            if rdims.len() != 3 || rdims[2] == 0 {
                return Err(VisionError::Backend(format!(
                    "unexpected CRNN output shape: {rdims:?}"
                )));
            }
            let results =
                decode_crnn_batch_logits(&logits, [rdims[0], rdims[1], rdims[2]], &batch, &vocab)?;
            for (idx, dec) in batch.indices.iter().zip(results) {
                decoded[*idx] = Some(dec);
            }
        }
        let items: Vec<(TextBox, CtcDecoded)> = crop_boxes
            .into_iter()
            .zip(decoded)
            .filter_map(|(tb, dec)| dec.map(|d| (tb, d)))
            .filter(|(_, d)| accept_rec_token(&d.text, d.confidence))
            .collect();
        let items = if opts.merge_script_fragments {
            merge_script_boundary_items(items, DEFAULT_SCRIPT_MERGE_MAX_GAP_RATIO)
        } else {
            items
        };
        Ok(assemble_ocr_elements(&items, opts.min_confidence))
    }
}

/// [`OcrEngine`] backed by the pure-Rust PP-OCR ONNX pipeline (requires `--features onnx`).
#[derive(Debug, Clone)]
pub struct OnnxOcrEngine {
    pub det_model: PathBuf,
    pub rec_model: PathBuf,
    pub dict_path: PathBuf,
    pub options: OnnxOcrOptions,
}

impl OnnxOcrEngine {
    /// Build an engine from the standard model-manifest filenames inside `model_dir`
    /// (or `AGENT_ANDROID_MODEL_DIR` / the default cache when `None`).
    pub fn from_model_dir(model_dir: Option<&Path>) -> Self {
        let dir = crate::onnx_vision::resolve_model_dir(model_dir);
        Self {
            det_model: dir.join(OCR_DET_MODEL_FILENAME),
            rec_model: dir.join(OCR_REC_MODEL_FILENAME),
            dict_path: dir.join(OCR_DICT_FILENAME),
            options: OnnxOcrOptions::default(),
        }
    }

    /// `true` when detection model, recognition model and dictionary all exist on disk.
    pub fn models_ready(&self) -> bool {
        self.det_model.is_file() && self.rec_model.is_file() && self.dict_path.is_file()
    }
}

impl OcrEngine for OnnxOcrEngine {
    fn name(&self) -> &'static str {
        "onnx_ppocr"
    }

    fn extract(&self, png_bytes: &[u8], _lang: &str) -> VisionResult<Vec<UiElement>> {
        run_onnx_ocr_with_options(
            png_bytes,
            &self.det_model,
            &self.rec_model,
            &self.dict_path,
            &self.options,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    fn vocab_from(tokens: &[&str]) -> Vec<String> {
        let mut v = vec![String::new()];
        v.extend(tokens.iter().map(|s| (*s).to_string()));
        v
    }

    /// One-hot probability row with `p` on `class` and the rest spread evenly.
    fn row(classes: usize, class: usize, p: f32) -> Vec<f32> {
        let rest = (1.0 - p) / (classes - 1) as f32;
        (0..classes)
            .map(|i| if i == class { p } else { rest })
            .collect()
    }

    #[test]
    fn dbnet_preprocess_resizes_to_multiple_of_32_and_normalizes() {
        let img = RgbImage::from_pixel(100, 50, Rgb([255, 0, 128]));
        let input = preprocess_dbnet_image(&img, 960).unwrap();
        assert_eq!((input.width, input.height), (96, 64));
        assert_eq!((input.orig_width, input.orig_height), (100, 50));
        assert_eq!(input.data.len(), 3 * 96 * 64);
        let plane = 96 * 64;
        let r = (1.0 - 0.485) / 0.229;
        let g = (0.0 - 0.456) / 0.224;
        let b = (128.0 / 255.0 - 0.406) / 0.225;
        assert!((input.data[0] - r).abs() < 1e-4);
        assert!((input.data[plane] - g).abs() < 1e-4);
        assert!((input.data[2 * plane + 10] - b).abs() < 1e-3);
    }

    #[test]
    fn dbnet_preprocess_limits_longest_side() {
        let img = RgbImage::from_pixel(2000, 1000, Rgb([10, 10, 10]));
        let input = preprocess_dbnet_image(&img, 960).unwrap();
        assert_eq!((input.width, input.height), (960, 480));
        assert!(preprocess_dbnet_image(&RgbImage::new(0, 0), 960).is_err());
    }

    #[test]
    fn dbnet_decode_finds_boxes_unclips_and_rescales() {
        // 64x32 map, two text kernels; second one touches only diagonally (8-connectivity).
        let (mw, mh) = (64usize, 32usize);
        let mut prob = vec![0.0f32; mw * mh];
        for y in 8..16 {
            for x in 10..40 {
                prob[y * mw + x] = 0.9;
            }
        }
        // Weak (below box_threshold) component must be dropped.
        for y in 24..28 {
            for x in 5..20 {
                prob[y * mw + x] = 0.4;
            }
        }
        // Diagonal chain joined into the first component via 8-connectivity.
        prob[16 * mw + 40] = 0.9;
        prob[17 * mw + 41] = 0.9;
        // Tiny speck below min_size.
        prob[2 * mw + 50] = 0.95;

        let boxes =
            decode_dbnet_prob_map(&prob, mw, mh, 128, 64, &DbnetDecodeOptions::default()).unwrap();
        assert_eq!(boxes.len(), 1, "{boxes:?}");
        let b = boxes[0];
        assert!(b.score > 0.85);
        // Kernel spans x 10..=41, y 8..=17 in map space; unclip expands it, scale is 2x.
        assert!(b.bounds.x < 2 * 10 && b.bounds.y < 2 * 8);
        assert!(b.bounds.x2() > 2 * 42 && b.bounds.y2() > 2 * 18);
        assert!(b.bounds.x >= 0 && b.bounds.x2() <= 128 && b.bounds.y2() <= 64);
    }

    #[test]
    fn dbnet_decode_orders_reading_order_and_validates_shape() {
        let (mw, mh) = (40usize, 40usize);
        let mut prob = vec![0.0f32; mw * mh];
        for (y0, x0) in [(25usize, 5usize), (5, 20), (5, 4)] {
            for y in y0..y0 + 5 {
                for x in x0..x0 + 8 {
                    prob[y * mw + x] = 0.95;
                }
            }
        }
        let boxes =
            decode_dbnet_prob_map(&prob, mw, mh, 40, 40, &DbnetDecodeOptions::default()).unwrap();
        assert_eq!(boxes.len(), 3);
        assert!(boxes[0].bounds.y <= boxes[1].bounds.y && boxes[1].bounds.y < boxes[2].bounds.y);
        assert!(boxes[0].bounds.x < boxes[1].bounds.x);
        assert!(
            decode_dbnet_prob_map(&prob, 7, 7, 40, 40, &DbnetDecodeOptions::default()).is_err()
        );
    }

    #[test]
    fn crnn_preprocess_height_48_aspect_padding_and_range() {
        let mut img = RgbImage::from_pixel(200, 100, Rgb([255, 255, 255]));
        for x in 0..40 {
            for y in 0..100 {
                img.put_pixel(x, y, Rgb([0, 0, 0]));
            }
        }
        // 100x25 crop (aspect 4:1) -> content 192 wide.
        let c = preprocess_crnn_crop(&img, BBox::new(0, 10, 100, 25)).unwrap();
        assert_eq!(c.height, 48);
        assert_eq!(c.content_width, 192);
        assert_eq!(c.width, 192);
        assert_eq!(c.data.len(), 3 * 48 * 192);
        assert!(c.data.iter().all(|v| (-1.0..=1.0).contains(v)));
        assert!((c.data[0] + 1.0).abs() < 1e-3, "black -> -1");
        assert!((c.data[48 * 192 - 1] - 1.0).abs() < 1e-3, "white -> +1");

        // Tall narrow crop is padded up to width 48 with the (white) border median colour.
        let t = preprocess_crnn_crop(&img, BBox::new(100, 0, 10, 100)).unwrap();
        assert_eq!(t.width, 48);
        assert_eq!(t.content_width, 5);
        assert!((t.data[10] - 1.0).abs() < 1e-3, "padding is border median");
        assert!(preprocess_crnn_crop(&img, BBox::new(500, 500, 10, 10)).is_err());
    }

    #[test]
    fn parse_dictionary_prepends_blank_and_appends_space() {
        let v = parse_ocr_dictionary("\u{feff}a\r\nb\n가\n\n나\n");
        assert_eq!(v, vec!["", "a", "b", "가", "나", " "]);
    }

    #[test]
    fn ctc_greedy_decodes_english_with_blank_and_repeat_collapse() {
        let vocab = vocab_from(&["h", "e", "l", "o"]); // 1..=4
        // h e l (blank) l o  -> "hello"; repeated 'h' collapses.
        let seq = [1usize, 1, 2, 3, 0, 3, 4, 4];
        let rows: Vec<Vec<f32>> = seq.iter().map(|&c| row(6, c, 0.9)).collect();
        let d = decode_ctc_greedy(&rows, &vocab);
        assert_eq!(d.text, "hello");
        assert!((d.confidence - 0.9).abs() < 1e-5);
    }

    #[test]
    fn ctc_greedy_decodes_korean_and_cjk_tokens_with_space() {
        let mut vocab = vocab_from(&["안", "녕", "하", "세", "요", "漢", "字"]);
        vocab.push(" ".into()); // index 8
        let seq = [1usize, 0, 2, 3, 3, 0, 4, 5, 8, 6, 7, 0];
        let rows: Vec<Vec<f32>> = seq.iter().map(|&c| row(9, c, 0.8)).collect();
        let d = decode_ctc_greedy(&rows, &vocab);
        assert_eq!(d.text, "안녕하세요 漢字");
        assert!((d.confidence - 0.8).abs() < 1e-5);
    }

    #[test]
    fn ctc_greedy_applies_softmax_to_raw_logits_and_handles_empty() {
        let vocab = vocab_from(&["a", "b"]);
        let rows = vec![
            vec![0.0, 5.0, 0.0],
            vec![4.0, 0.0, 0.0],
            vec![0.0, 0.0, 6.0],
        ];
        let d = decode_ctc_greedy(&rows, &vocab);
        assert_eq!(d.text, "ab");
        assert!(d.confidence > 0.97 && d.confidence <= 1.0);
        let empty = decode_ctc_greedy(&[], &vocab);
        assert_eq!(empty.text, "");
        assert_eq!(empty.confidence, 0.0);
        // Out-of-vocab class ids are skipped without panicking.
        let oov = decode_ctc_greedy(&[row(10, 9, 0.9)], &vocab);
        assert_eq!(oov.text, "");
    }

    #[test]
    fn assemble_elements_filters_and_scales_confidence() {
        let tb = |x| TextBox {
            bounds: BBox::new(x, 10, 40, 12),
            score: 0.9,
        };
        let items = vec![
            (
                tb(0),
                CtcDecoded {
                    text: " 확인 ".into(),
                    confidence: 0.912,
                },
            ),
            (
                tb(50),
                CtcDecoded {
                    text: "".into(),
                    confidence: 0.99,
                },
            ),
            (
                tb(100),
                CtcDecoded {
                    text: "low".into(),
                    confidence: 0.2,
                },
            ),
            (
                tb(150),
                CtcDecoded {
                    text: "OK".into(),
                    confidence: 0.5,
                },
            ),
        ];
        let els = assemble_ocr_elements(&items, 35.0);
        assert_eq!(els.len(), 2);
        assert_eq!(els[0].label, "확인");
        assert_eq!(els[0].element_ref, "@e1");
        assert_eq!(els[0].source, "onnx_ocr");
        assert_eq!(els[0].confidence, Some(0.912));
        assert_eq!(els[1].element_ref, "@e2");
        assert_eq!(els[1].center, (150 + 20, 16));
    }

    #[test]
    fn run_onnx_ocr_errors_cleanly_without_models() {
        let dir = tempfile::tempdir().unwrap();
        let mut png = Vec::new();
        RgbImage::from_pixel(64, 64, Rgb([255, 255, 255]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let err = run_onnx_ocr(
            &png,
            &dir.path().join("det.onnx"),
            &dir.path().join("rec.onnx"),
            &dir.path().join("dict.txt"),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VisionError::OcrUnavailable(_) | VisionError::Io(_)
        ));
        #[cfg(not(feature = "onnx"))]
        assert!(
            matches!(&err, VisionError::OcrUnavailable(m) if m == "ONNX OCR requires compiling with --features onnx")
        );
    }

    #[test]
    fn engine_reports_models_not_ready_in_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let engine = OnnxOcrEngine::from_model_dir(Some(dir.path()));
        assert!(!engine.models_ready());
        assert_eq!(engine.name(), "onnx_ppocr");
        assert!(engine.extract(b"x", "eng").is_err());
    }

    #[test]
    fn border_median_samples_perimeter_per_channel() {
        let mut img = RgbImage::from_pixel(10, 8, Rgb([200, 100, 50]));
        // Interior pixels do not influence the perimeter median.
        for x in 2..8 {
            for y in 2..6 {
                img.put_pixel(x, y, Rgb([0, 0, 0]));
            }
        }
        assert_eq!(border_median_rgb(&img), [200, 100, 50]);
        // A few outlier border pixels do not move the median.
        img.put_pixel(0, 0, Rgb([0, 255, 0]));
        img.put_pixel(9, 7, Rgb([255, 0, 255]));
        assert_eq!(border_median_rgb(&img), [200, 100, 50]);
        // 1x1, 1xN and empty images.
        assert_eq!(
            border_median_rgb(&RgbImage::from_pixel(1, 1, Rgb([7, 8, 9]))),
            [7, 8, 9]
        );
        assert_eq!(
            border_median_rgb(&RgbImage::from_pixel(1, 5, Rgb([1, 2, 3]))),
            [1, 2, 3]
        );
        assert_eq!(border_median_rgb(&RgbImage::new(0, 0)), [127, 127, 127]);
        // Even sample count averages the two middle values (2x1: values 10 and 20).
        let mut two = RgbImage::new(2, 1);
        two.put_pixel(0, 0, Rgb([10, 10, 10]));
        two.put_pixel(1, 0, Rgb([20, 20, 20]));
        assert_eq!(border_median_rgb(&two), [15, 15, 15]);
    }

    /// Probability map with one wide chip split by a 4-column valley at `valley_p`.
    fn wide_chip(valley_p: f32) -> (Vec<f32>, usize, usize) {
        let (mw, mh) = (200usize, 20usize);
        let mut prob = vec![0.0f32; mw * mh];
        for y in 5..13 {
            for x in 10..150 {
                prob[y * mw + x] = if (70..74).contains(&x) { valley_p } else { 0.9 };
            }
        }
        (prob, mw, mh)
    }

    #[test]
    fn split_wide_component_cuts_at_valley_only_when_wide_enough() {
        let (prob, mw, mh) = wide_chip(0.35);
        let parts = split_wide_component_x(&prob, mw, mh, 10, 5, 150, 13, 4.0, 0.45);
        assert_eq!(parts, vec![(10, 5, 70, 13), (74, 5, 150, 13)]);
        // Not wide enough for the requested aspect ratio.
        assert_eq!(
            split_wide_component_x(&prob, mw, mh, 10, 5, 150, 13, 40.0, 0.45),
            vec![(10, 5, 150, 13)]
        );
        // No valley below the threshold.
        let (flat, _, _) = wide_chip(0.8);
        assert_eq!(
            split_wide_component_x(&flat, mw, mh, 10, 5, 150, 13, 4.0, 0.45),
            vec![(10, 5, 150, 13)]
        );
        // Degenerate / out-of-range rectangles are returned untouched.
        assert_eq!(
            split_wide_component_x(&prob, mw, mh, 10, 5, 10, 13, 4.0, 0.45),
            vec![(10, 5, 10, 13)]
        );
        assert_eq!(
            split_wide_component_x(&prob, mw, mh, 10, 5, 300, 13, 4.0, 0.45),
            vec![(10, 5, 300, 13)]
        );
    }

    #[test]
    fn split_wide_component_merges_tiny_slivers() {
        let (mut prob, mw, mh) = wide_chip(0.35);
        // Add a second narrow valley leaving a 1-column sliver next to the first segment.
        for y in 5..13 {
            prob[y * mw + 12] = 0.2;
            prob[y * mw + 13] = 0.2;
        }
        let parts = split_wide_component_x(&prob, mw, mh, 10, 5, 150, 13, 4.0, 0.45);
        // Slivers narrower than h/2 (4 cols) never become their own box.
        assert!(parts.iter().all(|&(a, _, b, _)| b - a >= 4), "{parts:?}");
        assert_eq!(parts.last().unwrap().2, 150);
    }

    #[test]
    fn dbnet_decode_splits_wide_merged_chip_along_valley() {
        let (prob, mw, mh) = wide_chip(0.35);
        let boxes =
            decode_dbnet_prob_map(&prob, mw, mh, 400, 40, &DbnetDecodeOptions::default()).unwrap();
        assert_eq!(boxes.len(), 2, "{boxes:?}");
        assert!(boxes[0].bounds.x2() <= boxes[1].bounds.x + 1, "{boxes:?}");
        assert!(boxes[0].bounds.x < 2 * 10 && boxes[1].bounds.x2() > 2 * 150);
        assert!(boxes.iter().all(|b| b.score > 0.6));
        // Without a valley the chip stays one box.
        let (flat, _, _) = wide_chip(0.8);
        let one =
            decode_dbnet_prob_map(&flat, mw, mh, 400, 40, &DbnetDecodeOptions::default()).unwrap();
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn ctc_valid_steps_scales_with_resized_width() {
        assert_eq!(ctc_valid_steps(100, 200, 50), 25);
        assert_eq!(ctc_valid_steps(200, 200, 50), 50);
        assert_eq!(ctc_valid_steps(101, 200, 50), 26, "rounds up");
        assert_eq!(ctc_valid_steps(1, 400, 10), 1, "at least one step");
        assert_eq!(ctc_valid_steps(500, 200, 50), 50, "clamped to seq_len");
        assert_eq!(ctc_valid_steps(10, 0, 50), 50);
        assert_eq!(ctc_valid_steps(10, 20, 0), 0);
    }

    #[test]
    fn accept_rec_token_thresholds() {
        assert!(accept_rec_token("설정", 0.35));
        assert!(!accept_rec_token("설정", 0.2));
        assert!(accept_rec_token("設定", 0.31));
        assert!(accept_rec_token("Settings", 0.6));
        assert!(!accept_rec_token("Settings", 0.45));
        // Short Latin / symbol noise needs high confidence.
        assert!(!accept_rec_token("l", 0.7));
        assert!(!accept_rec_token("0o", 0.79));
        assert!(accept_rec_token("OK", 0.9));
        assert!(!accept_rec_token("-", 0.5));
        assert!(!accept_rec_token("  ", 0.99));
        assert!(!accept_rec_token("abc", f32::NAN));
        // Mixed text with Hangul uses the CJK threshold.
        assert!(accept_rec_token("A설", 0.4));
    }

    #[test]
    fn crnn_batch_sorts_by_width_pads_with_border_median_and_chunks() {
        let white = |w, h| RgbImage::from_pixel(w, h, Rgb([255, 255, 255]));
        let mut dark = RgbImage::from_pixel(48, 48, Rgb([0, 0, 0]));
        dark.put_pixel(20, 20, Rgb([255, 255, 255]));
        // Resized widths: 96 (idx0), 48 (idx1: dark), 192 (idx2), 96 (idx3), 480 (idx4).
        let crops = vec![
            white(96, 48),
            dark,
            white(192, 48),
            white(48, 24),
            white(480, 48),
        ];
        let batches = preprocess_crnn_batch(&crops, 2);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].indices, vec![1, 0]);
        assert_eq!(batches[0].resized_widths, vec![48, 96]);
        assert_eq!(batches[0].width, 96);
        assert_eq!(batches[0].batch, 2);
        assert_eq!(batches[0].data.len(), 2 * 3 * 48 * 96);
        assert_eq!(batches[1].indices, vec![3, 2]);
        assert_eq!(batches[1].width, 192);
        assert_eq!(batches[2].indices, vec![4]);
        assert_eq!(batches[2].width, 480);
        // The dark crop is padded with its own (black -> -1.0) border median, not zero.
        let plane = 48 * 96;
        let last_col = 95;
        assert!((batches[0].data[last_col] + 1.0).abs() < 1e-3);
        assert!((batches[0].data[plane + last_col] + 1.0).abs() < 1e-3);
        // The white crop in slot 1 is padded white (+1.0) where it is not padded at all.
        let slot1 = 3 * plane;
        assert!((batches[0].data[slot1 + 10] - 1.0).abs() < 1e-3);
        // All indices covered exactly once; batch size 0 falls back to the default of 16.
        let all: Vec<usize> = preprocess_crnn_batch(&crops, 0)
            .iter()
            .flat_map(|b| b.indices.clone())
            .collect();
        assert_eq!(all.len(), 5);
        assert_eq!(preprocess_crnn_batch(&crops, 0).len(), 1);
        assert!(preprocess_crnn_batch(&[], 16).is_empty());
        // Degenerate crops do not panic.
        let degenerate = preprocess_crnn_batch(&[RgbImage::new(0, 0)], 4);
        assert_eq!(degenerate[0].resized_widths, vec![1]);
        assert_eq!(degenerate[0].width, 48);
    }

    #[test]
    fn decode_crnn_batch_logits_ignores_padding_steps() {
        let vocab = vocab_from(&["a", "b"]);
        let batch = CrnnBatchInput {
            data: vec![],
            batch: 2,
            width: 200,
            height: 48,
            resized_widths: vec![100, 200],
            indices: vec![0, 1],
        };
        // seq=4, classes=3. Crop 0 is valid for 2 steps; its padded steps say "b".
        let mut logits = Vec::new();
        for class in [1usize, 1, 2, 2] {
            logits.extend(row(3, class, 0.9));
        }
        for class in [1usize, 0, 2, 2] {
            logits.extend(row(3, class, 0.9));
        }
        let out = decode_crnn_batch_logits(&logits, [2, 4, 3], &batch, &vocab).unwrap();
        assert_eq!(out[0].text, "a");
        assert_eq!(out[1].text, "ab");
        assert!(decode_crnn_batch_logits(&logits, [3, 4, 3], &batch, &vocab).is_err());
        assert!(decode_crnn_batch_logits(&logits[..5], [2, 4, 3], &batch, &vocab).is_err());
    }

    // ----- Reading order, de-duplication, mixed-script merging -----------------------------

    fn tbx(x: i32, y: i32, w: i32, h: i32, score: f32) -> TextBox {
        TextBox {
            bounds: BBox::new(x, y, w, h),
            score,
        }
    }

    #[test]
    fn reading_order_keeps_jittery_same_line_boxes_left_to_right() {
        // The Latin box is 2 px lower than the Hangul one: a plain (y, x) sort would put it first.
        let mut boxes = vec![
            tbx(120, 12, 60, 20, 0.9), // "Talk"  (right, 2px lower)
            tbx(10, 10, 100, 22, 0.9), // "카카오" (left)
            tbx(10, 60, 80, 20, 0.9),  // next line
            tbx(100, 58, 50, 20, 0.9), // next line, right, 2px higher
        ];
        sort_reading_order(&mut boxes);
        let xs: Vec<(i32, i32)> = boxes.iter().map(|b| (b.bounds.x, b.bounds.y)).collect();
        assert_eq!(xs, vec![(10, 10), (120, 12), (10, 60), (100, 58)]);
    }

    #[test]
    fn line_grouping_uses_vertical_overlap_with_mixed_heights_and_is_deterministic() {
        // Tall title beside a small token (fully inside its vertical span) -> one line.
        let boxes = [
            BBox::new(0, 0, 80, 40),
            BBox::new(90, 12, 30, 14),
            BBox::new(0, 100, 50, 20),
            BBox::new(60, 140, 50, 20),
        ];
        let lines = group_boxes_into_lines(&boxes);
        assert_eq!(lines, vec![vec![0, 1], vec![2], vec![3]]);
        // Shuffled input yields the same grouping of the same boxes.
        let shuffled = [boxes[3], boxes[1], boxes[2], boxes[0]];
        let lines2 = group_boxes_into_lines(&shuffled);
        let as_boxes = |ls: &[Vec<usize>], src: &[BBox]| -> Vec<Vec<BBox>> {
            ls.iter()
                .map(|l| l.iter().map(|&i| src[i]).collect())
                .collect()
        };
        assert_eq!(as_boxes(&lines, &boxes), as_boxes(&lines2, &shuffled));
        assert!(group_boxes_into_lines(&[]).is_empty());
        // Barely-touching rows (overlap < 50 %) stay on separate lines.
        let rows = [BBox::new(0, 0, 50, 20), BBox::new(60, 15, 50, 20)];
        assert_eq!(group_boxes_into_lines(&rows).len(), 2);
    }

    #[test]
    fn dedup_drops_contained_and_near_identical_boxes_but_keeps_neighbours() {
        let boxes = vec![
            tbx(10, 10, 100, 20, 0.95),
            tbx(12, 11, 98, 19, 0.80), // near-identical (IoU > 0.7) lower score -> dropped
            tbx(30, 12, 20, 14, 0.70), // fully inside the first -> dropped
            tbx(110, 10, 60, 20, 0.90), // touches the first box edge-to-edge -> kept
            tbx(10, 60, 40, 20, 0.85), // separate line -> kept
        ];
        let out = dedup_text_boxes(boxes);
        let got: Vec<(i32, i32)> = out.iter().map(|b| (b.bounds.x, b.bounds.y)).collect();
        assert_eq!(got, vec![(10, 10), (110, 10), (10, 60)]);
        assert!((out[0].score - 0.95).abs() < 1e-6, "highest score survives");
        // Identical boxes: exactly one survives, deterministically.
        let twins = dedup_text_boxes(vec![tbx(5, 5, 30, 10, 0.7), tbx(5, 5, 30, 10, 0.7)]);
        assert_eq!(twins.len(), 1);
        assert!(dedup_text_boxes(Vec::new()).is_empty());
    }

    #[test]
    fn dbnet_decode_suppresses_duplicate_components_and_orders_jittery_lines() {
        let (mw, mh) = (120usize, 40usize);
        let mut prob = vec![0.0f32; mw * mh];
        // Two blobs on one visual line (right one 1 cell lower) + one blob on a later line.
        for (x0, y0, w) in [(4usize, 6usize, 30usize), (50, 7, 30), (4, 28, 30)] {
            for y in y0..y0 + 6 {
                for x in x0..x0 + w {
                    prob[y * mw + x] = 0.95;
                }
            }
        }
        let boxes =
            decode_dbnet_prob_map(&prob, mw, mh, 120, 40, &DbnetDecodeOptions::default()).unwrap();
        assert_eq!(boxes.len(), 3);
        assert!(
            boxes[0].bounds.x < boxes[1].bounds.x,
            "same-line boxes left to right"
        );
        assert!(boxes[1].bounds.y < boxes[2].bounds.y);
    }

    #[test]
    fn script_classification_and_boundary_edges() {
        assert_eq!(script_class("카카오톡"), ScriptClass::Cjk);
        assert_eq!(script_class("Wi-Fi 6"), ScriptClass::Latin);
        assert_eq!(script_class("삼성 Pay"), ScriptClass::Mixed);
        assert_eq!(script_class("@#!"), ScriptClass::Other);
        assert_eq!(script_class(""), ScriptClass::Other);
        assert_eq!(script_class("日本語テキスト"), ScriptClass::Cjk);
        assert_eq!(edge_is_cjk("카카오 ", true), Some(true));
        assert_eq!(edge_is_cjk("(Talk)", false), Some(false));
        assert_eq!(edge_is_cjk("...", true), None);
    }

    fn dec(text: &str, confidence: f32) -> CtcDecoded {
        CtcDecoded {
            text: text.into(),
            confidence,
        }
    }

    #[test]
    fn merge_joins_hangul_latin_boundary_fragments_with_weighted_confidence() {
        let items = vec![
            (tbx(10, 10, 90, 20, 0.9), dec("카카오", 0.90)),
            (tbx(108, 11, 70, 20, 0.8), dec("Talk", 0.60)),
        ];
        let merged = merge_script_boundary_items(items, DEFAULT_SCRIPT_MERGE_MAX_GAP_RATIO);
        assert_eq!(merged.len(), 1);
        let (tb, d) = &merged[0];
        assert_eq!(d.text, "카카오 Talk", "gap >= 0.2*h inserts a space");
        assert_eq!(tb.bounds, BBox::new(10, 10, 168, 21));
        assert!((tb.score - 0.9).abs() < 1e-6);
        // Weighted by non-space characters: (0.9*3 + 0.6*4) / 7.
        assert!((d.confidence - (0.9 * 3.0 + 0.6 * 4.0) / 7.0).abs() < 1e-5);

        // Tight gap -> no separator; order of input does not matter.
        let tight = vec![
            (tbx(100, 10, 40, 20, 0.9), dec("Pay", 0.9)),
            (tbx(50, 10, 49, 20, 0.9), dec("삼성", 0.9)),
        ];
        let merged = merge_script_boundary_items(tight, DEFAULT_SCRIPT_MERGE_MAX_GAP_RATIO);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].1.text, "삼성Pay");
    }

    #[test]
    fn merge_chains_and_respects_script_gap_and_line_constraints() {
        // Chain: 한글 + English + 한글 collapse into one element.
        let chain = vec![
            (tbx(0, 0, 40, 20, 0.9), dec("설정", 0.9)),
            (tbx(46, 0, 50, 20, 0.9), dec("Wi-Fi", 0.9)),
            (tbx(102, 0, 40, 20, 0.9), dec("연결", 0.9)),
        ];
        let merged = merge_script_boundary_items(chain, 0.6);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].1.text, "설정 Wi-Fi 연결");

        // Same script never merges, however close.
        let same = vec![
            (tbx(0, 0, 40, 20, 0.9), dec("설정", 0.9)),
            (tbx(42, 0, 40, 20, 0.9), dec("연결", 0.9)),
            (tbx(0, 50, 40, 20, 0.9), dec("OK", 0.9)),
            (tbx(42, 50, 40, 20, 0.9), dec("Cancel", 0.9)),
        ];
        assert_eq!(merge_script_boundary_items(same, 0.6).len(), 4);

        // Too far apart, or on different lines, or with a zero gap budget: untouched.
        let far = vec![
            (tbx(0, 0, 40, 20, 0.9), dec("설정", 0.9)),
            (tbx(200, 0, 40, 20, 0.9), dec("Wi-Fi", 0.9)),
        ];
        assert_eq!(merge_script_boundary_items(far, 0.6).len(), 2);
        let other_line = vec![
            (tbx(0, 0, 40, 20, 0.9), dec("설정", 0.9)),
            (tbx(42, 40, 40, 20, 0.9), dec("Wi-Fi", 0.9)),
        ];
        assert_eq!(merge_script_boundary_items(other_line, 0.6).len(), 2);
        let adjacent = vec![
            (tbx(0, 0, 40, 20, 0.9), dec("설정", 0.9)),
            (tbx(48, 0, 40, 20, 0.9), dec("Wi-Fi", 0.9)),
        ];
        assert_eq!(merge_script_boundary_items(adjacent, 0.0).len(), 2);

        // Single / empty inputs pass straight through.
        assert!(merge_script_boundary_items(Vec::new(), 0.6).is_empty());
        let one = vec![(tbx(0, 0, 10, 10, 0.9), dec("a", 0.9))];
        assert_eq!(merge_script_boundary_items(one, 0.6).len(), 1);
    }

    #[test]
    fn merged_items_assemble_into_ordered_refs() {
        let items = vec![
            (tbx(10, 60, 60, 20, 0.9), dec("확인", 0.95)),
            (tbx(10, 10, 90, 20, 0.9), dec("카카오", 0.90)),
            (tbx(108, 12, 60, 20, 0.9), dec("Talk", 0.90)),
        ];
        let merged = merge_script_boundary_items(items, DEFAULT_SCRIPT_MERGE_MAX_GAP_RATIO);
        let els = assemble_ocr_elements(&merged, 35.0);
        assert_eq!(els.len(), 2);
        assert_eq!(els[0].label, "카카오 Talk");
        assert_eq!(els[0].element_ref, "@e1");
        assert_eq!(els[1].label, "확인");
        assert!(OnnxOcrOptions::default().merge_script_fragments);
    }

    #[test]
    fn assemble_ocr_elements_normalized_confidence_enforces_dag_min_confidence() {
        let items = vec![
            (tbx(10, 10, 80, 24, 0.9), dec("LowConf", 0.35)),
            (tbx(10, 50, 80, 24, 0.9), dec("HighConf", 0.96)),
            (tbx(10, 90, 80, 24, 0.9), dec("Dropped", 0.20)),
        ];
        let els = assemble_ocr_elements(&items, 35.0);
        assert_eq!(els.len(), 2);
        assert_eq!(els[0].label, "LowConf");
        assert_eq!(els[0].confidence, Some(0.35));
        assert_eq!(els[1].label, "HighConf");
        assert_eq!(els[1].confidence, Some(0.96));
        for el in &els {
            let c = el.confidence.unwrap();
            assert!((0.0..=1.0).contains(&c), "expected 0..=1, got {c}");
        }

        // Cross-check with Vision DAG OcrTextMatch { min_confidence: Some(0.95) }:
        // 35% hit must be rejected (not accepted as 35.0 >= 0.95) while 96% hit matches.
        let mut png = Vec::new();
        RgbImage::from_pixel(120, 120, Rgb([0, 0, 0]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();

        let mut dag = crate::dag::VisionDag::new();
        dag.insert(crate::dag::VisionNode::new(
            "low",
            crate::dag::RecognitionSpec::OcrTextMatch {
                text: "LowConf".into(),
                exact: true,
                case_sensitive: true,
                min_confidence: Some(0.95),
            },
        ));
        dag.insert(crate::dag::VisionNode::new(
            "high",
            crate::dag::RecognitionSpec::OcrTextMatch {
                text: "HighConf".into(),
                exact: true,
                case_sensitive: true,
                min_confidence: Some(0.95),
            },
        ));
        let low_res = crate::dag::execute_vision_dag(&dag, "low", &png, &els, 4).unwrap();
        assert!(!low_res.matched, "0.35 hit must fail min_confidence=0.95");
        let high_res = crate::dag::execute_vision_dag(&dag, "high", &png, &els, 4).unwrap();
        assert!(high_res.matched, "0.96 hit must pass min_confidence=0.95");
    }

    #[test]
    fn onnx_ocr_preprocess_rejects_degenerate() {
        let img = image::RgbImage::from_pixel(8, 8, image::Rgb([10, 10, 10]));
        assert!(preprocess_crnn_crop(&img, BBox::new(100, 100, 0, 0)).is_err());
        assert!(preprocess_crnn_crop(&img, BBox::new(i32::MAX, i32::MAX, 5, 5)).is_err());
        assert!(decode_dbnet_prob_map(&[], 0, 0, 100, 100, &DbnetDecodeOptions::default()).is_err());
        assert!(decode_dbnet_prob_map(&[0.0f32; 4], 2, 2, 0, 0, &DbnetDecodeOptions::default()).unwrap().is_empty());
        let nan_prob = vec![f32::NAN; 16];
        let _ = decode_dbnet_prob_map(&nan_prob, 4, 4, 100, 100, &DbnetDecodeOptions::default());
        let _ = split_wide_component_x(&[], 0, 0, 0, 0, 10, 10, 2.0, 0.5);
        let _ = split_wide_component_x(&[f32::NAN; 100], 10, 10, 5, 5, 2, 2, f32::NAN, f32::NAN);
        assert_eq!(border_median_rgb(&image::RgbImage::new(0, 0)), [127, 127, 127]);
    }
}
