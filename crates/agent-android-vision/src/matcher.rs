//! Pure-Rust (zero OpenCV / zero LGPL) visual matchers:
//! - Normalized Cross-Correlation (NCC) template matching with greedy IoU NMS
//! - RGB color-range region detection
//! - Per-frame exact-crop OCR result cache

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::ocr::{BBox, UiElement};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateMatch {
    pub bounds: BBox,
    pub center: (i32, i32),
    pub score: f64,
}

/// Parse an RGB color specification into `[r, g, b]`.
///
/// Supported formats:
/// - Decimal CSV: `"58,92,255"`, `"58, 92, 255"`, `"rgb(58, 92, 255)"`
/// - 6-digit hex: `"#3A5CFF"`, `"3A5CFF"`, `"0x3A5CFF"`
/// - 3-digit hex: `"#3AF"` (expanded nibble-wise to `[0x33, 0xAA, 0xFF]`)
pub fn parse_rgb_spec(spec: &str) -> VisionResult<[u8; 3]> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(VisionError::InvalidArgs(
            "RGB color specification must not be empty.".into(),
        ));
    }

    let inner = if let Some(rest) = trimmed
        .strip_prefix("rgb(")
        .or_else(|| trimmed.strip_prefix("RGB("))
        .and_then(|s| s.strip_suffix(')'))
    {
        rest.trim()
    } else {
        trimmed
    };

    if inner.contains(',') {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(VisionError::InvalidArgs(format!(
                "Expected 3 comma-separated RGB channels (0..=255), got '{spec}'."
            )));
        }
        let mut out = [0u8; 3];
        for (idx, part) in parts.iter().enumerate() {
            out[idx] = part.parse::<u8>().map_err(|_| {
                VisionError::InvalidArgs(format!(
                    "Invalid RGB channel '{part}' in '{spec}' (expected integer 0..=255)."
                ))
            })?;
        }
        return Ok(out);
    }

    let hex = inner
        .strip_prefix('#')
        .or_else(|| inner.strip_prefix("0x"))
        .or_else(|| inner.strip_prefix("0X"))
        .unwrap_or(inner);

    if hex.len() == 6 && hex.is_ascii() {
        let r = u8::from_str_radix(&hex[0..2], 16);
        let g = u8::from_str_radix(&hex[2..4], 16);
        let b = u8::from_str_radix(&hex[4..6], 16);
        if let (Ok(r), Ok(g), Ok(b)) = (r, g, b) {
            return Ok([r, g, b]);
        }
    } else if hex.len() == 3 && hex.is_ascii() {
        let r = u8::from_str_radix(&hex[0..1], 16);
        let g = u8::from_str_radix(&hex[1..2], 16);
        let b = u8::from_str_radix(&hex[2..3], 16);
        if let (Ok(r), Ok(g), Ok(b)) = (r, g, b) {
            return Ok([r * 17, g * 17, b * 17]);
        }
    }

    Err(VisionError::InvalidArgs(format!(
        "Invalid RGB color spec '{spec}' (expected 'R,G,B', 'rgb(R,G,B)', or '#RRGGBB')."
    )))
}

/// Result ordering applied after NMS by [`match_template_png_with_options`]
/// (MaaFramework `order_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOrder {
    /// Highest score first (default; the historical behaviour).
    #[default]
    Score,
    /// Left to right (ties: top to bottom).
    Horizontal,
    /// Top to bottom (ties: left to right).
    Vertical,
    /// Largest bounding-box area first (only differs from the others with several `scales`).
    Area,
}

/// Optional knobs for [`match_template_png_with_options`].
///
/// * `roi` — restrict the scan to this region of the screen (clamped to the screen). Returned
///   bounds/centers are always in full-screen coordinates. When `scale_ref_width` is set the ROI
///   is expressed in reference coordinates and rescaled like the template.
/// * `alpha_threshold` — template pixels with `alpha < alpha_threshold` are ignored (masked out).
///   Defaults to `128`.
/// * `scale_ref_width` — MaaFramework-style resolution reference: template and ROI were authored
///   for a screen `ref` pixels wide, so they are rescaled by `screen_width / ref` before matching.
/// * `scales` — extra template scales to try (relative to the reference-adjusted size). Empty
///   means `[1.0]`. All scales are scanned, hits are merged and de-duplicated by NMS (best score
///   wins). Scales whose template does not fit are skipped.
/// * `green_mask` — template pixels that are pure `#00FF00` (±2 per channel) are ignored by the
///   score, like Maa's green mask.
/// * `order_by` / `result_index` — order the NMS survivors, then drop the first `result_index`
///   (so `max_results = 1` yields the Nth match).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TemplateMatchOptions {
    pub roi: Option<BBox>,
    pub alpha_threshold: u8,
    pub scale_ref_width: Option<u32>,
    pub scales: Vec<f32>,
    pub green_mask: bool,
    pub order_by: MatchOrder,
    pub result_index: usize,
}

impl Default for TemplateMatchOptions {
    fn default() -> Self {
        Self {
            roi: None,
            alpha_threshold: 128,
            scale_ref_width: None,
            scales: Vec::new(),
            green_mask: false,
            order_by: MatchOrder::Score,
            result_index: 0,
        }
    }
}

/// Safety cap on NMS survivors kept when the caller needs the full set for re-ordering.
const MAX_KEPT_MATCHES: usize = 4096;

/// Find occurrences of `template_png` inside `screen_png` (full screen, no ROI).
///
/// Equivalent to [`match_template_png_with_options`] with default options; see that function for
/// the scoring model.
pub fn match_template_png(
    screen_png: &[u8],
    template_png: &[u8],
    threshold: f64,
    max_results: usize,
) -> VisionResult<Vec<TemplateMatch>> {
    match_template_png_with_options(
        screen_png,
        template_png,
        threshold,
        max_results,
        TemplateMatchOptions::default(),
    )
}

/// Like [`match_template_png`] but restricted to `roi` (`None` = whole screen).
pub fn match_template_png_in_roi(
    screen_png: &[u8],
    template_png: &[u8],
    threshold: f64,
    max_results: usize,
    roi: Option<BBox>,
) -> VisionResult<Vec<TemplateMatch>> {
    match_template_png_with_options(
        screen_png,
        template_png,
        threshold,
        max_results,
        TemplateMatchOptions {
            roi,
            ..TemplateMatchOptions::default()
        },
    )
}

/// Template matching with coarse-to-fine scanning and greedy IoU `0.2` NMS.
///
/// Scoring model:
/// * **3-channel RGB** zero-mean normalized cross-correlation (channel-wise mean removal, one
///   joint correlation over R, G and B) in `[-1, 1]`.
/// * **RGBA alpha mask**: template pixels with `alpha < options.alpha_threshold` (default `128`)
///   never contribute, so transparent icon corners do not need to match the background.
/// * **Green mask** (`options.green_mask`): `#00FF00` template pixels never contribute either.
/// * **Solid-color fallback**: when the masked template has (almost) no variance NCC is
///   undefined, so the score becomes `1.0 - MSE / 255²` over the masked pixels.
/// * **ROI**: `options.roi` limits the scan window; the template must fit inside it.
/// * **Scales / reference width**: see [`TemplateMatchOptions`].
///
/// Survivors of NMS are ordered by `options.order_by`, the first `options.result_index` are
/// skipped and at most `max_results` (min 1) are returned.
pub fn match_template_png_with_options(
    screen_png: &[u8],
    template_png: &[u8],
    threshold: f64,
    max_results: usize,
    options: TemplateMatchOptions,
) -> VisionResult<Vec<TemplateMatch>> {
    match_template_png_with_options_and_roi_space(
        screen_png,
        template_png,
        threshold,
        max_results,
        options,
        false,
    )
}

/// Internal entry point for [`crate::dag`] where `roi` may already be in screen pixel
/// coordinates (e.g. `RoiInheritance::FromPreviousMatch`) and must not be rescaled by
/// `options.scale_ref_width`.
pub(crate) fn match_template_png_with_options_and_roi_space(
    screen_png: &[u8],
    template_png: &[u8],
    threshold: f64,
    max_results: usize,
    options: TemplateMatchOptions,
    roi_is_screen_space: bool,
) -> VisionResult<Vec<TemplateMatch>> {
    check_threshold(threshold)?;
    let screen = image::load_from_memory(screen_png)?.to_rgb8();
    let tmpl = image::load_from_memory(template_png)?.to_rgba8();
    match_decoded(
        &screen,
        &tmpl,
        threshold,
        max_results,
        &options,
        roi_is_screen_space,
    )
}

/// Match several templates against one screen (the screen PNG is decoded once).
///
/// Returns exactly one entry per template, in input order: the `options.result_index`-th match
/// (after `options.order_by`) at `>= threshold`, or `None` when that template has no hit or is
/// larger than the search region. Maa "first hit" semantics are the first `Some` entry. Decode
/// errors and invalid options still fail the whole call.
pub fn match_templates_batch_png<T: AsRef<[u8]>>(
    screen_png: &[u8],
    templates: &[T],
    threshold: f64,
    options: &TemplateMatchOptions,
) -> VisionResult<Vec<Option<TemplateMatch>>> {
    check_threshold(threshold)?;
    let screen = image::load_from_memory(screen_png)?.to_rgb8();
    let mut out = Vec::with_capacity(templates.len());
    for t in templates {
        let tmpl = image::load_from_memory(t.as_ref())?.to_rgba8();
        let hits = match match_decoded(&screen, &tmpl, threshold, 1, options, false) {
            Ok(h) => h,
            Err(VisionError::InvalidArgs(m)) if m.contains("must fit") => Vec::new(),
            Err(e) => return Err(e),
        };
        out.push(hits.into_iter().next());
    }
    Ok(out)
}

fn check_threshold(threshold: f64) -> VisionResult<()> {
    if threshold.is_finite() {
        Ok(())
    } else {
        Err(VisionError::InvalidArgs(
            "Template matching threshold must be finite.".into(),
        ))
    }
}

/// `#00FF00` within ±2 per channel (Maa green mask).
fn is_mask_green(p: &image::Rgba<u8>) -> bool {
    p[0] <= 2 && p[1] >= 253 && p[2] <= 2
}

/// Resize an RGBA template with alpha-premultiplied Triangle filtering (no color bleed from
/// transparent / masked pixels).
fn resize_rgba(tmpl: &image::RgbaImage, nw: u32, nh: u32) -> image::RgbaImage {
    use image::imageops::{self, FilterType};
    if !tmpl.pixels().any(|p| p[3] != 255) {
        return imageops::resize(tmpl, nw, nh, FilterType::Triangle);
    }
    let mut pre = tmpl.clone();
    for p in pre.pixels_mut() {
        let a = u32::from(p[3]);
        for c in p.0.iter_mut().take(3) {
            *c = ((u32::from(*c) * a + 127) / 255) as u8;
        }
    }
    let mut out = imageops::resize(&pre, nw, nh, FilterType::Triangle);
    for p in out.pixels_mut() {
        let a = u32::from(p[3]);
        for c in p.0.iter_mut().take(3) {
            if let Some(unpremul) = (u32::from(*c) * 255 + a / 2).checked_div(a) {
                *c = unpremul.min(255) as u8;
            }
        }
    }
    out
}

fn match_decoded(
    screen: &image::RgbImage,
    tmpl: &image::RgbaImage,
    threshold: f64,
    max_results: usize,
    options: &TemplateMatchOptions,
    roi_is_screen_space: bool,
) -> VisionResult<Vec<TemplateMatch>> {
    let (sw, sh) = screen.dimensions();
    if options.scale_ref_width == Some(0) {
        return Err(VisionError::InvalidArgs(
            "scale_ref_width must be > 0.".into(),
        ));
    }
    if options.scales.iter().any(|s| !s.is_finite() || *s <= 0.0) {
        return Err(VisionError::InvalidArgs(
            "Template scales must be finite and > 0.".into(),
        ));
    }
    let ref_factor = options
        .scale_ref_width
        .map_or(1.0f64, |r| f64::from(sw) / f64::from(r));
    let roi = options.roi.map(|r| {
        if roi_is_screen_space || (ref_factor - 1.0).abs() < 1e-9 {
            r
        } else {
            let f = |v: i32| (f64::from(v) * ref_factor).round() as i32;
            BBox::new(f(r.x), f(r.y), f(r.width), f(r.height))
        }
    });
    let mut base = tmpl.clone();
    if options.green_mask {
        for p in base.pixels_mut() {
            if is_mask_green(p) {
                p[3] = 0;
            }
        }
    }
    let default_scales = [1.0f32];
    let scales: &[f32] = if options.scales.is_empty() {
        &default_scales
    } else {
        &options.scales
    };

    let mut raw_hits: Vec<TemplateMatch> = Vec::new();
    let mut first_err: Option<VisionError> = None;
    let mut any_ok = false;
    for &s in scales {
        let cs = ref_factor * f64::from(s);
        let scaled;
        let t: &image::RgbaImage = if (cs - 1.0).abs() < 1e-9 {
            &base
        } else {
            let nw = ((f64::from(base.width()) * cs).round() as u32).max(1);
            let nh = ((f64::from(base.height()) * cs).round() as u32).max(1);
            if nw > sw.saturating_mul(2) || nh > sh.saturating_mul(2) {
                // Absurdly large: cannot fit anyway; avoid a huge allocation.
                first_err.get_or_insert_with(|| {
                    VisionError::InvalidArgs(format!(
                        "Template ({nw}x{nh}) must fit inside screen ({sw}x{sh})."
                    ))
                });
                continue;
            }
            scaled = resize_rgba(&base, nw, nh);
            &scaled
        };
        match scan_template(
            screen,
            t,
            threshold,
            roi,
            options.alpha_threshold,
            &mut raw_hits,
        ) {
            Ok(()) => any_ok = true,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    if !any_ok {
        if let Some(e) = first_err {
            return Err(e);
        }
    }

    raw_hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    let need = max_results.max(1).saturating_add(options.result_index);
    let keep_limit = if options.order_by == MatchOrder::Score {
        need
    } else {
        MAX_KEPT_MATCHES
    };
    let mut kept: Vec<TemplateMatch> = Vec::new();
    for hit in raw_hits {
        if kept.len() >= keep_limit {
            break;
        }
        if kept.iter().any(|k| k.bounds.iou(&hit.bounds) > 0.2) {
            continue;
        }
        kept.push(hit);
    }
    match options.order_by {
        MatchOrder::Score => {}
        MatchOrder::Horizontal => kept.sort_by_key(|m| (m.bounds.x, m.bounds.y)),
        MatchOrder::Vertical => kept.sort_by_key(|m| (m.bounds.y, m.bounds.x)),
        MatchOrder::Area => kept.sort_by(|a, b| {
            b.bounds
                .area()
                .cmp(&a.bounds.area())
                .then(a.bounds.y.cmp(&b.bounds.y))
                .then(a.bounds.x.cmp(&b.bounds.x))
        }),
    }
    Ok(kept
        .into_iter()
        .skip(options.result_index)
        .take(max_results.max(1))
        .collect())
}

/// Rectangular view into a packed RGB8 image buffer.
#[derive(Clone, Copy)]
struct RgbWindow<'a> {
    raw: &'a [u8],
    stride_bytes: usize,
    wx0: u32,
    wy0: u32,
    rw: u32,
    rh: u32,
}

impl<'a> RgbWindow<'a> {
    #[inline(always)]
    fn pixel(&self, x: u32, y: u32) -> [u8; 3] {
        let i = (self.wy0 + y) as usize * self.stride_bytes + (self.wx0 + x) as usize * 3;
        [self.raw[i], self.raw[i + 1], self.raw[i + 2]]
    }
}

/// Owned downsampled RGB8 buffer.
struct OwnedRgb {
    width: u32,
    height: u32,
    raw: Vec<u8>,
}

impl OwnedRgb {
    fn as_window(&self) -> RgbWindow<'_> {
        RgbWindow {
            raw: &self.raw,
            stride_bytes: self.width as usize * 3,
            wx0: 0,
            wy0: 0,
            rw: self.width,
            rh: self.height,
        }
    }
}

/// 2D summed-area table over an RGB window: `[sum_r, sum_g, sum_b, sum_sq_rgb]`.
///
/// Exact integer accumulation eliminates floating-point cancellation when computing
/// per-window variance and solid-color MSE in `O(1)`.
struct IntegralRgb {
    stride: usize,
    data: Vec<[u64; 4]>,
}

impl IntegralRgb {
    fn from_window(win: RgbWindow<'_>) -> Self {
        let rw = win.rw as usize;
        let rh = win.rh as usize;
        let stride = rw + 1;
        let mut data = vec![[0u64; 4]; stride * (rh + 1)];
        let base_x = win.wx0 as usize * 3;
        for y in 0..rh {
            let row_off = (win.wy0 as usize + y) * win.stride_bytes + base_x;
            let s_row = &win.raw[row_off..row_off + rw * 3];
            let prev_row = y * stride;
            let cur_row = (y + 1) * stride;
            let mut acc = [0u64; 4];
            for x in 0..rw {
                let r = u64::from(s_row[x * 3]);
                let g = u64::from(s_row[x * 3 + 1]);
                let b = u64::from(s_row[x * 3 + 2]);
                acc[0] += r;
                acc[1] += g;
                acc[2] += b;
                acc[3] += r * r + g * g + b * b;
                let above = data[prev_row + x + 1];
                data[cur_row + x + 1] = [
                    above[0] + acc[0],
                    above[1] + acc[1],
                    above[2] + acc[2],
                    above[3] + acc[3],
                ];
            }
        }
        Self { stride, data }
    }

    #[inline(always)]
    fn rect_sums(&self, ox: u32, oy: u32, tw: u32, th: u32) -> [u64; 4] {
        let x0 = ox as usize;
        let y0 = oy as usize;
        let x1 = x0 + tw as usize;
        let y1 = y0 + th as usize;
        let a = self.data[y0 * self.stride + x0];
        let b = self.data[y0 * self.stride + x1];
        let c = self.data[y1 * self.stride + x0];
        let d = self.data[y1 * self.stride + x1];
        [
            d[0] + a[0] - b[0] - c[0],
            d[1] + a[1] - b[1] - c[1],
            d[2] + a[2] - b[2] - c[2],
            d[3] + a[3] - b[3] - c[3],
        ]
    }
}

/// Compact bitset to avoid scoring the same full-resolution origin more than once during
/// coarse-to-fine refinement.
struct VisitedBitset {
    width: usize,
    words: Vec<u64>,
}

impl VisitedBitset {
    fn new(width: usize, height: usize) -> Self {
        let bits = width.saturating_mul(height);
        Self {
            width,
            words: vec![0u64; bits.div_ceil(64)],
        }
    }

    #[inline(always)]
    fn test_and_set(&mut self, x: u32, y: u32) -> bool {
        let idx = y as usize * self.width + x as usize;
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        let was_set = (self.words[word] & mask) != 0;
        self.words[word] |= mask;
        was_set
    }
}

/// 2x separable `[1, 2, 1]` binomial low-pass + decimation of an RGB window.
///
/// Using an overlapping `[1, 2, 1]` kernel (two cascaded 2x box passes) preserves 1px strokes
/// and thin UI edges across both even and odd `(x, y)` alignments so odd-aligned icons never
/// vanish at the coarse pyramid level.
fn downsample_2x_rgb(win: RgbWindow<'_>) -> OwnedRgb {
    let cw = win.rw / 2;
    let ch = win.rh / 2;
    let cw_u = cw as usize;
    let rh_u = win.rh as usize;
    let mut horiz = vec![[0u16; 3]; rh_u * cw_u];
    let max_x = win.rw - 1;
    for y in 0..win.rh {
        let row_off = y as usize * cw_u;
        for cx in 0..cw {
            let x = cx * 2;
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(max_x);
            let pl = win.pixel(xm, y);
            let pc = win.pixel(x, y);
            let pr = win.pixel(xp, y);
            horiz[row_off + cx as usize] = [
                u16::from(pl[0]) + 2 * u16::from(pc[0]) + u16::from(pr[0]),
                u16::from(pl[1]) + 2 * u16::from(pc[1]) + u16::from(pr[1]),
                u16::from(pl[2]) + 2 * u16::from(pc[2]) + u16::from(pr[2]),
            ];
        }
    }
    let mut raw = vec![0u8; (cw * ch * 3) as usize];
    let max_y = win.rh - 1;
    for cy in 0..ch {
        let y = cy * 2;
        let ym = y.saturating_sub(1) as usize * cw_u;
        let yc = y as usize * cw_u;
        let yp = (y + 1).min(max_y) as usize * cw_u;
        let out_row = cy as usize * cw_u * 3;
        for cx in 0..cw_u {
            let ht = horiz[ym + cx];
            let hc = horiz[yc + cx];
            let hb = horiz[yp + cx];
            let dst = out_row + cx * 3;
            raw[dst] = ((ht[0] + 2 * hc[0] + hb[0] + 8) >> 4) as u8;
            raw[dst + 1] = ((ht[1] + 2 * hc[1] + hb[1] + 8) >> 4) as u8;
            raw[dst + 2] = ((ht[2] + 2 * hc[2] + hb[2] + 8) >> 4) as u8;
        }
    }
    OwnedRgb {
        width: cw,
        height: ch,
        raw,
    }
}

/// 2x separable `[1, 2, 1]` downsampling of an RGBA template.
///
/// A coarse pixel stays opaque only when every pixel in its 3x3 support is opaque
/// (`alpha >= alpha_threshold`), preventing unknown screen background from bleeding into
/// masked/transparent template regions.
fn downsample_2x_rgba(tmpl: &image::RgbaImage, alpha_threshold: u8) -> image::RgbaImage {
    let (tw, th) = tmpl.dimensions();
    let cw = tw / 2;
    let ch = th / 2;
    let mut out = image::RgbaImage::new(cw, ch);
    let max_x = tw - 1;
    let max_y = th - 1;
    for cy in 0..ch {
        let y = cy * 2;
        let ys = [y.saturating_sub(1), y, (y + 1).min(max_y)];
        for cx in 0..cw {
            let x = cx * 2;
            let xs = [x.saturating_sub(1), x, (x + 1).min(max_x)];
            let mut sum = [0u32; 3];
            let mut all_opaque = true;
            for (ky, &sy) in ys.iter().enumerate() {
                let wy = if ky == 1 { 2u32 } else { 1u32 };
                for (kx, &sx) in xs.iter().enumerate() {
                    let p = tmpl.get_pixel(sx, sy);
                    if p[3] < alpha_threshold {
                        all_opaque = false;
                        break;
                    }
                    let w = wy * if kx == 1 { 2u32 } else { 1u32 };
                    sum[0] += w * u32::from(p[0]);
                    sum[1] += w * u32::from(p[1]);
                    sum[2] += w * u32::from(p[2]);
                }
                if !all_opaque {
                    break;
                }
            }
            if all_opaque {
                out.put_pixel(
                    cx,
                    cy,
                    image::Rgba([
                        ((sum[0] + 8) >> 4) as u8,
                        ((sum[1] + 8) >> 4) as u8,
                        ((sum[2] + 8) >> 4) as u8,
                        255,
                    ]),
                );
            } else {
                out.put_pixel(cx, cy, image::Rgba([0, 0, 0, 0]));
            }
        }
    }
    out
}

/// Precomputed template statistics and centered weights for single-pass NCC / MSE scoring.
struct PreparedTemplate {
    tw: u32,
    th: u32,
    unmasked: bool,
    n_usize: usize,
    n_u128: u128,
    n_f64: f64,
    solid_template: bool,
    exact_solid_rgb: Option<[u8; 3]>,
    tmpl_denom: f64,
    var_per_ch: f64,
    /// Flat row-major `[r, g, b, ...]` zero-mean template values when `unmasked`.
    centered_flat: Vec<f64>,
    /// Flat row-major raw RGB bytes when `unmasked && solid_template && exact_solid_rgb.is_none()`.
    raw_flat: Vec<u8>,
    /// Masked samples `(dx, dy, raw_rgb, centered_rgb)` when `!unmasked`.
    masked_samples: Vec<(u32, u32, [f64; 3], [f64; 3])>,
}

impl PreparedTemplate {
    fn from_rgba(tmpl: &image::RgbaImage, alpha_threshold: u8) -> Option<Self> {
        let (tw, th) = tmpl.dimensions();
        let total_px = (tw * th) as usize;
        let mut raw_samples: Vec<(u32, u32, [u8; 3])> = Vec::with_capacity(total_px);
        let mut sum = [0u64; 3];
        for y in 0..th {
            for x in 0..tw {
                let p = tmpl.get_pixel(x, y);
                if p[3] >= alpha_threshold {
                    raw_samples.push((x, y, [p[0], p[1], p[2]]));
                    sum[0] += u64::from(p[0]);
                    sum[1] += u64::from(p[1]);
                    sum[2] += u64::from(p[2]);
                }
            }
        }
        if raw_samples.is_empty() {
            return None;
        }
        let n_usize = raw_samples.len();
        let unmasked = n_usize == total_px;
        let n_u128 = n_usize as u128;
        let n_f64 = n_usize as f64;
        let tmpl_mean = [
            sum[0] as f64 / n_f64,
            sum[1] as f64 / n_f64,
            sum[2] as f64 / n_f64,
        ];

        let mut tmpl_norm = 0.0f64;
        let mut centered_flat = Vec::new();
        let mut raw_flat = Vec::new();
        let mut masked_samples = Vec::new();

        if unmasked {
            centered_flat.reserve(total_px * 3);
            for (_, _, c) in &raw_samples {
                let dr = f64::from(c[0]) - tmpl_mean[0];
                let dg = f64::from(c[1]) - tmpl_mean[1];
                let db = f64::from(c[2]) - tmpl_mean[2];
                tmpl_norm += dr * dr + dg * dg + db * db;
                centered_flat.push(dr);
                centered_flat.push(dg);
                centered_flat.push(db);
            }
        } else {
            masked_samples.reserve(n_usize);
            for (dx, dy, c) in &raw_samples {
                let rf = [f64::from(c[0]), f64::from(c[1]), f64::from(c[2])];
                let d = [
                    rf[0] - tmpl_mean[0],
                    rf[1] - tmpl_mean[1],
                    rf[2] - tmpl_mean[2],
                ];
                tmpl_norm += d[0] * d[0] + d[1] * d[1] + d[2] * d[2];
                masked_samples.push((*dx, *dy, rf, d));
            }
        }

        let var_per_ch = tmpl_norm / (n_f64 * 3.0);
        // Mean per-channel variance below 1e-4 intensity^2 => treat as a solid color.
        let solid_template = var_per_ch < 1e-4;
        let exact_solid_rgb = if solid_template && unmasked {
            let first = raw_samples[0].2;
            if raw_samples.iter().all(|(_, _, c)| *c == first) {
                Some(first)
            } else {
                raw_flat.reserve(total_px * 3);
                for (_, _, c) in &raw_samples {
                    raw_flat.extend_from_slice(c);
                }
                None
            }
        } else {
            None
        };

        Some(Self {
            tw,
            th,
            unmasked,
            n_usize,
            n_u128,
            n_f64,
            solid_template,
            exact_solid_rgb,
            tmpl_denom: tmpl_norm.sqrt(),
            var_per_ch,
            centered_flat,
            raw_flat,
            masked_samples,
        })
    }

    #[inline]
    fn score_unmasked_integral(
        &self,
        win: RgbWindow<'_>,
        integral: &IntegralRgb,
        ox: u32,
        oy: u32,
    ) -> f64 {
        if self.solid_template {
            if let Some(c) = self.exact_solid_rgb {
                let sums = integral.rect_sums(ox, oy, self.tw, self.th);
                let r0 = u128::from(c[0]);
                let g0 = u128::from(c[1]);
                let b0 = u128::from(c[2]);
                let c_sq = r0 * r0 + g0 * g0 + b0 * b0;
                let sse = (u128::from(sums[3]) + self.n_u128 * c_sq).saturating_sub(
                    2 * (r0 * u128::from(sums[0])
                        + g0 * u128::from(sums[1])
                        + b0 * u128::from(sums[2])),
                );
                let mse = sse as f64 / (self.n_f64 * 3.0);
                return 1.0 - mse / (255.0 * 255.0);
            }
            return self.score_unmasked_solid_direct(win, ox, oy);
        }

        let sums = integral.rect_sums(ox, oy, self.tw, self.th);
        let sr = u128::from(sums[0]);
        let sg = u128::from(sums[1]);
        let sb = u128::from(sums[2]);
        let ssq = u128::from(sums[3]);
        let s_norm_times_n = (ssq * self.n_u128).saturating_sub(sr * sr + sg * sg + sb * sb);
        let s_norm = s_norm_times_n as f64 / self.n_f64;
        let denom = s_norm.sqrt() * self.tmpl_denom;
        if denom < 1e-6 {
            return 0.0;
        }

        // Because `centered_flat` has zero mean per channel, sum((S - mean_S) * T_c) == sum(S * T_c).
        let tw3 = self.tw as usize * 3;
        let base_x = (win.wx0 + ox) as usize * 3;
        let base_y = (win.wy0 + oy) as usize;
        let mut num = 0.0f64;
        for dy in 0..self.th as usize {
            let row_off = (base_y + dy) * win.stride_bytes + base_x;
            let s_row = &win.raw[row_off..row_off + tw3];
            let t_row = &self.centered_flat[dy * tw3..(dy + 1) * tw3];
            for (&sv, &tv) in s_row.iter().zip(t_row.iter()) {
                num += f64::from(sv) * tv;
            }
        }
        let s = num / denom;
        if s.is_finite() { s } else { 0.0 }
    }

    #[inline]
    fn score_unmasked_solid_direct(&self, win: RgbWindow<'_>, ox: u32, oy: u32) -> f64 {
        let tw3 = self.tw as usize * 3;
        let base_x = (win.wx0 + ox) as usize * 3;
        let base_y = (win.wy0 + oy) as usize;
        let mut sse = 0u64;
        if let Some(c) = self.exact_solid_rgb {
            for dy in 0..self.th as usize {
                let row_off = (base_y + dy) * win.stride_bytes + base_x;
                let s_row = &win.raw[row_off..row_off + tw3];
                let mut i = 0;
                while i < tw3 {
                    let dr = i64::from(s_row[i]) - i64::from(c[0]);
                    let dg = i64::from(s_row[i + 1]) - i64::from(c[1]);
                    let db = i64::from(s_row[i + 2]) - i64::from(c[2]);
                    sse += (dr * dr + dg * dg + db * db) as u64;
                    i += 3;
                }
            }
        } else {
            for dy in 0..self.th as usize {
                let row_off = (base_y + dy) * win.stride_bytes + base_x;
                let s_row = &win.raw[row_off..row_off + tw3];
                let t_row = &self.raw_flat[dy * tw3..(dy + 1) * tw3];
                for (&sv, &tv) in s_row.iter().zip(t_row.iter()) {
                    let d = i64::from(sv) - i64::from(tv);
                    sse += (d * d) as u64;
                }
            }
        }
        let mse = sse as f64 / (self.n_f64 * 3.0);
        1.0 - mse / (255.0 * 255.0)
    }

    /// Single-pass exact score for an unmasked template without requiring a prebuilt integral table
    /// (used during sparse coarse-to-fine refinement).
    #[inline]
    fn score_unmasked_direct(&self, win: RgbWindow<'_>, ox: u32, oy: u32) -> f64 {
        if self.solid_template {
            return self.score_unmasked_solid_direct(win, ox, oy);
        }
        let tw3 = self.tw as usize * 3;
        let base_x = (win.wx0 + ox) as usize * 3;
        let base_y = (win.wy0 + oy) as usize;
        let mut sr = 0u64;
        let mut sg = 0u64;
        let mut sb = 0u64;
        let mut ssq = 0u64;
        let mut num = 0.0f64;
        for dy in 0..self.th as usize {
            let row_off = (base_y + dy) * win.stride_bytes + base_x;
            let s_row = &win.raw[row_off..row_off + tw3];
            let t_row = &self.centered_flat[dy * tw3..(dy + 1) * tw3];
            let mut i = 0;
            while i < tw3 {
                let r = u64::from(s_row[i]);
                let g = u64::from(s_row[i + 1]);
                let b = u64::from(s_row[i + 2]);
                sr += r;
                sg += g;
                sb += b;
                ssq += r * r + g * g + b * b;
                num +=
                    (r as f64) * t_row[i] + (g as f64) * t_row[i + 1] + (b as f64) * t_row[i + 2];
                i += 3;
            }
        }
        let sr = u128::from(sr);
        let sg = u128::from(sg);
        let sb = u128::from(sb);
        let s_norm_times_n =
            (u128::from(ssq) * self.n_u128).saturating_sub(sr * sr + sg * sg + sb * sb);
        let s_norm = s_norm_times_n as f64 / self.n_f64;
        let denom = s_norm.sqrt() * self.tmpl_denom;
        if denom < 1e-6 {
            0.0
        } else {
            let s = num / denom;
            if s.is_finite() { s } else { 0.0 }
        }
    }

    /// Single-pass exact score for a masked template.
    #[inline]
    fn score_masked(&self, win: RgbWindow<'_>, ox: u32, oy: u32) -> f64 {
        if self.solid_template {
            let mut sse = 0.0f64;
            for (dx, dy, c, _) in &self.masked_samples {
                let p = win.pixel(ox + *dx, oy + *dy);
                for k in 0..3 {
                    let d = f64::from(p[k]) - c[k];
                    sse += d * d;
                }
            }
            let mse = sse / (self.n_f64 * 3.0);
            return 1.0 - mse / (255.0 * 255.0);
        }
        let mut sr = 0u64;
        let mut sg = 0u64;
        let mut sb = 0u64;
        let mut ssq = 0u64;
        let mut num = 0.0f64;
        for (dx, dy, _, t) in &self.masked_samples {
            let p = win.pixel(ox + *dx, oy + *dy);
            let r = u64::from(p[0]);
            let g = u64::from(p[1]);
            let b = u64::from(p[2]);
            sr += r;
            sg += g;
            sb += b;
            ssq += r * r + g * g + b * b;
            num += (r as f64) * t[0] + (g as f64) * t[1] + (b as f64) * t[2];
        }
        let sr = u128::from(sr);
        let sg = u128::from(sg);
        let sb = u128::from(sb);
        let s_norm_times_n =
            (u128::from(ssq) * self.n_u128).saturating_sub(sr * sr + sg * sg + sb * sb);
        let s_norm = s_norm_times_n as f64 / self.n_f64;
        let denom = s_norm.sqrt() * self.tmpl_denom;
        if denom < 1e-6 {
            0.0
        } else {
            let s = num / denom;
            if s.is_finite() { s } else { 0.0 }
        }
    }

    #[inline]
    fn score_direct(&self, win: RgbWindow<'_>, ox: u32, oy: u32) -> f64 {
        if self.unmasked {
            self.score_unmasked_direct(win, ox, oy)
        } else {
            self.score_masked(win, ox, oy)
        }
    }
}

/// Recursive coarse-to-fine template scanner returning ROI-relative `(ox, oy, score)` peaks.
///
/// Uses a 2x (and up to 4x for larger templates) `[1, 2, 1]` low-pass pyramid with a lower
/// coarse gate before exact full-resolution `±2` refinement, plus `O(1)` integral images at the
/// coarse/base scan level for unmasked templates. Templates whose coarse variance collapses
/// (e.g. 1px checkerboards) automatically fall back to exact stride-1 integral scanning.
fn scan_pyramid_level(
    win: RgbWindow<'_>,
    tmpl: &image::RgbaImage,
    prep: &PreparedTemplate,
    threshold: f64,
    alpha_threshold: u8,
    depth: u8,
) -> Vec<(u32, u32, f64)> {
    let max_ox = win.rw - prep.tw;
    let max_oy = win.rh - prep.th;

    let min_tmpl = if depth == 0 { 12 } else { 16 };
    if depth < 2
        && win.rw >= 64
        && win.rh >= 64
        && prep.tw >= min_tmpl
        && prep.th >= min_tmpl
        && threshold > 0.20
    {
        let coarse_tmpl = downsample_2x_rgba(tmpl, alpha_threshold);
        if let Some(coarse_prep) = PreparedTemplate::from_rgba(&coarse_tmpl, alpha_threshold) {
            let variance_ok = if prep.solid_template {
                coarse_prep.n_usize >= 16
            } else {
                coarse_prep.n_usize >= 16
                    && !coarse_prep.solid_template
                    && coarse_prep.var_per_ch >= 0.05 * prep.var_per_ch
            };
            if variance_ok {
                let coarse_screen = downsample_2x_rgb(win);
                let coarse_gate = if prep.solid_template {
                    (threshold - 0.12).max(0.0)
                } else if depth == 0 {
                    (threshold * 0.45).min(threshold - 0.15).max(0.05)
                } else {
                    (threshold * 0.65).min(threshold - 0.10).max(0.05)
                };
                let coarse_hits = scan_pyramid_level(
                    coarse_screen.as_window(),
                    &coarse_tmpl,
                    &coarse_prep,
                    coarse_gate,
                    alpha_threshold,
                    depth + 1,
                );
                if coarse_hits.is_empty() {
                    return Vec::new();
                }

                let mut visited = VisitedBitset::new(max_ox as usize + 1, max_oy as usize + 1);
                let mut hits = Vec::new();
                for (cx, cy, _) in coarse_hits {
                    let fx = cx * 2;
                    let fy = cy * 2;
                    let rx0 = fx.saturating_sub(2);
                    let ry0 = fy.saturating_sub(2);
                    let rx1 = (fx + 2).min(max_ox);
                    let ry1 = (fy + 2).min(max_oy);
                    if depth == 0 {
                        let mut best: Option<(u32, u32, f64)> = None;
                        for ry in ry0..=ry1 {
                            for rx in rx0..=rx1 {
                                if visited.test_and_set(rx, ry) {
                                    continue;
                                }
                                let s = prep.score_direct(win, rx, ry);
                                if s >= threshold && best.is_none_or(|(_, _, bs)| s > bs) {
                                    best = Some((rx, ry, s));
                                }
                            }
                        }
                        if let Some(hit) = best {
                            hits.push(hit);
                        }
                    } else {
                        for ry in ry0..=ry1 {
                            for rx in rx0..=rx1 {
                                if visited.test_and_set(rx, ry) {
                                    continue;
                                }
                                let s = prep.score_direct(win, rx, ry);
                                if s >= threshold {
                                    hits.push((rx, ry, s));
                                }
                            }
                        }
                    }
                }
                return hits;
            }
        }
    }

    // Base level: exact stride-1 scan (using O(1) integral-image variance/MSE for unmasked templates).
    let mut hits = Vec::new();
    if prep.unmasked {
        let integral = IntegralRgb::from_window(win);
        for oy in 0..=max_oy {
            for ox in 0..=max_ox {
                let score = prep.score_unmasked_integral(win, &integral, ox, oy);
                if score >= threshold {
                    hits.push((ox, oy, score));
                }
            }
        }
    } else {
        for oy in 0..=max_oy {
            for ox in 0..=max_ox {
                let score = prep.score_masked(win, ox, oy);
                if score >= threshold {
                    hits.push((ox, oy, score));
                }
            }
        }
    }
    hits
}

/// Scan one (already scaled/masked) template over the ROI window of `screen`, appending every
/// above-threshold local peak (no NMS) to `out`.
fn scan_template(
    screen: &image::RgbImage,
    tmpl: &image::RgbaImage,
    threshold: f64,
    roi: Option<BBox>,
    alpha_threshold: u8,
    out: &mut Vec<TemplateMatch>,
) -> VisionResult<()> {
    let (sw, sh) = screen.dimensions();
    let (tw, th) = tmpl.dimensions();
    if tw == 0 || th == 0 || tw > sw || th > sh {
        return Err(VisionError::InvalidArgs(format!(
            "Template ({tw}x{th}) must fit inside screen ({sw}x{sh})."
        )));
    }

    // Scan window [wx0, wx1) x [wy0, wy1) in screen coordinates.
    let (wx0, wy0, wx1, wy1) = match roi {
        None => (0u32, 0u32, sw, sh),
        Some(roi) => {
            let x0 = roi.x.max(0) as u32;
            let y0 = roi.y.max(0) as u32;
            let x1 = (i64::from(roi.x) + i64::from(roi.width)).clamp(0, i64::from(sw)) as u32;
            let y1 = (i64::from(roi.y) + i64::from(roi.height)).clamp(0, i64::from(sh)) as u32;
            if x0 >= x1 || y0 >= y1 {
                return Err(VisionError::InvalidArgs(format!(
                    "Template ROI {roi:?} does not intersect screen ({sw}x{sh})."
                )));
            }
            (x0, y0, x1, y1)
        }
    };
    if tw > wx1 - wx0 || th > wy1 - wy0 {
        return Err(VisionError::InvalidArgs(format!(
            "Template ({tw}x{th}) must fit inside the search region ({}x{}).",
            wx1 - wx0,
            wy1 - wy0
        )));
    }

    let Some(prep) = PreparedTemplate::from_rgba(tmpl, alpha_threshold) else {
        return Ok(());
    };

    let win = RgbWindow {
        raw: screen.as_raw(),
        stride_bytes: sw as usize * 3,
        wx0,
        wy0,
        rw: wx1 - wx0,
        rh: wy1 - wy0,
    };

    for (ox, oy, score) in scan_pyramid_level(win, tmpl, &prep, threshold, alpha_threshold, 0) {
        let bx = wx0 + ox;
        let by = wy0 + oy;
        let bbox = BBox::new(bx as i32, by as i32, tw as i32, th as i32);
        out.push(TemplateMatch {
            center: bbox.center(),
            bounds: bbox,
            score: (score * 10_000.0).round() / 10_000.0,
        });
    }

    Ok(())
}

/// Perceptual color distance used by [`match_color_regions_by_distance_png`].
///
/// Tolerance units per metric:
/// * `Euclidean` — plain sRGB Euclidean distance, `0.0..=441.67`.
/// * `RedMean` — "redmean" weighted Euclidean approximation of perceptual distance
///   (`0.0..=765.0`), cheap and closer to human vision than plain RGB.
/// * `OkLab` — Euclidean distance in OKLab (`0.0..=~1.0`; `≈0.02` is a just-noticeable
///   difference, black↔white is `1.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDistanceMetric {
    Euclidean,
    RedMean,
    OkLab,
}

/// Plain Euclidean distance between two sRGB colors.
pub fn rgb_euclidean_distance(a: [u8; 3], b: [u8; 3]) -> f64 {
    let d = [
        f64::from(a[0]) - f64::from(b[0]),
        f64::from(a[1]) - f64::from(b[1]),
        f64::from(a[2]) - f64::from(b[2]),
    ];
    (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt()
}

/// "Redmean" weighted Euclidean sRGB distance (perceptual approximation).
pub fn rgb_redmean_distance(a: [u8; 3], b: [u8; 3]) -> f64 {
    let rmean = (f64::from(a[0]) + f64::from(b[0])) / 2.0;
    let dr = f64::from(a[0]) - f64::from(b[0]);
    let dg = f64::from(a[1]) - f64::from(b[1]);
    let db = f64::from(a[2]) - f64::from(b[2]);
    ((2.0 + rmean / 256.0) * dr * dr + 4.0 * dg * dg + (2.0 + (255.0 - rmean) / 256.0) * db * db)
        .sqrt()
}

fn srgb_to_linear(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// Convert an sRGB color to OKLab `[L, a, b]` (`L` in `0..=1`).
pub fn rgb_to_oklab(rgb: [u8; 3]) -> [f64; 3] {
    let r = srgb_to_linear(rgb[0]);
    let g = srgb_to_linear(rgb[1]);
    let b = srgb_to_linear(rgb[2]);
    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    [
        0.210_454_255_3 * l + 0.793_617_785_0 * m - 0.004_072_046_8 * s,
        1.977_998_495_1 * l - 2.428_592_205_0 * m + 0.450_593_709_9 * s,
        0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766_0 * s,
    ]
}

/// Euclidean distance between two sRGB colors measured in OKLab.
pub fn oklab_distance(a: [u8; 3], b: [u8; 3]) -> f64 {
    let la = rgb_to_oklab(a);
    let lb = rgb_to_oklab(b);
    let d = [la[0] - lb[0], la[1] - lb[1], la[2] - lb[2]];
    (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt()
}

impl ColorDistanceMetric {
    /// Distance between `a` and `b` under this metric.
    pub fn distance(self, a: [u8; 3], b: [u8; 3]) -> f64 {
        match self {
            Self::Euclidean => rgb_euclidean_distance(a, b),
            Self::RedMean => rgb_redmean_distance(a, b),
            Self::OkLab => oklab_distance(a, b),
        }
    }
}

/// 8-connected component search over every pixel for which `pred` is true. Returns the
/// components with at least `min_pixels` pixels, sorted by pixel count descending (ties broken
/// by top-most, then left-most bbox for determinism).
fn connected_regions<F>(img: &image::RgbImage, min_pixels: usize, pred: F) -> Vec<(BBox, usize)>
where
    F: Fn([u8; 3]) -> bool,
{
    let (w, h) = img.dimensions();
    let (wu, hu) = (w as usize, h as usize);
    let raw = img.as_raw();
    let mut matched = vec![false; wu * hu];
    for i in 0..wu * hu {
        matched[i] = pred([raw[i * 3], raw[i * 3 + 1], raw[i * 3 + 2]]);
    }
    let mut visited = vec![false; wu * hu];
    let mut out: Vec<(BBox, usize)> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for start in 0..wu * hu {
        if !matched[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        stack.push(start);
        let (mut min_x, mut min_y) = (usize::MAX, usize::MAX);
        let (mut max_x, mut max_y) = (0usize, 0usize);
        let mut count = 0usize;
        while let Some(idx) = stack.pop() {
            let (x, y) = (idx % wu, idx / wu);
            count += 1;
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
            for ny in y.saturating_sub(1)..=(y + 1).min(hu - 1) {
                for nx in x.saturating_sub(1)..=(x + 1).min(wu - 1) {
                    let ni = ny * wu + nx;
                    if matched[ni] && !visited[ni] {
                        visited[ni] = true;
                        stack.push(ni);
                    }
                }
            }
        }
        if count >= min_pixels {
            out.push((
                BBox::new(
                    min_x as i32,
                    min_y as i32,
                    (max_x - min_x + 1) as i32,
                    (max_y - min_y + 1) as i32,
                ),
                count,
            ));
        }
    }
    out.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(a.0.y.cmp(&b.0.y))
            .then(a.0.x.cmp(&b.0.x))
    });
    out
}

fn validate_rgb_bounds(rgb_min: [u8; 3], rgb_max: [u8; 3]) -> VisionResult<()> {
    if rgb_min[0] > rgb_max[0] || rgb_min[1] > rgb_max[1] || rgb_min[2] > rgb_max[2] {
        return Err(VisionError::InvalidArgs(format!(
            "rgb_min ({rgb_min:?}) must be <= rgb_max ({rgb_max:?}) per channel."
        )));
    }
    Ok(())
}

/// Find **every** 8-connected region of pixels inside `[rgb_min..=rgb_max]`.
///
/// Returns `(bbox, pixel_count)` per region with `pixel_count >= min_pixels`, sorted by pixel
/// count descending. Disjoint blobs are never merged into one global bbox.
pub fn match_color_regions_png(
    screen_png: &[u8],
    rgb_min: [u8; 3],
    rgb_max: [u8; 3],
    min_pixels: usize,
) -> VisionResult<Vec<(BBox, usize)>> {
    validate_rgb_bounds(rgb_min, rgb_max)?;
    let img = image::load_from_memory(screen_png)?.to_rgb8();
    Ok(connected_regions(&img, min_pixels, |p| {
        (0..3).all(|k| p[k] >= rgb_min[k] && p[k] <= rgb_max[k])
    }))
}

/// Find the **largest** 8-connected region of pixels inside `[rgb_min..=rgb_max]`.
///
/// Backwards-compatible single-result wrapper over [`match_color_regions_png`]: the returned bbox
/// tightly bounds one connected blob (never a union of disjoint blobs) and the count is that
/// blob's pixel count. `None` when no blob has at least `min_pixels` pixels.
pub fn match_color_region_png(
    screen_png: &[u8],
    rgb_min: [u8; 3],
    rgb_max: [u8; 3],
    min_pixels: usize,
) -> VisionResult<Option<(BBox, usize)>> {
    Ok(
        match_color_regions_png(screen_png, rgb_min, rgb_max, min_pixels)?
            .into_iter()
            .next(),
    )
}

/// Like [`match_color_regions_png`] but selects pixels whose perceptual `metric` distance to
/// `target` is `<= tolerance` (see [`ColorDistanceMetric`] for units).
pub fn match_color_regions_by_distance_png(
    screen_png: &[u8],
    target: [u8; 3],
    metric: ColorDistanceMetric,
    tolerance: f64,
    min_pixels: usize,
) -> VisionResult<Vec<(BBox, usize)>> {
    if !tolerance.is_finite() || tolerance < 0.0 {
        return Err(VisionError::InvalidArgs(
            "Color distance tolerance must be a finite non-negative number.".into(),
        ));
    }
    let img = image::load_from_memory(screen_png)?.to_rgb8();
    // Cache per-color decisions: UI screenshots contain few distinct colors in flat regions.
    let cache: std::cell::RefCell<HashMap<[u8; 3], bool>> = std::cell::RefCell::new(HashMap::new());
    Ok(connected_regions(&img, min_pixels, |p| {
        *cache
            .borrow_mut()
            .entry(p)
            .or_insert_with(|| metric.distance(p, target) <= tolerance)
    }))
}

type OcrCacheKey = (String, String, i32, i32, i32, i32);

/// Per-frame exact-crop OCR cache keyed by `(frame_sha256, lang, x, y, w, h)` so multiple
/// ROI/postcondition checks on the same screenshot never run duplicate OCR passes.
#[derive(Debug, Default)]
pub struct FrameOcrCache {
    entries: HashMap<OcrCacheKey, Vec<UiElement>>,
}

impl FrameOcrCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn get(&self, frame_sha256: &str, lang: &str, roi: BBox) -> Option<&[UiElement]> {
        self.entries
            .get(&(
                frame_sha256.to_string(),
                lang.to_string(),
                roi.x,
                roi.y,
                roi.width,
                roi.height,
            ))
            .map(Vec::as_slice)
    }

    pub fn insert(&mut self, frame_sha256: &str, lang: &str, roi: BBox, elements: Vec<UiElement>) {
        if self.entries.len() >= 128 {
            self.entries.clear();
        }
        self.entries.insert(
            (
                frame_sha256.to_string(),
                lang.to_string(),
                roi.x,
                roi.y,
                roi.width,
                roi.height,
            ),
            elements,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::png::PngEncoder;
    use image::{ColorType, ImageEncoder, Rgb, RgbImage};
    use std::io::Cursor;

    fn encode_rgb(img: &RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        let enc = PngEncoder::new(Cursor::new(&mut out));
        enc.write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            ColorType::Rgb8.into(),
        )
        .unwrap();
        out
    }

    #[test]
    fn ncc_template_matcher_and_color_matcher_locate_exact_targets() {
        let mut screen = RgbImage::from_pixel(64, 64, Rgb([20, 20, 20]));
        // Draw a distinct high-contrast 10x10 pattern at (24, 30)
        let mut tmpl = RgbImage::from_pixel(10, 10, Rgb([20, 20, 20]));
        for y in 2..8 {
            for x in 2..8 {
                let c = if (x + y) & 1 == 0 {
                    Rgb([58, 92, 255])
                } else {
                    Rgb([250, 250, 250])
                };
                tmpl.put_pixel(x, y, c);
                screen.put_pixel(24 + x, 30 + y, c);
            }
        }
        let s_png = encode_rgb(&screen);
        let t_png = encode_rgb(&tmpl);

        let hits = match_template_png(&s_png, &t_png, 0.9, 3).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].bounds.x, 24);
        assert_eq!(hits[0].bounds.y, 30);
        assert!(hits[0].score > 0.98);

        let color_hit = match_color_region_png(&s_png, [50, 85, 240], [65, 100, 255], 10).unwrap();
        assert!(color_hit.is_some());
        let (cb, cnt) = color_hit.unwrap();
        assert!(cnt >= 18);
        assert!(cb.x >= 24 && cb.y >= 30);
    }

    #[test]
    fn parse_rgb_spec_handles_csv_hex_rgb_func_and_rejects_invalid() {
        assert_eq!(parse_rgb_spec("58,92,255").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec(" 58 , 92 , 255 ").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec("rgb(58, 92, 255)").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec("#3A5CFF").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec("3a5cff").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec("0x3A5CFF").unwrap(), [58, 92, 255]);
        assert_eq!(parse_rgb_spec("#3AF").unwrap(), [0x33, 0xAA, 0xFF]);

        assert!(parse_rgb_spec("").is_err());
        assert!(parse_rgb_spec("58,92").is_err());
        assert!(parse_rgb_spec("58,92,256").is_err());
        assert!(parse_rgb_spec("#12345").is_err());
        assert!(parse_rgb_spec("#GGGGGG").is_err());
    }

    #[test]
    fn color_matcher_rejects_inverted_rgb_bounds() {
        let screen = RgbImage::from_pixel(16, 16, Rgb([10, 20, 30]));
        let s_png = encode_rgb(&screen);
        assert!(match_color_region_png(&s_png, [100, 0, 0], [50, 255, 255], 1).is_err());
    }

    fn encode_rgba(img: &image::RgbaImage) -> Vec<u8> {
        let mut out = Vec::new();
        let enc = PngEncoder::new(Cursor::new(&mut out));
        enc.write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            ColorType::Rgba8.into(),
        )
        .unwrap();
        out
    }

    fn fill(img: &mut RgbImage, x0: u32, y0: u32, w: u32, h: u32, c: [u8; 3]) {
        for y in y0..y0 + h {
            for x in x0..x0 + w {
                img.put_pixel(x, y, Rgb(c));
            }
        }
    }

    const COBALT: [u8; 3] = [58, 92, 255];

    #[test]
    fn color_regions_split_disjoint_blobs_sorted_by_size_descending() {
        let mut screen = RgbImage::from_pixel(100, 60, Rgb([0, 0, 0]));
        fill(&mut screen, 2, 2, 4, 4, COBALT); // 16 px
        fill(&mut screen, 60, 30, 10, 10, COBALT); // 100 px
        fill(&mut screen, 30, 50, 3, 3, COBALT); // 9 px
        let png = encode_rgb(&screen);

        let regions = match_color_regions_png(&png, [50, 85, 240], [65, 100, 255], 1).unwrap();
        assert_eq!(regions.len(), 3);
        assert_eq!(regions[0], (BBox::new(60, 30, 10, 10), 100));
        assert_eq!(regions[1], (BBox::new(2, 2, 4, 4), 16));
        assert_eq!(regions[2], (BBox::new(30, 50, 3, 3), 9));

        // min_pixels filters small blobs.
        let big = match_color_regions_png(&png, [50, 85, 240], [65, 100, 255], 16).unwrap();
        assert_eq!(big.len(), 2);

        // Backwards-compatible single result is the largest blob, not a global union bbox.
        let (bb, cnt) = match_color_region_png(&png, [50, 85, 240], [65, 100, 255], 4)
            .unwrap()
            .unwrap();
        assert_eq!(cnt, 100);
        assert_eq!(bb, BBox::new(60, 30, 10, 10));
        assert_eq!(bb.center(), (65, 35));
        assert!(
            match_color_region_png(&png, [50, 85, 240], [65, 100, 255], 101)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn color_regions_use_8_connectivity_for_diagonals() {
        let mut screen = RgbImage::from_pixel(10, 10, Rgb([0, 0, 0]));
        for i in 0..5 {
            screen.put_pixel(i, i, Rgb(COBALT));
        }
        let png = encode_rgb(&screen);
        let regions = match_color_regions_png(&png, COBALT, COBALT, 1).unwrap();
        assert_eq!(regions, vec![(BBox::new(0, 0, 5, 5), 5)]);
    }

    #[test]
    fn color_regions_empty_when_nothing_matches() {
        let screen = RgbImage::from_pixel(8, 8, Rgb([1, 2, 3]));
        let png = encode_rgb(&screen);
        assert!(
            match_color_regions_png(&png, COBALT, COBALT, 1)
                .unwrap()
                .is_empty()
        );
    }

    fn pattern_template() -> RgbImage {
        let mut tmpl = RgbImage::from_pixel(8, 8, Rgb([20, 20, 20]));
        for y in 1..7 {
            for x in 1..7 {
                let c = match (x + y) % 3 {
                    0 => Rgb([255, 0, 0]),
                    1 => Rgb([0, 255, 0]),
                    _ => Rgb([0, 0, 255]),
                };
                tmpl.put_pixel(x, y, c);
            }
        }
        tmpl
    }

    fn blit(dst: &mut RgbImage, src: &RgbImage, ox: u32, oy: u32) {
        for y in 0..src.height() {
            for x in 0..src.width() {
                dst.put_pixel(ox + x, oy + y, *src.get_pixel(x, y));
            }
        }
    }

    #[test]
    fn template_matching_uses_all_three_channels() {
        // Two patterns identical in luma-ish structure but different in chroma: a gray-only
        // matcher cannot distinguish them, a 3-channel matcher must.
        let tmpl = pattern_template();
        let mut swapped = tmpl.clone();
        for p in swapped.pixels_mut() {
            *p = Rgb([p[1], p[2], p[0]]);
        }
        let mut screen = RgbImage::from_pixel(60, 40, Rgb([20, 20, 20]));
        blit(&mut screen, &swapped, 5, 5);
        blit(&mut screen, &tmpl, 40, 20);
        let hits = match_template_png(&encode_rgb(&screen), &encode_rgb(&tmpl), 0.95, 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].bounds.x, hits[0].bounds.y), (40, 20));
    }

    #[test]
    fn template_alpha_mask_ignores_transparent_pixels() {
        // Opaque 4x4 cobalt/white checker in the center of an 8x8 template whose border is fully
        // transparent. The screen has a different background around the pattern.
        let mut tmpl = image::RgbaImage::from_pixel(8, 8, image::Rgba([255, 0, 255, 0]));
        let mut screen = RgbImage::from_pixel(50, 50, Rgb([90, 90, 90]));
        for y in 0..4u32 {
            for x in 0..4u32 {
                let c = if (x + y) & 1 == 0 {
                    COBALT
                } else {
                    [250, 250, 250]
                };
                tmpl.put_pixel(2 + x, 2 + y, image::Rgba([c[0], c[1], c[2], 255]));
                screen.put_pixel(20 + 2 + x, 10 + 2 + y, Rgb(c));
            }
        }
        // Semi-transparent (alpha < 128) pixel must be ignored too, even if wrong.
        tmpl.put_pixel(0, 0, image::Rgba([0, 0, 0, 127]));
        let hits = match_template_png(&encode_rgb(&screen), &encode_rgba(&tmpl), 0.95, 3).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].bounds.x, hits[0].bounds.y), (20, 10));
        assert!(hits[0].score > 0.99);
    }

    #[test]
    fn solid_color_template_falls_back_to_mse_score() {
        let mut screen = RgbImage::from_pixel(40, 40, Rgb([10, 10, 10]));
        fill(&mut screen, 12, 20, 6, 6, COBALT);
        let tmpl = RgbImage::from_pixel(6, 6, Rgb(COBALT));
        let hits = match_template_png(&encode_rgb(&screen), &encode_rgb(&tmpl), 0.99, 3).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].bounds.x, hits[0].bounds.y), (12, 20));
        assert!((hits[0].score - 1.0).abs() < 1e-9);

        // A near-miss color scores 1 - MSE/255^2 (here dr=dg=db=10 => MSE=100).
        let near = RgbImage::from_pixel(6, 6, Rgb([68, 102, 255]));
        let near_hits =
            match_template_png(&encode_rgb(&screen), &encode_rgb(&near), 0.9, 1).unwrap();
        let expected: f64 = 1.0 - ((100.0 + 100.0 + 0.0) / 3.0) / (255.0 * 255.0);
        assert!((near_hits[0].score - (expected * 10_000.0).round() / 10_000.0).abs() < 1e-9);
    }

    #[test]
    fn template_roi_restricts_search_and_returns_screen_coordinates() {
        let tmpl = pattern_template();
        let mut screen = RgbImage::from_pixel(80, 60, Rgb([20, 20, 20]));
        blit(&mut screen, &tmpl, 4, 4);
        blit(&mut screen, &tmpl, 60, 40);
        let s = encode_rgb(&screen);
        let t = encode_rgb(&tmpl);

        let all = match_template_png(&s, &t, 0.95, 5).unwrap();
        assert_eq!(all.len(), 2);

        let roi = Some(BBox::new(50, 30, 30, 30));
        let hits = match_template_png_in_roi(&s, &t, 0.95, 5, roi).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].bounds.x, hits[0].bounds.y), (60, 40));
        assert_eq!(hits[0].center, (64, 44));

        let none_hit =
            match_template_png_in_roi(&s, &t, 0.95, 5, Some(BBox::new(20, 0, 30, 30))).unwrap();
        assert!(none_hit.is_empty());

        // ROI smaller than template / outside screen => InvalidArgs.
        assert!(match_template_png_in_roi(&s, &t, 0.9, 1, Some(BBox::new(0, 0, 4, 4))).is_err());
        assert!(
            match_template_png_in_roi(&s, &t, 0.9, 1, Some(BBox::new(500, 500, 10, 10))).is_err()
        );
        // None == full screen.
        assert_eq!(
            match_template_png_in_roi(&s, &t, 0.95, 5, None)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn fully_transparent_template_yields_no_matches() {
        let screen = RgbImage::from_pixel(20, 20, Rgb([1, 2, 3]));
        let tmpl = image::RgbaImage::from_pixel(4, 4, image::Rgba([9, 9, 9, 0]));
        let hits = match_template_png(&encode_rgb(&screen), &encode_rgba(&tmpl), 0.5, 3).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn perceptual_color_distances_behave_sanely() {
        assert!((rgb_euclidean_distance([0, 0, 0], [255, 255, 255]) - 441.672_955_9).abs() < 1e-3);
        assert_eq!(rgb_euclidean_distance(COBALT, COBALT), 0.0);
        assert!(rgb_redmean_distance([0, 0, 0], [255, 255, 255]) > 600.0);
        assert_eq!(rgb_redmean_distance(COBALT, COBALT), 0.0);

        let white = rgb_to_oklab([255, 255, 255]);
        assert!((white[0] - 1.0).abs() < 1e-3 && white[1].abs() < 1e-3 && white[2].abs() < 1e-3);
        let black = rgb_to_oklab([0, 0, 0]);
        assert!(black[0].abs() < 1e-6);
        assert!((oklab_distance([0, 0, 0], [255, 255, 255]) - 1.0).abs() < 1e-3);
        // OKLab is perceptual: a small green shift is *less* different than the same RGB-space
        // step in blue is... but both are far smaller than white<->black.
        assert!(oklab_distance([100, 100, 100], [102, 100, 100]) < 0.02);
        assert!(oklab_distance([255, 0, 0], [0, 0, 255]) > 0.4);
    }

    #[test]
    fn distance_based_color_regions_respect_metric_and_tolerance() {
        let mut screen = RgbImage::from_pixel(60, 30, Rgb([0, 0, 0]));
        fill(&mut screen, 2, 2, 8, 8, COBALT); // exact
        fill(&mut screen, 30, 10, 6, 6, [62, 96, 250]); // slightly off
        fill(&mut screen, 50, 20, 5, 5, [255, 200, 0]); // far
        let png = encode_rgb(&screen);

        for metric in [
            ColorDistanceMetric::Euclidean,
            ColorDistanceMetric::RedMean,
            ColorDistanceMetric::OkLab,
        ] {
            let tight = match_color_regions_by_distance_png(&png, COBALT, metric, 0.0, 1).unwrap();
            assert_eq!(tight, vec![(BBox::new(2, 2, 8, 8), 64)], "{metric:?}");
        }
        let loose = match_color_regions_by_distance_png(
            &png,
            COBALT,
            ColorDistanceMetric::Euclidean,
            12.0,
            1,
        )
        .unwrap();
        assert_eq!(loose.len(), 2);
        assert_eq!(loose[0].1, 64);
        assert_eq!(loose[1].1, 36);
        let ok =
            match_color_regions_by_distance_png(&png, COBALT, ColorDistanceMetric::OkLab, 0.03, 1)
                .unwrap();
        assert_eq!(ok.len(), 2);

        assert!(
            match_color_regions_by_distance_png(&png, COBALT, ColorDistanceMetric::OkLab, -1.0, 1)
                .is_err()
        );
        assert!(
            match_color_regions_by_distance_png(
                &png,
                COBALT,
                ColorDistanceMetric::OkLab,
                f64::NAN,
                1
            )
            .is_err()
        );
    }

    // ---- Maa-style options: scales / ref width / green mask / ordering / batch ----

    /// Deterministic blocky texture: `bw x bh` blocks of `block` px with pseudo-random colors.
    fn blocky(bw: u32, bh: u32, block: u32, seed: u64) -> RgbImage {
        let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as u8
        };
        let mut img = RgbImage::new(bw * block, bh * block);
        for by in 0..bh {
            for bx in 0..bw {
                let c = [next(), next(), next()];
                fill(&mut img, bx * block, by * block, block, block, c);
            }
        }
        img
    }

    fn paste(dst: &mut RgbImage, src: &RgbImage, x: u32, y: u32) {
        for (sx, sy, p) in src.enumerate_pixels() {
            dst.put_pixel(x + sx, y + sy, *p);
        }
    }

    fn upscale(src: &RgbImage, k: u32) -> RgbImage {
        image::imageops::resize(
            src,
            src.width() * k,
            src.height() * k,
            image::imageops::FilterType::Nearest,
        )
    }

    #[test]
    fn default_options_are_backward_compatible() {
        let o = TemplateMatchOptions::default();
        assert_eq!(o.roi, None);
        assert_eq!(o.alpha_threshold, 128);
        assert_eq!(o.scale_ref_width, None);
        assert!(o.scales.is_empty());
        assert!(!o.green_mask);
        assert_eq!(o.order_by, MatchOrder::Score);
        assert_eq!(o.result_index, 0);
        assert_eq!(MatchOrder::default(), MatchOrder::Score);
    }

    #[test]
    fn multi_scale_finds_scaled_template_and_returns_screen_bbox() {
        let tmpl = blocky(6, 6, 3, 7); // 18x18
        let mut screen = RgbImage::from_pixel(120, 90, Rgb([30, 30, 30]));
        paste(&mut screen, &upscale(&tmpl, 2), 40, 25); // 36x36 at (40,25)
        let (s, t) = (encode_rgb(&screen), encode_rgb(&tmpl));

        assert!(match_template_png(&s, &t, 0.8, 3).unwrap().is_empty());
        let opts = TemplateMatchOptions {
            scales: vec![1.0, 2.0],
            ..TemplateMatchOptions::default()
        };
        let hits = match_template_png_with_options(&s, &t, 0.8, 3, opts).unwrap();
        assert_eq!(hits.len(), 1);
        let b = hits[0].bounds;
        assert_eq!((b.x, b.y, b.width, b.height), (40, 25, 36, 36));
        assert!(hits[0].score > 0.9, "{}", hits[0].score);
        assert_eq!(hits[0].center, (58, 43));

        // A scale that is too large to fit is skipped, not an error, if another one fits.
        let opts = TemplateMatchOptions {
            scales: vec![2.0, 50.0],
            ..TemplateMatchOptions::default()
        };
        assert_eq!(
            match_template_png_with_options(&s, &t, 0.8, 3, opts)
                .unwrap()
                .len(),
            1
        );
        // ...but all scales not fitting is an error.
        let opts = TemplateMatchOptions {
            scales: vec![50.0],
            ..TemplateMatchOptions::default()
        };
        assert!(match_template_png_with_options(&s, &t, 0.8, 3, opts).is_err());
        for bad in [0.0f32, -1.0, f32::NAN] {
            let opts = TemplateMatchOptions {
                scales: vec![bad],
                ..TemplateMatchOptions::default()
            };
            assert!(match_template_png_with_options(&s, &t, 0.8, 3, opts).is_err());
        }
    }

    #[test]
    fn scale_ref_width_rescales_template_and_roi() {
        // Template authored for a 60px-wide screen; actual screen is 180px wide (3x).
        let tmpl = blocky(5, 5, 2, 11); // 10x10 @ ref
        let mut screen = RgbImage::from_pixel(180, 120, Rgb([200, 200, 200]));
        paste(&mut screen, &upscale(&tmpl, 3), 90, 60); // 30x30 at (90,60)
        let (s, t) = (encode_rgb(&screen), encode_rgb(&tmpl));

        let opts = TemplateMatchOptions {
            scale_ref_width: Some(60),
            // ROI in reference coordinates: (25,15) 20x20 => screen (75,45) 60x60.
            roi: Some(BBox::new(25, 15, 20, 20)),
            ..TemplateMatchOptions::default()
        };
        let hits = match_template_png_with_options(&s, &t, 0.8, 3, opts).unwrap();
        assert_eq!(hits.len(), 1);
        let b = hits[0].bounds;
        assert_eq!((b.x, b.y, b.width, b.height), (90, 60, 30, 30));

        // Same ROI without the reference width points elsewhere => miss / error.
        let opts = TemplateMatchOptions {
            roi: Some(BBox::new(25, 15, 20, 20)),
            ..TemplateMatchOptions::default()
        };
        assert!(
            match_template_png_with_options(&s, &t, 0.8, 3, opts)
                .map(|h| h.is_empty())
                .unwrap_or(true)
        );
        let zero = TemplateMatchOptions {
            scale_ref_width: Some(0),
            ..TemplateMatchOptions::default()
        };
        assert!(match_template_png_with_options(&s, &t, 0.8, 3, zero).is_err());
    }

    #[test]
    fn green_mask_ignores_pure_green_template_pixels() {
        let content = blocky(4, 8, 3, 21); // 12x24 textured
        let mut tmpl = RgbImage::new(24, 24);
        paste(&mut tmpl, &content, 0, 0);
        fill(&mut tmpl, 12, 0, 12, 24, [0, 255, 0]);
        let mut screen = RgbImage::from_pixel(80, 60, Rgb([90, 40, 160]));
        paste(&mut screen, &content, 30, 20);
        // Unrelated texture under the green half.
        paste(&mut screen, &blocky(4, 8, 3, 99), 42, 20);
        let (s, t) = (encode_rgb(&screen), encode_rgb(&tmpl));

        let plain = match_template_png(&s, &t, 0.9, 1).unwrap();
        assert!(plain.is_empty(), "{plain:?}");
        let masked = match_template_png_with_options(
            &s,
            &t,
            0.9,
            1,
            TemplateMatchOptions {
                green_mask: true,
                ..TemplateMatchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(masked.len(), 1);
        assert_eq!((masked[0].bounds.x, masked[0].bounds.y), (30, 20));
        assert!(masked[0].score > 0.99);

        // Near-green within +-2 is masked; further away is not.
        let mut near = tmpl.clone();
        fill(&mut near, 12, 0, 12, 24, [2, 253, 1]);
        let masked_near = match_template_png_with_options(
            &s,
            &encode_rgb(&near),
            0.9,
            1,
            TemplateMatchOptions {
                green_mask: true,
                ..TemplateMatchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(masked_near.len(), 1);
        let mut far = tmpl.clone();
        fill(&mut far, 12, 0, 12, 24, [10, 245, 10]);
        let masked_far = match_template_png_with_options(
            &s,
            &encode_rgb(&far),
            0.9,
            1,
            TemplateMatchOptions {
                green_mask: true,
                ..TemplateMatchOptions::default()
            },
        )
        .unwrap();
        assert!(masked_far.is_empty());
    }

    fn three_copies() -> (Vec<u8>, Vec<u8>) {
        let tmpl = blocky(4, 4, 3, 5); // 12x12
        let mut screen = RgbImage::from_pixel(120, 100, Rgb([15, 15, 15]));
        paste(&mut screen, &tmpl, 70, 10); // right-top
        paste(&mut screen, &tmpl, 10, 50); // left-middle
        paste(&mut screen, &tmpl, 40, 80); // middle-bottom
        (encode_rgb(&screen), encode_rgb(&tmpl))
    }

    #[test]
    fn order_by_and_result_index_select_nth_match() {
        let (s, t) = three_copies();
        let run = |order_by, result_index, max| {
            match_template_png_with_options(
                &s,
                &t,
                0.95,
                max,
                TemplateMatchOptions {
                    order_by,
                    result_index,
                    ..TemplateMatchOptions::default()
                },
            )
            .unwrap()
            .iter()
            .map(|m| (m.bounds.x, m.bounds.y))
            .collect::<Vec<_>>()
        };
        assert_eq!(
            run(MatchOrder::Horizontal, 0, 9),
            vec![(10, 50), (40, 80), (70, 10)]
        );
        assert_eq!(
            run(MatchOrder::Vertical, 0, 9),
            vec![(70, 10), (10, 50), (40, 80)]
        );
        // Order is applied before max_results truncation, not after.
        assert_eq!(run(MatchOrder::Horizontal, 0, 1), vec![(10, 50)]);
        assert_eq!(run(MatchOrder::Horizontal, 1, 1), vec![(40, 80)]);
        assert_eq!(run(MatchOrder::Vertical, 2, 1), vec![(40, 80)]);
        assert_eq!(run(MatchOrder::Vertical, 1, 5), vec![(10, 50), (40, 80)]);
        assert!(run(MatchOrder::Score, 3, 1).is_empty());
        // Score order: all equal => stable scan order (top-to-bottom), index picks Nth.
        assert_eq!(run(MatchOrder::Score, 0, 9).len(), 3);
        assert_eq!(run(MatchOrder::Score, 1, 1).len(), 1);
    }

    #[test]
    fn order_by_area_prefers_larger_scaled_match() {
        let tmpl = blocky(5, 5, 2, 3); // 10x10
        let mut screen = RgbImage::from_pixel(120, 80, Rgb([10, 10, 10]));
        paste(&mut screen, &tmpl, 5, 5);
        paste(&mut screen, &upscale(&tmpl, 2), 60, 30);
        let (s, t) = (encode_rgb(&screen), encode_rgb(&tmpl));
        let run = |order_by| {
            match_template_png_with_options(
                &s,
                &t,
                0.85,
                5,
                TemplateMatchOptions {
                    scales: vec![1.0, 2.0],
                    order_by,
                    ..TemplateMatchOptions::default()
                },
            )
            .unwrap()
        };
        let by_area = run(MatchOrder::Area);
        assert_eq!(by_area.len(), 2);
        assert_eq!((by_area[0].bounds.width, by_area[1].bounds.width), (20, 10));
        let by_score = run(MatchOrder::Score);
        assert_eq!(by_score[0].bounds.width, 10); // exact 1x copy scores 1.0
    }

    #[test]
    fn batch_returns_one_result_per_template_in_order() {
        let a = blocky(4, 4, 3, 1);
        let b = blocky(4, 4, 3, 2);
        let missing = blocky(4, 4, 3, 3);
        let mut screen = RgbImage::from_pixel(100, 80, Rgb([0, 0, 0]));
        paste(&mut screen, &a, 8, 6);
        paste(&mut screen, &b, 60, 50);
        let s = encode_rgb(&screen);
        let huge = encode_rgb(&RgbImage::from_pixel(200, 200, Rgb([1, 2, 3])));
        let templates: Vec<Vec<u8>> = vec![
            encode_rgb(&b),
            encode_rgb(&missing),
            encode_rgb(&a),
            huge, // larger than the screen => None, not an error
        ];
        let opts = TemplateMatchOptions::default();
        let res = match_templates_batch_png(&s, &templates, 0.95, &opts).unwrap();
        assert_eq!(res.len(), 4);
        assert_eq!(
            res[0].as_ref().map(|m| (m.bounds.x, m.bounds.y)),
            Some((60, 50))
        );
        assert!(res[1].is_none());
        assert_eq!(
            res[2].as_ref().map(|m| (m.bounds.x, m.bounds.y)),
            Some((8, 6))
        );
        assert!(res[3].is_none());
        // Maa first-hit semantics: first Some in order.
        assert_eq!(res.iter().position(Option::is_some), Some(0));

        // Works with borrowed slices too, and an empty list.
        let borrowed: Vec<&[u8]> = templates.iter().map(Vec::as_slice).collect();
        assert_eq!(
            match_templates_batch_png(&s, &borrowed, 0.95, &opts)
                .unwrap()
                .iter()
                .filter(|r| r.is_some())
                .count(),
            2
        );
        let none: [&[u8]; 0] = [];
        assert!(
            match_templates_batch_png(&s, &none, 0.9, &opts)
                .unwrap()
                .is_empty()
        );
        // Bad inputs still error.
        assert!(match_templates_batch_png(&s, &templates, f64::NAN, &opts).is_err());
        assert!(match_templates_batch_png(&s, &[b"not a png".to_vec()], 0.9, &opts).is_err());
        assert!(match_templates_batch_png(b"junk", &templates, 0.9, &opts).is_err());
    }

    #[test]
    fn pyramid_matches_sharp_1px_stroke_icons_at_odd_coordinates_on_large_screen() {
        // Large screen (>= 600px wide) where old stride=2 missed 1px icons at odd (x, y).
        let mut screen = RgbImage::from_pixel(720, 480, Rgb([18, 22, 28]));

        // 1) 18x18 sharp 1px hollow square + crosshair at odd (317, 219).
        let mut box_icon = RgbImage::from_pixel(18, 18, Rgb([18, 22, 28]));
        for i in 2..16 {
            box_icon.put_pixel(i, 2, Rgb([250, 250, 255]));
            box_icon.put_pixel(i, 15, Rgb([250, 250, 255]));
            box_icon.put_pixel(2, i, Rgb([250, 250, 255]));
            box_icon.put_pixel(15, i, Rgb([250, 250, 255]));
            box_icon.put_pixel(i, 9, Rgb([58, 92, 255]));
            box_icon.put_pixel(9, i, Rgb([58, 92, 255]));
        }
        paste(&mut screen, &box_icon, 317, 219);

        // 2) 20x20 1px diagonal stroke icon at (401, 120) (odd x, even y).
        let mut diag_icon = RgbImage::from_pixel(20, 20, Rgb([18, 22, 28]));
        for i in 1..19 {
            diag_icon.put_pixel(i, i, Rgb([255, 220, 40]));
        }
        paste(&mut screen, &diag_icon, 401, 120);

        // 3) 16x16 1px checkerboard (Nyquist pattern that collapses at 2x -> stride-1 fallback) at odd (111, 77).
        let mut checker = RgbImage::from_pixel(16, 16, Rgb([18, 22, 28]));
        for y in 0..16 {
            for x in 0..16 {
                let c = if (x + y) & 1 == 0 {
                    Rgb([240, 240, 240])
                } else {
                    Rgb([15, 15, 20])
                };
                checker.put_pixel(x, y, c);
            }
        }
        paste(&mut screen, &checker, 111, 77);

        // 4) 32x32 1px outlined icon (exercises 2-level 4x->2x->1x pyramid) at odd (601, 411).
        let mut big_icon = RgbImage::from_pixel(32, 32, Rgb([18, 22, 28]));
        for i in 3..29 {
            big_icon.put_pixel(i, 3, Rgb([80, 220, 140]));
            big_icon.put_pixel(i, 28, Rgb([80, 220, 140]));
            big_icon.put_pixel(3, i, Rgb([80, 220, 140]));
            big_icon.put_pixel(28, i, Rgb([80, 220, 140]));
        }
        paste(&mut screen, &big_icon, 601, 411);

        // 5) 24x24 green-masked icon at odd (513, 305) over an unrelated background.
        let inner = blocky(4, 4, 3, 42); // 12x12
        let mut masked_tmpl = RgbImage::from_pixel(24, 24, Rgb([0, 255, 0]));
        paste(&mut masked_tmpl, &inner, 6, 6);
        paste(&mut screen, &blocky(8, 8, 3, 77), 513, 305);
        paste(&mut screen, &inner, 513 + 6, 305 + 6);

        let s_png = encode_rgb(&screen);

        let hits_box = match_template_png(&s_png, &encode_rgb(&box_icon), 0.95, 3).unwrap();
        assert_eq!(hits_box.len(), 1, "box_icon missed: {hits_box:?}");
        assert_eq!((hits_box[0].bounds.x, hits_box[0].bounds.y), (317, 219));
        assert!(hits_box[0].score > 0.99);

        let hits_diag = match_template_png(&s_png, &encode_rgb(&diag_icon), 0.95, 3).unwrap();
        assert_eq!(hits_diag.len(), 1, "diag_icon missed: {hits_diag:?}");
        assert_eq!((hits_diag[0].bounds.x, hits_diag[0].bounds.y), (401, 120));
        assert!(hits_diag[0].score > 0.99);

        let hits_checker = match_template_png(&s_png, &encode_rgb(&checker), 0.95, 3).unwrap();
        assert_eq!(hits_checker.len(), 1, "checker missed: {hits_checker:?}");
        assert_eq!(
            (hits_checker[0].bounds.x, hits_checker[0].bounds.y),
            (111, 77)
        );
        assert!(hits_checker[0].score > 0.99);

        let hits_big = match_template_png(&s_png, &encode_rgb(&big_icon), 0.95, 3).unwrap();
        assert_eq!(hits_big.len(), 1, "big_icon missed: {hits_big:?}");
        assert_eq!((hits_big[0].bounds.x, hits_big[0].bounds.y), (601, 411));
        assert!(hits_big[0].score > 0.99);

        let hits_masked = match_template_png_with_options(
            &s_png,
            &encode_rgb(&masked_tmpl),
            0.95,
            3,
            TemplateMatchOptions {
                green_mask: true,
                ..TemplateMatchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(hits_masked.len(), 1, "masked_tmpl missed: {hits_masked:?}");
        assert_eq!(
            (hits_masked[0].bounds.x, hits_masked[0].bounds.y),
            (513, 305)
        );
        assert!(hits_masked[0].score > 0.99);
    }

    #[test]
    fn integral_image_scoring_matches_direct_scoring() {
        let mut screen = RgbImage::from_pixel(64, 48, Rgb([30, 40, 50]));
        let pat = pattern_template(); // 8x8
        blit(&mut screen, &pat, 21, 17);
        fill(&mut screen, 40, 20, 8, 8, COBALT);

        let win = RgbWindow {
            raw: screen.as_raw(),
            stride_bytes: 64 * 3,
            wx0: 5,
            wy0: 3,
            rw: 55,
            rh: 42,
        };
        let integral = IntegralRgb::from_window(win);

        // Textured unmasked template.
        let pat_rgba = image::DynamicImage::ImageRgb8(pat).to_rgba8();
        let prep = PreparedTemplate::from_rgba(&pat_rgba, 128).unwrap();
        for oy in [0, 14, 20] {
            for ox in [0, 16, 30] {
                let s_int = prep.score_unmasked_integral(win, &integral, ox, oy);
                let s_dir = prep.score_unmasked_direct(win, ox, oy);
                assert!(
                    (s_int - s_dir).abs() < 1e-9,
                    "mismatch at ({ox},{oy}): integral={s_int} direct={s_dir}"
                );
            }
        }

        // Solid unmasked template.
        let solid_rgba = image::RgbaImage::from_pixel(8, 8, image::Rgba([58, 92, 255, 255]));
        let solid_prep = PreparedTemplate::from_rgba(&solid_rgba, 128).unwrap();
        assert!(solid_prep.exact_solid_rgb.is_some());
        for oy in [0, 17, 25] {
            for ox in [0, 35, 40] {
                let s_int = solid_prep.score_unmasked_integral(win, &integral, ox, oy);
                let s_dir = solid_prep.score_unmasked_direct(win, ox, oy);
                assert!(
                    (s_int - s_dir).abs() < 1e-9,
                    "solid mismatch at ({ox},{oy}): integral={s_int} direct={s_dir}"
                );
            }
        }
    }

    #[test]
    fn parse_rgb_spec_edge_and_unicode_cases() {
        for bad in ["", " ", "rgb()", "rgb(1,2)", "rgb(1,2,3,4)", "1,2,300", "-1,0,0", "1.5,0,0", "#12", "#1234", "#12345", "#1234567", "0xZZZZZZ", "rgb(58,92,255", "58;92;255", "\u{2603},0,0", "ff,ff,ff", "256,0,0"] {
            assert!(parse_rgb_spec(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_rgb_spec("RGB(1, 2, 3)").unwrap(), [1, 2, 3]);
        assert_eq!(parse_rgb_spec("0XaBcDeF").unwrap(), [0xAB, 0xCD, 0xEF]);
        assert_eq!(parse_rgb_spec("#000").unwrap(), [0, 0, 0]);
        assert_eq!(parse_rgb_spec("  #FfFfFf  ").unwrap(), [255, 255, 255]);
    }

    #[test]
    fn matchers_reject_garbage_and_nonfinite_never_panic() {
        let s = encode_rgb(&RgbImage::from_pixel(16, 16, Rgb([10, 20, 30])));
        let t = encode_rgb(&RgbImage::from_pixel(4, 4, Rgb([10, 20, 30])));
        assert!(match_template_png(&[], &t, 0.9, 1).is_err());
        assert!(match_template_png(&s, &[], 0.9, 1).is_err());
        assert!(match_template_png(b"garbage", b"garbage", 0.9, 1).is_err());
        for thr in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(match_template_png(&s, &t, thr, 1).is_err(), "{thr}");
            assert!(match_color_regions_by_distance_png(&s, [10, 20, 30], ColorDistanceMetric::Euclidean, thr, 1).is_err(), "{thr}");
        }
        let big_t = encode_rgb(&RgbImage::from_pixel(64, 64, Rgb([0, 0, 0])));
        assert!(match_template_png(&s, &big_t, 0.9, 1).is_err());
        assert!(match_templates_batch_png(&s, &[t.as_slice()], 0.9, &TemplateMatchOptions::default()).is_ok());
        assert!(match_templates_batch_png(&s, &[big_t.as_slice()], 0.9, &TemplateMatchOptions::default()).unwrap()[0].is_none());
        assert!(match_color_region_png(&s, [255, 0, 0], [0, 255, 255], 1).is_err());
        let poisoned = TemplateMatchOptions { scales: vec![f32::NAN], ..TemplateMatchOptions::default() };
        assert!(match_template_png_with_options(&s, &t, 0.9, 1, poisoned).is_err());
        let poisoned = TemplateMatchOptions { scales: vec![-1.0], ..TemplateMatchOptions::default() };
        assert!(match_template_png_with_options(&s, &t, 0.9, 1, poisoned).is_err());
        let zero_ref = TemplateMatchOptions { scale_ref_width: Some(0), ..TemplateMatchOptions::default() };
        assert!(match_template_png_with_options(&s, &t, 0.9, 1, zero_ref).is_err());
    }

    #[test]
    fn fuzz_matcher_inputs_never_panic() {
        let s = encode_rgb(&RgbImage::from_pixel(24, 24, Rgb([100, 100, 100])));
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || { state = state.wrapping_mul(6364136223846793005).wrapping_add(1); (state >> 33) as u32 };
        for _ in 0..120 {
            let mut a = s.clone(); let mut b = s.clone();
            for buf in [&mut a, &mut b] { for _ in 0..4 { let i = (next() as usize) % buf.len(); buf[i] = next() as u8; } }
            let _ = match_template_png(&a, &b, 0.5, 2);
            let _ = match_color_regions_png(&a, [0, 0, 0], [255, 255, 255], (next() % 5) as usize);
            let _ = parse_rgb_spec(&format!("{},{}", next() % 300, next() % 300));
        }
    }
}
