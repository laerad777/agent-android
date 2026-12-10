//! Clean-room pure-Rust scale- and rotation-invariant feature matcher (ORB-style).
//!
//! Pipeline (zero C/C++ dependencies, no OpenCV):
//!
//! 1. Grayscale conversion + image pyramid (`scale_factor` per level).
//! 2. **FAST-9** corner detection (16-pixel Bresenham circle, 9 contiguous pixels) with a
//!    3x3 non-maximum suppression, ranked by the **Harris** cornerness response; top-K kept.
//! 3. **Intensity-centroid orientation** `atan2(m01, m10)` over a radius-15 disc.
//! 4. 256-bit **rotated BRIEF** descriptors (`[u64; 4]`) sampled from a deterministic
//!    pseudo-random pattern on a Gaussian-blurred level image with bilinear interpolation.
//! 5. Brute-force 2-NN Hamming matching (`u64::count_ones`) + **Lowe's ratio test**.
//! 6. Deterministic **RANSAC** 4-DoF similarity (scale + rotation + translation) or optional
//!    8-DoF normalized-DLT homography estimation refined by least squares, projecting the
//!    template rectangle onto the screen.

use std::collections::HashSet;
use std::sync::OnceLock;

use image::GrayImage;
use image::imageops::{self, FilterType};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::ocr::BBox;
use crate::som::RegionCrop;

/// Patch radius used for orientation and descriptor sampling.
const PATCH_RADIUS: i32 = 15;
/// Keypoints closer than this to the image border are discarded.
const BORDER: i32 = 16;
/// Radius (in level pixels) of the disc the BRIEF sampling pairs are drawn from.
const PATTERN_RADIUS: f32 = 13.0;
/// Number of BRIEF bits.
const DESC_BITS: usize = 256;
/// Smallest pyramid level side accepted for keypoint detection.
const MIN_LEVEL_SIDE: u32 = 2 * BORDER as u32 + 8;

/// Tunable parameters for [`match_feature_png`] and [`match_features_multi_png`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeatureMatchOptions {
    /// Keypoint budget for the template image.
    pub max_template_keypoints: usize,
    /// Keypoint budget for the screen image.
    pub max_screen_keypoints: usize,
    /// FAST intensity threshold (0-255).
    pub fast_threshold: u8,
    /// Number of pyramid levels (>= 1).
    pub pyramid_levels: usize,
    /// Scale ratio between consecutive pyramid levels (> 1.0).
    pub scale_factor: f32,
    /// Lowe's ratio-test threshold (`d1 < ratio * d2`).
    pub ratio: f32,
    /// Absolute Hamming-distance ceiling (out of 256) for a candidate match.
    pub max_hamming: u32,
    /// RANSAC iterations (deterministic seed).
    pub ransac_iterations: usize,
    /// RANSAC inlier reprojection threshold in screen pixels.
    pub inlier_threshold_px: f64,
    /// Minimum number of geometrically consistent matches required.
    pub min_inliers: usize,
    /// Minimum `inliers / total_matches` fraction required.
    pub min_inlier_ratio: f64,
    /// Smallest accepted template-to-screen scale.
    pub min_scale: f64,
    /// Largest accepted template-to-screen scale.
    pub max_scale: f64,
    /// Optional ROI restricting screen keypoints; returned coords remain full-screen px.
    pub roi: Option<RegionCrop>,
    /// Use 8-DoF normalized-DLT homography (+ RANSAC) instead of 4-DoF similarity.
    pub homography: bool,
}

impl Default for FeatureMatchOptions {
    fn default() -> Self {
        Self {
            max_template_keypoints: 800,
            max_screen_keypoints: 3000,
            fast_threshold: 20,
            pyramid_levels: 8,
            scale_factor: 1.2,
            ratio: 0.78,
            max_hamming: 96,
            ransac_iterations: 1000,
            inlier_threshold_px: 3.0,
            min_inliers: 10,
            min_inlier_ratio: 0.2,
            min_scale: 0.2,
            max_scale: 5.0,
            roi: None,
            homography: false,
        }
    }
}

/// Successful localization of the template on the screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeatureMatch {
    /// Axis-aligned bounding box (screen pixels, clamped to the screen) of the projected template.
    pub bounds: BBox,
    /// Projected template center (screen pixels).
    pub center: (i32, i32),
    /// `inliers / total_matches` in `[0, 1]`.
    pub score: f64,
    /// Number of RANSAC inliers.
    pub inliers: usize,
    /// Number of ratio-test matches fed into RANSAC.
    pub total_matches: usize,
    /// Estimated uniform scale (screen size / template size).
    pub scale: f64,
    /// Estimated rotation in degrees (image coordinates, y down: positive = clockwise).
    pub angle_deg: f64,
    /// Projected template corners `[top-left, top-right, bottom-right, bottom-left]` in
    /// full-screen pixels when `homography` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quad: Option<[(f64, f64); 4]>,
}

#[derive(Debug, Clone)]
struct Keypoint {
    x: f32,
    y: f32,
    desc: [u64; 4],
}

struct Level {
    gray: GrayImage,
    blurred: Vec<f32>,
    /// Nominal scale (`scale_factor^level`) used for keypoint budgeting.
    scale: f32,
    /// Exact level-0 / level pixel ratio along x and y (differs from `scale` due to rounding).
    scale_x: f32,
    scale_y: f32,
}

// ---------------------------------------------------------------------------
// Preprocessing
// ---------------------------------------------------------------------------

fn gaussian_kernel(sigma: f32, radius: usize) -> Vec<f32> {
    let mut k: Vec<f32> = (0..=2 * radius)
        .map(|i| {
            let d = i as f32 - radius as f32;
            (-(d * d) / (2.0 * sigma * sigma)).exp()
        })
        .collect();
    let sum: f32 = k.iter().sum();
    for v in &mut k {
        *v /= sum;
    }
    k
}

/// Separable Gaussian blur (sigma 2.0, radius 4) with clamped borders, returning `f32` pixels.
fn gaussian_blur(gray: &GrayImage) -> Vec<f32> {
    let (w, h) = (gray.width() as usize, gray.height() as usize);
    let kernel = gaussian_kernel(2.0, 4);
    let r = 4_i64;
    let src = gray.as_raw();
    let mut tmp = vec![0.0f32; w * h];
    for y in 0..h {
        let row = &src[y * w..(y + 1) * w];
        for x in 0..w {
            let mut acc = 0.0;
            for (i, kv) in kernel.iter().enumerate() {
                let xx = (x as i64 + i as i64 - r).clamp(0, w as i64 - 1) as usize;
                acc += kv * f32::from(row[xx]);
            }
            tmp[y * w + x] = acc;
        }
    }
    let mut out = vec![0.0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0;
            for (i, kv) in kernel.iter().enumerate() {
                let yy = (y as i64 + i as i64 - r).clamp(0, h as i64 - 1) as usize;
                acc += kv * tmp[yy * w + x];
            }
            out[y * w + x] = acc;
        }
    }
    out
}

fn build_pyramid(gray: &GrayImage, levels: usize, scale_factor: f32) -> Vec<Level> {
    let mut out = Vec::new();
    for i in 0..levels.max(1) {
        let scale = scale_factor.powi(i as i32);
        let img = if i == 0 {
            gray.clone()
        } else {
            let w = (gray.width() as f32 / scale).round() as u32;
            let h = (gray.height() as f32 / scale).round() as u32;
            if w < MIN_LEVEL_SIDE || h < MIN_LEVEL_SIDE {
                break;
            }
            imageops::resize(gray, w, h, FilterType::Triangle)
        };
        if img.width() < MIN_LEVEL_SIDE || img.height() < MIN_LEVEL_SIDE {
            break;
        }
        let blurred = gaussian_blur(&img);
        let scale_x = gray.width() as f32 / img.width() as f32;
        let scale_y = gray.height() as f32 / img.height() as f32;
        out.push(Level {
            gray: img,
            blurred,
            scale,
            scale_x,
            scale_y,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// FAST-9 + Harris
// ---------------------------------------------------------------------------

/// Bresenham circle of radius 3 (16 pixels), starting at the top and going clockwise.
const CIRCLE: [(i32, i32); 16] = [
    (0, -3),
    (1, -3),
    (2, -2),
    (3, -1),
    (3, 0),
    (3, 1),
    (2, 2),
    (1, 3),
    (0, 3),
    (-1, 3),
    (-2, 2),
    (-3, 1),
    (-3, 0),
    (-3, -1),
    (-2, -2),
    (-1, -3),
];

fn has_run_of_9(mask: u16) -> bool {
    let mut r = u32::from(mask) | (u32::from(mask) << 16);
    for _ in 0..8 {
        r &= r >> 1;
    }
    r != 0
}

/// FAST-9 corner test; returns the corner score (sum of absolute differences beyond the
/// threshold over the qualifying arc pixels) or `0` when the pixel is not a corner.
fn fast9_score(px: &[u8], stride: usize, x: usize, y: usize, t: i32) -> i32 {
    let center = i32::from(px[y * stride + x]);
    let hi = center + t;
    let lo = center - t;
    let at = |k: usize| {
        let (dx, dy) = CIRCLE[k];
        i32::from(px[(y as i32 + dy) as usize * stride + (x as i32 + dx) as usize])
    };
    // High-speed rejection on the four cardinal pixels: any 9-arc covers >= 2 of them.
    let (mut nb, mut nd) = (0, 0);
    for k in [0usize, 4, 8, 12] {
        let v = at(k);
        if v > hi {
            nb += 1;
        } else if v < lo {
            nd += 1;
        }
    }
    if nb < 2 && nd < 2 {
        return 0;
    }
    let (mut bright, mut dark) = (0u16, 0u16);
    let (mut sum_b, mut sum_d) = (0, 0);
    for k in 0..16 {
        let v = at(k);
        if v > hi {
            bright |= 1 << k;
            sum_b += v - center - t;
        } else if v < lo {
            dark |= 1 << k;
            sum_d += center - v - t;
        }
    }
    let mut score = 0;
    if has_run_of_9(bright) {
        score = sum_b;
    }
    if has_run_of_9(dark) {
        score = score.max(sum_d);
    }
    score
}

/// Harris response over a 7x7 window of Sobel gradients.
fn harris_score(px: &[u8], stride: usize, x: usize, y: usize) -> f32 {
    let g = |xx: i32, yy: i32| f32::from(px[yy as usize * stride + xx as usize]);
    let (mut sxx, mut syy, mut sxy) = (0.0f32, 0.0f32, 0.0f32);
    for dy in -3..=3 {
        for dx in -3..=3 {
            let (cx, cy) = (x as i32 + dx, y as i32 + dy);
            let ix = (g(cx + 1, cy - 1) + 2.0 * g(cx + 1, cy) + g(cx + 1, cy + 1))
                - (g(cx - 1, cy - 1) + 2.0 * g(cx - 1, cy) + g(cx - 1, cy + 1));
            let iy = (g(cx - 1, cy + 1) + 2.0 * g(cx, cy + 1) + g(cx + 1, cy + 1))
                - (g(cx - 1, cy - 1) + 2.0 * g(cx, cy - 1) + g(cx + 1, cy - 1));
            sxx += ix * ix;
            syy += iy * iy;
            sxy += ix * iy;
        }
    }
    let det = sxx * syy - sxy * sxy;
    let trace = sxx + syy;
    (det - 0.04 * trace * trace) / (255.0 * 255.0 * 16.0)
}

/// Detect FAST-9 corners, apply 3x3 NMS, rank by Harris and keep the top `max_kp`.
/// Returns `(x, y)` in level pixel coordinates.
#[cfg_attr(not(test), allow(dead_code))]
fn detect_fast_keypoints(gray: &GrayImage, threshold: u8, max_kp: usize) -> Vec<(usize, usize)> {
    detect_fast_keypoints_in_roi(gray, threshold, max_kp, None)
}

fn detect_fast_keypoints_in_roi(
    gray: &GrayImage,
    threshold: u8,
    max_kp: usize,
    level_roi: Option<(f32, f32, f32, f32)>,
) -> Vec<(usize, usize)> {
    let (w, h) = (gray.width() as usize, gray.height() as usize);
    let b = BORDER as usize;
    if w <= 2 * b || h <= 2 * b || max_kp == 0 {
        return Vec::new();
    }
    let px = gray.as_raw();
    let t = i32::from(threshold.max(1));
    let mut score_map = vec![0i32; w * h];
    let mut candidates = Vec::new();
    for y in b..h - b {
        for x in b..w - b {
            let s = fast9_score(px, w, x, y, t);
            if s > 0 {
                score_map[y * w + x] = s;
                candidates.push((x, y));
            }
        }
    }
    let mut ranked: Vec<(f32, usize, usize)> = Vec::new();
    for &(x, y) in &candidates {
        if let Some((rx0, ry0, rx1, ry1)) = level_roi {
            let (fx, fy) = (x as f32, y as f32);
            if fx < rx0 || fx >= rx1 || fy < ry0 || fy >= ry1 {
                continue;
            }
        }
        let idx = y * w + x;
        let s = score_map[idx];
        let mut suppressed = false;
        'nms: for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let nidx = ((y as i32 + dy) as usize) * w + (x as i32 + dx) as usize;
                let n = score_map[nidx];
                if n > s || (n == s && nidx < idx) {
                    suppressed = true;
                    break 'nms;
                }
            }
        }
        if !suppressed {
            ranked.push((harris_score(px, w, x, y), x, y));
        }
    }
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.2.cmp(&b.2))
            .then(a.1.cmp(&b.1))
    });
    ranked.truncate(max_kp);
    ranked.into_iter().map(|(_, x, y)| (x, y)).collect()
}

// ---------------------------------------------------------------------------
// Orientation + rotated BRIEF
// ---------------------------------------------------------------------------

/// Deterministic xorshift64* generator (stable across platforms and releases).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_f32(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// 256 fixed sampling pairs `(x1, y1, x2, y2)` inside a disc of radius [`PATTERN_RADIUS`].
fn brief_pattern() -> &'static [[f32; 4]; DESC_BITS] {
    static PATTERN: OnceLock<[[f32; 4]; DESC_BITS]> = OnceLock::new();
    PATTERN.get_or_init(|| {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let gauss = |rng: &mut Rng| -> (f32, f32) {
            loop {
                // Irwin-Hall approximation of an isotropic Gaussian (sigma ~ 5.3).
                let mut sx = 0.0;
                let mut sy = 0.0;
                for _ in 0..4 {
                    sx += rng.next_f32() - 0.5;
                    sy += rng.next_f32() - 0.5;
                }
                let (x, y) = (sx * 9.2, sy * 9.2);
                if x * x + y * y <= PATTERN_RADIUS * PATTERN_RADIUS {
                    return (x, y);
                }
            }
        };
        let mut out = [[0.0f32; 4]; DESC_BITS];
        for pair in &mut out {
            loop {
                let (x1, y1) = gauss(&mut rng);
                let (x2, y2) = gauss(&mut rng);
                if (x1 - x2).abs() + (y1 - y2).abs() >= 2.0 {
                    *pair = [x1, y1, x2, y2];
                    break;
                }
            }
        }
        out
    })
}

fn bilinear(img: &[f32], w: usize, h: usize, x: f32, y: f32) -> f32 {
    let x = x.clamp(0.0, (w - 1) as f32);
    let y = y.clamp(0.0, (h - 1) as f32);
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let top = img[y0 * w + x0] * (1.0 - fx) + img[y0 * w + x1] * fx;
    let bot = img[y1 * w + x0] * (1.0 - fx) + img[y1 * w + x1] * fx;
    top * (1.0 - fy) + bot * fy
}

/// Intensity-centroid orientation `atan2(m01, m10)` over a radius-15 disc.
fn patch_orientation(img: &[f32], w: usize, x: usize, y: usize) -> f32 {
    let (mut m01, mut m10) = (0.0f32, 0.0f32);
    for v in -PATCH_RADIUS..=PATCH_RADIUS {
        for u in -PATCH_RADIUS..=PATCH_RADIUS {
            if u * u + v * v > PATCH_RADIUS * PATCH_RADIUS {
                continue;
            }
            let i = img[(y as i32 + v) as usize * w + (x as i32 + u) as usize];
            m10 += u as f32 * i;
            m01 += v as f32 * i;
        }
    }
    m01.atan2(m10)
}

fn rbrief_descriptor(img: &[f32], w: usize, h: usize, x: f32, y: f32, angle: f32) -> [u64; 4] {
    let (s, c) = angle.sin_cos();
    let mut desc = [0u64; 4];
    for (i, p) in brief_pattern().iter().enumerate() {
        let (x1, y1) = (c * p[0] - s * p[1], s * p[0] + c * p[1]);
        let (x2, y2) = (c * p[2] - s * p[3], s * p[2] + c * p[3]);
        let a = bilinear(img, w, h, x + x1, y + y1);
        let b = bilinear(img, w, h, x + x2, y + y2);
        if a < b {
            desc[i >> 6] |= 1u64 << (i & 63);
        }
    }
    desc
}

/// Detect keypoints on every pyramid level and describe them. Coordinates are mapped back to
/// level-0 pixel-center coordinates. When `roi` is `Some((x0, y0, x1, y1))`, only keypoints whose
/// full-screen coordinates lie within `[x0, x1) x [y0, y1)` are kept.
fn detect_and_describe(
    gray: &GrayImage,
    levels: usize,
    scale_factor: f32,
    threshold: u8,
    max_kp: usize,
    roi: Option<(f32, f32, f32, f32)>,
) -> Vec<Keypoint> {
    let pyramid = build_pyramid(gray, levels, scale_factor);
    if pyramid.is_empty() {
        return Vec::new();
    }
    // Budget per level proportional to 1 / scale (linear falloff keeps coarse levels useful).
    let weights: Vec<f32> = pyramid.iter().map(|l| 1.0 / l.scale).collect();
    let total: f32 = weights.iter().sum();
    let mut out = Vec::new();
    for (level, weight) in pyramid.iter().zip(&weights) {
        let budget = ((max_kp as f32) * weight / total).ceil() as usize;
        let (w, h) = (level.gray.width() as usize, level.gray.height() as usize);
        let level_roi = roi.map(|(rx0, ry0, rx1, ry1)| {
            (
                (rx0 + 0.5) / level.scale_x - 0.5,
                (ry0 + 0.5) / level.scale_y - 0.5,
                (rx1 + 0.5) / level.scale_x - 0.5,
                (ry1 + 0.5) / level.scale_y - 0.5,
            )
        });
        for (x, y) in detect_fast_keypoints_in_roi(&level.gray, threshold, budget, level_roi) {
            let angle = patch_orientation(&level.blurred, w, x, y);
            let desc = rbrief_descriptor(&level.blurred, w, h, x as f32, y as f32, angle);
            out.push(Keypoint {
                x: (x as f32 + 0.5) * level.scale_x - 0.5,
                y: (y as f32 + 0.5) * level.scale_y - 0.5,
                desc,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

fn hamming(a: &[u64; 4], b: &[u64; 4]) -> u32 {
    (a[0] ^ b[0]).count_ones()
        + (a[1] ^ b[1]).count_ones()
        + (a[2] ^ b[2]).count_ones()
        + (a[3] ^ b[3]).count_ones()
}

/// Brute-force 2-NN matching from `query` into `train` with Lowe's ratio test.
/// Returns `(query_idx, train_idx)` pairs.
fn ratio_matches(
    query: &[Keypoint],
    train: &[Keypoint],
    ratio: f32,
    max_hamming: u32,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if train.len() < 2 {
        return out;
    }
    for (qi, q) in query.iter().enumerate() {
        let (mut d1, mut d2, mut best) = (u32::MAX, u32::MAX, 0usize);
        for (ti, t) in train.iter().enumerate() {
            let d = hamming(&q.desc, &t.desc);
            if d < d1 {
                d2 = d1;
                d1 = d;
                best = ti;
            } else if d < d2 {
                d2 = d;
            }
        }
        if d1 <= max_hamming && (d1 as f32) < ratio * d2 as f32 {
            out.push((qi, best));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Similarity RANSAC
// ---------------------------------------------------------------------------

/// `dst = z * src + t` with complex `z = a + ib` (scale `|z|`, rotation `arg z`).
#[derive(Debug, Clone, Copy)]
struct Similarity {
    a: f64,
    b: f64,
    tx: f64,
    ty: f64,
}

impl Similarity {
    fn apply(&self, p: (f64, f64)) -> (f64, f64) {
        (
            self.a * p.0 - self.b * p.1 + self.tx,
            self.b * p.0 + self.a * p.1 + self.ty,
        )
    }

    fn scale(&self) -> f64 {
        self.a.hypot(self.b)
    }

    fn from_two(s1: (f64, f64), s2: (f64, f64), d1: (f64, f64), d2: (f64, f64)) -> Option<Self> {
        let (sx, sy) = (s2.0 - s1.0, s2.1 - s1.1);
        let (dx, dy) = (d2.0 - d1.0, d2.1 - d1.1);
        let den = sx * sx + sy * sy;
        if den < 64.0 {
            return None;
        }
        let a = (sx * dx + sy * dy) / den;
        let b = (sx * dy - sy * dx) / den;
        let tx = d1.0 - (a * s1.0 - b * s1.1);
        let ty = d1.1 - (b * s1.0 + a * s1.1);
        Some(Self { a, b, tx, ty })
    }

    /// Least-squares similarity over all correspondences.
    fn least_squares(src: &[(f64, f64)], dst: &[(f64, f64)]) -> Option<Self> {
        let n = src.len();
        if n < 2 {
            return None;
        }
        let nf = n as f64;
        let sc = (
            src.iter().map(|p| p.0).sum::<f64>() / nf,
            src.iter().map(|p| p.1).sum::<f64>() / nf,
        );
        let dc = (
            dst.iter().map(|p| p.0).sum::<f64>() / nf,
            dst.iter().map(|p| p.1).sum::<f64>() / nf,
        );
        let (mut num_a, mut num_b, mut den) = (0.0, 0.0, 0.0);
        for (s, d) in src.iter().zip(dst) {
            let (sx, sy) = (s.0 - sc.0, s.1 - sc.1);
            let (dx, dy) = (d.0 - dc.0, d.1 - dc.1);
            num_a += sx * dx + sy * dy;
            num_b += sx * dy - sy * dx;
            den += sx * sx + sy * sy;
        }
        if den < 1e-9 {
            return None;
        }
        let (a, b) = (num_a / den, num_b / den);
        Some(Self {
            a,
            b,
            tx: dc.0 - (a * sc.0 - b * sc.1),
            ty: dc.1 - (b * sc.0 + a * sc.1),
        })
    }
}

fn inlier_indices(
    model: &Similarity,
    src: &[(f64, f64)],
    dst: &[(f64, f64)],
    thr: f64,
) -> Vec<usize> {
    let thr2 = thr * thr;
    src.iter()
        .zip(dst)
        .enumerate()
        .filter_map(|(i, (s, d))| {
            let p = model.apply(*s);
            let e = (p.0 - d.0).powi(2) + (p.1 - d.1).powi(2);
            (e <= thr2).then_some(i)
        })
        .collect()
}

fn ransac_similarity(
    src: &[(f64, f64)],
    dst: &[(f64, f64)],
    opts: &FeatureMatchOptions,
) -> Option<(Similarity, Vec<usize>)> {
    let n = src.len();
    if n < 2 {
        return None;
    }
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut best: Vec<usize> = Vec::new();
    let mut best_model: Option<Similarity> = None;
    for _ in 0..opts.ransac_iterations.max(1) {
        let i = rng.below(n);
        let mut j = rng.below(n);
        if i == j {
            j = (j + 1) % n;
        }
        let Some(model) = Similarity::from_two(src[i], src[j], dst[i], dst[j]) else {
            continue;
        };
        let sc = model.scale();
        if sc < opts.min_scale || sc > opts.max_scale {
            continue;
        }
        let inliers = inlier_indices(&model, src, dst, opts.inlier_threshold_px);
        if inliers.len() > best.len() {
            best = inliers;
            best_model = Some(model);
        }
    }
    let mut model = best_model?;
    let mut inliers = best;
    for _ in 0..4 {
        let s: Vec<_> = inliers.iter().map(|&i| src[i]).collect();
        let d: Vec<_> = inliers.iter().map(|&i| dst[i]).collect();
        let Some(refined) = Similarity::least_squares(&s, &d) else {
            break;
        };
        let sc = refined.scale();
        if sc < opts.min_scale || sc > opts.max_scale {
            break;
        }
        let refined_inliers = inlier_indices(&refined, src, dst, opts.inlier_threshold_px);
        if refined_inliers.len() < inliers.len() {
            break;
        }
        let converged = refined_inliers == inliers;
        model = refined;
        inliers = refined_inliers;
        if converged {
            break;
        }
    }
    Some((model, inliers))
}

// ---------------------------------------------------------------------------
// 8-DoF Normalized DLT Homography + RANSAC
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Homography {
    h: [f64; 9],
}

struct ProjectedQuad {
    corners: [(f64, f64); 4],
    scale: f64,
    angle_deg: f64,
}

struct NormalizedPoints {
    cx: f64,
    cy: f64,
    scale: f64,
    pts: Vec<(f64, f64)>,
}

impl Homography {
    fn apply_positive(&self, p: (f64, f64)) -> Option<(f64, f64)> {
        let w = self.h[6] * p.0 + self.h[7] * p.1 + self.h[8];
        if !w.is_finite() || w <= 1e-6 {
            return None;
        }
        let x = (self.h[0] * p.0 + self.h[1] * p.1 + self.h[2]) / w;
        let y = (self.h[3] * p.0 + self.h[4] * p.1 + self.h[5]) / w;
        (x.is_finite() && y.is_finite()).then_some((x, y))
    }

    /// Estimate an 8-DoF planar homography from `N >= 4` correspondences via Hartley-normalized
    /// Direct Linear Transform (DLT) + 9x9 symmetric Jacobi eigensolver on `A^T A`.
    fn from_dlt(src: &[(f64, f64)], dst: &[(f64, f64)]) -> Option<Self> {
        if src.len() != dst.len() || src.len() < 4 {
            return None;
        }
        let src_norm = normalize_points(src)?;
        let dst_norm = normalize_points(dst)?;

        let mut ata = [[0.0f64; 9]; 9];
        for (&(sx, sy), &(dx, dy)) in src_norm.pts.iter().zip(&dst_norm.pts) {
            let r1 = [-sx, -sy, -1.0, 0.0, 0.0, 0.0, dx * sx, dx * sy, dx];
            let r2 = [0.0, 0.0, 0.0, -sx, -sy, -1.0, dy * sx, dy * sy, dy];
            for i in 0..9 {
                for j in i..9 {
                    ata[i][j] += r1[i] * r1[j] + r2[i] * r2[j];
                }
            }
        }
        #[allow(clippy::needless_range_loop)]
        for i in 0..9 {
            for j in 0..i {
                ata[i][j] = ata[j][i];
            }
        }

        let h_norm = smallest_eigenvector_9x9(ata)?;
        // Denormalize: H = T_dst^-1 * H_norm * T_src
        let t_src = [
            src_norm.scale,
            0.0,
            -src_norm.scale * src_norm.cx,
            0.0,
            src_norm.scale,
            -src_norm.scale * src_norm.cy,
            0.0,
            0.0,
            1.0,
        ];
        let inv_ds = 1.0 / dst_norm.scale;
        let t_dst_inv = [
            inv_ds,
            0.0,
            dst_norm.cx,
            0.0,
            inv_ds,
            dst_norm.cy,
            0.0,
            0.0,
            1.0,
        ];
        let mut h = mat3_mul(&t_dst_inv, &mat3_mul(&h_norm, &t_src));
        let scale = h[8];
        if !scale.is_finite() || scale.abs() < 1e-12 {
            return None;
        }
        for v in &mut h {
            *v /= scale;
            if !v.is_finite() {
                return None;
            }
        }
        Some(Self { h })
    }

    /// Validate that the homography projects the template rectangle into a non-degenerate,
    /// positively-oriented convex quad within `[min_scale, max_scale]`.
    fn validate_quad(
        &self,
        tw: u32,
        th: u32,
        min_scale: f64,
        max_scale: f64,
    ) -> Option<ProjectedQuad> {
        let (twf, thf) = (f64::from(tw), f64::from(th));
        let proj = |p: (f64, f64)| {
            let q = self.apply_positive((p.0 - 0.5, p.1 - 0.5))?;
            Some((q.0 + 0.5, q.1 + 0.5))
        };
        let corners = [
            proj((0.0, 0.0))?,
            proj((twf, 0.0))?,
            proj((twf, thf))?,
            proj((0.0, thf))?,
        ];
        // In y-down image coords, clockwise corners have positive cross product at all 4 vertices.
        for k in 0..4 {
            let a = corners[k];
            let b = corners[(k + 1) % 4];
            let c = corners[(k + 2) % 4];
            let cross = (b.0 - a.0) * (c.1 - b.1) - (b.1 - a.1) * (c.0 - b.0);
            if !cross.is_finite() || cross <= 1.0 {
                return None;
            }
        }
        let area = 0.5
            * (0..4)
                .map(|k| {
                    let a = corners[k];
                    let b = corners[(k + 1) % 4];
                    a.0 * b.1 - b.0 * a.1
                })
                .sum::<f64>();
        if !area.is_finite() || area <= 0.0 {
            return None;
        }
        let eff_scale = (area / (twf * thf)).sqrt();
        if !eff_scale.is_finite() || eff_scale < min_scale || eff_scale > max_scale {
            return None;
        }
        let angle_deg = (corners[1].1 - corners[0].1)
            .atan2(corners[1].0 - corners[0].0)
            .to_degrees();
        Some(ProjectedQuad {
            corners,
            scale: eff_scale,
            angle_deg,
        })
    }
}

fn mat3_mul(a: &[f64; 9], b: &[f64; 9]) -> [f64; 9] {
    let mut out = [0.0f64; 9];
    for r in 0..3 {
        for c in 0..3 {
            out[r * 3 + c] = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c];
        }
    }
    out
}

fn normalize_points(pts: &[(f64, f64)]) -> Option<NormalizedPoints> {
    let n = pts.len() as f64;
    let cx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let cy = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let mean_dist = pts.iter().map(|p| (p.0 - cx).hypot(p.1 - cy)).sum::<f64>() / n;
    if !mean_dist.is_finite() || mean_dist < 1e-9 {
        return None;
    }
    let scale = std::f64::consts::SQRT_2 / mean_dist;
    let pts = pts
        .iter()
        .map(|p| (scale * (p.0 - cx), scale * (p.1 - cy)))
        .collect();
    Some(NormalizedPoints { cx, cy, scale, pts })
}

/// Symmetric 9x9 Jacobi eigensolver returning the eigenvector of the smallest eigenvalue.
fn smallest_eigenvector_9x9(mut a: [[f64; 9]; 9]) -> Option<[f64; 9]> {
    let mut v = [[0.0f64; 9]; 9];
    for (i, row) in v.iter_mut().enumerate() {
        row[i] = 1.0;
    }
    for _ in 0..256 {
        let (mut p, mut q, mut max_off) = (0usize, 1usize, 0.0f64);
        for (i, row) in a.iter().enumerate() {
            for (j, &val) in row.iter().enumerate().skip(i + 1) {
                let av = val.abs();
                if av > max_off {
                    max_off = av;
                    p = i;
                    q = j;
                }
            }
        }
        if max_off < 1e-15 {
            break;
        }
        let apq = a[p][q];
        let tau = (a[q][q] - a[p][p]) / (2.0 * apq);
        let t = if tau >= 0.0 {
            1.0 / (tau + (1.0 + tau * tau).sqrt())
        } else {
            -1.0 / (-tau + (1.0 + tau * tau).sqrt())
        };
        let c = 1.0 / (1.0 + t * t).sqrt();
        let s = t * c;
        a[p][p] -= t * apq;
        a[q][q] += t * apq;
        a[p][q] = 0.0;
        a[q][p] = 0.0;
        #[allow(clippy::needless_range_loop)]
        for k in 0..9 {
            if k == p || k == q {
                continue;
            }
            let akp = a[k][p];
            let akq = a[k][q];
            a[k][p] = c * akp - s * akq;
            a[p][k] = a[k][p];
            a[k][q] = s * akp + c * akq;
            a[q][k] = a[k][q];
        }
        for row in &mut v {
            let vkp = row[p];
            let vkq = row[q];
            row[p] = c * vkp - s * vkq;
            row[q] = s * vkp + c * vkq;
        }
    }
    let mut min_idx = 0usize;
    let mut min_val = a[0][0];
    for (i, row) in a.iter().enumerate().skip(1) {
        if row[i] < min_val {
            min_val = row[i];
            min_idx = i;
        }
    }
    let mut out = [0.0f64; 9];
    for i in 0..9 {
        let val = v[i][min_idx];
        if !val.is_finite() {
            return None;
        }
        out[i] = val;
    }
    Some(out)
}

fn has_collinear_triple(pts: [(f64, f64); 4]) -> bool {
    const TRIPLES: [(usize, usize, usize); 4] = [(0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3)];
    for (i, j, k) in TRIPLES {
        let area2 = ((pts[j].0 - pts[i].0) * (pts[k].1 - pts[i].1)
            - (pts[j].1 - pts[i].1) * (pts[k].0 - pts[i].0))
            .abs();
        if area2 < 1.0 {
            return true;
        }
    }
    false
}

fn homography_inliers(
    model: &Homography,
    src: &[(f64, f64)],
    dst: &[(f64, f64)],
    thr: f64,
) -> (Vec<usize>, f64) {
    let thr2 = thr * thr;
    let mut indices = Vec::new();
    let mut err_sum = 0.0f64;
    for (i, (s, d)) in src.iter().zip(dst).enumerate() {
        if let Some(p) = model.apply_positive(*s) {
            let e = (p.0 - d.0).powi(2) + (p.1 - d.1).powi(2);
            if e <= thr2 {
                indices.push(i);
                err_sum += e;
            }
        }
    }
    (indices, err_sum)
}

fn ransac_homography(
    src: &[(f64, f64)],
    dst: &[(f64, f64)],
    tw: u32,
    th: u32,
    opts: &FeatureMatchOptions,
) -> Option<(Homography, Vec<usize>)> {
    let n = src.len();
    if n < 4 {
        return None;
    }
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut best_inliers: Vec<usize> = Vec::new();
    let mut best_err = f64::INFINITY;
    let mut best_model: Option<Homography> = None;

    for _ in 0..opts.ransac_iterations.max(1) {
        let mut idx = [0usize; 4];
        for k in 0..4 {
            loop {
                let c = rng.below(n);
                if !idx[..k].contains(&c) {
                    idx[k] = c;
                    break;
                }
            }
        }
        let s4 = [src[idx[0]], src[idx[1]], src[idx[2]], src[idx[3]]];
        let d4 = [dst[idx[0]], dst[idx[1]], dst[idx[2]], dst[idx[3]]];
        if has_collinear_triple(s4) || has_collinear_triple(d4) {
            continue;
        }
        let Some(model) = Homography::from_dlt(&s4, &d4) else {
            continue;
        };
        if model
            .validate_quad(tw, th, opts.min_scale, opts.max_scale)
            .is_none()
        {
            continue;
        }
        let (inliers, err_sum) = homography_inliers(&model, src, dst, opts.inlier_threshold_px);
        if inliers.len() > best_inliers.len()
            || (inliers.len() == best_inliers.len() && err_sum < best_err)
        {
            best_inliers = inliers;
            best_err = err_sum;
            best_model = Some(model);
        }
    }

    let mut model = best_model?;
    let mut inliers = best_inliers;
    for _ in 0..4 {
        if inliers.len() < 4 {
            break;
        }
        let s: Vec<_> = inliers.iter().map(|&i| src[i]).collect();
        let d: Vec<_> = inliers.iter().map(|&i| dst[i]).collect();
        let Some(refined) = Homography::from_dlt(&s, &d) else {
            break;
        };
        if refined
            .validate_quad(tw, th, opts.min_scale, opts.max_scale)
            .is_none()
        {
            break;
        }
        let (refined_inliers, _) = homography_inliers(&refined, src, dst, opts.inlier_threshold_px);
        if refined_inliers.len() < inliers.len() {
            break;
        }
        let converged = refined_inliers == inliers;
        model = refined;
        inliers = refined_inliers;
        if converged {
            break;
        }
    }
    Some((model, inliers))
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

enum EstimatedModel {
    Similarity(Similarity),
    Homography(Homography),
}

fn validate_options_and_roi(
    opts: &FeatureMatchOptions,
    sw: u32,
    sh: u32,
) -> VisionResult<Option<(f32, f32, f32, f32)>> {
    if opts.scale_factor <= 1.0 || !opts.scale_factor.is_finite() {
        return Err(VisionError::InvalidArgs(
            "feature match scale_factor must be > 1.0".into(),
        ));
    }
    if !(0.0..=1.0).contains(&opts.ratio) {
        return Err(VisionError::InvalidArgs(
            "feature match ratio must be within 0.0..=1.0".into(),
        ));
    }
    match opts.roi {
        None => Ok(None),
        Some(r) => {
            if r.x >= sw || r.y >= sh || r.width == 0 || r.height == 0 {
                return Err(VisionError::InvalidArgs(format!(
                    "Feature match ROI {r:?} out of screen bounds {sw}x{sh}."
                )));
            }
            let rx1 = r.x.saturating_add(r.width).min(sw);
            let ry1 = r.y.saturating_add(r.height).min(sh);
            Ok(Some((r.x as f32, r.y as f32, rx1 as f32, ry1 as f32)))
        }
    }
}

fn estimate_model(
    src: &[(f64, f64)],
    dst: &[(f64, f64)],
    tw: u32,
    th: u32,
    opts: &FeatureMatchOptions,
) -> Option<(EstimatedModel, Vec<usize>)> {
    if opts.homography {
        ransac_homography(src, dst, tw, th, opts).map(|(m, i)| (EstimatedModel::Homography(m), i))
    } else {
        ransac_similarity(src, dst, opts).map(|(m, i)| (EstimatedModel::Similarity(m), i))
    }
}

fn build_feature_match(
    model: &EstimatedModel,
    tmpl_dims: (u32, u32),
    screen_dims: (u32, u32),
    inlier_count: usize,
    total_matches: usize,
    opts: &FeatureMatchOptions,
) -> Option<FeatureMatch> {
    let (tw, th) = tmpl_dims;
    let (sw, sh) = screen_dims;
    let (twf, thf) = (f64::from(tw), f64::from(th));
    let (corners, center, scale, angle_deg, quad) = match model {
        EstimatedModel::Similarity(sim) => {
            let project = |p: (f64, f64)| {
                let q = sim.apply((p.0 - 0.5, p.1 - 0.5));
                (q.0 + 0.5, q.1 + 0.5)
            };
            let corners = [
                project((0.0, 0.0)),
                project((twf, 0.0)),
                project((twf, thf)),
                project((0.0, thf)),
            ];
            let center = project((twf / 2.0, thf / 2.0));
            (
                corners,
                center,
                sim.scale(),
                sim.b.atan2(sim.a).to_degrees(),
                None,
            )
        }
        EstimatedModel::Homography(hom) => {
            let pq = hom.validate_quad(tw, th, opts.min_scale, opts.max_scale)?;
            let c_raw = hom.apply_positive((twf / 2.0 - 0.5, thf / 2.0 - 0.5))?;
            let center = (c_raw.0 + 0.5, c_raw.1 + 0.5);
            (pq.corners, center, pq.scale, pq.angle_deg, Some(pq.corners))
        }
    };
    let min_x = corners.iter().map(|c| c.0).fold(f64::INFINITY, f64::min);
    let max_x = corners
        .iter()
        .map(|c| c.0)
        .fold(f64::NEG_INFINITY, f64::max);
    let min_y = corners.iter().map(|c| c.1).fold(f64::INFINITY, f64::min);
    let max_y = corners
        .iter()
        .map(|c| c.1)
        .fold(f64::NEG_INFINITY, f64::max);
    let x1 = (min_x.round() as i64).clamp(0, i64::from(sw));
    let y1 = (min_y.round() as i64).clamp(0, i64::from(sh));
    let x2 = (max_x.round() as i64).clamp(0, i64::from(sw));
    let y2 = (max_y.round() as i64).clamp(0, i64::from(sh));
    if x2 <= x1 || y2 <= y1 {
        return None;
    }
    Some(FeatureMatch {
        bounds: BBox::new(x1 as i32, y1 as i32, (x2 - x1) as i32, (y2 - y1) as i32),
        center: (center.0.round() as i32, center.1.round() as i32),
        score: inlier_count as f64 / total_matches as f64,
        inliers: inlier_count,
        total_matches,
        scale,
        angle_deg,
        quad,
    })
}

/// Locate `template_png` inside `screen_png` using FAST-9 + rotated BRIEF features and
/// RANSAC (4-DoF similarity by default, or 8-DoF DLT homography when `opts.homography` is set).
/// Returns `Ok(None)` when no geometrically consistent match is found.
pub fn match_feature_png(
    screen_png: &[u8],
    template_png: &[u8],
    opts: &FeatureMatchOptions,
) -> VisionResult<Option<FeatureMatch>> {
    let screen = image::load_from_memory(screen_png)?.to_luma8();
    let template = image::load_from_memory(template_png)?.to_luma8();
    let (tw, th) = (template.width(), template.height());
    let (sw, sh) = (screen.width(), screen.height());
    let roi = validate_options_and_roi(opts, sw, sh)?;
    let min_req = opts.min_inliers.max(if opts.homography { 4 } else { 2 });

    let t_kp = detect_and_describe(
        &template,
        opts.pyramid_levels,
        opts.scale_factor,
        opts.fast_threshold,
        opts.max_template_keypoints,
        None,
    );
    if t_kp.len() < min_req {
        return Ok(None);
    }
    let s_kp = detect_and_describe(
        &screen,
        opts.pyramid_levels,
        opts.scale_factor,
        opts.fast_threshold,
        opts.max_screen_keypoints,
        roi,
    );
    let matches = ratio_matches(&t_kp, &s_kp, opts.ratio, opts.max_hamming);
    let total_matches = matches.len();
    if total_matches < min_req {
        return Ok(None);
    }
    let src: Vec<(f64, f64)> = matches
        .iter()
        .map(|&(q, _)| (f64::from(t_kp[q].x), f64::from(t_kp[q].y)))
        .collect();
    let dst: Vec<(f64, f64)> = matches
        .iter()
        .map(|&(_, t)| (f64::from(s_kp[t].x), f64::from(s_kp[t].y)))
        .collect();
    let Some((model, inliers)) = estimate_model(&src, &dst, tw, th, opts) else {
        return Ok(None);
    };
    let ratio = inliers.len() as f64 / total_matches as f64;
    if inliers.len() < min_req || ratio < opts.min_inlier_ratio {
        return Ok(None);
    }
    Ok(build_feature_match(
        &model,
        (tw, th),
        (sw, sh),
        inliers.len(),
        total_matches,
        opts,
    ))
}

/// Locate multiple instances of `template_png` inside `screen_png` via Maa-style iterative RANSAC
/// with inlier keypoint removal.
///
/// Matches screen keypoints against template keypoints so identical repeated instances are not
/// suppressed by Lowe's 2-NN ratio test, runs RANSAC (`Similarity` or `Homography`), removes the
/// detected instance's inlier screen keypoints, and repeats until fewer than `min_inliers`
/// remain or `max_matches` instances have been collected.
pub fn match_features_multi_png(
    screen_png: &[u8],
    template_png: &[u8],
    opts: &FeatureMatchOptions,
    max_matches: usize,
) -> VisionResult<Vec<FeatureMatch>> {
    let screen = image::load_from_memory(screen_png)?.to_luma8();
    let template = image::load_from_memory(template_png)?.to_luma8();
    let (tw, th) = (template.width(), template.height());
    let (sw, sh) = (screen.width(), screen.height());
    let roi = validate_options_and_roi(opts, sw, sh)?;
    if max_matches == 0 {
        return Ok(Vec::new());
    }
    let min_req = opts.min_inliers.max(if opts.homography { 4 } else { 2 });

    let t_kp = detect_and_describe(
        &template,
        opts.pyramid_levels,
        opts.scale_factor,
        opts.fast_threshold,
        opts.max_template_keypoints,
        None,
    );
    if t_kp.len() < min_req {
        return Ok(Vec::new());
    }
    let s_kp = detect_and_describe(
        &screen,
        opts.pyramid_levels,
        opts.scale_factor,
        opts.fast_threshold,
        opts.max_screen_keypoints,
        roi,
    );
    if s_kp.len() < min_req {
        return Ok(Vec::new());
    }

    // Query screen -> template so multiple identical instances on screen pass the 2-NN ratio test.
    let mut remaining = ratio_matches(&s_kp, &t_kp, opts.ratio, opts.max_hamming);
    let mut results = Vec::new();
    while results.len() < max_matches && remaining.len() >= min_req {
        let src: Vec<(f64, f64)> = remaining
            .iter()
            .map(|&(_, ti)| (f64::from(t_kp[ti].x), f64::from(t_kp[ti].y)))
            .collect();
        let dst: Vec<(f64, f64)> = remaining
            .iter()
            .map(|&(si, _)| (f64::from(s_kp[si].x), f64::from(s_kp[si].y)))
            .collect();
        let Some((model, inliers)) = estimate_model(&src, &dst, tw, th, opts) else {
            break;
        };
        if inliers.len() < min_req {
            break;
        }
        let total_matches = remaining.len();
        let ratio = inliers.len() as f64 / total_matches as f64;
        if ratio < opts.min_inlier_ratio {
            break;
        }
        let mut inside_bounds: Option<BBox> = None;
        if let Some(m) = build_feature_match(
            &model,
            (tw, th),
            (sw, sh),
            inliers.len(),
            total_matches,
            opts,
        ) {
            inside_bounds = Some(m.bounds);
            results.push(m);
        }
        let removed_s: HashSet<usize> = inliers.iter().map(|&i| remaining[i].0).collect();
        remaining.retain(|&(si, _)| {
            if removed_s.contains(&si) {
                return false;
            }
            if let Some(b) = inside_bounds {
                let x = s_kp[si].x.round() as i32;
                let y = s_kp[si].y.round() as i32;
                if x >= b.x && x < b.x2() && y >= b.y && y < b.y2() {
                    return false;
                }
            }
            true
        });
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Rgb, RgbImage};
    use std::io::Cursor;

    const BG: u8 = 242;

    fn png(img: &RgbImage) -> Vec<u8> {
        let mut buf = Vec::new();
        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .unwrap();
        buf
    }

    fn fill_rect(img: &mut RgbImage, x: i32, y: i32, w: i32, h: i32, c: [u8; 3]) {
        for yy in y.max(0)..(y + h).min(img.height() as i32) {
            for xx in x.max(0)..(x + w).min(img.width() as i32) {
                img.put_pixel(xx as u32, yy as u32, Rgb(c));
            }
        }
    }

    fn fill_circle(img: &mut RgbImage, cx: i32, cy: i32, r: i32, c: [u8; 3]) {
        for yy in (cy - r).max(0)..=(cy + r).min(img.height() as i32 - 1) {
            for xx in (cx - r).max(0)..=(cx + r).min(img.width() as i32 - 1) {
                if (xx - cx).pow(2) + (yy - cy).pow(2) <= r * r {
                    img.put_pixel(xx as u32, yy as u32, Rgb(c));
                }
            }
        }
    }

    /// Deterministic asymmetric "UI icon": random colored blocks, a disc and an L-shaped stroke.
    fn make_icon(seed: u64, size: u32) -> RgbImage {
        let mut rng = Rng(seed);
        let mut img = RgbImage::from_pixel(size, size, Rgb([BG, BG, BG]));
        let s = size as i32;
        for _ in 0..9 {
            let w = 8 + rng.below((s / 3) as usize) as i32;
            let h = 8 + rng.below((s / 3) as usize) as i32;
            let x = rng.below((s - w) as usize) as i32;
            let y = rng.below((s - h) as usize) as i32;
            let c = [
                rng.below(200) as u8,
                rng.below(200) as u8,
                rng.below(200) as u8,
            ];
            fill_rect(&mut img, x, y, w, h, c);
        }
        fill_circle(&mut img, s / 3, 2 * s / 3, s / 6, [20, 30, 160]);
        fill_rect(&mut img, s / 2, s / 8, 5, s / 2, [200, 40, 40]);
        fill_rect(&mut img, s / 2, s / 8, s / 3, 5, [200, 40, 40]);
        img
    }

    /// Scale by `scale`, rotate by `angle_deg` (clockwise on screen) about the center, keeping the
    /// border colour so the result blends with the background. Returns the transformed image.
    fn transform_icon(src: &RgbImage, scale: f64, angle_deg: f64) -> RgbImage {
        let (w, h) = (f64::from(src.width()), f64::from(src.height()));
        let (a, b) = (
            scale * angle_deg.to_radians().cos(),
            scale * angle_deg.to_radians().sin(),
        );
        // Forward map about the center: d = [a -b; b a] * (p - c) + c'
        let corners = [
            (-w / 2.0, -h / 2.0),
            (w / 2.0, -h / 2.0),
            (w / 2.0, h / 2.0),
            (-w / 2.0, h / 2.0),
        ];
        let xs: Vec<f64> = corners.iter().map(|c| a * c.0 - b * c.1).collect();
        let ys: Vec<f64> = corners.iter().map(|c| b * c.0 + a * c.1).collect();
        let ow = (xs.iter().cloned().fold(f64::MIN, f64::max)
            - xs.iter().cloned().fold(f64::MAX, f64::min))
        .ceil() as u32;
        let oh = (ys.iter().cloned().fold(f64::MIN, f64::max)
            - ys.iter().cloned().fold(f64::MAX, f64::min))
        .ceil() as u32;
        let mut out = RgbImage::from_pixel(ow, oh, Rgb([BG, BG, BG]));
        let det = a * a + b * b;
        for oy in 0..oh {
            for ox in 0..ow {
                let (dx, dy) = (
                    f64::from(ox) + 0.5 - f64::from(ow) / 2.0,
                    f64::from(oy) + 0.5 - f64::from(oh) / 2.0,
                );
                // inverse
                let sx = (a * dx + b * dy) / det + w / 2.0 - 0.5;
                let sy = (-b * dx + a * dy) / det + h / 2.0 - 0.5;
                if sx < 0.0 || sy < 0.0 || sx > w - 1.0 || sy > h - 1.0 {
                    continue;
                }
                let (x0, y0) = (sx.floor() as u32, sy.floor() as u32);
                let (x1, y1) = (
                    (x0 + 1).min(src.width() - 1),
                    (y0 + 1).min(src.height() - 1),
                );
                let (fx, fy) = (sx - f64::from(x0), sy - f64::from(y0));
                let mut px = [0u8; 3];
                for (ch, slot) in px.iter_mut().enumerate() {
                    let g = |x: u32, y: u32| f64::from(src.get_pixel(x, y).0[ch]);
                    let v = g(x0, y0) * (1.0 - fx) * (1.0 - fy)
                        + g(x1, y0) * fx * (1.0 - fy)
                        + g(x0, y1) * (1.0 - fx) * fy
                        + g(x1, y1) * fx * fy;
                    *slot = v.round() as u8;
                }
                out.put_pixel(ox, oy, Rgb(px));
            }
        }
        out
    }

    /// Synthetic 480x360 "screen" with distractor widgets and a text-like bar pattern.
    fn make_screen() -> RgbImage {
        let mut img = RgbImage::from_pixel(480, 360, Rgb([BG, BG, BG]));
        fill_rect(&mut img, 0, 0, 480, 30, [60, 90, 200]);
        for i in 0..6 {
            fill_rect(
                &mut img,
                12,
                40 + i * 14,
                70 + (i * 37) % 60,
                6,
                [90, 90, 90],
            );
        }
        fill_rect(&mut img, 330, 280, 120, 40, [30, 150, 90]);
        fill_circle(&mut img, 400, 120, 22, [220, 120, 20]);
        fill_rect(&mut img, 20, 300, 60, 40, [150, 40, 150]);
        img
    }

    fn paste(screen: &mut RgbImage, icon: &RgbImage, x: i32, y: i32) {
        for (ix, iy, p) in icon.enumerate_pixels() {
            let (sx, sy) = (x + ix as i32, y + iy as i32);
            if sx >= 0 && sy >= 0 && (sx as u32) < screen.width() && (sy as u32) < screen.height() {
                screen.put_pixel(sx as u32, sy as u32, *p);
            }
        }
    }

    fn center_error(m: &FeatureMatch, cx: f64, cy: f64) -> f64 {
        (f64::from(m.center.0) - cx).hypot(f64::from(m.center.1) - cy)
    }

    #[test]
    fn hamming_and_pattern_are_deterministic() {
        let p1 = brief_pattern();
        let p2 = brief_pattern();
        assert_eq!(p1, p2);
        assert!(p1.iter().all(|q| q[0] * q[0] + q[1] * q[1] <= 170.0));
        assert_eq!(hamming(&[u64::MAX, 0, 0, 0], &[0, 0, 0, 0]), 64);
        assert_eq!(hamming(&[1, 2, 3, 4], &[1, 2, 3, 4]), 0);
    }

    #[test]
    fn fast9_detects_square_corners_and_rejects_flat() {
        let mut img = GrayImage::from_pixel(64, 64, image::Luma([20]));
        for y in 24..48 {
            for x in 24..48 {
                img.put_pixel(x, y, image::Luma([220]));
            }
        }
        let kps = detect_fast_keypoints(&img, 20, 50);
        assert!(!kps.is_empty());
        for (x, y) in &kps {
            assert!((22..=49).contains(x) && (22..=49).contains(y));
        }
        let flat = GrayImage::from_pixel(64, 64, image::Luma([128]));
        assert!(detect_fast_keypoints(&flat, 20, 50).is_empty());
    }

    #[test]
    fn orientation_follows_intensity_gradient() {
        let (w, h) = (64usize, 64usize);
        let right: Vec<f32> = (0..w * h).map(|i| (i % w) as f32).collect();
        let down: Vec<f32> = (0..w * h).map(|i| (i / w) as f32).collect();
        assert!(patch_orientation(&right, w, 32, 32).abs() < 1e-3);
        assert!((patch_orientation(&down, w, 32, 32) - std::f32::consts::FRAC_PI_2).abs() < 1e-3);
    }

    #[test]
    fn similarity_least_squares_recovers_transform() {
        let (a, b) = (1.5 * 0.4f64.cos(), 1.5 * 0.4f64.sin());
        let truth = Similarity {
            a,
            b,
            tx: 30.0,
            ty: -12.0,
        };
        let src = [(0.0, 0.0), (10.0, 0.0), (0.0, 20.0), (15.0, 15.0)];
        let dst: Vec<_> = src.iter().map(|p| truth.apply(*p)).collect();
        let est = Similarity::least_squares(&src, &dst).unwrap();
        assert!((est.a - a).abs() < 1e-9 && (est.b - b).abs() < 1e-9);
        assert!((est.tx - 30.0).abs() < 1e-9 && (est.ty + 12.0).abs() < 1e-9);
    }

    #[test]
    fn matches_translated_icon_exactly() {
        let icon = make_icon(7, 96);
        let mut screen = make_screen();
        paste(&mut screen, &icon, 190, 150);
        let m = match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default())
            .unwrap()
            .expect("translated icon should match");
        assert!(m.inliers >= 20, "inliers {}", m.inliers);
        assert!((m.scale - 1.0).abs() < 0.03, "scale {}", m.scale);
        assert!(m.angle_deg.abs() < 1.5, "angle {}", m.angle_deg);
        assert!(center_error(&m, 190.0 + 48.0, 150.0 + 48.0) <= 1.5);
        assert!((m.bounds.x - 190).abs() <= 2 && (m.bounds.y - 150).abs() <= 2);
        assert!(
            (m.bounds.width - 96).abs() <= 3 && (m.bounds.height - 96).abs() <= 3,
            "{m:?}"
        );
        assert!(m.score > 0.5 && m.score <= 1.0);
        assert!(m.total_matches >= m.inliers);
    }

    #[test]
    fn matches_upscaled_icon() {
        let icon = make_icon(11, 80);
        let big = transform_icon(&icon, 1.5, 0.0);
        let mut screen = make_screen();
        paste(&mut screen, &big, 150, 120);
        let m = match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default())
            .unwrap()
            .expect("scaled icon should match");
        let (bw, bh) = (f64::from(big.width()), f64::from(big.height()));
        assert!((m.scale - 1.5).abs() < 0.08, "scale {}", m.scale);
        assert!(m.angle_deg.abs() < 3.0, "angle {}", m.angle_deg);
        assert!(center_error(&m, 150.0 + bw / 2.0, 120.0 + bh / 2.0) <= 3.0);
        assert!((f64::from(m.bounds.width) - bw).abs() <= 6.0);
        assert!((f64::from(m.bounds.height) - bh).abs() <= 6.0);
    }

    #[test]
    fn matches_downscaled_icon() {
        let icon = make_icon(13, 120);
        let small = transform_icon(&icon, 0.7, 0.0);
        let mut screen = make_screen();
        paste(&mut screen, &small, 220, 170);
        let m = match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default())
            .unwrap()
            .expect("downscaled icon should match");
        let (bw, bh) = (f64::from(small.width()), f64::from(small.height()));
        assert!((m.scale - 0.7).abs() < 0.06, "scale {}", m.scale);
        assert!(center_error(&m, 220.0 + bw / 2.0, 170.0 + bh / 2.0) <= 3.0);
    }

    #[test]
    fn matches_rotated_icon() {
        for angle in [30.0f64, -45.0, 90.0, 170.0] {
            let icon = make_icon(7, 96);
            let rotated = transform_icon(&icon, 1.0, angle);
            let mut screen = make_screen();
            paste(&mut screen, &rotated, 170, 130);
            let m = match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default())
                .unwrap()
                .unwrap_or_else(|| panic!("rotated icon ({angle} deg) should match"));
            let (bw, bh) = (f64::from(rotated.width()), f64::from(rotated.height()));
            let mut diff = (m.angle_deg - angle).rem_euclid(360.0);
            if diff > 180.0 {
                diff -= 360.0;
            }
            assert!(diff.abs() < 4.0, "angle {} vs {angle}", m.angle_deg);
            assert!((m.scale - 1.0).abs() < 0.06, "scale {}", m.scale);
            assert!(
                center_error(&m, 170.0 + bw / 2.0, 130.0 + bh / 2.0) <= 3.0,
                "center {:?}",
                m.center
            );
            assert!((f64::from(m.bounds.width) - bw).abs() <= 8.0);
            assert!((f64::from(m.bounds.height) - bh).abs() <= 8.0);
        }
    }

    #[test]
    fn matches_rotated_and_scaled_icon() {
        let icon = make_icon(21, 90);
        let tf = transform_icon(&icon, 1.3, 25.0);
        let mut screen = make_screen();
        paste(&mut screen, &tf, 200, 140);
        let m = match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default())
            .unwrap()
            .expect("rotated+scaled icon should match");
        let (bw, bh) = (f64::from(tf.width()), f64::from(tf.height()));
        assert!((m.angle_deg - 25.0).abs() < 4.0, "angle {}", m.angle_deg);
        assert!((m.scale - 1.3).abs() < 0.08, "scale {}", m.scale);
        assert!(center_error(&m, 200.0 + bw / 2.0, 140.0 + bh / 2.0) <= 3.5);
    }

    #[test]
    fn returns_none_for_non_matching_images() {
        let icon = make_icon(7, 96);
        let other = make_icon(99, 96);
        let mut screen = make_screen();
        paste(&mut screen, &other, 190, 150);
        let m =
            match_feature_png(&png(&screen), &png(&icon), &FeatureMatchOptions::default()).unwrap();
        assert!(m.is_none(), "unexpected match: {m:?}");

        // Featureless template and featureless screen.
        let flat = RgbImage::from_pixel(64, 64, Rgb([100, 100, 100]));
        assert!(
            match_feature_png(&png(&screen), &png(&flat), &FeatureMatchOptions::default())
                .unwrap()
                .is_none()
        );
        let blank = RgbImage::from_pixel(300, 300, Rgb([BG, BG, BG]));
        assert!(
            match_feature_png(&png(&blank), &png(&icon), &FeatureMatchOptions::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn is_deterministic_across_runs() {
        let icon = make_icon(7, 96);
        let mut screen = make_screen();
        paste(&mut screen, &icon, 100, 200);
        let (s, t) = (png(&screen), png(&icon));
        let a = match_feature_png(&s, &t, &FeatureMatchOptions::default()).unwrap();
        let b = match_feature_png(&s, &t, &FeatureMatchOptions::default()).unwrap();
        assert_eq!(a, b);
        assert!(a.is_some());
    }

    #[test]
    fn rejects_invalid_options_and_bad_png() {
        let icon = png(&make_icon(7, 64));
        let bad = FeatureMatchOptions {
            scale_factor: 1.0,
            ..Default::default()
        };
        assert!(matches!(
            match_feature_png(&icon, &icon, &bad),
            Err(VisionError::InvalidArgs(_))
        ));
        assert!(match_feature_png(b"not a png", &icon, &FeatureMatchOptions::default()).is_err());
    }

    /// Warp `src` by forward homography `h` onto an `(ow x oh)` canvas using inverse mapping.
    fn warp_homography_onto(
        screen: &mut RgbImage,
        src: &RgbImage,
        h: &[f64; 9],
    ) -> [(f64, f64); 4] {
        // Compute inverse of 3x3 matrix h via adjugate / determinant.
        let det = h[0] * (h[4] * h[8] - h[5] * h[7]) - h[1] * (h[3] * h[8] - h[5] * h[6])
            + h[2] * (h[3] * h[7] - h[4] * h[6]);
        let inv = [
            (h[4] * h[8] - h[5] * h[7]) / det,
            (h[2] * h[7] - h[1] * h[8]) / det,
            (h[1] * h[5] - h[2] * h[4]) / det,
            (h[5] * h[6] - h[3] * h[8]) / det,
            (h[0] * h[8] - h[2] * h[6]) / det,
            (h[2] * h[3] - h[0] * h[5]) / det,
            (h[3] * h[7] - h[4] * h[6]) / det,
            (h[1] * h[6] - h[0] * h[7]) / det,
            (h[0] * h[4] - h[1] * h[3]) / det,
        ];
        let hom = Homography { h: *h };
        let (tw, th) = (f64::from(src.width()), f64::from(src.height()));
        let proj = |p: (f64, f64)| {
            let q = hom.apply_positive((p.0 - 0.5, p.1 - 0.5)).unwrap();
            (q.0 + 0.5, q.1 + 0.5)
        };
        let corners = [
            proj((0.0, 0.0)),
            proj((tw, 0.0)),
            proj((tw, th)),
            proj((0.0, th)),
        ];
        let min_x = (corners
            .iter()
            .map(|c| c.0)
            .fold(f64::INFINITY, f64::min)
            .floor() as i32)
            .max(0);
        let max_x = (corners
            .iter()
            .map(|c| c.0)
            .fold(f64::NEG_INFINITY, f64::max)
            .ceil() as i32)
            .min(screen.width() as i32 - 1);
        let min_y = (corners
            .iter()
            .map(|c| c.1)
            .fold(f64::INFINITY, f64::min)
            .floor() as i32)
            .max(0);
        let max_y = (corners
            .iter()
            .map(|c| c.1)
            .fold(f64::NEG_INFINITY, f64::max)
            .ceil() as i32)
            .min(screen.height() as i32 - 1);

        let inv_h = Homography { h: inv };
        for sy in min_y..=max_y {
            for sx in min_x..=max_x {
                let Some((tx, ty)) = inv_h.apply_positive((f64::from(sx), f64::from(sy))) else {
                    continue;
                };
                if tx < 0.0 || ty < 0.0 || tx > tw - 1.0 || ty > th - 1.0 {
                    continue;
                }
                let (x0, y0) = (tx.floor() as u32, ty.floor() as u32);
                let (x1, y1) = (
                    (x0 + 1).min(src.width() - 1),
                    (y0 + 1).min(src.height() - 1),
                );
                let (fx, fy) = (tx - f64::from(x0), ty - f64::from(y0));
                let mut px = [0u8; 3];
                for (ch, slot) in px.iter_mut().enumerate() {
                    let g = |x: u32, y: u32| f64::from(src.get_pixel(x, y).0[ch]);
                    let v = g(x0, y0) * (1.0 - fx) * (1.0 - fy)
                        + g(x1, y0) * fx * (1.0 - fy)
                        + g(x0, y1) * (1.0 - fx) * fy
                        + g(x1, y1) * fx * fy;
                    *slot = v.round() as u8;
                }
                screen.put_pixel(sx as u32, sy as u32, Rgb(px));
            }
        }
        corners
    }

    #[test]
    fn default_options_preserve_backward_compatible_defaults() {
        let o = FeatureMatchOptions::default();
        assert_eq!(o.roi, None);
        assert!(!o.homography);
    }

    #[test]
    fn dlt_homography_recovers_projective_transform() {
        // Non-trivial 8-DoF perspective matrix.
        let truth = Homography {
            h: [1.15, 0.18, 120.0, -0.12, 1.08, 75.0, 0.0012, -0.0009, 1.0],
        };
        let src = [
            (0.0, 0.0),
            (100.0, 0.0),
            (100.0, 80.0),
            (0.0, 80.0),
            (40.0, 30.0),
            (75.0, 60.0),
        ];
        let dst: Vec<_> = src
            .iter()
            .map(|&p| truth.apply_positive(p).unwrap())
            .collect();

        let est4 = Homography::from_dlt(&src[..4], &dst[..4]).unwrap();
        let est6 = Homography::from_dlt(&src, &dst).unwrap();
        for p in &src {
            let expected = truth.apply_positive(*p).unwrap();
            let got4 = est4.apply_positive(*p).unwrap();
            let got6 = est6.apply_positive(*p).unwrap();
            assert!((got4.0 - expected.0).hypot(got4.1 - expected.1) < 1e-6);
            assert!((got6.0 - expected.0).hypot(got6.1 - expected.1) < 1e-6);
        }
        // Collinear points cannot define a homography cleanly or fail quad validation.
        let collinear = [(0.0, 0.0), (10.0, 0.0), (20.0, 0.0), (30.0, 0.0)];
        assert!(has_collinear_triple(collinear));
    }

    #[test]
    fn homography_option_matches_perspective_warped_icon_and_returns_quad() {
        let icon = make_icon(7, 110);
        let mut screen = make_screen();
        // Mild keystone / perspective warp centered around (180, 120).
        let h = [1.15, 0.08, 180.0, -0.06, 1.05, 110.0, 0.0009, 0.0005, 1.0];
        let true_corners = warp_homography_onto(&mut screen, &icon, &h);
        let (s_png, t_png) = (png(&screen), png(&icon));

        let opts = FeatureMatchOptions {
            homography: true,
            inlier_threshold_px: 3.0,
            ..Default::default()
        };
        let m = match_feature_png(&s_png, &t_png, &opts)
            .unwrap()
            .expect("perspective-warped icon should match with homography=true");
        let quad = m.quad.expect("quad must be populated when homography=true");
        for (got, exp) in quad.iter().zip(&true_corners) {
            let err = (got.0 - exp.0).hypot(got.1 - exp.1);
            assert!(err < 12.0, "corner error {err}: got {got:?} vs {exp:?}");
        }
        let true_cx = true_corners.iter().map(|c| c.0).sum::<f64>() / 4.0;
        let true_cy = true_corners.iter().map(|c| c.1).sum::<f64>() / 4.0;
        assert!(
            center_error(&m, true_cx, true_cy) <= 4.0,
            "center {:?} vs ({true_cx}, {true_cy})",
            m.center
        );
        assert!(m.inliers >= 12);

        // Default homography=false leaves quad as None.
        let mut screen_flat = make_screen();
        paste(&mut screen_flat, &icon, 160, 120);
        let m_sim = match_feature_png(&png(&screen_flat), &t_png, &FeatureMatchOptions::default())
            .unwrap()
            .unwrap();
        assert_eq!(m_sim.quad, None);
    }

    #[test]
    fn roi_restricts_screen_keypoints_and_returns_full_screen_coords() {
        let icon = make_icon(7, 96);
        let mut screen = RgbImage::from_pixel(560, 400, Rgb([BG, BG, BG]));
        paste(&mut screen, &icon, 40, 40);
        paste(&mut screen, &icon, 360, 230);
        let (s_png, t_png) = (png(&screen), png(&icon));

        // Restrict ROI around the second copy only; returned coordinates must be full-screen.
        let opts = FeatureMatchOptions {
            roi: Some(RegionCrop {
                x: 340,
                y: 210,
                width: 140,
                height: 140,
            }),
            ..Default::default()
        };
        let m = match_feature_png(&s_png, &t_png, &opts)
            .unwrap()
            .expect("ROI around second copy should match");
        assert!(center_error(&m, 360.0 + 48.0, 230.0 + 48.0) <= 2.0);
        assert!(
            (m.bounds.x - 360).abs() <= 4 && (m.bounds.y - 230).abs() <= 4,
            "got {m:?}"
        );

        // ROI covering empty background yields None.
        let empty_roi = FeatureMatchOptions {
            roi: Some(RegionCrop {
                x: 180,
                y: 120,
                width: 120,
                height: 120,
            }),
            ..Default::default()
        };
        assert!(
            match_feature_png(&s_png, &t_png, &empty_roi)
                .unwrap()
                .is_none()
        );

        // Invalid / out-of-bounds ROI errors.
        let oob_roi = FeatureMatchOptions {
            roi: Some(RegionCrop {
                x: 600,
                y: 0,
                width: 50,
                height: 50,
            }),
            ..Default::default()
        };
        assert!(matches!(
            match_feature_png(&s_png, &t_png, &oob_roi),
            Err(VisionError::InvalidArgs(_))
        ));
    }

    #[test]
    fn multi_match_finds_multiple_identical_and_transformed_instances() {
        let icon = make_icon(7, 90);
        let rotated = transform_icon(&icon, 1.15, 25.0);
        let mut screen = RgbImage::from_pixel(640, 480, Rgb([BG, BG, BG]));
        // Distractors from make_screen
        fill_rect(&mut screen, 0, 0, 640, 24, [60, 90, 200]);
        fill_circle(&mut screen, 560, 80, 20, [220, 120, 20]);
        // Two identical copies + one rotated/scaled copy
        paste(&mut screen, &icon, 30, 50);
        paste(&mut screen, &icon, 280, 70);
        paste(&mut screen, &rotated, 420, 260);
        let (s_png, t_png) = (png(&screen), png(&icon));

        let opts = FeatureMatchOptions::default();
        let all = match_features_multi_png(&s_png, &t_png, &opts, 5).unwrap();
        assert_eq!(all.len(), 3, "expected 3 matches, got {all:?}");

        let expected_centers = [
            (30.0 + 45.0, 50.0 + 45.0),
            (280.0 + 45.0, 70.0 + 45.0),
            (
                420.0 + f64::from(rotated.width()) / 2.0,
                260.0 + f64::from(rotated.height()) / 2.0,
            ),
        ];
        for (cx, cy) in expected_centers {
            assert!(
                all.iter().any(|m| center_error(m, cx, cy) <= 4.0),
                "missing expected center ({cx}, {cy}) in {all:?}"
            );
        }

        // max_matches caps the count.
        let capped = match_features_multi_png(&s_png, &t_png, &opts, 2).unwrap();
        assert_eq!(capped.len(), 2);
        assert!(
            match_features_multi_png(&s_png, &t_png, &opts, 0)
                .unwrap()
                .is_empty()
        );

        // ROI restricts multi-match too.
        let roi_opts = FeatureMatchOptions {
            roi: Some(RegionCrop {
                x: 20,
                y: 40,
                width: 370,
                height: 150,
            }),
            ..Default::default()
        };
        let in_roi = match_features_multi_png(&s_png, &t_png, &roi_opts, 5).unwrap();
        assert_eq!(in_roi.len(), 2);

        // Multi-match with homography=true works as well.
        let hom_opts = FeatureMatchOptions {
            homography: true,
            ..Default::default()
        };
        let hom_hits = match_features_multi_png(&s_png, &t_png, &hom_opts, 5).unwrap();
        assert_eq!(hom_hits.len(), 3);
        assert!(hom_hits.iter().all(|m| m.quad.is_some()));

        // Non-matching template returns empty Vec.
        let other = make_icon(99, 90);
        assert!(
            match_features_multi_png(&s_png, &png(&other), &opts, 5)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn feature_match_rejects_garbage_and_nonfinite_opts() {
        let s = png(&make_icon(7, 80));
        let t = png(&make_icon(7, 56));
        assert!(match_feature_png(&[], &t, &FeatureMatchOptions::default()).is_err());
        assert!(match_feature_png(&s, &[], &FeatureMatchOptions::default()).is_err());
        assert!(match_feature_png(b"junk", b"junk", &FeatureMatchOptions::default()).is_err());
        for bad in [
            FeatureMatchOptions { scale_factor: f32::NAN, ..Default::default() },
            FeatureMatchOptions { ratio: f32::NAN, ..Default::default() },
            FeatureMatchOptions { min_scale: f64::NAN, ..Default::default() },
            FeatureMatchOptions { inlier_threshold_px: f64::NAN, ..Default::default() },
        ] {
            let _ = match_feature_png(&s, &t, &bad);
        }
    }
}
