//! Zero-download procedural icon heuristic: a clean-room 31-glyph icon bank rasterized purely
//! in code (lines, discs, rings, arcs and polygons on a 24x24 grid; no external files, no
//! third-party icon sets) plus edge-based icon box proposals and a polarity-normalized,
//! binarized normalized-cross-correlation (NCC) classifier.
//!
//! It is the last fallback tier of [`crate::icon_cls::classify_remaining_icons`], so generic
//! `icon_N` / unlabeled `ImageView` elements still get a best-effort name (`"back?"`,
//! `"search?"`, ...) when ONNX Runtime or the DINOv2 weights are not installed. The trailing `?`
//! marks the label as a low-confidence guess so callers (and LLMs) never treat it as ground
//! truth.
//!
//! Pipeline of [`classify_glyph`]: luma -> background = border median -> foreground = pixels
//! deviating from the background (polarity independent, so dark-on-light and light-on-dark
//! icons look identical) -> binarize -> tight bounding box -> aspect-preserving fit into the
//! 24x24 canvas -> 3x3 blur -> best Pearson correlation (+-1 px shift tolerance) against every
//! prototype. The best label must reach `min_score` and lead the best *different* label by
//! `min_margin`.

use std::path::Path;
use std::sync::OnceLock;

use image::imageops::{self, FilterType};
use image::{Rgb, RgbImage};

use crate::error::{VisionError, VisionResult};
use crate::icon_cls::{IconPrototype, is_generic_icon_label};
use crate::ocr::{BBox, UiElement};

/// Side of the canonical glyph canvas.
pub const GLYPH_SIZE: usize = 24;
/// Longest side of the normalized glyph inside the canvas (leaves a 2 px margin).
const GLYPH_FIT: f32 = 20.0;
/// Default minimum NCC of the best glyph.
pub const ICON_HEUR_MIN_SCORE: f32 = 0.72;
/// Default minimum NCC lead over the best different glyph.
pub const ICON_HEUR_MIN_MARGIN: f32 = 0.06;
/// Upper bound of boxes returned by [`propose_icon_boxes`].
pub const MAX_PROPOSED_ICON_BOXES: usize = 64;

/// Labels of the procedural glyph bank, in a stable order.
pub const PROCEDURAL_GLYPH_LABELS: [&str; 31] = [
    "back",
    "forward",
    "chevron_left",
    "chevron_right",
    "chevron_down",
    "close",
    "plus",
    "minus",
    "check",
    "hamburger",
    "more_vert",
    "more_horiz",
    "search",
    "refresh",
    "share",
    "play",
    "pause",
    "star",
    "heart",
    "mic",
    "home",
    "settings",
    "trash",
    "camera",
    "cart",
    "bell",
    "send",
    "edit",
    "lock",
    "filter",
    "bookmark",
];

type Pt = (f32, f32);

/// Vector primitive in the 24x24 glyph coordinate system (y grows downwards).
#[derive(Debug, Clone)]
enum Prim {
    /// Capsule: every point within `half` of the segment.
    Seg { a: Pt, b: Pt, half: f32 },
    /// Filled disc.
    Disc { c: Pt, r: f32 },
    /// Ring of radius `r` and half thickness `half`.
    Ring { c: Pt, r: f32, half: f32 },
    /// Ring restricted to the clockwise angular range `a0..a1` (radians, `0..2pi`, y-down).
    Arc {
        c: Pt,
        r: f32,
        half: f32,
        a0: f32,
        a1: f32,
    },
    /// Filled polygon (even-odd rule).
    Poly(Vec<Pt>),
}

fn dist_to_segment(p: Pt, a: Pt, b: Pt) -> f32 {
    let (abx, aby) = (b.0 - a.0, b.1 - a.1);
    let len2 = abx * abx + aby * aby;
    let t = if len2 <= f32::EPSILON {
        0.0
    } else {
        (((p.0 - a.0) * abx + (p.1 - a.1) * aby) / len2).clamp(0.0, 1.0)
    };
    let (cx, cy) = (a.0 + t * abx, a.1 + t * aby);
    ((p.0 - cx).powi(2) + (p.1 - cy).powi(2)).sqrt()
}

fn point_in_polygon(p: Pt, poly: &[Pt]) -> bool {
    let mut inside = false;
    let mut j = poly.len().saturating_sub(1);
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if (yi > p.1) != (yj > p.1) && p.0 < (xj - xi) * (p.1 - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

impl Prim {
    fn covers(&self, p: Pt) -> bool {
        match self {
            Prim::Seg { a, b, half } => dist_to_segment(p, *a, *b) <= *half,
            Prim::Disc { c, r } => (p.0 - c.0).hypot(p.1 - c.1) <= *r,
            Prim::Ring { c, r, half } => ((p.0 - c.0).hypot(p.1 - c.1) - r).abs() <= *half,
            Prim::Arc { c, r, half, a0, a1 } => {
                if ((p.0 - c.0).hypot(p.1 - c.1) - r).abs() > *half {
                    return false;
                }
                let mut ang = (p.1 - c.1).atan2(p.0 - c.0);
                if ang < 0.0 {
                    ang += std::f32::consts::TAU;
                }
                ang >= *a0 && ang <= *a1
            }
            Prim::Poly(points) => point_in_polygon(p, points),
        }
    }
}

fn polyline(points: &[Pt], half: f32) -> Vec<Prim> {
    points
        .windows(2)
        .map(|w| Prim::Seg {
            a: w[0],
            b: w[1],
            half,
        })
        .collect()
}

fn seg(a: Pt, b: Pt, half: f32) -> Prim {
    Prim::Seg { a, b, half }
}

fn star_polygon() -> Vec<Pt> {
    let (cx, cy, outer, inner) = (12.0f32, 12.6f32, 10.0f32, 4.4f32);
    (0..10)
        .map(|i| {
            let r = if i % 2 == 0 { outer } else { inner };
            let ang = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::PI / 5.0;
            (cx + r * ang.cos(), cy + r * ang.sin())
        })
        .collect()
}

/// Primitives of one glyph; `h` is the stroke half thickness (`1.0` = 2 px on the 24 grid).
fn glyph_prims(label: &str, h: f32) -> Option<Vec<Prim>> {
    use std::f32::consts::{PI, TAU};
    let prims = match label {
        "back" => {
            let mut v = vec![seg((4.0, 12.0), (20.0, 12.0), h)];
            v.extend(polyline(&[(11.0, 5.0), (4.0, 12.0), (11.0, 19.0)], h));
            v
        }
        "forward" => {
            let mut v = vec![seg((4.0, 12.0), (20.0, 12.0), h)];
            v.extend(polyline(&[(13.0, 5.0), (20.0, 12.0), (13.0, 19.0)], h));
            v
        }
        "chevron_left" => polyline(&[(15.0, 5.0), (8.0, 12.0), (15.0, 19.0)], h),
        "chevron_right" => polyline(&[(9.0, 5.0), (16.0, 12.0), (9.0, 19.0)], h),
        "chevron_down" => polyline(&[(5.0, 9.0), (12.0, 16.0), (19.0, 9.0)], h),
        "close" => vec![
            seg((6.0, 6.0), (18.0, 18.0), h),
            seg((18.0, 6.0), (6.0, 18.0), h),
        ],
        "plus" => vec![
            seg((12.0, 5.0), (12.0, 19.0), h),
            seg((5.0, 12.0), (19.0, 12.0), h),
        ],
        "minus" => vec![seg((5.0, 12.0), (19.0, 12.0), h)],
        "check" => polyline(&[(4.0, 12.5), (9.5, 18.0), (20.0, 6.5)], h),
        "hamburger" => vec![
            seg((4.0, 6.0), (20.0, 6.0), h),
            seg((4.0, 12.0), (20.0, 12.0), h),
            seg((4.0, 18.0), (20.0, 18.0), h),
        ],
        "more_vert" => vec![
            Prim::Disc {
                c: (12.0, 5.0),
                r: 2.2,
            },
            Prim::Disc {
                c: (12.0, 12.0),
                r: 2.2,
            },
            Prim::Disc {
                c: (12.0, 19.0),
                r: 2.2,
            },
        ],
        "more_horiz" => vec![
            Prim::Disc {
                c: (5.0, 12.0),
                r: 2.2,
            },
            Prim::Disc {
                c: (12.0, 12.0),
                r: 2.2,
            },
            Prim::Disc {
                c: (19.0, 12.0),
                r: 2.2,
            },
        ],
        "search" => vec![
            Prim::Ring {
                c: (10.0, 10.0),
                r: 6.0,
                half: h,
            },
            seg((14.5, 14.5), (20.5, 20.5), h * 1.1),
        ],
        "refresh" => {
            let c = (12.0f32, 12.0f32);
            let r = 7.0f32;
            let end = 340.0f32.to_radians();
            let p = (c.0 + r * end.cos(), c.1 + r * end.sin());
            // Clockwise tangent at the arc end, and the radial direction.
            let t = (-end.sin(), end.cos());
            let n = (end.cos(), end.sin());
            let tip = (p.0 + t.0 * 5.0, p.1 + t.1 * 5.0);
            let b1 = (p.0 + n.0 * 4.0 - t.0 * 0.5, p.1 + n.1 * 4.0 - t.1 * 0.5);
            let b2 = (p.0 - n.0 * 4.0 - t.0 * 0.5, p.1 - n.1 * 4.0 - t.1 * 0.5);
            vec![
                Prim::Arc {
                    c,
                    r,
                    half: h,
                    a0: 50.0f32.to_radians(),
                    a1: end,
                },
                Prim::Poly(vec![tip, b1, b2]),
            ]
        }
        "share" => vec![
            Prim::Disc {
                c: (6.0, 12.0),
                r: 3.2,
            },
            Prim::Disc {
                c: (18.0, 5.5),
                r: 3.2,
            },
            Prim::Disc {
                c: (18.0, 18.5),
                r: 3.2,
            },
            seg((6.0, 12.0), (18.0, 5.5), h * 0.8),
            seg((6.0, 12.0), (18.0, 18.5), h * 0.8),
        ],
        "play" => vec![Prim::Poly(vec![(6.5, 3.5), (6.5, 20.5), (20.5, 12.0)])],
        "pause" => vec![
            Prim::Poly(vec![(5.5, 4.0), (10.0, 4.0), (10.0, 20.0), (5.5, 20.0)]),
            Prim::Poly(vec![(14.0, 4.0), (18.5, 4.0), (18.5, 20.0), (14.0, 20.0)]),
        ],
        "star" => vec![Prim::Poly(star_polygon())],
        "heart" => vec![
            Prim::Disc {
                c: (7.8, 8.6),
                r: 4.8,
            },
            Prim::Disc {
                c: (16.2, 8.6),
                r: 4.8,
            },
            Prim::Poly(vec![(3.4, 10.6), (20.6, 10.6), (12.0, 21.0)]),
        ],
        "mic" => vec![
            seg((12.0, 6.5), (12.0, 11.0), 3.2),
            Prim::Arc {
                c: (12.0, 11.0),
                r: 6.6,
                half: h,
                a0: 0.0,
                a1: PI,
            },
            seg((12.0, 17.5), (12.0, 21.0), h),
            seg((8.5, 21.0), (15.5, 21.0), h),
        ],
        "home" => {
            let mut v = polyline(&[(2.5, 12.0), (12.0, 3.5), (21.5, 12.0)], h);
            v.extend(polyline(
                &[(5.0, 10.5), (5.0, 20.0), (19.0, 20.0), (19.0, 10.5)],
                h,
            ));
            v.push(seg((10.0, 20.0), (10.0, 14.0), h));
            v.push(seg((14.0, 20.0), (14.0, 14.0), h));
            v.push(seg((10.0, 14.0), (14.0, 14.0), h));
            v
        }
        "settings" => {
            let c = (12.0f32, 12.0f32);
            let mut v = vec![Prim::Ring {
                c,
                r: 5.6,
                half: h * 1.4,
            }];
            for i in 0..8 {
                let a = i as f32 * TAU / 8.0;
                v.push(seg(
                    (c.0 + 6.5 * a.cos(), c.1 + 6.5 * a.sin()),
                    (c.0 + 9.8 * a.cos(), c.1 + 9.8 * a.sin()),
                    h * 1.4,
                ));
            }
            v
        }
        "trash" => {
            let mut v = vec![seg((4.0, 6.0), (20.0, 6.0), h)];
            v.extend(polyline(
                &[(9.0, 6.0), (9.0, 3.0), (15.0, 3.0), (15.0, 6.0)],
                h,
            ));
            v.extend(polyline(
                &[(6.0, 6.5), (7.0, 21.0), (17.0, 21.0), (18.0, 6.5)],
                h,
            ));
            v.push(seg((10.5, 10.0), (10.5, 17.0), h * 0.8));
            v.push(seg((13.5, 10.0), (13.5, 17.0), h * 0.8));
            v
        }
        "camera" => {
            let mut v = polyline(
                &[
                    (3.0, 7.5),
                    (21.0, 7.5),
                    (21.0, 19.5),
                    (3.0, 19.5),
                    (3.0, 7.5),
                ],
                h,
            );
            v.extend(polyline(
                &[(7.5, 7.5), (9.3, 4.0), (14.7, 4.0), (16.5, 7.5)],
                h,
            ));
            v.push(Prim::Ring {
                c: (12.0, 13.5),
                r: 3.6,
                half: h,
            });
            v
        }
        "cart" => {
            let mut v = polyline(
                &[
                    (2.0, 4.0),
                    (5.0, 4.0),
                    (8.2, 15.5),
                    (19.0, 15.5),
                    (21.5, 7.0),
                    (6.0, 7.0),
                ],
                h,
            );
            v.push(Prim::Disc {
                c: (10.0, 20.0),
                r: 2.0,
            });
            v.push(Prim::Disc {
                c: (17.5, 20.0),
                r: 2.0,
            });
            v
        }
        "bell" => vec![
            Prim::Disc {
                c: (12.0, 3.6),
                r: 1.5,
            },
            Prim::Arc {
                c: (12.0, 10.0),
                r: 6.5,
                half: h,
                a0: PI,
                a1: TAU,
            },
            seg((5.5, 10.0), (4.0, 17.0), h),
            seg((18.5, 10.0), (20.0, 17.0), h),
            seg((3.0, 17.5), (21.0, 17.5), h),
            Prim::Disc {
                c: (12.0, 20.8),
                r: 2.0,
            },
        ],
        "send" => polyline(
            &[
                (3.0, 4.0),
                (21.5, 12.0),
                (3.0, 20.0),
                (7.0, 12.0),
                (3.0, 4.0),
            ],
            h,
        )
        .into_iter()
        .chain([seg((7.0, 12.0), (21.5, 12.0), h)])
        .collect(),
        "edit" => {
            let mut v = polyline(
                &[
                    (3.5, 17.5),
                    (15.5, 5.5),
                    (19.5, 9.5),
                    (7.5, 21.5),
                    (3.5, 21.5),
                    (3.5, 17.5),
                ],
                h,
            );
            v.push(seg((12.5, 8.5), (16.5, 12.5), h));
            v
        }
        "lock" => {
            let mut v = polyline(
                &[
                    (4.5, 10.5),
                    (19.5, 10.5),
                    (19.5, 21.5),
                    (4.5, 21.5),
                    (4.5, 10.5),
                ],
                h,
            );
            v.push(Prim::Arc {
                c: (12.0, 8.0),
                r: 4.8,
                half: h,
                a0: PI,
                a1: TAU,
            });
            v.push(seg((7.2, 8.0), (7.2, 10.5), h));
            v.push(seg((16.8, 8.0), (16.8, 10.5), h));
            v.push(Prim::Disc {
                c: (12.0, 15.0),
                r: 1.9,
            });
            v.push(seg((12.0, 15.0), (12.0, 18.5), h));
            v
        }
        "filter" => vec![Prim::Poly(vec![
            (3.0, 4.5),
            (21.0, 4.5),
            (14.0, 12.5),
            (14.0, 20.5),
            (10.0, 18.0),
            (10.0, 12.5),
        ])],
        "bookmark" => polyline(
            &[
                (6.0, 3.0),
                (18.0, 3.0),
                (18.0, 21.0),
                (12.0, 16.5),
                (6.0, 21.0),
                (6.0, 3.0),
            ],
            h,
        ),
        _ => return None,
    };
    Some(prims)
}

/// Rasterize a glyph into a `size x size` coverage buffer (`true` = ink). The 24x24 glyph space
/// is mapped into the canvas leaving `margin` (fraction of `size`) on every side; `ss` x `ss`
/// sub-samples per pixel give anti-aliased coverage that is thresholded at 50 %.
fn rasterize(prims: &[Prim], size: usize, margin: f32, ss: usize) -> Vec<bool> {
    let ss = ss.max(1);
    let span = (1.0 - 2.0 * margin).max(0.1);
    let mut out = vec![false; size * size];
    for py in 0..size {
        for px in 0..size {
            let mut hits = 0usize;
            for sy in 0..ss {
                for sx in 0..ss {
                    let fx = (px as f32 + (sx as f32 + 0.5) / ss as f32) / size as f32;
                    let fy = (py as f32 + (sy as f32 + 0.5) / ss as f32) / size as f32;
                    let g = (
                        (fx - margin) / span * GLYPH_SIZE as f32,
                        (fy - margin) / span * GLYPH_SIZE as f32,
                    );
                    if prims.iter().any(|p| p.covers(g)) {
                        hits += 1;
                    }
                }
            }
            out[py * size + px] = hits * 2 >= ss * ss;
        }
    }
    out
}

/// Render a procedural glyph as an RGB image (`fg` ink on `bg`). Returns `None` for an unknown
/// label. `stroke` is the stroke half thickness (`1.0` = canonical, `0.7..=1.6` is sensible).
pub fn render_procedural_glyph(
    label: &str,
    size: u32,
    stroke: f32,
    fg: [u8; 3],
    bg: [u8; 3],
) -> Option<RgbImage> {
    let stroke = if stroke.is_finite() {
        stroke.clamp(0.4, 2.2)
    } else {
        1.0
    };
    let prims = glyph_prims(label, stroke)?;
    let size = size.clamp(8, 1024);
    let mask = rasterize(&prims, size as usize, 0.14, if size >= 96 { 3 } else { 4 });
    let mut img = RgbImage::from_pixel(size, size, Rgb(bg));
    for (i, on) in mask.iter().enumerate() {
        if *on {
            img.put_pixel(i as u32 % size, i as u32 / size, Rgb(fg));
        }
    }
    Some(img)
}

/// Normalized glyph feature: 24x24 zero-mean, unit-norm, 3x3-blurred binary canvas.
type GlyphFeature = Vec<f32>;

/// Shape statistics of the tight foreground box, used to calibrate NCC confidence.
#[derive(Debug, Clone, Copy, PartialEq)]
struct GlyphStats {
    /// Tight-box width / height.
    aspect: f32,
    /// Ink fraction inside the tight box (stroke density).
    density: f32,
}

fn blur3(src: &[f32], n: usize) -> Vec<f32> {
    const K: [f32; 3] = [1.0, 2.0, 1.0];
    let mut out = vec![0.0f32; n * n];
    for y in 0..n {
        for x in 0..n {
            let mut acc = 0.0;
            for (ky, wy) in K.iter().enumerate() {
                let yy = y as i32 + ky as i32 - 1;
                if yy < 0 || yy >= n as i32 {
                    continue;
                }
                for (kx, wx) in K.iter().enumerate() {
                    let xx = x as i32 + kx as i32 - 1;
                    if xx < 0 || xx >= n as i32 {
                        continue;
                    }
                    acc += src[yy as usize * n + xx as usize] * wx * wy;
                }
            }
            out[y * n + x] = acc / 16.0;
        }
    }
    out
}

/// Tight-bbox, aspect-preserving fit of a binary mask into the 24x24 canvas, binarized then blurred.
fn fit_mask_to_canvas(mask: &[bool], w: usize, h: usize) -> Option<(GlyphFeature, GlyphStats)> {
    let (mut x0, mut y0, mut x1, mut y1) = (w, h, 0usize, 0usize);
    let mut ink = 0usize;
    for y in 0..h {
        for x in 0..w {
            if mask[y * w + x] {
                ink += 1;
                x0 = x0.min(x);
                y0 = y0.min(y);
                x1 = x1.max(x);
                y1 = y1.max(y);
            }
        }
    }
    if ink == 0 {
        return None;
    }
    let (bw, bh) = (x1 - x0 + 1, y1 - y0 + 1);
    if bw.max(bh) < 4 {
        return None;
    }
    let scale = GLYPH_FIT / bw.max(bh) as f32;
    let dw = ((bw as f32 * scale).round() as usize).clamp(1, GLYPH_SIZE);
    let dh = ((bh as f32 * scale).round() as usize).clamp(1, GLYPH_SIZE);
    let (ox, oy) = ((GLYPH_SIZE - dw) / 2, (GLYPH_SIZE - dh) / 2);
    let mut canvas = vec![0.0f32; GLYPH_SIZE * GLYPH_SIZE];
    for dy in 0..dh {
        for dx in 0..dw {
            // Source rectangle covered by this destination pixel (area average).
            let sx0 = x0 as f32 + dx as f32 * bw as f32 / dw as f32;
            let sx1 = x0 as f32 + (dx + 1) as f32 * bw as f32 / dw as f32;
            let sy0 = y0 as f32 + dy as f32 * bh as f32 / dh as f32;
            let sy1 = y0 as f32 + (dy + 1) as f32 * bh as f32 / dh as f32;
            let (ix0, ix1) = (sx0.floor() as usize, (sx1.ceil() as usize).min(w));
            let (iy0, iy1) = (sy0.floor() as usize, (sy1.ceil() as usize).min(h));
            let (mut on, mut tot) = (0usize, 0usize);
            for sy in iy0..iy1.max(iy0 + 1).min(h) {
                for sx in ix0..ix1.max(ix0 + 1).min(w) {
                    tot += 1;
                    on += usize::from(mask[sy * w + sx]);
                }
            }
            if tot > 0 && on * 2 >= tot {
                canvas[(oy + dy) * GLYPH_SIZE + ox + dx] = 1.0;
            }
        }
    }
    let soft = blur3(&canvas, GLYPH_SIZE);
    let stats = GlyphStats {
        aspect: bw as f32 / bh as f32,
        density: ink as f32 / (bw * bh) as f32,
    };
    Some((soft, stats))
}

/// Pearson correlation of two equal-length vectors.
fn pearson(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len() as f32;
    let (ma, mb) = (a.iter().sum::<f32>() / n, b.iter().sum::<f32>() / n);
    let (mut num, mut da, mut db) = (0.0f32, 0.0f32, 0.0f32);
    for (x, y) in a.iter().zip(b) {
        let (dx, dy) = (x - ma, y - mb);
        num += dx * dy;
        da += dx * dx;
        db += dy * dy;
    }
    let den = (da * db).sqrt();
    if den <= 1e-6 { 0.0 } else { num / den }
}

fn shifted(src: &[f32], dx: i32, dy: i32) -> Vec<f32> {
    let n = GLYPH_SIZE as i32;
    let mut out = vec![0.0f32; src.len()];
    for y in 0..n {
        for x in 0..n {
            let (sx, sy) = (x - dx, y - dy);
            if (0..n).contains(&sx) && (0..n).contains(&sy) {
                out[(y * n + x) as usize] = src[(sy * n + sx) as usize];
            }
        }
    }
    out
}

struct GlyphProto {
    label: &'static str,
    feature: GlyphFeature,
    stats: GlyphStats,
}

/// Stroke half thicknesses rendered per glyph so thin and bold icon styles both match.
const PROTO_STROKES: [f32; 3] = [0.75, 1.0, 1.4];

fn prototype_bank() -> &'static [GlyphProto] {
    static BANK: OnceLock<Vec<GlyphProto>> = OnceLock::new();
    BANK.get_or_init(|| {
        let mut bank = Vec::new();
        for label in PROCEDURAL_GLYPH_LABELS {
            for h in PROTO_STROKES {
                let Some(prims) = glyph_prims(label, h) else {
                    continue;
                };
                let size = 96usize;
                let mask = rasterize(&prims, size, 0.0, 1);
                if let Some((feature, stats)) = fit_mask_to_canvas(&mask, size, size) {
                    bank.push(GlyphProto {
                        label,
                        feature,
                        stats,
                    });
                }
            }
        }
        bank
    })
}

fn luma(p: &Rgb<u8>) -> f32 {
    0.299 * f32::from(p.0[0]) + 0.587 * f32::from(p.0[1]) + 0.114 * f32::from(p.0[2])
}

/// Coarse hue family of a saturated glyph ink color (weak evidence for a few icon concepts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GlyphAccent {
    Red,
    Yellow,
    Green,
    Blue,
}

impl GlyphAccent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Red => "red",
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Blue => "blue",
        }
    }
}

/// Canonical ink accent of icon concepts that are conventionally colored.
fn accent_prior(label: &str) -> Option<GlyphAccent> {
    match label {
        "heart" | "trash" | "play" => Some(GlyphAccent::Red),
        "star" => Some(GlyphAccent::Yellow),
        "check" => Some(GlyphAccent::Green),
        _ => None,
    }
}

/// Mean color of the foreground pixels as a [`GlyphAccent`] when clearly saturated.
fn foreground_accent(img: &RgbImage, mask: &[bool]) -> Option<GlyphAccent> {
    let (mut r, mut g, mut b, mut n) = (0u64, 0u64, 0u64, 0u64);
    for (px, on) in img.pixels().zip(mask) {
        if *on {
            r += u64::from(px.0[0]);
            g += u64::from(px.0[1]);
            b += u64::from(px.0[2]);
            n += 1;
        }
    }
    if n == 0 {
        return None;
    }
    let (r, g, b) = (
        r as f32 / n as f32,
        g as f32 / n as f32,
        b as f32 / n as f32,
    );
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    if max < 90.0 || (max - min) / max < 0.45 {
        return None;
    }
    let d = max - min;
    let hue = if max == r {
        60.0 * (((g - b) / d).rem_euclid(6.0))
    } else if max == g {
        60.0 * ((b - r) / d + 2.0)
    } else {
        60.0 * ((r - g) / d + 4.0)
    };
    Some(match hue {
        h if !(20.0..340.0).contains(&h) => GlyphAccent::Red,
        h if h < 70.0 => GlyphAccent::Yellow,
        h if h < 170.0 => GlyphAccent::Green,
        h if h < 270.0 => GlyphAccent::Blue,
        _ => GlyphAccent::Red,
    })
}

struct FgCandidate {
    mask: Vec<bool>,
    w: usize,
    h: usize,
    accent: Option<GlyphAccent>,
}

/// Foreground candidates of a crop: (1) deviation from the border-median background (polarity
/// independent) and (2) the Otsu minority class (handles glyphs sitting in a filled button).
fn foreground_masks(crop: &RgbImage) -> Vec<FgCandidate> {
    // Keep the working size bounded.
    let work: std::borrow::Cow<'_, RgbImage> = if crop.width().max(crop.height()) > 96 {
        let s = 96.0 / crop.width().max(crop.height()) as f32;
        let nw = ((crop.width() as f32 * s).round() as u32).max(1);
        let nh = ((crop.height() as f32 * s).round() as u32).max(1);
        std::borrow::Cow::Owned(imageops::resize(crop, nw, nh, FilterType::Triangle))
    } else {
        std::borrow::Cow::Borrowed(crop)
    };
    let (w, h) = (work.width() as usize, work.height() as usize);
    if w < 6 || h < 6 {
        return Vec::new();
    }
    let lum: Vec<f32> = work.pixels().map(luma).collect();

    let mut border: Vec<f32> = Vec::with_capacity(2 * (w + h));
    for x in 0..w {
        border.push(lum[x]);
        border.push(lum[(h - 1) * w + x]);
    }
    for y in 1..h - 1 {
        border.push(lum[y * w]);
        border.push(lum[y * w + w - 1]);
    }
    border.sort_by(f32::total_cmp);
    let bg = border[border.len() / 2];
    let dmax = lum.iter().map(|l| (l - bg).abs()).fold(0.0f32, f32::max);

    let mut out = Vec::new();
    let min_frac = 0.008f32;
    let max_frac = 0.75f32;
    let n = (w * h) as f32;
    if dmax >= 28.0 {
        let thr = dmax * 0.45;
        let mask: Vec<bool> = lum.iter().map(|l| (l - bg).abs() > thr).collect();
        let frac = mask.iter().filter(|m| **m).count() as f32 / n;
        if (min_frac..=max_frac).contains(&frac) {
            let accent = foreground_accent(&work, &mask);
            out.push(FgCandidate { mask, w, h, accent });
        }
    }

    // Otsu threshold on luma; foreground is the minority class.
    let mut hist = [0u32; 256];
    for l in &lum {
        hist[(l.round().clamp(0.0, 255.0)) as usize] += 1;
    }
    let total = lum.len() as f64;
    let sum_all: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, c)| i as f64 * f64::from(*c))
        .sum();
    let (mut w0, mut sum0, mut best_t, mut best_var) = (0.0f64, 0.0f64, 0usize, -1.0f64);
    for (t, c) in hist.iter().enumerate() {
        w0 += f64::from(*c);
        if w0 == 0.0 {
            continue;
        }
        let w1 = total - w0;
        if w1 == 0.0 {
            break;
        }
        sum0 += t as f64 * f64::from(*c);
        let (m0, m1) = (sum0 / w0, (sum_all - sum0) / w1);
        let var = w0 * w1 * (m0 - m1) * (m0 - m1);
        if var > best_var {
            best_var = var;
            best_t = t;
        }
    }
    if best_var > 0.0 {
        let dark_count = lum.iter().filter(|l| **l <= best_t as f32).count();
        let dark_is_fg = (dark_count as f32) < n / 2.0;
        let mask: Vec<bool> = lum
            .iter()
            .map(|l| (*l <= best_t as f32) == dark_is_fg)
            .collect();
        let frac = mask.iter().filter(|m| **m).count() as f32 / n;
        // Skip when it duplicates the first candidate or is degenerate.
        if (min_frac..=max_frac).contains(&frac)
            && out.first().is_none_or(|c| c.mask != mask)
            && best_var.sqrt() / total >= 20.0
        {
            let accent = foreground_accent(&work, &mask);
            out.push(FgCandidate { mask, w, h, accent });
        }
    }
    out
}

/// Raw and calibrated score of one label against a glyph.
#[derive(Debug, Clone, Copy)]
struct LabelScore {
    label: &'static str,
    /// Best NCC over the label's prototypes (and shifts).
    raw: f32,
    /// NCC calibrated by aspect-ratio / stroke-density agreement and color accent.
    confidence: f32,
    accent_match: bool,
}

/// Penalty in `0.0..=0.12` for a tight-box aspect ratio far from the prototype's (ratios up to
/// 1.25x are free; the penalty saturates at 2.5x).
fn aspect_penalty(query: f32, proto: f32) -> f32 {
    let r = (query / proto).max(proto / query);
    if !r.is_finite() || r <= 1.25 {
        return if r.is_finite() { 0.0 } else { 0.12 };
    }
    0.12 * ((r - 1.25) / 1.25).min(1.0)
}

/// Penalty in `0.0..=0.08` for a stroke density far from the prototype's (thin vs bold icon styles
/// within 1.8x are free; saturates at 3.6x).
fn density_penalty(query: f32, proto: f32) -> f32 {
    let r = (query / proto).max(proto / query);
    if !r.is_finite() || r <= 1.8 {
        return if r.is_finite() { 0.0 } else { 0.08 };
    }
    0.08 * ((r - 1.8) / 1.8).min(1.0)
}

/// Bonus for a saturated ink color agreeing with the concept's conventional accent.
const ACCENT_BONUS: f32 = 0.03;

/// Rank key: confidence quantized to 1e-3 (a total order, unlike an epsilon comparison), then
/// accent agreement, then label alphabetically - fully deterministic tie-breaking.
fn rank_cmp(a: &LabelScore, b: &LabelScore) -> std::cmp::Ordering {
    let qa = (a.confidence * 1000.0).round() as i64;
    let qb = (b.confidence * 1000.0).round() as i64;
    qb.cmp(&qa)
        .then_with(|| b.accent_match.cmp(&a.accent_match))
        .then_with(|| a.label.cmp(b.label))
}

/// Per-label scores of one normalized glyph feature against the bank, sorted best-first with
/// [`rank_cmp`]. Each label keeps its best calibrated prototype.
fn score_feature(
    feature: &[f32],
    stats: GlyphStats,
    accent: Option<GlyphAccent>,
) -> Vec<LabelScore> {
    let mut shifts: Vec<Vec<f32>> = Vec::with_capacity(9);
    for dy in -1..=1 {
        for dx in -1..=1 {
            shifts.push(shifted(feature, dx, dy));
        }
    }
    let mut best: Vec<LabelScore> = Vec::new();
    for proto in prototype_bank() {
        let raw = shifts
            .iter()
            .map(|q| pearson(q, &proto.feature))
            .fold(f32::NEG_INFINITY, f32::max);
        let penalty = if raw > 0.0 {
            aspect_penalty(stats.aspect, proto.stats.aspect)
                + density_penalty(stats.density, proto.stats.density)
        } else {
            0.0
        };
        let accent_match = accent.is_some() && accent == accent_prior(proto.label);
        let confidence = (raw * (1.0 - penalty)
            + if accent_match && raw > 0.0 {
                ACCENT_BONUS
            } else {
                0.0
            })
        .clamp(-1.0, 1.0);
        let cand = LabelScore {
            label: proto.label,
            raw,
            confidence,
            accent_match,
        };
        match best.iter_mut().find(|e| e.label == proto.label) {
            Some(entry) => {
                if rank_cmp(&cand, entry).is_lt() {
                    *entry = cand;
                }
            }
            None => best.push(cand),
        }
    }
    best.sort_by(rank_cmp);
    best
}

/// Full result of [`classify_glyph_detailed`].
#[derive(Debug, Clone, PartialEq)]
pub struct GlyphClassification {
    /// Bank label without the low-confidence `?` suffix (e.g. `"back"`).
    pub label: &'static str,
    /// Raw best NCC of the winning label.
    pub score: f32,
    /// Calibrated confidence (aspect / stroke-density / color-accent adjusted); this is what the
    /// `min_score` / `min_margin` gates compare.
    pub confidence: f32,
    /// Confidence lead over the best different label.
    pub margin: f32,
    /// Best different label, when any.
    pub runner_up: Option<&'static str>,
    /// Tight foreground box aspect (width / height) of the analysed glyph.
    pub aspect: f32,
    /// Ink fraction inside the tight foreground box.
    pub stroke_density: f32,
    /// Saturated ink hue family, when any.
    pub accent: Option<GlyphAccent>,
}

/// Classify an icon crop against the 31-glyph procedural bank, with calibration details.
///
/// Ranking and the `min_score` / `min_margin` gates use a *calibrated* confidence: raw NCC
/// reduced by a bounded aspect-ratio penalty (<= 0.12) and stroke-density penalty (<= 0.08), plus
/// a small bonus (+0.03) when a saturated ink color matches the concept's conventional accent
/// (red heart / trash / play, yellow star, green check). Ties are broken deterministically by
/// quantized confidence, then accent agreement, then label order. `None` for blank / photo-like /
/// ambiguous crops.
pub fn classify_glyph_detailed(
    crop: &RgbImage,
    min_score: f32,
    min_margin: f32,
) -> Option<GlyphClassification> {
    let mut best_overall: Option<GlyphClassification> = None;
    for cand in foreground_masks(crop) {
        let Some((feature, stats)) = fit_mask_to_canvas(&cand.mask, cand.w, cand.h) else {
            continue;
        };
        let scores = score_feature(&feature, stats, cand.accent);
        let Some(top) = scores.first().copied() else {
            continue;
        };
        let runner = scores.get(1).copied();
        let margin = runner.map_or(top.confidence, |r| top.confidence - r.confidence);
        let result = GlyphClassification {
            label: top.label,
            score: top.raw,
            confidence: top.confidence,
            margin,
            runner_up: runner.map(|r| r.label),
            aspect: stats.aspect,
            stroke_density: stats.density,
            accent: cand.accent,
        };
        if best_overall
            .as_ref()
            .is_none_or(|cur| result.confidence > cur.confidence)
        {
            best_overall = Some(result);
        }
    }
    let r = best_overall?;
    (r.confidence >= min_score && r.margin >= min_margin).then_some(r)
}

/// Classify an icon crop against the 31-glyph procedural bank.
///
/// Returns the low-confidence label (always suffixed with `?`, e.g. `"back?"`) and its calibrated
/// confidence (see [`classify_glyph_detailed`]) when the best glyph reaches `min_score` **and**
/// beats the best different glyph by `min_margin`; `None` for blank / photo-like / ambiguous
/// crops.
pub fn classify_glyph(crop: &RgbImage, min_score: f32, min_margin: f32) -> Option<(String, f32)> {
    classify_glyph_detailed(crop, min_score, min_margin)
        .map(|r| (format!("{}?", r.label), r.confidence))
}

// ---------------------------------------------------------------------------------------------
// Icon box proposals
// ---------------------------------------------------------------------------------------------

fn box_dilate(mask: &[bool], w: usize, h: usize, r: usize) -> Vec<bool> {
    // Separable running window using prefix sums.
    let mut tmp = vec![0u32; w * h];
    for y in 0..h {
        let mut prefix = vec![0u32; w + 1];
        for x in 0..w {
            prefix[x + 1] = prefix[x] + u32::from(mask[y * w + x]);
        }
        for x in 0..w {
            let (a, b) = (x.saturating_sub(r), (x + r + 1).min(w));
            tmp[y * w + x] = prefix[b] - prefix[a];
        }
    }
    let mut out = vec![false; w * h];
    for x in 0..w {
        let mut prefix = vec![0u32; h + 1];
        for y in 0..h {
            prefix[y + 1] = prefix[y] + tmp[y * w + x];
        }
        for y in 0..h {
            let (a, b) = (y.saturating_sub(r), (y + r + 1).min(h));
            out[y * w + x] = prefix[b] - prefix[a] > 0;
        }
    }
    out
}

fn overlap_fraction_of_a(a: &BBox, b: &BBox) -> f64 {
    let ix = (a.x2().min(b.x2()) - a.x.max(b.x)).max(0);
    let iy = (a.y2().min(b.y2()) - a.y.max(b.y)).max(0);
    let inter = i64::from(ix) * i64::from(iy);
    if a.area() == 0 {
        0.0
    } else {
        inter as f64 / a.area() as f64
    }
}

/// Propose icon-sized boxes from Sobel edges: edges are dilated, 8-connected components are
/// labelled and filtered by size, aspect ratio and edge fill, and everything that mostly
/// overlaps an OCR text box is excluded. Boxes are returned in reading order (top-to-bottom,
/// left-to-right), capped at [`MAX_PROPOSED_ICON_BOXES`].
pub fn propose_icon_boxes(img: &RgbImage, ocr_boxes: &[BBox]) -> Vec<BBox> {
    let (w, h) = (img.width() as usize, img.height() as usize);
    if w < 16 || h < 16 {
        return Vec::new();
    }
    let lum: Vec<f32> = img.pixels().map(luma).collect();

    // Sobel gradient magnitude -> edge map.
    let mut edges = vec![false; w * h];
    let mut edge_count = 0usize;
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let l = |dx: i32, dy: i32| lum[(y as i32 + dy) as usize * w + (x as i32 + dx) as usize];
            let gx = (l(1, -1) + 2.0 * l(1, 0) + l(1, 1)) - (l(-1, -1) + 2.0 * l(-1, 0) + l(-1, 1));
            let gy = (l(-1, 1) + 2.0 * l(0, 1) + l(1, 1)) - (l(-1, -1) + 2.0 * l(0, -1) + l(1, -1));
            if gx.abs() + gy.abs() > 120.0 {
                edges[y * w + x] = true;
                edge_count += 1;
            }
        }
    }
    if edge_count == 0 {
        return Vec::new();
    }

    let short = w.min(h);
    let radius = (short / 360).clamp(1, 4);
    let dilated = box_dilate(&edges, w, h, radius);

    let min_side = (short / 45).max(12) as i32;
    let max_side = ((short as f32 * 0.22) as i32).clamp(48, 220);
    let mut visited = vec![false; w * h];
    let mut stack: Vec<usize> = Vec::new();
    let mut boxes: Vec<BBox> = Vec::new();
    for start in 0..w * h {
        if !dilated[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        stack.push(start);
        let (mut x0, mut y0, mut x1, mut y1) = (w, h, 0usize, 0usize);
        let mut edge_px = 0usize;
        let mut oversize = false;
        while let Some(i) = stack.pop() {
            let (x, y) = (i % w, i / w);
            x0 = x0.min(x);
            y0 = y0.min(y);
            x1 = x1.max(x);
            y1 = y1.max(y);
            edge_px += usize::from(edges[i]);
            if (x1 - x0) as i32 > max_side * 2 || (y1 - y0) as i32 > max_side * 2 {
                oversize = true;
            }
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                    if nx < 0 || ny < 0 || nx >= w as i32 || ny >= h as i32 {
                        continue;
                    }
                    let ni = ny as usize * w + nx as usize;
                    if dilated[ni] && !visited[ni] {
                        visited[ni] = true;
                        stack.push(ni);
                    }
                }
            }
        }
        if oversize {
            continue;
        }
        // Undo the dilation growth so the box hugs the glyph.
        let r = radius;
        let bx0 = (x0 + r).min(x1);
        let by0 = (y0 + r).min(y1);
        let bx1 = x1.saturating_sub(r).max(bx0);
        let by1 = y1.saturating_sub(r).max(by0);
        let bbox = BBox::new(
            bx0 as i32,
            by0 as i32,
            (bx1 - bx0 + 1) as i32,
            (by1 - by0 + 1) as i32,
        );
        let (bw, bh) = (bbox.width, bbox.height);
        if bw < min_side || bh < min_side || bw > max_side || bh > max_side {
            continue;
        }
        let aspect = bw as f32 / bh as f32;
        if !(0.4..=2.5).contains(&aspect) {
            continue;
        }
        let fill = edge_px as f32 / (bw as f32 * bh as f32);
        if !(0.04..=0.75).contains(&fill) {
            continue;
        }
        if ocr_boxes
            .iter()
            .any(|o| overlap_fraction_of_a(&bbox, o) > 0.3 || bbox.iou(o) > 0.2)
        {
            continue;
        }
        boxes.push(bbox);
    }

    // Dedupe heavily overlapping boxes (keep the larger), then reading order.
    boxes.sort_by_key(|b| std::cmp::Reverse(b.area()));
    let mut kept: Vec<BBox> = Vec::new();
    for b in boxes {
        if kept
            .iter()
            .any(|k| k.iou(&b) > 0.5 || overlap_fraction_of_a(&b, k) > 0.8)
        {
            continue;
        }
        kept.push(b);
    }
    kept.sort_by_key(|b| (b.y / 8, b.x));
    kept.truncate(MAX_PROPOSED_ICON_BOXES);
    kept
}

// ---------------------------------------------------------------------------------------------
// AX integration
// ---------------------------------------------------------------------------------------------

fn is_icon_like_role(role: &str) -> bool {
    let r = role.to_ascii_lowercase();
    r.is_empty() || r == "icon" || r.contains("imageview") || r.contains("imagebutton")
}

fn crop_with_padding(img: &RgbImage, b: BBox, pad_ratio: f32) -> Option<RgbImage> {
    let (iw, ih) = (
        img.width().min(i32::MAX as u32) as i32,
        img.height().min(i32::MAX as u32) as i32,
    );
    let pad = if pad_ratio.is_finite() {
        pad_ratio.max(0.0)
    } else {
        0.0
    };
    let px = ((b.width as f32 * pad).round() as i32).clamp(0, iw.max(0));
    let py = ((b.height as f32 * pad).round() as i32).clamp(0, ih.max(0));
    let x1 = b.x.saturating_sub(px).clamp(0, iw);
    let y1 = b.y.saturating_sub(py).clamp(0, ih);
    let x2 = b.x2().saturating_add(px).clamp(0, iw);
    let y2 = b.y2().saturating_add(py).clamp(0, ih);
    if x2 - x1 < 6 || y2 - y1 < 6 {
        return None;
    }
    Some(
        imageops::crop_imm(
            img,
            x1 as u32,
            y1 as u32,
            (x2 - x1) as u32,
            (y2 - y1) as u32,
        )
        .to_image(),
    )
}

/// Name unlabeled (or generic `icon_N`) icon-like elements (`ImageView` / `ImageButton` /
/// `icon` / empty role) with the procedural heuristic, using the default thresholds. Works with
/// no ONNX Runtime and no model files. Elements larger than a quarter of the screen (photos) or
/// smaller than 8 px are skipped. Returns the number of labelled elements; labels end in `?`.
pub fn label_unlabeled_ax_icons(img: &RgbImage, elements: &mut [UiElement]) -> usize {
    label_icons_with_thresholds(
        img,
        elements,
        ICON_HEUR_MIN_SCORE,
        ICON_HEUR_MIN_MARGIN,
        true,
    )
}

fn label_icons_with_thresholds(
    img: &RgbImage,
    elements: &mut [UiElement],
    min_score: f32,
    min_margin: f32,
    require_empty_or_generic: bool,
) -> usize {
    let screen_area = i64::from(img.width()) * i64::from(img.height());
    let mut labelled = 0usize;
    let mut processed = 0usize;
    for el in elements.iter_mut() {
        if processed >= crate::icon_cls::ICON_CLS_MAX_ICONS {
            break;
        }
        if !is_icon_like_role(&el.role) {
            continue;
        }
        let unlabeled = el.label.trim().is_empty() || is_generic_icon_label(&el.label);
        if require_empty_or_generic && !unlabeled {
            continue;
        }
        let b = el.bounds;
        if b.width < 8 || b.height < 8 || b.area() * 4 > screen_area || b.width.max(b.height) > 320
        {
            continue;
        }
        processed += 1;
        let Some(crop) = crop_with_padding(img, b, 0.12) else {
            continue;
        };
        if let Some((label, _)) = classify_glyph(&crop, min_score, min_margin) {
            el.label = label;
            labelled += 1;
        }
    }
    labelled
}

/// Heuristic tier used by [`crate::icon_cls::classify_remaining_icons`]: names generic detector
/// placeholders (`icon_N`, empty / `icon` role) that earlier tiers left untouched.
pub(crate) fn classify_generic_icons_heuristic(
    img: &RgbImage,
    elements: &mut [UiElement],
) -> usize {
    label_icons_with_thresholds(
        img,
        elements,
        ICON_HEUR_MIN_SCORE,
        ICON_HEUR_MIN_MARGIN,
        true,
    )
}

// ---------------------------------------------------------------------------------------------
// Prototype generation for `setup vision --build-prototypes`
// ---------------------------------------------------------------------------------------------

/// Render the procedural glyph bank as square RGB crops (224x224, the DINOv2 input size) for
/// `setup vision --build-prototypes`: every glyph in two polarities (dark on light, light on
/// dark) and two stroke weights, so a downstream embedder can build a label-embedding bank
/// ([`IconPrototype`]) without downloading any icon set. Labels carry no `?` suffix.
pub fn build_procedural_prototype_crops() -> Vec<(String, RgbImage)> {
    let size = crate::icon_cls::ICON_CLS_INPUT_SIZE;
    let mut out = Vec::new();
    for label in PROCEDURAL_GLYPH_LABELS {
        for stroke in [1.0f32, 1.4] {
            for (fg, bg) in [
                ([32u8, 32, 36], [250u8, 250, 250]),
                ([240u8, 240, 244], [24u8, 24, 28]),
            ] {
                if let Some(img) = render_procedural_glyph(label, size, stroke, fg, bg) {
                    out.push((label.to_string(), img));
                }
            }
        }
    }
    out
}

/// Write an [`IconPrototype`] bank as `{ "prototypes": [ { "label", "embedding" }, .. ] }`
/// (the format read by [`crate::icon_cls::IconPrototypeSet::load`]). Parent directories are
/// created; on Unix the file is chmod `0600`. Entries with an empty label, an empty embedding or
/// non-finite values are rejected.
pub fn write_prototypes_json(path: &Path, prototypes: &[IconPrototype]) -> VisionResult<()> {
    write_prototypes_json_inner(path, prototypes, None)
}

/// Write an [`IconPrototype`] bank along with an explicit `encoder` provenance tag (e.g.
/// [`crate::icon_cls::PROTOTYPE_ENCODER_DINOV2`] or
/// [`crate::icon_cls::PROTOTYPE_ENCODER_PROCEDURAL`]) as
/// `{ "encoder": "...", "prototypes": [ { "label", "embedding" }, .. ] }`.
pub fn write_prototypes_json_with_encoder(
    path: &Path,
    prototypes: &[IconPrototype],
    encoder: &str,
) -> VisionResult<()> {
    let trimmed = encoder.trim();
    if trimmed.is_empty() {
        return Err(VisionError::InvalidArgs(
            "icon prototype encoder cannot be empty".into(),
        ));
    }
    write_prototypes_json_inner(path, prototypes, Some(trimmed))
}

fn write_prototypes_json_inner(
    path: &Path,
    prototypes: &[IconPrototype],
    encoder: Option<&str>,
) -> VisionResult<()> {
    let mut items = Vec::with_capacity(prototypes.len());
    for p in prototypes {
        if p.label.trim().is_empty()
            || p.embedding.is_empty()
            || p.embedding.iter().any(|v| !v.is_finite())
        {
            return Err(VisionError::InvalidArgs(format!(
                "invalid icon prototype '{}': empty label/embedding or non-finite value",
                p.label
            )));
        }
        items.push(serde_json::json!({
            "label": p.label,
            "embedding": p.embedding,
        }));
    }
    let doc = match encoder {
        Some(enc) => serde_json::json!({ "encoder": enc, "prototypes": items }),
        None => serde_json::json!({ "prototypes": items }),
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(
        path,
        serde_json::to_vec(&doc).map_err(|e| {
            VisionError::InvalidArgs(format!("failed to serialize icon prototypes: {e}"))
        })?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icon_cls::{ICON_CLS_INPUT_SIZE, IconPrototypeSet};

    const DARK: [u8; 3] = [30, 30, 34];
    const LIGHT: [u8; 3] = [248, 248, 248];

    fn element(role: &str, label: &str, b: BBox) -> UiElement {
        UiElement {
            element_ref: "@e1".into(),
            label: label.into(),
            role: role.into(),
            source: "ax".into(),
            bounds: b,
            center: b.center(),
            clickable: true,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn bank_has_31_unique_renderable_glyphs() {
        assert_eq!(PROCEDURAL_GLYPH_LABELS.len(), 31);
        let mut seen = std::collections::HashSet::new();
        for l in PROCEDURAL_GLYPH_LABELS {
            assert!(seen.insert(l));
            let img = render_procedural_glyph(l, 48, 1.0, DARK, LIGHT).unwrap();
            let ink = img.pixels().filter(|p| p.0 == DARK).count();
            assert!(ink > 20, "{l} rendered no ink");
            assert!(ink < 48 * 48 * 7 / 10, "{l} nearly solid");
        }
        assert!(render_procedural_glyph("nope", 48, 1.0, DARK, LIGHT).is_none());
        assert_eq!(prototype_bank().len(), 31 * PROTO_STROKES.len());
    }

    #[test]
    fn every_glyph_is_recognized_across_sizes_polarity_and_stroke() {
        let combos: [(u32, f32, [u8; 3], [u8; 3]); 5] = [
            (24, 1.0, DARK, LIGHT),
            (48, 1.0, LIGHT, [20, 24, 30]),
            (72, 1.25, [255, 255, 255], [58, 92, 255]),
            (96, 0.85, [200, 30, 30], [250, 245, 240]),
            (130, 1.0, DARK, LIGHT),
        ];
        let mut failures = Vec::new();
        for label in PROCEDURAL_GLYPH_LABELS {
            for (size, stroke, fg, bg) in combos {
                let img = render_procedural_glyph(label, size, stroke, fg, bg).unwrap();
                match classify_glyph(&img, ICON_HEUR_MIN_SCORE, ICON_HEUR_MIN_MARGIN) {
                    Some((got, score)) if got == format!("{label}?") && score > 0.7 => {}
                    other => failures.push(format!("{label}@{size}/{stroke}: {other:?}")),
                }
            }
        }
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
    }

    #[test]
    fn labels_are_low_confidence_marked() {
        let img = render_procedural_glyph("search", 64, 1.0, DARK, LIGHT).unwrap();
        let (label, score) = classify_glyph(&img, 0.5, 0.0).unwrap();
        assert_eq!(label, "search?");
        assert!(label.ends_with('?') && score > 0.8);
    }

    #[test]
    fn blank_solid_and_noise_crops_are_rejected() {
        let blank = RgbImage::from_pixel(48, 48, Rgb([200, 200, 200]));
        assert!(classify_glyph(&blank, 0.5, 0.0).is_none());
        let solid_dark = RgbImage::from_pixel(64, 64, Rgb([10, 10, 10]));
        assert!(classify_glyph(&solid_dark, 0.5, 0.0).is_none());
        // Deterministic pseudo-noise.
        let mut seed = 0x1234_5678u32;
        let noise = RgbImage::from_fn(48, 48, |_, _| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let v = (seed >> 24) as u8;
            Rgb([v, v, v])
        });
        assert!(classify_glyph(&noise, ICON_HEUR_MIN_SCORE, ICON_HEUR_MIN_MARGIN).is_none());
        // Tiny crops are rejected without panicking.
        assert!(classify_glyph(&RgbImage::new(3, 3), 0.1, 0.0).is_none());
        assert!(classify_glyph(&RgbImage::new(0, 0), 0.1, 0.0).is_none());
    }

    #[test]
    fn filled_square_is_not_an_icon_glyph() {
        let mut img = RgbImage::from_pixel(64, 64, Rgb(LIGHT));
        for y in 16..48 {
            for x in 16..48 {
                img.put_pixel(x, y, Rgb(DARK));
            }
        }
        assert!(classify_glyph(&img, ICON_HEUR_MIN_SCORE, ICON_HEUR_MIN_MARGIN).is_none());
    }

    fn paste(screen: &mut RgbImage, glyph: &RgbImage, x: i64, y: i64) {
        imageops::replace(screen, glyph, x, y);
    }

    #[test]
    fn proposals_find_icons_and_skip_ocr_text() {
        let mut screen = RgbImage::from_pixel(540, 960, Rgb(LIGHT));
        let back = render_procedural_glyph("back", 56, 1.0, DARK, LIGHT).unwrap();
        let search = render_procedural_glyph("search", 56, 1.0, DARK, LIGHT).unwrap();
        paste(&mut screen, &back, 20, 30);
        paste(&mut screen, &search, 440, 30);
        // "Text": dense short strokes inside an OCR box.
        let text_box = BBox::new(120, 40, 200, 34);
        for i in 0..24 {
            for y in 45..70 {
                screen.put_pixel(124 + i * 8, y, Rgb(DARK));
                screen.put_pixel(125 + i * 8, y, Rgb(DARK));
            }
        }
        let with_text = propose_icon_boxes(&screen, &[]);
        let boxes = propose_icon_boxes(&screen, &[text_box]);
        assert!(boxes.len() <= with_text.len());
        let covers = |target: BBox| {
            boxes
                .iter()
                .any(|b| b.iou(&target) > 0.25 && overlap_fraction_of_a(b, &target) > 0.8)
        };
        assert!(covers(BBox::new(20, 30, 56, 56)), "back icon: {boxes:?}");
        assert!(covers(BBox::new(440, 30, 56, 56)), "search icon: {boxes:?}");
        assert!(
            boxes
                .iter()
                .all(|b| overlap_fraction_of_a(b, &text_box) < 0.3),
            "OCR area excluded: {boxes:?}"
        );
        assert!(propose_icon_boxes(&RgbImage::from_pixel(300, 300, Rgb(LIGHT)), &[]).is_empty());
        assert!(propose_icon_boxes(&RgbImage::new(4, 4), &[]).is_empty());
    }

    #[test]
    fn proposed_boxes_classify_end_to_end() {
        let mut screen = RgbImage::from_pixel(540, 960, Rgb(LIGHT));
        let names = ["home", "settings", "heart", "camera"];
        for (i, n) in names.iter().enumerate() {
            let g = render_procedural_glyph(n, 64, 1.0, DARK, LIGHT).unwrap();
            paste(&mut screen, &g, 30 + 120 * i as i64, 700);
        }
        let boxes = propose_icon_boxes(&screen, &[]);
        let mut got: Vec<String> = Vec::new();
        for b in &boxes {
            let crop = crop_with_padding(&screen, *b, 0.12).unwrap();
            if let Some((l, _)) = classify_glyph(&crop, ICON_HEUR_MIN_SCORE, ICON_HEUR_MIN_MARGIN) {
                got.push(l);
            }
        }
        for n in names {
            assert!(got.contains(&format!("{n}?")), "{n} missing in {got:?}");
        }
    }

    #[test]
    fn label_unlabeled_ax_icons_only_touches_unlabeled_icon_roles() {
        let mut screen = RgbImage::from_pixel(400, 400, Rgb(LIGHT));
        let g = render_procedural_glyph("hamburger", 60, 1.0, DARK, LIGHT).unwrap();
        for x in [20i64, 120, 220, 320] {
            paste(&mut screen, &g, x, 20);
        }
        let b = |x| BBox::new(x, 20, 60, 60);
        let mut els = vec![
            element("android.widget.ImageButton", "", b(20)),
            element("ImageView", "icon_3", b(120)),
            element("ImageView", "Open menu", b(220)),
            element("TextView", "", b(320)),
            element("icon", "", BBox::new(5, 5, 4, 4)),
        ];
        let n = label_unlabeled_ax_icons(&screen, &mut els);
        assert_eq!(n, 2);
        assert_eq!(els[0].label, "hamburger?");
        assert_eq!(els[1].label, "hamburger?");
        assert_eq!(els[2].label, "Open menu");
        assert_eq!(els[3].label, "");
        assert_eq!(els[4].label, "");
        // Idempotent: already labelled elements are not re-labelled.
        assert_eq!(label_unlabeled_ax_icons(&screen, &mut els), 0);
    }

    #[test]
    fn classify_remaining_icons_uses_heuristic_without_models() {
        let dir = tempfile::tempdir().unwrap();
        let mut screen = RgbImage::from_pixel(300, 300, Rgb(LIGHT));
        let g = render_procedural_glyph("close", 56, 1.0, DARK, LIGHT).unwrap();
        paste(&mut screen, &g, 40, 40);
        let mut els = vec![element("icon", "icon_1", BBox::new(40, 40, 56, 56))];
        let n = crate::icon_cls::classify_remaining_icons(&screen, &mut els, Some(dir.path()));
        assert_eq!(n, 1);
        assert_eq!(els[0].label, "close?");
    }

    #[test]
    fn prototype_crops_cover_every_label_at_dino_input_size() {
        let crops = build_procedural_prototype_crops();
        assert_eq!(crops.len(), 31 * 2 * 2);
        for l in PROCEDURAL_GLYPH_LABELS {
            assert!(crops.iter().any(|(cl, _)| cl == l), "{l}");
        }
        assert!(
            crops
                .iter()
                .all(|(_, im)| im.dimensions() == (ICON_CLS_INPUT_SIZE, ICON_CLS_INPUT_SIZE))
        );
    }

    #[test]
    fn write_prototypes_json_round_trips_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icon_cls").join("icon_prototypes.json");
        let protos = vec![
            IconPrototype {
                label: "back".into(),
                embedding: vec![3.0, 4.0],
            },
            IconPrototype {
                label: "home".into(),
                embedding: vec![0.0, 2.0],
            },
        ];
        write_prototypes_json(&path, &protos).unwrap();
        let set = IconPrototypeSet::load(&path).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.encoder, None);
        assert!((set.prototypes[0].embedding[0] - 0.6).abs() < 1e-6);

        write_prototypes_json_with_encoder(
            &path,
            &protos,
            crate::icon_cls::PROTOTYPE_ENCODER_PROCEDURAL,
        )
        .unwrap();
        let tagged = IconPrototypeSet::load(&path).unwrap();
        assert_eq!(tagged.len(), 2);
        assert_eq!(
            tagged.encoder.as_deref(),
            Some(crate::icon_cls::PROTOTYPE_ENCODER_PROCEDURAL)
        );
        assert!(write_prototypes_json_with_encoder(&path, &protos, "   ").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let bad = [IconPrototype {
            label: "x".into(),
            embedding: vec![f32::NAN],
        }];
        assert!(write_prototypes_json(&path, &bad).is_err());
        let empty_label = [IconPrototype {
            label: " ".into(),
            embedding: vec![1.0],
        }];
        assert!(write_prototypes_json(&path, &empty_label).is_err());
    }

    #[test]
    fn glyph_render_and_classify_handle_extremes() {
        for stroke in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -5.0, 1e30] {
            assert!(render_procedural_glyph("search", 32, stroke, [0, 0, 0], [255, 255, 255]).is_some());
        }
        assert!(render_procedural_glyph("\u{2603}", 32, 1.0, [0, 0, 0], [255, 255, 255]).is_none());
        assert!(render_procedural_glyph("", 32, 1.0, [0, 0, 0], [255, 255, 255]).is_none());
        assert_eq!(render_procedural_glyph("search", 0, 1.0, [0, 0, 0], [255, 255, 255]).unwrap().dimensions(), (8, 8));
        assert_eq!(render_procedural_glyph("search", u32::MAX, 1.0, [0, 0, 0], [255, 255, 255]).unwrap().dimensions(), (1024, 1024));
        let blank = image::RgbImage::from_pixel(32, 32, image::Rgb([255, 255, 255]));
        assert!(classify_glyph(&blank, 0.5, 0.0).is_none());
        assert!(propose_icon_boxes(&image::RgbImage::new(0, 0), &[]).is_empty());
        assert!(propose_icon_boxes(&blank, &[BBox::new(i32::MAX, i32::MAX, i32::MAX, i32::MAX)]).len() <= crate::icon_heur::MAX_PROPOSED_ICON_BOXES);
    }
}
