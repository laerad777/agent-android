//! Private picture evidence for a brokered press. A frame never leaves this module as pixels.

use agent_android_protocol::{AxBounds, AxNode, ScreenGeometry};
use serde::{Deserialize, Serialize};

use super::helpers::{is_passive_system_bar, point_in_ax_bounds, ticking_approval_text};
use crate::approval::ApprovalBroker;

// 32 capture pixels keep a small animation local (4,500 tiles at 1440×3200),
// while taking an exact digest of every remaining pixel, not a downsample.
const TILE: usize = 32;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ApprovalPicture {
    Unavailable,
    Checked { digest: String, moving: Vec<usize> },
}

impl std::fmt::Debug for ApprovalPicture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "Unavailable",
            Self::Checked { .. } => "Checked",
        })
    }
}

impl ApprovalPicture {
    pub(crate) fn digest(&self) -> &str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Checked { digest, .. } => digest,
        }
    }

    pub(super) fn moving(&self) -> &[usize] {
        match self {
            Self::Checked { moving, .. } => moving,
            Self::Unavailable => &[],
        }
    }
}

#[derive(Clone, Copy)]
struct Rect {
    x: usize,
    y: usize,
    right: usize,
    bottom: usize,
}

impl Rect {
    fn intersects(self, other: Self) -> bool {
        self.x < other.right
            && other.x < self.right
            && self.y < other.bottom
            && other.y < self.bottom
    }
}

pub(super) struct PictureFrame {
    width: usize,
    height: usize,
    tiles: Vec<[u8; 32]>,
    protected: Vec<Rect>,
    // No identifiable landing (e.g. a press at an unknown mouse pointer): no motion exemption.
    protect_all: bool,
}

#[derive(Clone, Copy)]
pub(super) struct PictureLayout<'a> {
    pub nodes: &'a [AxNode],
    pub geometry: ScreenGeometry,
    pub unreadable: bool,
    pub ime: Option<AxBounds>,
    pub dismisses_ime: bool,
    pub landings: &'a [AxBounds],
}

impl PictureFrame {
    pub(super) fn read(
        png: &[u8],
        layout: &PictureLayout<'_>,
        broker: &ApprovalBroker,
    ) -> Option<Self> {
        let PictureLayout {
            nodes,
            geometry: g,
            unreadable,
            ime,
            dismisses_ime,
            landings,
        } = *layout;
        let rgba = image::load_from_memory_with_format(png, image::ImageFormat::Png)
            .ok()?
            .into_rgba8();
        let (w, h) = rgba.dimensions();
        if w == 0 || h == 0 || g.width == 0 || g.height == 0 {
            return None;
        }
        // Captures use the logical display orientation. Reject mismatched/cropped frames rather
        // than putting the AX masks over the wrong pixels. Allow scaled captures and rounding.
        let (sx, sy) = (
            f64::from(w) / f64::from(g.width),
            f64::from(h) / f64::from(g.height),
        );
        if (sx - sy).abs() > sx.max(sy) * 0.02 {
            return None;
        }
        let (width, height) = (w as usize, h as usize);
        let rect = |b: AxBounds| {
            let x = |v| (f64::from(v) * sx).round().clamp(0.0, f64::from(w)) as usize;
            let y = |v| (f64::from(v) * sy).round().clamp(0.0, f64::from(h)) as usize;
            Rect {
                x: x(b.x),
                y: y(b.y),
                right: x(b.x2()),
                bottom: y(b.y2()),
            }
        };
        let bars: Vec<_> = nodes
            .iter()
            .filter(|n| is_passive_system_bar(n, g))
            .collect();
        // A measured system window can mask the whole strip, but not over a foreground notice
        // or control. Without window bounds, only the identified chrome node is known.
        let bar_window = |bar: &AxNode| {
            bar.window_bounds.filter(|b| {
                let area = rect(*b);
                nodes.iter().all(|n| {
                    n.is_ime
                        || is_passive_system_bar(n, g)
                        || !has_own_words(n) && !n.is_click_target()
                        || !area.intersects(rect(n.bounds))
                }) && landings.iter().all(|b| !area.intersects(rect(*b)))
            })
        };
        // Only the app area can establish availability: protected app pixels can be black
        // while the compositor still supplies readable status icons or a navigation handle.
        let app = app_picture_area(
            &rgba,
            g,
            bars.iter().filter_map(|n| n.window_bounds).map(rect),
        );
        let mut pixels = rgba.into_raw();
        let stride = width * 4;
        // Exact black (or transparent) is unavailable. Even a few dim glyphs in the app area
        // count. Dock/edge inference is never used to mask the subsequent binding.
        let lit = |p: &[u8; 4]| p[3] != 0 && (p[0] != 0 || p[1] != 0 || p[2] != 0);
        if app.x >= app.right
            || !(app.y..app.bottom).any(|y| {
                pixels[y * stride + app.x * 4..y * stride + app.right * 4]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(lit)
            })
        {
            return None;
        }
        // Replace explicitly explained pixels with one canonical RGBA value, not an entire tile.
        let mut clear = |b: Rect| {
            for y in b.y..b.bottom {
                pixels[y * stride + b.x * 4..y * stride + b.right * 4].fill(0);
            }
        };
        for n in bars {
            let b = n.bounds;
            if !landings.iter().any(|a| rect(*a).intersects(rect(b))) {
                clear(rect(bar_window(n).unwrap_or(b)));
            }
        }
        // When the action dismisses the IME, compare the before/after rasters without
        // erasing the region that will become app content. A persistent IME must also
        // be clear of the landing before its pixels can be treated as keyboard chrome.
        if !dismisses_ime {
            for b in ime
                .into_iter()
                .chain(nodes.iter().filter(|n| n.is_ime).map(|n| n.bounds))
            {
                let b = rect(b);
                if landings.iter().all(|a| !rect(*a).intersects(b)) {
                    clear(b);
                }
            }
        }
        if !unreadable {
            for n in nodes.iter().filter(|n| !n.is_ime) {
                let at_control = landings.iter().any(|b| rect(*b).intersects(rect(n.bounds)));
                let progress = matches!(
                    n.class_name.as_str(),
                    "android.widget.SeekBar" | "android.widget.ProgressBar"
                ) && !at_control
                    && !n.focused
                    && !n.is_click_target()
                    && !n.checkable
                    && !n.scrollable;
                if progress || !at_control && explains_own_box(n, g.scale) {
                    clear(rect(n.bounds));
                }
            }
            // Keep glyphs, highlights, and selection handles bound. Password fields can
            // briefly reveal a glyph not present in AX, so don't normalize their raster.
            for n in nodes.iter().filter(|n| {
                n.focused && !n.password && n.class_name == "android.widget.EditText" && !n.is_ime
            }) {
                clear_caret(
                    &mut pixels,
                    stride,
                    rect(n.bounds),
                    g.scale * sx,
                    n.text.trim().is_empty(),
                );
            }
        }
        // Expand the real landing by 12dp on every side, then protect every intersecting tile.
        let pad = (12.0 * g.scale).ceil() as i32;
        let protected = landings
            .iter()
            .map(|b| {
                rect(AxBounds::new(
                    b.x.saturating_sub(pad),
                    b.y.saturating_sub(pad),
                    b.width.saturating_add(2 * pad),
                    b.height.saturating_add(2 * pad),
                ))
            })
            .collect();
        let mut tiles = Vec::with_capacity(width.div_ceil(TILE) * height.div_ceil(TILE));
        let mut tile = [0; TILE * TILE * 4];
        for y in (0..height).step_by(TILE) {
            for x in (0..width).step_by(TILE) {
                let row_len = TILE.min(width - x) * 4;
                let mut len = 0;
                for row in y..(y + TILE).min(height) {
                    let start = row * stride + x * 4;
                    tile[len..len + row_len].copy_from_slice(&pixels[start..start + row_len]);
                    len += row_len;
                }
                tiles.push(
                    broker.keyed_digest_bytes(&[b"approval-picture-tile.v1\0", &tile[..len]]),
                );
            }
        }
        Some(Self {
            width,
            height,
            tiles,
            protected,
            protect_all: landings.is_empty(),
        })
    }

    fn tile_rect(&self, index: usize) -> Rect {
        let cols = self.width.div_ceil(TILE);
        let (x, y) = (index % cols * TILE, index / cols * TILE);
        Rect {
            x,
            y,
            right: (x + TILE).min(self.width),
            bottom: (y + TILE).min(self.height),
        }
    }

    fn allows_motion(&self, moving: &[usize]) -> bool {
        let mut area = 0;
        for &index in moving {
            if self.protect_all || index >= self.tiles.len() {
                return false;
            }
            let tile = self.tile_rect(index);
            if self.protected.iter().any(|&b| tile.intersects(b)) {
                return false;
            }
            area += (tile.right - tile.x) * (tile.bottom - tile.y);
        }
        // A video tile or narrow banner can move; at least 85% of the screen must stay checked
        // by AX, picture, or one of the explicitly identified chrome exceptions.
        area * 100 <= self.width * self.height * 15
    }

    /// Compare normalized pixels without widening the exceptions already on a card.
    pub(super) fn bind(
        &self,
        moving: &[usize],
        broker: &ApprovalBroker,
    ) -> Option<ApprovalPicture> {
        if !self.allows_motion(moving) {
            return None;
        }
        let mut different = moving.iter().copied().peekable();
        let mut bytes = Vec::with_capacity(self.tiles.len() * 33 + 32);
        bytes.extend_from_slice(b"approval-picture.v1\0");
        bytes.extend_from_slice(&(self.width as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.height as u32).to_be_bytes());
        for (i, tile) in self.tiles.iter().enumerate() {
            if different.peek() == Some(&i) {
                different.next();
                bytes.push(0);
            } else {
                bytes.push(1);
                bytes.extend_from_slice(tile);
            }
        }
        Some(ApprovalPicture::Checked {
            digest: broker.keyed_digest(&bytes),
            moving: moving.to_vec(),
        })
    }

    pub(super) fn moving_between(&self, other: &Self) -> Option<Vec<usize>> {
        if (self.width, self.height) != (other.width, other.height) {
            return None;
        }
        let moving: Vec<_> = self
            .tiles
            .iter()
            .zip(&other.tiles)
            .enumerate()
            .filter_map(|(i, (a, b))| (a != b).then_some(i))
            .collect();
        (self.allows_motion(&moving) && other.allows_motion(&moving)).then_some(moving)
    }

    pub(super) fn regions(&self, moving: &[usize]) -> String {
        let mut bands = [false; 3];
        for &i in moving {
            let b = self.tile_rect(i);
            bands[b.y * 3 / self.height..=(b.bottom - 1) * 3 / self.height].fill(true);
        }
        ["top", "middle", "bottom"]
            .into_iter()
            .zip(bands)
            .filter_map(|(name, on)| on.then_some(name))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn app_picture_area(
    rgba: &image::RgbaImage,
    g: ScreenGeometry,
    windows: impl Iterator<Item = Rect>,
) -> Rect {
    let (w, h) = (rgba.width() as usize, rgba.height() as usize);
    let px = |dp: f64, logical, physical| {
        (dp * g.scale * physical as f64 / f64::from(logical)).round() as usize
    };
    let mut status = None;
    let mut nav = None;
    let (mut left, mut right) = (0, w);
    for b in windows {
        if b.right - b.x >= w / 2 && b.bottom - b.y <= h / 4 {
            if b.y == 0 {
                status = Some(status.map_or(b.bottom, |y: usize| y.max(b.bottom)));
            } else if b.bottom == h {
                nav = Some(nav.map_or(b.y, |y: usize| y.min(b.y)));
            }
        } else if b.bottom - b.y >= h / 2 && b.right - b.x <= w / 4 {
            if b.x == 0 {
                left = left.max(b.right);
            } else if b.right == w {
                right = right.min(b.x);
            }
        }
    }
    // A uniform band may reveal a taller bar (cutout or OEM chrome) without window
    // metadata. This heuristic affects availability only, not what the card binds.
    let strip = |typical: f64, max: f64, reverse: bool| {
        let at = |x, y| rgba.get_pixel(x as u32, (if reverse { h - 1 - y } else { y }) as u32);
        let base = at(0, 0);
        let typical = px(typical, g.height, h).min(h / 4);
        ((typical + 1)..=px(max, g.height, h).min(h / 4))
            .find(|&y| {
                let inner = at(0, y);
                inner != base
                    && (0..w).all(|x| at(x, 0) == base && at(x, y - 1) == base && at(x, y) == inner)
            })
            .unwrap_or(typical)
    };
    let side_measured = left != 0 || right != w;
    if w > h && !side_measured && nav.is_none() {
        left = px(48.0, g.width, w).min(w / 4);
        right = w - left;
    }
    Rect {
        x: left,
        right,
        y: status.unwrap_or_else(|| strip(24.0, 48.0, false)),
        bottom: nav.unwrap_or_else(|| {
            if side_measured {
                h
            } else {
                h - strip(48.0, 64.0, true)
            }
        }),
    }
}

fn has_own_words(n: &AxNode) -> bool {
    !n.text.trim().is_empty() || !n.content_desc.trim().is_empty() || n.masked_identity != 0
}

fn explains_own_box(n: &AxNode, scale: f64) -> bool {
    if n.child_count != 0
        || n.scrollable
        || n.is_click_target()
        || n.checkable
        || n.selected
        || n.password
    {
        return false;
    }
    // An accessibility description may not be drawn at all. Size the box for the
    // rendered text (or hint), not the description or the size of the display.
    let text = if n.text.trim().is_empty() {
        n.hint.trim()
    } else {
        n.text.trim()
    };
    if text.is_empty() || text.contains('\n') || f64::from(n.bounds.height) > 40.0 * scale {
        return false;
    }
    // AX has no glyph bounds or font metrics. Allow a single line with typical padding
    // and wide glyphs, not a canvas that happens to report a ticking label.
    let width_dp = 16
        + text
            .chars()
            .map(|c| if c.is_ascii() { 12 } else { 20 })
            .sum::<u32>();
    f64::from(n.bounds.width) <= f64::from(width_dp.min(280)) * scale
        && ticking_approval_text(text, n, false).is_some()
}

fn clear_caret(pixels: &mut [u8], stride: usize, b: Rect, scale: f64, empty: bool) {
    let width = (3.0 * scale).ceil() as usize;
    let inset = (24.0 * scale).ceil() as usize;
    let min_height = (9.0 * scale).ceil() as usize;
    let max_height = (40.0 * scale).ceil() as usize;
    if b.right - b.x < 4 || b.bottom - b.y < min_height + 2 {
        return;
    }
    // The strip and both its neighbours must be flat for its whole height, with the
    // same background at both ends. This does not discard a glyph run or underline.
    let leading = b.x + 1..if empty {
        (b.x + inset + 1).min(b.right - 1)
    } else {
        b.right - 1
    };
    let trailing = b.right.saturating_sub(inset).max(leading.end)..b.right - 1;
    let mut caret = None;
    for x in leading.chain(trailing) {
        for y in b.y + 1..b.bottom - min_height {
            let at = |x, y| {
                let start: usize = y * stride + x * 4;
                <[u8; 4]>::try_from(&pixels[start..start + 4]).unwrap()
            };
            let bg = at(x - 1, y);
            let ink = at(x, y);
            if ink == bg || at(x, y - 1) != bg {
                continue;
            }
            let w = (x..(x + width + 1).min(b.right))
                .take_while(|&x| at(x, y) == ink)
                .count();
            if w > width || x + w >= b.right {
                continue;
            }
            let row =
                |y| at(x - 1, y) == bg && at(x + w, y) == bg && (x..x + w).all(|x| at(x, y) == ink);
            let h = (y..(y + max_height + 1).min(b.bottom))
                .take_while(|&y| row(y))
                .count();
            if (min_height..=max_height).contains(&h)
                && y + h < b.bottom
                && (x - 1..=x + w).all(|x| at(x, y - 1) == bg && at(x, y + h) == bg)
            {
                if caret.is_some() {
                    return; // Multiple candidates: a glyph or decoration may look like a caret.
                }
                caret = Some((x, y, w, h, bg));
            }
        }
    }
    if let Some((x, y, w, h, bg)) = caret {
        for y in y..y + h {
            for x in x..x + w {
                let start = y * stride + x * 4;
                pixels[start..start + 4].copy_from_slice(&bg);
            }
        }
    }
}

pub(super) fn point_box(nodes: &[AxNode], point: (i32, i32)) -> AxBounds {
    nodes
        .iter()
        .filter(|n| n.is_click_target() && point_in_ax_bounds(point.0, point.1, n.bounds))
        .min_by_key(|n| n.bounds.area())
        .map_or(AxBounds::new(point.0, point.1, 1, 1), |n| n.bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "release timing; run explicitly"]
    fn approval_picture_1440x3200_cost() {
        use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
        use std::{hint::black_box, io::Cursor, time::Instant};

        let (w, h) = (1440, 3200);
        let broker = ApprovalBroker::default();
        let nodes: Vec<_> = (0..40)
            .map(|i| AxNode {
                class_name: "android.widget.TextView".into(),
                text: "synthetic label".into(),
                bounds: AxBounds::new(30 + i % 2 * 740, 120 + i / 2 * 110, 500, 84),
                ..Default::default()
            })
            .collect();
        let png = |shade: u8| {
            let mut frame = RgbaImage::from_pixel(w, h, Rgba([235, 239, 242, 255]));
            for (x, y, pixel) in frame.enumerate_pixels_mut() {
                if x % 53 < 35 && y % 91 < 30 {
                    *pixel = Rgba([(x % 115) as u8 + 30, (y % 95) as u8 + 35, 110, 255]);
                }
                if (540..680).contains(&x) && (450..480).contains(&y) {
                    *pixel = Rgba([shade, 55, 77, 255]);
                }
            }
            let mut out = Cursor::new(Vec::new());
            DynamicImage::ImageRgba8(frame)
                .write_to(&mut out, ImageFormat::Png)
                .unwrap();
            out.into_inner()
        };
        let (a, b) = (png(80), png(90));
        let landings = [AxBounds::new(1000, 2750, 220, 140)];
        let layout = PictureLayout {
            nodes: &nodes,
            geometry: ScreenGeometry::new(w, h, 560, 0),
            unreadable: false,
            ime: None,
            dismisses_ime: false,
            landings: &landings,
        };
        let sample = |bytes: &[u8]| PictureFrame::read(black_box(bytes), &layout, &broker).unwrap();
        for _ in 0..2 {
            black_box(sample(&a));
        }
        let mut ms = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let (first, second) = (sample(&a), sample(&b));
            let moving = first.moving_between(&second).unwrap();
            assert!(!moving.is_empty());
            black_box(second.bind(&moving, &broker).unwrap());
            ms.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        ms.sort_by(f64::total_cmp);
        println!(
            "1440x3200 synthetic PNG ({} bytes); two captures decoded, masked, tiled and bound: median {:.1} ms, min {:.1}, max {:.1} (n=5, excludes transport and sample delay)",
            a.len(),
            ms[2],
            ms[0],
            ms[4]
        );
    }
}
