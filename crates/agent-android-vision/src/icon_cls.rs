//! Lazy 2nd-tier icon classifier: a DINOv2-small (Apache-2.0) CLS-token image embedding is
//! matched (cosine similarity) against a bank of labelled icon prototypes to name icons that the
//! YOLO detector only reported as generic `icon_N` boxes.
//!
//! Everything except the ONNX session execution is pure Rust and always compiled:
//!
//! - [`IconPrototypeSet`]: JSON prototype bank with L2-normalized embeddings.
//! - [`prepare_icon_cls_crop`]: 15 % padded, border-median square crop resized to the model size.
//! - [`icon_cls_crop_to_nchw`]: ImageNet mean / std normalization.
//! - [`match_icon_embedding`]: similarity + margin gated nearest-prototype match.
//! - [`classify_remaining_icons`]: lazily loads the model (only with `--features onnx` and when
//!   both `icon_cls/visual.onnx` and `icon_cls/icon_prototypes.json` exist) and otherwise
//!   no-ops, returning `0`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use image::RgbImage;
use image::imageops::{self, FilterType};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::ocr::{BBox, UiElement};
use crate::onnx_ocr::border_median_rgb;
use crate::onnx_vision::resolve_model_dir;

/// Model-dir relative path of the DINOv2-small (Apache-2.0) image encoder.
pub const ICON_CLS_VISUAL_FILENAME: &str = "icon_cls/visual.onnx";
/// Model-dir relative path of the labelled prototype embedding bank.
pub const ICON_CLS_PROTOTYPES_FILENAME: &str = "icon_cls/icon_prototypes.json";
/// Square input size of the image encoder.
pub const ICON_CLS_INPUT_SIZE: u32 = 224;
/// Embedding dimension of the encoder: the first [`ICON_CLS_EMBED_DIM`] floats of
/// `last_hidden_state` (`[1, 257, 384]`) are the CLS token.
pub const ICON_CLS_EMBED_DIM: usize = 384;
/// Context padding added on every side of the icon box (fraction of width / height).
pub const ICON_CLS_PAD_RATIO: f32 = 0.15;
/// Minimum cosine similarity of the best prototype.
pub const ICON_CLS_MIN_SIM: f32 = 0.25;
/// Minimum similarity lead of the best label over the best *different* label.
pub const ICON_CLS_MIN_MARGIN: f32 = 0.025;
/// Upper bound of icons classified per call (keeps latency bounded).
pub const ICON_CLS_MAX_ICONS: usize = 64;
/// Maximum batch size sent in a single DINOv2 ONNX `session.run()` call.
pub const ICON_CLS_BATCH_SIZE: usize = 16;
/// Prototype encoder identifier for DINOv2-small (`icon_cls/visual.onnx`) embeddings.
pub const PROTOTYPE_ENCODER_DINOV2: &str = "dinov2-small";
/// Prototype encoder identifier for offline 24x16 spatial luma fallback descriptors.
pub const PROTOTYPE_ENCODER_PROCEDURAL: &str = "procedural_luma_24x16";

/// ImageNet image normalization (RGB order) used by DINOv2.
pub const IMAGENET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
pub const IMAGENET_STD: [f32; 3] = [0.229, 0.224, 0.225];

/// Prefix of negative-class prototype labels; a match on one of them means "not an icon".
const REJECT_PREFIX: &str = "__reject";

/// One labelled, L2-normalized icon embedding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IconPrototype {
    pub label: String,
    pub embedding: Vec<f32>,
}

/// A bank of [`IconPrototype`]s sharing one embedding dimension.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct IconPrototypeSet {
    /// Identifier of the encoder that produced these vectors (e.g.
    /// [`PROTOTYPE_ENCODER_DINOV2`] or [`PROTOTYPE_ENCODER_PROCEDURAL`]).
    #[serde(default)]
    pub encoder: Option<String>,
    pub prototypes: Vec<IconPrototype>,
}

fn l2_normalize(v: &[f32]) -> Option<Vec<f32>> {
    if v.is_empty() || v.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm <= f32::EPSILON {
        return None;
    }
    Some(v.iter().map(|x| x / norm).collect())
}

fn parse_embedding(v: &serde_json::Value) -> Option<Vec<f32>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_f64().map(|f| f as f32))
        .collect()
}

impl IconPrototypeSet {
    /// Parse either
    /// `{ "prototypes": [ { "label": "...", "embedding": [..] }, .. ] }`,
    /// the map form `{ "prototypes": { "label": [..], .. } }`, or a bare top-level
    /// `{ "label": [..], .. }` map. Map values may also be a list of vectors (several
    /// prototypes per label). Embeddings are L2-normalized; empty, non-finite or zero-norm
    /// entries are skipped and mismatched dimensions are an error.
    pub fn from_json_str(json: &str) -> VisionResult<Self> {
        let root: serde_json::Value = serde_json::from_str(json)
            .map_err(|e| VisionError::InvalidArgs(format!("invalid icon prototypes JSON: {e}")))?;
        let encoder = root
            .get("encoder")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let has_prototypes_key = root.get("prototypes").is_some();
        let body = root.get("prototypes").unwrap_or(&root);
        let mut raw: Vec<(String, Vec<f32>)> = Vec::new();
        let mut add = |label: &str, value: &serde_json::Value| {
            if let Some(v) = parse_embedding(value) {
                raw.push((label.to_string(), v));
            } else if let Some(list) = value.as_array() {
                for item in list {
                    if let Some(v) = parse_embedding(item) {
                        raw.push((label.to_string(), v));
                    }
                }
            }
        };
        match body {
            serde_json::Value::Array(items) => {
                for item in items {
                    if let (Some(label), Some(emb)) = (
                        item.get("label").and_then(|l| l.as_str()),
                        item.get("embedding"),
                    ) {
                        add(label, emb);
                    }
                }
            }
            serde_json::Value::Object(map) => {
                for (label, emb) in map {
                    if !has_prototypes_key && label == "encoder" && emb.is_string() {
                        continue;
                    }
                    add(label, emb);
                }
            }
            _ => {
                return Err(VisionError::InvalidArgs(
                    "icon prototypes JSON must be an object or array".into(),
                ));
            }
        }
        let mut prototypes = Vec::new();
        let mut dim = None;
        for (label, emb) in raw {
            let label = label.trim().to_string();
            let Some(norm) = l2_normalize(&emb) else {
                continue;
            };
            if label.is_empty() {
                continue;
            }
            match dim {
                None => dim = Some(norm.len()),
                Some(d) if d != norm.len() => {
                    return Err(VisionError::InvalidArgs(format!(
                        "icon prototype '{label}' has dimension {} but expected {d}",
                        norm.len()
                    )));
                }
                _ => {}
            }
            prototypes.push(IconPrototype {
                label,
                embedding: norm,
            });
        }
        Ok(Self {
            encoder,
            prototypes,
        })
    }

    /// Read and parse a prototype bank file; see [`Self::from_json_str`].
    pub fn load(path: &Path) -> VisionResult<Self> {
        Self::from_json_str(&std::fs::read_to_string(path)?)
    }

    /// Load a prototype bank file through the process-wide in-memory cache keyed by
    /// `(canonical_path, file_len, mtime)` so repeated frames avoid re-reading and re-parsing
    /// JSON when the file on disk has not changed.
    #[cfg_attr(not(feature = "onnx"), allow(dead_code))]
    pub(crate) fn load_cached(path: &Path) -> VisionResult<Arc<Self>> {
        type CacheKey = (PathBuf, u64, Option<SystemTime>);
        type CacheMap = HashMap<PathBuf, (CacheKey, Arc<IconPrototypeSet>)>;

        static CACHE: OnceLock<Mutex<CacheMap>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

        let canonical = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&canonical)?;
        let key: CacheKey = (canonical.clone(), meta.len(), meta.modified().ok());
        {
            let guard = cache
                .lock()
                .map_err(|e| VisionError::LockPoisoned(format!("icon_cls cache poisoned: {e}")))?;
            if let Some((existing_key, set)) = guard.get(&canonical)
                && *existing_key == key
            {
                return Ok(Arc::clone(set));
            }
        }
        let parsed = Arc::new(Self::load(&canonical)?);
        let mut guard = cache
            .lock()
            .map_err(|e| VisionError::LockPoisoned(format!("icon_cls cache poisoned: {e}")))?;
        guard.insert(canonical, (key, Arc::clone(&parsed)));
        Ok(parsed)
    }

    pub fn len(&self) -> usize {
        self.prototypes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prototypes.is_empty()
    }

    /// Embedding dimension (`None` for an empty set).
    pub fn dim(&self) -> Option<usize> {
        self.prototypes.first().map(|p| p.embedding.len())
    }

    /// Returns `true` when this prototype bank is safe to match against DINOv2-small
    /// (`visual.onnx`) CLS embeddings: non-empty, matching [`ICON_CLS_EMBED_DIM`], and not
    /// generated by an incompatible encoder such as [`PROTOTYPE_ENCODER_PROCEDURAL`].
    pub fn is_compatible_with_dinov2(&self) -> bool {
        if self.is_empty() || self.dim() != Some(ICON_CLS_EMBED_DIM) {
            return false;
        }
        match self.encoder.as_deref() {
            Some(enc) => enc == PROTOTYPE_ENCODER_DINOV2,
            None => true,
        }
    }
}

/// Crop `bbox` (expanded by `pad_ratio` of its width / height on every side and clamped to the
/// image), pad it to a square with the [`border_median_rgb`] colour, and resize to
/// `target_size x target_size`. A degenerate box yields a mid-grey square.
pub fn prepare_icon_cls_crop(
    img: &RgbImage,
    bbox: BBox,
    pad_ratio: f32,
    target_size: u32,
) -> RgbImage {
    let target = target_size.max(1);
    let (iw, ih) = (
        img.width().min(i32::MAX as u32) as i32,
        img.height().min(i32::MAX as u32) as i32,
    );
    let pad = if pad_ratio.is_finite() {
        pad_ratio.max(0.0)
    } else {
        0.0
    };
    let px = ((bbox.width as f32 * pad).round() as i32).clamp(0, iw.max(0));
    let py = ((bbox.height as f32 * pad).round() as i32).clamp(0, ih.max(0));
    let x1 = bbox.x.saturating_sub(px).clamp(0, iw);
    let y1 = bbox.y.saturating_sub(py).clamp(0, ih);
    let x2 = bbox.x2().saturating_add(px).clamp(0, iw);
    let y2 = bbox.y2().saturating_add(py).clamp(0, ih);
    if x2 <= x1 || y2 <= y1 {
        return RgbImage::from_pixel(target, target, image::Rgb([127, 127, 127]));
    }
    let crop = imageops::crop_imm(
        img,
        x1 as u32,
        y1 as u32,
        (x2 - x1) as u32,
        (y2 - y1) as u32,
    )
    .to_image();
    let side = crop.width().max(crop.height());
    let square = if crop.width() == crop.height() {
        crop
    } else {
        let fill = image::Rgb(border_median_rgb(&crop));
        let mut sq = RgbImage::from_pixel(side, side, fill);
        let ox = (side - crop.width()) / 2;
        let oy = (side - crop.height()) / 2;
        imageops::replace(&mut sq, &crop, i64::from(ox), i64::from(oy));
        sq
    };
    if square.width() == target {
        square
    } else {
        imageops::resize(&square, target, target, FilterType::Triangle)
    }
}

/// Convert a (square) crop to a contiguous `[1, 3, H, W]` `f32` tensor with ImageNet mean / std
/// normalization (DINOv2).
pub fn icon_cls_crop_to_nchw(crop: &RgbImage) -> Vec<f32> {
    let plane = (crop.width() * crop.height()) as usize;
    let mut out = vec![0.0f32; 3 * plane];
    for (i, px) in crop.pixels().enumerate() {
        for c in 0..3 {
            out[c * plane + i] = (f32::from(px.0[c]) / 255.0 - IMAGENET_MEAN[c]) / IMAGENET_STD[c];
        }
    }
    out
}

/// Pack a slice of icon crops into a contiguous `[B, 3, H, W]` `f32` NCHW tensor with
/// ImageNet normalization (resizing any crop whose dimensions differ from [`ICON_CLS_INPUT_SIZE`]).
pub fn pack_icon_cls_batch_nchw(crops: &[RgbImage]) -> Vec<f32> {
    let size = ICON_CLS_INPUT_SIZE;
    let per_crop = 3 * (size as usize) * (size as usize);
    let mut out = Vec::with_capacity(crops.len() * per_crop);
    for crop in crops {
        if crop.width() == size && crop.height() == size {
            out.extend_from_slice(&icon_cls_crop_to_nchw(crop));
        } else {
            let resized = imageops::resize(crop, size, size, FilterType::Triangle);
            out.extend_from_slice(&icon_cls_crop_to_nchw(&resized));
        }
    }
    out
}

/// Extract the CLS-token embedding from a DINOv2 `last_hidden_state` output (the first
/// [`ICON_CLS_EMBED_DIM`] floats). Returns `None` when the tensor is too short or the slice is
/// non-finite.
pub fn extract_cls_embedding(output: &[f32]) -> Option<Vec<f32>> {
    let cls = output.get(..ICON_CLS_EMBED_DIM)?;
    cls.iter().all(|v| v.is_finite()).then(|| cls.to_vec())
}

/// Extract per-item CLS-token embeddings from a batched DINOv2 output tensor across `[B, D]`,
/// `[B, T, D]`, or (when `batch_size == 1`) `[D]` / `[T, D]` shapes.
pub fn extract_cls_embeddings_batch(
    dims: &[usize],
    output: &[f32],
    batch_size: usize,
) -> Vec<Option<Vec<f32>>> {
    if batch_size == 0 {
        return Vec::new();
    }
    let stride = match dims {
        [b, d] if *b == batch_size && *d >= ICON_CLS_EMBED_DIM => *d,
        [b, t, d] if *b == batch_size && *t >= 1 && *d >= ICON_CLS_EMBED_DIM => {
            match t.checked_mul(*d) {
                Some(s) => s,
                None => return vec![None; batch_size],
            }
        }
        [d] if batch_size == 1 && *d >= ICON_CLS_EMBED_DIM => *d,
        [t, d] if batch_size == 1 && *t >= 1 && *d >= ICON_CLS_EMBED_DIM => {
            match t.checked_mul(*d) {
                Some(s) => s,
                None => return vec![None; batch_size],
            }
        }
        _ => return vec![None; batch_size],
    };

    let mut out = Vec::with_capacity(batch_size);
    for i in 0..batch_size {
        let emb = i
            .checked_mul(stride)
            .and_then(|start| {
                start
                    .checked_add(ICON_CLS_EMBED_DIM)
                    .map(|end| (start, end))
            })
            .and_then(|(start, end)| output.get(start..end))
            .and_then(|cls| cls.iter().all(|v| v.is_finite()).then(|| cls.to_vec()));
        out.push(emb);
    }
    out
}

/// Run batched crop embedding in chunks of up to `max_batch` crops, automatically falling back to
/// `batch = 1` for the remainder of the call if a multi-crop chunk fails (e.g. static `batch = 1`
/// ONNX models).
pub fn embed_crops_batch_with<F, E>(
    crops: &[RgbImage],
    max_batch: usize,
    mut run_chunk: F,
) -> Vec<Option<Vec<f32>>>
where
    F: FnMut(&[RgbImage]) -> Result<Vec<Option<Vec<f32>>>, E>,
{
    if crops.is_empty() {
        return Vec::new();
    }
    let chunk_size = max_batch.max(1);
    let mut out = Vec::with_capacity(crops.len());
    let mut force_batch_one = false;

    for chunk in crops.chunks(chunk_size) {
        if !force_batch_one && chunk.len() > 1 {
            if let Ok(mut res) = run_chunk(chunk)
                && res.len() == chunk.len()
            {
                out.append(&mut res);
                continue;
            }
            force_batch_one = true;
        }
        for crop in chunk {
            match run_chunk(std::slice::from_ref(crop)) {
                Ok(mut res) if res.len() == 1 => out.push(res.pop().flatten()),
                _ => out.push(None),
            }
        }
    }
    out
}

/// Embed a slice of icon crops using batched ONNX inference (`[B, 3, 224, 224]`, chunked up to
/// [`ICON_CLS_BATCH_SIZE`]) with automatic `batch = 1` fallback for static-batch models.
#[cfg(feature = "onnx")]
pub fn embed_crops_batch(
    session: &std::sync::Mutex<ort::session::Session>,
    crops: &[RgbImage],
) -> Vec<Option<Vec<f32>>> {
    embed_crops_batch_with(crops, ICON_CLS_BATCH_SIZE, |chunk| {
        let size = ICON_CLS_INPUT_SIZE as usize;
        let data = pack_icon_cls_batch_nchw(chunk);
        let (dims, out) = crate::onnx_ocr::run_f32(session, [chunk.len(), 3, size, size], data)?;
        Ok::<_, VisionError>(extract_cls_embeddings_batch(&dims, &out, chunk.len()))
    })
}

/// Canonical UI icon taxonomy (lower-snake labels). Detector / prototype labels are folded onto
/// these via [`canonical_icon_label`] so synonyms (`hamburger` / `menu`, `gear` / `settings`,
/// `magnifier` / `search`, ...) are treated as the same concept.
pub const ICON_TAXONOMY: [&str; 31] = [
    "search",
    "back",
    "forward",
    "close",
    "menu",
    "share",
    "settings",
    "cart",
    "mic",
    "camera",
    "check",
    "bell",
    "send",
    "trash",
    "edit",
    "lock",
    "play",
    "pause",
    "home",
    "refresh",
    "plus",
    "minus",
    "filter",
    "bookmark",
    "star",
    "heart",
    "chevron_left",
    "chevron_right",
    "chevron_down",
    "more_vert",
    "more_horiz",
];

/// `(alias, canonical)` pairs. Aliases are compared after [`normalize_icon_label`].
const ICON_ALIASES: &[(&str, &str)] = &[
    ("hamburger", "menu"),
    ("drawer", "menu"),
    ("navigation_menu", "menu"),
    ("nav_menu", "menu"),
    ("magnifier", "search"),
    ("magnifying_glass", "search"),
    ("find", "search"),
    ("arrow_back", "back"),
    ("navigate_back", "back"),
    ("left_arrow", "back"),
    ("arrow_forward", "forward"),
    ("navigate_next", "forward"),
    ("right_arrow", "forward"),
    ("x", "close"),
    ("cancel", "close"),
    ("dismiss", "close"),
    ("clear", "close"),
    ("gear", "settings"),
    ("cog", "settings"),
    ("preferences", "settings"),
    ("options", "settings"),
    ("shopping_cart", "cart"),
    ("shopping_basket", "cart"),
    ("basket", "cart"),
    ("bag", "cart"),
    ("microphone", "mic"),
    ("voice", "mic"),
    ("photo_camera", "camera"),
    ("tick", "check"),
    ("done", "check"),
    ("checkmark", "check"),
    ("notification", "bell"),
    ("notifications", "bell"),
    ("alert", "bell"),
    ("paper_plane", "send"),
    ("submit", "send"),
    ("delete", "trash"),
    ("bin", "trash"),
    ("remove", "trash"),
    ("pencil", "edit"),
    ("compose", "edit"),
    ("create", "edit"),
    ("padlock", "lock"),
    ("locked", "lock"),
    ("resume", "play"),
    ("reload", "refresh"),
    ("sync", "refresh"),
    ("rotate", "refresh"),
    ("add", "plus"),
    ("new", "plus"),
    ("funnel", "filter"),
    ("tune", "filter"),
    ("save", "bookmark"),
    ("favorite", "heart"),
    ("favourite", "heart"),
    ("like", "heart"),
    ("kebab", "more_vert"),
    ("overflow", "more_vert"),
    ("more", "more_vert"),
    ("meatballs", "more_horiz"),
    ("ellipsis", "more_horiz"),
    ("expand_more", "chevron_down"),
    ("dropdown", "chevron_down"),
    ("keyboard_arrow_left", "chevron_left"),
    ("keyboard_arrow_right", "chevron_right"),
];

/// Lower-case, trim, drop low-confidence `?` suffixes, and fold separators to `_`.
pub fn normalize_icon_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    let mut last_sep = true;
    for c in label.trim().trim_end_matches('?').trim().chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            last_sep = false;
        } else if !last_sep {
            out.push('_');
            last_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Fold a (possibly `?`-suffixed, aliased, mixed-case) icon label onto the canonical taxonomy.
/// Labels outside the taxonomy are returned normalized but otherwise unchanged.
pub fn canonical_icon_label(label: &str) -> String {
    let norm = normalize_icon_label(label);
    ICON_ALIASES
        .iter()
        .find(|(alias, _)| *alias == norm)
        .map_or(norm, |(_, canon)| (*canon).to_string())
}

/// `true` when both labels denote the same canonical icon concept (`"menu"` ~ `"hamburger?"`).
/// Empty labels never match.
pub fn icon_labels_equivalent(a: &str, b: &str) -> bool {
    let (ca, cb) = (canonical_icon_label(a), canonical_icon_label(b));
    !ca.is_empty() && ca == cb
}

fn is_reject_label(label: &str) -> bool {
    label.starts_with(REJECT_PREFIX)
}

/// Concept key of a prototype label: reject labels stay distinct, everything else is canonical.
fn concept_key(label: &str) -> String {
    if is_reject_label(label) {
        label.to_string()
    } else {
        canonical_icon_label(label)
    }
}

/// Match an image embedding against the prototype bank.
///
/// The best prototype (over *all* prototypes, including `__reject*` negatives) must reach
/// `min_sim` cosine similarity and lead the best prototype of a different label by `min_margin`.
/// A best match on a `__reject*` label, an embedding of the wrong dimension, or a zero /
/// non-finite embedding yields `None`. Returns the label and its cosine similarity.
pub fn match_icon_embedding(
    embedding: &[f32],
    prototypes: &IconPrototypeSet,
    min_sim: f32,
    min_margin: f32,
) -> Option<(String, f32)> {
    let query = l2_normalize(embedding)?;
    if prototypes.dim()? != query.len() {
        return None;
    }
    let sims: Vec<(&str, f32)> = prototypes
        .prototypes
        .iter()
        .map(|p| {
            let dot: f32 = p.embedding.iter().zip(&query).map(|(a, b)| a * b).sum();
            (p.label.as_str(), dot)
        })
        .collect();
    // Deterministic best: highest similarity, ties broken by the lexicographically smallest label
    // (independent of prototype file order).
    let (best_label, best_sim) = sims
        .iter()
        .copied()
        .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(a.0)))
        .filter(|(l, _)| !is_reject_label(l))?;
    if best_sim < min_sim {
        return None;
    }
    // Synonym prototypes (`menu` vs `hamburger`) are the same concept, so they must not shrink
    // the margin against each other; only genuinely different concepts count.
    let best_concept = concept_key(best_label);
    let second = sims
        .iter()
        .filter(|(l, _)| concept_key(l) != best_concept)
        .map(|(_, s)| *s)
        .fold(f32::NEG_INFINITY, f32::max);
    if second.is_finite() && best_sim - second < min_margin {
        return None;
    }
    Some((best_label.to_string(), best_sim))
}

/// `true` when the label is a generic detector placeholder that the classifier may rename:
/// empty, `ICON` (any case), `icon_N` / `icon_cK_N`.
pub fn is_generic_icon_label(label: &str) -> bool {
    let t = label.trim();
    t.is_empty() || t.eq_ignore_ascii_case("icon") || t.to_ascii_lowercase().starts_with("icon_")
}

fn is_classifiable(el: &UiElement) -> bool {
    (el.role.is_empty() || el.role.eq_ignore_ascii_case("icon")) && is_generic_icon_label(&el.label)
}

/// Core of [`classify_remaining_icons`] with an injectable embedder (used by tests and by the
/// ONNX path). Every element whose label is generic (see [`is_generic_icon_label`]) and whose
/// role is `icon` (or empty) is cropped, embedded and matched; matches rename the element.
/// Returns the number of renamed elements.
pub fn classify_icons_with<F>(
    img: &RgbImage,
    elements: &mut [UiElement],
    prototypes: &IconPrototypeSet,
    mut embed: F,
) -> usize
where
    F: FnMut(&RgbImage) -> Option<Vec<f32>>,
{
    let mut renamed = 0usize;
    let mut processed = 0usize;
    for el in elements.iter_mut() {
        if processed >= ICON_CLS_MAX_ICONS {
            break;
        }
        if !is_classifiable(el) {
            continue;
        }
        processed += 1;
        let crop = prepare_icon_cls_crop(img, el.bounds, ICON_CLS_PAD_RATIO, ICON_CLS_INPUT_SIZE);
        let Some(emb) = embed(&crop) else {
            continue;
        };
        if let Some((label, _sim)) =
            match_icon_embedding(&emb, prototypes, ICON_CLS_MIN_SIM, ICON_CLS_MIN_MARGIN)
        {
            el.label = label;
            renamed += 1;
        }
    }
    renamed
}

/// `true` when both `icon_cls/visual.onnx` and `icon_cls/icon_prototypes.json` exist.
pub fn icon_cls_models_ready(model_dir: Option<&Path>) -> bool {
    let dir = resolve_model_dir(model_dir);
    dir.join(ICON_CLS_VISUAL_FILENAME).is_file() && dir.join(ICON_CLS_PROTOTYPES_FILENAME).is_file()
}

/// Core of [`classify_remaining_icons`]: if `prototypes` is compatible with DINOv2
/// ([`IconPrototypeSet::is_compatible_with_dinov2`]), runs `embed` on remaining generic icons and
/// matches against `prototypes`; otherwise skips DINOv2 cosine matching (preventing cross-space
/// mismatches against e.g. [`PROTOTYPE_ENCODER_PROCEDURAL`]) and falls back to [`crate::icon_heur`]
/// for any remaining generic icons.
pub fn classify_remaining_icons_with_dinov2<F>(
    img: &RgbImage,
    elements: &mut [UiElement],
    prototypes: Option<&IconPrototypeSet>,
    embed: F,
) -> usize
where
    F: FnMut(&RgbImage) -> Option<Vec<f32>>,
{
    if !elements.iter().any(is_classifiable) {
        return 0;
    }

    let mut renamed = 0usize;
    if let Some(prototypes) = prototypes
        && prototypes.is_compatible_with_dinov2()
    {
        renamed += classify_icons_with(img, elements, prototypes, embed);
    }

    if elements.iter().any(is_classifiable) {
        renamed += crate::icon_heur::classify_generic_icons_heuristic(img, elements);
    }

    renamed
}

/// Rename generic icons (`ICON`, `icon_N`) using the lazily loaded DINOv2-small classifier,
/// falling back to the zero-download procedural icon heuristic ([`crate::icon_heur`]) for any
/// icons that remain generic or when `--features onnx` / model weights are absent.
///
/// Prototype banks tagged with an incompatible encoder (such as [`PROTOTYPE_ENCODER_PROCEDURAL`])
/// are skipped to prevent cross-space cosine-similarity false positives.
///
/// Returns the number of renamed elements. ONNX load / inference failures are swallowed so
/// classification remains a best-effort refinement, never a hard error.
pub fn classify_remaining_icons(
    img: &RgbImage,
    elements: &mut [UiElement],
    model_dir: Option<&Path>,
) -> usize {
    if !elements.iter().any(is_classifiable) {
        return 0;
    }

    #[cfg(not(feature = "onnx"))]
    {
        let _ = model_dir;
        crate::icon_heur::classify_generic_icons_heuristic(img, elements)
    }

    #[cfg(feature = "onnx")]
    {
        if icon_cls_models_ready(model_dir) {
            let dir = resolve_model_dir(model_dir);
            if let Ok(prototypes) =
                IconPrototypeSet::load_cached(&dir.join(ICON_CLS_PROTOTYPES_FILENAME))
                && prototypes.is_compatible_with_dinov2()
                && let Ok(session) =
                    crate::onnx_ocr::load_session(&dir.join(ICON_CLS_VISUAL_FILENAME))
            {
                let mut indices = Vec::new();
                let mut crops = Vec::new();
                for (idx, el) in elements.iter().enumerate() {
                    if crops.len() >= ICON_CLS_MAX_ICONS {
                        break;
                    }
                    if !is_classifiable(el) {
                        continue;
                    }
                    indices.push(idx);
                    crops.push(prepare_icon_cls_crop(
                        img,
                        el.bounds,
                        ICON_CLS_PAD_RATIO,
                        ICON_CLS_INPUT_SIZE,
                    ));
                }

                let mut renamed = 0usize;
                let embeddings = embed_crops_batch(&session, &crops);
                for (idx, emb_opt) in indices.into_iter().zip(embeddings) {
                    let Some(emb) = emb_opt else {
                        continue;
                    };
                    if let Some((label, _sim)) = match_icon_embedding(
                        &emb,
                        &prototypes,
                        ICON_CLS_MIN_SIM,
                        ICON_CLS_MIN_MARGIN,
                    ) {
                        elements[idx].label = label;
                        renamed += 1;
                    }
                }
                if elements.iter().any(is_classifiable) {
                    renamed += crate::icon_heur::classify_generic_icons_heuristic(img, elements);
                }
                return renamed;
            }
        }

        crate::icon_heur::classify_generic_icons_heuristic(img, elements)
    }
}

/// Embed a batch of `(label, crop)` pairs using `icon_cls/visual.onnx` when compiled with
/// `--features onnx`, the ONNX Runtime shared library is available, and `icon_cls/visual.onnx`
/// exists under `model_dir`. Returns `None` when ONNX embedding is unavailable so callers can fall
/// back cleanly to procedural descriptors.
pub fn embed_prototype_crops(
    model_dir: Option<&Path>,
    crops: &[(String, RgbImage)],
) -> Option<Vec<IconPrototype>> {
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (model_dir, crops);
        None
    }

    #[cfg(feature = "onnx")]
    {
        let dir = resolve_model_dir(model_dir);
        let visual_path = dir.join(ICON_CLS_VISUAL_FILENAME);
        if !visual_path.is_file() || !crate::ort_runtime::ort_runtime_available() {
            return None;
        }
        let session = crate::onnx_ocr::load_session(&visual_path).ok()?;
        let crop_imgs: Vec<RgbImage> = crops.iter().map(|(_, c)| c.clone()).collect();
        let embeddings = embed_crops_batch(&session, &crop_imgs);
        let mut prototypes = Vec::with_capacity(crops.len());
        for ((label, _), emb_opt) in crops.iter().zip(embeddings) {
            let emb = emb_opt?;
            let norm = l2_normalize(&emb)?;
            prototypes.push(IconPrototype {
                label: label.clone(),
                embedding: norm,
            });
        }
        Some(prototypes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    fn set(entries: &[(&str, &[f32])]) -> IconPrototypeSet {
        let json = serde_json::json!({
            "prototypes": entries
                .iter()
                .map(|(l, e)| serde_json::json!({"label": l, "embedding": e}))
                .collect::<Vec<_>>()
        });
        IconPrototypeSet::from_json_str(&json.to_string()).unwrap()
    }

    fn icon(label: &str, b: BBox) -> UiElement {
        UiElement {
            element_ref: "@e1".into(),
            label: label.into(),
            role: "icon".into(),
            source: "onnx".into(),
            bounds: b,
            center: b.center(),
            resource_id: None,
            package: None,
            clickable: true,
            enabled: true,
            confidence: Some(0.9),
            focused: false,
            selected: false,
            checked: false,
        }
    }

    #[test]
    fn parses_array_and_map_formats_and_normalizes() {
        let a = IconPrototypeSet::from_json_str(
            r#"{"prototypes":[{"label":"search","embedding":[3.0,4.0]},
                              {"label":"zero","embedding":[0.0,0.0]},
                              {"label":" ","embedding":[1.0,0.0]}]}"#,
        )
        .unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a.dim(), Some(2));
        let e = &a.prototypes[0].embedding;
        assert!((e[0] - 0.6).abs() < 1e-6 && (e[1] - 0.8).abs() < 1e-6);

        let m = IconPrototypeSet::from_json_str(
            r#"{"prototypes":{"home":[0.0,2.0],"back":[[1.0,0.0],[0.0,1.0]]}}"#,
        )
        .unwrap();
        assert_eq!(m.len(), 3);
        let bare = IconPrototypeSet::from_json_str(r#"{"menu":[1.0,1.0]}"#).unwrap();
        assert_eq!(bare.len(), 1);
        assert!((bare.prototypes[0].embedding[0] - std::f32::consts::FRAC_1_SQRT_2).abs() < 1e-6);

        assert!(IconPrototypeSet::from_json_str("not json").is_err());
        assert!(IconPrototypeSet::from_json_str("3").is_err());
        assert!(
            IconPrototypeSet::from_json_str(r#"{"a":[1.0,0.0],"b":[1.0,0.0,0.0]}"#).is_err(),
            "dimension mismatch"
        );
        assert!(IconPrototypeSet::from_json_str("{}").unwrap().is_empty());
    }

    #[test]
    fn match_requires_similarity_margin_and_rejects_negatives() {
        let p = set(&[
            ("search", &[1.0, 0.0, 0.0]),
            ("home", &[0.0, 1.0, 0.0]),
            ("__reject_text", &[0.0, 0.0, 1.0]),
        ]);
        let (l, s) = match_icon_embedding(&[2.0, 0.1, 0.0], &p, 0.25, 0.025).unwrap();
        assert_eq!(l, "search");
        assert!(s > 0.99);
        // Ambiguous: equidistant from search and home -> margin fails.
        assert!(match_icon_embedding(&[1.0, 1.0, 0.0], &p, 0.25, 0.025).is_none());
        // Closest to a reject prototype -> None.
        assert!(match_icon_embedding(&[0.1, 0.1, 1.0], &p, 0.25, 0.025).is_none());
        // Low similarity to everything.
        let q = set(&[("a", &[1.0, 0.0, 0.0, 0.0]), ("b", &[0.0, 1.0, 0.0, 0.0])]);
        assert!(match_icon_embedding(&[0.1, 0.0, 1.0, 1.0], &q, 0.25, 0.025).is_none());
        // Wrong dimension, zero vector, empty set.
        assert!(match_icon_embedding(&[1.0, 0.0], &p, 0.25, 0.025).is_none());
        assert!(match_icon_embedding(&[0.0, 0.0, 0.0], &p, 0.25, 0.025).is_none());
        assert!(match_icon_embedding(&[1.0], &IconPrototypeSet::default(), 0.25, 0.025).is_none());
        // A single label has no competitor, so the margin check passes.
        let one = set(&[("only", &[1.0, 0.0])]);
        assert_eq!(
            match_icon_embedding(&[1.0, 0.2], &one, 0.25, 0.025)
                .unwrap()
                .0,
            "only"
        );
    }

    #[test]
    fn crop_is_square_padded_with_border_median_and_clamped() {
        // White background with a black 10x4 bar in the middle.
        let mut img = RgbImage::from_pixel(100, 100, Rgb([255, 255, 255]));
        for x in 40..50 {
            for y in 50..54 {
                img.put_pixel(x, y, Rgb([0, 0, 0]));
            }
        }
        let crop = prepare_icon_cls_crop(&img, BBox::new(40, 50, 10, 4), 0.15, 64);
        assert_eq!(crop.dimensions(), (64, 64));
        // Wide crop is padded top/bottom with the white border median.
        assert_eq!(crop.get_pixel(32, 0).0, [255, 255, 255]);
        assert_eq!(crop.get_pixel(32, 63).0, [255, 255, 255]);
        assert!(
            crop.get_pixel(32, 32).0[0] < 128,
            "bar visible in the middle"
        );

        // Box at the image edge is clamped; fully outside box gives a grey square.
        assert_eq!(
            prepare_icon_cls_crop(&img, BBox::new(-20, -20, 30, 30), 0.15, 32).dimensions(),
            (32, 32)
        );
        let grey = prepare_icon_cls_crop(&img, BBox::new(500, 500, 10, 10), 0.15, 16);
        assert_eq!(grey.get_pixel(3, 3).0, [127, 127, 127]);
    }

    #[test]
    fn nchw_uses_imagenet_normalization() {
        let crop = RgbImage::from_pixel(2, 2, Rgb([255, 0, 128]));
        let t = icon_cls_crop_to_nchw(&crop);
        assert_eq!(t.len(), 12);
        assert!((t[0] - (1.0 - 0.485) / 0.229).abs() < 1e-5);
        assert!((t[4] - (0.0 - 0.456) / 0.224).abs() < 1e-5);
        assert_eq!(ICON_CLS_INPUT_SIZE, 224);
    }

    #[test]
    fn cls_embedding_is_first_384_floats() {
        let out: Vec<f32> = (0..257 * 384).map(|i| i as f32).collect();
        let cls = extract_cls_embedding(&out).unwrap();
        assert_eq!(cls.len(), ICON_CLS_EMBED_DIM);
        assert_eq!(cls[0], 0.0);
        assert_eq!(cls[383], 383.0);
        assert!(extract_cls_embedding(&out[..100]).is_none());
        let mut bad = out;
        bad[5] = f32::NAN;
        assert!(extract_cls_embedding(&bad).is_none());
    }

    #[test]
    fn classify_with_embedder_renames_only_generic_icons() {
        let img = RgbImage::from_pixel(200, 200, Rgb([240, 240, 240]));
        let protos = set(&[("search", &[1.0, 0.0]), ("home", &[0.0, 1.0])]);
        let mut els = vec![
            icon("icon_1", BBox::new(10, 10, 30, 30)),
            icon("ICON", BBox::new(60, 10, 30, 30)),
            icon("Settings", BBox::new(110, 10, 30, 30)),
            icon("icon_c2_4", BBox::new(150, 10, 30, 30)),
        ];
        let mut call = 0;
        let n = classify_icons_with(&img, &mut els, &protos, |_| {
            call += 1;
            match call {
                1 => Some(vec![1.0, 0.0]),
                2 => Some(vec![0.0, 1.0]),
                _ => None,
            }
        });
        assert_eq!(n, 2);
        assert_eq!(els[0].label, "search");
        assert_eq!(els[1].label, "home");
        assert_eq!(els[2].label, "Settings");
        assert_eq!(els[3].label, "icon_c2_4", "embedder returned None");
    }

    #[test]
    fn classify_remaining_icons_is_noop_without_models() {
        let dir = tempfile::tempdir().unwrap();
        let img = RgbImage::from_pixel(64, 64, Rgb([10, 10, 10]));
        let mut els = vec![icon("icon_1", BBox::new(8, 8, 16, 16))];
        assert!(!icon_cls_models_ready(Some(dir.path())));
        assert_eq!(
            classify_remaining_icons(&img, &mut els, Some(dir.path())),
            0
        );
        assert_eq!(els[0].label, "icon_1");
        assert_eq!(classify_remaining_icons(&img, &mut [], Some(dir.path())), 0);

        // Present-but-invalid files must also be a safe no-op.
        std::fs::create_dir_all(dir.path().join("icon_cls")).unwrap();
        std::fs::write(dir.path().join(ICON_CLS_VISUAL_FILENAME), b"not onnx").unwrap();
        std::fs::write(dir.path().join(ICON_CLS_PROTOTYPES_FILENAME), b"{}").unwrap();
        assert!(icon_cls_models_ready(Some(dir.path())));
        assert_eq!(
            classify_remaining_icons(&img, &mut els, Some(dir.path())),
            0
        );
    }

    #[test]
    fn generic_label_detection() {
        for l in ["", "ICON", "icon", "icon_3", "Icon_c1_2", " icon_1 "] {
            assert!(is_generic_icon_label(l), "{l:?}");
        }
        for l in ["Search", "iconic", "아이콘"] {
            assert!(!is_generic_icon_label(l), "{l:?}");
        }
    }

    #[test]
    fn encoder_provenance_parses_and_gates_dinov2_compatibility() {
        let mut dino_emb = vec![0.0f32; ICON_CLS_EMBED_DIM];
        dino_emb[0] = 1.0;

        let dino_json = serde_json::json!({
            "encoder": PROTOTYPE_ENCODER_DINOV2,
            "prototypes": [{ "label": "search", "embedding": dino_emb }]
        });
        let dino_set = IconPrototypeSet::from_json_str(&dino_json.to_string()).unwrap();
        assert_eq!(dino_set.encoder.as_deref(), Some(PROTOTYPE_ENCODER_DINOV2));
        assert!(dino_set.is_compatible_with_dinov2());

        // Same 384-d dimension but tagged as procedural_luma_24x16 must be rejected for DINOv2.
        let proc_json = serde_json::json!({
            "encoder": PROTOTYPE_ENCODER_PROCEDURAL,
            "prototypes": [{ "label": "search", "embedding": dino_emb }]
        });
        let proc_set = IconPrototypeSet::from_json_str(&proc_json.to_string()).unwrap();
        assert_eq!(
            proc_set.encoder.as_deref(),
            Some(PROTOTYPE_ENCODER_PROCEDURAL)
        );
        assert_eq!(proc_set.dim(), Some(ICON_CLS_EMBED_DIM));
        assert!(!proc_set.is_compatible_with_dinov2());

        // Bare map with an encoder key skips the string field and preserves provenance.
        let bare = serde_json::json!({
            "encoder": PROTOTYPE_ENCODER_PROCEDURAL,
            "home": dino_emb,
        });
        let bare_set = IconPrototypeSet::from_json_str(&bare.to_string()).unwrap();
        assert_eq!(bare_set.len(), 1);
        assert_eq!(
            bare_set.encoder.as_deref(),
            Some(PROTOTYPE_ENCODER_PROCEDURAL)
        );
        assert!(!bare_set.is_compatible_with_dinov2());

        // Legacy untagged 384-d banks stay compatible, whereas wrong-dim DINOv2 banks do not.
        let legacy_json = serde_json::json!({
            "prototypes": [{ "label": "search", "embedding": dino_emb }]
        });
        let legacy_set = IconPrototypeSet::from_json_str(&legacy_json.to_string()).unwrap();
        assert_eq!(legacy_set.encoder, None);
        assert!(legacy_set.is_compatible_with_dinov2());

        let wrong_dim = serde_json::json!({
            "encoder": PROTOTYPE_ENCODER_DINOV2,
            "prototypes": [{ "label": "search", "embedding": [1.0, 0.0] }]
        });
        let wrong_dim_set = IconPrototypeSet::from_json_str(&wrong_dim.to_string()).unwrap();
        assert!(!wrong_dim_set.is_compatible_with_dinov2());

        // Direct serde round-trip preserves encoder & prototypes.
        let encoded = serde_json::to_string(&dino_set).unwrap();
        let decoded: IconPrototypeSet = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, dino_set);
    }

    #[test]
    fn procedural_prototypes_are_rejected_by_dinov2_and_fall_back_to_heuristic() {
        let dir = tempfile::tempdir().unwrap();
        let proto_path = dir.path().join(ICON_CLS_PROTOTYPES_FILENAME);
        let visual_path = dir.path().join(ICON_CLS_VISUAL_FILENAME);

        // Render a real "close" icon on a light screen.
        let light = [248u8, 248, 248];
        let dark = [30u8, 30, 34];
        let mut screen = RgbImage::from_pixel(300, 300, Rgb(light));
        let close_glyph =
            crate::icon_heur::render_procedural_glyph("close", 56, 1.0, dark, light).unwrap();
        imageops::replace(&mut screen, &close_glyph, 40, 40);

        // Adversarial 384-d procedural prototype that would get cosine=1.0 if matched by DINOv2.
        let mut trash_emb = vec![0.0f32; ICON_CLS_EMBED_DIM];
        trash_emb[0] = 1.0;
        let protos = vec![IconPrototype {
            label: "trash".into(),
            embedding: trash_emb.clone(),
        }];
        crate::icon_heur::write_prototypes_json_with_encoder(
            &proto_path,
            &protos,
            PROTOTYPE_ENCODER_PROCEDURAL,
        )
        .unwrap();
        std::fs::write(&visual_path, b"not onnx").unwrap();

        let loaded = IconPrototypeSet::load(&proto_path).unwrap();
        assert_eq!(
            loaded.encoder.as_deref(),
            Some(PROTOTYPE_ENCODER_PROCEDURAL)
        );
        assert!(!loaded.is_compatible_with_dinov2());

        // 1) Injected DINOv2 embedder must NOT be called against procedural_luma_24x16 prototypes,
        //    preventing a false-positive "trash" match and cleanly falling back to "close?".
        let mut els_proc = vec![icon("icon_1", BBox::new(40, 40, 56, 56))];
        let mut embed_called = false;
        let renamed_proc =
            classify_remaining_icons_with_dinov2(&screen, &mut els_proc, Some(&loaded), |_| {
                embed_called = true;
                Some(trash_emb.clone())
            });
        assert!(!embed_called, "procedural prototypes must bypass DINOv2");
        assert_eq!(renamed_proc, 1);
        assert_eq!(els_proc[0].label, "close?");

        // 2) Full `classify_remaining_icons` path with dummy visual.onnx + procedural prototypes
        //    also falls back cleanly to heuristic without false positives.
        let mut els_fs = vec![icon("icon_1", BBox::new(40, 40, 56, 56))];
        let renamed_fs = classify_remaining_icons(&screen, &mut els_fs, Some(dir.path()));
        assert_eq!(renamed_fs, 1);
        assert_eq!(els_fs[0].label, "close?");

        // 3) Contrast: when tagged with PROTOTYPE_ENCODER_DINOV2, DINOv2 matching runs normally.
        crate::icon_heur::write_prototypes_json_with_encoder(
            &proto_path,
            &protos,
            PROTOTYPE_ENCODER_DINOV2,
        )
        .unwrap();
        let dino_loaded = IconPrototypeSet::load(&proto_path).unwrap();
        assert!(dino_loaded.is_compatible_with_dinov2());
        let mut els_dino = vec![icon("icon_1", BBox::new(40, 40, 56, 56))];
        let mut dino_embed_called = false;
        let renamed_dino = classify_remaining_icons_with_dinov2(
            &screen,
            &mut els_dino,
            Some(&dino_loaded),
            |_| {
                dino_embed_called = true;
                Some(trash_emb.clone())
            },
        );
        assert!(dino_embed_called);
        assert_eq!(renamed_dino, 1);
        assert_eq!(els_dino[0].label, "trash");
    }

    #[test]
    fn batch_tensor_packing_and_output_slicing_across_2d_and_3d_shapes() {
        let size = ICON_CLS_INPUT_SIZE as usize;
        let per_crop = 3 * size * size;
        let c0 = RgbImage::from_pixel(16, 16, Rgb([10, 20, 30]));
        let c1 = RgbImage::from_pixel(
            ICON_CLS_INPUT_SIZE,
            ICON_CLS_INPUT_SIZE,
            Rgb([200, 100, 50]),
        );
        let packed = pack_icon_cls_batch_nchw(&[c0.clone(), c1.clone()]);
        assert_eq!(packed.len(), 2 * per_crop);
        // Second crop in batch matches standalone NCHW packing exactly.
        assert_eq!(&packed[per_crop..], icon_cls_crop_to_nchw(&c1).as_slice());

        // [B, D] shape (e.g. [2, 384])
        let mut flat_2d = vec![0.0f32; 2 * ICON_CLS_EMBED_DIM];
        flat_2d[0] = 1.25;
        flat_2d[ICON_CLS_EMBED_DIM + 7] = 2.5;
        let out_2d = extract_cls_embeddings_batch(&[2, ICON_CLS_EMBED_DIM], &flat_2d, 2);
        assert_eq!(out_2d.len(), 2);
        assert_eq!(out_2d[0].as_ref().unwrap()[0], 1.25);
        assert_eq!(out_2d[1].as_ref().unwrap()[7], 2.5);

        // [B, T, D] shape (e.g. [2, 5, 384] where token 0 per item is CLS)
        let tokens = 5;
        let stride = tokens * ICON_CLS_EMBED_DIM;
        let mut flat_3d = vec![0.0f32; 2 * stride];
        flat_3d[3] = 3.5;
        flat_3d[stride + 11] = 4.75;
        // Non-CLS token NaN must not invalidate CLS token extraction.
        flat_3d[ICON_CLS_EMBED_DIM] = f32::NAN;
        let out_3d = extract_cls_embeddings_batch(&[2, tokens, ICON_CLS_EMBED_DIM], &flat_3d, 2);
        assert_eq!(out_3d.len(), 2);
        assert_eq!(out_3d[0].as_ref().unwrap()[3], 3.5);
        assert_eq!(out_3d[1].as_ref().unwrap()[11], 4.75);

        // Non-finite CLS embedding yields None for that item without affecting others.
        flat_3d[0] = f32::NAN;
        let out_nan = extract_cls_embeddings_batch(&[2, tokens, ICON_CLS_EMBED_DIM], &flat_3d, 2);
        assert!(out_nan[0].is_none());
        assert_eq!(out_nan[1].as_ref().unwrap()[11], 4.75);
    }

    #[test]
    fn embed_crops_batch_with_chunks_and_falls_back_to_batch_one() {
        let crops: Vec<RgbImage> = (0..5)
            .map(|i| RgbImage::from_pixel(8, 8, Rgb([i as u8, 0, 0])))
            .collect();

        // 1) Batched path: 5 crops with chunk_size=2 -> calls with sizes [2, 2, 1].
        let mut seen_batches = Vec::new();
        let batched = embed_crops_batch_with(&crops, 2, |chunk| {
            seen_batches.push(chunk.len());
            Ok::<_, ()>(
                chunk
                    .iter()
                    .map(|c| Some(vec![f32::from(c.get_pixel(0, 0).0[0])]))
                    .collect(),
            )
        });
        assert_eq!(seen_batches, vec![2, 2, 1]);
        assert_eq!(
            batched,
            vec![
                Some(vec![0.0]),
                Some(vec![1.0]),
                Some(vec![2.0]),
                Some(vec![3.0]),
                Some(vec![4.0]),
            ]
        );

        // 2) Static batch=1 fallback: multi-crop call fails once, then stays at batch=1.
        let mut fallback_batches = Vec::new();
        let fallback = embed_crops_batch_with(&crops, 3, |chunk| {
            fallback_batches.push(chunk.len());
            if chunk.len() > 1 {
                return Err("static batch=1");
            }
            Ok(vec![Some(vec![f32::from(chunk[0].get_pixel(0, 0).0[0])])])
        });
        assert_eq!(fallback_batches, vec![3, 1, 1, 1, 1, 1]);
        assert_eq!(fallback, batched);
    }

    #[test]
    fn load_cached_reuses_arc_and_invalidates_on_file_update() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icon_prototypes.json");
        std::fs::write(
            &path,
            r#"{"encoder":"dinov2-small","prototypes":[{"label":"search","embedding":[3.0,4.0]}]}"#,
        )
        .unwrap();

        let first = IconPrototypeSet::load_cached(&path).unwrap();
        let second = IconPrototypeSet::load_cached(&path).unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "unchanged file must hit in-memory prototype cache"
        );
        assert_eq!(first.prototypes[0].label, "search");

        // Replacing the file with different length invalidates the cache key.
        std::fs::write(
            &path,
            r#"{"encoder":"dinov2-small","prototypes":[{"label":"settings","embedding":[1.0,0.0]},{"label":"home","embedding":[0.0,1.0]}]}"#,
        )
        .unwrap();
        let third = IconPrototypeSet::load_cached(&path).unwrap();
        assert!(
            !Arc::ptr_eq(&second, &third),
            "updated prototype file must invalidate cache entry"
        );
        assert_eq!(third.len(), 2);
        assert_eq!(third.prototypes[0].label, "settings");
    }

    #[test]
    fn prototype_json_rejects_garbage_and_dim_mismatch() {
        for bad in ["", "not json", "123", "\"x\"", "null", "{\"a\":[1,0],\"b\":[1,0,0]}", "{\"prototypes\":{\"a\":[1,\"x\"]}}", "{\"a\":[NaN]}"] {
            let _ = IconPrototypeSet::from_json_str(bad);
        }
        assert!(IconPrototypeSet::from_json_str("not json").is_err());
        assert!(IconPrototypeSet::from_json_str("123").is_err());
        assert!(IconPrototypeSet::from_json_str("{\"a\":[1.0,0.0],\"b\":[1.0]}").is_err());
        assert!(IconPrototypeSet::from_json_str("{}").unwrap().is_empty());
        assert!(IconPrototypeSet::from_json_str("{\"emoji 😀\":[1.0,0.0]}").is_ok());
        assert!(IconPrototypeSet::from_json_str("{\"\":[1.0]}").unwrap().is_empty());
    }

    #[test]
    fn crop_handles_huge_pad_and_bounds() {
        let img = image::RgbImage::from_pixel(32, 32, image::Rgb([200, 200, 200]));
        for (b, pad) in [(BBox::new(i32::MAX, i32::MAX, i32::MAX, i32::MAX), 1e30f32), (BBox::new(i32::MIN, i32::MIN, 10, 10), f32::NAN), (BBox::new(0, 0, 10, 10), f32::INFINITY), (BBox::new(-5, -5, 10, 10), -1.0)] {
            let c = prepare_icon_cls_crop(&img, b, pad, 16);
            assert_eq!(c.dimensions(), (16, 16));
        }
    }
}
