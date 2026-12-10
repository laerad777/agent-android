//! Pure-Rust vision, OCR, hybrid AX+Vision fusion, Cobalt `#3A5CFF` Set-of-Mark,
//! 4-orientation coordinate transforms, Myers AX diff, coordinated PII screenshot masking,
//! and pure-Rust template/color matchers for `agent-android`.
//!
//! `unsafe` is forbidden everywhere except the two Apple Vision Objective-C calls in
//! `ocr::extract_macos_vision` (macOS only), which carry an explicit `#[allow(unsafe_code)]`.
#![cfg_attr(not(target_os = "macos"), forbid(unsafe_code))]
#![cfg_attr(target_os = "macos", deny(unsafe_code))]

pub mod budget;
pub mod coordinates;
pub mod dag;
pub mod diff;
pub mod error;
pub mod feature_match;
pub mod fusion;
pub mod guards;
pub mod icon_cls;
pub mod icon_heur;
pub mod matcher;
pub mod ocr;
pub mod onnx_ocr;
pub mod onnx_vision;
pub mod ort_runtime;
pub mod quality;
pub mod redact;
pub mod som;
pub mod wireframe;

pub use budget::{
    BudgetedImage, ImageBudgetConfig, MIN_IMAGE_BUDGET_BYTES, base64_len, enforce_image_budget,
};
pub use coordinates::{
    CoordinateSpace, ScreenDimensions, logical_to_physical_point, physical_to_logical_point,
};
pub use dag::{
    DagAction, DagCommand, DagExecutionStep, DagFrame, DagFrameDriver, DagLoopOptions,
    DagLoopOutcome, DagLoopResult, DagRunResult, DagTraceEntry, RecognitionSpec, RoiInheritance,
    VisionDag, VisionNode, execute_vision_dag, execute_vision_dag_loop,
};
pub use diff::{
    CHROME_BOTTOM_RATIO, CHROME_TOP_RATIO, ObservationDiff, SYSTEMUI_PACKAGE,
    canonical_element_key, diff_elements, diff_elements_ignoring_chrome, filter_systemui_chrome,
    frame_diff_ratio, is_systemui_chrome, structural_skeleton_equal,
    structural_skeleton_equal_ignoring_chrome, structural_skeleton_key,
};
pub use error::{VisionError, VisionResult};
pub use feature_match::{
    FeatureMatch, FeatureMatchOptions, match_feature_png, match_features_multi_png,
};
pub use fusion::{
    CacheKey, CacheStats, ObservationDeltaCache, enrich_vision_elements_with_ax,
    fuse_text_and_icons, is_counter_badge, row_anchor_ys,
};
pub use guards::{is_blank_rgb24, is_blank_screenshot, visual_top_banner_hint};
pub use icon_cls::{
    ICON_CLS_EMBED_DIM, ICON_CLS_INPUT_SIZE, ICON_CLS_MAX_ICONS, ICON_CLS_MIN_MARGIN,
    ICON_CLS_MIN_SIM, ICON_CLS_PAD_RATIO, ICON_CLS_PROTOTYPES_FILENAME, ICON_CLS_VISUAL_FILENAME,
    IMAGENET_MEAN, IMAGENET_STD, IconPrototype, IconPrototypeSet, PROTOTYPE_ENCODER_DINOV2,
    PROTOTYPE_ENCODER_PROCEDURAL, classify_icons_with, classify_remaining_icons,
    classify_remaining_icons_with_dinov2, embed_prototype_crops, extract_cls_embedding,
    icon_cls_crop_to_nchw, icon_cls_models_ready, is_generic_icon_label, match_icon_embedding,
    prepare_icon_cls_crop,
};
pub use icon_heur::{
    GLYPH_SIZE, ICON_HEUR_MIN_MARGIN, ICON_HEUR_MIN_SCORE, MAX_PROPOSED_ICON_BOXES,
    PROCEDURAL_GLYPH_LABELS, build_procedural_prototype_crops, classify_glyph,
    label_unlabeled_ax_icons, propose_icon_boxes, render_procedural_glyph, write_prototypes_json,
    write_prototypes_json_with_encoder,
};
pub use matcher::{
    ColorDistanceMetric, FrameOcrCache, MatchOrder, TemplateMatch, TemplateMatchOptions,
    match_color_region_png, match_color_regions_by_distance_png, match_color_regions_png,
    match_template_png, match_template_png_in_roi, match_template_png_with_options,
    match_templates_batch_png, oklab_distance, parse_rgb_spec, rgb_euclidean_distance,
    rgb_redmean_distance, rgb_to_oklab,
};
#[cfg(target_os = "macos")]
pub use ocr::extract_macos_vision;
pub use ocr::{
    BBox, OcrEngine, PlatformOcrEngine, TesseractOcrEngine, UiElement, active_ocr_backend,
    default_ocr_engine, extract_tesseract_from_path, find_tesseract_bin, fuse_ax_and_vision,
    normalized_bbox_to_pixels, parse_tesseract_tsv, run_ocr_cached, run_ocr_cached_with_engine,
    tesseract_lang_to_vision_languages, vision_capabilities,
};
pub use onnx_ocr::{
    CRNN_BATCH_SIZE, CRNN_INPUT_HEIGHT, CRNN_MAX_WIDTH, CrnnBatchInput, CrnnInput, CtcDecoded,
    DEFAULT_DBNET_BOX_THRESHOLD, DEFAULT_DBNET_LIMIT_SIDE_LEN, DEFAULT_DBNET_THRESHOLD,
    DEFAULT_DBNET_UNCLIP_RATIO, DbnetDecodeOptions, DbnetInput, OCR_DET_MODEL_FILENAME,
    OCR_DICT_FILENAME, OCR_REC_MODEL_FILENAME, OnnxOcrEngine, OnnxOcrOptions, TextBox,
    accept_rec_token, assemble_ocr_elements, border_median_rgb, ctc_valid_steps,
    decode_crnn_batch_logits, decode_ctc_greedy, decode_dbnet_prob_map, load_ocr_dictionary,
    parse_ocr_dictionary, preprocess_crnn_batch, preprocess_crnn_crop, preprocess_dbnet_image,
    run_onnx_ocr, run_onnx_ocr_with_options, split_wide_component_x,
};
pub use onnx_vision::{
    DARK_MODE_GAMMA, DARK_MODE_LUMA_THRESHOLD, DEFAULT_ONNX_MODEL_FILENAME,
    DEFAULT_YOLO_CONF_THRESHOLD, DEFAULT_YOLO_INPUT_SIZE, DEFAULT_YOLO_IOU_THRESHOLD,
    InstalledModelStatus, LetterboxInfo, MODEL_DIR_ENV, PERMISSIVE_LICENSE_ALLOWLIST,
    VISION_MODEL_MANIFEST, VisionModelSpec, YoloDetection, apply_dark_mode_gamma_lift,
    check_installed_models, compute_mean_luma, dark_mode_gamma_lut, decode_yolo_detections,
    detect_onnx_icons, detect_onnx_icons_with_config, detections_to_ui_elements,
    letterbox_rgb_to_nchw_f32, onnx_compiled, onnx_icon_models_ready, onnx_model_available,
    onnx_ocr_models_ready, resolve_model_dir, verify_installed_model, verify_model_sha256,
    vision_model_spec,
};
#[cfg(feature = "onnx")]
pub use ort_runtime::cached_ort_session;
pub use ort_runtime::{
    DEFAULT_EP_CASCADE, NER_ONNX_MODEL_FILENAME, NER_TOKENIZER_FILENAME, NER_VOCAB_FILENAME,
    ORT_EP_ENV, active_execution_provider, execution_provider_cascade, ner_onnx_models_ready,
    normalize_ep_name, ort_runtime_available, run_ner_onnx_logits,
};
pub use quality::{AxQuality, AxTreeQuality, assess_ax_tree_quality};
pub use redact::mask_png_regions;
pub use som::{
    DEFAULT_INLINE_IMAGE_FORMAT, DEFAULT_INLINE_IMAGE_MAX_DIM, DEFAULT_INLINE_IMAGE_QUALITY,
    InlineImageBlock, RegionCrop, SOM_COBALT, SomOptions, badge_candidates, clamp_label_rect,
    draw_coordinate_grid, draw_som_markup, draw_som_markup_with_options,
    encode_dynamic_inline_image, encode_dynamic_inline_image_bytes, encode_inline_image,
    encode_inline_image_bytes, encode_inline_image_sized, encode_rgb24_inline_image_bytes,
    is_offscreen, scale_bbox, som_paint_order, transform_png,
};
pub use wireframe::{
    DEFAULT_WIREFRAME_BANNER, GLYPH_HEIGHT, GLYPH_WIDTH, PRIVATE_PLACEHOLDER, UNKNOWN_GLYPH, glyph,
    is_sensitive_wireframe_element, render_ax_wireframe_png,
};
