//! Shared ONNX Runtime plumbing: a process-wide session cache and a soft-fallback GPU
//! execution-provider (EP) cascade.
//!
//! Building a 222 MB YOLOv9-E / PP-OCRv5 / icon-encoder `Session` costs hundreds of
//! milliseconds, so [`cached_ort_session`] (compiled with `--features onnx`) keeps one session
//! per `(canonical path, file length, mtime)` for the lifetime of the process; replacing the
//! model file on disk transparently invalidates the entry.
//!
//! New sessions try the EP cascade `CUDA -> DirectML -> CoreML -> WebGPU -> oneDNN -> CPU`. Every
//! non-CPU EP is registered cleanly: if the loaded ONNX Runtime build does not ship it, or the
//! model cannot be committed with it, the next candidate is tried and the failing `(model, ep)`
//! pair is remembered so it is not retried for that model without poisoning other models. CPU is
//! always the last resort. The EP that actually served the most recent session is reported by
//! [`active_execution_provider`] and surfaced by [`crate::ocr::vision_capabilities`].
//!
//! The pure cascade helpers ([`execution_provider_cascade`], [`normalize_ep_name`]) are always
//! compiled so they can be unit tested offline without an ONNX Runtime library.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{VisionError, VisionResult};

/// Filename of the optional ONNX PII NER model inside [`crate::onnx_vision::resolve_model_dir`].
pub const NER_ONNX_MODEL_FILENAME: &str = "ner_pii.onnx";
/// Preferred tokenizer filename alongside [`NER_ONNX_MODEL_FILENAME`].
pub const NER_TOKENIZER_FILENAME: &str = "tokenizer.json";
/// Fallback WordPiece vocabulary filename alongside [`NER_ONNX_MODEL_FILENAME`].
pub const NER_VOCAB_FILENAME: &str = "vocab.txt";

/// Environment variable overriding the EP cascade: a comma/space separated list such as
/// `cuda,cpu`, or `cpu` to force CPU-only inference. Unknown names are ignored.
pub const ORT_EP_ENV: &str = "AGENT_ANDROID_ORT_EP";

/// Environment variable overriding the ONNX Runtime intra-op thread count (clamped to `1..=16`).
pub const ORT_THREADS_ENV: &str = "AGENT_ANDROID_ORT_THREADS";

/// Canonical EP names in default priority order. `"cpu"` is always last.
/// (`"dnnl"` / OneDNN is supported via explicit `AGENT_ANDROID_ORT_EP=dnnl,cpu` opt-in rather
/// than the default cascade because some Linux distro `libonnxruntime_providers_dnnl.so` builds
/// crash during C++ static teardown.)
pub const DEFAULT_EP_CASCADE: [&str; 5] = ["cuda", "directml", "coreml", "webgpu", "cpu"];

struct EpState {
    /// EP that built the most recent session.
    active: &'static str,
    /// `(canonical_model_path, ep)` pairs that failed to register or commit and are skipped
    /// for that specific model for the rest of the process.
    #[cfg(any(feature = "onnx", test))]
    disabled: std::collections::HashSet<(PathBuf, &'static str)>,
}

#[cfg(any(feature = "onnx", test))]
impl EpState {
    fn new() -> Self {
        Self {
            active: "cpu",
            disabled: std::collections::HashSet::new(),
        }
    }

    fn is_ep_disabled(&self, model_path: &Path, ep: &'static str) -> bool {
        self.disabled.contains(&(model_path.to_path_buf(), ep))
    }

    fn disable_ep(&mut self, model_path: &Path, ep: &'static str) {
        self.disabled.insert((model_path.to_path_buf(), ep));
    }
}

fn ep_state() -> VisionResult<std::sync::MutexGuard<'static, EpState>> {
    static EP_STATE: std::sync::OnceLock<Mutex<EpState>> = std::sync::OnceLock::new();
    EP_STATE
        .get_or_init(|| {
            #[cfg(any(feature = "onnx", test))]
            {
                Mutex::new(EpState::new())
            }
            #[cfg(not(any(feature = "onnx", test)))]
            {
                Mutex::new(EpState { active: "cpu" })
            }
        })
        .lock()
        .map_err(|e| VisionError::LockPoisoned(format!("ep_state mutex poisoned: {e}")))
}


/// Map a user supplied EP name to its canonical spelling (`"cuda"`, `"directml"`, `"coreml"`,
/// `"webgpu"`, `"dnnl"`, `"cpu"`); `None` for unknown names.
pub fn normalize_ep_name(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "cuda" | "cudaexecutionprovider" => Some("cuda"),
        "directml" | "dml" | "dmlexecutionprovider" => Some("directml"),
        "coreml" | "coremlexecutionprovider" => Some("coreml"),
        "webgpu" | "webgpuexecutionprovider" => Some("webgpu"),
        "dnnl" | "onednn" | "dnnlexecutionprovider" => Some("dnnl"),
        "cpu" | "cpuexecutionprovider" => Some("cpu"),
        _ => None,
    }
}

/// Default intra-op thread count when [`ORT_THREADS_ENV`] is unset or unparseable.
pub fn default_ort_intra_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4)
}

/// Resolve the ONNX Runtime intra-op thread count from an optional [`ORT_THREADS_ENV`] string,
/// clamped to `1..=16`, falling back to [`default_ort_intra_threads`].
pub fn resolve_ort_intra_threads(override_val: Option<&str>) -> usize {
    if let Some(raw) = override_val
        && let Ok(parsed) = raw.trim().parse::<usize>()
    {
        return parsed.clamp(1, 16);
    }
    default_ort_intra_threads()
}

/// Resolve the ordered EP candidate list. `override_spec` is the value of [`ORT_EP_ENV`]
/// (comma / whitespace separated); without a usable override the default cascade is returned.
/// The result is de-duplicated and always ends with `"cpu"`.
pub fn execution_provider_cascade(override_spec: Option<&str>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    if let Some(spec) = override_spec {
        for part in spec.split([',', ';', ' ']) {
            if let Some(name) = normalize_ep_name(part)
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
    }
    if out.is_empty() {
        out.extend(DEFAULT_EP_CASCADE);
    }
    // CPU is the unconditional last resort.
    out.retain(|n| *n != "cpu");
    out.push("cpu");
    out
}

/// Name of the execution provider that served the most recently built ONNX session
/// (`"cuda"`, `"directml"`, `"coreml"`, `"webgpu"` or `"cpu"`). Reports `"cpu"` until a session
/// has been built, and always `"cpu"` when compiled without `--features onnx`.
pub fn active_execution_provider() -> &'static str {
    match ep_state() {
        Ok(g) => g.active,
        Err(_) => "cpu",
    }
}

/// `true` when this binary was compiled with `--features onnx` **and** the ONNX Runtime
/// environment (`ORT_DYLIB_PATH` / system library) initializes successfully.
pub fn ort_runtime_available() -> bool {
    #[cfg(feature = "onnx")]
    {
        crate::onnx_vision::shared_ort_env().is_ok()
    }
    #[cfg(not(feature = "onnx"))]
    {
        false
    }
}

/// Return `Some((model_path, tokenizer_or_vocab_path))` when `ner_pii.onnx` and either
/// `tokenizer.json` or `vocab.txt` exist inside `resolve_model_dir(model_dir)`.
pub fn ner_onnx_models_ready(model_dir: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let dir = crate::onnx_vision::resolve_model_dir(model_dir);
    let model_path = dir.join(NER_ONNX_MODEL_FILENAME);
    if !model_path.is_file() {
        return None;
    }
    let tokenizer_path = dir.join(NER_TOKENIZER_FILENAME);
    if tokenizer_path.is_file() {
        return Some((model_path, tokenizer_path));
    }
    let vocab_path = dir.join(NER_VOCAB_FILENAME);
    if vocab_path.is_file() {
        return Some((model_path, vocab_path));
    }
    None
}

#[cfg(any(feature = "onnx", test))]
fn extract_ner_logits_2d(
    shape: &[i64],
    data: &[f32],
    expected_seq_len: usize,
) -> VisionResult<Vec<Vec<f32>>> {
    for &d in shape {
        if d < 0 {
            return Err(VisionError::Backend(format!(
                "ONNX NER output tensor contains negative dimension: {d}"
            )));
        }
    }
    let (out_seq, num_labels) = match shape {
        [batch, seq, labels] => {
            if *batch != 1 {
                return Err(VisionError::Backend(format!(
                    "expected NER logits batch size 1, got {batch}"
                )));
            }
            (*seq as usize, *labels as usize)
        }
        [seq, labels] => (*seq as usize, *labels as usize),
        _ => {
            return Err(VisionError::Backend(format!(
                "unexpected NER logits tensor shape: {shape:?}"
            )));
        }
    };
    if out_seq == 0 || num_labels == 0 {
        return Err(VisionError::Backend(format!(
            "empty NER logits tensor shape: {shape:?}"
        )));
    }
    if expected_seq_len > 0 && out_seq != expected_seq_len {
        return Err(VisionError::Backend(format!(
            "NER logits sequence length mismatch: expected {expected_seq_len}, got {out_seq}"
        )));
    }
    let needed = out_seq
        .checked_mul(num_labels)
        .ok_or_else(|| VisionError::Backend("NER logits tensor element count overflow".into()))?;
    if data.len() < needed {
        return Err(VisionError::Backend(format!(
            "NER logits buffer too short: need {needed}, got {}",
            data.len()
        )));
    }
    Ok(data[..needed]
        .chunks_exact(num_labels)
        .map(|row| row.to_vec())
        .collect())
}

/// Run ONNX NER token-classification logits inference on `(input_ids, attention_mask)`,
/// returning `[seq_len][num_labels]` `f32` logits.
///
/// When compiled with `--features onnx`, loads [`cached_ort_session`] for `model_path`, builds
/// `[1, seq_len]` `i64` tensors for `input_ids` and `attention_mask` (plus zero-filled
/// `token_type_ids` if the model expects a 3rd input), runs inference, and extracts logits.
/// When compiled without `--features onnx`, returns `Err(VisionError::OcrUnavailable("onnx feature disabled"))`.
pub fn run_ner_onnx_logits(
    model_path: &Path,
    input_ids: &[i64],
    attention_mask: &[i64],
) -> VisionResult<Vec<Vec<f32>>> {
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (model_path, input_ids, attention_mask);
        Err(VisionError::OcrUnavailable("onnx feature disabled".into()))
    }

    #[cfg(feature = "onnx")]
    {
        let seq_len = input_ids.len();
        if seq_len == 0 {
            return Err(VisionError::InvalidArgs(
                "input_ids must not be empty".into(),
            ));
        }
        if attention_mask.len() != seq_len {
            return Err(VisionError::InvalidArgs(format!(
                "attention_mask length ({}) must match input_ids length ({seq_len})",
                attention_mask.len()
            )));
        }

        let session = cached_ort_session(model_path)?;
        let mut session = session
            .lock()
            .map_err(|e| VisionError::LockPoisoned(format!("NER session poisoned: {e}")))?;

        let input_names: Vec<String> = session
            .inputs()
            .iter()
            .map(|o| o.name().to_string())
            .collect();
        let expects_token_type_ids =
            input_names.len() >= 3 || input_names.iter().any(|n| n == "token_type_ids");

        let ids_tensor = ort::value::Tensor::from_array(([1usize, seq_len], input_ids.to_vec()))
            .map_err(|e| VisionError::Backend(format!("ONNX input_ids tensor error: {e}")))?;
        let mask_tensor =
            ort::value::Tensor::from_array(([1usize, seq_len], attention_mask.to_vec())).map_err(
                |e| VisionError::Backend(format!("ONNX attention_mask tensor error: {e}")),
            )?;

        let has_named_ids = input_names.iter().any(|n| n == "input_ids")
            && input_names.iter().any(|n| n == "attention_mask");

        let outputs = if expects_token_type_ids {
            let type_ids = vec![0i64; seq_len];
            let type_tensor = ort::value::Tensor::from_array(([1usize, seq_len], type_ids))
                .map_err(|e| {
                    VisionError::Backend(format!("ONNX token_type_ids tensor error: {e}"))
                })?;
            if has_named_ids {
                let tt_name = input_names
                    .iter()
                    .find(|n| n.as_str() == "token_type_ids")
                    .or_else(|| input_names.get(2))
                    .cloned()
                    .unwrap_or_else(|| "token_type_ids".to_string());
                let named: Vec<(String, ort::session::SessionInputValue<'_>)> = vec![
                    ("input_ids".to_string(), ids_tensor.into()),
                    ("attention_mask".to_string(), mask_tensor.into()),
                    (tt_name, type_tensor.into()),
                ];
                session.run(named)
            } else {
                session.run(ort::inputs![ids_tensor, mask_tensor, type_tensor])
            }
        } else if has_named_ids {
            let named: Vec<(String, ort::session::SessionInputValue<'_>)> = vec![
                ("input_ids".to_string(), ids_tensor.into()),
                ("attention_mask".to_string(), mask_tensor.into()),
            ];
            session.run(named)
        } else {
            session.run(ort::inputs![ids_tensor, mask_tensor])
        }
        .map_err(|e| VisionError::Backend(format!("ONNX NER inference failed: {e}")))?;

        if outputs.len() == 0 {
            return Err(VisionError::Backend(
                "ONNX NER model produced zero output tensors.".into(),
            ));
        }

        let (shape, data) = outputs[0].try_extract_tensor::<f32>().map_err(|e| {
            VisionError::Backend(format!("failed to extract NER f32 logits tensor: {e}"))
        })?;
        extract_ner_logits_2d(shape, data, seq_len)
    }
}

#[cfg(feature = "onnx")]
pub use session_cache::cached_ort_session;

#[cfg(feature = "onnx")]
mod session_cache {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, LazyLock, Mutex};
    use std::time::SystemTime;

    use ort::ep::ExecutionProviderDispatch;
    use ort::session::Session;

    use super::{
        ORT_EP_ENV, ORT_THREADS_ENV, ep_state, execution_provider_cascade,
        resolve_ort_intra_threads,
    };
    use crate::error::{VisionError, VisionResult};

    type CacheKey = (PathBuf, u64, Option<SystemTime>);
    type SessionMap = HashMap<PathBuf, (CacheKey, Arc<Mutex<Session>>)>;

    fn cache() -> &'static Mutex<SessionMap> {
        static CACHE: LazyLock<Mutex<SessionMap>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));
        &CACHE
    }

    fn dispatch_for(name: &str) -> Option<ExecutionProviderDispatch> {
        let dispatch = match name {
            "cuda" => ort::ep::CUDA::default().build(),
            "directml" => ort::ep::DirectML::default().build(),
            "coreml" => ort::ep::CoreML::default().build(),
            "webgpu" => ort::ep::WebGPU::default().build(),
            "dnnl" => ort::ep::OneDNN::default().build(),
            _ => return None,
        };
        Some(dispatch)
    }

    fn build_session(path: &Path) -> VisionResult<Session> {
        let env = crate::onnx_vision::shared_ort_env()?;
        let spec = std::env::var(ORT_EP_ENV).ok();
        let cascade = execution_provider_cascade(spec.as_deref());
        let threads_spec = std::env::var(ORT_THREADS_ENV).ok();
        let intra_threads = resolve_ort_intra_threads(threads_spec.as_deref());
        let mut last_err: Option<VisionError> = None;

        for ep in cascade {
            if ep != "cpu" && ep_state()?.is_ep_disabled(path, ep) {
                continue;
            }
            let mut builder = Session::builder(env)
                .map_err(|e| VisionError::Backend(format!("ONNX session builder error: {e}")))?
                .with_intra_threads(intra_threads)
                .map_err(|e| {
                    VisionError::Backend(format!("ONNX session thread config error: {e}"))
                })?;
            if let Some(dispatch) = dispatch_for(ep)
                && dispatch.register(&mut builder).is_err()
            {
                ep_state()?.disable_ep(path, ep);
                continue;
            }
            match builder.commit_from_file(path) {
                Ok(session) => {
                    ep_state()?.active = ep;
                    return Ok(session);
                }
                Err(e) => {
                    if ep == "cpu" {
                        last_err = Some(VisionError::Backend(format!(
                            "failed to load ONNX model '{}': {e}",
                            path.display()
                        )));
                    } else {
                        // This EP cannot run this specific model: skip it for this model only.
                        ep_state()?.disable_ep(path, ep);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            VisionError::Backend(format!("failed to load ONNX model '{}'", path.display()))
        }))
    }

    /// Return the process-wide shared [`Session`] for `path`, building it on first use.
    ///
    /// The cache is keyed by `(canonical path, file length, mtime)`: touching or replacing the
    /// model file creates a fresh session while an unchanged file is never rebuilt. A missing
    /// file is an [`VisionError::OcrUnavailable`]. The session is wrapped in a [`Mutex`]
    /// because `Session::run` needs `&mut`.
    pub fn cached_ort_session(path: &Path) -> VisionResult<Arc<Mutex<Session>>> {
        if !path.is_file() {
            return Err(VisionError::OcrUnavailable(format!(
                "ONNX model not found at {}",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&canonical)?;
        let key: CacheKey = (canonical.clone(), meta.len(), meta.modified().ok());

        let mut guard = cache()
            .lock()
            .map_err(|e| VisionError::LockPoisoned(format!("ORT session cache poisoned: {e}")))?;
        if let Some((existing_key, session)) = guard.get(&canonical)
            && *existing_key == key
        {
            return Ok(Arc::clone(session));
        }
        // Holding the cache lock while loading serializes first-use loads, which avoids
        // building the same 200 MB model twice from concurrent threads.
        let session = Arc::new(Mutex::new(build_session(&canonical)?));
        guard.insert(canonical, (key, Arc::clone(&session)));
        Ok(session)
    }

    /// Number of cached sessions (diagnostics / tests).
    #[allow(dead_code)]
    pub(crate) fn cached_session_count() -> usize {
        match cache().lock() {
            Ok(g) => g.len(),
            Err(_) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cascade_is_cuda_directml_coreml_webgpu_cpu() {
        assert_eq!(
            execution_provider_cascade(None),
            vec!["cuda", "directml", "coreml", "webgpu", "cpu"]
        );
        assert_eq!(execution_provider_cascade(Some("")), DEFAULT_EP_CASCADE);
        assert_eq!(
            execution_provider_cascade(Some("bogus")),
            DEFAULT_EP_CASCADE
        );
    }

    #[test]
    fn override_is_normalized_deduplicated_and_ends_with_cpu() {
        assert_eq!(
            execution_provider_cascade(Some("DML, cuda,cuda coreml,onednn")),
            vec!["directml", "cuda", "coreml", "dnnl", "cpu"]
        );
        assert_eq!(execution_provider_cascade(Some("cpu")), vec!["cpu"]);
        assert_eq!(
            execution_provider_cascade(Some("cpu,cuda")),
            vec!["cuda", "cpu"]
        );
    }

    #[test]
    fn normalize_accepts_canonical_and_ort_names() {
        assert_eq!(normalize_ep_name(" CUDAExecutionProvider "), Some("cuda"));
        assert_eq!(normalize_ep_name("WebGPU"), Some("webgpu"));
        assert_eq!(normalize_ep_name("dnnl"), Some("dnnl"));
        assert_eq!(normalize_ep_name("oneDNN"), Some("dnnl"));
        assert_eq!(normalize_ep_name("DnnlExecutionProvider"), Some("dnnl"));
        assert_eq!(normalize_ep_name("tensorrt"), None);
    }

    #[test]
    fn resolve_ort_intra_threads_parses_and_clamps() {
        let default = default_ort_intra_threads();
        assert!((1..=8).contains(&default));

        assert_eq!(resolve_ort_intra_threads(None), default);
        assert_eq!(resolve_ort_intra_threads(Some("")), default);
        assert_eq!(resolve_ort_intra_threads(Some("not-a-num")), default);
        assert_eq!(resolve_ort_intra_threads(Some("-3")), default);
        assert_eq!(resolve_ort_intra_threads(Some("0")), 1);
        assert_eq!(resolve_ort_intra_threads(Some(" 6 ")), 6);
        assert_eq!(resolve_ort_intra_threads(Some("16")), 16);
        assert_eq!(resolve_ort_intra_threads(Some("64")), 16);
    }

    #[test]
    fn disabled_ep_is_scoped_per_model_path() {
        let mut state = EpState::new();
        let model_a = PathBuf::from("/models/quantized_a.onnx");
        let model_b = PathBuf::from("/models/fp32_b.onnx");

        assert!(!state.is_ep_disabled(&model_a, "cuda"));
        assert!(!state.is_ep_disabled(&model_b, "cuda"));

        state.disable_ep(&model_a, "cuda");
        assert!(state.is_ep_disabled(&model_a, "cuda"));
        assert!(!state.is_ep_disabled(&model_a, "dnnl"));
        assert!(!state.is_ep_disabled(&model_b, "cuda"));
    }

    #[test]
    fn active_provider_is_a_known_name_and_runtime_flag_is_honest() {
        assert!(DEFAULT_EP_CASCADE.contains(&active_execution_provider()));
        if !cfg!(feature = "onnx") {
            assert!(!ort_runtime_available());
            assert_eq!(active_execution_provider(), "cpu");
        }
    }

    #[cfg(feature = "onnx")]
    #[test]
    fn cached_session_missing_file_is_unavailable_error() {
        let dir = tempfile::tempdir().unwrap();
        let err =
            cached_ort_session(&dir.path().join("nope.onnx")).expect_err("missing model must fail");
        assert!(matches!(err, crate::error::VisionError::OcrUnavailable(_)));
    }

    #[test]
    fn ner_onnx_models_ready_detects_model_and_tokenizer_or_vocab() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ner_onnx_models_ready(Some(dir.path())).is_none());

        let model = dir.path().join(NER_ONNX_MODEL_FILENAME);
        std::fs::write(&model, b"onnx-placeholder").unwrap();
        assert!(ner_onnx_models_ready(Some(dir.path())).is_none());

        let vocab = dir.path().join(NER_VOCAB_FILENAME);
        std::fs::write(&vocab, b"[UNK]\n").unwrap();
        assert_eq!(
            ner_onnx_models_ready(Some(dir.path())),
            Some((model.clone(), vocab))
        );

        let tokenizer = dir.path().join(NER_TOKENIZER_FILENAME);
        std::fs::write(&tokenizer, b"{}").unwrap();
        assert_eq!(
            ner_onnx_models_ready(Some(dir.path())),
            Some((model, tokenizer))
        );
    }

    #[test]
    fn extract_ner_logits_2d_reshapes_and_validates_bounds() {
        let flat = vec![0.1, 0.2, 0.3, 1.0, 2.0, 3.0];
        let logits_3d = extract_ner_logits_2d(&[1, 2, 3], &flat, 2).unwrap();
        assert_eq!(logits_3d, vec![vec![0.1, 0.2, 0.3], vec![1.0, 2.0, 3.0]]);

        let logits_2d = extract_ner_logits_2d(&[2, 3], &flat, 2).unwrap();
        assert_eq!(logits_2d, logits_3d);

        assert!(extract_ner_logits_2d(&[2, 2, 3], &flat, 2).is_err());
        assert!(extract_ner_logits_2d(&[1, 3, 3], &flat, 2).is_err());
        assert!(extract_ner_logits_2d(&[1, 2, 4], &flat, 2).is_err());
        assert!(extract_ner_logits_2d(&[1, 2, -1], &flat, 2).is_err());
    }

    #[test]
    fn run_ner_onnx_logits_validates_inputs_and_missing_model_offline() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("ner_pii.onnx");

        #[cfg(not(feature = "onnx"))]
        {
            let err = run_ner_onnx_logits(&missing, &[101, 102], &[1, 1]).unwrap_err();
            assert!(
                matches!(err, VisionError::OcrUnavailable(ref m) if m == "onnx feature disabled")
            );
        }

        #[cfg(feature = "onnx")]
        {
            let empty_err = run_ner_onnx_logits(&missing, &[], &[]).unwrap_err();
            assert!(matches!(empty_err, VisionError::InvalidArgs(_)));

            let mismatch_err = run_ner_onnx_logits(&missing, &[101, 102], &[1]).unwrap_err();
            assert!(matches!(mismatch_err, VisionError::InvalidArgs(_)));

            let missing_err = run_ner_onnx_logits(&missing, &[101, 102], &[1, 1]).unwrap_err();
            assert!(matches!(missing_err, VisionError::OcrUnavailable(_)));
        }
    }

    #[test]
    fn ep_helpers_handle_unicode_and_garbage() {
        assert_eq!(normalize_ep_name("  CUDA  "), Some("cuda"));
        assert_eq!(normalize_ep_name("cudaexecutionprovider"), Some("cuda"));
        assert_eq!(normalize_ep_name(""), None);
        assert_eq!(normalize_ep_name("\u{2603}"), None);
        assert_eq!(normalize_ep_name("gpu"), None);
        for spec in [None, Some(""), Some(",,,"), Some("unknown"), Some("cpu"), Some("cuda,cuda,CPU"), Some("\u{2603},cpu") ] {
            let c = execution_provider_cascade(spec);
            assert_eq!(c.last(), Some(&"cpu"));
            assert!(c.windows(2).all(|w| w[0] != w[1]));
        }
        assert_eq!(resolve_ort_intra_threads(Some("0")), 1);
        assert_eq!(resolve_ort_intra_threads(Some("999")), 16);
        assert!(resolve_ort_intra_threads(Some("abc")) >= 1);
        assert!(resolve_ort_intra_threads(Some("\u{2603}")) >= 1);
        assert_eq!(active_execution_provider(), "cpu");
    }
}
