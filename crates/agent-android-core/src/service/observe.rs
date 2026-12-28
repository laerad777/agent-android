//! Read-only perception: `observe`, `read`, `find`, `status`, diagnostics, setup and QA.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use agent_android_protocol::{
    AdbClient, AxBounds, AxNode, CameraFacing, CameraStreamOptions, DEFAULT_SILENCE_GATE_DB,
    HardwareDecoderPreference, SCRCPY_CACHE_SERVER_VERSION, SCRCPY_SERVER_SHA256,
    ScrcpyStreamOptions, VideoCodec, WhisperConfig, analyze_pcm16, cached_scrcpy_jar_path,
    detect_permission_dialog, embedded_helper_dex_sha256, encode_wav_pcm16, find_ffmpeg_bin,
    find_in_path, find_scrcpy_server_jar, resolve_or_cache_scrcpy_server_jar, transcribe_wav_file,
};
use agent_android_vision::{
    AxQuality, BBox, DEFAULT_WIREFRAME_BANNER, FeatureMatchOptions, ICON_CLS_EMBED_DIM,
    ICON_CLS_PROTOTYPES_FILENAME, ImageBudgetConfig, InlineImageBlock, PRIVATE_PLACEHOLDER,
    PROTOTYPE_ENCODER_DINOV2, PROTOTYPE_ENCODER_PROCEDURAL, SomOptions, TemplateMatchOptions,
    UiElement, VISION_MODEL_MANIFEST, VisionDag, active_execution_provider, assess_ax_tree_quality,
    build_procedural_prototype_crops, check_installed_models, classify_remaining_icons,
    detect_onnx_icons, diff_elements_ignoring_chrome, draw_coordinate_grid,
    draw_som_markup_with_options, embed_prototype_crops, encode_inline_image_bytes,
    encode_inline_image_sized, encode_rgb24_inline_image_bytes, enforce_image_budget,
    enrich_vision_elements_with_ax, execute_vision_dag, find_tesseract_bin, frame_diff_ratio,
    fuse_text_and_icons, is_blank_screenshot, label_unlabeled_ax_icons, mask_png_regions,
    match_color_regions_png, match_feature_png, match_features_multi_png,
    match_template_png_with_options, match_templates_batch_png, onnx_compiled,
    onnx_model_available, ort_runtime_available, parse_rgb_spec, render_ax_wireframe_png,
    resolve_model_dir, run_ocr_cached, structural_skeleton_equal_ignoring_chrome, transform_png,
    verify_installed_model, vision_capabilities, write_prototypes_json_with_encoder,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::*;
use crate::backend::redact_telling_apart;
use crate::bench::{
    eval_summary_to_junit, run_builtin_eval_corpus, run_safety_bench, safety_bench_to_junit,
};
use crate::bench_corpus::{
    AospTaskSetupSpec, BenchCategory, CorpusReport, CorpusTask, LiveCorpusDriver, LiveCorpusRunner,
    build_116_task_corpus, live_corpus_report_to_junit_xml, run_116_task_corpus_offline,
};
use crate::error::{CoreError, CoreResult, EXIT_POLICY, Outcome};
use crate::flow::{
    FlowRunOptions, FlowRunReport, FlowSpec, JunitFailure, JunitSuite, JunitTestCase, execute_flow,
    render_junit_xml,
};
use crate::journal::{JournalEntry, JournalRecordExtras};
use crate::ner::detect_ner_spans_hybrid;
use crate::policy::sensitive_packages_by_area;
use crate::privacy::{
    RedactionMode, detect_pii_spans, is_credential_context, privacy_mode_env_enabled,
    redact_ax_nodes, redact_elements_and_collect_bounds, redact_toasts,
};
use crate::runtime_paths::{
    create_missing_private_dirs, ensure_private_dir, read_private_bytes, validate_mcp_output_path,
    write_private_bytes,
};
use crate::selector::SelectorQuery;
use crate::vlm::{
    GroundedActionKind, GroundingElement, VlmConfig, call_vlm_visual_assert,
    call_vlm_visual_ground, call_vlm_visual_query, validate_vlm_ready,
};
use agent_android_vision::{
    DagCommand, DagFrame, DagFrameDriver, DagLoopOptions, IconPrototype, VisionError, VisionResult,
    execute_vision_dag_loop,
};

impl AndroidClient {
    /// Write a capture the caller did not name into its runtime subdirectory and drop the oldest
    /// ones beyond the retention limits. A file there that no process recorded writing is the
    /// user's: it is neither overwritten nor pruned.
    fn write_capture(&self, kind: &CaptureKind, name: &str, bytes: &[u8]) -> CoreResult<PathBuf> {
        // Keeps a concurrent call from dropping a name recorded here before its file exists.
        static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _writing = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let dir = ensure_private_dir(&self.runtime_dir.join(kind.dir))?;
        let mut listed = self.listed_captures()?;
        let stem = name.strip_suffix(kind.suffix).unwrap_or(name);
        let mut file = name.to_string();
        let mut taken = 0u32;
        let mut entry = format!("{}/{file}", kind.dir);
        while dir.join(&file).symlink_metadata().is_ok() && !listed.contains(&entry) {
            taken += 1;
            file = format!("{stem}-{taken}{}", kind.suffix);
            entry = format!("{}/{file}", kind.dir);
        }
        self.record_capture(&entry)?;
        listed.insert(entry);
        let path = dir.join(file);
        write_private_bytes(&path, bytes)?;
        prune_captures(
            &dir,
            kind,
            &path,
            |file| listed.contains(&format!("{}/{file}", kind.dir)),
            MAX_CAPTURE_FILES,
            MAX_CAPTURE_BYTES,
        )?;
        Ok(path)
    }

    pub async fn devices(&self, include_mdns: bool) -> CoreResult<Value> {
        let devs = self.backend.list_devices().await?;
        let mut payload = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "backend": self.backend.backend_name(),
            "count": devs.len(),
            "devices": devs,
        });
        if include_mdns {
            let mdns = self.backend.list_mdns_services().await?;
            payload["mdns_services"] = serde_json::to_value(mdns)?;
        }
        Ok(payload)
    }

    pub async fn capabilities(&self) -> Value {
        let has_adb = AdbClient::default().resolve_adb_path().is_ok();
        let has_ffmpeg = find_ffmpeg_bin().is_some();
        let has_tess = find_tesseract_bin().is_some();
        let has_scrcpy_jar = find_scrcpy_server_jar().is_some()
            || cached_scrcpy_jar_path(&self.runtime_dir.join("cache")).is_file();
        let scrcpy_disabled = std::env::var("AGENT_ANDROID_DISABLE_SCRCPY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let scrcpy_live_stream_ready = !scrcpy_disabled && has_scrcpy_jar;
        let onnx_vision_ready = onnx_compiled() && onnx_model_available(None);
        let ort_avail = ort_runtime_available();
        let exec_ep = active_execution_provider();
        let probed = self
            .backend
            .probe_helper_capabilities(self.serial.as_deref())
            .await;
        let backend_caps = self.backend.capabilities();
        let probe_bool = |key: &str| -> Value {
            if let Some(v) = probed
                .as_ref()
                .and_then(|p| p.get(key))
                .and_then(Value::as_bool)
            {
                return Value::Bool(v);
            }
            match backend_caps.get(key) {
                Some(Value::Bool(b)) => Value::Bool(*b),
                _ => Value::Null,
            }
        };
        let uhid_available = probe_bool("uhid_available");
        let audio_capture_supported = probe_bool("audio_capture_supported");
        let video_channel_supported = {
            let v = probe_bool("video_channel_supported");
            let v = if v.is_null() {
                probe_bool("video_channel_b")
            } else {
                v
            };
            // Embedded MIT Helper DEX always ships Channel B live video unless explicitly
            // reported unsupported by a probed device.
            if v.is_null() { Value::Bool(true) } else { v }
        };
        let aoa_otg_usb_available = backend_caps
            .get("aoa_otg_usb_available")
            .or_else(|| backend_caps.get("aoa_otg"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let direct_adb_active = backend_caps
            .get("pure_rust_direct_adb")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut features = Map::new();
        for (k, v) in [
            ("adb_tcp_5037_direct", true),
            ("pure_rust_direct_adb", true),
            ("direct_adb_active", direct_adb_active),
            ("aoa_otg", aoa_otg_usb_available),
            ("aoa_otg_usb_available", aoa_otg_usb_available),
            ("aoa_otg_supported", true),
            ("uhid_available", uhid_available.as_bool().unwrap_or(false)),
            (
                "audio_capture_supported",
                audio_capture_supported.as_bool().unwrap_or(false),
            ),
            (
                "video_channel_b",
                video_channel_supported.as_bool().unwrap_or(false),
            ),
            (
                "video_channel_supported",
                video_channel_supported.as_bool().unwrap_or(false),
            ),
            ("input_fast_supported", true),
            ("vision_dag_supported", true),
            ("ort_runtime_available", ort_avail),
            ("embedded_mit_helper_dex", true),
            ("api34_readonly_dex_chmod400", true),
            ("samsung_semclipboard_sync", true),
            ("android8_11_inject_key", true),
            ("native_multitouch_pinch_drag", true),
            ("non_fling_scroll", true),
            ("headless_vdisplay", true),
            ("uiautomation_conflict_detection", true),
            ("raw_rgba_screencap", true),
            ("scrcpy_v5_protocol_codecs", true),
            ("scrcpy_builtin_h264_decoder", true),
            ("scrcpy_live_stream_ready", scrcpy_live_stream_ready),
            ("ime_safe_korean_typing", true),
            ("cobalt_som_badges", true),
            ("hybrid_ax_vision_fusion", true),
            ("onnx_vision_ready", onnx_vision_ready),
            ("pure_rust_template_color_matcher", true),
            ("pure_rust_feature_matcher", true),
            ("frame_ocr_cache", true),
            ("myers_ax_tree_diff", true),
            ("generation_pinned_refs", true),
            ("privacy_pii_redaction_and_screenshot_masking", true),
            ("contextual_ner_pii", true),
            ("four_orientation_and_vlm1000_coords", true),
            ("composable_and_or_wait", true),
            ("deterministic_task_eval", true),
            ("deep_sqlite_fs_content_eval", true),
            ("crash_safe_settings_journal", true),
            ("persistent_human_pause", true),
            ("monotonic_risk_ladder_and_idempotency", true),
            ("wait_ready_zero_screenshot", true),
            ("control_lock_fifo", true),
            ("cross_platform_daemon_ipc", true),
            ("quickjs_code_mode", cfg!(feature = "scripting")),
            ("mcp_four_schema_profiles", true),
        ] {
            features.insert(k.to_string(), Value::Bool(v));
        }
        json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "implementation": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "control_enabled": self.policy.allow_control,
            "read_only": !self.policy.allow_control,
            "strict_block": self.policy.strict_block,
            "paused": self.policy.is_paused(),
            "lock_package": self.policy.lock_package,
            "mock_mode": self.is_mock(),
            "scrcpy_live_stream_ready": scrcpy_live_stream_ready,
            "ort_runtime_available": ort_avail,
            "execution_provider": exec_ep,
            "pure_rust_direct_adb": true,
            "direct_adb_active": direct_adb_active,
            "aoa_otg": aoa_otg_usb_available,
            "aoa_otg_usb_available": aoa_otg_usb_available,
            "uhid_available": uhid_available,
            "audio_capture_supported": audio_capture_supported,
            "video_channel_b": video_channel_supported,
            "video_channel_supported": video_channel_supported,
            "binaries": {
                "adb": has_adb,
                "ffmpeg": has_ffmpeg,
                "tesseract": has_tess,
                "scrcpy_server_jar": has_scrcpy_jar,
            },
            "transports": backend_caps,
            "vision": vision_capabilities(),
            "helper_dex_sha256": embedded_helper_dex_sha256(),
            "features": Value::Object(features),
        })
    }

    pub async fn doctor(&self, include_device: bool, serial: Option<&str>) -> CoreResult<Value> {
        let has_adb = AdbClient::default().resolve_adb_path().is_ok();
        let has_ffmpeg = find_ffmpeg_bin().is_some();
        let has_tess = find_tesseract_bin().is_some();
        let has_scrcpy = find_in_path(if cfg!(windows) {
            "scrcpy.exe"
        } else {
            "scrcpy"
        })
        .is_some();

        let mut hints: Vec<String> = Vec::new();
        if !has_adb && !self.is_mock() {
            hints.push(
                "Install Android Platform-Tools (`adb`) or set AGENT_ANDROID_ADB_PATH.".into(),
            );
        }
        let mut payload = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "implementation": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "host": {
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
            },
            "checks": {
                "adb_found": has_adb,
                "scrcpy_found": has_scrcpy,
                "ffmpeg_found": has_ffmpeg,
                "tesseract_found": has_tess,
                "helper_dex_embedded": true,
            },
            "vision": vision_capabilities(),
            "runtime_dir": self.runtime_dir.display().to_string(),
            "control_enabled": self.policy.allow_control,
            "read_only": !self.policy.allow_control,
            "strict_block": self.policy.strict_block,
            "lock_package": self.policy.lock_package,
            "mock_mode": self.is_mock(),
            "hints": hints,
        });

        if include_device {
            let dev = self.backend.doctor_device(self.eff_serial(serial)).await?;
            if let Some(dev_hints) = dev.get("hints").and_then(Value::as_array) {
                if let Some(arr) = payload.get_mut("hints").and_then(Value::as_array_mut) {
                    for h in dev_hints {
                        if !arr.contains(h) {
                            arr.push(h.clone());
                        }
                    }
                }
            }
            let dev_ok = dev.get("ok").and_then(Value::as_bool).unwrap_or(false);
            payload["device"] = dev;
            if !dev_ok {
                payload["ok"] = Value::Bool(false);
                payload["error"] = Value::String("DEVICE_DOCTOR_FAILED".into());
                payload["message"] =
                    Value::String("One or more Android device readiness checks failed.".into());
            }
        }
        Ok(payload)
    }

    pub async fn status(
        &self,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        let st = self.backend.get_status(self.eff_serial(serial)).await?;
        let lock = self.effective_control_lock_status(session_key)?;
        let last_obs_id = self
            .last_obs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|o| o.observation_id.clone());
        let estop_rec = self.estop.status()?;
        let q_val = self.quarantine_status(Some(&st.serial))?;
        let q_val = json!({
            "quarantined": q_val["quarantined"],
            "serial_hash": q_val["serial_hash"],
            "record": q_val["record"],
            "records": q_val["records"],
        });
        let pending_steering = self.steering.peek().unwrap_or_default();
        let mut val = serde_json::to_value(&st)?;
        if let Some(map) = val.as_object_mut() {
            map.insert("ok".into(), Value::Bool(true));
            map.insert(
                "outcome".into(),
                Value::String(Outcome::Done.as_str().into()),
            );
            map.insert(
                "control_enabled".into(),
                Value::Bool(self.policy.allow_control),
            );
            map.insert("read_only".into(), Value::Bool(!self.policy.allow_control));
            map.insert("strict_block".into(), Value::Bool(self.policy.strict_block));
            map.insert("paused".into(), Value::Bool(self.policy.is_paused()));
            map.insert("pause_reason".into(), json!(self.policy.pause_reason()));
            map.insert("lock_package".into(), json!(self.policy.lock_package));
            map.insert("control_lock".into(), serde_json::to_value(lock)?);
            map.insert(
                "keep_awake_active".into(),
                Value::Bool(self.keep_awake.is_active()),
            );
            map.insert("last_observation_id".into(), json!(last_obs_id));
            map.insert("taint".into(), serde_json::to_value(self.taint.state())?);
            map.insert("estop".into(), serde_json::to_value(estop_rec)?);
            map.insert("quarantine".into(), q_val);
            map.insert(
                "pending_steering".into(),
                json!({
                    "count": pending_steering.len(),
                    "messages": pending_steering,
                }),
            );
        }
        Ok(val)
    }

    /// List device cameras via `scrcpy` camera enumeration (`id`, `facing`, `sizes`, `fps_ranges`).
    pub async fn list_cameras(&self, serial: Option<&str>) -> CoreResult<Value> {
        let cameras = self.backend.list_cameras(self.eff_serial(serial)).await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "count": cameras.len(),
            "cameras": cameras,
        }))
    }

    /// Capture a low-latency JPEG screenshot scaled to `max_dim`, reporting `elapsed_ms` and
    /// `within_budget` against `budget_ms`. Refuses `FLAG_SECURE` windows fail-closed.
    pub async fn screenshot_fast(
        &self,
        max_dim: u32,
        budget_ms: u64,
        output_path: Option<&str>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        self.screenshot_fast_with_options(max_dim, budget_ms, output_path, serial, false)
            .await
    }

    pub(super) async fn screenshot_fast_with_options(
        &self,
        max_dim: u32,
        budget_ms: u64,
        output_path: Option<&str>,
        serial: Option<&str>,
        restrict_output_to_runtime: bool,
    ) -> CoreResult<Value> {
        let started = Instant::now();
        let validated_out: Option<PathBuf> = match output_path {
            Some(raw) => Some(if restrict_output_to_runtime {
                validate_mcp_output_path(raw, &self.runtime_dir, ".jpg")?
            } else {
                PathBuf::from(raw)
            }),
            None => None,
        };
        let eff_serial = self.eff_serial(serial);
        let cap_timeout = Duration::from_millis(budget_ms.max(1000));
        let eff_max_dim = if max_dim == 0 {
            agent_android_vision::DEFAULT_INLINE_IMAGE_MAX_DIM
        } else {
            max_dim
        };

        let (jpeg_bytes, mime_type, fw, fh, src_w, src_h, capture_format) = if let Some(fast) = self
            .backend
            .capture_screen_fast(eff_serial, Some(cap_timeout))
            .await?
        {
            if fast.capture_blocked || fast.flag_secure {
                self.policy.record_policy_refusal();
                return Err(CoreError::policy(
                    "FLAG_SECURE_BLOCKED",
                    "Fast screenshot refused while FLAG_SECURE is active.",
                ));
            }
            if fast.rgb24.is_empty() {
                return Err(CoreError::coded(
                    "CAPTURE_EMPTY",
                    "Screen capture returned empty image bytes.",
                ));
            }
            let (bytes, mime, fw, fh) = encode_rgb24_inline_image_bytes(
                &fast.rgb24,
                fast.width,
                fast.height,
                Some("jpeg"),
                Some(eff_max_dim),
                Some(75),
            )?;
            (
                bytes,
                mime,
                fw,
                fh,
                fast.width,
                fast.height,
                fast.capture_format,
            )
        } else {
            let capture = self
                .backend
                .capture_screen(eff_serial, true, None, Some(cap_timeout))
                .await?;
            if capture.capture_blocked || capture.flag_secure {
                self.policy.record_policy_refusal();
                return Err(CoreError::policy(
                    "FLAG_SECURE_BLOCKED",
                    "Fast screenshot refused while FLAG_SECURE is active.",
                ));
            }
            if capture.png_bytes.is_empty() {
                return Err(CoreError::coded(
                    "CAPTURE_EMPTY",
                    "Screen capture returned empty image bytes.",
                ));
            }
            let (bytes, mime, fw, fh) = encode_inline_image_bytes(
                &capture.png_bytes,
                Some("jpeg"),
                Some(eff_max_dim),
                Some(75),
            )?;
            (
                bytes,
                mime,
                fw,
                fh,
                capture.width,
                capture.height,
                capture.capture_format,
            )
        };
        let saved_path = if let Some(path) = validated_out {
            write_private_bytes(&path, &jpeg_bytes)?;
            Some(path.display().to_string())
        } else {
            None
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "format": "jpeg",
            "mime_type": mime_type,
            "width": fw,
            "height": fh,
            "source_width": src_w,
            "source_height": src_h,
            "capture_format": capture_format,
            "max_dim": eff_max_dim,
            "budget_ms": budget_ms,
            "elapsed_ms": elapsed_ms,
            "within_budget": elapsed_ms <= budget_ms,
            "size_bytes": jpeg_bytes.len(),
            "image_base64": B64.encode(&jpeg_bytes),
            "image_path": saved_path,
        }))
    }

    pub async fn apps(
        &self,
        serial: Option<&str>,
        query: Option<&str>,
        include_system: bool,
    ) -> CoreResult<Value> {
        let items = self
            .backend
            .list_apps(self.eff_serial(serial), query, include_system)
            .await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "count": items.len(),
            "query": query,
            "include_system": include_system,
            "apps": items,
        }))
    }

    pub async fn icons(&self, serial: Option<&str>) -> CoreResult<Value> {
        let (mut ax, _toasts) = self
            .backend
            .dump_ax_tree(
                self.eff_serial(serial),
                true,
                false,
                None,
                Some(Duration::from_secs(10)),
            )
            .await?;
        let privacy_active = privacy_mode_env_enabled();
        if privacy_active {
            let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
            let _ = redact_ax_nodes(
                &mut ax.nodes,
                RedactionMode::Irreversible,
                Some(&mut *store),
            );
        }
        let icons: Vec<Value> = ax
            .nodes
            .iter()
            .filter(|n| !n.label.is_empty())
            .map(|n| {
                json!({
                    "ref": n.element_ref,
                    "label": n.label,
                    "role": n.role,
                    "package": n.package,
                    "resource_id": n.resource_id,
                    "bounds": n.bounds,
                })
            })
            .collect();
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "source": format!("ax:{}", ax.source),
            "foreground_package": ax.foreground_package,
            "count": icons.len(),
            "icons": icons,
            "privacy_redacted": privacy_active,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn read(
        &self,
        serial: Option<&str>,
        app_only: bool,
        interactive_only: bool,
        include_empty: bool,
        include_raw: bool,
        max_elements: Option<usize>,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let (ax, mut toasts) = self
            .backend
            .dump_ax_tree(
                self.eff_serial(serial),
                interactive_only,
                include_empty,
                display_id,
                Some(Duration::from_secs(12)),
            )
            .await?;
        let perm_dialog = detect_permission_dialog(&ax.nodes);
        let mut nodes = ax.nodes;
        if app_only {
            if let Some(ref fg) = ax.foreground_package {
                nodes.retain(|n| n.package == *fg);
            }
        }
        if let Some(limit) = max_elements {
            nodes.truncate(limit);
        }
        let privacy_active = privacy_mode_env_enabled();
        if privacy_active {
            let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
            let _ = redact_ax_nodes(&mut nodes, RedactionMode::Irreversible, Some(&mut *store));
            let _ = redact_toasts(&mut toasts, RedactionMode::Irreversible, Some(&mut *store));
        }
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "source": ax.source,
            "foreground_package": ax.foreground_package,
            "flag_secure": ax.flag_secure,
            "truncated": ax.truncated,
            "ime_bounds": ax.ime_bounds,
            "count": nodes.len(),
            "elements": nodes,
            "toasts": toasts,
            "privacy_redacted": privacy_active,
        });
        if let Some(id) = display_id {
            out["display_id"] = Value::Number(id.into());
        }
        if let Some(dlg) = perm_dialog {
            out["permission_dialog"] = dlg;
        }
        if include_raw {
            if privacy_active {
                out["raw_xml"] = Value::String("<REDACTED_IN_PRIVACY_MODE>".into());
            } else {
                out["raw_xml"] = json!(ax.raw_xml);
            }
        }
        Ok(out)
    }

    pub async fn find(
        &self,
        selector: &Value,
        serial: Option<&str>,
        include_empty: bool,
        limit: Option<usize>,
        unique: bool,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let query = SelectorQuery::parse_value(selector)?;
        let (ax, _toasts) = self
            .backend
            .dump_ax_tree(
                self.eff_serial(serial),
                false,
                include_empty,
                display_id,
                Some(Duration::from_secs(12)),
            )
            .await?;
        let mut matches: Vec<AxNode> = query.find_matches(&ax.nodes).into_iter().cloned().collect();
        if let Some(lim) = limit {
            matches.truncate(lim);
        }
        if unique && matches.len() != 1 {
            if matches.is_empty() {
                return Err(CoreError::with_details(
                    "ELEMENT_NOT_FOUND",
                    "Expected unique match, found 0 node(s).",
                    None,
                    query.explain(&ax.nodes),
                ));
            }
            return Err(CoreError::coded(
                "AMBIGUOUS_SELECTOR",
                format!("Expected unique match, found {} node(s).", matches.len()),
            ));
        }
        let privacy_active = privacy_mode_env_enabled();
        if privacy_active {
            let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
            let _ = redact_ax_nodes(&mut matches, RedactionMode::Irreversible, Some(&mut *store));
        }
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "source": ax.source,
            "count": matches.len(),
            "matches": matches,
            "privacy_redacted": privacy_active,
        });
        if let Some(id) = display_id {
            out["display_id"] = Value::Number(id.into());
        }
        Ok(out)
    }

    /// Pure-Rust visual template matching (NCC + IoU NMS), ORB feature matching
    /// (`match_feature_png` / `match_features_multi_png`), or RGB color-region matching
    /// against a live screenshot (confining `template_path` to runtime dir over MCP).
    #[allow(clippy::too_many_arguments)]
    pub async fn find_visual(
        &self,
        serial: Option<&str>,
        template_path: Option<&str>,
        color_rgb: Option<&str>,
        tolerance: Option<u8>,
        min_score: Option<f64>,
        max_matches: Option<usize>,
        display_id: Option<u32>,
        restrict_template_to_runtime: bool,
        method: Option<&str>,
    ) -> CoreResult<Value> {
        let opts = FindVisualOptions {
            serial: serial.map(ToString::to_string),
            template_path: template_path.map(ToString::to_string),
            template_paths: Vec::new(),
            color_rgb: color_rgb.map(ToString::to_string),
            tolerance,
            min_score,
            max_matches,
            display_id,
            restrict_template_to_runtime,
            method: method.map(ToString::to_string),
            ..Default::default()
        };
        self.find_visual_with_options(&opts).await
    }

    /// Extended visual matching entry point supporting batch templates (`match_templates_batch_png`),
    /// multi-instance feature matching (`match_features_multi_png`), `green_mask`, `scale_ref_width`,
    /// `homography`, `order_by`, and `result_index`.
    pub async fn find_visual_with_options(&self, opts: &FindVisualOptions) -> CoreResult<Value> {
        let tmpl_opt = opts
            .template_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let batch_tmpls: Vec<&str> = opts
            .template_paths
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let color_opt = opts
            .color_rgb
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if tmpl_opt.is_none() && batch_tmpls.is_empty() && color_opt.is_none() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "find_visual requires `template_path`, `template_paths`, or `color_rgb`.",
            ));
        }

        let eff_method = match opts
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(m) => {
                let low = m.to_ascii_lowercase();
                if !matches!(low.as_str(), "template" | "feature" | "color") {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!(
                            "Unsupported find_visual method '{m}' (expected template|feature|color)."
                        ),
                    ));
                }
                low
            }
            None => {
                if tmpl_opt.is_some() || !batch_tmpls.is_empty() {
                    "template".to_string()
                } else {
                    "color".to_string()
                }
            }
        };

        if matches!(eff_method.as_str(), "template" | "feature")
            && tmpl_opt.is_none()
            && batch_tmpls.is_empty()
        {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("find_visual method '{eff_method}' requires `template_path`."),
            ));
        }
        if eff_method == "feature" && tmpl_opt.is_none() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "find_visual method 'feature' requires a single `template_path`.",
            ));
        }
        if eff_method == "color" && color_opt.is_none() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "find_visual method 'color' requires `color_rgb`.",
            ));
        }

        let resolve_tmpl_path = |raw: &str| -> CoreResult<PathBuf> {
            if opts.restrict_template_to_runtime {
                validate_mcp_output_path(raw, &self.runtime_dir, ".png")
            } else {
                Ok(PathBuf::from(raw))
            }
        };

        // Validate template paths BEFORE capturing screen so invalid/escaping paths fail fast!
        let resolved_template: Option<PathBuf> = tmpl_opt.map(resolve_tmpl_path).transpose()?;
        let mut resolved_batch_templates: Vec<PathBuf> = Vec::with_capacity(batch_tmpls.len());
        if !batch_tmpls.is_empty() {
            if let Some(ref single) = resolved_template {
                resolved_batch_templates.push(single.clone());
            }
            for raw in batch_tmpls {
                resolved_batch_templates.push(resolve_tmpl_path(raw)?);
            }
        }
        let parsed_color: Option<[u8; 3]> = color_opt.map(parse_rgb_spec).transpose()?;

        let capture = self
            .backend
            .capture_screen(
                self.eff_serial(opts.serial.as_deref()),
                true,
                opts.display_id,
                Some(Duration::from_secs(10)),
            )
            .await?;
        if capture.capture_blocked || capture.png_bytes.is_empty() {
            return Err(CoreError::policy(
                "FLAG_SECURE_BLOCKED",
                "Screen capture is blocked by FLAG_SECURE; visual matching cannot run.",
            ));
        }

        if eff_method == "feature" {
            let tmpl_path = resolved_template.as_ref().ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "find_visual method 'feature' requires a single `template_path`.",
                )
            })?;
            let tmpl_bytes = read_private_bytes(tmpl_path)?.ok_or_else(|| {
                CoreError::coded(
                    "TEMPLATE_NOT_FOUND",
                    format!("Template PNG not found: {}", tmpl_path.display()),
                )
            })?;
            let mut f_opts = FeatureMatchOptions {
                homography: opts.homography,
                ..FeatureMatchOptions::default()
            };
            if let Some(th) = opts.min_score {
                f_opts.min_inlier_ratio = th.clamp(0.0, 1.0);
            }
            let max_res = opts.max_matches.unwrap_or(5).clamp(1, 50);
            let use_multi = opts.multi || opts.max_matches.is_some_and(|m| m > 1);
            let matched = if use_multi {
                match_features_multi_png(&capture.png_bytes, &tmpl_bytes, &f_opts, max_res)?
            } else {
                match_feature_png(&capture.png_bytes, &tmpl_bytes, &f_opts)?
                    .into_iter()
                    .collect()
            };
            let matches: Vec<Value> = matched
                .into_iter()
                .filter(|m| opts.min_score.is_none_or(|th| m.score >= th))
                .filter_map(|m| serde_json::to_value(m).ok())
                .collect();
            let mut out = json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "mode": "feature",
                "multi": use_multi,
                "homography": opts.homography,
                "template_path": tmpl_path.display().to_string(),
                "min_score": f_opts.min_inlier_ratio,
                "width": capture.width,
                "height": capture.height,
                "count": matches.len(),
                "matches": matches,
            });
            if let Some(id) = opts.display_id {
                out["display_id"] = Value::Number(id.into());
            }
            return Ok(out);
        }

        if eff_method == "template" {
            let threshold = opts.min_score.unwrap_or(0.85);
            let max_res = opts.max_matches.unwrap_or(5).clamp(1, 50);
            let t_opts = TemplateMatchOptions {
                green_mask: opts.green_mask,
                scale_ref_width: opts.scale_ref_width,
                order_by: opts.order_by,
                result_index: opts.result_index,
                ..TemplateMatchOptions::default()
            };
            if !resolved_batch_templates.is_empty() {
                let mut tmpl_bytes_list = Vec::with_capacity(resolved_batch_templates.len());
                for p in &resolved_batch_templates {
                    let bytes = read_private_bytes(p)?.ok_or_else(|| {
                        CoreError::coded(
                            "TEMPLATE_NOT_FOUND",
                            format!("Template PNG not found: {}", p.display()),
                        )
                    })?;
                    tmpl_bytes_list.push(bytes);
                }
                let batch_hits = match_templates_batch_png(
                    &capture.png_bytes,
                    &tmpl_bytes_list,
                    threshold,
                    &t_opts,
                )?;
                let mut matches = Vec::new();
                let mut batch_results = Vec::with_capacity(batch_hits.len());
                for (idx, hit_opt) in batch_hits.into_iter().enumerate() {
                    let path_str = resolved_batch_templates[idx].display().to_string();
                    if let Some(hit) = hit_opt {
                        let mut v = serde_json::to_value(&hit)?;
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("template_index".into(), json!(idx));
                            obj.insert("template_path".into(), json!(path_str));
                        }
                        batch_results.push(v.clone());
                        matches.push(v);
                    } else {
                        batch_results.push(Value::Null);
                    }
                }
                let mut out = json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "mode": "template_batch",
                    "template_paths": resolved_batch_templates.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                    "min_score": threshold,
                    "green_mask": opts.green_mask,
                    "scale_ref_width": opts.scale_ref_width,
                    "order_by": opts.order_by,
                    "result_index": opts.result_index,
                    "width": capture.width,
                    "height": capture.height,
                    "count": matches.len(),
                    "matches": matches,
                    "batch_results": batch_results,
                });
                if let Some(id) = opts.display_id {
                    out["display_id"] = Value::Number(id.into());
                }
                return Ok(out);
            }

            let tmpl_path = resolved_template.as_ref().ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "find_visual method 'template' requires `template_path`.",
                )
            })?;
            let tmpl_bytes = read_private_bytes(tmpl_path)?.ok_or_else(|| {
                CoreError::coded(
                    "TEMPLATE_NOT_FOUND",
                    format!("Template PNG not found: {}", tmpl_path.display()),
                )
            })?;
            let matches = match_template_png_with_options(
                &capture.png_bytes,
                &tmpl_bytes,
                threshold,
                max_res,
                t_opts,
            )?;
            let mut out = json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "mode": "template",
                "template_path": tmpl_path.display().to_string(),
                "min_score": threshold,
                "green_mask": opts.green_mask,
                "scale_ref_width": opts.scale_ref_width,
                "order_by": opts.order_by,
                "result_index": opts.result_index,
                "width": capture.width,
                "height": capture.height,
                "count": matches.len(),
                "matches": matches,
            });
            if let Some(id) = opts.display_id {
                out["display_id"] = Value::Number(id.into());
            }
            return Ok(out);
        }

        let rgb = parsed_color.ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                "find_visual method 'color' requires `color_rgb`.",
            )
        })?;
        let tol = opts.tolerance.unwrap_or(16);
        let rgb_min = [
            rgb[0].saturating_sub(tol),
            rgb[1].saturating_sub(tol),
            rgb[2].saturating_sub(tol),
        ];
        let rgb_max = [
            rgb[0].saturating_add(tol),
            rgb[1].saturating_add(tol),
            rgb[2].saturating_add(tol),
        ];
        let max_res = opts.max_matches.unwrap_or(5).clamp(1, 50);
        let blobs = match_color_regions_png(&capture.png_bytes, rgb_min, rgb_max, 4)?;
        let matches: Vec<Value> = blobs
            .into_iter()
            .take(max_res)
            .map(|(bounds, pixel_count)| {
                json!({
                    "bounds": bounds,
                    "center": bounds.center(),
                    "pixel_count": pixel_count,
                    "score": 1.0,
                })
            })
            .collect();
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "mode": "color",
            "color_rgb": rgb,
            "tolerance": tol,
            "width": capture.width,
            "height": capture.height,
            "count": matches.len(),
            "matches": matches,
        });
        if let Some(id) = opts.display_id {
            out["display_id"] = Value::Number(id.into());
        }
        Ok(out)
    }

    /// Parse and execute a declarative [`VisionDag`] against a privacy-redacted screenshot and
    /// UI elements (strictly refusing `FLAG_SECURE` and sensitive/financial apps).
    pub async fn run_vision_dag(
        &self,
        dag_json: &str,
        entry_node: Option<&str>,
        max_steps: usize,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.run_vision_dag_with_options(
            dag_json,
            entry_node,
            max_steps,
            false,
            serial,
            session_key,
        )
        .await
    }

    /// Execute a declarative [`VisionDag`]:
    /// - `execute == false` (default): single-frame read-only recognition DAG.
    /// - `execute == true`: MaaFramework-style multi-frame reactive loop (`execute_vision_dag_loop`)
    ///   with priority interrupt handlers and policy-gated `act()` dispatch.
    pub async fn run_vision_dag_with_options(
        &self,
        dag_json: &str,
        entry_node: Option<&str>,
        max_steps: usize,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.run_vision_dag_with_control(
            dag_json,
            entry_node,
            max_steps,
            execute,
            serial,
            session_key,
            false,
            None,
            None,
        )
        .await
    }

    /// Execute a declarative [`VisionDag`] with full control-plane threading
    /// (`confirm_risky`, `control_epoch`, `approval_receipt`) for reactive `execute == true` runs.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_vision_dag_with_control(
        &self,
        dag_json: &str,
        entry_node: Option<&str>,
        max_steps: usize,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        confirm_risky: bool,
        control_epoch: Option<u64>,
        approval_receipt: Option<crate::approval::ApprovalReceipt>,
    ) -> CoreResult<Value> {
        crate::press_gate::one_request(self.vision_dag_request(
            dag_json,
            entry_node,
            max_steps,
            execute,
            serial,
            session_key,
            confirm_risky,
            control_epoch,
            approval_receipt,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn vision_dag_request(
        &self,
        dag_json: &str,
        entry_node: Option<&str>,
        max_steps: usize,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        confirm_risky: bool,
        control_epoch: Option<u64>,
        approval_receipt: Option<crate::approval::ApprovalReceipt>,
    ) -> CoreResult<Value> {
        if execute {
            self.enforce_control_enabled_and_not_paused("vision_dag_execute")?;
        }
        let dag = VisionDag::from_json_str(dag_json)?;
        let entry = entry_node
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| dag.nodes.contains_key("entry").then_some("entry"))
            .or_else(|| dag.nodes.keys().next().map(String::as_str))
            .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "VisionDag has no nodes."))?;
        let eff_ser = self.eff_serial(serial);
        let mut fg_pkgs = self
            .backend
            .get_foreground_state(eff_ser)
            .await
            .map(|fg| fg.visible_packages)
            .unwrap_or_default();
        if let Ok(st) = self.backend.get_status(eff_ser).await {
            if st.flag_secure {
                self.policy.record_policy_refusal();
                return Err(CoreError::policy(
                    "FLAG_SECURE_BLOCKED",
                    "Vision DAG refused because FLAG_SECURE is active.",
                ));
            }
            if let Some(fg) = st.foreground_package {
                if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&fg)) {
                    fg_pkgs.push(fg);
                }
            }
        }
        if let Some(sens) = fg_pkgs.iter().find(|p| self.policy.is_sensitive_package(p)) {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy_with_details(
                "BLOCKED_SENSITIVE_APP",
                format!("Vision DAG refused while sensitive package '{sens}' is visible."),
                json!({ "package": sens }),
            ));
        }
        let elements_mode = if dag
            .nodes
            .values()
            .any(|node| recognition_spec_uses_vision(&node.recognition))
        {
            "vision"
        } else {
            "auto"
        };

        if execute {
            self.enforce_control_enabled_and_not_paused("vision_dag_execute")?;
            enum DriverReq {
                Capture(std::sync::mpsc::SyncSender<VisionResult<DagFrame>>),
                Perform(DagCommand, std::sync::mpsc::SyncSender<VisionResult<()>>),
            }
            struct ChannelDagDriver {
                tx: tokio::sync::mpsc::UnboundedSender<DriverReq>,
                started: Instant,
            }
            impl DagFrameDriver for ChannelDagDriver {
                fn capture(&mut self) -> VisionResult<DagFrame> {
                    let (rtx, rrx) = std::sync::mpsc::sync_channel(1);
                    self.tx.send(DriverReq::Capture(rtx)).map_err(|_| {
                        VisionError::InvalidArgs("DAG capture bridge closed.".into())
                    })?;
                    rrx.recv().map_err(|_| {
                        VisionError::InvalidArgs("DAG capture reply dropped.".into())
                    })?
                }
                fn perform(&mut self, command: &DagCommand) -> VisionResult<()> {
                    let (rtx, rrx) = std::sync::mpsc::sync_channel(1);
                    self.tx
                        .send(DriverReq::Perform(command.clone(), rtx))
                        .map_err(|_| {
                            VisionError::InvalidArgs("DAG perform bridge closed.".into())
                        })?;
                    rrx.recv().map_err(|_| {
                        VisionError::InvalidArgs("DAG perform reply dropped.".into())
                    })?
                }
                fn now_ms(&mut self) -> u64 {
                    u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
                }
                fn sleep_ms(&mut self, ms: u64) {
                    std::thread::sleep(Duration::from_millis(
                        ms.min(agent_android_vision::dag::MAX_DAG_DELAY_MS),
                    ));
                }
            }

            let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<DriverReq>();
            let dag_owned = dag.clone();
            let entry_owned = entry.to_string();
            let loop_opts = DagLoopOptions {
                max_steps: max_steps.max(1),
                max_ticks: (max_steps.max(1) * 4).clamp(4, 128),
                default_timeout_ms: 2_500,
                tick_interval_ms: 150,
            };
            let worker = std::thread::spawn(move || {
                let mut driver = ChannelDagDriver {
                    tx: req_tx,
                    started: Instant::now(),
                };
                execute_vision_dag_loop(&dag_owned, &entry_owned, &mut driver, &loop_opts)
            });

            let mut captured_core_err: Option<CoreError> = None;
            let mut fatal_core_err: Option<CoreError> = None;
            while let Some(req) = req_rx.recv().await {
                match req {
                    DriverReq::Capture(reply) => {
                        let cap_res: CoreResult<DagFrame> = async {
                            let (obs, _) = self
                                .observe(&ObserveOptions {
                                    serial: eff_ser.map(ToString::to_string),
                                    elements_mode: Some(elements_mode.into()),
                                    privacy_redact: Some(true),
                                    ..Default::default()
                                })
                                .await?;
                            if obs["capture_blocked"].as_bool().unwrap_or(false)
                                || obs["flag_secure"].as_bool().unwrap_or(false)
                            {
                                self.policy.record_policy_refusal();
                                return Err(CoreError::policy(
                                    "FLAG_SECURE_BLOCKED",
                                    "Vision DAG refused capture because FLAG_SECURE is active.",
                                ));
                            }
                            if let Some(fg) = obs["foreground_package"].as_str() {
                                if self.policy.is_sensitive_package(fg) {
                                    self.policy.record_policy_refusal();
                                    return Err(CoreError::policy_with_details(
                                        "BLOCKED_SENSITIVE_APP",
                                        format!("Vision DAG refused on sensitive package '{fg}'."),
                                        json!({ "package": fg }),
                                    ));
                                }
                            }
                            if let Some(cached) = self.last_obs.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                                if let Some((sens, _ratio)) = sensitive_packages_by_area(
                                    &self.policy,
                                    &cached.ax_nodes,
                                    cached.width,
                                    cached.height,
                                    0.15,
                                )
                                .into_iter()
                                .next()
                                {
                                    self.policy.record_policy_refusal();
                                    return Err(CoreError::policy_with_details(
                                        "BLOCKED_SENSITIVE_APP",
                                        format!(
                                            "Vision DAG refused while sensitive overlay package '{sens}' is visible."
                                        ),
                                        json!({ "package": sens }),
                                    ));
                                }
                            }
                            if let Ok(fg_state) = self.backend.get_foreground_state(eff_ser).await {
                                if let Some(sens) = fg_state
                                    .visible_packages
                                    .iter()
                                    .find(|p| self.policy.is_sensitive_package(p))
                                {
                                    self.policy.record_policy_refusal();
                                    return Err(CoreError::policy_with_details(
                                        "BLOCKED_SENSITIVE_APP",
                                        format!(
                                            "Vision DAG refused while sensitive package '{sens}' is visible."
                                        ),
                                        json!({ "package": sens }),
                                    ));
                                }
                            }
                            let png_path = obs["image_path"].as_str().ok_or_else(|| {
                                CoreError::coded(
                                    "CAPTURE_EMPTY",
                                    "Vision DAG screenshot missing.",
                                )
                            })?;
                            let png = read_private_bytes(Path::new(png_path))?
                                .ok_or_else(|| {
                                    CoreError::coded(
                                        "CAPTURE_EMPTY",
                                        format!("Redacted screenshot missing at {png_path}."),
                                    )
                                })?;
                            let elements: Vec<UiElement> =
                                serde_json::from_value(obs["elements"].clone()).unwrap_or_default();
                            Ok(DagFrame { png, elements })
                        }
                        .await;
                        let mut stop_now = false;
                        let vision_res = match cap_res {
                            Ok(frame) => {
                                captured_core_err = None;
                                Ok(frame)
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                if err.exit_code() == EXIT_POLICY
                                    || err.outcome() == Outcome::Unknown
                                {
                                    fatal_core_err = Some(err);
                                    stop_now = true;
                                } else {
                                    captured_core_err = Some(err);
                                }
                                Err(VisionError::InvalidArgs(msg))
                            }
                        };
                        let _ = reply.send(vision_res);
                        if stop_now {
                            break;
                        }
                    }
                    DriverReq::Perform(cmd, reply) => {
                        let mut act = AndroidAction {
                            serial: eff_ser.map(ToString::to_string),
                            session_key: session_key.map(ToString::to_string),
                            confirm_risky,
                            control_epoch,
                            approval_receipt: approval_receipt.clone(),
                            ..Default::default()
                        };
                        match cmd {
                            DagCommand::Tap { x, y } => {
                                act.action = "tap".into();
                                act.x = Some(f64::from(x));
                                act.y = Some(f64::from(y));
                            }
                            DagCommand::Swipe {
                                x1,
                                y1,
                                x2,
                                y2,
                                duration_ms,
                            } => {
                                act.action = "swipe".into();
                                act.x = Some(f64::from(x1));
                                act.y = Some(f64::from(y1));
                                act.x2 = Some(f64::from(x2));
                                act.y2 = Some(f64::from(y2));
                                act.duration = Some(duration_ms as f64 / 1000.0);
                            }
                            DagCommand::TypeText { text } => {
                                act.action = "type".into();
                                act.text = Some(text);
                            }
                            DagCommand::PressKey { key } => {
                                act.action = "press_key".into();
                                act.key = Some(key);
                            }
                        }
                        let mut stop_now = false;
                        let perf_res = match self.act(&act).await {
                            Ok(_) => {
                                captured_core_err = None;
                                Ok(())
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                if err.exit_code() == EXIT_POLICY
                                    || err.outcome() == Outcome::Unknown
                                {
                                    fatal_core_err = Some(err);
                                    stop_now = true;
                                } else {
                                    captured_core_err = Some(err);
                                }
                                Err(VisionError::InvalidArgs(msg))
                            }
                        };
                        let _ = reply.send(perf_res);
                        if stop_now {
                            break;
                        }
                    }
                }
            }
            drop(req_rx);
            let worker_res = worker
                .join()
                .map_err(|_| CoreError::coded("VISION_DAG_PANIC", "Vision DAG worker panicked."))?;
            if let Some(fatal_err) = fatal_core_err {
                return Err(fatal_err);
            }
            let loop_res = match worker_res {
                Ok(r) => r,
                Err(v_err) => {
                    if let Some(core_err) = captured_core_err {
                        return Err(core_err);
                    }
                    return Err(CoreError::from(v_err));
                }
            };
            return Ok(json!({
                "ok": matches!(
                    loop_res.outcome,
                    agent_android_vision::DagLoopOutcome::Completed
                        | agent_android_vision::DagLoopOutcome::Stopped
                ),
                "outcome": Outcome::Done.as_str(),
                "mode": "reactive_loop",
                "loop_outcome": loop_res.outcome,
                "entry_node": loop_res.entry_node,
                "final_node": loop_res.final_node,
                "final_bounds": loop_res.final_bounds,
                "steps_executed": loop_res.steps_executed,
                "ticks_executed": loop_res.ticks,
                "interrupts_fired": loop_res.interrupts_fired,
                "elapsed_ms": loop_res.elapsed_ms,
                "trace": loop_res.trace,
            }));
        }
        let (obs, _) = self
            .observe(&ObserveOptions {
                serial: eff_ser.map(ToString::to_string),
                elements_mode: Some(elements_mode.into()),
                privacy_redact: Some(true),
                ..Default::default()
            })
            .await?;
        if obs["capture_blocked"].as_bool().unwrap_or(false)
            || obs["flag_secure"].as_bool().unwrap_or(false)
        {
            return Err(CoreError::policy(
                "FLAG_SECURE_BLOCKED",
                "Vision DAG refused because FLAG_SECURE blocked screen capture.",
            ));
        }
        if let Some(fg) = obs["foreground_package"].as_str() {
            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(fg)) {
                fg_pkgs.push(fg.to_string());
            }
        }
        if let Some(cached) = self
            .last_obs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            for (pkg, _) in sensitive_packages_by_area(
                &self.policy,
                &cached.ax_nodes,
                cached.width.max(1080),
                cached.height.max(2400),
                0.15,
            ) {
                if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                    fg_pkgs.push(pkg);
                }
            }
        }
        if let Some(sens) = fg_pkgs.iter().find(|p| self.policy.is_sensitive_package(p)) {
            return Err(CoreError::policy_with_details(
                "BLOCKED_SENSITIVE_APP",
                format!("Vision DAG refused while sensitive package '{sens}' is visible."),
                json!({ "package": sens }),
            ));
        }
        let png_path = obs["image_path"].as_str().ok_or_else(|| {
            CoreError::coded(
                "CAPTURE_EMPTY",
                "Vision DAG could not obtain redacted screenshot path from observe().",
            )
        })?;
        let png_bytes = read_private_bytes(Path::new(png_path))?.ok_or_else(|| {
            CoreError::coded(
                "CAPTURE_EMPTY",
                format!("Redacted screenshot missing at {png_path}."),
            )
        })?;
        let elements: Vec<UiElement> =
            serde_json::from_value(obs["elements"].clone()).unwrap_or_default();
        let dag_res = execute_vision_dag(&dag, entry, &png_bytes, &elements, max_steps.max(1))?;
        Ok(json!({
            "ok": dag_res.matched,
            "outcome": Outcome::Done.as_str(),
            "matched": dag_res.matched,
            "entry_node": dag_res.entry_node,
            "final_node": dag_res.final_node,
            "final_bounds": dag_res.final_bounds,
            "steps_executed": dag_res.steps_executed,
            "trace": dag_res.trace,
            "observation_id": obs["observation_id"],
            "width": obs["width"],
            "height": obs["height"],
        }))
    }

    /// Inspect or populate cached pure-Rust dependencies (`scrcpy` JAR or `vision` ONNX models).
    /// Never performs network access when `allow_download == false`.
    pub async fn setup_component(
        &self,
        component: &str,
        allow_download: bool,
    ) -> CoreResult<Value> {
        self.setup_component_with_options(component, allow_download, false)
            .await
    }

    /// Upgrade of [`Self::setup_component`] supporting `build_prototypes` (`setup vision --build-prototypes`).
    pub async fn setup_component_with_options(
        &self,
        component: &str,
        allow_download: bool,
        build_prototypes: bool,
    ) -> CoreResult<Value> {
        let comp = component.trim().to_ascii_lowercase();
        let cache_dir = self.runtime_dir.join("cache");
        match comp.as_str() {
            "scrcpy" => self.setup_scrcpy(&cache_dir, allow_download).await,
            "vision" => self.setup_vision(allow_download, build_prototypes).await,
            "all" => {
                let sc = self.setup_scrcpy(&cache_dir, allow_download).await?;
                let vis = self.setup_vision(allow_download, build_prototypes).await?;
                Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "component": "all",
                    "allow_download": allow_download,
                    "build_prototypes": build_prototypes,
                    "scrcpy": sc,
                    "vision": vis,
                }))
            }
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported setup component '{other}' (expected scrcpy|vision|all)."),
            )),
        }
    }

    pub(super) async fn setup_scrcpy(
        &self,
        cache_dir: &Path,
        allow_download: bool,
    ) -> CoreResult<Value> {
        match resolve_or_cache_scrcpy_server_jar(cache_dir, allow_download).await {
            Ok(status) => Ok(json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "component": "scrcpy",
                "installed": true,
                "ready": true,
                "version": SCRCPY_CACHE_SERVER_VERSION,
                "expected_sha256": SCRCPY_SERVER_SHA256,
                "source": status.source,
                "path": status.path.display().to_string(),
                "sha256_verified": status.sha256_verified,
                "allow_download": allow_download,
            })),
            Err(err) if !allow_download => Ok(json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "component": "scrcpy",
                "installed": false,
                "ready": false,
                "version": SCRCPY_CACHE_SERVER_VERSION,
                "expected_sha256": SCRCPY_SERVER_SHA256,
                "source": "missing",
                "expected_path": cached_scrcpy_jar_path(cache_dir).display().to_string(),
                "sha256_verified": false,
                "allow_download": false,
                "hint": err.hint().unwrap_or("Pass allow_download=true to download and verify scrcpy-server."),
            })),
            Err(err) => Err(CoreError::Protocol(err)),
        }
    }

    pub(super) async fn setup_vision(
        &self,
        allow_download: bool,
        build_prototypes: bool,
    ) -> CoreResult<Value> {
        let model_dir = resolve_model_dir(None);
        self.setup_vision_in_dir(&model_dir, allow_download, build_prototypes)
            .await
    }

    /// Inspect or download pinned vision models into `model_dir` over pure-Rust HTTPS
    /// (`tokio-rustls` + `webpki-roots`, verifying exact SHA-256 before atomic `0600` rename),
    /// and optionally materialize `icon_cls/icon_prototypes.json` (`0600`) with explicit
    /// encoder provenance (`PROTOTYPE_ENCODER_DINOV2` or `PROTOTYPE_ENCODER_PROCEDURAL`).
    pub async fn setup_vision_in_dir(
        &self,
        model_dir: &Path,
        allow_download: bool,
        build_prototypes: bool,
    ) -> CoreResult<Value> {
        let mut downloaded_ids: Vec<&'static str> = Vec::new();
        if allow_download {
            create_missing_private_dirs(model_dir)?;
            for spec in VISION_MODEL_MANIFEST {
                if spec.url.is_empty() || spec.sha256.is_empty() {
                    continue;
                }
                if verify_installed_model(spec, Some(model_dir)) {
                    continue;
                }
                let max_bytes = ((spec.size_hint_mb as usize).max(32) * 2) * 1024 * 1024;
                let dest = model_dir.join(spec.filename);
                download_https_verified_to_file(
                    spec.url,
                    &dest,
                    spec.sha256,
                    max_bytes,
                    Duration::from_secs(120),
                )
                .await?;
                downloaded_ids.push(spec.id);
            }
        }

        let mut prototypes_built: Option<usize> = None;
        let mut prototypes_path: Option<String> = None;
        let mut prototypes_source: Option<&'static str> = None;
        let mut prototypes_encoder: Option<&'static str> = None;

        if build_prototypes {
            let crops = build_procedural_prototype_crops();
            let proto_path = model_dir.join(ICON_CLS_PROTOTYPES_FILENAME);
            let (used_onnx, prototypes) = if let Some(onnx_protos) =
                embed_prototype_crops(Some(model_dir), &crops)
                && onnx_protos.len() == crops.len()
            {
                (true, onnx_protos)
            } else {
                let proc_protos = crops
                    .iter()
                    .map(|(label, crop)| IconPrototype {
                        label: label.clone(),
                        embedding: procedural_crop_descriptor(crop),
                    })
                    .collect();
                (false, proc_protos)
            };

            let encoder_tag = if used_onnx {
                PROTOTYPE_ENCODER_DINOV2
            } else {
                PROTOTYPE_ENCODER_PROCEDURAL
            };
            write_prototypes_json_with_encoder(&proto_path, &prototypes, encoder_tag)?;
            prototypes_built = Some(prototypes.len());
            prototypes_path = Some(proto_path.display().to_string());
            prototypes_encoder = Some(encoder_tag);
            prototypes_source = Some(if used_onnx {
                "dinov2_onnx"
            } else {
                "procedural_offline"
            });
        }

        let statuses = check_installed_models(Some(model_dir));
        let mut ready_count = 0usize;
        let mut required_ready = 0usize;
        let required_total = VISION_MODEL_MANIFEST
            .iter()
            .filter(|m| !m.url.is_empty())
            .count();
        let models: Vec<Value> = statuses
            .into_iter()
            .map(|st| {
                if st.installed {
                    ready_count += 1;
                }
                let spec = VISION_MODEL_MANIFEST.iter().find(|m| m.id == st.id);
                // Locally generated assets (e.g. `icon_cls_prototypes`) have no download URL or
                // pinned digest: report presence only and never treat them as a hard requirement.
                let local_only = spec.is_some_and(|s| s.url.is_empty());
                if st.installed && !local_only {
                    required_ready += 1;
                }
                let sha_ok = st.installed
                    && !local_only
                    && spec.is_some_and(|s| verify_installed_model(s, Some(model_dir)));
                json!({
                    "id": st.id,
                    "filename": st.filename,
                    "installed": st.installed,
                    "size_bytes": st.size_bytes,
                    "sha256_verified": sha_ok,
                    "local_only": local_only,
                    "url": spec.filter(|m| !m.url.is_empty()).map(|m| m.url),
                    "sha256": spec.filter(|m| !m.sha256.is_empty()).map(|m| m.sha256),
                    "license": spec.map(|m| m.license),
                    "size_hint_mb": spec.map(|m| m.size_hint_mb),
                })
            })
            .collect();
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "component": "vision",
            "model_dir": model_dir.display().to_string(),
            "allow_download": allow_download,
            "build_prototypes": build_prototypes,
            "downloaded": downloaded_ids,
            "manifest_count": models.len(),
            "ready_count": ready_count,
            "required_count": required_total,
            "ready": required_ready == required_total,
            "models": models,
        });
        if let Some(count) = prototypes_built {
            out["prototypes_built"] = Value::Number(count.into());
        }
        if let Some(path) = prototypes_path {
            out["prototypes_path"] = Value::String(path);
        }
        if let Some(src) = prototypes_source {
            out["prototypes_source"] = Value::String(src.to_string());
        }
        if let Some(enc) = prototypes_encoder {
            out["prototypes_encoder"] = Value::String(enc.to_string());
        }
        Ok(out)
    }

    /// Execute the strictly zero-mutation Live Read-Only QA Harness.
    pub async fn run_qa_read_only(&self, serial: Option<&str>) -> CoreResult<Value> {
        crate::qa_harness::run_qa_read_only(self, serial).await
    }

    /// Capture screenshot + AX/Vision/OCR elements + optional Cobalt SoM + grid + diff + inline JPEG.
    pub async fn observe(
        &self,
        opts: &ObserveOptions,
    ) -> CoreResult<(Value, Option<InlineImageBlock>)> {
        self.observe_inner(opts, true).await
    }

    pub(super) async fn observe_inner(
        &self,
        opts: &ObserveOptions,
        drain_steering: bool,
    ) -> CoreResult<(Value, Option<InlineImageBlock>)> {
        let observe_started = Instant::now();
        let takeover_gen = self.takeover_guard.current_generation();
        let scrcpy_opts = build_scrcpy_stream_options(opts)?;
        let mode = opts
            .elements_mode
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        if !matches!(mode.as_str(), "auto" | "ax" | "vision" | "ocr" | "none") {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported elements_mode '{mode}' (expected auto|ax|vision|ocr|none)."),
            ));
        }

        let validated_out: Option<PathBuf> = match opts.output_path.as_deref() {
            Some(raw) => Some(if opts.restrict_output_to_runtime {
                validate_mcp_output_path(raw, &self.runtime_dir, ".png")?
            } else {
                PathBuf::from(raw)
            }),
            None => None,
        };

        let target_serial = self.eff_serial(opts.serial.as_deref());
        let mut wait_stable_meta: Option<Value> = None;

        let ax_cooling_down = self
            .tree_busy_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until);
        let want_ax_parallel = !opts.wait_stable
            && (matches!(mode.as_str(), "ax" | "vision") || (mode == "auto" && !ax_cooling_down));

        let mut prefetched_ax: Option<
            CoreResult<(agent_android_protocol::AxDumpResult, Vec<String>)>,
        > = None;

        let capture = if opts.wait_stable {
            let timeout =
                Duration::from_secs_f64(opts.stable_timeout.unwrap_or(4.0).clamp(0.3, 30.0));
            let settle =
                Duration::from_secs_f64(opts.stable_settle.unwrap_or(0.6).clamp(0.1, 10.0));
            let start = Instant::now();
            let mut anchor_frame = self
                .backend
                .capture_screen_with_options(
                    target_serial,
                    !opts.prefer_png,
                    opts.display_id,
                    Some(Duration::from_secs(10)),
                    scrcpy_opts.as_ref(),
                )
                .await?;
            let mut latest_frame = anchor_frame.clone();
            let mut quiet_since: Option<Instant> = None;
            let mut settled = false;
            let mut settle_tier: Option<&'static str> = None;
            let mut prev_skel: Option<Vec<UiElement>> = None;
            let mut polls = 1u32;
            let mut last_diff = 1.0f64;
            while start.elapsed() < timeout && !latest_frame.capture_blocked {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let curr = self
                    .backend
                    .capture_screen_with_options(
                        target_serial,
                        !opts.prefer_png,
                        opts.display_id,
                        Some(Duration::from_secs(10)),
                        scrcpy_opts.as_ref(),
                    )
                    .await?;
                polls += 1;
                if curr.capture_blocked {
                    latest_frame = curr;
                    break;
                }
                let dims_changed =
                    anchor_frame.width != curr.width || anchor_frame.height != curr.height;
                // Decode errors MUST default to 1.0 (unstable), never 0.0!
                last_diff = if dims_changed {
                    1.0
                } else {
                    frame_diff_ratio(&anchor_frame.png_bytes, &curr.png_bytes, 0.06, 12)
                        .unwrap_or(1.0)
                };
                latest_frame = curr.clone();

                // Check for empty 0-child WebView shell (still loading web content -> not settled!)
                let mut empty_webview_shell = false;
                if last_diff <= 0.005 && !matches!(mode.as_str(), "none" | "ocr") {
                    if let Ok((ax_chk, _)) = self
                        .backend
                        .dump_ax_tree(
                            target_serial,
                            false,
                            false,
                            opts.display_id,
                            Some(Duration::from_secs(3)),
                        )
                        .await
                    {
                        empty_webview_shell = has_empty_webview_shell(&ax_chk.nodes);
                    }
                }

                if last_diff <= 0.005 && !empty_webview_shell {
                    // Freeze `anchor_frame` while quiet so slow animations/drifts accumulate vs anchor!
                    settle_tier = Some("pixel");
                    let qs = quiet_since.get_or_insert_with(Instant::now);
                    if qs.elapsed() >= settle {
                        settled = true;
                        break;
                    }
                } else if last_diff <= 0.08
                    && !dims_changed
                    && !matches!(mode.as_str(), "none" | "ocr")
                {
                    // Update anchor only on diff > threshold or dim change
                    anchor_frame = curr;
                    // Tier 2 settle: ignore ticking clock/cursor text changes when AX skeleton is stable
                    if let Ok((ax, _)) = self
                        .backend
                        .dump_ax_tree(
                            target_serial,
                            false,
                            false,
                            opts.display_id,
                            Some(Duration::from_secs(4)),
                        )
                        .await
                    {
                        let webview_empty = has_empty_webview_shell(&ax.nodes);
                        let curr_skel: Vec<UiElement> = ax
                            .nodes
                            .into_iter()
                            .enumerate()
                            .map(|(i, n)| ax_node_to_ui_element(i, n, &ax.source))
                            .collect();
                        let skel_same = !webview_empty
                            && prev_skel.as_ref().is_some_and(|p| {
                                structural_skeleton_equal_ignoring_chrome(
                                    p,
                                    &curr_skel,
                                    latest_frame.height as i32,
                                )
                            });
                        prev_skel = Some(curr_skel);
                        if skel_same {
                            settle_tier = Some("structural_skeleton");
                            let qs = quiet_since.get_or_insert_with(Instant::now);
                            if qs.elapsed() >= settle {
                                settled = true;
                                break;
                            }
                        } else {
                            quiet_since = None;
                            settle_tier = None;
                        }
                    } else {
                        quiet_since = None;
                        settle_tier = None;
                    }
                } else {
                    anchor_frame = curr;
                    quiet_since = None;
                    settle_tier = None;
                    prev_skel = None;
                }
            }
            wait_stable_meta = Some(json!({
                "settled": settled,
                "settle_tier": settle_tier,
                "polls": polls,
                "elapsed_s": (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                "last_diff_ratio": last_diff,
            }));
            latest_frame
        } else if want_ax_parallel {
            let (cap_res, ax_res) = tokio::join!(
                self.backend.capture_screen_with_options(
                    target_serial,
                    !opts.prefer_png,
                    opts.display_id,
                    Some(Duration::from_secs(10)),
                    scrcpy_opts.as_ref(),
                ),
                self.backend.dump_ax_tree(
                    target_serial,
                    false,
                    false,
                    opts.display_id,
                    Some(Duration::from_secs(10)),
                ),
            );
            prefetched_ax = Some(ax_res);
            cap_res?
        } else {
            self.backend
                .capture_screen_with_options(
                    target_serial,
                    !opts.prefer_png,
                    opts.display_id,
                    Some(Duration::from_secs(10)),
                    scrcpy_opts.as_ref(),
                )
                .await?
        };

        // Physical display dimensions (`capture.geometry`) are the authoritative coordinate space
        // for touch injection and Accessibility bounds. Downscaled live video captures (`scrcpy` /
        // Helper Channel B) may produce a smaller image (`capture.width x capture.height`), so we
        // map vision/OCR outputs UP to `(disp_w, disp_h)` and map image crops/masks/SoM overlays
        // DOWN to the captured image's pixel space.
        let disp_w = if capture.geometry.width > 0 {
            capture.geometry.width
        } else {
            capture.width
        };
        let disp_h = if capture.geometry.height > 0 {
            capture.geometry.height
        } else {
            capture.height
        };

        let mut elements: Vec<UiElement> = Vec::new();
        let mut elements_source = "none".to_string();
        let mut ax_fallback_reason: Option<String> = None;
        let mut perm_dialog: Option<Value> = None;
        let mut raw_ax_nodes: Vec<AxNode> = Vec::new();
        let mut ime_bounds: Option<AxBounds> = None;
        let mut toasts: Vec<String> = Vec::new();
        let mut ax_quality_val: Option<Value> = None;
        let ocr_lang = opts.ocr_lang.as_deref().unwrap_or("eng");

        let already_verified_non_blank = capture.capture_format == "helper_video_channel_b"
            || capture.capture_format.starts_with("scrcpy_live_");
        let screen_blank = !capture.capture_blocked
            && !capture.png_bytes.is_empty()
            && !already_verified_non_blank
            && is_blank_screenshot(&capture.png_bytes);
        let screen_state = if capture.capture_blocked {
            "secure_blocked"
        } else if screen_blank {
            "blank"
        } else {
            "normal"
        };

        let raw_cap_sha256 = {
            let mut rh = Sha256::new();
            rh.update(&capture.png_bytes);
            format!("{:x}", rh.finalize())
        };

        let mut delta_cache_hit = false;
        let delta_key_outer = agent_android_vision::CacheKey {
            serial: target_serial.unwrap_or("default").to_string(),
            window_generation_hash: format!(
                "{}|{}|pv={:?}",
                capture.foreground_package.clone().unwrap_or_default(),
                mode,
                opts.privacy_redact
            ),
            frame_hash: raw_cap_sha256.clone(),
        };

        if !capture.capture_blocked && mode != "none" {
            let need_ax =
                matches!(mode.as_str(), "ax" | "vision") || (mode == "auto" && !ax_cooling_down);
            let mut ax_elems = Vec::new();
            let mut ax_src = String::new();
            let mut cached_rgb: Option<image::RgbImage> = None;
            if ax_cooling_down && mode == "auto" {
                ax_fallback_reason = Some("AX_BUSY_COOLDOWN".into());
            }
            if need_ax {
                let ax_res = match prefetched_ax {
                    Some(res) => res,
                    None => {
                        self.backend
                            .dump_ax_tree(
                                target_serial,
                                false,
                                false,
                                opts.display_id,
                                Some(Duration::from_secs(10)),
                            )
                            .await
                    }
                };
                match ax_res {
                    Ok((ax, ax_toasts)) => {
                        *self
                            .tree_busy_until
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
                        perm_dialog = detect_permission_dialog(&ax.nodes);
                        toasts = ax_toasts;
                        ax_src = ax.source;
                        ime_bounds = ax.ime_bounds;
                        raw_ax_nodes = ax.nodes.clone();
                        ax_elems = ax
                            .nodes
                            .into_iter()
                            .enumerate()
                            .map(|(i, n)| ax_node_to_ui_element(i, n, &ax_src))
                            .collect();
                        if !capture.png_bytes.is_empty() {
                            let icon_indices: Vec<usize> = ax_elems
                                .iter()
                                .enumerate()
                                .filter(|&(i, el)| {
                                    el.label.trim().is_empty()
                                        && (el.role == "image"
                                            || raw_ax_nodes.get(i).is_some_and(|n| {
                                                n.class_name.contains("ImageView")
                                                    || n.class_name.contains("ImageButton")
                                            }))
                                })
                                .map(|(i, _)| i)
                                .collect();
                            if !icon_indices.is_empty() {
                                if cached_rgb.is_none() {
                                    if let Ok(dyn_img) = image::load_from_memory(&capture.png_bytes)
                                    {
                                        cached_rgb = Some(dyn_img.to_rgb8());
                                    }
                                }
                                if let Some(ref rgb_img) = cached_rgb {
                                    let mut candidates: Vec<UiElement> = icon_indices
                                        .iter()
                                        .map(|&i| {
                                            let mut c = ax_elems[i].clone();
                                            c.bounds = scale_bbox_between(
                                                c.bounds,
                                                disp_w,
                                                disp_h,
                                                rgb_img.width(),
                                                rgb_img.height(),
                                            );
                                            c.center = c.bounds.center();
                                            c.role = raw_ax_nodes
                                                .get(i)
                                                .map(|n| n.class_name.clone())
                                                .filter(|cls| {
                                                    cls.contains("ImageView")
                                                        || cls.contains("ImageButton")
                                                })
                                                .unwrap_or_else(|| "icon".to_string());
                                            c
                                        })
                                        .collect();
                                    let labeled =
                                        label_unlabeled_ax_icons(rgb_img, &mut candidates);
                                    if labeled > 0 {
                                        for (pos, &orig_idx) in icon_indices.iter().enumerate() {
                                            if !candidates[pos].label.trim().is_empty() {
                                                ax_elems[orig_idx].label =
                                                    candidates[pos].label.clone();
                                                if let Some(raw_node) =
                                                    raw_ax_nodes.get_mut(orig_idx)
                                                {
                                                    raw_node.label = candidates[pos].label.clone();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if err.code() == "AX_IDLE_TIMEOUT" {
                            *self
                                .tree_busy_until
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) =
                                Some(Instant::now() + Duration::from_secs(5));
                        }
                        ax_fallback_reason = Some(err.code().to_string());
                    }
                }
            }

            let ax_quality = if !ax_elems.is_empty() {
                let q = assess_ax_tree_quality(&ax_elems, disp_w, disp_h);
                ax_quality_val = serde_json::to_value(&q).ok();
                Some(q)
            } else {
                None
            };

            let isolate_host_onnx_cache = cfg!(test)
                && self.is_mock()
                && std::env::var_os(agent_android_vision::MODEL_DIR_ENV).is_none();
            let run_ocr = |png: &[u8]| -> Vec<UiElement> {
                if png.is_empty() {
                    return Vec::new();
                }
                let roi = opts.region.map_or_else(
                    || BBox::new(0, 0, 0, 0),
                    |r| {
                        let sr =
                            scale_region_between(r, disp_w, disp_h, capture.width, capture.height);
                        BBox::new(sr.x as i32, sr.y as i32, sr.width as i32, sr.height as i32)
                    },
                );
                let mut cache = self.ocr_cache.lock().unwrap_or_else(|e| e.into_inner());
                if isolate_host_onnx_cache {
                    let eng = agent_android_vision::TesseractOcrEngine {
                        min_confidence: 35.0,
                    };
                    agent_android_vision::run_ocr_cached_with_engine(
                        &eng,
                        &mut cache,
                        &raw_cap_sha256,
                        png,
                        roi,
                        ocr_lang,
                    )
                    .unwrap_or_default()
                } else {
                    run_ocr_cached(&mut cache, &raw_cap_sha256, png, roi, ocr_lang)
                        .unwrap_or_default()
                }
            };

            // Delta observation cache: unchanged (serial, window gen, frame) skips
            // redundant OCR/vision fusion. AX-only mode bypasses (AX is already cheap/live).
            let delta_cached: Option<Vec<UiElement>> = if mode != "ax" && mode != "none" {
                self.delta_cache.get(&delta_key_outer)
            } else {
                None
            };
            if let Some(cached) = delta_cached {
                delta_cache_hit = true;
                elements = cached;
                elements_source = "cache".into();
            }

            if delta_cache_hit {
                // skipped: cached fused elements reused
            } else {
                match mode.as_str() {
                    "ax" => {
                        elements = ax_elems;
                        elements_source = if ax_src.is_empty() {
                            "none".into()
                        } else {
                            ax_src
                        };
                    }
                    "ocr" => {
                        let ocr = run_ocr(&capture.png_bytes);
                        elements = if ocr.is_empty() {
                            ocr
                        } else {
                            let mut fused =
                                fuse_text_and_icons(ocr, Vec::new(), capture.width, capture.height);
                            scale_elements_between(
                                &mut fused,
                                capture.width,
                                capture.height,
                                disp_w,
                                disp_h,
                            );
                            fused
                        };
                        elements_source = "ocr".into();
                    }
                    "vision" => {
                        let run_yolo = !capture.png_bytes.is_empty()
                            && !isolate_host_onnx_cache
                            && onnx_compiled()
                            && onnx_model_available(None);
                        let (ocr, onnx_elems) = if run_yolo {
                            std::thread::scope(|s| {
                                let yolo_handle = s.spawn(|| {
                                    detect_onnx_icons(&capture.png_bytes, None).unwrap_or_default()
                                });
                                let ocr = run_ocr(&capture.png_bytes);
                                let onnx_elems = yolo_handle.join().unwrap_or_default();
                                (ocr, onnx_elems)
                            })
                        } else {
                            (run_ocr(&capture.png_bytes), Vec::new())
                        };
                        let ocr_label: String = ocr
                            .first()
                            .map(|e| e.source.clone())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                if isolate_host_onnx_cache {
                                    "tesseract".to_string()
                                } else {
                                    match agent_android_vision::active_ocr_backend() {
                                        "none" => "tesseract".to_string(),
                                        other => other.to_string(),
                                    }
                                }
                            });
                        let mut vision_parts: Vec<&str> = Vec::new();
                        if !ocr.is_empty() {
                            vision_parts.push(ocr_label.as_str());
                        }
                        let has_onnx = !onnx_elems.is_empty();
                        if has_onnx {
                            vision_parts.push("onnx");
                        }
                        let vision_fused = if !ocr.is_empty() || has_onnx {
                            // Vision Council: fuse OCR text + YOLO icons (drops chrome / bogus glyphs,
                            // merges wrapped text, binds captions to icons) even when YOLO is empty,
                            // then lazily name remaining generic icons (DINOv2 -> procedural heuristic).
                            let mut fused =
                                fuse_text_and_icons(ocr, onnx_elems, capture.width, capture.height);
                            if !capture.png_bytes.is_empty() {
                                if cached_rgb.is_none() {
                                    if let Ok(dyn_img) = image::load_from_memory(&capture.png_bytes)
                                    {
                                        cached_rgb = Some(dyn_img.to_rgb8());
                                    }
                                }
                                if let Some(ref rgb_img) = cached_rgb {
                                    classify_remaining_icons(rgb_img, &mut fused, None);
                                }
                            }
                            scale_elements_between(
                                &mut fused,
                                capture.width,
                                capture.height,
                                disp_w,
                                disp_h,
                            );
                            fused
                        } else {
                            Vec::new()
                        };
                        if !ax_elems.is_empty() && !vision_fused.is_empty() {
                            elements = enrich_vision_elements_with_ax(vision_fused, &ax_elems);
                            elements_source =
                                format!("hybrid({ax_src}+{})", vision_parts.join("+"));
                        } else if !ax_elems.is_empty() {
                            elements = ax_elems;
                            elements_source = ax_src;
                        } else {
                            elements = vision_fused;
                            elements_source = if vision_parts.is_empty() {
                                "tesseract".into()
                            } else {
                                vision_parts.join("+")
                            };
                        }
                    }
                    _ => {
                        // auto: AX first, auto-fusing OCR when AX tree quality is unusable / high blind area,
                        // or falling back to OCR on UIAUTOMATION_CONFLICT / AX_IDLE_TIMEOUT!
                        if !ax_elems.is_empty() {
                            let needs_ocr_fusion = ax_quality.as_ref().is_some_and(|q| {
                                q.quality == AxQuality::Unusable || q.blind_area_ratio >= 0.20
                            });
                            if needs_ocr_fusion {
                                let ocr = run_ocr(&capture.png_bytes);
                                let fused = if ocr.is_empty() {
                                    ocr
                                } else {
                                    let mut f = fuse_text_and_icons(
                                        ocr,
                                        Vec::new(),
                                        capture.width,
                                        capture.height,
                                    );
                                    scale_elements_between(
                                        &mut f,
                                        capture.width,
                                        capture.height,
                                        disp_w,
                                        disp_h,
                                    );
                                    f
                                };
                                if !fused.is_empty() {
                                    elements = enrich_vision_elements_with_ax(fused, &ax_elems);
                                    elements_source = format!("hybrid({ax_src}+ocr)");
                                } else {
                                    elements = ax_elems;
                                    elements_source = ax_src;
                                }
                            } else {
                                elements = ax_elems;
                                elements_source = ax_src;
                            }
                        } else {
                            let ocr = run_ocr(&capture.png_bytes);
                            elements = if ocr.is_empty() {
                                ocr
                            } else {
                                let mut f = fuse_text_and_icons(
                                    ocr,
                                    Vec::new(),
                                    capture.width,
                                    capture.height,
                                );
                                scale_elements_between(
                                    &mut f,
                                    capture.width,
                                    capture.height,
                                    disp_w,
                                    disp_h,
                                );
                                f
                            };
                            elements_source = if elements.is_empty() {
                                "none".into()
                            } else {
                                "ocr".into()
                            };
                        }
                    }
                }
            }
        }
        if mode != "ax" && mode != "none" && !delta_cache_hit && !elements.is_empty() {
            self.delta_cache
                .put(delta_key_outer.clone(), elements.clone());
        }
        let _ = delta_cache_hit;

        // Prune empty structural containers and non-clickable SystemUI status/nav chrome
        // before ref stabilization & SoM rendering so observe payloads stay compact and SoM
        // badges never pile up on invisible wrapper views or status bar icons.
        prune_observe_noise_elements(&mut elements, capture.foreground_package.as_deref(), disp_h);

        // Monotonic cross-snapshot ref stabilizer (`@eN` preserved for unchanged elements)
        if !elements.is_empty() {
            self.ref_stabilizer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stabilize(&mut elements, &raw_ax_nodes);
        }

        // Coordinated Privacy Mode: redact PII in elements, raw AX nodes, AND toasts, and mask
        // ALL flagged / password / structural-credential bounding boxes on the screenshot BEFORE
        // drawing SoM/grid, cropping, saving, or returning inline JPEG.
        let privacy_active = opts.privacy_redact.unwrap_or_else(privacy_mode_env_enabled);
        let mut privacy_masked_regions = 0usize;
        let mut final_png = capture.png_bytes.clone();
        let redaction = privacy_active.then_some(if opts.privacy_pseudonymize {
            RedactionMode::Pseudonymized
        } else {
            RedactionMode::Irreversible
        });
        if let Some(mode_red) = redaction {
            let mut flagged: Vec<BBox> = {
                let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
                let mut boxes = Vec::new();
                if !elements.is_empty() {
                    boxes.extend(redact_elements_and_collect_bounds(
                        &mut elements,
                        mode_red,
                        Some(&mut *store),
                    ));
                }
                if !raw_ax_nodes.is_empty() {
                    for b in redact_telling_apart(&mut raw_ax_nodes, mode_red, Some(&mut *store)) {
                        if !boxes.contains(&b) {
                            boxes.push(b);
                        }
                    }
                }
                let _ = redact_toasts(&mut toasts, mode_red, Some(&mut *store));
                boxes
            };
            // Always mask any password=true AX node bounds even if emptied by AgentHelper
            for n in &raw_ax_nodes {
                if n.password && n.bounds.width > 0 && n.bounds.height > 0 {
                    let b = BBox::new(n.bounds.x, n.bounds.y, n.bounds.width, n.bounds.height);
                    if !flagged.contains(&b) {
                        flagged.push(b);
                    }
                }
            }
            privacy_masked_regions = flagged.len();
            if !flagged.is_empty() && !final_png.is_empty() {
                let scaled_masks: Vec<BBox> = flagged
                    .iter()
                    .map(|&b| scale_bbox_between(b, disp_w, disp_h, capture.width, capture.height))
                    .collect();
                final_png = mask_png_regions(&final_png, &scaled_masks)?;
            }
        }
        let any_sensitive_pkg = capture
            .foreground_package
            .as_deref()
            .is_some_and(|p| self.policy.is_sensitive_package(p))
            || raw_ax_nodes
                .iter()
                .any(|n| self.policy.is_sensitive_package(&n.package));
        let mut wireframe_synthesized = false;
        if !capture.capture_blocked
            && !capture.flag_secure
            && !any_sensitive_pkg
            && (screen_blank || opts.wireframe)
        {
            let mut wf_elems = elements.clone();
            for el in &mut wf_elems {
                if is_sensitive_wireframe_element(el, &raw_ax_nodes) {
                    el.label = PRIVATE_PLACEHOLDER.to_string();
                }
            }
            let banner = if screen_blank {
                "AX WIREFRAME - BLANK SCREEN"
            } else {
                DEFAULT_WIREFRAME_BANNER
            };
            if let Ok(wf_png) =
                render_ax_wireframe_png(&wf_elems, disp_w.max(1), disp_h.max(1), banner)
            {
                final_png = wf_png;
                wireframe_synthesized = true;
            }
        }
        let thumbnail_b64 = if opts.include_thumbnail
            && !capture.capture_blocked
            && !capture.flag_secure
            && !any_sensitive_pkg
            && !final_png.is_empty()
            && (wireframe_synthesized || !raw_ax_nodes.is_empty())
        {
            let thumb_png_opt: Option<Vec<u8>> = if privacy_active || wireframe_synthesized {
                Some(final_png.clone())
            } else {
                let mut thumb_elems = elements.clone();
                let mut thumb_ax = raw_ax_nodes.clone();
                let mut thumb_boxes = redact_elements_and_collect_bounds(
                    &mut thumb_elems,
                    RedactionMode::Irreversible,
                    None,
                );
                for b in redact_ax_nodes(&mut thumb_ax, RedactionMode::Irreversible, None) {
                    if !thumb_boxes.contains(&b) {
                        thumb_boxes.push(b);
                    }
                }
                for n in &raw_ax_nodes {
                    if n.password && n.bounds.width > 0 && n.bounds.height > 0 {
                        let b = BBox::new(n.bounds.x, n.bounds.y, n.bounds.width, n.bounds.height);
                        if !thumb_boxes.contains(&b) {
                            thumb_boxes.push(b);
                        }
                    }
                }
                if thumb_boxes.is_empty() {
                    Some(capture.png_bytes.clone())
                } else {
                    let scaled_thumb_boxes: Vec<BBox> = thumb_boxes
                        .iter()
                        .map(|&b| {
                            scale_bbox_between(b, disp_w, disp_h, capture.width, capture.height)
                        })
                        .collect();
                    mask_png_regions(&capture.png_bytes, &scaled_thumb_boxes).ok()
                }
            };
            thumb_png_opt.and_then(|png| {
                encode_inline_image_sized(&png, Some("jpeg"), Some(240), Some(55))
                    .ok()
                    .map(|(b, _, _)| b.data)
            })
        } else {
            None
        };

        let png_w = if wireframe_synthesized {
            disp_w.max(1)
        } else {
            capture.width.max(1)
        };
        let png_h = if wireframe_synthesized {
            disp_h.max(1)
        } else {
            capture.height.max(1)
        };
        let (crop_origin_x, crop_origin_y, crop_src_w, crop_src_h) = if let Some(r) = opts.region {
            let cw = r.width.min(disp_w.saturating_sub(r.x)).max(1);
            let ch = r.height.min(disp_h.saturating_sub(r.y)).max(1);
            (r.x, r.y, cw, ch)
        } else {
            (0, 0, disp_w, disp_h)
        };
        if !final_png.is_empty() {
            if opts.som && !elements.is_empty() {
                let som_opts = SomOptions {
                    logical_size: Some((disp_w, disp_h)),
                    ..Default::default()
                };
                final_png = draw_som_markup_with_options(&final_png, &elements, som_opts)?;
            }
            if opts.grid {
                final_png = draw_coordinate_grid(&final_png, opts.grid_step.unwrap_or(200))?;
            }
            if opts.region.is_some() || opts.max_dim.is_some() {
                let png_region = opts
                    .region
                    .map(|r| scale_region_between(r, disp_w, disp_h, png_w, png_h));
                let (transformed, _, _) = transform_png(&final_png, png_region, opts.max_dim)?;
                final_png = transformed;
            }
        }

        let mut h = Sha256::new();
        h.update(&final_png);
        let sha256 = format!("{:x}", h.finalize());
        let seq = self.obs_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let obs_id = format!("obs_{seq}_{}", &sha256[..8]);

        let saved_path = if !final_png.is_empty() {
            let path = match validated_out {
                Some(p) => {
                    write_private_bytes(&p, &final_png)?;
                    p
                }
                None => self.write_capture(&OBSERVATIONS, &format!("{obs_id}.png"), &final_png)?,
            };
            Some(path)
        } else {
            None
        };

        let mut inline_image_size: Option<(u32, u32)> = None;
        let budget_cfg = ImageBudgetConfig::default();
        let inline_block = if opts.include_image && !final_png.is_empty() {
            let (block, iw, ih) = encode_inline_image_sized(
                &final_png,
                opts.image_format.as_deref(),
                opts.max_dim,
                opts.image_quality,
            )?;
            let raw_est = block.data.len() * 3 / 4;
            if block.data.len() > budget_cfg.max_b64_bytes || raw_est > budget_cfg.max_raw_bytes {
                let budgeted = enforce_image_budget(&final_png, &budget_cfg)?;
                let mime = if budgeted.format == "png" {
                    "image/png"
                } else {
                    "image/jpeg"
                };
                inline_image_size = Some((budgeted.width, budgeted.height));
                Some(InlineImageBlock {
                    block_type: "image".into(),
                    data: B64.encode(&budgeted.bytes),
                    mime_type: mime.into(),
                })
            } else {
                inline_image_size = Some((iw, ih));
                Some(block)
            }
        } else {
            None
        };

        let diff_val = if opts.include_diff {
            self.last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|prev| {
                    serde_json::to_value(diff_elements_ignoring_chrome(
                        &prev.elements,
                        &elements,
                        disp_h as i32,
                    ))
                    .unwrap_or(Value::Null)
                })
        } else {
            None
        };
        let ax_diff_summary = diff_val.as_ref().map(|d| {
            let added = d
                .get("added")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let removed = d
                .get("removed")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            format!("+{added}/-{removed}")
        });

        // Only a look at the screen settles an unknown outcome, not a capture that was blocked or
        // came back empty.
        let saw_screen = !capture.capture_blocked
            && (!elements.is_empty()
                || !raw_ax_nodes.is_empty()
                || !(capture.png_bytes.is_empty() || screen_blank));
        *self.last_obs.lock().unwrap_or_else(|e| e.into_inner()) = Some(CachedObservation {
            observation_id: obs_id.clone(),
            refs_generation: seq,
            takeover_gen,
            sha256: sha256.clone(),
            width: disp_w,
            height: disp_h,
            elements: elements.clone(),
            ax_nodes: raw_ax_nodes,
            ime_bounds,
            redaction,
        });
        // A fresh successful observation clears any `Outcome::Unknown` session taint. A HID
        // quarantine still owed is saved first; while it cannot be, the taint stays too.
        let _ = self.quarantine.settle();
        if saw_screen {
            self.taint.clear_on_observe(&obs_id);
        }
        self.journal.record_with_extras(
            "observe",
            Some(obs_id.clone()),
            capture.foreground_package.clone(),
            Outcome::Done,
            None,
            u64::try_from(observe_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            None,
            JournalRecordExtras {
                request_id: None,
                args_summary: Some(format!(
                    "elements_mode={mode}, som={}, grid={}, wireframe={}",
                    opts.som, opts.grid, wireframe_synthesized
                )),
                ax_diff_summary,
                thumbnail_b64: thumbnail_b64.clone(),
            },
        );

        let returned_elements: Vec<UiElement> = if opts.point_coords {
            let dpi = if capture.geometry.density_dpi > 0 {
                f64::from(capture.geometry.density_dpi)
            } else {
                160.0
            };
            let scale = 160.0 / dpi;
            elements
                .iter()
                .map(|el| {
                    let mut scaled = el.clone();
                    scaled.bounds.x = (f64::from(el.bounds.x) * scale).round() as i32;
                    scaled.bounds.y = (f64::from(el.bounds.y) * scale).round() as i32;
                    scaled.bounds.width = (f64::from(el.bounds.width) * scale).round() as i32;
                    scaled.bounds.height = (f64::from(el.bounds.height) * scale).round() as i32;
                    scaled.center = (
                        (f64::from(el.center.0) * scale).round() as i32,
                        (f64::from(el.center.1) * scale).round() as i32,
                    );
                    scaled
                })
                .collect()
        } else {
            elements.clone()
        };

        let mut payload = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "observation_id": obs_id,
            "refs_generation": seq,
            "timestamp": Utc::now().to_rfc3339(),
            "sha256": sha256,
            "width": disp_w,
            "height": disp_h,
            "geometry": capture.geometry,
            "capture_format": capture.capture_format,
            "flag_secure": capture.flag_secure,
            "capture_blocked": capture.capture_blocked,
            "screen_blank": screen_blank,
            "screen_state": screen_state,
            "wireframe_synthesized": wireframe_synthesized,
            "foreground_package": capture.foreground_package,
            "elements_source": elements_source,
            "element_count": returned_elements.len(),
            "elements": returned_elements,
            "toasts": toasts,
            "ime_bounds": ime_bounds,
            "image_path": saved_path.as_ref().map(|p| p.display().to_string()),
            "point_coords": opts.point_coords,
            "privacy_redacted": privacy_active,
            "privacy_masked_regions": privacy_masked_regions,
            "cache_hit": delta_cache_hit,
        });
        if let Some(ref thumb) = thumbnail_b64 {
            payload["thumbnail_b64"] = Value::String(thumb.clone());
            payload["thumbnail_mime"] = Value::String("image/jpeg".to_string());
        }
        if let Some((iw, ih)) = inline_image_size {
            payload["inline_image_size"] = json!({ "width": iw, "height": ih });
            let sx = if iw > 0 {
                crop_src_w as f64 / iw as f64
            } else {
                1.0
            };
            let sy = if ih > 0 {
                crop_src_h as f64 / ih as f64
            } else {
                1.0
            };
            payload["coordinate_mapping"] = json!({
                "capture_width": capture.width,
                "capture_height": capture.height,
                "source_width": crop_src_w,
                "source_height": crop_src_h,
                "origin_x": crop_origin_x,
                "origin_y": crop_origin_y,
                "inline_width": iw,
                "inline_height": ih,
                "scale_x": (sx * 10_000.0).round() / 10_000.0,
                "scale_y": (sy * 10_000.0).round() / 10_000.0,
            });
        }
        if let Some(q) = ax_quality_val {
            payload["ax_tree_quality"] = q;
        }
        if let Some(id) = opts.display_id {
            payload["display_id"] = Value::Number(id.into());
        }
        if let Some(reason) = ax_fallback_reason {
            payload["ax_fallback_reason"] = Value::String(reason);
        }
        if let Some(ws) = wait_stable_meta {
            payload["wait_stable"] = ws;
        }
        if let Some(d) = diff_val {
            payload["diff"] = d;
        }
        if let Some(dlg) = perm_dialog {
            payload["permission_dialog"] = dlg;
        }
        if opts.include_base64 && !final_png.is_empty() {
            let budgeted = enforce_image_budget(&final_png, &budget_cfg)?;
            payload["image_base64"] = Value::String(B64.encode(&budgeted.bytes));
            payload["image_base64_format"] = Value::String(budgeted.format);
        }
        if drain_steering {
            let human_msgs = self.steering.drain().unwrap_or_default();
            if !human_msgs.is_empty() {
                payload["human_said"] = serde_json::to_value(&human_msgs)?;
            }
        }

        Ok((payload, inline_block))
    }

    /// Generate a secret-redacted `0600` diagnostic JSON bundle inside runtime dir.
    pub async fn diagnose(
        &self,
        include_device: bool,
        output_path: Option<&str>,
        serial: Option<&str>,
        restrict_output: bool,
    ) -> CoreResult<Value> {
        self.diagnose_full(include_device, serial, output_path, None, restrict_output)
            .await
    }

    /// `diagnose` with an optional self-contained dark-mode HTML report (`html_output_path`,
    /// written `0600`). Output paths are unconfined; use [`Self::diagnose_full`] to confine them.
    pub async fn diagnose_with_options(
        &self,
        device_checks: bool,
        serial: Option<&str>,
        output_path: Option<&str>,
        html_output_path: Option<&str>,
    ) -> CoreResult<Value> {
        self.diagnose_full(device_checks, serial, output_path, html_output_path, false)
            .await
    }

    /// Full `diagnose` entry point; `restrict_output` confines both the JSON (`.json`) and HTML
    /// (`.html`) outputs to the private runtime directory.
    pub async fn diagnose_full(
        &self,
        include_device: bool,
        serial: Option<&str>,
        output_path: Option<&str>,
        html_output_path: Option<&str>,
        restrict_output: bool,
    ) -> CoreResult<Value> {
        self.diagnose_full_with_exports(
            include_device,
            serial,
            output_path,
            html_output_path,
            None,
            None,
            restrict_output,
        )
        .await
    }

    /// Full `diagnose` entry point with optional interactive step-replay timeline HTML
    /// (`timeline_output_path`) and OTLP/JSON trace export (`otel_output_path`), all written `0600`.
    #[allow(clippy::too_many_arguments)]
    pub async fn diagnose_full_with_exports(
        &self,
        include_device: bool,
        serial: Option<&str>,
        output_path: Option<&str>,
        html_output_path: Option<&str>,
        timeline_output_path: Option<&str>,
        otel_output_path: Option<&str>,
        restrict_output: bool,
    ) -> CoreResult<Value> {
        // Validate every destination before collecting any data.
        let html_path = html_output_path
            .map(|raw| {
                if restrict_output {
                    validate_mcp_output_path(raw, &self.runtime_dir, ".html")
                } else {
                    Ok(PathBuf::from(raw))
                }
            })
            .transpose()?;
        let timeline_path = timeline_output_path
            .map(|raw| {
                if restrict_output {
                    validate_mcp_output_path(raw, &self.runtime_dir, ".html")
                } else {
                    Ok(PathBuf::from(raw))
                }
            })
            .transpose()?;
        let otel_path = otel_output_path
            .map(|raw| {
                if restrict_output {
                    validate_mcp_output_path(raw, &self.runtime_dir, ".json")
                } else {
                    Ok(PathBuf::from(raw))
                }
            })
            .transpose()?;
        let doc = self.doctor(include_device, serial).await?;
        let cap = self.capabilities().await;
        let helper_diag = if include_device {
            self.backend
                .helper_diagnostics(self.eff_serial(serial))
                .await
        } else {
            json!({})
        };
        let adbd_pid = helper_diag.get("adbd_pid").cloned().unwrap_or(Value::Null);
        let helper_startup_timings = helper_diag
            .get("helper_startup_timings")
            .cloned()
            .unwrap_or(Value::Null);
        let recent_entries = self.journal.recent(256);
        let journal_entries = serde_json::to_value(
            recent_entries
                .iter()
                .rev()
                .take(64)
                .rev()
                .cloned()
                .collect::<Vec<_>>(),
        )?;
        let mut bundle = json!({
            "generated_at": Utc::now().to_rfc3339(),
            "doctor": doc,
            "capabilities": cap,
            "helper_diagnostics": helper_diag,
            "helper_startup_timings": helper_startup_timings,
            "adbd_pid": adbd_pid,
            "taint": self.taint.state(),
            "journal": journal_entries,
        });
        let serial_to_redact = self
            .backend
            .resolve_serial(self.eff_serial(serial))
            .await
            .ok();
        redact_diagnose_value(&mut bundle, serial_to_redact.as_deref());
        let redacted = serde_json::to_string_pretty(&bundle)?;

        let path = match output_path {
            Some(raw) => {
                if restrict_output {
                    validate_mcp_output_path(raw, &self.runtime_dir, ".json")?
                } else {
                    PathBuf::from(raw)
                }
            }
            None => ensure_private_dir(&self.runtime_dir)?
                .join(format!("diagnose_{}.json", Utc::now().timestamp())),
        };
        write_private_bytes(&path, redacted.as_bytes())?;

        let mut result = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "report_path": path.display().to_string(),
            "mode": "0600",
            "redacted": true,
            "adbd_pid": adbd_pid,
            "helper_startup_timings": helper_startup_timings,
        });
        let mut redacted_bundle: Option<Value> = None;
        let mut get_redacted_bundle = || -> CoreResult<Value> {
            if let Some(ref b) = redacted_bundle {
                return Ok(b.clone());
            }
            let mut b = bundle.clone();
            if let Some(map) = b.as_object_mut() {
                if let Some(entries) = map.get("journal").cloned() {
                    map.insert("journal_entries".into(), entries);
                }
            }
            redacted_bundle = Some(b.clone());
            Ok(b)
        };
        if let Some(html_path) = html_path {
            let b = get_redacted_bundle()?;
            let html = crate::html_report::render_diagnose_html(&b);
            write_private_bytes(&html_path, html.as_bytes())?;
            result["html_path"] = Value::String(html_path.display().to_string());
        }
        if timeline_path.is_some() || otel_path.is_some() {
            let mut entries_val = serde_json::to_value(&recent_entries)?;
            redact_diagnose_value(&mut entries_val, serial_to_redact.as_deref());
            let redacted_entries: Vec<JournalEntry> = serde_json::from_value(entries_val)?;
            if let Some(tl_path) = timeline_path {
                let b = get_redacted_bundle()?;
                let tl_html = crate::html_report::render_timeline_html(&redacted_entries, Some(&b));
                write_private_bytes(&tl_path, tl_html.as_bytes())?;
                result["timeline_path"] = Value::String(tl_path.display().to_string());
            }
            if let Some(ot_path) = otel_path {
                let otel =
                    crate::html_report::build_otel_trace_json(&redacted_entries, "agent-android");
                let otel_bytes = serde_json::to_vec_pretty(&otel)?;
                write_private_bytes(&ot_path, &otel_bytes)?;
                result["otel_path"] = Value::String(ot_path.display().to_string());
            }
        }
        Ok(result)
    }

    pub(super) async fn collect_vlm_inputs(
        &self,
        cfg: &VlmConfig,
        serial: Option<&str>,
    ) -> CoreResult<(
        Vec<u8>,
        Vec<BBox>,
        bool,
        Option<String>,
        u32,
        u32,
        Vec<GroundingElement>,
    )> {
        // Preflight configuration/TLS before touching device or network.
        validate_vlm_ready(cfg, false, None, &self.policy.blocked_prefixes)?;
        let eff_ser = self.eff_serial(serial);
        let (cap, fg_res, ax_res) = tokio::join!(
            self.backend
                .capture_screen(eff_ser, true, None, Some(Duration::from_secs(10))),
            self.backend.get_foreground_state(eff_ser),
            self.backend
                .dump_ax_tree(eff_ser, false, false, None, Some(Duration::from_secs(6))),
        );
        let capture = cap?;
        let mut fg_pkgs: Vec<String> = fg_res.map(|fg| fg.visible_packages).unwrap_or_default();
        if let Some(ref fg) = capture.foreground_package {
            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(fg)) {
                fg_pkgs.push(fg.clone());
            }
        }
        for pkg in &fg_pkgs {
            validate_vlm_ready(
                cfg,
                capture.flag_secure || capture.capture_blocked,
                Some(pkg),
                &self.policy.blocked_prefixes,
            )?;
        }
        validate_vlm_ready(
            cfg,
            capture.flag_secure || capture.capture_blocked,
            capture.foreground_package.as_deref(),
            &self.policy.blocked_prefixes,
        )?;
        // Fail closed if accessibility tree dump fails: NEVER send unredacted pixels with `redact_boxes = []`.
        let (mut ax, _) = ax_res.map_err(|err| {
            CoreError::policy(
                "VLM_REDACTION_UNAVAILABLE",
                format!(
                    "VLM export refused: accessibility tree unavailable for PII redaction ({err})."
                ),
            )
        })?;
        for (pkg, _) in
            sensitive_packages_by_area(&self.policy, &ax.nodes, capture.width, capture.height, 0.15)
        {
            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                fg_pkgs.push(pkg);
            }
        }
        for pkg in &fg_pkgs {
            validate_vlm_ready(
                cfg,
                capture.flag_secure || capture.capture_blocked,
                Some(pkg),
                &self.policy.blocked_prefixes,
            )?;
        }
        if capture.png_bytes.is_empty() {
            return Err(CoreError::coded(
                "CAPTURE_EMPTY",
                "Screen capture returned empty image bytes.",
            ));
        }
        let mut redact_boxes: Vec<BBox> = Vec::new();
        {
            let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
            redact_boxes.extend(redact_ax_nodes(
                &mut ax.nodes,
                RedactionMode::Irreversible,
                Some(&mut *store),
            ));
            for n in &ax.nodes {
                if n.password && n.bounds.width > 0 && n.bounds.height > 0 {
                    let b = BBox::new(n.bounds.x, n.bounds.y, n.bounds.width, n.bounds.height);
                    if !redact_boxes.contains(&b) {
                        redact_boxes.push(b);
                    }
                }
            }
        }
        // Run OCR PII/NER detection (`detect_pii_spans` + `detect_ner_spans_hybrid`) over OCR text elements
        // and union all detected boxes with AX redaction boxes before encoding for VLM.
        let mut h = Sha256::new();
        h.update(&capture.png_bytes);
        let raw_sha = format!("{:x}", h.finalize());
        let mut ocr_elems = {
            let mut cache = self.ocr_cache.lock().unwrap_or_else(|e| e.into_inner());
            match run_ocr_cached(
                &mut cache,
                &raw_sha,
                &capture.png_bytes,
                BBox::new(0, 0, 0, 0),
                "kor+eng",
            ) {
                Ok(elems) if !elems.is_empty() => elems,
                _ => run_ocr_cached(
                    &mut cache,
                    &raw_sha,
                    &capture.png_bytes,
                    BBox::new(0, 0, 0, 0),
                    "eng",
                )
                .unwrap_or_default(),
            }
        };
        if !ocr_elems.is_empty() {
            let ocr_boxes = {
                let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
                redact_elements_and_collect_bounds(
                    &mut ocr_elems,
                    RedactionMode::Irreversible,
                    Some(&mut *store),
                )
            };
            for b in ocr_boxes {
                if b.width > 0 && b.height > 0 && !redact_boxes.contains(&b) {
                    redact_boxes.push(b);
                }
            }
        }
        let grounding_elements: Vec<GroundingElement> = ax
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.password && n.bounds.width > 0 && n.bounds.height > 0)
            .take(80)
            .map(|(i, n)| {
                let ui = ax_node_to_ui_element(i, n.clone(), &ax.source);
                GroundingElement::new(ui.element_ref, ui.label, ui.role, ui.bounds)
            })
            .collect();
        Ok((
            capture.png_bytes,
            redact_boxes,
            capture.flag_secure || capture.capture_blocked,
            capture.foreground_package,
            capture.width.max(1),
            capture.height.max(1),
            grounding_elements,
        ))
    }

    /// Strictly opt-in, PII-redacted VLM visual assertion (`allow_vlm` must be `true`, and
    /// `AGENT_ANDROID_VLM_BASE_URL` / `AGENT_ANDROID_VLM_MODEL` must be configured).
    /// Fails closed with `VLM_NOT_CONFIGURED`, `FLAG_SECURE_BLOCKED`, or `BLOCKED_SENSITIVE_APP`.
    pub async fn visual_assert(
        &self,
        prompt: &str,
        allow_vlm: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        let mut cfg = VlmConfig::from_env();
        cfg.allow_vlm = allow_vlm;
        self.visual_assert_with_config(prompt, &cfg, serial, session_key)
            .await
    }

    /// Opt-in VLM visual assertion with an explicit [`VlmConfig`].
    pub async fn visual_assert_with_config(
        &self,
        prompt: &str,
        cfg: &VlmConfig,
        serial: Option<&str>,
        _session_key: Option<&str>,
    ) -> CoreResult<Value> {
        let (png_bytes, redact_boxes, flag_secure, fg_pkg, _, _, _) =
            self.collect_vlm_inputs(cfg, serial).await?;
        let masked_count = redact_boxes.len();
        let res = call_vlm_visual_assert(
            cfg,
            &png_bytes,
            &redact_boxes,
            prompt,
            flag_secure,
            fg_pkg.as_deref(),
            &self.policy.blocked_prefixes,
        )
        .await?;
        Ok(json!({
            "ok": res.pass,
            "outcome": Outcome::Done.as_str(),
            "pass": res.pass,
            "thought": res.thought,
            "message": res.message,
            "model": res.model,
            "image_sha256": res.image_sha256,
            "untrusted": res.untrusted,
            "privacy_redacted": true,
            "privacy_masked_regions": masked_count,
            "foreground_package": fg_pkg,
        }))
    }

    /// Strictly opt-in, PII-redacted VLM visual query.
    /// Fails closed with `VLM_NOT_CONFIGURED`, `FLAG_SECURE_BLOCKED`, or `BLOCKED_SENSITIVE_APP`.
    pub async fn visual_query(
        &self,
        prompt: &str,
        allow_vlm: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        let mut cfg = VlmConfig::from_env();
        cfg.allow_vlm = allow_vlm;
        self.visual_query_with_config(prompt, &cfg, serial, session_key)
            .await
    }

    /// Opt-in VLM visual query with an explicit [`VlmConfig`].
    pub async fn visual_query_with_config(
        &self,
        prompt: &str,
        cfg: &VlmConfig,
        serial: Option<&str>,
        _session_key: Option<&str>,
    ) -> CoreResult<Value> {
        let (png_bytes, redact_boxes, flag_secure, fg_pkg, _, _, _) =
            self.collect_vlm_inputs(cfg, serial).await?;
        let masked_count = redact_boxes.len();
        let res = call_vlm_visual_query(
            cfg,
            &png_bytes,
            &redact_boxes,
            prompt,
            flag_secure,
            fg_pkg.as_deref(),
            &self.policy.blocked_prefixes,
        )
        .await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "answer": res.answer,
            "data": res.data,
            "model": res.model,
            "image_sha256": res.image_sha256,
            "untrusted": res.untrusted,
            "privacy_redacted": true,
            "privacy_masked_regions": masked_count,
            "foreground_package": fg_pkg,
        }))
    }

    /// Strictly opt-in, PII-redacted VLM visual grounding (`aiAct`).
    ///
    /// When `execute == false` (default), returns the bounds-validated grounded action plan in
    /// read-only mode. When `execute == true`, executes the grounded action through [`Self::act`]
    /// (enforcing full `allow_control`, risk ladder, and safety policies).
    pub async fn visual_ground(
        &self,
        goal: &str,
        allow_vlm: bool,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.visual_ground_with_control(
            goal,
            allow_vlm,
            execute,
            serial,
            session_key,
            false,
            None,
            None,
        )
        .await
    }

    /// Strictly opt-in, PII-redacted VLM visual grounding (`aiAct`) with control-plane threading
    /// (`confirm_risky`, `control_epoch`, `approval_receipt`).
    #[allow(clippy::too_many_arguments)]
    pub async fn visual_ground_with_control(
        &self,
        goal: &str,
        allow_vlm: bool,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        confirm_risky: bool,
        control_epoch: Option<u64>,
        approval_receipt: Option<crate::approval::ApprovalReceipt>,
    ) -> CoreResult<Value> {
        let mut cfg = VlmConfig::from_env();
        cfg.allow_vlm = allow_vlm;
        self.visual_ground_with_config_and_control(
            goal,
            &cfg,
            execute,
            serial,
            session_key,
            confirm_risky,
            control_epoch,
            approval_receipt,
        )
        .await
    }

    /// Opt-in VLM visual grounding (`aiAct`) with an explicit [`VlmConfig`].
    pub async fn visual_ground_with_config(
        &self,
        goal: &str,
        cfg: &VlmConfig,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.visual_ground_with_config_and_control(
            goal,
            cfg,
            execute,
            serial,
            session_key,
            false,
            None,
            None,
        )
        .await
    }

    /// Opt-in VLM visual grounding (`aiAct`) with an explicit [`VlmConfig`] and control-plane
    /// threading (`confirm_risky`, `control_epoch`, `approval_receipt`).
    #[allow(clippy::too_many_arguments)]
    pub async fn visual_ground_with_config_and_control(
        &self,
        goal: &str,
        cfg: &VlmConfig,
        execute: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        confirm_risky: bool,
        control_epoch: Option<u64>,
        approval_receipt: Option<crate::approval::ApprovalReceipt>,
    ) -> CoreResult<Value> {
        if execute {
            self.enforce_control_enabled_and_not_paused("visual_ground_execute")?;
        }
        let (png_bytes, redact_boxes, flag_secure, fg_pkg, screen_w, screen_h, grounding_elements) =
            self.collect_vlm_inputs(cfg, serial).await?;
        let masked_count = redact_boxes.len();
        let res = call_vlm_visual_ground(
            cfg,
            &png_bytes,
            &redact_boxes,
            goal,
            (screen_w, screen_h),
            &grounding_elements,
            flag_secure,
            fg_pkg.as_deref(),
            &self.policy.blocked_prefixes,
        )
        .await?;

        let executed_result = if execute {
            let eff_ser = self.eff_serial(serial).map(ToString::to_string);
            let sk = session_key.map(ToString::to_string);
            let resolved_ref_el = res.action.ref_id.as_deref().and_then(|rid| {
                grounding_elements
                    .iter()
                    .find(|el| el.ref_id.eq_ignore_ascii_case(rid))
            });
            let resolved_xy = match (res.action.x, res.action.y) {
                (Some(x), Some(y)) => (Some(f64::from(x)), Some(f64::from(y))),
                _ => match resolved_ref_el {
                    Some(el) => {
                        let (cx, cy) = el.bounds.center();
                        (Some(f64::from(cx)), Some(f64::from(cy)))
                    }
                    None => (None, None),
                },
            };
            let mut act = AndroidAction {
                serial: eff_ser,
                session_key: sk,
                confirm_risky,
                control_epoch,
                approval_receipt,
                label: resolved_ref_el
                    .map(|el| el.label.clone())
                    .filter(|l| !l.trim().is_empty()),
                ..Default::default()
            };
            match res.action.kind {
                GroundedActionKind::Tap => {
                    act.action = "tap".into();
                    act.x = resolved_xy.0;
                    act.y = resolved_xy.1;
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::DoubleTap => {
                    act.action = "double_tap".into();
                    act.x = resolved_xy.0;
                    act.y = resolved_xy.1;
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::LongPress => {
                    act.action = "long_press".into();
                    act.x = resolved_xy.0;
                    act.y = resolved_xy.1;
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::Fill => {
                    act.action = "fill".into();
                    act.x = resolved_xy.0;
                    act.y = resolved_xy.1;
                    act.text = res.action.text.clone();
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::Swipe => {
                    act.action = "swipe".into();
                    act.x = res.action.x.map(f64::from);
                    act.y = res.action.y.map(f64::from);
                    act.x2 = res.action.x2.map(f64::from);
                    act.y2 = res.action.y2.map(f64::from);
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::PressKey => {
                    act.action = "press_key".into();
                    act.key = res.action.key.clone();
                    Some(self.act(&act).await?)
                }
                GroundedActionKind::Assert | GroundedActionKind::NoOp => None,
            }
        } else {
            None
        };

        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "action": res.action,
            "screen_width": res.screen_width,
            "screen_height": res.screen_height,
            "model": res.model,
            "image_sha256": res.image_sha256,
            "cached": res.cached,
            "untrusted": res.untrusted,
            "privacy_redacted": true,
            "privacy_masked_regions": masked_count,
            "foreground_package": fg_pkg,
            "executed": executed_result.is_some(),
        });
        if let Some(exec_val) = executed_result {
            out["execution_result"] = exec_val;
        }
        Ok(out)
    }

    /// Capture device audio for `duration_ms` via `HelperAudioClient` (honest `AUDIO_UNSUPPORTED`
    /// on Android API < 30), apply RMS silence gate, save `0600` WAV, and optionally transcribe
    /// via local Whisper (`transcribe_wav_file`).
    pub async fn audio_listen(
        &self,
        duration_ms: u64,
        transcribe: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.audio_listen_with_source(duration_ms, transcribe, None, serial, session_key)
            .await
    }

    /// Capture device audio with an explicit audio source (`"mic"` | `"playback"` | `"auto"`).
    pub async fn audio_listen_with_source(
        &self,
        duration_ms: u64,
        transcribe: bool,
        source: Option<&str>,
        serial: Option<&str>,
        _session_key: Option<&str>,
    ) -> CoreResult<Value> {
        if self.policy.is_paused() {
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.policy.pause_reason() }),
            ));
        }
        if duration_ms == 0 {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "audio_listen duration_ms must be > 0.",
            ));
        }
        let eff_ser = self.eff_serial(serial);
        let (st_res, fg_res, ax_res) = tokio::join!(
            self.backend.get_status(eff_ser),
            self.backend.get_foreground_state(eff_ser),
            self.backend
                .dump_ax_tree(eff_ser, false, false, None, Some(Duration::from_secs(4))),
        );
        let mut fg_pkgs: Vec<String> = fg_res.map(|fg| fg.visible_packages).unwrap_or_default();
        if let Ok(st) = st_res {
            if st.in_call {
                self.policy.record_policy_refusal();
                return Err(CoreError::policy_with_details(
                    "INCOMING_CALL_ACTIVE",
                    format!(
                        "audio_listen refused while a phone/VoIP call is active ({}).",
                        st.call.state
                    ),
                    serde_json::to_value(&st.call)?,
                ));
            }
            if st.flag_secure {
                self.policy.record_policy_refusal();
                return Err(CoreError::policy(
                    "FLAG_SECURE_BLOCKED",
                    "audio_listen refused while FLAG_SECURE is active.",
                ));
            }
            if let Some(fg) = st.foreground_package {
                if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&fg)) {
                    fg_pkgs.push(fg);
                }
            }
        }
        if let Ok((ax, _)) = ax_res {
            for (pkg, _) in sensitive_packages_by_area(&self.policy, &ax.nodes, 1080, 2400, 0.15) {
                if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                    fg_pkgs.push(pkg);
                }
            }
        }
        if let Some(sens) = fg_pkgs.iter().find(|p| self.policy.is_sensitive_package(p)) {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy_with_details(
                "BLOCKED_SENSITIVE_APP",
                format!("audio_listen refused while sensitive package '{sens}' is visible."),
                json!({ "package": sens }),
            ));
        }
        let dur_ms = duration_ms.clamp(100, 30_000);
        let captured = self
            .backend
            .capture_audio_with_source(dur_ms, source, eff_ser)
            .await?;
        let pcm = captured.pcm;
        let fmt = captured.format;
        let api_level = captured.api_level;
        let levels = analyze_pcm16(&pcm, fmt, DEFAULT_SILENCE_GATE_DB);
        let wav = encode_wav_pcm16(&pcm, fmt);
        let wav_name = format!("audio_{}.wav", Utc::now().timestamp_millis());
        let wav_path = self.write_capture(&AUDIO, &wav_name, &wav)?;

        let transcript = if transcribe {
            Some(transcribe_wav_file(
                &wav_path,
                levels.rms_dbfs,
                &WhisperConfig::default(),
            )?)
        } else {
            None
        };

        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "api_level": api_level,
            "duration_ms": levels.duration_ms,
            "sample_rate": fmt.sample_rate,
            "channels": fmt.channels,
            "pcm_bytes": pcm.len(),
            "wav_path": wav_path.display().to_string(),
            "rms_db": levels.rms_dbfs,
            "peak_db": levels.peak_dbfs,
            "speech_detected": levels.speech,
            "transcribed": transcript.is_some(),
            "transcript": transcript,
            "untrusted": true,
        }))
    }

    /// Execute a Maestro-compatible [`FlowSpec`] against this [`AndroidClient`].
    pub async fn run_flow(
        &self,
        spec: &FlowSpec,
        opts: FlowRunOptions,
    ) -> CoreResult<FlowRunReport> {
        Ok(execute_flow(self, spec, &opts).await)
    }

    /// Run an offline benchmark suite (`"eval"` | `"corpus"` / `"corpus_116"` | `"safety"` | `"all"`),
    /// optionally writing a `0600` JUnit XML report.
    pub async fn run_bench(
        &self,
        suite: &str,
        junit_output_path: Option<&Path>,
        category: Option<BenchCategory>,
    ) -> CoreResult<Value> {
        let key = suite.trim().to_ascii_lowercase();
        let mut out = match key.as_str() {
            "eval" | "eval_12" => {
                let summary = run_builtin_eval_corpus();
                if let Some(jpath) = junit_output_path {
                    let xml = render_junit_xml(&eval_summary_to_junit(&summary, "eval_12"));
                    write_private_bytes(jpath, xml.as_bytes())?;
                }
                json!({
                    "ok": summary.ok,
                    "outcome": Outcome::Done.as_str(),
                    "suite": "eval",
                    "summary": summary,
                })
            }
            "corpus" | "corpus_116" | "116" => {
                let report = run_116_task_corpus_offline(category);
                if let Some(jpath) = junit_output_path {
                    let suite = JunitSuite::from_cases(
                        "corpus_116",
                        corpus_report_to_junit_cases(category, &report),
                    );
                    let xml = render_junit_xml(&suite);
                    write_private_bytes(jpath, xml.as_bytes())?;
                }
                json!({
                    "ok": report.all_verified,
                    "outcome": Outcome::Done.as_str(),
                    "suite": "corpus_116",
                    "mode": "offline_eval_self_check",
                    "live_emulator_harness": false,
                    "report": report,
                })
            }
            "corpus_live" | "live" => {
                struct ClientLiveCorpusDriver<'a> {
                    client: &'a AndroidClient,
                }
                #[async_trait::async_trait]
                impl<'a> LiveCorpusDriver for ClientLiveCorpusDriver<'a> {
                    async fn setup_task(
                        &self,
                        _task: &CorpusTask,
                        _setup: &AospTaskSetupSpec,
                    ) -> Result<(), String> {
                        Ok(())
                    }
                    async fn execute_task(&self, _task: &CorpusTask) -> Result<(), String> {
                        Ok(())
                    }
                    async fn collect_eval_snapshot(
                        &self,
                        task: &CorpusTask,
                    ) -> Result<crate::eval::EvalSnapshot, String> {
                        if self.client.is_mock() {
                            return Ok(task.mock_pass_snapshot.clone());
                        }
                        let mut probes = crate::eval::RequiredEvalProbes::default();
                        for a in &task.spec.assertions {
                            crate::eval::collect_required_probes(&a.condition, &mut probes);
                        }
                        let (baseline_sha, baseline_obs_id) = {
                            let guard = self
                                .client
                                .last_obs
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            (
                                guard.as_ref().map(|o| o.sha256.clone()),
                                guard.as_ref().map(|o| o.observation_id.clone()),
                            )
                        };
                        let eff_ser = self.client.eff_serial(None).map(ToString::to_string);
                        self.client
                            .build_eval_snapshot(
                                eff_ser,
                                task.spec.display_id,
                                None,
                                baseline_sha.as_deref(),
                                baseline_obs_id.as_deref(),
                                0,
                                &probes,
                            )
                            .await
                            .map_err(|e| e.to_string())
                    }
                    async fn teardown_task(
                        &self,
                        _task: &CorpusTask,
                        _setup: &AospTaskSetupSpec,
                    ) -> Result<(), String> {
                        Ok(())
                    }
                }
                let tasks = build_116_task_corpus();
                let runner = LiveCorpusRunner::new(ClientLiveCorpusDriver { client: self });
                let report = runner.run_tasks(&tasks, category).await;
                if let Some(jpath) = junit_output_path {
                    let xml = live_corpus_report_to_junit_xml(&report);
                    write_private_bytes(jpath, xml.as_bytes())?;
                }
                let is_mock = self.is_mock();
                json!({
                    "ok": report.failed_tasks == 0,
                    "outcome": Outcome::Done.as_str(),
                    "suite": "corpus_live",
                    "mode": if is_mock { "mock_corpus_harness" } else { "live_probe_read_only" },
                    "live_emulator_harness": false,
                    "mutating_setup_executed": false,
                    "report": report,
                })
            }
            "safety" => {
                let report = run_safety_bench();
                if let Some(jpath) = junit_output_path {
                    let xml = render_junit_xml(&safety_bench_to_junit(&report, "safety"));
                    write_private_bytes(jpath, xml.as_bytes())?;
                }
                json!({
                    "ok": report.ok,
                    "outcome": Outcome::Done.as_str(),
                    "suite": "safety",
                    "report": report,
                })
            }
            "all" => {
                let eval_summary = run_builtin_eval_corpus();
                let corpus_report = run_116_task_corpus_offline(category);
                let safety_report = run_safety_bench();
                if let Some(jpath) = junit_output_path {
                    let mut cases = eval_summary_to_junit(&eval_summary, "eval_12").cases;
                    cases.extend(corpus_report_to_junit_cases(category, &corpus_report));
                    cases.extend(safety_bench_to_junit(&safety_report, "safety").cases);
                    let combined = JunitSuite::from_cases("all", cases);
                    let xml = render_junit_xml(&combined);
                    write_private_bytes(jpath, xml.as_bytes())?;
                }
                json!({
                    "ok": eval_summary.ok && corpus_report.all_verified && safety_report.ok,
                    "outcome": Outcome::Done.as_str(),
                    "suite": "all",
                    "eval": eval_summary,
                    "corpus_116": corpus_report,
                    "safety": safety_report,
                })
            }
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!(
                        "Unsupported bench suite '{other}' (expected eval|corpus|corpus_live|safety|all)."
                    ),
                ));
            }
        };
        if let Some(jpath) = junit_output_path {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "junit_path".into(),
                    Value::String(jpath.display().to_string()),
                );
            }
        }
        Ok(out)
    }
}

/// Deterministic 384-d L2-normalized spatial luma descriptor for offline prototype generation
/// when `icon_cls/visual.onnx` is not yet installed.
fn corpus_report_to_junit_cases(
    category: Option<BenchCategory>,
    report: &CorpusReport,
) -> Vec<JunitTestCase> {
    build_116_task_corpus()
        .into_iter()
        .filter(|t| category.is_none_or(|c| t.category == c))
        .map(|task| {
            let matching_fail = report
                .failures
                .iter()
                .find(|f| f.contains(&task.id))
                .cloned();
            JunitTestCase {
                name: task.id,
                classname: format!("corpus_116.{:?}", task.category),
                time_secs: 0.0,
                failure: matching_fail.map(|msg| JunitFailure {
                    message: msg,
                    failure_type: "CorpusTaskFailure".into(),
                    details: None,
                }),
                skipped: None,
                system_out: None,
            }
        })
        .collect()
}

fn procedural_crop_descriptor(crop: &image::RgbImage) -> Vec<f32> {
    let grid_w = 24usize;
    let grid_h = 16usize; // 24 * 16 == 384 == ICON_CLS_EMBED_DIM
    let (cw, ch) = crop.dimensions();
    let mut vec = vec![0.0f32; ICON_CLS_EMBED_DIM];
    for gy in 0..grid_h {
        let y0 = (gy as u32 * ch) / grid_h as u32;
        let y1 = (((gy + 1) as u32 * ch) / grid_h as u32).max(y0 + 1).min(ch);
        for gx in 0..grid_w {
            let x0 = (gx as u32 * cw) / grid_w as u32;
            let x1 = (((gx + 1) as u32 * cw) / grid_w as u32).max(x0 + 1).min(cw);
            let mut sum = 0.0f32;
            let mut cnt = 0.0f32;
            for y in y0..y1 {
                for x in x0..x1 {
                    let p = crop.get_pixel(x, y);
                    let luma = (0.299 * f32::from(p[0])
                        + 0.587 * f32::from(p[1])
                        + 0.114 * f32::from(p[2]))
                        / 255.0;
                    sum += luma;
                    cnt += 1.0;
                }
            }
            vec[gy * grid_w + gx] = if cnt > 0.0 { sum / cnt } else { 0.0 };
        }
    }
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > f32::EPSILON {
        for v in &mut vec {
            *v /= norm;
        }
    } else {
        vec[0] = 1.0;
    }
    vec
}

/// Inspect a `UiElement` (and matching `AxNode`s by identity/bounds, never by mismatched index)
/// to determine whether its label must be redacted in a synthesized wireframe PNG.
pub(super) fn is_sensitive_wireframe_element(el: &UiElement, raw_ax_nodes: &[AxNode]) -> bool {
    if el.label == PRIVATE_PLACEHOLDER
        || is_credential_context(&el.label)
        || el.resource_id.as_deref().is_some_and(is_credential_context)
        || !detect_pii_spans(&el.label, false).is_empty()
        || !detect_ner_spans_hybrid(&el.label, None).is_empty()
    {
        return true;
    }
    raw_ax_nodes.iter().any(|n| {
        if !n.password {
            return false;
        }
        if !n.resource_id.is_empty() && el.resource_id.as_deref() == Some(n.resource_id.as_str()) {
            return true;
        }
        if n.bounds.width > 0 && n.bounds.height > 0 && el.bounds.width > 0 && el.bounds.height > 0
        {
            let x1 = n.bounds.x.max(el.bounds.x);
            let y1 = n.bounds.y.max(el.bounds.y);
            let x2 = (n.bounds.x + n.bounds.width).min(el.bounds.x + el.bounds.width);
            let y2 = (n.bounds.y + n.bounds.height).min(el.bounds.y + el.bounds.height);
            return x2 > x1 && y2 > y1;
        }
        false
    })
}

/// A runtime subdirectory of captures and the file names the tool gives them.
struct CaptureKind {
    dir: &'static str,
    prefix: &'static str,
    suffix: &'static str,
}

const OBSERVATIONS: CaptureKind = CaptureKind {
    dir: "observations",
    prefix: "obs_",
    suffix: ".png",
};
const AUDIO: CaptureKind = CaptureKind {
    dir: "audio",
    prefix: "audio_",
    suffix: ".wav",
};
const MAX_CAPTURE_FILES: usize = 20;
const MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;

/// Delete the oldest `kind` files in `dir` that the program `wrote` beyond `max_files` /
/// `max_bytes`. `newest` counts against both limits but is never deleted. Other files are left
/// alone.
fn prune_captures(
    dir: &Path,
    kind: &CaptureKind,
    newest: &Path,
    wrote: impl Fn(&str) -> bool,
    max_files: usize,
    max_bytes: u64,
) -> CoreResult<()> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(kind.prefix) || !name.ends_with(kind.suffix) || !wrote(&name) {
            continue;
        }
        // Another process sharing the runtime directory may prune the same file.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        let older = newest != path;
        found.push((older, std::cmp::Reverse(meta.modified()?), path, meta.len()));
    }
    found.sort();
    let mut bytes = 0u64;
    for (index, (older, _, path, len)) in found.into_iter().enumerate() {
        bytes = bytes.saturating_add(len);
        if older && (index >= max_files || bytes > max_bytes) {
            match std::fs::remove_file(&path) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
    }
    Ok(())
}

const VISION_DOWNLOAD_MAX_REDIRECTS: usize = 5;

async fn download_https_verified_to_file(
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
    max_bytes: usize,
    timeout: Duration,
) -> CoreResult<usize> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    download_https_to_file_with_roots(url, dest_path, expected_sha256, roots, max_bytes, timeout)
        .await
}

#[cfg(test)]
pub(super) async fn download_https_with_roots(
    start_url: &str,
    expected_sha256: &str,
    roots: RootCertStore,
    max_bytes: usize,
    timeout: Duration,
) -> CoreResult<Vec<u8>> {
    let tmp_dir = tempfile::tempdir()?;
    let dest = tmp_dir.path().join("payload.bin");
    download_https_to_file_with_roots(start_url, &dest, expected_sha256, roots, max_bytes, timeout)
        .await?;
    Ok(std::fs::read(&dest)?)
}

/// Stream an HTTPS response directly into a `0600` temp file while hashing chunks with
/// `Sha256::update`, then atomically rename onto `dest_path` once the digest matches.
pub(super) async fn download_https_to_file_with_roots(
    start_url: &str,
    dest_path: &Path,
    expected_sha256: &str,
    roots: RootCertStore,
    max_bytes: usize,
    timeout: Duration,
) -> CoreResult<usize> {
    use std::io::{BufWriter, Write};
    use std::sync::atomic::AtomicU64;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    if let Some(parent) = dest_path.parent() {
        create_missing_private_dirs(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dest_path)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::coded(
            "UNSAFE_OUTPUT_PATH",
            format!("Refusing to overwrite symlink: {}", dest_path.display()),
        ));
    }

    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                CoreError::coded("VISION_DOWNLOAD_ERROR", format!("TLS init failed: {e}"))
            })?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(cfg);
    let mut current_url = start_url.to_string();

    for _ in 0..=VISION_DOWNLOAD_MAX_REDIRECTS {
        let (host, port, path) = parse_https_url_parts(&current_url)?;
        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| {
                CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS connect timed out.")
            })??;
        let server_name = ServerName::try_from(host.clone()).map_err(|_| {
            CoreError::coded("VISION_DOWNLOAD_ERROR", format!("Invalid host '{host}'."))
        })?;
        let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "TLS handshake timed out."))?
            .map_err(|e| {
                CoreError::coded("VISION_DOWNLOAD_ERROR", format!("TLS connect failed: {e}"))
            })?;

        let authority_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == 443 {
            authority_host.clone()
        } else {
            format!("{authority_host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: agent-android/0.6\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut hdr_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 32 * 1024];
        let hdr_end = loop {
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if hdr_buf.len() >= 64 * 1024 {
                return Err(CoreError::coded(
                    "VISION_DOWNLOAD_ERROR",
                    "HTTP response headers exceeded 64 KiB cap while downloading vision model.",
                ));
            }
            let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                .await
                .map_err(|_| {
                    CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS read timed out.")
                })??;
            if n == 0 {
                return Err(CoreError::coded(
                    "VISION_DOWNLOAD_ERROR",
                    "Malformed HTTP response while downloading vision model.",
                ));
            }
            hdr_buf.extend_from_slice(&chunk[..n]);
        };

        let head = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 307 | 308) {
            let loc = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("location") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    CoreError::coded(
                        "VISION_DOWNLOAD_ERROR",
                        format!("HTTP {status} redirect missing Location header."),
                    )
                })?;
            current_url = if loc.starts_with('/') {
                if port == 443 {
                    format!("https://{authority_host}{loc}")
                } else {
                    format!("https://{authority_host}:{port}{loc}")
                }
            } else {
                loc
            };
            continue;
        }
        if status != 200 {
            return Err(CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                format!("HTTP {status} downloading {current_url}"),
            ));
        }

        let is_chunked = head.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let content_length = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        });
        if let Some(cl) = content_length
            && cl > max_bytes
        {
            return Err(CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                format!("Downloaded model exceeded max size cap ({max_bytes} bytes)."),
            ));
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("model");
        let tmp_path = dest_path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

        struct TempFileGuard {
            path: PathBuf,
            keep: bool,
        }
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                if !self.keep {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
        let mut tmp_guard = TempFileGuard {
            path: tmp_path.clone(),
            keep: false,
        };

        let raw_file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp_path)?
        };
        let mut writer = BufWriter::with_capacity(64 * 1024, raw_file);
        let mut hasher = Sha256::new();
        let mut total_written: usize = 0;

        let write_body_slice = |slice: &[u8],
                                writer: &mut BufWriter<std::fs::File>,
                                hasher: &mut Sha256,
                                total_written: &mut usize|
         -> CoreResult<()> {
            if slice.is_empty() {
                return Ok(());
            }
            if total_written.saturating_add(slice.len()) > max_bytes {
                return Err(CoreError::coded(
                    "VISION_DOWNLOAD_ERROR",
                    format!("Downloaded model exceeded max size cap ({max_bytes} bytes)."),
                ));
            }
            hasher.update(slice);
            writer.write_all(slice)?;
            *total_written += slice.len();
            Ok(())
        };

        let initial_body = &hdr_buf[hdr_end + 4..];
        if !is_chunked {
            write_body_slice(initial_body, &mut writer, &mut hasher, &mut total_written)?;
            loop {
                let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                    .await
                    .map_err(|_| {
                        CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS read timed out.")
                    })??;
                if n == 0 {
                    break;
                }
                write_body_slice(&chunk[..n], &mut writer, &mut hasher, &mut total_written)?;
            }
            if let Some(expected_len) = content_length
                && total_written != expected_len
            {
                return Err(CoreError::coded(
                    "VISION_DOWNLOAD_ERROR",
                    format!(
                        "Truncated HTTPS body: expected {expected_len} bytes, got {total_written}."
                    ),
                ));
            }
        } else {
            let mut rem: Vec<u8> = initial_body.to_vec();
            loop {
                let line_end = loop {
                    if let Some(pos) = rem.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    if rem.len() > 4096 {
                        return Err(CoreError::coded(
                            "VISION_DOWNLOAD_ERROR",
                            "Chunk size line exceeded 4 KiB cap.",
                        ));
                    }
                    let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                        .await
                        .map_err(|_| {
                            CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS read timed out.")
                        })??;
                    if n == 0 {
                        return Err(CoreError::coded(
                            "VISION_DOWNLOAD_ERROR",
                            "Truncated chunked HTTP response.",
                        ));
                    }
                    rem.extend_from_slice(&chunk[..n]);
                };
                let len_str = std::str::from_utf8(&rem[..line_end])
                    .map_err(|_| CoreError::coded("VISION_DOWNLOAD_ERROR", "Invalid chunk size."))?
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let sz = usize::from_str_radix(len_str, 16).map_err(|_| {
                    CoreError::coded("VISION_DOWNLOAD_ERROR", "Invalid hex chunk size.")
                })?;
                rem.drain(..line_end + 2);
                if sz == 0 {
                    break;
                }
                let mut left = sz;
                while left > 0 {
                    if !rem.is_empty() {
                        let take = left.min(rem.len());
                        write_body_slice(
                            &rem[..take],
                            &mut writer,
                            &mut hasher,
                            &mut total_written,
                        )?;
                        rem.drain(..take);
                        left -= take;
                    } else {
                        let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                            .await
                            .map_err(|_| {
                                CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS read timed out.")
                            })??;
                        if n == 0 {
                            return Err(CoreError::coded(
                                "VISION_DOWNLOAD_ERROR",
                                "Truncated chunked HTTP body.",
                            ));
                        }
                        let take = left.min(n);
                        write_body_slice(
                            &chunk[..take],
                            &mut writer,
                            &mut hasher,
                            &mut total_written,
                        )?;
                        if take < n {
                            rem.extend_from_slice(&chunk[take..n]);
                        }
                        left -= take;
                    }
                }
                while rem.len() < 2 {
                    let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                        .await
                        .map_err(|_| {
                            CoreError::coded("VISION_DOWNLOAD_TIMEOUT", "HTTPS read timed out.")
                        })??;
                    if n == 0 {
                        return Err(CoreError::coded(
                            "VISION_DOWNLOAD_ERROR",
                            "Truncated chunked HTTP trailer.",
                        ));
                    }
                    rem.extend_from_slice(&chunk[..n]);
                }
                if &rem[..2] != b"\r\n" {
                    return Err(CoreError::coded(
                        "VISION_DOWNLOAD_ERROR",
                        "Malformed chunked HTTP terminator.",
                    ));
                }
                rem.drain(..2);
            }
        }

        writer.flush()?;
        let raw_file = writer
            .into_inner()
            .map_err(|e| CoreError::Io(e.into_error()))?;
        raw_file.sync_all()?;
        drop(raw_file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        }

        let actual = format!("{:x}", hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
            return Err(CoreError::coded(
                "VISION_SHA256_MISMATCH",
                format!(
                    "SHA-256 mismatch for {start_url}: expected {}, got {actual}.",
                    expected_sha256.trim()
                ),
            ));
        }

        std::fs::rename(&tmp_path, dest_path)?;
        tmp_guard.keep = true;
        #[cfg(unix)]
        if let Some(parent) = dest_path.parent()
            && let Ok(dir_file) = std::fs::File::open(parent)
        {
            let _ = dir_file.sync_all();
        }
        return Ok(total_written);
    }

    Err(CoreError::coded(
        "VISION_DOWNLOAD_ERROR",
        "Exceeded maximum HTTPS redirects (5) downloading vision model.",
    ))
}

pub(super) fn parse_https_url_parts(url: &str) -> CoreResult<(String, u16, String)> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        CoreError::coded(
            "VISION_DOWNLOAD_ERROR",
            format!("Only https:// URLs are allowed for model downloads (got '{url}')."),
        )
    })?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let close_idx = after_open.find(']').ok_or_else(|| {
            CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                "Unclosed '[' in IPv6 HTTPS URL host.",
            )
        })?;
        let h = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        if tail.is_empty() {
            (h.to_string(), 443)
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str.parse::<u16>().map_err(|_| {
                CoreError::coded("VISION_DOWNLOAD_ERROR", "Invalid HTTPS port in IPv6 URL.")
            })?;
            if p == 0 {
                return Err(CoreError::coded(
                    "VISION_DOWNLOAD_ERROR",
                    "Invalid HTTPS port 0 in URL.",
                ));
            }
            (h.to_string(), p)
        } else {
            return Err(CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                "Invalid IPv6 host/port syntax in HTTPS URL.",
            ));
        }
    } else if let Some((h, p_str)) = host_port.split_once(':') {
        if p_str.contains(':') {
            return Err(CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                "IPv6 hosts in HTTPS URLs must be bracketed (e.g. https://[::1]:8443/...).",
            ));
        }
        let p = p_str
            .parse::<u16>()
            .map_err(|_| CoreError::coded("VISION_DOWNLOAD_ERROR", "Invalid HTTPS port in URL."))?;
        if p == 0 {
            return Err(CoreError::coded(
                "VISION_DOWNLOAD_ERROR",
                "Invalid HTTPS port 0 in URL.",
            ));
        }
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 443)
    };
    if host.is_empty() {
        return Err(CoreError::coded(
            "VISION_DOWNLOAD_ERROR",
            "Missing host in HTTPS URL.",
        ));
    }
    Ok((host, port, path.to_string()))
}

fn parse_decoder_preference_name(raw: &str) -> CoreResult<HardwareDecoderPreference> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(HardwareDecoderPreference::Auto),
        "pure_rust_h264" | "pure_rust" | "builtin" => Ok(HardwareDecoderPreference::PureRustH264),
        "ffmpeg_vaapi" | "vaapi" => Ok(HardwareDecoderPreference::FfmpegVaapi),
        "ffmpeg_video_toolbox" | "ffmpeg_videotoolbox" | "videotoolbox" => {
            Ok(HardwareDecoderPreference::FfmpegVideoToolbox)
        }
        "ffmpeg_nvdec" | "nvdec" | "cuda" => Ok(HardwareDecoderPreference::FfmpegNvdec),
        "ffmpeg_software" | "software" => Ok(HardwareDecoderPreference::FfmpegSoftware),
        other => Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported decoder_preference '{other}'."),
        )),
    }
}

fn build_scrcpy_stream_options(opts: &ObserveOptions) -> CoreResult<Option<ScrcpyStreamOptions>> {
    if opts.video_codec.is_none()
        && opts.decoder_preference.is_none()
        && opts.camera_facing.is_none()
        && opts.camera_id.is_none()
    {
        return Ok(None);
    }
    let mut scrcpy_opts = ScrcpyStreamOptions {
        display_id: opts.display_id,
        ..Default::default()
    };
    if let Some(ref raw_codec) = opts.video_codec {
        let codec = VideoCodec::parse_name(raw_codec).ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported video_codec '{raw_codec}' (expected h264|h265|av1)."),
            )
        })?;
        scrcpy_opts.codec = codec;
        scrcpy_opts.video_codec = codec.as_scrcpy_arg().to_string();
    }
    if let Some(ref raw_pref) = opts.decoder_preference {
        scrcpy_opts.decoder_preference = parse_decoder_preference_name(raw_pref)?;
    }
    if opts.camera_facing.is_some() || opts.camera_id.is_some() {
        let facing = match opts.camera_facing.as_deref() {
            Some(raw) => Some(CameraFacing::parse(raw).ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Unsupported camera_facing '{raw}' (expected front|back|external)."),
                )
            })?),
            None => None,
        };
        scrcpy_opts.camera = Some(CameraStreamOptions {
            facing,
            camera_id: opts.camera_id.clone(),
            ..Default::default()
        });
    }
    Ok(Some(scrcpy_opts))
}

fn prune_observe_noise_elements(
    elements: &mut Vec<UiElement>,
    foreground_package: Option<&str>,
    disp_h: u32,
) {
    if elements.is_empty() {
        return;
    }
    let fg_is_systemui =
        foreground_package.is_some_and(|p| p.trim().eq_ignore_ascii_case("com.android.systemui"));
    let status_bar_limit = ((f64::from(disp_h) * 0.065).round() as i32).max(0);
    let nav_bar_start = ((f64::from(disp_h) * 0.935).round() as i32).max(0);
    let original = elements.clone();
    elements.retain(|el| {
        let has_label = !el.label.trim().is_empty();
        let is_interactive = el.clickable || el.focused || el.selected || el.checked;
        if !has_label && !is_interactive {
            return false;
        }
        if !fg_is_systemui
            && !el.clickable
            && el
                .package
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("com.android.systemui"))
            && disp_h > 0
        {
            let y2 = el.bounds.y + el.bounds.height;
            if y2 <= status_bar_limit || el.bounds.y >= nav_bar_start {
                return false;
            }
        }
        true
    });
    if elements.is_empty() {
        *elements = original;
    }
}

fn scale_bbox_between(b: BBox, from_w: u32, from_h: u32, to_w: u32, to_h: u32) -> BBox {
    if from_w == 0 || from_h == 0 || to_w == 0 || to_h == 0 || (from_w == to_w && from_h == to_h) {
        return b;
    }
    let sx = f64::from(to_w) / f64::from(from_w);
    let sy = f64::from(to_h) / f64::from(from_h);
    let x0 = (f64::from(b.x) * sx).round() as i32;
    let y0 = (f64::from(b.y) * sy).round() as i32;
    let x1 = (f64::from(b.x + b.width) * sx).round() as i32;
    let y1 = (f64::from(b.y + b.height) * sy).round() as i32;
    let w = if b.width > 0 { (x1 - x0).max(1) } else { 0 };
    let h = if b.height > 0 { (y1 - y0).max(1) } else { 0 };
    BBox::new(x0, y0, w, h)
}

fn scale_elements_between(elems: &mut [UiElement], from_w: u32, from_h: u32, to_w: u32, to_h: u32) {
    if from_w == 0 || from_h == 0 || to_w == 0 || to_h == 0 || (from_w == to_w && from_h == to_h) {
        return;
    }
    for el in elems {
        el.bounds = scale_bbox_between(el.bounds, from_w, from_h, to_w, to_h);
        el.center = el.bounds.center();
    }
}

fn scale_region_between(
    r: RegionCrop,
    from_w: u32,
    from_h: u32,
    to_w: u32,
    to_h: u32,
) -> RegionCrop {
    if from_w == 0 || from_h == 0 || to_w == 0 || to_h == 0 || (from_w == to_w && from_h == to_h) {
        return r;
    }
    let sx = f64::from(to_w) / f64::from(from_w);
    let sy = f64::from(to_h) / f64::from(from_h);
    let x = ((f64::from(r.x) * sx).round().max(0.0) as u32).min(to_w.saturating_sub(1));
    let y = ((f64::from(r.y) * sy).round().max(0.0) as u32).min(to_h.saturating_sub(1));
    let w = ((f64::from(r.width) * sx).round() as u32)
        .max(1)
        .min(to_w.saturating_sub(x).max(1));
    let h = ((f64::from(r.height) * sy).round() as u32)
        .max(1)
        .min(to_h.saturating_sub(y).max(1));
    RegionCrop {
        x,
        y,
        width: w,
        height: h,
    }
}

fn recognition_spec_uses_vision(spec: &agent_android_vision::RecognitionSpec) -> bool {
    match spec {
        agent_android_vision::RecognitionSpec::OcrTextMatch { .. }
        | agent_android_vision::RecognitionSpec::IconLabelMatch { .. } => true,
        agent_android_vision::RecognitionSpec::And(specs)
        | agent_android_vision::RecognitionSpec::Or(specs) => {
            specs.iter().any(recognition_spec_uses_vision)
        }
        agent_android_vision::RecognitionSpec::Not(inner) => recognition_spec_uses_vision(inner),
        _ => false,
    }
}

#[cfg(test)]
mod thumbnail_tests {
    use super::*;

    #[tokio::test]
    async fn observe_include_thumbnail_populates_on_clean_screen_and_omits_on_flag_secure_or_sensitive_app()
     {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            false,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );

        let opts = ObserveOptions {
            include_thumbnail: true,
            privacy_redact: Some(true),
            ..Default::default()
        };

        // 1. Clean screen -> thumbnail_b64 populated in payload & journal
        let (clean, _) = client.observe(&opts).await.unwrap();
        let thumb = clean
            .get("thumbnail_b64")
            .and_then(Value::as_str)
            .expect("expected thumbnail_b64 on clean observation");
        assert!(!thumb.is_empty());
        assert_eq!(clean["thumbnail_mime"], "image/jpeg");
        let last_entry = client.journal().recent(1).pop().unwrap();
        assert_eq!(last_entry.thumbnail_b64.as_deref(), Some(thumb));

        // 2. FLAG_SECURE -> thumbnail omitted
        mock.state.lock().unwrap().flag_secure = true;
        let (sec, _) = client.observe(&opts).await.unwrap();
        assert!(sec.get("thumbnail_b64").is_none());
        assert!(
            client
                .journal()
                .recent(1)
                .pop()
                .unwrap()
                .thumbnail_b64
                .is_none()
        );

        // 3. Default policy has no hardcoded app blocklist -> thumbnail populates;
        //    user opt-in blocked_prefixes omits thumbnail!
        {
            let mut st = mock.state.lock().unwrap();
            st.flag_secure = false;
            st.foreground_package = "viva.republica.toss".to_string();
        }
        let (default_app, _) = client.observe(&opts).await.unwrap();
        assert!(default_app.get("thumbnail_b64").is_some());

        let opt_in_client = AndroidClient::with_backend(
            mock.clone(),
            None,
            false,
            false,
            false,
            None,
            tmp.path().join("rt_opt_in"),
        )
        .with_blocked_prefixes(vec!["viva.republica.toss".into()]);
        let (bank, _) = opt_in_client.observe(&opts).await.unwrap();
        assert!(bank.get("thumbnail_b64").is_none());
        assert!(
            opt_in_client
                .journal()
                .recent(1)
                .pop()
                .unwrap()
                .thumbnail_b64
                .is_none()
        );
    }

    #[tokio::test]
    async fn observe_region_crop_coordinate_mapping_and_point_coords_scaling_work() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        // Set density_dpi = 320 (2.0x scale: 160 / 320 = 0.5)
        mock.state.lock().unwrap().geometry.density_dpi = 320;
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );

        let region = RegionCrop {
            x: 100,
            y: 200,
            width: 400,
            height: 600,
        };
        let (obs, _) = client
            .observe(&ObserveOptions {
                include_image: true,
                region: Some(region),
                max_dim: Some(300),
                point_coords: true,
                ..Default::default()
            })
            .await
            .unwrap();

        // 1. coordinate_mapping reflects region origin and cropped dimensions (400x600 -> max_dim 300 => 200x300, scale=2.0)
        let cm = &obs["coordinate_mapping"];
        assert_eq!(cm["origin_x"], 100);
        assert_eq!(cm["origin_y"], 200);
        assert_eq!(cm["source_width"], 400);
        assert_eq!(cm["source_height"], 600);
        assert_eq!(cm["inline_width"], 200);
        assert_eq!(cm["inline_height"], 300);
        assert_eq!(cm["scale_x"], 2.0);
        assert_eq!(cm["scale_y"], 2.0);

        // 2. Returned elements are scaled to dp (0.5x at 320dpi) while last_obs keeps physical pixels
        let ret_elems: Vec<UiElement> = serde_json::from_value(obs["elements"].clone()).unwrap();
        let cached_elems = client
            .last_obs
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .elements
            .clone();
        assert!(!ret_elems.is_empty());
        assert_eq!(ret_elems.len(), cached_elems.len());
        let r0 = &ret_elems[0];
        let c0 = &cached_elems[0];
        assert_eq!(r0.center.0, (f64::from(c0.center.0) * 0.5).round() as i32);
        assert_eq!(r0.center.1, (f64::from(c0.center.1) * 0.5).round() as i32);
    }

    #[tokio::test]
    async fn run_bench_corpus_and_all_write_junit_xml_files() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(false, false, false, None, Some(tmp.path()));

        let corpus_xml = tmp.path().join("corpus.xml");
        let res = client
            .run_bench("corpus", Some(&corpus_xml), Some(BenchCategory::Settings))
            .await
            .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["junit_path"], corpus_xml.display().to_string());
        let xml_body = std::fs::read_to_string(&corpus_xml).unwrap();
        assert!(xml_body.contains("testsuite"));
        assert!(xml_body.contains("corpus_116"));

        let all_xml = tmp.path().join("all.xml");
        let all_res = client
            .run_bench("all", Some(&all_xml), Some(BenchCategory::Settings))
            .await
            .unwrap();
        assert_eq!(all_res["ok"], true);
        let all_body = std::fs::read_to_string(&all_xml).unwrap();
        assert!(all_body.contains("eval_12"));
        assert!(all_body.contains("corpus_116"));
        assert!(all_body.contains("safety"));
    }

    #[tokio::test]
    async fn reactive_vision_dag_propagates_policy_errors_with_exit_policy_and_returns_final_bounds()
     {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );

        // 1. Reactive DAG completes and returns final_bounds
        let mut dag = VisionDag::new();
        dag.insert(
            agent_android_vision::VisionNode::new(
                "entry",
                agent_android_vision::RecognitionSpec::OcrTextMatch {
                    text: "Wi-Fi".into(),
                    exact: false,
                    case_sensitive: false,
                    min_confidence: None,
                },
            )
            .with_action(agent_android_vision::DagAction::Tap { x: None, y: None }),
        );
        let dag_ok = dag.to_json_pretty().unwrap();
        // 1a. Without confirm_risky, tapping settings toggle "Wi-Fi" propagates APPROVAL_REQUIRED (EXIT_POLICY=3)
        //     immediately instead of downgrading to Ok(action_failed)
        let risk_err = client
            .run_vision_dag_with_control(
                &dag_ok,
                Some("entry"),
                4,
                true,
                None,
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(risk_err.code(), "APPROVAL_REQUIRED");
        assert_eq!(risk_err.exit_code(), EXIT_POLICY);

        // 1b. With confirm_risky = true, reactive DAG completes and returns final_bounds
        let res = client
            .run_vision_dag_with_control(
                &dag_ok,
                Some("entry"),
                4,
                true,
                None,
                None,
                true,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(res["ok"], true);
        assert!(res["final_bounds"].is_object());

        // 2. Reactive DAG with stale control_epoch propagates EPOCH_MISMATCH (EXIT_POLICY = 3)
        let _acq = client
            .control_lock_op("acquire", Some("dag-s"), Some("qa"), None, Some(60), false)
            .await
            .unwrap();
        let err = client
            .run_vision_dag_with_control(
                &dag_ok,
                Some("entry"),
                4,
                true,
                None,
                Some("dag-s"),
                true,
                Some(999_999),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "EPOCH_MISMATCH");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    #[tokio::test]
    async fn visual_ground_execute_uses_validated_xy_without_stale_last_obs_and_maps_fill() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        async fn spawn_mock_vlm(reply_content: String) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                for _ in 0..2 {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 65536];
                    let _ = stream.read(&mut buf).await;
                    let body = json!({
                        "choices": [{
                            "message": { "content": reply_content }
                        }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
            format!("http://127.0.0.1:{}", addr.port())
        }

        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );
        // Ensure last_obs is empty! Previously Tap with ref_id failed with ELEMENT_NOT_FOUND.
        assert!(client.last_obs.lock().unwrap().is_none());

        // 1. Tap by ref with empty last_obs succeeds using validated (x, y)
        let tap_url = spawn_mock_vlm(
            json!({
                "action": "tap",
                "ref": "@e1",
                "confidence": 0.95,
                "rationale": "tap first element"
            })
            .to_string(),
        )
        .await;
        let cfg_tap = VlmConfig {
            allow_vlm: true,
            base_url: tap_url,
            model: "mock-vlm".into(),
            api_key: Some(crate::secrets::ZeroizingSecret::new("test-key")),
            ..VlmConfig::default()
        };
        let tap_res = client
            .visual_ground_with_config_and_control(
                "Tap first element",
                &cfg_tap,
                true,
                None,
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(tap_res["ok"], true);
        assert_eq!(tap_res["executed"], true);
        assert_eq!(tap_res["execution_result"]["ok"], true);

        // 2. Fill maps to action="fill" with (x, y) and types text into the focused field
        let fill_url = spawn_mock_vlm(
            json!({
                "action": "fill",
                "ref": "@e1",
                "text": "hello-vlm",
                "confidence": 0.92,
                "rationale": "fill search box"
            })
            .to_string(),
        )
        .await;
        let cfg_fill = VlmConfig {
            allow_vlm: true,
            base_url: fill_url,
            model: "mock-vlm".into(),
            api_key: Some(crate::secrets::ZeroizingSecret::new("test-key")),
            ..VlmConfig::default()
        };
        tokio::time::sleep(Duration::from_millis(60)).await;
        let actions_before_fill = mock.state.lock().unwrap().action_log.len();
        let fill_res = client
            .visual_ground_with_config_and_control(
                "Type hello-vlm",
                &cfg_fill,
                true,
                None,
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(fill_res["ok"], true);
        assert_eq!(fill_res["executed"], true);
        assert_eq!(fill_res["execution_result"]["ok"], true);
        {
            let st = mock.state.lock().unwrap();
            let fill_actions = &st.action_log[actions_before_fill..];
            assert!(
                fill_actions
                    .iter()
                    .any(|a| a.get("x").is_some() && a.get("y").is_some()),
                "expected fill to focus target via tap(x, y) before typing, got: {fill_actions:?}"
            );
            assert!(st.typed_text.contains("hello-vlm"));
        }

        // 3. control_epoch is threaded and stale epoch is rejected with EPOCH_MISMATCH
        let _acq = client
            .control_lock_op("acquire", Some("vg-s"), Some("qa"), None, Some(60), false)
            .await
            .unwrap();
        let err = client
            .visual_ground_with_config_and_control(
                "Tap first element",
                &cfg_tap,
                true,
                None,
                Some("vg-s"),
                false,
                Some(888_888),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "EPOCH_MISMATCH");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    #[tokio::test]
    async fn downscaled_stream_geometry_and_coordinate_scaling_helpers_are_exact() {
        use crate::backend::reconcile_scaled_stream_geometry;
        use agent_android_protocol::ScreenGeometry;

        // 1. Portrait 1080x2424 physical display captured at 568x1280 keeps 1080x2424 geometry.
        let phys = ScreenGeometry::new(1080, 2424, 420, 0);
        let kept = reconcile_scaled_stream_geometry(phys, 568, 1280);
        assert_eq!((kept.width, kept.height), (1080, 2424));

        // 2. Rotated landscape stream swaps physical axes instead of shrinking to stream dims.
        let rot = reconcile_scaled_stream_geometry(phys, 1280, 568);
        assert_eq!((rot.width, rot.height), (2424, 1080));

        // 3. Unknown 0x0 geometry falls back to stream dimensions.
        let fallback =
            reconcile_scaled_stream_geometry(ScreenGeometry::new(0, 0, 420, 0), 568, 1280);
        assert_eq!((fallback.width, fallback.height), (568, 1280));

        // 4. OCR element in 568x1280 space scales cleanly into 1080x2424 display space.
        let mut elems = vec![UiElement {
            element_ref: "@e1".into(),
            role: "text".into(),
            label: "Network & internet".into(),
            bounds: BBox::new(94, 445, 240, 33),
            center: (214, 461),
            clickable: false,
            enabled: true,
            focused: false,
            checked: false,
            selected: false,
            resource_id: None,
            package: None,
            source: "onnx_ocr".into(),
            confidence: Some(0.9),
        }];
        scale_elements_between(&mut elems, 568, 1280, 1080, 2424);
        assert!(
            (elems[0].center.0 - 407).abs() <= 2,
            "{:?}",
            elems[0].center
        );
        assert!(
            (elems[0].center.1 - 874).abs() <= 2,
            "{:?}",
            elems[0].center
        );

        // 5. Region crop scales down from 1080x2424 display coords to 568x1280 capture coords.
        let r = scale_region_between(
            RegionCrop {
                x: 108,
                y: 242,
                width: 540,
                height: 1212,
            },
            1080,
            2424,
            568,
            1280,
        );
        assert!((r.x as i32 - 57).abs() <= 1);
        assert!((r.y as i32 - 128).abs() <= 1);
        assert!((r.width as i32 - 284).abs() <= 1);
        assert!((r.height as i32 - 640).abs() <= 1);

        // 6. capabilities() reports video_channel_b consistently as true (embedded Helper DEX).
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(false, false, false, None, Some(tmp.path()));
        let caps = client.capabilities().await;
        assert_eq!(caps["video_channel_b"], true);
        assert_eq!(caps["video_channel_supported"], true);
        assert_eq!(caps["features"]["video_channel_b"], true);
        assert_eq!(caps["features"]["video_channel_supported"], true);

        // 7. prune_observe_noise_elements strips empty structural containers and non-clickable
        //    SystemUI status/nav chrome while preserving app content & interactive controls.
        let mut noisy = vec![
            UiElement {
                element_ref: "@e1".into(),
                role: "container".into(),
                label: "".into(),
                bounds: BBox::new(0, 0, 1080, 2424),
                center: (540, 1212),
                clickable: false,
                enabled: true,
                focused: false,
                checked: false,
                selected: false,
                resource_id: None,
                package: Some("com.android.chrome".into()),
                source: "helper_dex".into(),
                confidence: None,
            },
            UiElement {
                element_ref: "@e2".into(),
                role: "text".into(),
                label: "9:54".into(),
                bounds: BBox::new(30, 20, 100, 50),
                center: (80, 45),
                clickable: false,
                enabled: true,
                focused: false,
                checked: false,
                selected: false,
                resource_id: None,
                package: Some("com.android.systemui".into()),
                source: "helper_dex".into(),
                confidence: None,
            },
            UiElement {
                element_ref: "@e3".into(),
                role: "text".into(),
                label: "Example Domain".into(),
                bounds: BBox::new(100, 800, 880, 120),
                center: (540, 860),
                clickable: false,
                enabled: true,
                focused: false,
                checked: false,
                selected: false,
                resource_id: None,
                package: Some("com.android.chrome".into()),
                source: "helper_dex".into(),
                confidence: None,
            },
        ];
        prune_observe_noise_elements(&mut noisy, Some("com.android.chrome"), 2424);
        assert_eq!(noisy.len(), 1);
        assert_eq!(noisy[0].label, "Example Domain");

        // 8. TaskEvalSpec defaults task_id to "inline" when omitted.
        let spec: crate::eval::TaskEvalSpec =
            serde_json::from_value(json!({ "assertions": [] })).unwrap();
        assert_eq!(spec.task_id, "inline");
    }
}

#[cfg(test)]
mod capture_file_tests {
    use super::*;

    #[test]
    fn pruning_respects_the_byte_limit_and_only_touches_captures() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["obs_1_a.png", "obs_2_b.png", "obs_3_c.png", "notes.txt"] {
            std::fs::write(tmp.path().join(name), [0u8; 100]).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        let newest = tmp.path().join("obs_3_c.png");
        let exists = |name: &str| tmp.path().join(name).exists();

        prune_captures(tmp.path(), &OBSERVATIONS, &newest, |_| true, 20, 250).unwrap();
        assert!(!exists("obs_1_a.png"));
        assert!(exists("obs_2_b.png") && exists("obs_3_c.png") && exists("notes.txt"));

        // A capture larger than the byte limit is still returned to its caller.
        prune_captures(tmp.path(), &OBSERVATIONS, &newest, |_| true, 20, 50).unwrap();
        assert!(!exists("obs_2_b.png"));
        assert!(exists("obs_3_c.png") && exists("notes.txt"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn model_download_keeps_the_mode_of_an_existing_directory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("models");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        // Nothing listens on port 1: only what happens before the connect is exercised.
        download_https_to_file_with_roots(
            "https://127.0.0.1:1/model.onnx",
            &dir.join("model.onnx"),
            &"0".repeat(64),
            RootCertStore::empty(),
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o775);
    }
}
