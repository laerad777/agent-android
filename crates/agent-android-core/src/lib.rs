//! Embeddable async Source-of-Truth crate for `agent-android`.

#![forbid(unsafe_code)]

pub mod anti_self_approval;
pub mod approval;
pub mod backend;
pub mod bench;
pub mod bench_corpus;
pub mod control_lock;
pub mod driver;
pub mod error;
pub mod estop;
pub mod eval;
pub mod fleet;
pub mod fleet_config;
pub mod flow;
pub mod health;
pub mod html_report;
pub mod ilux_cutover;
pub mod ipc;
pub mod journal;
pub mod ner;
pub mod policy;
mod press_gate;
pub mod privacy;
pub mod qa_harness;
pub mod quarantine;
pub mod runtime_paths;
pub mod safety_wiring;
pub mod scripting;
pub mod secrets;
pub mod selector;
pub mod service;
pub mod sqlite_reader;
pub mod state_journal;
pub mod steering;
pub mod vlm;
pub mod webview_cdp;

pub use agent_android_protocol::LogcatFilter;
pub use agent_android_vision::{InlineImageBlock, RegionCrop};
pub use anti_self_approval::{
    ACTIVE_AGENT_PIDS_FILENAME, AGENT_ANCESTOR_PATTERNS, AGENT_ENV_MARKERS, LineageVerdict,
    check_ancestor_cmdlines, check_env_for_agent_markers, evaluate_lineage_from_inputs,
    load_active_agent_pids_in_dir, parse_ps_ppid_command, parse_windows_cim_line, read_parent_pid,
    read_process_comm, read_process_session_id, register_active_agent_pids_in_dir,
    unregister_active_agent_pids_in_dir, verify_current_process_not_agent_descendant,
    verify_current_process_not_agent_descendant_in_dir, verify_pid_not_in_active_agent_pids,
};
pub use approval::{
    APPROVALS_FILENAME, ApprovalBinding, ApprovalBroker, ApprovalCard, ApprovalCardStatus,
    ApprovalDecisionKind, ApprovalOutcome, ApprovalReceipt, DEFAULT_APPROVAL_TTL_SECS,
    DEFAULT_PASSKEY_CHALLENGE_TTL_SECS, Es256SignatureVerifier, FailClosedEs256Verifier,
    P256Es256Verifier, PasskeyAssertion, PasskeyChallenge, PasskeyCredential,
    PasskeyVerificationReceipt, canonical_json_bytes,
    verify_webauthn_es256_assertion,
};
pub use backend::{
    AdbBackend, AndroidBackend, AxSemanticElement, HelperCircuitBreaker, MOCK_DEVICE_SERIAL,
    MockAndroidBackend, build_ax_semantic_elements, classify_transport_error,
    detect_am_start_error, is_helper_trippable_error, is_valid_android_component,
    is_watchdog_exit_error, normalize_readback_text, normalize_uri_scheme,
    parse_webview_cdp_targets_json, readback_matches_expected, resolve_app_alias,
};
pub use bench::{
    BenchEvalFixture, BenchEvalSummary, LatencyGateResult, LatencyStats, SafetyBenchReport,
    SafetyScenarioResult, builtin_eval_corpus, builtin_eval_fixtures, check_latency_regression,
    compute_latency_stats, eval_summary_to_junit, evaluate_corpus_against_snapshot,
    format_bench_summary_markdown, format_latency_gate_json, format_latency_gate_markdown,
    run_builtin_eval_corpus, run_safety_bench, safety_bench_to_junit,
};
pub use bench_corpus::{
    AospTaskSetupSpec, BenchCategory, BenchRunMode, CategoryBreakdown, CorpusReport, CorpusTask,
    LiveCategoryMetrics, LiveCorpusDriver, LiveCorpusReport, LiveCorpusRunner, LiveTaskOutcome,
    build_116_task_corpus, live_corpus_report_to_junit_xml, run_116_task_corpus_offline,
};
pub use control_lock::{
    ControlLock, ControlLockResponse, ControlLockWaitResponse, ExternalDeviceLock,
    ExternalLockStatus, KeepAwakeManager, PidLiveness, PublicLease, SESSION_ENV, WaitLockOptions,
    external_lock_status, pid_liveness, read_lock_pid, resolve_session_key,
};
pub use driver::{
    ANDROID_DRIVER_ACTIONS, AndroidDriver, DeviceDriver, DevicePlatform, DriverCapabilities,
    DriverObservation, DriverRegistry,
};
pub use error::{
    CoreError, CoreResult, EXIT_FAILED, EXIT_OK, EXIT_POLICY, EXIT_UNKNOWN, EXIT_WAIT_TIMEOUT,
    Outcome, is_ambiguous_protocol_error, is_policy_error_code, lock_recover, rw_read_recover,
    rw_write_recover, static_regex,
};
pub use estop::{ESTOP_KILL_SWITCH_ENV, EstopController, EstopRecord};
pub use eval::{
    DeviceFileProbe, EvalSnapshot, Postcondition, RequiredEvalProbes, TaskAssertion,
    TaskEvalReport, TaskEvalSpec, collect_required_probes, collect_required_settings,
    content_query_key, evaluate_postcondition, evaluate_task, validate_content_provider_uri,
    validate_device_eval_path, validate_postcondition_safety,
};
pub use fleet::{
    FleetConfig, FleetDeviceOutcome, FleetReport, fleet_report_to_junit, fleet_report_to_junit_xml,
    run_fleet_parallel, run_fleet_with_registry,
};
pub use fleet_config::{
    FLEET_CONFIG_ENV, FORBIDDEN_AUTO_ADB_COMMANDS, FleetConfigFile, FleetDeviceProfile, LiveTarget,
    PreferredTransport, ResolvedAlias, external_lock_path_for, external_lock_path_for_serial,
    fleet_config_path, load_fleet_config, load_fleet_config_from, parse_fleet_toml,
    resolve_alias_candidate, resolve_alias_from_live,
};
pub use flow::{
    FlowCommand, FlowParseOptions, FlowRunOptions, FlowRunReport, FlowSpec, FlowStepOutcome,
    FlowTarget, JunitFailure, JunitSuite, JunitTestCase, MAX_FLOW_REPEAT_TIMES, MAX_FLOW_RETRIES,
    MAX_FLOW_RUN_DEPTH, MacroDivergence, MacroRecorder, MacroRecording, MacroReplayReport,
    MacroReplayer, MacroStep, escape_xml, execute_flow, execute_flow_with_config,
    flow_report_to_junit, parse_coord_axis, parse_flow_file, parse_flow_str,
    parse_flow_str_with_env, render_junit_xml, resolve_point_coords,
};
pub use html_report::{
    build_otel_trace_json, escape_html, render_diagnose_html, render_timeline_html,
};
pub use ilux_cutover::{
    DEFAULT_ILUX_CORE_ADDR, DEFAULT_ILUX_CORE_TIMEOUT_MS, DirectLeaseReport, ENV_ILUX_CORE_ADDR,
    ENV_ILUX_CORE_LEASE_CONTRACT, ENV_ILUX_CORE_MODE, ENV_ILUX_CORE_TIMEOUT_MS, ENV_ILUX_CORE_URL,
    IluxCutoverMode, IluxLeaseWireContract, IluxRuntimeConfig, IluxStatusReport,
    PersistedIluxLease, PurchaseGateReport, PurchaseIntentInput, PurchaseProductInput,
    PurchaseProofInput, direct_ilux_lease_op, evaluate_purchase_gate_with_runtime,
    probe_ilux_status,
};
pub use ipc::{
    DEFAULT_IPC_TIMEOUT_SECS, OPERATOR_UID_ENV, PeerCredentials, RpcDispatcher, RpcRequest,
    RpcResponse, SOCKET_ENV_VAR, call_ipc, call_ipc_with_timeout, daemon_is_alive,
    default_ipc_endpoint, is_daemon_unreachable, is_peer_authorized_for_operator_uid,
    operator_uid_from_env, recommended_ipc_timeout, serve_ipc, serve_ipc_until,
};
#[cfg(unix)]
pub use ipc::{serve_ipc_until_with_operator_uid, serve_ipc_with_operator_uid};
pub use journal::{
    DEFAULT_JOURNAL_CAPACITY, ExecutionJournal, JournalEntry, JournalRecordExtras, TaintState,
    TaintTracker,
};
pub use ner::{
    NER_BIO_LABELS, WordPieceToken, WordPieceTokenizer, decode_bio_ner_spans, detect_ner_spans,
    detect_ner_spans_from_logits, detect_ner_spans_hybrid, load_wordpiece_vocab_file,
};
pub use policy::{
    APPROVAL_MODE_ENV_VAR, ApprovalPolicyMode, BLOCKED_PACKAGES_ENV_VAR, BlockedAppTapGuard,
    CONTROL_ENV_VAR, ControlPolicy, DEFAULT_BLOCKED_PACKAGE_PREFIXES, DEFAULT_BLOCKED_URI_SCHEMES,
    DEFAULT_SENSITIVE_APP_NAMES, HIDDEN_KEYPAD_MIN_DIGITS, HiddenKeypadDetection, RequestIdEntry,
    RequestIdState, RiskAssessment, RiskCategory, RiskLevel, RiskyActionGateOutcome,
    STRICT_BLOCK_ENV_VAR, TapRisk, blocked_packages_from_env, detect_hidden_secure_keypad,
    evaluate_risky_action_gate, evaluate_risky_action_gate_at, inspect_hidden_secure_keypad,
    inspect_tap_risk, inspect_tap_risk_with_packages, is_safe_label, match_financial_action_label,
    match_irreversible_destructive_label, match_risky_label, sensitive_packages_by_area,
};
pub use privacy::{
    PRIVACY_MODE_ENV, PiiCategory, PiiSpan, PseudonymStore, RedactionMode, detect_pii_spans,
    iban_valid, is_credential_context, korean_rrn_valid, luhn_valid, normalize_for_matching,
    privacy_mode_env_enabled, redact_ax_nodes, redact_elements_and_collect_bounds, redact_text,
    redact_toasts,
};
pub use qa_harness::{QaCheckResult, QaCheckStatus, QaSummary, run_qa_read_only};
pub use quarantine::{HIDInputQuarantine, QuarantineRecord};
pub use runtime_paths::{
    RUNTIME_DIR_ENV, claim_user_runtime_dir, ensure_private_dir, read_private_bytes,
    resolve_runtime_dir, validate_mcp_output_path, write_private_bytes,
};
pub use scripting::{
    DEFAULT_SCRIPT_CPU_SLICE_MS, DEFAULT_SCRIPT_MAX_CPU_MS, DEFAULT_SCRIPT_MAX_HOST_CALLS,
    DEFAULT_SCRIPT_MAX_MEMORY_BYTES, DEFAULT_SCRIPT_MAX_STACK_BYTES, SavedScript, ScriptRunOptions,
    ScriptRunResult, ScriptSandboxConfig, builtin_scripts, find_script, list_scripts, run_script,
};
pub use secrets::{
    CliVaultSecretProvider, CompositeSecretProvider, EnvSecretProvider, InMemorySecretProvider,
    OsKeychainSecretProvider, SecretAccessScope, SecretAuditMetadata, SecretHandle, SecretProvider,
    ZeroizingSecret, validate_secret_alias,
};
pub use selector::{SelectorQuery, fuzzy_text_similarity, normalize_selector_text};
pub use service::{
    AndroidAction, AndroidClient, FillSecretRequest, FindVisualOptions, ObserveOptions,
    WaitAuthOptions, WaitOptions, WaitReadyOptions, adaptive_swipe_duration, format_human,
    pick_unoccluded_tap_point, shown as screen_of,
};
pub use sqlite_reader::{
    ParsedSelectQuery, SqliteQueryResult, SqliteValue, query_sqlite_bytes, query_sqlite_file,
    validate_readonly_select_sql,
};
pub use state_journal::{
    DeviceSettingsSnapshot, PauseRecord, SettingsJournal, clear_pause_record, load_pause_record,
    save_pause_record, zen_mode_to_dnd_name,
};
pub use steering::{SteeringMessage, SteeringQueue, TakeoverObservationGuard};
pub use vlm::{
    CachedVlmResponse, GroundedAction, GroundedActionKind, GroundingElement, VLM_ALLOW_ENV,
    VLM_API_KEY_ENV, VLM_BASE_URL_ENV, VLM_CACHE_MAX_ENTRIES_ENV, VLM_CACHE_TTL_ENV, VLM_MODEL_ENV,
    VLM_PROVIDER_ENV, VLM_TIMEOUT_ENV, VisualAssertResult, VisualGroundResult, VisualQueryResult,
    VlmCacheKey, VlmCacheStats, VlmCallContext, VlmConfig, VlmProvider, VlmResponseCache,
    call_vlm_visual_assert, call_vlm_visual_ground, call_vlm_visual_query, global_vlm_cache,
    parse_grounded_action, prepare_redacted_vlm_jpeg, validate_vlm_ready,
};
pub use webview_cdp::{
    CdpTarget, DEFAULT_SENSITIVE_URL_MARKERS, DevToolsSocketKind, DevToolsUnixSocket,
    WebViewCdpContext, WebViewCdpPolicy, extract_cdp_ax_elements, extract_cdp_dom_elements,
    parse_cdp_targets, parse_devtools_unix_sockets,
};
