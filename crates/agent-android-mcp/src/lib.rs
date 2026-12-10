//! Reusable MCP JSON-RPC 2.0 server crate for `agent-android`.

#![forbid(unsafe_code)]

pub mod oauth;
pub mod resources;
pub mod schema_compat;
pub mod schemas;
pub mod server;
pub mod workflows;

pub use oauth::{
    OAuthAuthorizeQuery, OAuthAuthorizeResult, OAuthClientRegistration, OAuthConfig,
    OAuthConsentChallenge, OAuthError, OAuthRegisterRequest, OAuthServer, OAuthTokenRequest,
    OAuthTokenResponse, compute_pkce_s256, is_valid_loopback_authority,
    is_valid_loopback_redirect_uri, is_valid_pkce_verifier, parse_authorize_query,
    parse_token_request, parse_urlencoded_pairs,
};
pub use resources::{
    DEFAULT_FRAME_LEASE_SECS, FrameLeaseManager, LIVE_MIRROR_RESOURCE_URI, LeasedFrame,
    MCP_APP_MIME_TYPE, McpResourceContent, McpResourceDefinition, McpResourceTemplateDefinition,
    PrivacyCurtainGate, build_live_mirror_resource_content, is_valid_image_data_url,
    list_mcp_resource_templates, list_mcp_resources, render_live_mirror_resource_html,
};
pub use schema_compat::{
    SchemaProfile, SchemaViolation, normalize_schema_for_profile, validate_catalog,
    validate_schema_for_profile,
};
pub use schemas::{
    AudioListenParams, BenchParams, COMPACT_TOOL_SUFFIXES, ClientElicitationCaps, ElicitationError,
    ElicitationField, ElicitationFieldKind, ElicitationOutcome, ElicitationSchema, EstopParams,
    EvalParams, FlowParams, MAX_TASKS, ManageWorkflowsParams, McpToolDefinition, McpToolExecution,
    OtgParams, QaParams, RELATED_TASK_META_KEY, SteeringParams, TASK_DEFAULT_TTL_MS,
    TASK_MAX_TTL_MS, TASK_TOOL_SUFFIXES, TaskError, TaskOutcome, TaskRegistry, TaskSnapshot,
    TaskStatus, ToolProfile, VdisplayParams, VisionDagParams, VisualAssertParams,
    VisualQueryParams, build_elicitation_complete_notification, build_form_elicitation_request,
    build_tool_definitions_for_profile, build_url_elicitation_request, filter_tools,
    filter_tools_for_profile, iso8601_utc, parse_elicitation_result, tool_supports_task,
};
pub use server::{
    BoundedSessionManager, ELICITATION_TIMEOUT_SECS, HTTP_REQUEST_DEADLINE_SECS, HTTP_TOKEN_ENV,
    LOCAL_OWNER, MAX_HTTP_BODY_BYTES, MAX_HTTP_SESSIONS, MCP_PROTOCOL_VERSION,
    MCP_SUPPORTED_PROTOCOL_VERSIONS, McpServer, SESSION_IDLE_TTL_SECS, SSE_REPLAY_CAPACITY,
    SseEvent, ensure_http_bearer_token, negotiate_protocol_version, serve_http_mcp,
    serve_http_mcp_with_options,
};
pub use workflows::{WorkflowError, WorkflowGroup, WorkflowRegistry};
