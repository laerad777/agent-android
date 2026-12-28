//! Pure-Rust OAuth 2.1 + PKCE `S256` authorization server & RFC 7591 / RFC 9728 / RFC 8414
//! metadata support for loopback Streamable HTTP `/mcp`.
//!
//! Opt-in only (`enable_oauth: true`); default HTTP `/mcp` uses the static `0600` Bearer token.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const DEFAULT_OAUTH_CLIENT_CAP: usize = 64;
pub const DEFAULT_OAUTH_CODE_CAP: usize = 128;
pub const DEFAULT_OAUTH_TOKEN_CAP: usize = 128;
pub const DEFAULT_OAUTH_CODE_TTL_SECS: u64 = 300;
pub const DEFAULT_OAUTH_TOKEN_TTL_SECS: u64 = 3600;

/// Compute the PKCE `S256` code challenge (`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`).
pub fn compute_pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Validate RFC 7636 `code_verifier` length (`43..=128`) and unreserved alphabet.
pub fn is_valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Validate a numeric TCP port string in `1..=65535` (no leading zeros).
fn is_valid_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && !port_str.starts_with('0')
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().ok().is_some_and(|p| p >= 1)
}

/// Validate an HTTP authority (`host[:port]`) as strictly loopback (`localhost`, `127.0.0.1`,
/// or `[::1]`) with optional numeric port `1..=65535`, rejecting any `@` userinfo or trailing junk.
pub fn is_valid_loopback_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.chars().any(char::is_whitespace)
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('\\')
    {
        return false;
    }
    let lower = authority.to_ascii_lowercase();
    if lower.starts_with('[') {
        if lower == "[::1]" {
            return true;
        }
        if let Some(port_str) = lower.strip_prefix("[::1]:") {
            return is_valid_port_str(port_str);
        }
        return false;
    }
    match lower.split_once(':') {
        Some((host, port_str)) => {
            matches!(host, "127.0.0.1" | "localhost") && is_valid_port_str(port_str)
        }
        None => matches!(lower.as_str(), "127.0.0.1" | "localhost"),
    }
}

/// Restrict OAuth client `redirect_uri` values to loopback HTTP/HTTPS URIs to prevent open redirects.
pub fn is_valid_loopback_redirect_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return false;
    }
    let after_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else {
        return false;
    };
    let authority = after_scheme.split(['/', '?']).next().unwrap_or_default();
    is_valid_loopback_authority(authority)
}

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub issuer: String,
    pub resource: String,
    pub code_ttl: Duration,
    pub token_ttl: Duration,
    pub max_clients: usize,
    pub max_codes: usize,
    pub max_tokens: usize,
}

impl OAuthConfig {
    pub fn new(issuer: impl Into<String>, resource: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into().trim_end_matches('/').to_string(),
            resource: resource.into(),
            code_ttl: Duration::from_secs(DEFAULT_OAUTH_CODE_TTL_SECS),
            token_ttl: Duration::from_secs(DEFAULT_OAUTH_TOKEN_TTL_SECS),
            max_clients: DEFAULT_OAUTH_CLIENT_CAP,
            max_codes: DEFAULT_OAUTH_CODE_CAP,
            max_tokens: DEFAULT_OAUTH_TOKEN_CAP,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthError {
    pub status: u16,
    pub error: String,
    pub error_description: String,
}

fn oauth_poisoned_error() -> OAuthError {
    OAuthError::new(
        503,
        "server_error",
        "OAuth authorization server state is unavailable.",
    )
}

fn checked_expiry(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl).unwrap_or(now)
}

impl OAuthError {
    pub fn new(status: u16, error: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
            error_description: desc.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "error": self.error,
            "error_description": self.error_description,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthRegisterRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientRegistration {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthAuthorizeQuery {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthorizeResult {
    pub code: String,
    pub redirect_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthTokenRequest {
    #[serde(default)]
    pub grant_type: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub code_verifier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConsentChallenge {
    pub consent_nonce: String,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub redirect_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingConsentRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct TokenRecord {
    token_sha256: [u8; 32],
    client_id: String,
    expires_at: Instant,
}

#[derive(Debug)]
struct OAuthState {
    clients: HashMap<String, OAuthClientRegistration>,
    client_order: VecDeque<String>,
    /// Clients that have completed a token exchange; the others are evicted first.
    exchanged_clients: HashSet<String>,
    pending_consents: HashMap<String, PendingConsentRecord>,
    consent_order: VecDeque<String>,
    codes: HashMap<String, AuthCodeRecord>,
    code_order: VecDeque<String>,
    tokens: VecDeque<TokenRecord>,
}

impl OAuthState {
    fn new() -> Self {
        Self {
            clients: HashMap::new(),
            client_order: VecDeque::new(),
            exchanged_clients: HashSet::new(),
            pending_consents: HashMap::new(),
            consent_order: VecDeque::new(),
            codes: HashMap::new(),
            code_order: VecDeque::new(),
            tokens: VecDeque::new(),
        }
    }
}

/// Pure-Rust in-memory OAuth 2.1 + PKCE `S256` authorization server with bounded storage
/// and mandatory local operator consent verification.
#[derive(Debug)]
pub struct OAuthServer {
    config: OAuthConfig,
    consent_token: String,
    state: Mutex<OAuthState>,
}

impl OAuthServer {
    pub fn new(issuer: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::with_config(OAuthConfig::new(issuer, resource))
    }

    pub fn with_config(config: OAuthConfig) -> Self {
        let consent_token = format!(
            "mcp_consent_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        Self {
            config,
            consent_token,
            state: Mutex::new(OAuthState::new()),
        }
    }

    pub fn with_consent_token(mut self, token: impl Into<String>) -> Self {
        self.consent_token = token.into();
        self
    }

    pub fn consent_token(&self) -> &str {
        &self.consent_token
    }

    pub fn config(&self) -> &OAuthConfig {
        &self.config
    }

    /// RFC 9728 OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`).
    pub fn protected_resource_metadata(&self) -> Value {
        json!({
            "resource": self.config.resource,
            "authorization_servers": [self.config.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools"],
        })
    }

    /// RFC 8414 OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server`).
    pub fn authorization_server_metadata(&self) -> Value {
        let issuer = &self.config.issuer;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "revocation_endpoint": format!("{issuer}/oauth/revoke"),
            "registration_endpoint": format!("{issuer}/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["mcp:tools"],
        })
    }

    /// RFC 7591 Dynamic Client Registration (`POST /register`).
    pub fn register_client(
        &self,
        req: OAuthRegisterRequest,
    ) -> Result<OAuthClientRegistration, OAuthError> {
        if req.redirect_uris.is_empty() {
            return Err(OAuthError::new(
                400,
                "invalid_client_metadata",
                "redirect_uris must contain at least one loopback callback URI.",
            ));
        }
        for uri in &req.redirect_uris {
            if !is_valid_loopback_redirect_uri(uri) {
                return Err(OAuthError::new(
                    400,
                    "invalid_redirect_uri",
                    format!("redirect_uri '{uri}' must be a loopback http/https URI."),
                ));
            }
        }
        let grant_types = req
            .grant_types
            .unwrap_or_else(|| vec!["authorization_code".into()]);
        if !grant_types.iter().any(|g| g == "authorization_code") {
            return Err(OAuthError::new(
                400,
                "invalid_client_metadata",
                "grant_types must include 'authorization_code'.",
            ));
        }
        let response_types = req.response_types.unwrap_or_else(|| vec!["code".into()]);
        if !response_types.iter().any(|r| r == "code") {
            return Err(OAuthError::new(
                400,
                "invalid_client_metadata",
                "response_types must include 'code'.",
            ));
        }
        let auth_method = req
            .token_endpoint_auth_method
            .unwrap_or_else(|| "none".into());
        if auth_method != "none" {
            return Err(OAuthError::new(
                400,
                "invalid_client_metadata",
                "Only public PKCE clients (token_endpoint_auth_method = \"none\") are supported.",
            ));
        }

        let client_id = format!("mcp_client_{}", Uuid::new_v4().simple());
        let reg = OAuthClientRegistration {
            client_id: client_id.clone(),
            client_name: req.client_name,
            redirect_uris: req.redirect_uris,
            grant_types,
            response_types,
            token_endpoint_auth_method: auth_method,
        };

        let mut st = self
            .state
            .lock()
            .map_err(|_| oauth_poisoned_error())?;
        if st.clients.len() >= self.config.max_clients {
            // `/register` is unauthenticated, so a full table must not lock new clients out:
            // drop the oldest one that never got a token, else the oldest without a live one.
            let now = Instant::now();
            st.tokens.retain(|t| t.expires_at > now);
            let evictable = st
                .client_order
                .iter()
                .position(|id| !st.exchanged_clients.contains(id))
                .or_else(|| {
                    st.client_order
                        .iter()
                        .position(|id| !st.tokens.iter().any(|t| &t.client_id == id))
                });
            let Some(evicted) = evictable.and_then(|i| st.client_order.remove(i)) else {
                return Err(OAuthError::new(
                    429,
                    "rate_limit_exceeded",
                    "Client registration capacity reached.",
                ));
            };
            st.clients.remove(&evicted);
            st.exchanged_clients.remove(&evicted);
        }
        st.client_order.push_back(client_id.clone());
        st.clients.insert(client_id, reg.clone());
        Ok(reg)
    }

    fn validate_authorize_query<'a>(
        &self,
        st: &'a OAuthState,
        query: &OAuthAuthorizeQuery,
    ) -> Result<&'a OAuthClientRegistration, OAuthError> {
        if query.response_type != "code" {
            return Err(OAuthError::new(
                400,
                "unsupported_response_type",
                "Only response_type=code is supported.",
            ));
        }
        if query.code_challenge_method != "S256" {
            return Err(OAuthError::new(
                400,
                "invalid_request",
                "OAuth 2.1 requires PKCE code_challenge_method=S256.",
            ));
        }
        if !(43..=128).contains(&query.code_challenge.len()) {
            return Err(OAuthError::new(
                400,
                "invalid_request",
                "Invalid PKCE code_challenge.",
            ));
        }

        let Some(client) = st.clients.get(&query.client_id) else {
            return Err(OAuthError::new(
                400,
                "unauthorized_client",
                "Unknown client_id.",
            ));
        };
        if !client
            .redirect_uris
            .iter()
            .any(|u| u == &query.redirect_uri)
        {
            return Err(OAuthError::new(
                400,
                "invalid_request",
                "redirect_uri does not match registered client redirect_uris.",
            ));
        }
        Ok(client)
    }

    /// Create a single-use CSRF-bound consent challenge for `GET /oauth/authorize`.
    /// Does NOT issue an authorization code until `authorize_with_consent` succeeds.
    pub fn request_consent(
        &self,
        query: &OAuthAuthorizeQuery,
    ) -> Result<OAuthConsentChallenge, OAuthError> {
        self.request_consent_at(query, Instant::now())
    }

    pub fn request_consent_at(
        &self,
        query: &OAuthAuthorizeQuery,
        now: Instant,
    ) -> Result<OAuthConsentChallenge, OAuthError> {
        let mut st_guard = self
            .state
            .lock()
            .map_err(|_| oauth_poisoned_error())?;
        let st = &mut *st_guard;
        let client_name = {
            let client = self.validate_authorize_query(st, query)?;
            client.client_name.clone()
        };

        st.pending_consents.retain(|_, rec| rec.expires_at > now);
        let pending_consents = &st.pending_consents;
        st.consent_order
            .retain(|nonce| pending_consents.contains_key(nonce));
        if st.pending_consents.len() >= self.config.max_codes {
            return Err(OAuthError::new(
                429,
                "rate_limit_exceeded",
                "Authorization consent capacity reached.",
            ));
        }

        let consent_nonce = format!("mcp_nonce_{}", Uuid::new_v4().simple());
        st.consent_order.push_back(consent_nonce.clone());
        st.pending_consents.insert(
            consent_nonce.clone(),
            PendingConsentRecord {
                client_id: query.client_id.clone(),
                redirect_uri: query.redirect_uri.clone(),
                code_challenge: query.code_challenge.clone(),
                state: query.state.clone(),
                scope: query.scope.clone(),
                expires_at: checked_expiry(now, self.config.code_ttl),
            },
        );

        Ok(OAuthConsentChallenge {
            consent_nonce,
            client_id: query.client_id.clone(),
            client_name,
            redirect_uri: query.redirect_uri.clone(),
            state: query.state.clone(),
            scope: query.scope.clone(),
        })
    }

    /// Issue a single-use PKCE `S256` authorization code ONLY after verifying the local
    /// operator consent token and matching single-use CSRF `consent_nonce` (`POST /oauth/authorize`).
    pub fn authorize_with_consent(
        &self,
        query: &OAuthAuthorizeQuery,
        consent_nonce: &str,
        consent_token: &str,
    ) -> Result<OAuthAuthorizeResult, OAuthError> {
        self.authorize_with_consent_at(query, consent_nonce, consent_token, Instant::now())
    }

    pub fn authorize_with_consent_at(
        &self,
        query: &OAuthAuthorizeQuery,
        consent_nonce: &str,
        consent_token: &str,
        now: Instant,
    ) -> Result<OAuthAuthorizeResult, OAuthError> {
        if consent_token.is_empty()
            || !constant_time_eq(
                consent_token.trim().as_bytes(),
                self.consent_token.as_bytes(),
            )
        {
            return Err(OAuthError::new(
                403,
                "access_denied",
                "Local operator consent_token is missing or invalid.",
            ));
        }

        let mut st_guard = self
            .state
            .lock()
            .map_err(|_| oauth_poisoned_error())?;
        let st = &mut *st_guard;
        let _ = self.validate_authorize_query(st, query)?;

        let Some(pending) = st.pending_consents.remove(consent_nonce) else {
            return Err(OAuthError::new(
                403,
                "access_denied",
                "Unknown or already-consumed consent_nonce.",
            ));
        };
        st.consent_order.retain(|n| n != consent_nonce);

        if pending.expires_at <= now {
            return Err(OAuthError::new(
                403,
                "access_denied",
                "Consent challenge expired.",
            ));
        }
        if pending.client_id != query.client_id
            || pending.redirect_uri != query.redirect_uri
            || pending.code_challenge != query.code_challenge
            || pending.state != query.state
            || pending.scope != query.scope
        {
            return Err(OAuthError::new(
                403,
                "access_denied",
                "Authorization parameters do not match the issued consent challenge.",
            ));
        }

        // Prune expired codes and keep code_order synchronized to avoid unbounded growth.
        st.codes.retain(|_, rec| rec.expires_at > now);
        let codes_ref = &st.codes;
        st.code_order.retain(|c| codes_ref.contains_key(c));
        if st.codes.len() >= self.config.max_codes {
            return Err(OAuthError::new(
                429,
                "rate_limit_exceeded",
                "Authorization code capacity reached.",
            ));
        }

        let code = format!("mcp_code_{}", Uuid::new_v4().simple());
        st.code_order.push_back(code.clone());
        st.codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: query.client_id.clone(),
                redirect_uri: query.redirect_uri.clone(),
                code_challenge: query.code_challenge.clone(),
                scope: query.scope.clone(),
                expires_at: checked_expiry(now, self.config.code_ttl),
            },
        );

        let sep = if query.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        let mut redirect_url = format!("{}{}code={}", query.redirect_uri, sep, url_encode(&code));
        if let Some(ref state) = query.state {
            redirect_url.push_str("&state=");
            redirect_url.push_str(&url_encode(state));
        }
        Ok(OAuthAuthorizeResult {
            code,
            redirect_url,
            state: query.state.clone(),
        })
    }

    /// Exchange a single-use authorization code + PKCE `code_verifier` for a Bearer token (`POST /oauth/token`).
    pub fn exchange_token(
        &self,
        req: &OAuthTokenRequest,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        self.exchange_token_at(req, Instant::now())
    }

    pub fn exchange_token_at(
        &self,
        req: &OAuthTokenRequest,
        now: Instant,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        if req.grant_type != "authorization_code" {
            return Err(OAuthError::new(
                400,
                "unsupported_grant_type",
                "Only grant_type=authorization_code is supported.",
            ));
        }
        if !is_valid_pkce_verifier(&req.code_verifier) {
            return Err(OAuthError::new(
                400,
                "invalid_grant",
                "Invalid PKCE code_verifier format.",
            ));
        }

        let mut st = self
            .state
            .lock()
            .map_err(|_| oauth_poisoned_error())?;
        let Some(rec) = st.codes.remove(&req.code) else {
            return Err(OAuthError::new(
                400,
                "invalid_grant",
                "Unknown or already-consumed authorization code.",
            ));
        };
        st.code_order.retain(|c| c != &req.code);
        if rec.expires_at <= now {
            return Err(OAuthError::new(
                400,
                "invalid_grant",
                "Authorization code expired.",
            ));
        }
        if rec.client_id != req.client_id || rec.redirect_uri != req.redirect_uri {
            return Err(OAuthError::new(
                400,
                "invalid_grant",
                "client_id or redirect_uri mismatch.",
            ));
        }
        let expected_challenge = compute_pkce_s256(&req.code_verifier);
        if !constant_time_eq(expected_challenge.as_bytes(), rec.code_challenge.as_bytes()) {
            return Err(OAuthError::new(
                400,
                "invalid_grant",
                "PKCE S256 verification failed.",
            ));
        }

        st.tokens.retain(|t| t.expires_at > now);
        if self.config.max_tokens == 0 {
            return Err(OAuthError::new(
                429,
                "rate_limit_exceeded",
                "Access token capacity is zero.",
            ));
        }
        while st.tokens.len() >= self.config.max_tokens {
            if st.tokens.pop_front().is_none() {
                break;
            }
        }

        let access_token = format!(
            "mcp_tok_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let token_sha256: [u8; 32] = Sha256::digest(access_token.as_bytes()).into();
        if st.clients.contains_key(&rec.client_id) {
            st.exchanged_clients.insert(rec.client_id.clone());
        }
        st.tokens.push_back(TokenRecord {
            token_sha256,
            client_id: rec.client_id,
            expires_at: checked_expiry(now, self.config.token_ttl),
        });

        Ok(OAuthTokenResponse {
            access_token,
            token_type: "Bearer".into(),
            expires_in: self.config.token_ttl.as_secs(),
            scope: rec.scope,
        })
    }

    /// Constant-time validation of an OAuth-issued Bearer access token.
    pub fn validate_bearer(&self, token: &str) -> bool {
        self.validate_bearer_at(token, Instant::now())
    }

    pub fn validate_bearer_at(&self, token: &str, now: Instant) -> bool {
        self.validate_bearer_client_id_at(token, now).is_some()
    }

    /// Constant-time validation returning the owning `client_id` for session binding.
    pub fn validate_bearer_client_id(&self, token: &str) -> Option<String> {
        self.validate_bearer_client_id_at(token, Instant::now())
    }

    pub fn validate_bearer_client_id_at(&self, token: &str, now: Instant) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let candidate: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };
        st.tokens.retain(|t| t.expires_at > now);
        let mut matched_client: Option<String> = None;
        for rec in &st.tokens {
            if constant_time_eq(&candidate, &rec.token_sha256) {
                matched_client = Some(rec.client_id.clone());
            }
        }
        matched_client
    }

    /// Revoke an active OAuth Bearer access token (RFC 7009). Returns `true` if a token was removed.
    pub fn revoke_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let candidate: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let before = st.tokens.len();
        st.tokens
            .retain(|rec| !constant_time_eq(&candidate, &rec.token_sha256));
        st.tokens.len() < before
    }
}

/// Parse URL query or `application/x-www-form-urlencoded` key/value pairs.
pub fn parse_urlencoded_pairs(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

pub fn parse_authorize_query(query_str: &str) -> OAuthAuthorizeQuery {
    let map = parse_urlencoded_pairs(query_str);
    OAuthAuthorizeQuery {
        response_type: map.get("response_type").cloned().unwrap_or_default(),
        client_id: map.get("client_id").cloned().unwrap_or_default(),
        redirect_uri: map.get("redirect_uri").cloned().unwrap_or_default(),
        code_challenge: map.get("code_challenge").cloned().unwrap_or_default(),
        code_challenge_method: map
            .get("code_challenge_method")
            .cloned()
            .unwrap_or_default(),
        state: map.get("state").cloned().filter(|s| !s.is_empty()),
        scope: map.get("scope").cloned().filter(|s| !s.is_empty()),
    }
}

pub fn parse_token_request(
    content_type: &str,
    body: &str,
) -> Result<OAuthTokenRequest, OAuthError> {
    if content_type
        .to_ascii_lowercase()
        .contains("application/json")
        || body.trim_start().starts_with('{')
    {
        serde_json::from_str::<OAuthTokenRequest>(body).map_err(|err| {
            OAuthError::new(
                400,
                "invalid_request",
                format!("Invalid JSON token request: {err}"),
            )
        })
    } else {
        let map = parse_urlencoded_pairs(body.trim());
        Ok(OAuthTokenRequest {
            grant_type: map.get("grant_type").cloned().unwrap_or_default(),
            code: map.get("code").cloned().unwrap_or_default(),
            redirect_uri: map.get("redirect_uri").cloned().unwrap_or_default(),
            client_id: map.get("client_id").cloned().unwrap_or_default(),
            code_verifier: map.get("code_verifier").cloned().unwrap_or_default(),
        })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_21_pkce_s256_full_flow_and_fail_closed_checks() {
        let srv = OAuthServer::new("http://127.0.0.1:8765", "http://127.0.0.1:8765/mcp");

        let prm = srv.protected_resource_metadata();
        assert_eq!(prm["resource"], "http://127.0.0.1:8765/mcp");
        assert_eq!(prm["authorization_servers"][0], "http://127.0.0.1:8765");

        let asm = srv.authorization_server_metadata();
        assert_eq!(asm["code_challenge_methods_supported"][0], "S256");
        assert_eq!(
            asm["registration_endpoint"],
            "http://127.0.0.1:8765/register"
        );

        // Open-redirect URI outside loopback is rejected.
        let bad_reg = srv.register_client(OAuthRegisterRequest {
            client_name: Some("evil".into()),
            redirect_uris: vec!["https://evil.example/cb".into()],
            grant_types: None,
            response_types: None,
            token_endpoint_auth_method: None,
        });
        assert_eq!(bad_reg.unwrap_err().error, "invalid_redirect_uri");

        // Register a valid loopback public client.
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: Some("test-cli".into()),
                redirect_uris: vec!["http://127.0.0.1:49152/callback".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let challenge = compute_pkce_s256(verifier);

        // Reject plain code_challenge_method.
        let plain_err = srv
            .request_consent(&OAuthAuthorizeQuery {
                response_type: "code".into(),
                client_id: reg.client_id.clone(),
                redirect_uri: "http://127.0.0.1:49152/callback".into(),
                code_challenge: verifier.into(),
                code_challenge_method: "plain".into(),
                state: Some("s1".into()),
                scope: Some("mcp:tools".into()),
            })
            .unwrap_err();
        assert_eq!(plain_err.error, "invalid_request");

        let auth_q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:49152/callback".into(),
            code_challenge: challenge,
            code_challenge_method: "S256".into(),
            state: Some("xyz".into()),
            scope: Some("mcp:tools".into()),
        };
        let consent = srv.request_consent(&auth_q).unwrap();

        // Missing or wrong operator consent token is rejected.
        let bad_consent = srv
            .authorize_with_consent(&auth_q, &consent.consent_nonce, "wrong-token")
            .unwrap_err();
        assert_eq!(bad_consent.error, "access_denied");

        let auth = srv
            .authorize_with_consent(&auth_q, &consent.consent_nonce, srv.consent_token())
            .unwrap();
        assert!(auth.redirect_url.contains("state=xyz"));

        // Replaying the consumed consent_nonce is rejected.
        let replay_nonce = srv
            .authorize_with_consent(&auth_q, &consent.consent_nonce, srv.consent_token())
            .unwrap_err();
        assert_eq!(replay_nonce.error, "access_denied");

        // Wrong verifier fails closed (and consumes single-use code).
        let bad_tok = srv
            .exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: auth.code.clone(),
                redirect_uri: "http://127.0.0.1:49152/callback".into(),
                client_id: reg.client_id.clone(),
                code_verifier: "wrong-verifier-that-is-still-at-least-43-bytes-long-0000".into(),
            })
            .unwrap_err();
        assert_eq!(bad_tok.error, "invalid_grant");

        // Fresh authorization code -> valid exchange -> Bearer token passes validation.
        let auth_q2 = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:49152/callback".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: Some("mcp:tools".into()),
        };
        let consent2 = srv.request_consent(&auth_q2).unwrap();
        let auth2 = srv
            .authorize_with_consent(&auth_q2, &consent2.consent_nonce, srv.consent_token())
            .unwrap();
        let tok = srv
            .exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: auth2.code.clone(),
                redirect_uri: "http://127.0.0.1:49152/callback".into(),
                client_id: reg.client_id.clone(),
                code_verifier: verifier.into(),
            })
            .unwrap();
        assert_eq!(tok.token_type, "Bearer");
        assert!(srv.validate_bearer(&tok.access_token));
        assert!(!srv.validate_bearer("invalid-token"));

        // Code replay fails closed.
        let replay = srv
            .exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: auth2.code,
                redirect_uri: "http://127.0.0.1:49152/callback".into(),
                client_id: reg.client_id,
                code_verifier: verifier.into(),
            })
            .unwrap_err();
        assert_eq!(replay.error, "invalid_grant");
    }

    #[test]
    fn expired_code_and_token_are_rejected() {
        let srv = OAuthServer::new("http://127.0.0.1:8765", "http://127.0.0.1:8765/mcp");
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://localhost:9999/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let t0 = Instant::now();
        let auth_q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://localhost:9999/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        };
        let c1 = srv.request_consent_at(&auth_q, t0).unwrap();
        let auth = srv
            .authorize_with_consent_at(&auth_q, &c1.consent_nonce, srv.consent_token(), t0)
            .unwrap();
        let exp = srv
            .exchange_token_at(
                &OAuthTokenRequest {
                    grant_type: "authorization_code".into(),
                    code: auth.code,
                    redirect_uri: "http://localhost:9999/cb".into(),
                    client_id: reg.client_id.clone(),
                    code_verifier: verifier.into(),
                },
                t0 + Duration::from_secs(DEFAULT_OAUTH_CODE_TTL_SECS + 1),
            )
            .unwrap_err();
        assert_eq!(exp.error, "invalid_grant");

        let c2 = srv.request_consent_at(&auth_q, t0).unwrap();
        let auth2 = srv
            .authorize_with_consent_at(&auth_q, &c2.consent_nonce, srv.consent_token(), t0)
            .unwrap();
        let tok = srv
            .exchange_token_at(
                &OAuthTokenRequest {
                    grant_type: "authorization_code".into(),
                    code: auth2.code,
                    redirect_uri: "http://localhost:9999/cb".into(),
                    client_id: reg.client_id,
                    code_verifier: verifier.into(),
                },
                t0,
            )
            .unwrap();
        assert!(srv.validate_bearer_at(&tok.access_token, t0 + Duration::from_secs(10)));
        assert!(!srv.validate_bearer_at(
            &tok.access_token,
            t0 + Duration::from_secs(DEFAULT_OAUTH_TOKEN_TTL_SECS + 1)
        ));
    }

    #[test]
    fn loopback_redirect_uri_rejects_userinfo_at_and_invalid_ports() {
        for bad in [
            "http://localhost:@evil.example/cb",
            "http://127.0.0.1:80@evil.example/cb",
            "https://user@localhost/cb",
            "http://[::1]:80@evil.example/cb",
            "http://localhost:/cb",
            "http://localhost:0/cb",
            "http://localhost:65536/cb",
            "http://localhost:8080abc/cb",
            "http://localhost.evil.example/cb",
            "https://evil.example/cb",
            "javascript://localhost/cb",
        ] {
            assert!(
                !is_valid_loopback_redirect_uri(bad),
                "expected invalid redirect_uri to be rejected: {bad}"
            );
        }
        for good in [
            "http://localhost/cb",
            "http://localhost:8080/cb",
            "http://127.0.0.1:49152/callback?x=1",
            "https://[::1]:8443/cb",
            "http://[::1]/cb",
        ] {
            assert!(
                is_valid_loopback_redirect_uri(good),
                "expected valid loopback redirect_uri to pass: {good}"
            );
        }
    }

    #[test]
    fn code_order_and_consent_order_prune_on_consumption_without_leaking() {
        let srv = OAuthServer::new("http://127.0.0.1:8765", "http://127.0.0.1:8765/mcp");
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:45678/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        };
        for _ in 0..32 {
            let c = srv.request_consent(&q).unwrap();
            let a = srv
                .authorize_with_consent(&q, &c.consent_nonce, srv.consent_token())
                .unwrap();
            let _ = srv
                .exchange_token(&OAuthTokenRequest {
                    grant_type: "authorization_code".into(),
                    code: a.code,
                    redirect_uri: "http://127.0.0.1:45678/cb".into(),
                    client_id: reg.client_id.clone(),
                    code_verifier: verifier.into(),
                })
                .unwrap();
        }
        let st = srv.state.lock().unwrap();
        assert_eq!(st.codes.len(), 0);
        assert_eq!(st.code_order.len(), 0);
        assert_eq!(st.pending_consents.len(), 0);
        assert_eq!(st.consent_order.len(), 0);
    }

    #[test]
    fn capacity_returns_429_only_while_every_client_holds_a_live_token() {
        let mut cfg = OAuthConfig::new("http://127.0.0.1:4321", "http://127.0.0.1:4321/mcp");
        cfg.max_clients = 1;
        cfg.max_codes = 1;
        let srv = OAuthServer::with_config(cfg);
        let reg = register(&srv).unwrap();

        let q = authorize_query(&reg.client_id);
        let c1 = srv.request_consent(&q).unwrap();
        let c2_err = srv.request_consent(&q).unwrap_err();
        assert_eq!(c2_err.status, 429);
        assert_eq!(c2_err.error, "rate_limit_exceeded");

        let tok = exchange(&srv, &q, &c1);
        assert_eq!(
            srv.validate_bearer_client_id(&tok.access_token).as_deref(),
            Some(reg.client_id.as_str())
        );
        let err = register(&srv).unwrap_err();
        assert_eq!(err.status, 429);
        assert_eq!(err.error, "rate_limit_exceeded");

        assert!(srv.revoke_token(&tok.access_token));
        assert!(!srv.validate_bearer(&tok.access_token));
        assert!(!srv.revoke_token(&tok.access_token));
        // Without a live token the old registration makes room.
        register(&srv).unwrap();
        assert_eq!(
            srv.request_consent(&q).unwrap_err().error,
            "unauthorized_client"
        );
    }

    #[test]
    fn unused_registrations_are_evicted_before_clients_that_got_a_token() {
        let mut cfg = OAuthConfig::new("http://127.0.0.1:4321", "http://127.0.0.1:4321/mcp");
        cfg.max_clients = 3;
        let srv = OAuthServer::with_config(cfg);
        let used = register(&srv).unwrap();
        let q = authorize_query(&used.client_id);
        let consent = srv.request_consent(&q).unwrap();
        let tok = exchange(&srv, &q, &consent);
        // Revoked, so only the completed exchange protects it.
        assert!(srv.revoke_token(&tok.access_token));

        let flood: Vec<_> = (0..10).map(|_| register(&srv).unwrap()).collect();
        srv.request_consent(&q).unwrap();
        srv.request_consent(&authorize_query(&flood[9].client_id))
            .unwrap();
        let oldest = srv.request_consent(&authorize_query(&flood[0].client_id));
        assert_eq!(oldest.unwrap_err().error, "unauthorized_client");
    }

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
    const REDIRECT: &str = "http://127.0.0.1:45678/cb";

    fn register(srv: &OAuthServer) -> Result<OAuthClientRegistration, OAuthError> {
        srv.register_client(OAuthRegisterRequest {
            client_name: None,
            redirect_uris: vec![REDIRECT.into()],
            grant_types: None,
            response_types: None,
            token_endpoint_auth_method: None,
        })
    }

    fn authorize_query(client_id: &str) -> OAuthAuthorizeQuery {
        OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: client_id.into(),
            redirect_uri: REDIRECT.into(),
            code_challenge: compute_pkce_s256(VERIFIER),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        }
    }

    fn exchange(
        srv: &OAuthServer,
        query: &OAuthAuthorizeQuery,
        consent: &OAuthConsentChallenge,
    ) -> OAuthTokenResponse {
        let auth = srv
            .authorize_with_consent(query, &consent.consent_nonce, srv.consent_token())
            .unwrap();
        srv.exchange_token(&OAuthTokenRequest {
            grant_type: "authorization_code".into(),
            code: auth.code,
            redirect_uri: REDIRECT.into(),
            client_id: query.client_id.clone(),
            code_verifier: VERIFIER.into(),
        })
        .unwrap()
    }
    // ----- hardening: edge / boundary / roundtrip -----

    fn poison_oauth_state(srv: &OAuthServer) {
        std::thread::scope(|scope| {
            let state = &srv.state;
            let h = scope.spawn(move || {
                let _g = state.lock().unwrap();
                panic!("intentional poison");
            });
            let _ = h.join();
        });
    }

    #[test]
    fn pkce_rfc7636_vector_and_verifier_boundaries() {
        // RFC 7636 Appendix B test vector.
        assert_eq!(
            compute_pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345"),
            "STsJoFqc4CypHBQZtFjIFIpJfeZADuXmgnrL4i5pWls"
        );
        assert_eq!(compute_pkce_s256(""), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
        let v42 = "a".repeat(42);
        let v43 = "a".repeat(43);
        let v128 = "a".repeat(128);
        let v129 = "a".repeat(129);
        assert!(!is_valid_pkce_verifier(""));
        assert!(!is_valid_pkce_verifier(&v42));
        assert!(is_valid_pkce_verifier(&v43));
        assert!(is_valid_pkce_verifier(&v128));
        assert!(!is_valid_pkce_verifier(&v129));
        // Full unreserved alphabet accepted; reserved / non-ASCII rejected.
        assert!(is_valid_pkce_verifier(&"-._~".repeat(11)));
        for bad in ["+", "/", "=", "%", " ", "\u{00e9}", "\u{1f600}"] {
            let mut s = "a".repeat(42);
            s.push_str(bad);
            assert!(!is_valid_pkce_verifier(&s), "must reject {bad:?}");
        }
    }

    #[test]
    fn loopback_authority_and_redirect_uri_edge_table() {
        for good in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "localhost:8080",
            "127.0.0.1:65535",
            "[::1]",
            "[::1]:8443",
        ] {
            assert!(is_valid_loopback_authority(good), "good: {good}");
        }
        for bad in [
            "",
            "localhost:0",
            "localhost:080",
            "127.0.0.1:00080",
            "localhost:65536",
            "localhost:",
            "localhost:80:90",
            "[::1]:",
            "[::1]:0",
            "[::1]junk",
            "127.0.0.1@evil.example",
            "evil.example",
            "192.168.1.1",
            "localhost/path",
            "local host",
            "localhost\t",
            "0.0.0.0",
            "::1",
            "[0:0:0:0:0:0:0:1]",
        ] {
            assert!(!is_valid_loopback_authority(bad), "bad: {bad:?}");
        }
        for good in [
            "http://localhost/cb",
            "http://localhost",
            "http://127.0.0.1:49152/callback?x=1",
            "https://[::1]:8443/cb",
            "http://[::1]/cb",
        ] {
            assert!(is_valid_loopback_redirect_uri(good), "good: {good}");
        }
        for bad in [
            "",
            "http://localhost/cb#frag",
            "http://localhost\\cb",
            "http://exa mple/",
            "ftp://localhost/cb",
            "http://127.0.0.1%09@evil.example/",
            "https://user:pw@localhost/cb",
            "http://localhost:0/cb",
            "http://localhost:080/cb",
            "http://127.0.0.1:00080/cb",
            "http://localhost:99999/cb",
            "javascript:alert(1)",
        ] {
            assert!(!is_valid_loopback_redirect_uri(bad), "bad: {bad:?}");
        }
    }

    #[test]
    fn urlencoded_roundtrip_percent_edges_and_unicode() {
        // url_encode -> parse_urlencoded_pairs roundtrip for reserved + unicode.
        for original in [
            "",
            "simple",
            "a+b c&d=e?f#g",
            "%25%41",
            "caf\u{00e9} \u{1f600}",
            "a/b:c",
            "~-._unreserved123",
        ] {
            let encoded = url_encode(original);
            let map = parse_urlencoded_pairs(&format!("k={encoded}"));
            assert_eq!(map.get("k").map(String::as_str), Some(original), "roundtrip {original:?} via {encoded:?}");
        }
        // '+' decodes to space; incomplete/invalid percent sequences stay literal.
        let m = parse_urlencoded_pairs("a=b+c&b=%41%4&c=%zz&d=%&e=%GZ&f&g=");
        assert_eq!(m.get("a").unwrap(), "b c");
        assert_eq!(m.get("b").unwrap(), "A%4");
        assert_eq!(m.get("c").unwrap(), "%zz");
        assert_eq!(m.get("d").unwrap(), "%");
        assert_eq!(m.get("e").unwrap(), "%GZ");
        assert_eq!(m.get("f").unwrap(), "");
        assert_eq!(m.get("g").unwrap(), "");
        assert!(parse_urlencoded_pairs("").is_empty());
        assert!(parse_urlencoded_pairs("&&&").is_empty());
        // percent_decode: trailing %XX at end of input decodes.
        assert_eq!(percent_decode("x%41"), "xA");
        assert_eq!(percent_decode("%e2%98%83"), "\u{2603}");
        // Invalid UTF-8 bytes become replacement chars, never panic.
        assert_eq!(percent_decode("%ff%fe"), "\u{fffd}\u{fffd}");
        // Duplicate keys: last wins (HashMap insert order).
        assert_eq!(parse_urlencoded_pairs("k=1&k=2").get("k").unwrap(), "2");
    }

    #[test]
    fn parse_token_request_empty_malformed_and_roundtrip() {
        // Empty body falls to form branch with defaults.
        let empty = parse_token_request("application/x-www-form-urlencoded", "").unwrap();
        assert_eq!(empty.grant_type, "");
        assert_eq!(empty.code, "");
        // "{}" JSON with defaults.
        let braces = parse_token_request("application/x-www-form-urlencoded", "{}").unwrap();
        assert_eq!(braces.grant_type, "");
        // Malformed JSON rejected (body-sniffed and content-type-sniffed).
        for ct in ["application/json", "text/plain"] {
            let err = parse_token_request(ct, "{bad json").unwrap_err();
            assert_eq!(err.status, 400);
            assert_eq!(err.error, "invalid_request");
        }
        // JSON with wrong types rejected, not silently defaulted.
        assert!(parse_token_request("application/json", "{\"grant_type\":123}").is_err());
        // Form roundtrip incl unicode value.
        let form = parse_token_request(
            "application/x-www-form-urlencoded",
            "grant_type=authorization_code&code=a%20b&code_verifier=caf%C3%A9",
        )
        .unwrap();
        assert_eq!(form.grant_type, "authorization_code");
        assert_eq!(form.code, "a b");
        assert_eq!(form.code_verifier, "caf\u{00e9}");
        // JSON roundtrip.
        let js = parse_token_request(
            "application/json; charset=utf-8",
            "{\"grant_type\":\"authorization_code\",\"code\":\"x\",\"redirect_uri\":\"http://127.0.0.1/cb\",\"client_id\":\"c\",\"code_verifier\":\"v\"}",
        )
        .unwrap();
        assert_eq!(js.client_id, "c");
        assert_eq!(js.redirect_uri, "http://127.0.0.1/cb");
    }

    #[test]
    fn zero_capacity_token_exchange_fails_fast_instead_of_looping() {
        // Regression: max_tokens==0 used to spin forever in the eviction loop.
        let mut cfg = OAuthConfig::new("http://127.0.0.1:4321", "http://127.0.0.1:4321/mcp");
        cfg.max_tokens = 0;
        let srv = OAuthServer::with_config(cfg);
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:45678/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        };
        let consent = srv.request_consent(&q).unwrap();
        let auth = srv
            .authorize_with_consent(&q, &consent.consent_nonce, srv.consent_token())
            .unwrap();
        let err = srv
            .exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: auth.code,
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: verifier.into(),
            })
            .unwrap_err();
        assert_eq!(err.status, 429);
        assert_eq!(err.error, "rate_limit_exceeded");
    }

    #[test]
    fn zero_capacity_clients_and_codes_fail_closed() {
        let mut cfg = OAuthConfig::new("http://127.0.0.1:4321", "http://127.0.0.1:4321/mcp");
        cfg.max_clients = 0;
        cfg.max_codes = 0;
        let srv = OAuthServer::with_config(cfg);
        let err = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap_err();
        assert_eq!(err.status, 429);
    }

    #[test]
    fn huge_ttl_expiry_saturates_without_panic_and_expires_immediately() {
        let now = Instant::now();
        assert_eq!(checked_expiry(now, Duration::MAX), now);
        assert_eq!(
            checked_expiry(now, Duration::from_secs(60)),
            now.checked_add(Duration::from_secs(60)).unwrap()
        );
        // End-to-end: oversized code_ttl config must not panic on consent issue;
        // the code is born expired, so exchange fails closed.
        let mut cfg = OAuthConfig::new("http://127.0.0.1:4321", "http://127.0.0.1:4321/mcp");
        cfg.code_ttl = Duration::MAX;
        let srv = OAuthServer::with_config(cfg);
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:45678/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        };
        let t0 = Instant::now();
        let consent = srv.request_consent_at(&q, t0).unwrap();
        // Consent itself expires_at == t0 (saturated), so authorize at t0 sees it expired.
        let err = srv
            .authorize_with_consent_at(&q, &consent.consent_nonce, srv.consent_token(), t0)
            .unwrap_err();
        assert_eq!(err.status, 403);
    }

    #[test]
    fn poisoned_oauth_state_fails_closed_everywhere() {
        let srv = OAuthServer::new("http://127.0.0.1:8765", "http://127.0.0.1:8765/mcp");
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        poison_oauth_state(&srv);
        let err = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45679/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap_err();
        assert_eq!(err.status, 503);
        assert_eq!(err.error, "server_error");
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:45678/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: None,
            scope: None,
        };
        assert_eq!(srv.request_consent(&q).unwrap_err().status, 503);
        assert_eq!(
            srv.authorize_with_consent(&q, "nonce", srv.consent_token())
                .unwrap_err()
                .status,
            503
        );
        assert_eq!(
            srv.exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: "x".into(),
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: verifier.into(),
            })
            .unwrap_err()
            .status,
            503
        );
        // Fail-closed authentication: poisoned state validates nothing.
        assert!(!srv.validate_bearer("anything"));
        assert_eq!(srv.validate_bearer_client_id("anything"), None);
        assert!(!srv.revoke_token("anything"));
    }

    #[test]
    fn code_reuse_and_wrong_verifier_and_expiry_boundaries() {
        let srv = OAuthServer::new("http://127.0.0.1:8765", "http://127.0.0.1:8765/mcp");
        let reg = srv
            .register_client(OAuthRegisterRequest {
                client_name: None,
                redirect_uris: vec!["http://127.0.0.1:45678/cb".into()],
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            })
            .unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12345";
        let wrong = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk12346";
        let q = OAuthAuthorizeQuery {
            response_type: "code".into(),
            client_id: reg.client_id.clone(),
            redirect_uri: "http://127.0.0.1:45678/cb".into(),
            code_challenge: compute_pkce_s256(verifier),
            code_challenge_method: "S256".into(),
            state: Some("s".into()),
            scope: None,
        };
        let t0 = Instant::now();
        let consent = srv.request_consent_at(&q, t0).unwrap();
        // Consent reuse: second authorize with same nonce fails.
        let a1 = srv
            .authorize_with_consent_at(&q, &consent.consent_nonce, srv.consent_token(), t0)
            .unwrap();
        assert_eq!(
            srv.authorize_with_consent_at(&q, &consent.consent_nonce, srv.consent_token(), t0)
                .unwrap_err()
                .error,
            "access_denied"
        );
        // Wrong verifier consumes the code (single-use even on failure).
        let bad = srv.exchange_token_at(
            &OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: a1.code.clone(),
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: wrong.into(),
            },
            t0,
        );
        assert_eq!(bad.unwrap_err().error, "invalid_grant");
        let reuse = srv.exchange_token_at(
            &OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: a1.code,
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: verifier.into(),
            },
            t0,
        );
        assert_eq!(reuse.unwrap_err().error, "invalid_grant");
        // Empty verifier / wrong grant type rejected before touching state.
        assert_eq!(
            srv.exchange_token(&OAuthTokenRequest {
                grant_type: "authorization_code".into(),
                code: "x".into(),
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: "".into(),
            })
            .unwrap_err()
            .error,
            "invalid_grant"
        );
        assert_eq!(
            srv.exchange_token(&OAuthTokenRequest {
                grant_type: "password".into(),
                code: "x".into(),
                redirect_uri: "http://127.0.0.1:45678/cb".into(),
                client_id: reg.client_id.clone(),
                code_verifier: verifier.into(),
            })
            .unwrap_err()
            .error,
            "unsupported_grant_type"
        );
    }

}
