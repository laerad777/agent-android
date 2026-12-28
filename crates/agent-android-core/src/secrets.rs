//! Zero-Touch `SecretProvider` for non-auth, non-financial scoped alias injection.
//!
//! Resolves secret aliases on the host side into [`ZeroizingSecret`] (never serialized,
//! redacted in `Debug`, zeroized with `black_box` + `compiler_fence` on `Drop`), while
//! strictly enforcing [`SecretAccessScope`] against `blocked_prefixes` (financial, banking,
//! wallet, auth, keyguard, biometric, and SystemUI packages are ALWAYS refused with
//! `BLOCKED_SENSITIVE_APP` per `AGENTS.md §2.2 & §2.3`).

use std::collections::HashMap;
use std::fmt;
use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant};

const DEFAULT_SECRET_CMD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SECRET_CMD_STDOUT_BYTES: usize = 64 * 1024;

/// Run a host secret-provider subprocess (`security` / `secret-tool` / vault CLI) with a
/// bounded wall-clock timeout and bounded stdout buffer so a hung prompt/vault can never
/// stall the async runtime indefinitely.
fn run_secret_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    label: &str,
) -> CoreResult<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            CoreError::policy("SECRET_NOT_FOUND", format!("{label} failed to spawn: {err}"))
        })?;
    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let mut limited = pipe.take(MAX_SECRET_CMD_STDOUT_BYTES as u64);
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now().checked_add(timeout).unwrap_or_else(Instant::now);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut out_bytes = reader.join().unwrap_or_default();
    let Some(exit_status) = status else {
        scrub_byte_buffer(&mut out_bytes);
        return Err(CoreError::policy(
            "SECRET_TIMEOUT",
            format!("{label} timed out after {}s.", timeout.as_secs()),
        ));
    };
    if !exit_status.success() {
        scrub_byte_buffer(&mut out_bytes);
        return Err(CoreError::policy(
            "SECRET_NOT_FOUND",
            format!("{label} exited with non-zero status."),
        ));
    }
    Ok(out_bytes)
}

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{CoreError, CoreResult};
use crate::policy::DEFAULT_BLOCKED_PACKAGE_PREFIXES;

/// System OS lockscreen/keyguard/biometric surfaces that are ALWAYS blocked for secret injection,
/// even if a caller passes an empty `blocked_prefixes` slice (`AGENTS.md §2.3`).
/// Arbitrary user/financial apps are NOT hardcoded here; app-level blocks are user opt-in via `blocked_prefixes`.
const ALWAYS_BLOCKED_AUTH_PACKAGES: &[&str] = &[
    "com.android.systemui",
    "com.android.keyguard",
    "com.android.biometrics",
    "com.samsung.android.biometrics",
    "com.android.settings.biometrics",
];

const ALLOWLISTED_VAULT_CLIS: &[&str] = &["op", "bw", "pass", "vault"];

/// `{prefix}{alias}` env var holding the comma-separated packages the host binds an alias to.
/// Deliberately outside the `AGENT_ANDROID_SECRET_` namespace, where it would name a secret.
const ALIAS_PACKAGES_ENV_PREFIX: &str = "AGENT_ANDROID_ALIAS_PACKAGES_";

/// The alias as a shell can export it: upper case, with `.` and `-` as `_`.
fn env_alias_suffix(alias: &str) -> String {
    alias
        .chars()
        .map(|c| match c {
            '.' | '-' => '_',
            other => other.to_ascii_uppercase(),
        })
        .collect()
}

/// Non-empty `{prefix}{alias}`, spelled exactly or as [`env_alias_suffix`].
fn env_for_alias(prefix: &str, alias: &str) -> Option<String> {
    let non_empty = |key: String| std::env::var(key).ok().filter(|v| !v.is_empty());
    non_empty(format!("{prefix}{alias}"))
        .or_else(|| non_empty(format!("{prefix}{}", env_alias_suffix(alias))))
}

/// The setting that binds `alias` to packages, for messages to the operator.
pub(crate) fn alias_packages_env_name(alias: &str) -> String {
    format!("{ALIAS_PACKAGES_ENV_PREFIX}{}", env_alias_suffix(alias))
}

/// Scrub all bytes in `buf` (including spare allocated capacity when possible without reallocating)
/// using safe Rust (`#![forbid(unsafe_code)]`) with `std::hint::black_box` and a `SeqCst` compiler
/// fence to inhibit dead-store elimination.
fn scrub_byte_buffer(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    for b in buf.iter_mut() {
        *b = 0;
        std::hint::black_box(&*b);
    }
    if cap > buf.len() {
        buf.resize(cap, 0);
        for b in buf.iter_mut() {
            *b = 0;
            std::hint::black_box(&*b);
        }
    }
    compiler_fence(Ordering::SeqCst);
    std::hint::black_box(buf.as_slice());
}

/// Heap-allocated UTF-8 secret buffer zeroized on `Drop` using `black_box` + `compiler_fence`
/// without any `unsafe` code. Intentionally does NOT implement `Serialize`, and redacts both
/// `Debug` and `Display` output.
pub struct ZeroizingSecret {
    bytes: Vec<u8>,
}

impl ZeroizingSecret {
    /// Wrap a resolved secret string for safe, zeroizing lifetime management.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            bytes: secret.into().into_bytes(),
        }
    }

    /// Wrap a UTF-8 byte buffer, scrubbing the input buffer on error so invalid bytes do not linger.
    pub fn from_utf8_bytes(mut bytes: Vec<u8>) -> CoreResult<Self> {
        if std::str::from_utf8(&bytes).is_err() {
            scrub_byte_buffer(&mut bytes);
            bytes.clear();
            return Err(CoreError::policy(
                "SECRET_DENIED",
                "Resolved secret bytes are not valid UTF-8.",
            ));
        }
        Ok(Self { bytes })
    }

    /// Explicitly expose the secret bytes as `&str` at the moment of device injection.
    pub fn expose(&self) -> &str {
        // Invariant: `self.bytes` is always constructed from valid UTF-8 or cleared to empty.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Explicitly expose the raw UTF-8 secret bytes.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Secret byte length.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Unicode scalar (`char`) count of the secret (safe to record in audit metadata).
    pub fn char_len(&self) -> usize {
        self.expose().chars().count()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Immediately overwrite the underlying byte buffer with zeros and clear its length.
    pub fn zeroize_now(&mut self) {
        scrub_byte_buffer(&mut self.bytes);
        self.bytes.clear();
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([REDACTED])")
    }
}

impl fmt::Display for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for ZeroizingSecret {
    fn eq(&self, other: &Self) -> bool {
        let a = self.bytes.as_slice();
        let b = other.bytes.as_slice();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
    }
}

impl Eq for ZeroizingSecret {}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        self.zeroize_now();
    }
}

/// Structured, safe-to-log audit metadata for secret resolution/injection events.
///
/// Intentionally stores ONLY non-sensitive metadata (`alias`, `provider`, `char_len`, `byte_len`,
/// optional `package`) and NEVER carries raw secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAuditMetadata {
    pub alias: String,
    pub provider: String,
    pub char_len: usize,
    pub byte_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub redacted: bool,
}

impl SecretAuditMetadata {
    /// Construct safe audit metadata from a resolved [`ZeroizingSecret`] without retaining any
    /// secret bytes.
    pub fn from_secret(
        alias: impl Into<String>,
        provider: impl Into<String>,
        secret: &ZeroizingSecret,
        package: Option<String>,
    ) -> Self {
        Self {
            alias: alias.into(),
            provider: provider.into(),
            char_len: secret.char_len(),
            byte_len: secret.len(),
            package: package
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty()),
            redacted: true,
        }
    }

    /// Render as a redacted JSON object suitable for `audit.jsonl` or structured responses.
    pub fn to_audit_json(&self) -> Value {
        json!({
            "alias": self.alias,
            "provider": self.provider,
            "char_len": self.char_len,
            "byte_len": self.byte_len,
            "package": self.package,
            "redacted": self.redacted,
        })
    }
}

/// Reference to a secret by alias (and optional provider name) without carrying raw secret data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHandle {
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// Package allowlist / non-sensitive scope constraining where a secret alias may be injected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAccessScope {
    #[serde(default)]
    pub allowed_packages: Vec<String>,
    #[serde(default)]
    pub allow_any_non_sensitive: bool,
}

impl SecretAccessScope {
    fn match_blocked_package(fg_lower: &str, blocked_prefixes: &[String]) -> Option<String> {
        blocked_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .find(|p| !p.is_empty() && fg_lower.starts_with(p.as_str()))
            .or_else(|| {
                DEFAULT_BLOCKED_PACKAGE_PREFIXES
                    .iter()
                    .find(|p| fg_lower.starts_with(*p))
                    .map(|p| (*p).to_string())
            })
            .or_else(|| {
                ALWAYS_BLOCKED_AUTH_PACKAGES
                    .iter()
                    .find(|p| fg_lower.starts_with(*p))
                    .map(|p| (*p).to_string())
            })
    }

    /// Returns `true` when `fg_package` matches an explicit entry in [`Self::allowed_packages`].
    pub fn is_explicitly_allowlisted(&self, fg_package: &str) -> bool {
        let fg = fg_package.trim().to_ascii_lowercase();
        if fg.is_empty() {
            return false;
        }
        self.allowed_packages.iter().any(|allowed| {
            let pat = allowed.trim().to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if pat.ends_with('.') {
                fg.starts_with(&pat)
            } else {
                fg == pat
            }
        })
    }

    /// Validate that `fg_package` is permitted for secret injection.
    ///
    /// Always refuses financial, banking, wallet, auth, keyguard, biometric, and SystemUI
    /// packages (including [`DEFAULT_BLOCKED_PACKAGE_PREFIXES`] even if `blocked_prefixes` is
    /// empty) with `BLOCKED_SENSITIVE_APP` (`AGENTS.md §2.2 & §2.3`), and enforces
    /// `allowed_packages` / `allow_any_non_sensitive` with `SECRET_SCOPE_DENIED`.
    pub fn validate_package(
        &self,
        fg_package: &str,
        blocked_prefixes: &[String],
    ) -> CoreResult<()> {
        let fg = fg_package.trim().to_ascii_lowercase();
        if fg.is_empty() {
            return Err(CoreError::policy_with_details(
                "SECRET_SCOPE_DENIED",
                "Cannot inject secret when foreground package is unknown.",
                json!({ "foreground_package": fg_package }),
            ));
        }

        if let Some(matched) = Self::match_blocked_package(&fg, blocked_prefixes) {
            return Err(CoreError::policy_with_details(
                "BLOCKED_SENSITIVE_APP",
                format!(
                    "Secret injection is strictly forbidden inside sensitive/auth package '{fg_package}' (matched '{matched}')."
                ),
                json!({
                    "foreground_package": fg_package,
                    "matched_prefix": matched,
                }),
            ));
        }

        if !self.allowed_packages.is_empty() {
            if !self.is_explicitly_allowlisted(&fg) {
                return Err(CoreError::policy_with_details(
                    "SECRET_SCOPE_DENIED",
                    format!(
                        "Foreground package '{fg_package}' is outside SecretAccessScope.allowed_packages."
                    ),
                    json!({
                        "foreground_package": fg_package,
                        "allowed_packages": self.allowed_packages,
                    }),
                ));
            }
            return Ok(());
        }

        if !self.allow_any_non_sensitive {
            return Err(CoreError::policy_with_details(
                "SECRET_SCOPE_DENIED",
                format!(
                    "SecretAccessScope denies '{fg_package}': specify allowed_packages or set allow_any_non_sensitive=true."
                ),
                json!({ "foreground_package": fg_package }),
            ));
        }

        Ok(())
    }

    /// Validate foreground package, co-visible (split-screen/overlay) packages, and `FLAG_SECURE`
    /// screen protection before allowing secret injection.
    ///
    /// - Sensitive/financial/auth packages (foreground OR visible) are ALWAYS refused with
    ///   `BLOCKED_SENSITIVE_APP`, even if present in `allowed_packages`.
    /// - `FLAG_SECURE` windows are refused fail-closed with `SECURE_WINDOW_ACTIVE` unless
    ///   `allow_flag_secure_for_allowlisted` is explicitly `true` AND `fg_package` is explicitly
    ///   listed in `allowed_packages` (never via `allow_any_non_sensitive` alone).
    pub fn validate_screen(
        &self,
        fg_package: &str,
        visible_packages: &[String],
        flag_secure: bool,
        blocked_prefixes: &[String],
        allow_flag_secure_for_allowlisted: bool,
    ) -> CoreResult<()> {
        self.validate_package(fg_package, blocked_prefixes)?;
        for vis in visible_packages {
            let v = vis.trim().to_ascii_lowercase();
            if v.is_empty() {
                continue;
            }
            if let Some(matched) = Self::match_blocked_package(&v, blocked_prefixes) {
                return Err(CoreError::policy_with_details(
                    "BLOCKED_SENSITIVE_APP",
                    format!(
                        "Secret injection is strictly forbidden while sensitive/auth package '{vis}' is visible (matched '{matched}')."
                    ),
                    json!({
                        "foreground_package": fg_package,
                        "visible_package": vis,
                        "matched_prefix": matched,
                    }),
                ));
            }
        }
        if flag_secure
            && !(allow_flag_secure_for_allowlisted && self.is_explicitly_allowlisted(fg_package))
        {
            return Err(CoreError::policy_with_details(
                "SECURE_WINDOW_ACTIVE",
                format!(
                    "Refusing secret injection into FLAG_SECURE window for '{fg_package}'; hand authentication screens to the human owner."
                ),
                json!({
                    "foreground_package": fg_package,
                    "flag_secure": true,
                }),
            ));
        }
        Ok(())
    }

    /// Strict fail-closed screen check refusing all `FLAG_SECURE` windows and sensitive packages.
    pub fn validate_injection_screen(
        &self,
        fg_package: &str,
        flag_secure: bool,
        blocked_prefixes: &[String],
    ) -> CoreResult<()> {
        self.validate_screen(fg_package, &[], flag_secure, blocked_prefixes, false)
    }
}

/// Strictly validate a secret alias against `[A-Za-z0-9_.-]{1,64}` without leading `-` or `..`.
pub fn validate_secret_alias(alias: &str) -> CoreResult<&str> {
    let trimmed = alias.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CoreError::policy(
            "SECRET_DENIED",
            "Secret alias must be 1-64 characters.",
        ));
    }
    if trimmed.starts_with('-') || trimmed.contains("..") {
        return Err(CoreError::policy(
            "SECRET_DENIED",
            "Secret alias cannot start with '-' or contain '..'.",
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(CoreError::policy(
            "SECRET_DENIED",
            "Secret alias may only contain [A-Za-z0-9_.-].",
        ));
    }
    Ok(trimmed)
}

/// Host-side secret resolution backend (zero-touch: LLM sees aliases, never raw values).
pub trait SecretProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret>;

    /// Resolve `alias` through the explicitly named `provider`.
    ///
    /// Leaf providers only answer to their own [`SecretProvider::name`]; composite providers
    /// route to the matching child provider.
    fn resolve_via(&self, alias: &str, provider: &str) -> CoreResult<ZeroizingSecret> {
        let wanted = provider.trim();
        if wanted.eq_ignore_ascii_case(self.name()) {
            self.resolve(alias)
        } else {
            Err(CoreError::policy(
                "SECRET_DENIED",
                format!("Secret provider '{wanted}' is not configured."),
            ))
        }
    }

    /// Packages the host allows `alias` to be typed into (exact names, or prefixes ending in
    /// `.`). Read from host-side configuration, never from the request. Empty means unbound, and
    /// an unbound alias is not typed anywhere.
    fn allowed_packages(&self, alias: &str) -> Vec<String> {
        env_for_alias(ALIAS_PACKAGES_ENV_PREFIX, alias)
            .map(|list| {
                list.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// In-memory secret store intended for unit tests and ephemeral host bindings.
#[derive(Debug, Default)]
pub struct InMemorySecretProvider {
    entries: Mutex<HashMap<String, String>>,
    bindings: Mutex<HashMap<String, Vec<String>>>,
}

impl InMemorySecretProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, alias: impl Into<String>, value: impl Into<String>) -> CoreResult<()> {
        let valid = validate_secret_alias(&alias.into())?.to_string();
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(valid, value.into());
        Ok(())
    }

    /// Bind `alias` to the packages it may be typed into.
    pub fn bind(&self, alias: impl Into<String>, packages: &[&str]) -> CoreResult<()> {
        let valid = validate_secret_alias(&alias.into())?.to_string();
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(valid, packages.iter().map(ToString::to_string).collect());
        Ok(())
    }

    pub fn remove(&self, alias: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(alias.trim());
    }
}

impl Drop for InMemorySecretProvider {
    fn drop(&mut self) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for (_, val) in map.drain() {
            drop(ZeroizingSecret::new(val));
        }
    }
}

impl SecretProvider for InMemorySecretProvider {
    fn name(&self) -> &'static str {
        "in_memory"
    }

    fn allowed_packages(&self, alias: &str) -> Vec<String> {
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(alias.trim())
            .cloned()
            .unwrap_or_default()
    }

    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(alias)?;
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let val = guard.get(clean).ok_or_else(|| {
            CoreError::policy(
                "SECRET_NOT_FOUND",
                format!("Secret alias '{clean}' not found in in_memory provider."),
            )
        })?;
        if val.is_empty() {
            return Err(CoreError::policy(
                "SECRET_NOT_FOUND",
                format!("Secret alias '{clean}' is empty."),
            ));
        }
        Ok(ZeroizingSecret::new(val.clone()))
    }
}

/// Environment variable secret provider (`{prefix}{alias}`, default `AGENT_ANDROID_SECRET_`).
#[derive(Debug, Clone)]
pub struct EnvSecretProvider {
    pub prefix: String,
}

impl Default for EnvSecretProvider {
    fn default() -> Self {
        Self {
            prefix: "AGENT_ANDROID_SECRET_".into(),
        }
    }
}

impl EnvSecretProvider {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }
}

impl SecretProvider for EnvSecretProvider {
    fn name(&self) -> &'static str {
        "env"
    }

    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(alias)?;
        if self.prefix.trim().is_empty()
            || !self
                .prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(CoreError::policy(
                "SECRET_DENIED",
                "EnvSecretProvider prefix must be non-empty ASCII [A-Za-z0-9_].",
            ));
        }
        let val = env_for_alias(&self.prefix, clean).ok_or_else(|| {
            CoreError::policy(
                "SECRET_NOT_FOUND",
                format!("Secret alias '{clean}' not found in environment."),
            )
        })?;
        Ok(ZeroizingSecret::new(val))
    }
}

/// OS keychain secret provider (`security` on macOS, `secret-tool` on Linux; argv-only).
#[derive(Debug, Clone)]
pub struct OsKeychainSecretProvider {
    pub service: String,
}

impl Default for OsKeychainSecretProvider {
    fn default() -> Self {
        Self {
            service: "agent-android".into(),
        }
    }
}

impl OsKeychainSecretProvider {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

fn validate_non_flag_token(value: &str, label: &str) -> CoreResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Err(CoreError::policy(
            "SECRET_DENIED",
            format!("Invalid {label} for secret provider."),
        ));
    }
    Ok(())
}

fn consume_secret_stdout(
    mut stdout: Vec<u8>,
    non_utf8_msg: &str,
    empty_msg: String,
) -> CoreResult<ZeroizingSecret> {
    while let Some(&last) = stdout.last() {
        if last == b'\r' || last == b'\n' {
            let idx = stdout.len() - 1;
            stdout[idx] = 0;
            std::hint::black_box(&stdout[idx]);
            stdout.pop();
        } else {
            break;
        }
    }
    if stdout.is_empty() {
        scrub_byte_buffer(&mut stdout);
        stdout.clear();
        return Err(CoreError::policy("SECRET_NOT_FOUND", empty_msg));
    }
    if std::str::from_utf8(&stdout).is_err() {
        scrub_byte_buffer(&mut stdout);
        stdout.clear();
        return Err(CoreError::policy("SECRET_DENIED", non_utf8_msg));
    }
    ZeroizingSecret::from_utf8_bytes(stdout)
}

impl SecretProvider for OsKeychainSecretProvider {
    fn name(&self) -> &'static str {
        "keychain"
    }

    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(alias)?;
        validate_non_flag_token(&self.service, "keychain service")?;

        #[cfg(target_os = "macos")]
        let cmd = {
            let mut c = Command::new("security");
            c.args([
                "find-generic-password",
                "-s",
                self.service.trim(),
                "-a",
                clean,
                "-w",
            ]);
            c
        };

        #[cfg(target_os = "linux")]
        let cmd = {
            let mut c = Command::new("secret-tool");
            c.args(["lookup", "service", self.service.trim(), "account", clean]);
            c
        };

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = clean;
            Err(CoreError::policy(
                "SECRET_DENIED",
                "OS keychain secret provider is unsupported on this OS.",
            ))
        }

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let stdout = run_secret_command_with_timeout(
                cmd,
                DEFAULT_SECRET_CMD_TIMEOUT,
                "Keychain lookup",
            )
            .map_err(|err| {
                if err.code() == "SECRET_TIMEOUT" {
                    err
                } else {
                    CoreError::policy(
                        "SECRET_NOT_FOUND",
                        format!("Secret alias '{clean}' not found in OS keychain."),
                    )
                }
            })?;
            consume_secret_stdout(
                stdout,
                "OS keychain returned non-UTF-8 secret.",
                format!("Secret alias '{clean}' in OS keychain is empty."),
            )
        }
    }
}

/// Allowlisted CLI vault provider (e.g., 1Password `op read op://...`, `bw`, `pass`, `vault`),
/// using strictly validated argv-only `Command::new` invocations without shell interpolation.
#[derive(Debug, Clone)]
pub struct CliVaultSecretProvider {
    pub command: String,
    pub ref_prefix: String,
}

impl Default for CliVaultSecretProvider {
    fn default() -> Self {
        Self {
            command: "op".into(),
            ref_prefix: "op://agent-android/".into(),
        }
    }
}

impl CliVaultSecretProvider {
    pub fn new(command: impl Into<String>, ref_prefix: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            ref_prefix: ref_prefix.into(),
        }
    }

    fn validated_command_basename(&self) -> CoreResult<&str> {
        let cmd = self.command.trim();
        if cmd.is_empty()
            || cmd.starts_with('-')
            || cmd.contains('\0')
            || cmd.chars().any(char::is_whitespace)
        {
            return Err(CoreError::policy(
                "SECRET_DENIED",
                "CliVaultSecretProvider command is invalid.",
            ));
        }
        let base = Path::new(cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cmd);
        if !ALLOWLISTED_VAULT_CLIS.contains(&base) {
            return Err(CoreError::policy(
                "SECRET_DENIED",
                format!(
                    "Vault CLI '{base}' is not in allowlist ({}).",
                    ALLOWLISTED_VAULT_CLIS.join(", ")
                ),
            ));
        }
        Ok(base)
    }

    fn build_args(&self, base: &str, alias: &str) -> CoreResult<Vec<String>> {
        let prefix = self.ref_prefix.trim();
        if prefix.contains('\0')
            || prefix.contains('\n')
            || prefix.contains('\r')
            || prefix.chars().any(char::is_whitespace)
            || prefix.starts_with('-')
        {
            return Err(CoreError::policy(
                "SECRET_DENIED",
                "CliVaultSecretProvider ref_prefix contains invalid characters.",
            ));
        }
        let full_ref = format!("{prefix}{alias}");
        if full_ref.starts_with('-') || full_ref.contains("..") {
            return Err(CoreError::policy(
                "SECRET_DENIED",
                "Resolved vault reference cannot start with '-' or contain '..'.",
            ));
        }
        let args = match base {
            "op" => {
                if !full_ref.starts_with("op://") {
                    return Err(CoreError::policy(
                        "SECRET_DENIED",
                        "1Password `op` reference must start with 'op://'.",
                    ));
                }
                vec!["read".to_string(), full_ref]
            }
            "bw" => vec!["get".to_string(), "password".to_string(), full_ref],
            "pass" => vec![full_ref],
            "vault" => vec![
                "kv".to_string(),
                "get".to_string(),
                "-field=value".to_string(),
                full_ref,
            ],
            _ => {
                return Err(CoreError::policy(
                    "SECRET_DENIED",
                    "Unsupported vault CLI binary.",
                ));
            }
        };
        Ok(args)
    }
}

impl SecretProvider for CliVaultSecretProvider {
    fn name(&self) -> &'static str {
        "cli_vault"
    }

    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(alias)?;
        let base = self.validated_command_basename()?;
        let args = self.build_args(base, clean)?;

        let mut cmd = Command::new(self.command.trim());
        cmd.args(&args);
        let stdout = run_secret_command_with_timeout(
            cmd,
            DEFAULT_SECRET_CMD_TIMEOUT,
            &format!("Vault CLI '{base}'"),
        )
        .map_err(|err| {
            if err.code() == "SECRET_TIMEOUT" {
                err
            } else {
                CoreError::policy(
                    "SECRET_NOT_FOUND",
                    format!("Secret alias '{clean}' not found in vault CLI '{base}'."),
                )
            }
        })?;
        consume_secret_stdout(
            stdout,
            "Vault CLI returned non-UTF-8 secret.",
            format!("Secret alias '{clean}' from vault CLI '{base}' is empty."),
        )
    }
}

/// Composite secret resolver routing either to an explicitly requested provider
/// or across registered providers in priority order (`in_memory -> env -> keychain -> cli_vault`).
#[derive(Default)]
pub struct CompositeSecretProvider {
    providers: Vec<Box<dyn SecretProvider>>,
}

impl fmt::Debug for CompositeSecretProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&'static str> = self.providers.iter().map(|p| p.name()).collect();
        f.debug_struct("CompositeSecretProvider")
            .field("providers", &names)
            .finish()
    }
}

impl CompositeSecretProvider {
    pub fn new(providers: Vec<Box<dyn SecretProvider>>) -> Self {
        Self { providers }
    }

    /// Construct a default priority stack (`env -> keychain -> cli_vault`).
    pub fn standard() -> Self {
        Self {
            providers: vec![
                Box::new(EnvSecretProvider::default()),
                Box::new(OsKeychainSecretProvider::default()),
                Box::new(CliVaultSecretProvider::default()),
            ],
        }
    }

    pub fn push(&mut self, provider: Box<dyn SecretProvider>) {
        self.providers.push(provider);
    }

    /// Resolve a [`SecretHandle`], respecting explicit `handle.provider` if specified.
    pub fn resolve_handle(&self, handle: &SecretHandle) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(&handle.alias)?;
        if let Some(ref requested) = handle.provider {
            let wanted = requested.trim();
            if wanted.is_empty() {
                return Err(CoreError::policy(
                    "SECRET_DENIED",
                    "Explicit secret provider name cannot be empty.",
                ));
            }
            let provider = self
                .providers
                .iter()
                .find(|p| p.name().eq_ignore_ascii_case(wanted))
                .ok_or_else(|| {
                    CoreError::policy(
                        "SECRET_DENIED",
                        format!("Secret provider '{wanted}' is not configured."),
                    )
                })?;
            return provider.resolve(clean);
        }
        self.resolve(clean)
    }
}

impl SecretProvider for CompositeSecretProvider {
    fn name(&self) -> &'static str {
        "composite"
    }

    fn resolve_via(&self, alias: &str, provider: &str) -> CoreResult<ZeroizingSecret> {
        self.resolve_handle(&SecretHandle {
            alias: alias.to_string(),
            provider: Some(provider.to_string()),
        })
    }

    fn resolve(&self, alias: &str) -> CoreResult<ZeroizingSecret> {
        let clean = validate_secret_alias(alias)?;
        for provider in &self.providers {
            match provider.resolve(clean) {
                Ok(secret) => return Ok(secret),
                Err(err) if err.code() == "SECRET_NOT_FOUND" => continue,
                Err(err) => return Err(err),
            }
        }
        Err(CoreError::policy(
            "SECRET_NOT_FOUND",
            format!("Secret alias '{clean}' was not found in any configured provider."),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;
    use crate::policy::DEFAULT_BLOCKED_PACKAGE_PREFIXES;

    #[test]
    fn zeroizing_secret_redacts_debug_and_eq_works() {
        let sec = ZeroizingSecret::new("super-secret-value-123");
        let dbg = format!("{sec:?}");
        assert_eq!(dbg, "ZeroizingSecret([REDACTED])");
        assert!(!dbg.contains("super-secret"));
        assert_eq!(sec.expose(), "super-secret-value-123");
        assert_eq!(sec.len(), "super-secret-value-123".len());
        assert_eq!(sec, ZeroizingSecret::new("super-secret-value-123"));
        assert_ne!(sec, ZeroizingSecret::new("other"));
    }

    #[test]
    fn secret_access_scope_always_refuses_financial_and_auth_packages() {
        let opt_in_blocked = vec![
            "viva.republica.toss".to_string(),
            "com.kakaobank.".to_string(),
            "com.samsung.android.samsungpass".to_string(),
        ];

        // Default policy has no hardcoded third-party/financial app blocklist.
        assert!(DEFAULT_BLOCKED_PACKAGE_PREFIXES.is_empty());

        // Even with allow_any_non_sensitive = true and even if explicitly listed in allowed_packages,
        // OS lockscreen/keyguard/biometrics AND explicitly user-blocked packages MUST fail closed
        // with BLOCKED_SENSITIVE_APP!
        let permissive_scope = SecretAccessScope {
            allowed_packages: vec![
                "viva.republica.toss".into(),
                "com.android.systemui".into(),
                "com.example.shop".into(),
            ],
            allow_any_non_sensitive: true,
        };

        // Default (empty) blocked list allows user-allowlisted apps, while OS lockscreen stays blocked.
        permissive_scope
            .validate_package("viva.republica.toss", &[])
            .unwrap();
        for os_auth in [
            "com.android.systemui",
            "com.android.keyguard",
            "com.samsung.android.biometrics.app.setting",
        ] {
            let err = permissive_scope.validate_package(os_auth, &[]).unwrap_err();
            assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "package={os_auth}");
            assert_eq!(err.exit_code(), EXIT_POLICY);
        }

        // User opt-in blocked prefixes refuse even when listed in allowed_packages.
        for sensitive in [
            "viva.republica.toss",
            "com.kakaobank.channel",
            "com.samsung.android.samsungpass",
            "com.android.systemui",
            "com.android.keyguard",
            "com.samsung.android.biometrics.app.setting",
        ] {
            let err = permissive_scope
                .validate_package(sensitive, &opt_in_blocked)
                .unwrap_err();
            assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "package={sensitive}");
            assert_eq!(err.exit_code(), EXIT_POLICY);
        }

        // Non-sensitive allowed package succeeds
        permissive_scope
            .validate_package("com.example.shop", &opt_in_blocked)
            .unwrap();

        // Out-of-scope non-sensitive package fails with SECRET_SCOPE_DENIED
        let strict_scope = SecretAccessScope {
            allowed_packages: vec!["com.example.shop".into()],
            allow_any_non_sensitive: false,
        };
        let denied = strict_scope
            .validate_package("com.other.notes", &opt_in_blocked)
            .unwrap_err();
        assert_eq!(denied.code(), "SECRET_SCOPE_DENIED");
        assert_eq!(denied.exit_code(), EXIT_POLICY);
    }

    #[test]
    fn composite_provider_and_alias_validation_block_injection() {
        let mem = InMemorySecretProvider::new();
        mem.insert("demo.api_key", "tok_test_value").unwrap();

        // Reject flag / path / whitespace injection in aliases
        for bad in ["", "-rf", "--help", "../etc", "a b", "foo;id"] {
            assert_eq!(
                validate_secret_alias(bad).unwrap_err().code(),
                "SECRET_DENIED"
            );
            assert_eq!(mem.resolve(bad).unwrap_err().code(), "SECRET_DENIED");
        }

        // Reject non-allowlisted vault CLI
        let bad_cli = CliVaultSecretProvider::new("sh", "op://v/");
        assert_eq!(
            bad_cli.resolve("demo.api_key").unwrap_err().code(),
            "SECRET_DENIED"
        );

        let composite = CompositeSecretProvider::new(vec![
            Box::new(mem),
            Box::new(EnvSecretProvider::default()),
        ]);
        let resolved = composite
            .resolve_handle(&SecretHandle {
                alias: "demo.api_key".into(),
                provider: Some("in_memory".into()),
            })
            .unwrap();
        assert_eq!(resolved.expose(), "tok_test_value");

        let missing = composite
            .resolve_handle(&SecretHandle {
                alias: "missing.key".into(),
                provider: None,
            })
            .unwrap_err();
        assert_eq!(missing.code(), "SECRET_NOT_FOUND");
        assert_eq!(missing.exit_code(), EXIT_POLICY);
    }

    #[test]
    fn zeroizing_secret_redacts_display_wipes_buffer_and_handles_drop() {
        let mut buf = b"top-secret-buffer-42".to_vec();
        buf.reserve(32);
        scrub_byte_buffer(&mut buf);
        assert!(buf.iter().all(|&b| b == 0), "every byte must be zeroized");
        assert!(!buf.is_empty());

        let mut sec = ZeroizingSecret::new("hunter2-한국어-secret");
        assert_eq!(format!("{sec:?}"), "ZeroizingSecret([REDACTED])");
        assert_eq!(format!("{sec}"), "[REDACTED]");
        assert!(!format!("{sec}").contains("hunter2"));
        assert_eq!(sec.char_len(), "hunter2-한국어-secret".chars().count());
        assert_eq!(sec.len(), "hunter2-한국어-secret".len());

        sec.zeroize_now();
        assert!(sec.is_empty());
        assert_eq!(sec.expose(), "");
        assert!(sec.expose_bytes().is_empty());

        // Invalid UTF-8 bytes are refused cleanly
        let err = ZeroizingSecret::from_utf8_bytes(vec![0xff, 0xfe, 0x01]).unwrap_err();
        assert_eq!(err.code(), "SECRET_DENIED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    #[test]
    fn secret_audit_metadata_never_contains_raw_secret_value() {
        let raw = "sk-live-super-sensitive-99887766";
        let sec = ZeroizingSecret::new(raw);
        let meta = SecretAuditMetadata::from_secret(
            "demo.api_key",
            "in_memory",
            &sec,
            Some("com.example.shop".into()),
        );
        assert_eq!(meta.alias, "demo.api_key");
        assert_eq!(meta.provider, "in_memory");
        assert_eq!(meta.char_len, raw.chars().count());
        assert_eq!(meta.byte_len, raw.len());
        assert_eq!(meta.package.as_deref(), Some("com.example.shop"));
        assert!(meta.redacted);

        let serialized = serde_json::to_string(&meta).unwrap();
        let audit_json = meta.to_audit_json().to_string();
        let dbg = format!("{meta:?}");
        for repr in [&serialized, &audit_json, &dbg] {
            assert!(!repr.contains(raw), "secret leaked into metadata: {repr}");
            assert!(
                !repr.contains("99887766"),
                "secret substring leaked into metadata: {repr}"
            );
        }
    }

    #[test]
    fn secret_scope_blocks_default_sensitive_packages_and_flag_secure_screens() {
        // Default empty blocked_prefixes allows user apps when scope allows them;
        // explicit opt-in blocked_prefixes still refuses them fail-closed!
        let open_scope = SecretAccessScope {
            allowed_packages: vec![],
            allow_any_non_sensitive: true,
        };
        let opt_in_blocked: Vec<String> = vec![
            "viva.republica.toss".into(),
            "com.kakaobank.".into(),
            "com.kakaopay.".into(),
            "com.paypal.".into(),
            "com.coinbase.".into(),
            "com.1password.".into(),
        ];
        for pkg in [
            "viva.republica.toss",
            "com.kakaobank.channel",
            "com.paypal.android.p2pmobile",
            "com.coinbase.android",
            "com.1password.android",
        ] {
            open_scope.validate_package(pkg, &[]).unwrap();
            let err = open_scope
                .validate_package(pkg, &opt_in_blocked)
                .unwrap_err();
            assert_eq!(err.code(), "BLOCKED_SENSITIVE_APP", "package={pkg}");
            assert_eq!(err.exit_code(), EXIT_POLICY);
        }

        // Split-screen visible user-blocked app refuses injection into safe foreground app
        let allowlisted = SecretAccessScope {
            allowed_packages: vec!["com.example.notes".into()],
            allow_any_non_sensitive: false,
        };
        let split_err = allowlisted
            .validate_screen(
                "com.example.notes",
                &["com.kakaopay.app".into()],
                false,
                &opt_in_blocked,
                false,
            )
            .unwrap_err();
        assert_eq!(split_err.code(), "BLOCKED_SENSITIVE_APP");

        // FLAG_SECURE refuses fail-closed by default even on allowlisted non-sensitive app
        let secure_err = allowlisted
            .validate_injection_screen("com.example.notes", true, &[])
            .unwrap_err();
        assert_eq!(secure_err.code(), "SECURE_WINDOW_ACTIVE");
        assert_eq!(secure_err.exit_code(), EXIT_POLICY);

        // FLAG_SECURE with allow_any_non_sensitive alone still refuses even if opt-in flag is true
        let wildcard_secure_err = open_scope
            .validate_screen("com.example.notes", &[], true, &[], true)
            .unwrap_err();
        assert_eq!(wildcard_secure_err.code(), "SECURE_WINDOW_ACTIVE");

        // Explicit allowlist + explicit opt-in allows non-sensitive package on FLAG_SECURE
        allowlisted
            .validate_screen("com.example.notes", &[], true, &[], true)
            .unwrap();

        // User-blocked package STILL refused even if both allowlisted AND allow_flag_secure=true!
        let bank_allowlisted = SecretAccessScope {
            allowed_packages: vec!["viva.republica.toss".into()],
            allow_any_non_sensitive: false,
        };
        let bank_err = bank_allowlisted
            .validate_screen("viva.republica.toss", &[], true, &opt_in_blocked, true)
            .unwrap_err();
        assert_eq!(bank_err.code(), "BLOCKED_SENSITIVE_APP");
    }

    #[test]
    fn consume_secret_stdout_trims_newlines_in_place_and_rejects_invalid_or_empty() {
        let sec = consume_secret_stdout(
            b"vault-secret-value\r\n".to_vec(),
            "non-utf8",
            "empty".into(),
        )
        .unwrap();
        assert_eq!(sec.expose(), "vault-secret-value");

        let empty_err =
            consume_secret_stdout(b"\r\n\n".to_vec(), "non-utf8", "empty".into()).unwrap_err();
        assert_eq!(empty_err.code(), "SECRET_NOT_FOUND");
        assert_eq!(empty_err.exit_code(), EXIT_POLICY);

        let utf8_err =
            consume_secret_stdout(vec![0xff, 0xfe, b'\n'], "non-utf8", "empty".into()).unwrap_err();
        assert_eq!(utf8_err.code(), "SECRET_DENIED");
        assert_eq!(utf8_err.exit_code(), EXIT_POLICY);
    }

    #[cfg(unix)]
    #[test]
    fn w5_p2_7_secret_subprocess_timeout_terminates_hung_command() {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("5");
        let start = Instant::now();
        let err = run_secret_command_with_timeout(
            cmd,
            Duration::from_millis(150),
            "test-sleep",
        )
        .unwrap_err();
        assert_eq!(err.code(), "SECRET_TIMEOUT", "got: {err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "hung secret command did not terminate promptly: {:?}",
            start.elapsed()
        );
    }
}
