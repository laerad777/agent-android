//! `add-mcp`: safe, idempotent multi-client MCP installer.
//!
//! Registers (or removes) the `agent-android` MCP server in the configuration files of popular
//! MCP clients (Claude Code, Claude Desktop, Cursor, Codex, Antigravity) without disturbing any
//! other setting:
//!
//! * JSON clients: the existing document is parsed (never blindly overwritten), only
//!   `mcpServers["agent-android"]` is upserted/removed, every other key and sibling server is
//!   preserved, and the file is replaced atomically (temp file + rename, `0600` on Unix).
//! * Codex (`config.toml`): a pure-Rust, comment-preserving line-level upsert of the
//!   `[mcp_servers.agent-android]` table; every other line (comments, other tables, user-added keys
//!   such as `startup_timeout_sec`) is left byte-for-byte untouched.
//!
//! The generated server entry is **read-only by default**: `--allow-control` is only emitted when
//! explicitly requested (`AGENTS.md` §2.1).

// Wired into the CLI by Wave B; until then only unit tests exercise this module.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};

/// Name under which the server is registered in every client configuration.
pub const SERVER_NAME: &str = "agent-android";
/// Default MCP server binary name (resolved through `PATH` when no sibling executable exists).
pub const DEFAULT_MCP_BINARY: &str = "agent-android-mcp";

/// Supported MCP client targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpClient {
    /// Claude Code (`~/.claude.json`, or `<project>/.mcp.json` with a project dir).
    Claude,
    /// Claude Desktop (`claude_desktop_config.json`).
    ClaudeDesktop,
    /// Cursor (`~/.cursor/mcp.json`).
    Cursor,
    /// OpenAI Codex CLI (`~/.codex/config.toml`).
    Codex,
    /// Antigravity (`~/.gemini/antigravity/mcp_config.json`).
    Antigravity,
}

/// Serialization format of a client's configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

impl McpClient {
    pub const ALL: [McpClient; 5] = [
        McpClient::Claude,
        McpClient::ClaudeDesktop,
        McpClient::Cursor,
        McpClient::Codex,
        McpClient::Antigravity,
    ];

    /// Parse a user-supplied client name (case-insensitive, `_`/`-` agnostic).
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "claude-desktop" => Ok(Self::ClaudeDesktop),
            "cursor" => Ok(Self::Cursor),
            "codex" => Ok(Self::Codex),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            other => bail!(
                "unknown MCP client '{other}' (expected one of: {})",
                Self::ALL.map(Self::as_str).join(", ")
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn format(self) -> ConfigFormat {
        match self {
            Self::Codex => ConfigFormat::Toml,
            _ => ConfigFormat::Json,
        }
    }

    /// Default configuration file location for this client.
    ///
    /// `project_dir` only affects [`McpClient::Claude`] (project-scoped `.mcp.json`).
    pub fn default_config_path(self, home: &Path, project_dir: Option<&Path>) -> PathBuf {
        match self {
            Self::Claude => match project_dir {
                Some(dir) => dir.join(".mcp.json"),
                None => home.join(".claude.json"),
            },
            Self::ClaudeDesktop => claude_desktop_config_path(home),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
            Self::Codex => home.join(".codex").join("config.toml"),
            Self::Antigravity => home
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        }
    }
}

fn claude_desktop_config_path(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json")
    } else if cfg!(target_os = "windows") {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming"));
        base.join("Claude").join("claude_desktop_config.json")
    } else {
        home.join(".config")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
}

/// Request for [`add_mcp`].
#[derive(Debug, Clone)]
pub struct AddMcpOptions {
    pub client: McpClient,
    /// Explicit configuration file (overrides the client's default location).
    pub config_path: Option<PathBuf>,
    /// Home directory used to resolve default paths (defaults to the user's home directory).
    pub home_dir: Option<PathBuf>,
    /// Project directory for Claude Code project-scoped `.mcp.json`.
    pub project_dir: Option<PathBuf>,
    /// MCP server executable (defaults to a sibling `agent-android-mcp` or the bare name on `PATH`).
    pub binary_path: Option<String>,
    /// Emit `--allow-control` (mutating device control). Default: read-only.
    pub allow_control: bool,
    /// `compact` or `full` (default `full`).
    pub profile: Option<String>,
    /// Compute and preview the change without touching the filesystem.
    pub dry_run: bool,
    /// Remove only the `agent-android` entry.
    pub remove: bool,
}

impl AddMcpOptions {
    pub fn new(client: McpClient) -> Self {
        Self {
            client,
            config_path: None,
            home_dir: None,
            project_dir: None,
            binary_path: None,
            allow_control: false,
            profile: None,
            dry_run: false,
            remove: false,
        }
    }
}

/// Outcome of [`add_mcp`] (serialized as the command's JSON output).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AddMcpResult {
    pub ok: bool,
    pub client: String,
    pub config_path: String,
    /// `"added" | "updated" | "removed" | "dry_run"`, or `"noop"` when `--remove` found nothing.
    pub action: String,
    pub allow_control: bool,
    pub profile: String,
    /// Rendered server entry (JSON object, or the TOML table for Codex).
    pub preview: Value,
    /// For `dry_run`: the action that would be performed (`added|updated|removed|noop`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_action: Option<String>,
}

/// Normalize and validate `--profile`.
pub fn normalize_profile(profile: Option<&str>) -> Result<&'static str> {
    match profile.map(|p| p.trim().to_ascii_lowercase()) {
        None => Ok("full"),
        Some(p) if p == "full" || p.is_empty() => Ok("full"),
        Some(p) if p == "compact" => Ok("compact"),
        Some(p) => bail!("invalid profile '{p}' (expected compact|full)"),
    }
}

/// Resolve the MCP binary: sibling of the running executable if present, else the bare name.
pub fn resolve_mcp_binary() -> String {
    let name = if cfg!(windows) {
        format!("{DEFAULT_MCP_BINARY}.exe")
    } else {
        DEFAULT_MCP_BINARY.to_string()
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(&name);
            if sibling.is_file() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    DEFAULT_MCP_BINARY.to_string()
}

/// Build the command arguments for the MCP server entry (read-only unless `allow_control`).
pub fn build_server_args(allow_control: bool, profile: &str) -> Vec<String> {
    let mut args = Vec::new();
    if profile == "compact" {
        args.push("--profile".to_string());
        args.push("compact".to_string());
    }
    if allow_control {
        args.push("--allow-control".to_string());
    }
    args
}

/// JSON server entry (`{"command": ..., "args": [...]}`).
pub fn build_server_entry(binary: &str, allow_control: bool, profile: &str) -> Value {
    json!({
        "command": binary,
        "args": build_server_args(allow_control, profile),
    })
}

/// Install or remove the `agent-android` MCP server for one client.
pub fn add_mcp(opts: &AddMcpOptions) -> Result<AddMcpResult> {
    let profile = normalize_profile(opts.profile.as_deref())?;
    let binary = opts.binary_path.clone().unwrap_or_else(resolve_mcp_binary);
    if binary.trim().is_empty() {
        bail!("MCP binary path must not be empty");
    }
    let path = match &opts.config_path {
        Some(p) => p.clone(),
        None => {
            let home = match &opts.home_dir {
                Some(h) => h.clone(),
                None => dirs::home_dir().ok_or_else(|| {
                    anyhow!("cannot determine home directory; pass --config-path")
                })?,
            };
            opts.client
                .default_config_path(&home, opts.project_dir.as_deref())
        }
    };
    let format = if opts.config_path.is_some() && is_toml_path(&path) {
        ConfigFormat::Toml
    } else {
        opts.client.format()
    };

    let entry = build_server_entry(&binary, opts.allow_control, profile);
    let existing = read_existing(&path)?;

    let (new_text, existed, preview) = match (format, opts.remove) {
        (ConfigFormat::Json, false) => {
            let (text, existed) = upsert_json_config(existing.as_deref(), &entry)?;
            (Some(text), existed, entry.clone())
        }
        (ConfigFormat::Json, true) => {
            let (text, existed) = remove_json_config(existing.as_deref())?;
            (text, existed, entry.clone())
        }
        (ConfigFormat::Toml, false) => {
            let (text, existed) = upsert_codex_toml(
                existing.as_deref().unwrap_or(""),
                &binary,
                &build_server_args(opts.allow_control, profile),
            )?;
            (
                Some(text),
                existed,
                Value::String(render_codex_table(
                    &binary,
                    &build_server_args(opts.allow_control, profile),
                    "\n",
                )),
            )
        }
        (ConfigFormat::Toml, true) => {
            let (text, existed) = remove_codex_toml(existing.as_deref().unwrap_or(""))?;
            (
                text,
                existed,
                Value::String(render_codex_table(
                    &binary,
                    &build_server_args(opts.allow_control, profile),
                    "\n",
                )),
            )
        }
    };

    let real_action = match (opts.remove, existed) {
        (false, false) => "added",
        (false, true) => "updated",
        (true, true) => "removed",
        (true, false) => "noop",
    };

    let action = if opts.dry_run {
        "dry_run"
    } else {
        if let Some(text) = &new_text {
            atomic_write_config(&path, text)?;
        }
        real_action
    };

    Ok(AddMcpResult {
        ok: true,
        client: opts.client.as_str().to_string(),
        config_path: path.to_string_lossy().into_owned(),
        action: action.to_string(),
        allow_control: opts.allow_control,
        profile: profile.to_string(),
        preview,
        would_action: opts.dry_run.then(|| real_action.to_string()),
    })
}

fn is_toml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
}

fn read_existing(path: &Path) -> Result<Option<String>> {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| anyhow!("{} is not valid UTF-8; refusing to modify", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("cannot read {}: {e}", path.display())),
    }
}

// ---------------------------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------------------------

fn parse_json_root(existing: Option<&str>) -> Result<Map<String, Value>> {
    let Some(text) = existing else {
        return Ok(Map::new());
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => bail!("existing config root is not a JSON object; refusing to modify"),
        Err(e) => bail!("existing config is not valid JSON ({e}); refusing to modify"),
    }
}

fn render_json(root: Map<String, Value>) -> Result<String> {
    let mut text = serde_json::to_string_pretty(&Value::Object(root))?;
    text.push('\n');
    Ok(text)
}

/// Upsert `mcpServers["agent-android"]`. Returns `(new_text, existed)`.
pub fn upsert_json_config(existing: Option<&str>, entry: &Value) -> Result<(String, bool)> {
    let mut root = parse_json_root(existing)?;
    let servers = root
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(servers) = servers else {
        bail!("existing `mcpServers` is not a JSON object; refusing to modify");
    };
    let existed = match servers.get_mut(SERVER_NAME) {
        Some(Value::Object(old)) => {
            // Keep user-added sibling keys (e.g. `env`, `type`); overwrite what we own.
            if let Value::Object(new) = entry {
                for (k, v) in new {
                    old.insert(k.clone(), v.clone());
                }
            }
            true
        }
        Some(other) => {
            *other = entry.clone();
            true
        }
        None => {
            servers.insert(SERVER_NAME.to_string(), entry.clone());
            false
        }
    };
    Ok((render_json(root)?, existed))
}

/// Remove `mcpServers["agent-android"]`. Returns `(Some(new_text) if changed, existed)`.
pub fn remove_json_config(existing: Option<&str>) -> Result<(Option<String>, bool)> {
    if existing.is_none() {
        return Ok((None, false));
    }
    let mut root = parse_json_root(existing)?;
    let removed = match root.get_mut("mcpServers") {
        Some(Value::Object(servers)) => servers.remove(SERVER_NAME).is_some(),
        Some(_) => bail!("existing `mcpServers` is not a JSON object; refusing to modify"),
        None => false,
    };
    if !removed {
        return Ok((None, false));
    }
    Ok((Some(render_json(root)?), true))
}

// ---------------------------------------------------------------------------------------------
// Codex TOML (line-level, comment-preserving)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum StmtKind {
    Blank,
    Header { path: Vec<String>, array: bool },
    KeyValue { key: Vec<String> },
}

#[derive(Debug, Clone)]
struct Stmt {
    start: usize,
    end: usize, // exclusive
    kind: StmtKind,
}

/// Parse a dotted key (`a."b.c".d`) from the start of `s`; returns the key path and the rest.
fn parse_dotted_key(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s.trim_start();
    loop {
        rest = rest.trim_start();
        let (part, after) = if let Some(r) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = r.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    c => out.push(c),
                }
            }
            (out, &r[end?..])
        } else if let Some(r) = rest.strip_prefix('\'') {
            let end = r.find('\'')?;
            (r[..end].to_string(), &r[end + 1..])
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            (rest[..end].to_string(), &rest[end..])
        };
        parts.push(part);
        let after_trim = after.trim_start();
        if let Some(next) = after_trim.strip_prefix('.') {
            rest = next;
        } else {
            return Some((parts, after_trim));
        }
    }
}

fn classify_line(line: &str) -> StmtKind {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return StmtKind::Blank;
    }
    if let Some(inner) = t.strip_prefix("[[") {
        if let Some((path, _)) = parse_dotted_key(inner) {
            return StmtKind::Header { path, array: true };
        }
        return StmtKind::Header {
            path: Vec::new(),
            array: true,
        };
    }
    if let Some(inner) = t.strip_prefix('[') {
        if let Some((path, _)) = parse_dotted_key(inner) {
            return StmtKind::Header { path, array: false };
        }
        return StmtKind::Header {
            path: Vec::new(),
            array: false,
        };
    }
    match parse_dotted_key(t) {
        Some((key, rest)) if rest.starts_with('=') => StmtKind::KeyValue { key },
        _ => StmtKind::KeyValue { key: Vec::new() },
    }
}

/// Scan one line, updating multi-line string / bracket state. `value_mode` is true once an `=`
/// has been seen in the current statement (only then do brackets count).
fn scan_line(line: &str, ml: &mut Option<char>, depth: &mut i32, value_mode: &mut bool) {
    // Byte-wise scan without allocating a `Vec<char>` per line: every character the
    // scanner treats specially (`#`, `=`, quotes, brackets, backslash) is ASCII, and
    // ASCII bytes never occur inside a multi-byte UTF-8 sequence, so byte indexing is
    // equivalent to char indexing here.
    let b = line.as_bytes();
    let triple = |i: usize, q: u8| b.get(i + 1) == Some(&q) && b.get(i + 2) == Some(&q);
    let mut i = 0;
    while i < b.len() {
        if let Some(q) = *ml {
            let qb = q as u8;
            if qb == b'"' && b[i] == b'\\' {
                i += 2;
            } else if b[i] == qb && triple(i, qb) {
                *ml = None;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'#' => break,
            b'=' => {
                *value_mode = true;
                i += 1;
            }
            q @ (b'"' | b'\'') => {
                if triple(i, q) {
                    *ml = Some(q as char);
                    i += 3;
                } else {
                    i += 1;
                    while i < b.len() {
                        if q == b'"' && b[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if b[i] == q {
                            break;
                        }
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'[' | b'{' if *value_mode => {
                *depth += 1;
                i += 1;
            }
            b']' | b'}' if *value_mode => {
                *depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// Split a TOML document into statements (headers, key/values incl. multi-line values, blanks).
fn split_statements(lines: &[&str]) -> Vec<Stmt> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < lines.len() {
        let kind = classify_line(lines[idx]);
        let start = idx;
        match kind {
            StmtKind::KeyValue { .. } => {
                let mut ml: Option<char> = None;
                let mut depth = 0i32;
                let mut value_mode = false;
                scan_line(lines[idx], &mut ml, &mut depth, &mut value_mode);
                idx += 1;
                while (ml.is_some() || depth > 0) && idx < lines.len() {
                    scan_line(lines[idx], &mut ml, &mut depth, &mut value_mode);
                    idx += 1;
                }
            }
            _ => idx += 1,
        }
        out.push(Stmt {
            start,
            end: idx,
            kind,
        });
    }
    out
}

fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn command_line(binary: &str) -> String {
    format!("command = {}", toml_escape(binary))
}

fn args_line(args: &[String]) -> String {
    let items: Vec<String> = args.iter().map(|a| toml_escape(a)).collect();
    format!("args = [{}]", items.join(", "))
}

/// Render a full `[mcp_servers.agent-android]` table (used for previews and fresh appends).
pub fn render_codex_table(binary: &str, args: &[String], eol: &str) -> String {
    format!(
        "[mcp_servers.{SERVER_NAME}]{eol}{}{eol}{}{eol}",
        command_line(binary),
        args_line(args)
    )
}

fn is_server_path(path: &[String]) -> bool {
    path.len() >= 2 && path[0] == "mcp_servers" && path[1] == SERVER_NAME
}

/// Fail closed when `agent-android` is declared in a layout we cannot edit line-wise
/// (inline table / dotted keys under `[mcp_servers]`, or a duplicated main table).
fn check_codex_layout(stmts: &[Stmt]) -> Result<()> {
    let mut current: Vec<String> = Vec::new();
    let mut main_tables = 0;
    for s in stmts {
        match &s.kind {
            StmtKind::Header { path, array } => {
                current = path.clone();
                if !*array && path.len() == 2 && is_server_path(path) {
                    main_tables += 1;
                }
            }
            StmtKind::KeyValue { key } => {
                let mut full = current.clone();
                full.extend(key.iter().cloned());
                if (full.len() == 2 && full[0] == "mcp_servers" && full[1] == SERVER_NAME)
                    || (full.len() > 2 && is_server_path(&full) && current.len() < 2)
                {
                    bail!(
                        "`mcp_servers.{SERVER_NAME}` is defined via an inline table or dotted keys in config.toml; \
                         edit it manually or use --dry-run"
                    );
                }
            }
            StmtKind::Blank => {}
        }
    }
    if main_tables > 1 {
        bail!("config.toml defines [mcp_servers.{SERVER_NAME}] more than once; refusing to modify");
    }
    Ok(())
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") { "\r\n" } else { "\n" }
}

fn join_lines(lines: &[String], eol: &str, trailing_newline: bool) -> String {
    let mut out = lines.join(eol);
    if trailing_newline && !lines.is_empty() {
        out.push_str(eol);
    }
    out
}

/// Upsert `[mcp_servers.agent-android]` in a Codex `config.toml`. Returns `(new_text, existed)`.
pub fn upsert_codex_toml(existing: &str, binary: &str, args: &[String]) -> Result<(String, bool)> {
    let eol = detect_eol(existing);
    let lines: Vec<&str> = existing.lines().collect();
    let stmts = split_statements(&lines);
    check_codex_layout(&stmts)?;

    let new_cmd = command_line(binary);
    let new_args = args_line(args);

    // Locate the main table header.
    let header_pos = stmts.iter().position(|s| {
        matches!(&s.kind, StmtKind::Header { path, array: false } if path.len() == 2 && is_server_path(path))
    });

    let mut out: Vec<String> = Vec::new();
    let existed = header_pos.is_some();
    match header_pos {
        Some(pos) => {
            // Everything up to and including the header.
            for l in &lines[..stmts[pos].end] {
                out.push((*l).to_string());
            }
            out.push(new_cmd);
            out.push(new_args);
            // Table body: keep everything except our owned keys.
            let mut i = pos + 1;
            while i < stmts.len() {
                let s = &stmts[i];
                if matches!(s.kind, StmtKind::Header { .. }) {
                    break;
                }
                let owned = matches!(&s.kind, StmtKind::KeyValue { key } if key.len() == 1 && (key[0] == "command" || key[0] == "args"));
                if !owned {
                    for l in &lines[s.start..s.end] {
                        out.push((*l).to_string());
                    }
                }
                i += 1;
            }
            // Rest of the document.
            if i < stmts.len() {
                for l in &lines[stmts[i].start..] {
                    out.push((*l).to_string());
                }
            }
        }
        None => {
            for l in &lines {
                out.push((*l).to_string());
            }
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push(format!("[mcp_servers.{SERVER_NAME}]"));
            out.push(new_cmd);
            out.push(new_args);
        }
    }
    Ok((join_lines(&out, eol, true), existed))
}

/// Remove `[mcp_servers.agent-android]` (and its sub-tables) from a Codex `config.toml`.
/// Returns `(Some(new_text) if changed, existed)`.
pub fn remove_codex_toml(existing: &str) -> Result<(Option<String>, bool)> {
    let eol = detect_eol(existing);
    let lines: Vec<&str> = existing.lines().collect();
    let stmts = split_statements(&lines);
    check_codex_layout(&stmts)?;

    let mut out: Vec<String> = Vec::new();
    let mut removed = false;
    let mut skipping = false;
    for s in &stmts {
        if let StmtKind::Header { path, array } = &s.kind {
            skipping = !*array && is_server_path(path);
            if skipping {
                removed = true;
                // Drop adjacent comment lines that name this server (they describe it); never
                // touch blank lines or unrelated comments.
                while out.last().is_some_and(|l| {
                    let t = l.trim_start();
                    t.starts_with('#') && t.to_ascii_lowercase().contains(SERVER_NAME)
                }) {
                    out.pop();
                }
            }
        }
        if skipping {
            continue;
        }
        for l in &lines[s.start..s.end] {
            out.push((*l).to_string());
        }
    }
    if !removed {
        return Ok((None, false));
    }
    // Collapse a blank-line pile-up left at the seam to a single separator.
    while out.len() >= 2
        && out[out.len() - 1].trim().is_empty()
        && out[out.len() - 2].trim().is_empty()
    {
        out.pop();
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    Ok((Some(join_lines(&out, eol, true)), true))
}

// ---------------------------------------------------------------------------------------------
// Atomic write
// ---------------------------------------------------------------------------------------------

/// Write `contents` to `path` atomically (temp file in the same directory + rename).
///
/// Creates missing parent directories, follows a symlinked target, preserves the permissions of an
/// existing file and uses `0600` for newly created files on Unix.
pub fn atomic_write_config(path: &Path, contents: &str) -> Result<()> {
    let target = match fs::canonicalize(path) {
        Ok(real) => real,
        Err(_) => path.to_path_buf(),
    };
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&parent)
        .with_context(|| format!("cannot create directory {}", parent.display()))?;

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{file_name}.tmp-{}-{nanos}", std::process::id()));

    let existing_perms = fs::metadata(&target).ok().map(|m| m.permissions());
    let result = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("cannot create temp file {}", tmp.display()))?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp, perms)?;
        }
        fs::rename(&tmp, &target)
            .with_context(|| format!("cannot replace {}", target.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(client: McpClient, dir: &Path) -> AddMcpOptions {
        let mut o = AddMcpOptions::new(client);
        o.home_dir = Some(dir.to_path_buf());
        o.binary_path = Some("/opt/agent-android-mcp".to_string());
        o
    }

    fn read_json(path: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn parses_clients_and_default_paths() {
        for c in McpClient::ALL {
            assert_eq!(McpClient::parse(c.as_str()).unwrap(), c);
        }
        assert_eq!(
            McpClient::parse("Claude_Desktop").unwrap(),
            McpClient::ClaudeDesktop
        );
        assert!(McpClient::parse("vscode").is_err());
        let home = Path::new("/h");
        assert_eq!(
            McpClient::Cursor.default_config_path(home, None),
            Path::new("/h/.cursor/mcp.json")
        );
        assert_eq!(
            McpClient::Codex.default_config_path(home, None),
            Path::new("/h/.codex/config.toml")
        );
        assert_eq!(
            McpClient::Antigravity.default_config_path(home, None),
            Path::new("/h/.gemini/antigravity/mcp_config.json")
        );
        assert_eq!(
            McpClient::Claude.default_config_path(home, None),
            Path::new("/h/.claude.json")
        );
        assert_eq!(
            McpClient::Claude.default_config_path(home, Some(Path::new("/proj"))),
            Path::new("/proj/.mcp.json")
        );
    }

    #[test]
    fn fresh_create_is_read_only_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let res = add_mcp(&opts(McpClient::Cursor, dir.path())).unwrap();
        assert!(res.ok);
        assert_eq!(res.action, "added");
        assert!(!res.allow_control);
        assert_eq!(res.profile, "full");
        assert!(res.config_path.ends_with(".cursor/mcp.json"));
        let doc = read_json(&res.config_path);
        let entry = &doc["mcpServers"]["agent-android"];
        assert_eq!(entry["command"], "/opt/agent-android-mcp");
        assert_eq!(entry["args"], json!([]));
        assert!(
            !fs::read_to_string(&res.config_path)
                .unwrap()
                .contains("--allow-control")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&res.config_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn allow_control_and_compact_profile_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(McpClient::Antigravity, dir.path());
        o.allow_control = true;
        o.profile = Some("compact".into());
        let res = add_mcp(&o).unwrap();
        assert!(res.allow_control);
        assert_eq!(res.profile, "compact");
        let doc = read_json(&res.config_path);
        assert_eq!(
            doc["mcpServers"]["agent-android"]["args"],
            json!(["--profile", "compact", "--allow-control"])
        );
        assert!(
            res.config_path
                .ends_with(".gemini/antigravity/mcp_config.json")
        );

        let mut bad = opts(McpClient::Cursor, dir.path());
        bad.profile = Some("huge".into());
        assert!(add_mcp(&bad).is_err());
    }

    #[test]
    fn merge_preserves_siblings_and_other_keys_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude_desktop_config.json");
        fs::write(
            &path,
            r#"{"theme":"dark","numbers":[1,2,3],"mcpServers":{"other":{"command":"x","args":["a"]}}}"#,
        )
        .unwrap();
        let mut o = opts(McpClient::ClaudeDesktop, dir.path());
        o.config_path = Some(path.clone());
        let first = add_mcp(&o).unwrap();
        assert_eq!(first.action, "added");
        let doc = read_json(&first.config_path);
        assert_eq!(doc["theme"], "dark");
        assert_eq!(doc["numbers"], json!([1, 2, 3]));
        assert_eq!(doc["mcpServers"]["other"]["command"], "x");
        assert_eq!(
            doc["mcpServers"]["agent-android"]["command"],
            "/opt/agent-android-mcp"
        );
        let text_after_first = fs::read_to_string(&path).unwrap();

        let second = add_mcp(&o).unwrap();
        assert_eq!(second.action, "updated");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            text_after_first,
            "idempotent"
        );

        // Update flips flags but keeps user-added keys on our entry.
        let mut doc = read_json(&first.config_path);
        doc["mcpServers"]["agent-android"]["env"] = json!({"FOO": "1"});
        fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
        o.allow_control = true;
        let third = add_mcp(&o).unwrap();
        assert_eq!(third.action, "updated");
        let doc = read_json(&third.config_path);
        assert_eq!(doc["mcpServers"]["agent-android"]["env"]["FOO"], "1");
        assert_eq!(
            doc["mcpServers"]["agent-android"]["args"],
            json!(["--allow-control"])
        );
        // No stray temp files.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn invalid_json_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        fs::write(&path, "{ // comment\n \"a\": 1 }").unwrap();
        let mut o = opts(McpClient::Cursor, dir.path());
        o.config_path = Some(path.clone());
        assert!(add_mcp(&o).is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{ // comment\n \"a\": 1 }"
        );

        fs::write(&path, r#"{"mcpServers": []}"#).unwrap();
        assert!(add_mcp(&o).is_err());
        fs::write(&path, "[1,2]").unwrap();
        assert!(add_mcp(&o).is_err());
        // Empty file is treated as an empty object.
        fs::write(&path, "  \n").unwrap();
        assert_eq!(add_mcp(&o).unwrap().action, "added");
    }

    #[test]
    fn remove_only_touches_our_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        fs::write(
            &path,
            r#"{"keep":true,"mcpServers":{"other":{"command":"x"},"agent-android":{"command":"y"}}}"#,
        )
        .unwrap();
        let mut o = opts(McpClient::Cursor, dir.path());
        o.config_path = Some(path.clone());
        o.remove = true;
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.action, "removed");
        let doc = read_json(&res.config_path);
        assert_eq!(doc["keep"], true);
        assert_eq!(doc["mcpServers"]["other"]["command"], "x");
        assert!(doc["mcpServers"].get("agent-android").is_none());

        let again = add_mcp(&o).unwrap();
        assert_eq!(again.action, "noop");

        // Removing from a missing file creates nothing.
        let missing = dir.path().join("nope").join("mcp.json");
        o.config_path = Some(missing.clone());
        assert_eq!(add_mcp(&o).unwrap().action, "noop");
        assert!(!missing.exists());
    }

    #[test]
    fn dry_run_never_touches_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(McpClient::Cursor, dir.path());
        o.dry_run = true;
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.action, "dry_run");
        assert_eq!(res.would_action.as_deref(), Some("added"));
        assert_eq!(res.preview["command"], "/opt/agent-android-mcp");
        assert!(!dir.path().join(".cursor").exists());

        let path = dir.path().join("mcp.json");
        fs::write(
            &path,
            r#"{"mcpServers":{"agent-android":{"command":"old"}}}"#,
        )
        .unwrap();
        o.config_path = Some(path.clone());
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.would_action.as_deref(), Some("updated"));
        assert!(fs::read_to_string(&path).unwrap().contains("\"old\""));

        o.remove = true;
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.action, "dry_run");
        assert_eq!(res.would_action.as_deref(), Some("removed"));
        assert!(fs::read_to_string(&path).unwrap().contains("\"old\""));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_is_written_through_and_perms_preserved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        fs::write(&real, "{}").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut o = opts(McpClient::Cursor, dir.path());
        o.config_path = Some(link.clone());
        add_mcp(&o).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(fs::read_to_string(&real).unwrap().contains("agent-android"));
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    const CODEX_SAMPLE: &str = "\
# Codex config
model = \"gpt-5\"   # keep me

[mcp_servers.other]
command = \"npx\"
args = [\"-y\", \"thing\"]

[profiles.fast]
model = \"mini\"
";

    #[test]
    fn codex_append_preserves_every_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, CODEX_SAMPLE).unwrap();
        let mut o = opts(McpClient::Codex, dir.path());
        o.config_path = Some(path.clone());
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.action, "added");
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with(CODEX_SAMPLE),
            "original text preserved verbatim"
        );
        assert!(text.contains(
            "[mcp_servers.agent-android]\ncommand = \"/opt/agent-android-mcp\"\nargs = []\n"
        ));
        assert!(
            res.preview
                .as_str()
                .unwrap()
                .contains("[mcp_servers.agent-android]")
        );
    }

    #[test]
    fn codex_fresh_file_and_default_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(McpClient::Codex, dir.path());
        o.allow_control = true;
        o.profile = Some("compact".into());
        let res = add_mcp(&o).unwrap();
        assert!(res.config_path.ends_with(".codex/config.toml"));
        let text = fs::read_to_string(&res.config_path).unwrap();
        assert_eq!(
            text,
            "[mcp_servers.agent-android]\ncommand = \"/opt/agent-android-mcp\"\nargs = [\"--profile\", \"compact\", \"--allow-control\"]\n"
        );
    }

    #[test]
    fn codex_update_replaces_only_owned_keys_and_is_idempotent() {
        let existing = "\
a = 1

# my server
[mcp_servers.agent-android]
command = \"old\"
startup_timeout_sec = 30
args = [
  \"--allow-control\",
  [\"nested\"],
]

[mcp_servers.agent-android.env]
FOO = \"bar\"

[other]
x = 1
";
        let args = vec!["--profile".to_string(), "compact".to_string()];
        let (text, existed) = upsert_codex_toml(existing, "/bin/mcp", &args).unwrap();
        assert!(existed);
        assert_eq!(
            text,
            "\
a = 1

# my server
[mcp_servers.agent-android]
command = \"/bin/mcp\"
args = [\"--profile\", \"compact\"]
startup_timeout_sec = 30

[mcp_servers.agent-android.env]
FOO = \"bar\"

[other]
x = 1
"
        );
        let (again, existed2) = upsert_codex_toml(&text, "/bin/mcp", &args).unwrap();
        assert!(existed2);
        assert_eq!(again, text);
    }

    #[test]
    fn codex_remove_drops_section_and_subtables_only() {
        let existing = "\
# top
[mcp_servers.other]
command = \"x\"

# agent-android server
[mcp_servers.agent-android]
command = \"y\"
args = [\"a\"]

[mcp_servers.agent-android.env]
K = \"v\"

[tail]
t = true
";
        let (text, existed) = remove_codex_toml(existing).unwrap();
        assert!(existed);
        assert_eq!(
            text.unwrap(),
            "\
# top
[mcp_servers.other]
command = \"x\"

[tail]
t = true
"
        );
        assert_eq!(remove_codex_toml("a = 1\n").unwrap(), (None, false));
        assert_eq!(remove_codex_toml("").unwrap(), (None, false));
    }

    #[test]
    fn codex_remove_via_add_mcp_and_crlf_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "a = 1\r\n[mcp_servers.agent-android]\r\ncommand = \"y\"\r\nargs = []\r\n",
        )
        .unwrap();
        let mut o = opts(McpClient::Codex, dir.path());
        o.config_path = Some(path.clone());
        let res = add_mcp(&o).unwrap();
        assert_eq!(res.action, "updated");
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.replace("\r\n", "").contains('\n'),
            "CRLF kept: {text:?}"
        );
        o.remove = true;
        assert_eq!(add_mcp(&o).unwrap().action, "removed");
        assert_eq!(fs::read_to_string(&path).unwrap(), "a = 1\r\n");
    }

    #[test]
    fn codex_ignores_header_lookalikes_inside_strings_and_arrays() {
        let existing = "\
note = \"\"\"
[mcp_servers.agent-android]
command = \"fake\"
\"\"\"
list = [
  [1, 2],
]
";
        let (text, existed) = upsert_codex_toml(existing, "/bin/mcp", &[]).unwrap();
        assert!(!existed, "header inside a multi-line string is not a table");
        assert!(text.starts_with(existing));
        assert!(text.ends_with("[mcp_servers.agent-android]\ncommand = \"/bin/mcp\"\nargs = []\n"));
    }

    #[test]
    fn codex_refuses_unsupported_layouts() {
        let inline = "[mcp_servers]\nagent-android = { command = \"x\" }\n";
        assert!(upsert_codex_toml(inline, "/b", &[]).is_err());
        assert!(remove_codex_toml(inline).is_err());
        let dotted = "mcp_servers.agent-android.command = \"x\"\n";
        assert!(upsert_codex_toml(dotted, "/b", &[]).is_err());
        let dup = "[mcp_servers.agent-android]\na=1\n[mcp_servers.agent-android]\nb=2\n";
        assert!(upsert_codex_toml(dup, "/b", &[]).is_err());
    }

    #[test]
    fn toml_escape_handles_special_characters() {
        assert_eq!(toml_escape(r#"C:\bin\"x""#), r#""C:\\bin\\\"x\"""#);
        assert_eq!(toml_escape("a\tb"), "\"a\\tb\"");
        assert_eq!(toml_escape("\u{1}"), "\"\\u0001\"");
    }

    #[test]
    fn result_serializes_expected_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = opts(McpClient::Cursor, dir.path());
        o.dry_run = true;
        let v = serde_json::to_value(add_mcp(&o).unwrap()).unwrap();
        for k in [
            "ok",
            "client",
            "config_path",
            "action",
            "allow_control",
            "profile",
            "preview",
        ] {
            assert!(v.get(k).is_some(), "missing {k}");
        }
        assert_eq!(v["client"], "cursor");
        assert_eq!(v["action"], "dry_run");
    }

    // ----- hardening: synthetic boundary / fuzz-shaped cases -----

    #[test]
    fn client_parse_and_profile_edges() {
        assert_eq!(McpClient::parse(" CODEX ").unwrap(), McpClient::Codex);
        assert_eq!(McpClient::parse("Claude_Desktop").unwrap(), McpClient::ClaudeDesktop);
        assert_eq!(McpClient::parse("agy").unwrap(), McpClient::Antigravity);
        for bad in ["", " ", "claude2", "vscode", "앱", "claude-code-extra"] {
            assert!(McpClient::parse(bad).is_err(), "client={bad:?}");
        }
        assert_eq!(normalize_profile(None).unwrap(), "full");
        assert_eq!(normalize_profile(Some("")).unwrap(), "full");
        assert_eq!(normalize_profile(Some(" COMPACT ")).unwrap(), "compact");
        assert!(normalize_profile(Some("bogus")).is_err());
        // Every client round-trips through parse(as_str).
        for c in McpClient::ALL {
            assert_eq!(McpClient::parse(c.as_str()).unwrap(), c);
        }
    }

    #[test]
    fn json_config_edges_never_panic() {
        let entry = json!({"command": "agent-android-mcp"});
        // Empty/whitespace documents parse as an empty root (upsert succeeds);
        // non-object roots and invalid JSON are refused.
        for ok in ["", "   "] {
            assert!(upsert_json_config(Some(ok), &entry).is_ok(), "input={ok:?}");
        }
        for bad in ["{", "[1,2]", "\"str\"", "null", "{bad json}", "\u{0}"] {
            assert!(upsert_json_config(Some(bad), &entry).is_err(), "input={bad:?}");
            assert!(remove_json_config(Some(bad)).is_err(), "input={bad:?}");
        }
        assert_eq!(remove_json_config(None).unwrap(), (None, false));
        assert_eq!(remove_json_config(Some("")).unwrap(), (None, false));
        assert_eq!(remove_json_config(Some("{}")).unwrap(), (None, false));
        // Upsert returns `existed`: false on create, true on re-upsert. Round-trip invariant.
        let (text, existed1) = upsert_json_config(None, &entry).unwrap();
        assert!(!existed1, "first upsert into an empty document creates the entry");
        let (text2, existed2) = upsert_json_config(Some(&text), &entry).unwrap();
        assert!(existed2, "second upsert finds the existing entry");
        assert_eq!(text, text2, "idempotent upsert must be a fixed point");
        let (removed, existed) = remove_json_config(Some(&text)).unwrap();
        assert!(existed);
        assert!(removed.is_none() || !removed.unwrap().contains(SERVER_NAME));
        // Sibling servers and unknown keys survive an upsert/remove cycle.
        let doc = r#"{"mcpServers":{"other":{"command":"x"}},"theme":"dark"}"#;
        let (text, _) = upsert_json_config(Some(doc), &entry).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(v["mcpServers"][SERVER_NAME]["command"], "agent-android-mcp");
    }

    #[test]
    fn toml_scanner_unicode_and_unbalanced_edges() {
        // Multi-byte chars inside strings must not perturb bracket depth.
        let mut ml: Option<char> = None;
        let mut depth = 0i32;
        let mut vm = false;
        scan_line("args = [\"앱]\", ']']", &mut ml, &mut depth, &mut vm);
        assert_eq!(depth, 0, "quoted brackets are not structure");
        let mut ml2: Option<char> = None;
        let mut d2 = 0i32;
        let mut v2 = false;
        scan_line("x = \"\"\"앱", &mut ml2, &mut d2, &mut v2);
        assert_eq!(ml2, Some('"'));
        scan_line("still 앱 \"\"\" ] }", &mut ml2, &mut d2, &mut v2);
        assert_eq!(ml2, None);
        // CRLF and empty inputs classify without panic.
        assert_eq!(classify_line(""), StmtKind::Blank);
        assert_eq!(classify_line("   # comment"), StmtKind::Blank);
        assert!(matches!(
            classify_line("[mcp_servers.agent-android]"),
            StmtKind::Header { .. }
        ));
        assert!(parse_dotted_key("").is_none());
        assert!(parse_dotted_key("\"unterminated").is_none());
        assert!(parse_dotted_key("'unterminated").is_none());
        assert!(parse_dotted_key("a.\"b.c\".d = 1").is_some());
        assert!(parse_dotted_key("..").is_none());
    }

    #[test]
    fn toml_roundtrip_preserves_unrelated_content() {
        let existing = "# my config\n[other]\nkey = \"앱\"\n\n[mcp_servers.agent-android]\ncommand = \"old\"\nargs = [\"--x\"]\nstartup_timeout_sec = 30\n";
        let (text, existed) = upsert_codex_toml(existing, "/bin/mcp", &["--profile".into(), "compact".into()]).unwrap();
        assert!(existed);
        assert!(text.contains("startup_timeout_sec = 30"), "{text}");
        assert!(text.contains("# my config"), "{text}");
        assert!(text.contains("[other]"), "{text}");
        assert!(text.contains("key = \"앱\""), "{text}");
        assert!(text.contains("/bin/mcp"), "{text}");
        // Idempotent: applying again is a fixed point.
        let (text2, _) = upsert_codex_toml(&text, "/bin/mcp", &["--profile".into(), "compact".into()]).unwrap();
        assert_eq!(text, text2);
        let (removed, existed2) = remove_codex_toml(&text).unwrap();
        assert!(existed2);
        let removed = removed.unwrap();
        assert!(!removed.contains("[mcp_servers.agent-android]"), "{removed}");
        // The whole server table (incl. its keys) is removed; earlier tables survive.
        assert!(!removed.contains("startup_timeout_sec"), "{removed}");
        assert!(removed.contains("key = \"앱\""), "{removed}");
        assert_eq!(remove_codex_toml("").unwrap(), (None, false));
        assert_eq!(remove_codex_toml("# only a comment\n").unwrap(), (None, false));
    }
}
