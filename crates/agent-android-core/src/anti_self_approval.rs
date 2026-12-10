//! Anti-self-approval process-lineage & environment verification (`AGENTS.md §2.4`).
//!
//! Ensures operator-only privileged actions (such as `agent-android resume`) fail closed
//! with `AGENT_SELF_APPROVAL_BLOCKED` (`EXIT_POLICY`) whenever invoked by an AI agent
//! child process (detected via agent environment markers or OS process ancestry:
//! Linux `/proc/<pid>`, macOS `ps`, Windows CIM `Win32_Process`).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, write_private_bytes};

/// Environment variable names indicating the current process runs inside an AI agent / MCP host.
pub const AGENT_ENV_MARKERS: &[&str] = &[
    "AGENT_ANDROID_AGENT_PROCESS",
    "AGENT_ANDROID_AGENT_PID",
    "CLAUDECODE",
    "CODEX_CI",
    "CURSOR_AGENT",
    "ANTIGRAVITY_AGENT",
    "MCP_SERVER",
];

/// Filename inside `<runtime_dir>` persisting live MCP/agent host PIDs & POSIX session IDs (`0600`).
pub const ACTIVE_AGENT_PIDS_FILENAME: &str = "active_agent_pids.json";

/// Executable / process-name markers indicating an AI agent or MCP server ancestor.
pub const AGENT_ANCESTOR_PATTERNS: &[&str] = &[
    "agent-android-mcp",
    "claude",
    "codex",
    "cursor-agent",
    "antigravity",
    "t3-code",
    "openclaw",
    "opencode",
    "windsurf",
    "cline",
    "aider",
    "gemini",
    "copilot",
];

/// Structured result of an anti-self-approval process lineage check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageVerdict {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_ancestor: Option<String>,
    #[serde(default)]
    pub checked_pids: Vec<u32>,
}

fn env_value_is_active(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// Inspect an environment map for any active AI-agent / MCP-server marker variables.
///
/// Returns the first matched marker variable name (`AGENT_ANDROID_AGENT_PROCESS`,
/// `AGENT_ANDROID_AGENT_PID`, `CLAUDECODE`, `CODEX_CI`, `CURSOR_AGENT`,
/// `ANTIGRAVITY_AGENT`, or `MCP_SERVER`).
pub fn check_env_for_agent_markers(env: &HashMap<String, String>) -> Option<String> {
    for &marker in AGENT_ENV_MARKERS {
        if let Some(val) = env.get(marker) {
            if env_value_is_active(val) {
                return Some(marker.to_string());
            }
        }
    }
    None
}

fn token_matches_agent_pattern(token: &str) -> Option<&'static str> {
    let cleaned = token
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return None;
    }
    let basename = cleaned
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cleaned)
        .to_ascii_lowercase();
    let stem = basename.strip_suffix(".exe").unwrap_or(&basename);
    for &pattern in AGENT_ANCESTOR_PATTERNS {
        if stem == pattern
            || stem.starts_with(&format!("{pattern}-"))
            || stem.starts_with(&format!("{pattern}."))
            || stem.starts_with(&format!("{pattern} "))
        {
            return Some(pattern);
        }
    }
    None
}

fn cmdline_matches_agent_pattern(cmdline: &str) -> Option<&'static str> {
    for part in cmdline.split(['\0', ' ', '\t', '\n', '\r']) {
        if let Some(pat) = token_matches_agent_pattern(part) {
            return Some(pat);
        }
    }
    None
}

/// Inspect an ordered `(pid, cmdline)` ancestor list for known AI agent or MCP server processes.
///
/// Returns `Some((pid, matched_description))` for the nearest matching ancestor.
pub fn check_ancestor_cmdlines(ancestors: &[(u32, String)]) -> Option<(u32, String)> {
    for (pid, cmdline) in ancestors {
        if let Some(pat) = cmdline_matches_agent_pattern(cmdline) {
            let summary = cmdline.replace('\0', " ");
            let trimmed = summary.trim();
            return Some((*pid, format!("{pat} (pid={pid}, cmd={trimmed})")));
        }
    }
    None
}

/// Evaluate anti-self-approval lineage rules against explicit `env` and `ancestors` inputs.
///
/// Always fails closed with `AGENT_SELF_APPROVAL_BLOCKED` (`EXIT_POLICY`) when any agent
/// environment marker or ancestor process is detected.
pub fn evaluate_lineage_from_inputs(
    env: &HashMap<String, String>,
    ancestors: &[(u32, String)],
) -> CoreResult<LineageVerdict> {
    let checked_pids: Vec<u32> = ancestors.iter().map(|(pid, _)| *pid).collect();

    if let Some(marker) = check_env_for_agent_markers(env) {
        let reason = format!(
            "Refused operator-only action: agent environment marker '{marker}' is active in current process."
        );
        return Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            reason,
            json!({
                "matched_env": marker,
                "checked_pids": checked_pids,
            }),
        ));
    }

    if let Some((pid, matched)) = check_ancestor_cmdlines(ancestors) {
        let reason = format!(
            "Refused operator-only action: detected AI agent / MCP ancestor process {matched}."
        );
        return Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            reason,
            json!({
                "matched_pid": pid,
                "matched_ancestor": matched,
                "checked_pids": checked_pids,
            }),
        ));
    }

    Ok(LineageVerdict {
        allowed: true,
        reason: None,
        matched_env: None,
        matched_ancestor: None,
        checked_pids,
    })
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_comm_and_ppid(stat: &str) -> Option<(String, u32)> {
    let lparen = stat.find('(')?;
    let rparen = stat.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = stat[lparen + 1..rparen].to_string();
    let rest = stat.get(rparen + 1..)?.trim_start();
    // Fields after `(comm)`: <state> <ppid> ...
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    let ppid_str = parts.next()?;
    let ppid = ppid_str.parse::<u32>().ok()?;
    Some((comm, ppid))
}

#[cfg(target_os = "linux")]
fn collect_linux_ancestors() -> CoreResult<Vec<(u32, String)>> {
    const MAX_ANCESTOR_DEPTH: usize = 64;
    let mut ancestors = Vec::new();
    let mut visited = HashSet::new();

    let self_pid = std::process::id();
    let self_stat = std::fs::read_to_string(format!("/proc/{self_pid}/stat")).map_err(|e| {
        CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            format!(
                "Fail-closed: unable to read /proc/{self_pid}/stat for anti-self-approval: {e}"
            ),
            json!({ "pid": self_pid }),
        )
    })?;
    let (_, mut cursor) = parse_proc_stat_comm_and_ppid(&self_stat).ok_or_else(|| {
        CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            format!("Fail-closed: unable to parse parent PID from /proc/{self_pid}/stat."),
            json!({ "pid": self_pid }),
        )
    })?;

    for _ in 0..MAX_ANCESTOR_DEPTH {
        if cursor == 0 || !visited.insert(cursor) {
            break;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{cursor}/stat")) else {
            break;
        };
        let Some((comm, ppid)) = parse_proc_stat_comm_and_ppid(&stat) else {
            break;
        };
        let cmdline = std::fs::read(format!("/proc/{cursor}/cmdline"))
            .ok()
            .map(|raw| {
                let s = String::from_utf8_lossy(&raw).replace('\0', " ");
                s.trim().to_string()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| comm.clone());

        let exe_path = std::fs::read_link(format!("/proc/{cursor}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty());

        let combined = match exe_path {
            Some(exe) if !cmdline.contains(&exe) => format!("{exe} {cmdline}"),
            _ => cmdline,
        };

        ancestors.push((cursor, combined));
        if cursor == 1 || ppid == cursor {
            break;
        }
        cursor = ppid;
    }

    ensure_non_empty_ancestors(self_pid, ancestors, "linux")
}

/// Parse a single `ps -o ppid=,command= -p <pid>` output line into `(ppid, command)`.
pub fn parse_ps_ppid_command(raw: &str) -> Option<(u32, String)> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idx = trimmed.find(char::is_whitespace)?;
        let ppid = trimmed[..idx].parse::<u32>().ok()?;
        let cmd = trimmed[idx..].trim_start().to_string();
        if cmd.is_empty() {
            return None;
        }
        return Some((ppid, cmd));
    }
    None
}

/// Parse a Windows CIM `Win32_Process` output line (`"<ppid>|<command>"`, tab, or whitespace)
/// into `(ppid, command)`.
pub fn parse_windows_cim_line(raw: &str) -> Option<(u32, String)> {
    for line in raw.lines() {
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }
        let (ppid_str, cmd_raw) = if let Some((p, c)) = trimmed.split_once('|') {
            (p.trim(), c.trim())
        } else if let Some((p, c)) = trimmed.split_once('\t') {
            (p.trim(), c.trim())
        } else {
            let idx = trimmed.find(char::is_whitespace)?;
            (trimmed[..idx].trim(), trimmed[idx..].trim_start())
        };
        let ppid = ppid_str.parse::<u32>().ok()?;
        if cmd_raw.is_empty() {
            return None;
        }
        return Some((ppid, cmd_raw.to_string()));
    }
    None
}

fn ensure_non_empty_ancestors(
    self_pid: u32,
    ancestors: Vec<(u32, String)>,
    platform: &str,
) -> CoreResult<Vec<(u32, String)>> {
    if self_pid > 1 && ancestors.is_empty() {
        return Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            format!("Fail-closed: {platform} ancestor lineage collection yielded empty ancestors."),
            json!({ "pid": self_pid, "platform": platform }),
        ));
    }
    Ok(ancestors)
}

#[cfg(target_os = "macos")]
fn query_macos_ps_pid(pid: u32) -> Option<(u32, String)> {
    let output = std::process::Command::new("ps")
        .args(["-o", "ppid=,command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ps_ppid_command(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "macos")]
fn collect_macos_ancestors() -> CoreResult<Vec<(u32, String)>> {
    const MAX_ANCESTOR_DEPTH: usize = 64;
    let mut ancestors = Vec::new();
    let mut visited = HashSet::new();

    let self_pid = std::process::id();
    let Some((mut cursor, _)) = query_macos_ps_pid(self_pid) else {
        return Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            "Fail-closed: macOS `ps` ancestor lineage probe failed for current process.",
            json!({ "pid": self_pid, "platform": "macos" }),
        ));
    };

    for _ in 0..MAX_ANCESTOR_DEPTH {
        if cursor == 0 || !visited.insert(cursor) {
            break;
        }
        let Some((ppid, cmdline)) = query_macos_ps_pid(cursor) else {
            break;
        };
        ancestors.push((cursor, cmdline));
        if cursor == 1 || ppid == cursor {
            break;
        }
        cursor = ppid;
    }
    ensure_non_empty_ancestors(self_pid, ancestors, "macos")
}

#[cfg(target_os = "windows")]
fn query_windows_cim_pid(pid: u32) -> Option<(u32, String)> {
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; if ($p) {{ $c = if ($p.CommandLine) {{ $p.CommandLine }} elseif ($p.ExecutablePath) {{ $p.ExecutablePath }} else {{ $p.Name }}; Write-Output \"$($p.ParentProcessId)|$c\" }}"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_windows_cim_line(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "windows")]
fn collect_windows_ancestors() -> CoreResult<Vec<(u32, String)>> {
    const MAX_ANCESTOR_DEPTH: usize = 64;
    let mut ancestors = Vec::new();
    let mut visited = HashSet::new();

    let self_pid = std::process::id();
    let Some((mut cursor, _)) = query_windows_cim_pid(self_pid) else {
        return Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            "Fail-closed: Windows CIM ancestor lineage probe failed for current process.",
            json!({ "pid": self_pid, "platform": "windows" }),
        ));
    };

    for _ in 0..MAX_ANCESTOR_DEPTH {
        if cursor == 0 || !visited.insert(cursor) {
            break;
        }
        let Some((ppid, cmdline)) = query_windows_cim_pid(cursor) else {
            break;
        };
        ancestors.push((cursor, cmdline));
        if cursor == 4 || ppid == cursor {
            break;
        }
        cursor = ppid;
    }
    ensure_non_empty_ancestors(self_pid, ancestors, "windows")
}

fn collect_ancestors() -> CoreResult<Vec<(u32, String)>> {
    #[cfg(target_os = "linux")]
    {
        collect_linux_ancestors()
    }
    #[cfg(target_os = "macos")]
    {
        collect_macos_ancestors()
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_ancestors()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            "Fail-closed: ancestor lineage collection is unsupported on this OS.",
            json!({ "pid": std::process::id(), "platform": std::env::consts::OS }),
        ))
    }
}

/// Verify that the current process is NOT running inside or descended from an AI agent / MCP host.
///
/// Fails closed with `CoreError::policy("AGENT_SELF_APPROVAL_BLOCKED", ...)` (`EXIT_POLICY`)
/// if any agent environment marker (`AGENT_ENV_MARKERS`) is set, if `/proc` lineage collection
/// fails unexpectedly on Linux, or if any OS process ancestor matches `AGENT_ANCESTOR_PATTERNS`.
pub fn verify_current_process_not_agent_descendant() -> CoreResult<LineageVerdict> {
    let env: HashMap<String, String> = std::env::vars().collect();
    let ancestors = collect_ancestors()?;
    evaluate_lineage_from_inputs(&env, &ancestors)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ActiveAgentPidStore {
    #[serde(default)]
    entries: Vec<ActiveAgentPidEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveAgentPidEntry {
    pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<u32>,
    registered_at_ms: u64,
}

fn is_pid_alive(pid: u32, registered_at_ms: u64, now_ms: u64) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (registered_at_ms, now_ms);
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        now_ms.saturating_sub(registered_at_ms) < 24 * 60 * 60 * 1000
    }
}

/// Read the parent PID (`ppid`) of `pid` using `/proc/<pid>/stat` on Linux.
pub fn read_parent_pid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_proc_stat_comm_and_ppid(&raw).map(|(_, ppid)| ppid)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if pid == std::process::id() {
            let ppid = std::os::unix::process::parent_id();
            return (ppid > 0).then_some(ppid);
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

/// Read `comm` process name from Linux `/proc/<pid>/stat` (inside `(comm)`).
pub fn read_process_comm(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_proc_stat_comm_and_ppid(&raw).map(|(comm, _)| comm)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Read POSIX session ID (`sid`, field 6 of `/proc/<pid>/stat`, i.e. 4th field after `(comm)`) on Linux.
pub fn read_process_session_id(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let close = raw.rfind(')')?;
        let rest = raw.get(close + 1..)?.trim_start();
        rest.split_whitespace()
            .nth(3)?
            .parse::<u32>()
            .ok()
            .filter(|&s| s > 1)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn is_shell_wrapper_comm(comm: &str) -> bool {
    matches!(
        comm.trim().to_ascii_lowercase().as_str(),
        "bash" | "zsh" | "fish" | "sh" | "dash" | "ksh" | "tcsh" | "csh" | "nu"
    )
}

fn is_root_session_boundary_comm(comm: &str) -> bool {
    matches!(
        comm.trim().to_ascii_lowercase().as_str(),
        "tmux: server"
            | "tmux"
            | "screen"
            | "systemd"
            | "init"
            | "launchd"
            | "sshd"
            | "login"
            | "gnome-terminal-server"
            | "wezterm-gui"
            | "kitty"
            | "alacritty"
    )
}

/// Register `mcp_pid` (walking upward past any intermediate shell wrappers to also register
/// the owning AI coding agent host PID and POSIX session ID) into
/// `<runtime_dir>/active_agent_pids.json` with `0600` permissions, pruning dead PIDs.
pub fn register_active_agent_pids_in_dir(runtime_dir: &Path, mcp_pid: u32) -> CoreResult<Vec<u32>> {
    ensure_private_dir(runtime_dir)?;
    let path = runtime_dir.join(ACTIVE_AGENT_PIDS_FILENAME);
    let now_ms = now_epoch_ms();
    let mut store: ActiveAgentPidStore = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    store
        .entries
        .retain(|e| is_pid_alive(e.pid, e.registered_at_ms, now_ms));

    let mcp_sid = read_process_session_id(mcp_pid);
    let mut to_add: Vec<(u32, Option<u32>)> = Vec::new();
    if mcp_pid > 1 {
        to_add.push((mcp_pid, mcp_sid));
    }
    let mut cursor = mcp_pid;
    for _ in 0..16 {
        let Some(ppid) = read_parent_pid(cursor).filter(|&p| p > 1 && p != cursor) else {
            break;
        };
        let comm = read_process_comm(ppid).unwrap_or_default();
        if is_root_session_boundary_comm(&comm) {
            break;
        }
        if is_shell_wrapper_comm(&comm) {
            cursor = ppid;
            continue;
        }
        to_add.push((ppid, read_process_session_id(ppid)));
        break;
    }
    if let Some(env_pid) = std::env::var("AGENT_ANDROID_AGENT_PID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&p| p > 1)
    {
        to_add.push((env_pid, read_process_session_id(env_pid)));
    }

    for (pid, sid) in to_add {
        if let Some(existing) = store.entries.iter_mut().find(|e| e.pid == pid) {
            existing.registered_at_ms = now_ms;
            if sid.is_some() {
                existing.session_id = sid;
            }
        } else {
            store.entries.push(ActiveAgentPidEntry {
                pid,
                session_id: sid,
                registered_at_ms: now_ms,
            });
        }
    }

    let bytes = serde_json::to_vec_pretty(&store)?;
    write_private_bytes(&path, &bytes)?;
    Ok(store.entries.into_iter().map(|e| e.pid).collect())
}

/// Unregister `pids` from `<runtime_dir>/active_agent_pids.json` (preserving `0600` permissions).
pub fn unregister_active_agent_pids_in_dir(
    runtime_dir: &Path,
    pids: &[u32],
) -> CoreResult<Vec<u32>> {
    ensure_private_dir(runtime_dir)?;
    let path = runtime_dir.join(ACTIVE_AGENT_PIDS_FILENAME);
    let now_ms = now_epoch_ms();
    let mut store: ActiveAgentPidStore = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    store
        .entries
        .retain(|e| !pids.contains(&e.pid) && is_pid_alive(e.pid, e.registered_at_ms, now_ms));
    let bytes = serde_json::to_vec_pretty(&store)?;
    write_private_bytes(&path, &bytes)?;
    Ok(store.entries.into_iter().map(|e| e.pid).collect())
}

fn load_active_agent_entries_in_dir(runtime_dir: &Path) -> CoreResult<Vec<ActiveAgentPidEntry>> {
    let path = runtime_dir.join(ACTIVE_AGENT_PIDS_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::policy_with_details(
                "AGENT_SELF_APPROVAL_BLOCKED",
                format!("Fail-closed: unable to inspect {ACTIVE_AGENT_PIDS_FILENAME}: {err}"),
                json!({ "source": ACTIVE_AGENT_PIDS_FILENAME }),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CoreError::policy_with_details(
                "AGENT_SELF_APPROVAL_BLOCKED",
                format!("Fail-closed: refusing symlink {ACTIVE_AGENT_PIDS_FILENAME}."),
                json!({ "source": ACTIVE_AGENT_PIDS_FILENAME }),
            ));
        }
        Ok(_) => {}
    }
    let bytes = std::fs::read(&path).map_err(|err| {
        CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            format!("Fail-closed: unable to read {ACTIVE_AGENT_PIDS_FILENAME}: {err}"),
            json!({ "source": ACTIVE_AGENT_PIDS_FILENAME }),
        )
    })?;
    let store: ActiveAgentPidStore = serde_json::from_slice(&bytes).map_err(|err| {
        CoreError::policy_with_details(
            "AGENT_SELF_APPROVAL_BLOCKED",
            format!("Fail-closed: corrupted {ACTIVE_AGENT_PIDS_FILENAME}: {err}"),
            json!({ "source": ACTIVE_AGENT_PIDS_FILENAME }),
        )
    })?;
    let now_ms = now_epoch_ms();
    Ok(store
        .entries
        .into_iter()
        .filter(|e| is_pid_alive(e.pid, e.registered_at_ms, now_ms))
        .collect())
}

/// Load currently live registered agent PIDs from `<runtime_dir>/active_agent_pids.json`.
pub fn load_active_agent_pids_in_dir(runtime_dir: &Path) -> Vec<u32> {
    load_active_agent_entries_in_dir(runtime_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.pid)
        .collect()
}

/// Verify that `caller_pid` (or its ancestors / explicit `agent_pid` / Unix session ID) is not
/// registered in `<runtime_dir>/active_agent_pids.json`.
pub fn verify_pid_not_in_active_agent_pids(
    caller_pid: u32,
    ancestor_pids: &[u32],
    explicit_agent_pid: Option<u32>,
    runtime_dir: Option<&Path>,
) -> CoreResult<()> {
    if let Some(apid) = explicit_agent_pid.filter(|&p| p > 0) {
        if caller_pid == apid || ancestor_pids.contains(&apid) {
            return Err(CoreError::policy_with_details(
                "AGENT_SELF_APPROVAL_BLOCKED",
                format!(
                    "Refusing operator-only action: caller PID {caller_pid} matches or descends from agent PID {apid}."
                ),
                json!({
                    "caller_pid": caller_pid,
                    "agent_pid": apid,
                    "checked_pids": ancestor_pids,
                }),
            ));
        }
    }
    if let Some(dir) = runtime_dir {
        let entries = load_active_agent_entries_in_dir(dir)?;
        #[cfg(unix)]
        let caller_sids: Vec<u32> = {
            let mut sids = Vec::new();
            if let Some(sid) = read_process_session_id(caller_pid) {
                sids.push(sid);
            }
            for &anc in ancestor_pids {
                if let Some(sid) = read_process_session_id(anc) {
                    if !sids.contains(&sid) {
                        sids.push(sid);
                    }
                }
            }
            sids
        };
        for entry in entries {
            let apid = entry.pid;
            if caller_pid == apid || ancestor_pids.contains(&apid) {
                return Err(CoreError::policy_with_details(
                    "AGENT_SELF_APPROVAL_BLOCKED",
                    format!(
                        "Refusing operator-only action: caller PID {caller_pid} matches or descends from registered agent PID {apid}."
                    ),
                    json!({
                        "caller_pid": caller_pid,
                        "agent_pid": apid,
                        "checked_pids": ancestor_pids,
                        "source": ACTIVE_AGENT_PIDS_FILENAME,
                    }),
                ));
            }
            #[cfg(unix)]
            if let Some(agent_sid) = entry.session_id.filter(|&s| s > 1) {
                if caller_sids.contains(&agent_sid) {
                    return Err(CoreError::policy_with_details(
                        "AGENT_SELF_APPROVAL_BLOCKED",
                        format!(
                            "Refusing operator-only action: caller PID {caller_pid} shares POSIX session {agent_sid} with registered agent PID {apid}."
                        ),
                        json!({
                            "caller_pid": caller_pid,
                            "caller_session_ids": caller_sids,
                            "agent_pid": apid,
                            "agent_session_id": agent_sid,
                            "source": ACTIVE_AGENT_PIDS_FILENAME,
                        }),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Verify that the current OS process is not inside an agent subtree (checking env marker,
/// `/proc` lineage + `/proc/<pid>/exe`, `explicit_agent_pid`, and `<runtime_dir>/active_agent_pids.json`).
pub fn verify_current_process_not_agent_descendant_in_dir(
    explicit_agent_pid: Option<u32>,
    runtime_dir: Option<&Path>,
) -> CoreResult<LineageVerdict> {
    let verdict = verify_current_process_not_agent_descendant()?;
    verify_pid_not_in_active_agent_pids(
        std::process::id(),
        &verdict.checked_pids,
        explicit_agent_pid,
        runtime_dir,
    )?;
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;

    #[test]
    fn env_marker_detection_flags_all_agent_markers_and_allows_clean_env() {
        let mut clean = HashMap::new();
        clean.insert("PATH".into(), "/usr/local/bin:/usr/bin".into());
        clean.insert("HOME".into(), "/home/operator".into());
        clean.insert("CLAUDECODE".into(), "0".into());
        clean.insert("MCP_SERVER".into(), "false".into());
        assert_eq!(check_env_for_agent_markers(&clean), None);

        for marker in AGENT_ENV_MARKERS {
            let mut dirty = clean.clone();
            dirty.insert((*marker).to_string(), "1".into());
            assert_eq!(
                check_env_for_agent_markers(&dirty).as_deref(),
                Some(*marker),
                "expected marker {marker} to be flagged"
            );
        }
    }

    #[test]
    fn ancestor_cmdline_detection_allows_clean_shell_and_blocks_agents() {
        let clean_ancestors = vec![
            (4321, "/bin/zsh --login".to_string()),
            (1200, "tmux: server".to_string()),
            (900, "sshd: operator@pts/0".to_string()),
            (1, "/sbin/init".to_string()),
        ];
        assert_eq!(check_ancestor_cmdlines(&clean_ancestors), None);

        // Worktree path mentioning "antigravity" as a parent directory of `agent-android` must NOT false-positive.
        let path_only = vec![(
            5000,
            "/home/user/.t3/antigravity/target/debug/agent-android resume".to_string(),
        )];
        assert_eq!(check_ancestor_cmdlines(&path_only), None);

        for agent_cmd in [
            "/usr/local/bin/agent-android-mcp --allow-control",
            "claude --dangerously-skip-permissions",
            "node /opt/codex/bin/codex.js",
            "/usr/bin/cursor-agent --stdio",
            "/Applications/Antigravity.app/Contents/MacOS/antigravity",
        ] {
            let dirty = vec![
                (4321, "/bin/sh -c agent-android resume".to_string()),
                (4000, agent_cmd.to_string()),
                (1, "/sbin/init".to_string()),
            ];
            let matched = check_ancestor_cmdlines(&dirty);
            assert!(
                matched.is_some(),
                "expected ancestor `{agent_cmd}` to be blocked"
            );
            assert_eq!(matched.unwrap().0, 4000);
        }
    }

    #[test]
    fn evaluate_lineage_returns_allowed_verdict_or_fail_closed_policy_error() {
        let clean_env = HashMap::from([("TERM".into(), "xterm-256color".into())]);
        let clean_ancestors = vec![(200, "/usr/bin/bash".into()), (1, "/sbin/init".into())];
        let verdict = evaluate_lineage_from_inputs(&clean_env, &clean_ancestors).unwrap();
        assert!(verdict.allowed);
        assert_eq!(verdict.checked_pids, vec![200, 1]);
        assert!(verdict.matched_env.is_none());
        assert!(verdict.matched_ancestor.is_none());

        let dirty_env = HashMap::from([("ANTIGRAVITY_AGENT".into(), "1".into())]);
        let err = evaluate_lineage_from_inputs(&dirty_env, &clean_ancestors).unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        let dirty_ancestors = vec![
            (300, "/bin/bash".into()),
            (250, "/usr/local/bin/agent-android-mcp".into()),
        ];
        let err2 = evaluate_lineage_from_inputs(&clean_env, &dirty_ancestors).unwrap_err();
        assert_eq!(err2.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err2.exit_code(), EXIT_POLICY);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_parser_handles_spaces_and_parens_in_comm() {
        let stat = "12345 (Web Content (1)) S 6789 12345 12345 0 -1 4194304";
        let (comm, ppid) = parse_proc_stat_comm_and_ppid(stat).unwrap();
        assert_eq!(comm, "Web Content (1)");
        assert_eq!(ppid, 6789);
    }

    #[test]
    fn macos_ps_ppid_command_parser_extracts_ppid_and_blocks_agent_ancestors() {
        let clean = parse_ps_ppid_command("   42 /bin/zsh --login\n").unwrap();
        assert_eq!(clean, (42, "/bin/zsh --login".to_string()));

        let agent = parse_ps_ppid_command(
            "\n  1024 /Applications/Antigravity.app/Contents/MacOS/antigravity --remote\n",
        )
        .unwrap();
        assert_eq!(
            agent,
            (
                1024,
                "/Applications/Antigravity.app/Contents/MacOS/antigravity --remote".to_string()
            )
        );
        assert!(check_ancestor_cmdlines(&[(2048, agent.1)]).is_some());

        assert_eq!(parse_ps_ppid_command("  PPID COMMAND\n"), None);
        assert_eq!(parse_ps_ppid_command("  1234   \n"), None);
        assert_eq!(parse_ps_ppid_command(""), None);
    }

    #[test]
    fn windows_cim_line_parser_extracts_ppid_and_blocks_agent_ancestors() {
        let pipe =
            parse_windows_cim_line("4321|\"C:\\Program Files\\Claude\\claude.exe\" --stdio\r\n")
                .unwrap();
        assert_eq!(
            pipe,
            (
                4321,
                "\"C:\\Program Files\\Claude\\claude.exe\" --stdio".to_string()
            )
        );
        assert!(check_ancestor_cmdlines(&[(9999, pipe.1)]).is_some());

        let tab = parse_windows_cim_line("888\tC:\\Windows\\System32\\cmd.exe /c dir").unwrap();
        assert_eq!(
            tab,
            (888, "C:\\Windows\\System32\\cmd.exe /c dir".to_string())
        );
        assert_eq!(check_ancestor_cmdlines(&[(777, tab.1)]), None);

        let space = parse_windows_cim_line("\u{feff}512 node.exe C:\\codex\\codex.js").unwrap();
        assert_eq!(space, (512, "node.exe C:\\codex\\codex.js".to_string()));
        assert!(check_ancestor_cmdlines(&[(600, space.1)]).is_some());

        assert_eq!(parse_windows_cim_line("ParentProcessId|CommandLine"), None);
        assert_eq!(parse_windows_cim_line("1234|   "), None);
        assert_eq!(parse_windows_cim_line(""), None);
    }

    #[test]
    fn expanded_agent_patterns_block_new_harnesses() {
        for agent_cmd in [
            "/usr/local/bin/t3-code --headless",
            "openclaw gateway",
            "opencode run",
            "/Applications/Windsurf.app/Contents/MacOS/windsurf",
            "cline --mcp",
            "aider --yes",
            "/usr/bin/gemini --yolo",
            "copilot-agent",
        ] {
            let dirty = vec![(4000, agent_cmd.to_string()), (1, "/sbin/init".to_string())];
            assert!(
                check_ancestor_cmdlines(&dirty).is_some(),
                "expected `{agent_cmd}` to be blocked"
            );
        }
    }

    #[test]
    fn active_agent_pids_persists_0600_and_blocks_registered_pid() {
        let tmp = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let pids = register_active_agent_pids_in_dir(tmp.path(), me).unwrap();
        assert!(pids.contains(&me));
        assert!(load_active_agent_pids_in_dir(tmp.path()).contains(&me));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(tmp.path().join(ACTIVE_AGENT_PIDS_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let err =
            verify_pid_not_in_active_agent_pids(me, &[1], None, Some(tmp.path())).unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");

        let remaining = unregister_active_agent_pids_in_dir(tmp.path(), &[me]).unwrap();
        assert!(!remaining.contains(&me));
    }

    #[test]
    fn empty_ancestor_probes_fail_closed_across_platforms() {
        for platform in ["macos", "windows", "linux"] {
            let err = ensure_non_empty_ancestors(4242, Vec::new(), platform).unwrap_err();
            assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
            assert_eq!(err.exit_code(), EXIT_POLICY);
        }
        let ok = ensure_non_empty_ancestors(4242, vec![(1, "/sbin/init".into())], "macos").unwrap();
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn corrupted_active_agent_pids_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(ACTIVE_AGENT_PIDS_FILENAME), b"{corrupt").unwrap();
        let err =
            verify_pid_not_in_active_agent_pids(999_999, &[1], None, Some(tmp.path())).unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn active_agent_session_id_overlap_blocks_sibling_process() {
        let tmp = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let Some(my_sid) = read_process_session_id(me) else {
            return;
        };
        // Register a live PID different from `caller_pid` (using `me` as alive agent PID while
        // pretending caller is a different PID sharing `my_sid` via `me` as ancestor or directly).
        // Even better: register `ppid` (alive) with `my_sid`, and check `verify_pid_not_in_active_agent_pids`
        // with `caller_pid = me` and `ancestor_pids = &[]` so PID match does NOT trigger — ONLY session_id!
        let Some(parent) = read_parent_pid(me).filter(|&p| p > 1 && p != me) else {
            return;
        };
        let store = ActiveAgentPidStore {
            entries: vec![ActiveAgentPidEntry {
                pid: parent,
                session_id: Some(my_sid),
                registered_at_ms: now_epoch_ms(),
            }],
        };
        write_private_bytes(
            &tmp.path().join(ACTIVE_AGENT_PIDS_FILENAME),
            &serde_json::to_vec(&store).unwrap(),
        )
        .unwrap();

        let err = verify_pid_not_in_active_agent_pids(me, &[], None, Some(tmp.path())).unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
        assert!(err.to_string().contains("POSIX session"));
    }
}
