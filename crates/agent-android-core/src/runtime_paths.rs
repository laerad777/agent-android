//! Private `0700`/`0600` runtime directory resolution and MCP path confinement.

use std::path::{Component, Path, PathBuf};

use crate::error::{CoreError, CoreResult};

pub const RUNTIME_DIR_ENV: &str = "AGENT_ANDROID_RUNTIME_DIR";

/// Resolve the private `0700` runtime directory (`AGENT_ANDROID_RUNTIME_DIR`,
/// `$XDG_RUNTIME_DIR/agent-android`, or `~/.cache/agent-android`).
pub fn resolve_runtime_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(custom) = std::env::var(RUNTIME_DIR_ENV) {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom.trim());
        }
    }
    #[cfg(unix)]
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
            return PathBuf::from(trimmed).join("agent-android");
        }
    }
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("agent-android")
}

/// The file that says agent-android made the state files of a user's runtime directory.
const OWNER_MARK: &str = ".agent-android-owner";

/// Claim a runtime directory the user picked (`--runtime-dir`, else [`RUNTIME_DIR_ENV`]) before
/// anything is written to it: one that has no owner mark and already holds something under a name
/// of ours is refused. The default directory is the program's own and is not checked.
pub fn claim_user_runtime_dir(explicit: Option<&Path>) -> CoreResult<()> {
    if explicit.is_none() && std::env::var(RUNTIME_DIR_ENV).map_or(true, |v| v.trim().is_empty()) {
        return Ok(());
    }
    let dir = resolve_runtime_dir(explicit);
    create_missing_private_dirs(&dir)?;
    let mark = dir.join(OWNER_MARK);
    let marked = || std::fs::symlink_metadata(&mark).is_ok_and(|m| m.is_file());
    if marked() {
        return Ok(());
    }
    let taken = CONTROL_PLANE_DENYLIST_NAMES
        .iter()
        .chain(OTHER_STATE_NAMES)
        .find(|name| std::fs::symlink_metadata(dir.join(name)).is_ok());
    // Looked at again: another process may have claimed the directory and written meanwhile.
    if let Some(name) = taken
        && !marked()
        && !left_by_an_earlier_version(&dir)
    {
        return Err(CoreError::coded(
            "UNSAFE_RUNTIME_DIR",
            format!(
                "Refusing runtime directory {}: it holds `{name}` but no `{OWNER_MARK}` saying agent-android made it. Use an empty directory, or, if these files are agent-android's, create an empty {}.",
                dir.display(),
                mark.display()
            ),
        ));
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&mark)
    {
        Err(err) if !marked() => Err(err.into()),
        _ => Ok(()),
    }
}

/// What earlier versions wrote beside [`CONTROL_PLANE_DENYLIST_NAMES`] and [`OTHER_STATE_NAMES`].
const EARLIER_NAMES: &[&str] = &[
    ".agent-android-owner",
    "observations",
    "audio",
    "uploads",
    "pulled",
    "exports",
    "recordings",
    "cache",
    "secret_fields.json",
    "secret_fields.lock",
    "state_journal.json.lock",
];

/// A directory that only agent-android has used: private, every entry one of its own names with
/// the owner and mode it writes, and at least one file only it would have made.
#[cfg(unix)]
fn left_by_an_earlier_version(dir: &Path) -> bool {
    use std::io::BufRead;
    use std::os::unix::fs::MetadataExt;

    let Ok(own) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    // Every earlier version set 0700 on the runtime directory it wrote to.
    if !own.is_dir() || own.mode() & 0o077 != 0 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut signed = false;
    for entry in entries {
        let Ok(entry) = entry else { return false };
        let Ok(name) = entry.file_name().into_string() else {
            return false;
        };
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            return false;
        };
        let known = CONTROL_PLANE_DENYLIST_NAMES
            .iter()
            .chain(OTHER_STATE_NAMES)
            .chain(EARLIER_NAMES)
            .any(|n| *n == name)
            || (name.starts_with("diagnose_") && name.ends_with(".json"));
        if !known || meta.uid() != own.uid() || meta.file_type().is_symlink() {
            return false;
        }
        // State files are written 0600, directories 0700; lock and gate files may be 0644.
        let empty_file = meta.is_file() && meta.len() == 0;
        if meta.mode() & 0o077 != 0 && !empty_file {
            return false;
        }
        signed |= match name.as_str() {
            "agent-android-helper.dex" => meta.is_file(),
            SESSIONS_NAME | PENDING_NAME => meta.is_dir(),
            "audit.jsonl" => std::fs::File::open(entry.path()).is_ok_and(|file| {
                let mut line = String::new();
                std::io::BufReader::new(std::io::Read::take(file, 1 << 16))
                    .read_line(&mut line)
                    .is_ok()
                    && serde_json::from_str::<serde_json::Value>(&line).is_ok_and(|v| {
                        v["action"].is_string() && v["outcome"].is_string() && v["ok"].is_boolean()
                    })
            }),
            _ => false,
        };
    }
    signed
}

#[cfg(not(unix))]
fn left_by_an_earlier_version(_dir: &Path) -> bool {
    false
}

const SESSIONS_NAME: &str = crate::service::SESSIONS_DIR;
const PENDING_NAME: &str = crate::journal::PENDING_DIR;

fn refuse_symlink_dir(dir: &Path) -> CoreResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::coded(
                "UNSAFE_RUNTIME_DIR",
                format!("Refusing symlink runtime directory: {}", dir.display()),
            ));
        }
    }
    Ok(())
}

/// Create whatever is missing of `dir` as `0700`, leaving the mode of existing directories alone.
/// For directories that hold a caller-chosen output file or socket. An empty `dir` (the parent of
/// a bare file name) is the current directory.
pub(crate) fn create_missing_private_dirs(dir: &Path) -> CoreResult<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    refuse_symlink_dir(dir)?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

/// Ensure `dir` exists as a non-symlink directory to keep private files in. What is missing is
/// created `0700`; a directory the user already has keeps its mode, and is refused if anyone on
/// the host may write to it.
pub fn ensure_private_dir(dir: &Path) -> CoreResult<PathBuf> {
    create_missing_private_dirs(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !dir.as_os_str().is_empty() && std::fs::metadata(dir)?.permissions().mode() & 0o002 != 0
        {
            return Err(CoreError::coded(
                "UNSAFE_RUNTIME_DIR",
                format!(
                    "Refusing world-writable runtime directory: {}",
                    dir.display()
                ),
            ));
        }
    }
    Ok(dir.to_path_buf())
}

/// Atomically write bytes to a `0600` file (rejecting symlinks, fsyncing before rename).
pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    write_private(path, bytes, true)
}

/// [`write_private_bytes`] without the flush to disk, for a list whose loss costs nothing that
/// matters: the flush is slow, on macOS milliseconds per call.
pub(crate) fn write_private_bytes_unsynced(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    write_private(path, bytes, false)
}

fn write_private(path: &Path, bytes: &[u8], durable: bool) -> CoreResult<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    if let Some(parent) = path.parent() {
        create_missing_private_dirs(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::coded(
                "UNSAFE_OUTPUT_PATH",
                format!("Refusing to overwrite symlink: {}", path.display()),
            ));
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("private");
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    let write_res: CoreResult<()> = (|| {
        let mut f = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&tmp)?
        };
        f.write_all(bytes)?;
        if durable {
            f.sync_all()?;
        }
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    if durable && let Some(parent) = path.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir_file) = std::fs::File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

/// Read bytes from a private file, refusing symlinks.
pub fn read_private_bytes(path: &Path) -> CoreResult<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::coded(
                    "UNSAFE_OUTPUT_PATH",
                    format!("Refusing to read symlink: {}", path.display()),
                ));
            }
            Ok(Some(std::fs::read(path)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Open (creating if needed) a `0600` lock file and hold it exclusively until the handle is
/// dropped. Waits for other processes; refuses symlinks.
pub fn lock_private_file(lock_path: &Path) -> CoreResult<std::fs::File> {
    if let Some(parent) = lock_path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::coded(
            "UNSAFE_OUTPUT_PATH",
            format!("Refusing symlink lock file: {}", lock_path.display()),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600))?;
    }
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

/// Reserved control-plane state filenames inside the private runtime directory that MCP tools
/// (`pull`, `diagnose`, `observe`, `push`, etc.) must NEVER read or overwrite.
const CONTROL_PLANE_DENYLIST_NAMES: &[&str] = &[
    "pause.json",
    "estop.json",
    "quarantine.json",
    "approvals.json",
    "approvals.json.lock",
    "approval_digest.key",
    ".approvals.gate",
    "active_agent_pids.json",
    "control_lock.json",
    "lease.json",
    "ilux_lease.json",
    "control_epoch.seq",
    "session_epochs.json",
    "mcp_http.token",
    "mcp_oauth_consent.token",
    "audit.jsonl",
    "audit.jsonl.1",
    "taint.json",
    "state_journal.json",
    "request_ids.json",
    "steering.jsonl",
    "steering.lock",
    "takeover.seq",
    "takeover.lock",
    "daemon.sock",
    "wifi_devices.json",
];

/// What else [`claim_user_runtime_dir`] looks for: state the MCP path check covers otherwise.
const OTHER_STATE_NAMES: &[&str] = &[
    crate::service::SESSIONS_DIR,
    crate::journal::PENDING_DIR,
    "quarantine",
    "device-control",
    "mock-control",
    "observe-delta-cache.json",
    "agent-android-helper.dex",
];

fn is_control_plane_path(canonical_path: &Path, canon_base: &Path) -> bool {
    let Some(name) = canonical_path.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty()
        || CONTROL_PLANE_DENYLIST_NAMES.contains(&lower.as_str())
        || lower.starts_with('.')
        || lower.ends_with(".tmp")
        || lower.contains(".tmp.")
        || lower.ends_with(".lock")
        || lower.ends_with(".gate")
        || lower.ends_with(".sock")
        || lower.ends_with(".token")
        || lower.ends_with(".seq")
        || lower.ends_with(".quarantine.json")
    {
        return true;
    }
    if let Ok(rel) = canonical_path.strip_prefix(canon_base) {
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                let seg_l = seg.to_string_lossy().to_ascii_lowercase();
                if matches!(seg_l.as_str(), "quarantine" | "control_lock")
                    || seg_l == crate::service::SESSIONS_DIR
                    || seg_l == crate::journal::PENDING_DIR
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Confine an MCP-supplied output path strictly inside `allowed_dir` with required suffix,
/// rejecting `..` traversal, absolute escapes, symlinks, and control-plane state filenames.
pub fn validate_mcp_output_path(
    raw: &str,
    allowed_dir: &Path,
    required_suffix: &str,
) -> CoreResult<PathBuf> {
    let cleaned = raw.trim();
    if cleaned.is_empty() || cleaned.contains('\0') {
        return Err(CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            "Output path cannot be empty.",
        ));
    }
    let base = ensure_private_dir(allowed_dir)?;
    let canon_base = std::fs::canonicalize(&base).unwrap_or(base);
    let candidate_rel = Path::new(cleaned);
    for comp in candidate_rel.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!("Path traversal '..' is not permitted in MCP output_path: {raw:?}"),
            ));
        }
    }
    let joined = if candidate_rel.is_absolute() {
        candidate_rel.to_path_buf()
    } else {
        canon_base.join(candidate_rel)
    };
    let name = joined.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.is_empty() {
        return Err(CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            format!("Invalid MCP output filename: {raw:?}"),
        ));
    }
    if !name
        .to_ascii_lowercase()
        .ends_with(&required_suffix.to_ascii_lowercase())
    {
        return Err(CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            format!("MCP output path must end with '{required_suffix}': {raw:?}"),
        ));
    }
    let parent = joined.parent().ok_or_else(|| {
        CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            format!("Invalid output path: {raw:?}"),
        )
    })?;
    let canonical_joined = if parent.exists() {
        let canon_parent = std::fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&canon_base) {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "MCP output path escapes private runtime dir {}: {raw:?}",
                    canon_base.display()
                ),
            ));
        }
        canon_parent.join(name)
    } else {
        // Walk up to the deepest existing ancestor, canonicalize it, and rejoin remaining segments.
        let mut existing = parent;
        let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
        while !existing.exists() {
            if let Some(part) = existing.file_name() {
                tail_parts.push(part.to_os_string());
            }
            let Some(next) = existing.parent() else {
                break;
            };
            existing = next;
        }
        let canon_ancestor = std::fs::canonicalize(existing).map_err(|_| {
            CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "MCP output path escapes private runtime dir {}: {raw:?}",
                    canon_base.display()
                ),
            )
        })?;
        if !canon_ancestor.starts_with(&canon_base) {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "MCP output path escapes private runtime dir {}: {raw:?}",
                    canon_base.display()
                ),
            ));
        }
        let mut rebuilt = canon_ancestor;
        for part in tail_parts.into_iter().rev() {
            rebuilt.push(part);
        }
        rebuilt.push(name);
        rebuilt
    };
    if canonical_joined == canon_base {
        return Err(CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            format!("MCP output path cannot target runtime directory root: {raw:?}"),
        ));
    }
    if is_control_plane_path(&canonical_joined, &canon_base) {
        return Err(CoreError::policy(
            "UNSAFE_OUTPUT_PATH",
            format!("Refusing MCP access to reserved control-plane path: {raw:?}"),
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(&canonical_joined) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!("Refusing symlink output path: {raw:?}"),
            ));
        }
    }
    Ok(canonical_joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;

    #[test]
    fn mcp_output_path_confines_to_runtime_dir_and_blocks_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let ok = validate_mcp_output_path("shot.png", tmp.path(), ".png").unwrap();
        assert!(ok.ends_with("shot.png"));
        assert!(validate_mcp_output_path("../escape.png", tmp.path(), ".png").is_err());
        assert!(validate_mcp_output_path("/etc/passwd.png", tmp.path(), ".png").is_err());
        assert!(validate_mcp_output_path("shot.jpg", tmp.path(), ".png").is_err());
    }

    #[test]
    fn mcp_output_path_denylists_all_control_plane_files_case_insensitively() {
        let tmp = tempfile::tempdir().unwrap();
        let forbidden = [
            "pause.json",
            "PAUSE.JSON",
            "estop.json",
            "quarantine.json",
            "approvals.json",
            "approvals.json.lock",
            ".approvals.gate",
            "active_agent_pids.json",
            "control_lock.json",
            "lease.json",
            "control_epoch.seq",
            "session_epochs.json",
            "mcp_http.token",
            "mcp_oauth_consent.token",
            "audit.jsonl",
            "audit.jsonl.1",
            "taint.json",
            "state_journal.json",
            "agent-android-sessions/one-shot/secret_fields.json",
            "agent-android-sessions/a/captures",
            "request_ids.json",
            "steering.jsonl",
            "steering.lock",
            "takeover.seq",
            "takeover.lock",
            "daemon.sock",
            "foo.tmp",
            "foo.TMP",
            ".hidden.json",
            "quarantine/abc123.quarantine.json",
            "sub/Pause.Json",
            "sub/anything.quarantine.json",
        ];
        for name in forbidden {
            let err = validate_mcp_output_path(name, tmp.path(), "").unwrap_err();
            assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH", "expected deny for {name}");
            assert_eq!(
                err.exit_code(),
                EXIT_POLICY,
                "expected EXIT_POLICY for {name}"
            );
        }

        // Regular non-control-plane outputs remain allowed.
        let pulled = validate_mcp_output_path("pulled/report.json", tmp.path(), "").unwrap();
        assert!(pulled.ends_with("report.json"));
        let diag = validate_mcp_output_path("exports/diag_123.json", tmp.path(), ".json").unwrap();
        assert!(diag.ends_with("diag_123.json"));
    }
}

#[cfg(all(test, unix))]
mod takeover_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn put(dir: &Path, name: &str, body: &str, mode: u32) {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn private(mode: u32) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        tmp
    }

    const AUDIT: &str = "{\"action\":\"tap\",\"ok\":true,\"outcome\":\"done\"}\n";

    #[test]
    fn a_folder_of_an_earlier_version_is_taken_over_and_a_foreign_one_refused() {
        let ours = private(0o700);
        put(ours.path(), "audit.jsonl", AUDIT, 0o600);
        put(ours.path(), "pause.json", "{}", 0o600);
        put(ours.path(), "state_journal.json.lock", "", 0o600);
        claim_user_runtime_dir(Some(ours.path())).unwrap();
        assert!(ours.path().join(OWNER_MARK).is_file());

        // A user file beside our names.
        let mixed = private(0o700);
        put(mixed.path(), "audit.jsonl", AUDIT, 0o600);
        put(mixed.path(), "notes.txt", "mine", 0o600);
        // Our names, nothing only we would write.
        let unsigned = private(0o700);
        put(unsigned.path(), "taint.json", "{}", 0o600);
        put(unsigned.path(), "audit.jsonl", "my log\n", 0o600);
        // Shared with a group.
        let shared = private(0o770);
        put(shared.path(), "audit.jsonl", AUDIT, 0o600);
        // A file we would never have left readable.
        let readable = private(0o700);
        put(readable.path(), "audit.jsonl", AUDIT, 0o600);
        put(readable.path(), "taint.json", "{}", 0o644);
        let linked = private(0o700);
        put(linked.path(), "audit.jsonl", AUDIT, 0o600);
        std::os::unix::fs::symlink("/etc/hosts", linked.path().join("pause.json")).unwrap();
        for dir in [&mixed, &unsigned, &shared, &readable, &linked] {
            let err = claim_user_runtime_dir(Some(dir.path())).unwrap_err();
            assert_eq!(err.code(), "UNSAFE_RUNTIME_DIR");
            assert!(!dir.path().join(OWNER_MARK).exists());
        }
    }
}
