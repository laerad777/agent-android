//! What a resident server (daemon, MCP) makes, and removing exactly that: when it exits, or at
//! the next start if it was killed. Also the record of which captures the program wrote.
//!
//! A resident server journals the settings it changes and lists the captures it writes in a
//! session directory of its own, locked for as long as it lives. The OS drops the lock of a
//! killed process, which is how the next start tells its leftovers from a live server's state.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use uuid::Uuid;

use super::AndroidClient;
use crate::backend::{SECRET_FRESH_SECS, SecretField};
use crate::error::CoreResult;
use crate::runtime_paths::{
    create_missing_private_dirs, read_private_bytes, write_private_bytes,
    write_private_bytes_unsynced,
};
use crate::state_journal::SettingsJournal;

/// Named so that it cannot be taken for a folder of the user's own.
pub(crate) const SESSIONS_DIR: &str = "agent-android-sessions";
/// The captures of one-shot commands, which keep them after they exit.
const ONE_SHOT: &str = "one-shot";
const CAPTURE_LIST: &str = "captures";
const LOCK: &str = "lock";
/// The fields a session's processes typed secrets into; see [`SecretField`].
const SECRET_FIELDS: &str = "secret_fields.json";
const SECRET_FIELDS_LOCK: &str = "secret_fields.lock";

pub(crate) fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn merge_secret_fields(
    dir: &Path,
    fields: impl IntoIterator<Item = SecretField>,
) -> CoreResult<()> {
    create_missing_private_dirs(dir)?;
    // A lost record would leave a field unmasked, and one-shot commands share a list.
    let writing = open_lock(&dir.join(SECRET_FIELDS_LOCK))?;
    writing.lock_exclusive()?;
    let mut recorded = read_secret_fields(dir)?;
    for field in fields {
        match recorded
            .iter_mut()
            .find(|r| r.package == field.package && r.resource_id == field.resource_id)
        {
            Some(old) => {
                old.pin |= field.pin;
                old.at = old.at.max(field.at);
                // `field.before` was read from a screen masked by `old`, so it holds no more.
                if field.before.is_some() {
                    old.before = field.before;
                }
            }
            None => recorded.push(field),
        }
    }
    write_private_bytes(&dir.join(SECRET_FIELDS), &serde_json::to_vec(&recorded)?)
}

/// Held for the life of a resident server.
pub struct ResidentSession {
    dir: PathBuf,
    _lock: File,
}

fn open_lock(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn read_list(path: &Path) -> CoreResult<BTreeSet<String>> {
    Ok(
        read_private_bytes(path)?.map_or_else(BTreeSet::new, |bytes| {
            String::from_utf8_lossy(&bytes)
                .lines()
                // A power cut may leave zeroes, which name no file.
                .filter(|line| !line.contains('\0'))
                .map(str::to_string)
                .collect()
        }),
    )
}

fn read_secret_fields(dir: &Path) -> CoreResult<Vec<SecretField>> {
    Ok(match read_private_bytes(&dir.join(SECRET_FIELDS))? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => Vec::new(),
    })
}

/// The session directories of `runtime_dir`, the one-shot one included.
fn session_dirs(runtime_dir: &Path) -> CoreResult<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let sessions = match std::fs::read_dir(runtime_dir.join(SESSIONS_DIR)) {
        Ok(sessions) => sessions,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(dirs),
        Err(err) => return Err(err.into()),
    };
    for entry in sessions {
        let dir = entry?.path();
        if dir.is_dir() {
            dirs.push(dir);
        }
    }
    Ok(dirs)
}

/// Every field any process recorded, and whether it was filled recently: see
/// [`SECRET_FRESH_SECS`]. Older records apply only while their field is on the screen.
pub(crate) fn recorded_secret_fields(runtime_dir: &Path) -> CoreResult<Vec<(SecretField, bool)>> {
    let mut fields = Vec::new();
    for dir in session_dirs(runtime_dir)? {
        let now = unix_secs();
        fields.extend(read_secret_fields(&dir)?.into_iter().map(|f| {
            let fresh = now.saturating_sub(f.at) < SECRET_FRESH_SECS;
            (f, fresh)
        }));
    }
    Ok(fields)
}

fn remove_if_present(path: &Path) -> CoreResult<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

impl AndroidClient {
    /// Clear what killed processes left, then keep this client's own changes apart, so that
    /// [`Self::close_resident_session`] undoes those and nothing another server made. A client
    /// that never calls this is a one-shot command.
    pub async fn start_resident_session(&mut self) -> CoreResult<ResidentSession> {
        let sessions = self.runtime_dir.join(SESSIONS_DIR);
        create_missing_private_dirs(&sessions)?;
        // Held until this session's own lock is, so no other start takes it for an abandoned one.
        let starting = open_lock(&sessions.join(LOCK))?;
        starting.lock_exclusive()?;
        // One-shot commands journal in the runtime directory itself, and restore on exit.
        self.recover_orphaned_settings().await;
        for entry in std::fs::read_dir(&sessions)? {
            let dir = entry?.path();
            if !dir.is_dir() || dir.ends_with(ONE_SHOT) {
                continue;
            }
            // Fails if the owner has just removed it.
            let Ok(lock) = open_lock(&dir.join(LOCK)) else {
                continue;
            };
            if lock.try_lock_exclusive().is_err() {
                continue;
            }
            self.settings_journal = SettingsJournal::new(&dir);
            self.recover_orphaned_settings().await;
            self.end_session(&dir)?;
        }
        let dir = sessions.join(Uuid::new_v4().simple().to_string());
        create_missing_private_dirs(&dir)?;
        let lock = open_lock(&dir.join(LOCK))?;
        lock.try_lock_exclusive()?;
        self.settings_journal = SettingsJournal::new(&dir);
        Ok(ResidentSession { dir, _lock: lock })
    }

    /// Undo what this resident server changed on the device and the host.
    pub async fn close_resident_session(&self, session: ResidentSession) -> CoreResult<()> {
        self.sleep_session().await;
        self.end_session(&session.dir)
    }

    /// Delete the captures listed for a finished session and forget its secret fields, and the
    /// session itself unless a device could not be restored: the next start retries that.
    fn end_session(&self, dir: &Path) -> CoreResult<()> {
        let list = dir.join(CAPTURE_LIST);
        let finished = read_list(&list)?;
        remove_if_present(&list)?;
        // The field may still be on the screen: the record outlives the session.
        let recorded = read_secret_fields(dir)?;
        if !recorded.is_empty() {
            merge_secret_fields(
                &self.runtime_dir.join(SESSIONS_DIR).join(ONE_SHOT),
                recorded,
            )?;
        }
        for file in [SECRET_FIELDS, SECRET_FIELDS_LOCK] {
            remove_if_present(&dir.join(file))?;
        }
        let kept = self.listed_captures()?;
        for name in finished.difference(&kept) {
            remove_if_present(&self.runtime_dir.join(name))?;
        }
        let journal = SettingsJournal::new(dir);
        if !journal
            .try_pending()
            .is_ok_and(|pending| pending.is_empty())
        {
            return Ok(());
        }
        for file in ["state_journal.json.lock", LOCK] {
            remove_if_present(&dir.join(file))?;
        }
        // Stays behind if anything else is in it.
        let _ = std::fs::remove_dir(dir);
        Ok(())
    }

    /// Every capture some process recorded writing, as `<kind>/<file>` in the runtime directory.
    pub(super) fn listed_captures(&self) -> CoreResult<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for dir in session_dirs(&self.runtime_dir)? {
            names.append(&mut read_list(&dir.join(CAPTURE_LIST))?);
        }
        Ok(names)
    }

    /// Where this process keeps its lists: a resident server journals in its session directory.
    fn own_session_dir(&self) -> PathBuf {
        let sessions = self.runtime_dir.join(SESSIONS_DIR);
        match self.settings_journal.path().parent() {
            Some(dir) if dir.starts_with(&sessions) => dir.to_path_buf(),
            _ => sessions.join(ONE_SHOT),
        }
    }

    /// Record, before writing it, that this process makes the capture `name`.
    pub(super) fn record_capture(&self, name: &str) -> CoreResult<()> {
        let list = self.own_session_dir().join(CAPTURE_LIST);
        let mut names = read_list(&list)?;
        names.retain(|listed| self.runtime_dir.join(listed).exists());
        names.insert(name.to_string());
        let lines: Vec<&str> = names.iter().map(String::as_str).collect();
        // Losing the list with the power only leaves old captures unpruned.
        write_private_bytes_unsynced(&list, lines.join("\n").as_bytes())
    }

    /// Record, before a secret is typed, the fields it goes into, so that every process reading
    /// the device through this runtime directory masks them, whichever process typed it.
    pub(super) fn record_secret_fields(
        &self,
        fields: impl IntoIterator<Item = SecretField>,
    ) -> CoreResult<()> {
        merge_secret_fields(&self.own_session_dir(), fields)
    }
}
