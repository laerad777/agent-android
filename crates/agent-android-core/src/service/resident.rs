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
use crate::error::CoreResult;
use crate::runtime_paths::{create_missing_private_dirs, read_private_bytes, write_private_bytes};
use crate::state_journal::SettingsJournal;

/// Named so that it cannot be taken for a folder of the user's own.
pub(crate) const SESSIONS_DIR: &str = "agent-android-sessions";
/// The captures of one-shot commands, which keep them after they exit.
const ONE_SHOT: &str = "one-shot";
const CAPTURE_LIST: &str = "captures";
const LOCK: &str = "lock";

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
                .map(str::to_string)
                .collect()
        }),
    )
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

    /// Delete the captures listed for a finished session, and the session itself unless a device
    /// could not be restored: the next start retries that.
    fn end_session(&self, dir: &Path) -> CoreResult<()> {
        let list = dir.join(CAPTURE_LIST);
        let finished = read_list(&list)?;
        remove_if_present(&list)?;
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
        let sessions = match std::fs::read_dir(self.runtime_dir.join(SESSIONS_DIR)) {
            Ok(sessions) => sessions,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(names),
            Err(err) => return Err(err.into()),
        };
        for entry in sessions {
            let dir = entry?.path();
            if dir.is_dir() {
                names.append(&mut read_list(&dir.join(CAPTURE_LIST))?);
            }
        }
        Ok(names)
    }

    /// Record, before writing it, that this process makes the capture `name`.
    pub(super) fn record_capture(&self, name: &str) -> CoreResult<()> {
        let sessions = self.runtime_dir.join(SESSIONS_DIR);
        // A resident server journals in its session directory.
        let list = match self.settings_journal.path().parent() {
            Some(dir) if dir.starts_with(&sessions) => dir.join(CAPTURE_LIST),
            _ => sessions.join(ONE_SHOT).join(CAPTURE_LIST),
        };
        let mut names = read_list(&list)?;
        names.retain(|listed| self.runtime_dir.join(listed).exists());
        names.insert(name.to_string());
        let lines: Vec<&str> = names.iter().map(String::as_str).collect();
        write_private_bytes(&list, lines.join("\n").as_bytes())
    }
}
