//! Subprocess hygiene helpers shared by every host-side child process (`adb`, `ffmpeg`,
//! `scrcpy-server`, helper DEX, `screenrecord`, `logcat`).
//!
//! * [`configure_no_window`] sets Windows `CREATE_NO_WINDOW` (`0x0800_0000`) so background
//!   `adb.exe` / `ffmpeg.exe` children never flash a console window (no-op elsewhere).
//! * [`spawn_pipe_drain`] continuously drains a child `stdout`/`stderr` pipe into a bounded
//!   ring tail so a chatty child can never block on a full 64 KiB OS pipe buffer, while the
//!   last few KiB stay available for startup error diagnostics.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

/// Windows `CREATE_NO_WINDOW` process creation flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Default bounded tail size retained by [`spawn_pipe_drain`].
pub const DEFAULT_PIPE_TAIL_BYTES: usize = 4 * 1024;

/// Apply platform-specific "background child" flags to a tokio [`tokio::process::Command`].
pub fn configure_no_window(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Build a tokio `Command` for `program` with [`configure_no_window`] already applied.
pub fn background_command(program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    configure_no_window(&mut cmd);
    cmd
}

/// Bounded byte tail of a drained child pipe.
#[derive(Debug, Clone, Default)]
pub struct PipeTail {
    inner: Arc<Mutex<VecDeque<u8>>>,
    cap: usize,
}

impl PipeTail {
    /// Create an empty tail retaining at most `cap` bytes (minimum 64).
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(64);
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(cap.min(8192)))),
            cap,
        }
    }

    /// Append bytes, discarding the oldest bytes beyond the capacity.
    pub fn push(&self, chunk: &[u8]) {
        let Ok(mut buf) = self.inner.lock() else {
            return;
        };
        if chunk.len() >= self.cap {
            buf.clear();
            buf.extend(chunk[chunk.len() - self.cap..].iter().copied());
            return;
        }
        let overflow = (buf.len() + chunk.len()).saturating_sub(self.cap);
        if overflow > 0 {
            buf.drain(..overflow);
        }
        buf.extend(chunk.iter().copied());
    }

    /// Lossy UTF-8 snapshot of the retained tail.
    pub fn snapshot(&self) -> String {
        let Ok(buf) = self.inner.lock() else {
            return String::new();
        };
        let (a, b) = buf.as_slices();
        let mut joined = Vec::with_capacity(a.len() + b.len());
        joined.extend_from_slice(a);
        joined.extend_from_slice(b);
        String::from_utf8_lossy(&joined).trim().to_string()
    }

    /// Number of bytes currently retained.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|b| b.len()).unwrap_or(0)
    }

    /// Returns `true` when no bytes have been retained.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Spawn a background task that drains `reader` to EOF into a bounded [`PipeTail`].
pub fn spawn_pipe_drain<R>(reader: R, cap: usize) -> (PipeTail, JoinHandle<()>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let tail = PipeTail::new(cap);
    let sink = tail.clone();
    let handle = tokio::spawn(async move {
        let mut reader = reader;
        let mut chunk = [0u8; 2048];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => sink.push(&chunk[..n]),
            }
        }
    });
    (tail, handle)
}

/// Format a startup error detail suffix from optional drained `stdout`/`stderr` tails.
pub fn format_pipe_tails(stdout: Option<&PipeTail>, stderr: Option<&PipeTail>) -> String {
    let mut parts = Vec::new();
    if let Some(t) = stderr {
        let s = t.snapshot();
        if !s.is_empty() {
            parts.push(format!("stderr: {s}"));
        }
    }
    if let Some(t) = stdout {
        let s = t.snapshot();
        if !s.is_empty() {
            parts.push(format!("stdout: {s}"));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_tail_keeps_only_last_cap_bytes() {
        let tail = PipeTail::new(64);
        tail.push(&[b'a'; 50]);
        tail.push(&[b'b'; 30]);
        assert_eq!(tail.len(), 64);
        let snap = tail.snapshot();
        assert!(snap.ends_with(&"b".repeat(30)));
        assert!(snap.starts_with(&"a".repeat(34)));
        tail.push(&[b'c'; 200]);
        assert_eq!(tail.snapshot(), "c".repeat(64));
    }

    #[tokio::test]
    async fn drain_task_consumes_more_than_os_pipe_capacity() {
        // 256 KiB of data through an in-memory duplex never blocks the writer.
        let (mut writer, reader) = tokio::io::duplex(1024);
        let (tail, handle) = spawn_pipe_drain(reader, DEFAULT_PIPE_TAIL_BYTES);
        let payload = vec![b'x'; 256 * 1024];
        tokio::io::AsyncWriteExt::write_all(&mut writer, &payload)
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut writer, b"FATAL: boom")
            .await
            .unwrap();
        drop(writer);
        handle.await.unwrap();
        assert_eq!(tail.len(), DEFAULT_PIPE_TAIL_BYTES);
        assert!(tail.snapshot().ends_with("FATAL: boom"));
        let detail = format_pipe_tails(None, Some(&tail));
        assert!(detail.contains("stderr:"));
        assert!(format_pipe_tails(None, None).is_empty());
        assert!(PipeTail::new(10).is_empty());
    }
}
