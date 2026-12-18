use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ClockSource;

/// Default wall clock backed by [`SystemTime::now`].
pub(crate) fn system_clock() -> ClockSource {
    Arc::new(SystemTime::now)
}

/// Convert a [`SystemTime`] to milliseconds since the Unix epoch.
pub(crate) fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Append a suffix to a path's raw file name without replacing its extension.
pub(crate) fn sibling_path(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut raw = path.as_os_str().to_owned();
    raw.push(suffix);
    std::path::PathBuf::from(raw)
}

/// Process-and-time unique suffix for temporary/quarantine file names.
pub(crate) fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{:x}-{:x}", std::process::id(), nanos, seq)
}
