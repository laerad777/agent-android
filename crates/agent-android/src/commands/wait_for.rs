//! `wait-for` flag-normalization helpers (composable `--text/--id/--package/--stable-ms`).
//! The actual polling lives in `agent_android_core::AndroidClient::wait`.

/// Build the `id=` selector shorthand used by `--id`.
#[allow(dead_code)]
pub fn id_selector(id: &str) -> String {
    format!("id={}", id.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wait_for_flags_compose() {
        assert_eq!(id_selector("wifi_switch"), "id=wifi_switch");
        assert_eq!(id_selector("  com.example:id/btn  "), "id=com.example:id/btn");
    }
}
