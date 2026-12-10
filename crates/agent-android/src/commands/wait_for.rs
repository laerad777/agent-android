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

    #[test]
    fn id_selector_edges() {
        assert_eq!(id_selector(""), "id=");
        assert_eq!(id_selector("   "), "id=");
        assert_eq!(id_selector("앱:id/버튼"), "id=앱:id/버튼");
        // Only outer whitespace is trimmed; inner content is preserved verbatim.
        assert_eq!(id_selector(" a b "), "id=a b");
        let long = "x".repeat(4096);
        assert_eq!(id_selector(&long).len(), 3 + 4096);
    }
}
