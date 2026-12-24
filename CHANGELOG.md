# Changelog

## Unreleased

### Action required if you use `fill-secret` / `fill_secret`

- **Bind every alias to its apps.** Set `AGENT_ANDROID_ALIAS_PACKAGES_<ALIAS>=com.example.app` (comma-separated) where the secret is configured, then restart the daemon and MCP servers. An unbound alias is refused with `SECRET_SCOPE_DENIED`, and the error names the variable.
- **Secrets only go into password fields.** A plain field, such as a one-time code or token box, is refused with `SECRET_FIELD_REQUIRED`. Enter those by hand.
- **Rust API:** `SecretProvider::allowed_packages` reads the variable above by default; `InMemorySecretProvider` needs `bind(alias, packages)`.
