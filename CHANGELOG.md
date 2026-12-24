# Changelog

## Unreleased

### Action required if you use `fill-secret` / `fill_secret`

- **Bind every alias to its apps.** Set `AGENT_ANDROID_ALIAS_PACKAGES_<ALIAS>=com.example.app` (comma-separated) where the secret is configured, then restart the daemon and MCP servers. An unbound alias is refused with `SECRET_SCOPE_DENIED`, and the error names the variable.
- **Secrets only go into password fields.** A plain field, such as a one-time code or token box, is refused with `SECRET_FIELD_REQUIRED`. Enter those by hand.
- **Rust API:** `SecretProvider::allowed_packages` reads the variable above by default; `InMemorySecretProvider` needs `bind(alias, packages)`.

### Other behaviour changes

- When the helper socket cannot start, clipboard writes and helper text input now return an error instead of passing the text on the `adb` command line.
- Output files, `daemon --socket` and model downloads no longer change the mode of existing directories.
- Ending an MCP server (end of input, SIGINT, SIGTERM) restores device settings and stops captures, unless a running daemon owns them.
- At most 20 screenshots and 20 audio captures (64 MiB each) are kept in the runtime directory, and the daemon and MCP server delete them on exit. Pass an output path to keep one.
- A full OAuth client table now evicts an unused registration instead of refusing new ones.
