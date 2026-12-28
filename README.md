![A silver Android phone shows a stopwatch with its Start button marked 0001 in blue. Beside it, the Linux command agent-android tap @e1 targets that button.](docs/assets/banners/port-silver-overlay.png)

# agent-android

**Zero-Python pure-Rust CLI & MCP server for observing and controlling real Android devices from Linux, macOS, or Windows over USB or Wireless ADB.**

No root. No Appium bloat. No APK installation. No emulator required. No Android Studio. No extra hardware.

---

### Highlights

- **Ultra-Fast Helper DEX v8 & Live Streaming** — Zero-APK embedded MIT `AgentHelper` (`chmod 0400` Android 14–16 compliant) with in-process Binder `window_state`, live H.264 Channel B / `scrcpy-server` streaming, Zero-PNG RGB24 fast capture (`screenshot --fast`), headless `VirtualDisplay`, pure-Rust serverless Direct ADB (USB + TLS 1.3 / SPAKE2 Wi-Fi pairing), and single-roundtrip IME-safe Unicode/Korean paste with automatic clipboard restore.
- **Hybrid AX + Vision Perception (`--som`)** — Multi-window `UiAutomation` accessibility tree (Flutter, Jetpack Compose, WebView semantics, `ime_bounds`, toasts) fused with local ONNX PP-OCR, icon classification, and pure-Rust template/feature matching that turns controls and textless icons into generation-pinned `0001..00NN` (`@e1..@eN`) targets — with optional Cobalt Set-of-Mark badges and PII NER masking.
- **Safe by Design, User-Controlled Autonomy** — Read-only by default (`--allow-control` opt-in), live fail-closed `FLAG_SECURE` / lockscreen / `wait-auth` handoff, incoming-call & push-banner guards, approval (`--confirm-risky`) before pressing or sliding payment, transfer and sign-in controls, before every press on a payment, transfer, sign-in or destructive screen (one press per request; back and scroll stay free) or on a screen that cannot be read, instant `pause` with local-terminal-only `resume` (`OPERATOR_ONLY`), session tainting on `unknown` outcomes, and no hardcoded default app blocklists (optional scoping via `--lock-package` or `AGENT_ANDROID_BLOCKED_PACKAGES`).
- **CLI + MCP 2025-11-25 + Flows & Scripting** — Pure-Rust `agent-android-mcp` (stdio & loopback Streamable HTTP/SSE, 47 tools or 5-tool `--profile compact`, WebCodecs live mirror), embedded QuickJS `script` engine, and Maestro YAML `flow` runner — working out of the box with Claude Code, Codex, Cursor, Antigravity, or plain shell scripts.

### Quick Start

```bash
# Install v0.9.4 from crates.io
cargo install agent-android

# Start the persistent local daemon (add --allow-control to enable mutations)
agent-android daemon start --allow-control

# Observe & act on a connected Android device
agent-android observe --som
agent-android screenshot --fast
agent-android --allow-control tap @e4 --observe-after --som
agent-android --allow-control type "안녕하세요 Wi-Fi 123"

# Register MCP server with Claude Code / Codex / Cursor / Antigravity
agent-android add-mcp claude --allow-control
```

### Stored secrets (`fill-secret`)

`fill-secret` (MCP `android_fill_secret`) types a value the agent only knows by alias. Both settings live in the environment of the process that runs `agent-android` (the daemon or MCP server):

```bash
export AGENT_ANDROID_SECRET_DEMO='...'                     # the value (or keychain / vault CLI)
export AGENT_ANDROID_ALIAS_PACKAGES_DEMO=com.example.app   # apps it may be typed into

agent-android --allow-control fill-secret --alias demo --selector 'Password' --allowed-package com.example.app
```

- Every alias needs the package binding, whichever provider holds the value. Separate packages with commas; an entry ending in `.` matches a prefix. In the variable name the alias is upper case, with `.` and `-` as `_`.
- The field that holds focus after the tap must be a password field of a bound app. Any other field, such as a one-time code box, is refused.
- `--allowed-package` or `--allow-any-non-sensitive` is still required and can only narrow the binding.
- With a running daemon, `fill_secret` is typed by the daemon, so set both variables there. An MCP client without a daemon (the `add-mcp` setup) passes them in the server's `env` block.
- While the field a secret was typed into is on the screen, screen reads and screenshots blank all input and password fields of that app. After a value under 8 characters they also blank, after a number, any of its text with three digits in a row and, after other short values, any of its text that was not on the screen before typing, so little but the app's unchanged labels can be read there. A blanked label outside an input field keeps its action words (pay, delete, 결제, …), so a risky press still needs approval. For 10 minutes after the last fill the same holds on every screen of that app, with or without the field, and toasts and device log messages that may repeat a short value are dropped; later it holds only while the field is on the screen. Nothing has to be deleted by hand. A screenshot of such an app is refused (`SECRET_ON_SCREEN`) when its field cannot be located. Video streams and screen recordings are not covered, and neither is a short value the app repeats on a screen without the field.

---

> **Status:** `v0.9.4` live on [crates.io](https://crates.io/crates/agent-android) (`cargo install agent-android`).  
> Public source release dropping soon — **Star / Watch** this repo for updates. Also check out [`agent-iphone`](https://github.com/minpeter/agent-iphone).
