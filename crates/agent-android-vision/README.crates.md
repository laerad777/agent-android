# agent-android

**Zero-Python pure-Rust CLI & MCP server for observing and controlling real Android devices from Linux, macOS, or Windows over USB or Wireless ADB.**

No root. No Appium bloat. No APK installation. No Android Studio. No extra hardware.

## Highlights

- **Ultra-Fast Embedded Helper DEX v8 & Live Streaming** — Zero-APK clean-room MIT `AgentHelper` (`chmod 0400` Android 14–16 compliant) with in-process Binder `window_state`, live H.264 Channel B / `scrcpy-server` streaming, Zero-PNG RGB24 fast capture, headless `VirtualDisplay`, and pure-Rust serverless Direct ADB (USB + TLS 1.3 / SPAKE2 Wi-Fi pairing).
- **Hybrid AX + Vision Perception (`--som`)** — Multi-window `UiAutomation` accessibility tree (`waitForIdle=0`, Flutter/Compose/WebView semantics, `ime_bounds`, toasts) fused with local ONNX PP-OCR + icon classification + pure-Rust template/feature matching, turning controls into generation-pinned `@e1..@eN` targets with optional Cobalt Set-of-Mark badges and PII NER masking.
- **IME-Safe Unicode & Korean Input** — Single-roundtrip `helper_ime_paste` with automatic clipboard snapshot & `finally`-block restore, direct `ACTION_SET_TEXT`, non-fling `touch_plan` scrolling, multi-touch pinch/drag, and UHID / AOAv2 OTG support.
- **Safe by Design, User-Controlled Autonomy** — Strictly read-only by default (`--allow-control` opt-in), live fail-closed `FLAG_SECURE` / lockscreen / `wait-auth` handoff, instant `pause` + local-terminal-only `resume` (`OPERATOR_ONLY`), session tainting on `unknown` outcomes, crash-safe settings journal, and no hardcoded default app blocklists (users opt into scoping via `--lock-package` or `AGENT_ANDROID_BLOCKED_PACKAGES`).
- **Full CLI + MCP 2025-11-25 + Flows & Scripting** — Pure-Rust `agent-android-mcp` (stdio + hardened loopback Streamable HTTP with `tasks/*`, `elicitation/create`, SSE, `ui://agent-android/live-mirror` WebCodecs mirror, 40 tools or 5-tool `--profile compact`), embedded QuickJS `script` engine, Maestro YAML `flow` runner, and deterministic `bench` suites.

## Quick Start

```bash
# Install from crates.io
cargo install agent-android

# Start the persistent local daemon (read-only by default; add --allow-control to enable mutations)
agent-android daemon start --allow-control

# Observe the current screen with Set-of-Mark targets
agent-android observe --som

# Fast low-latency JPEG screenshot (live FLAG_SECURE enforced)
agent-android screenshot --fast

# Act on a target or type Unicode/Korean text safely
agent-android --allow-control tap @e4 --observe-after --som
agent-android --allow-control type "안녕하세요 Wi-Fi 123"

# Register MCP server with Claude Code / Codex / Cursor / Antigravity
agent-android add-mcp claude --allow-control
```

## Workspace Crates

- `agent-android-protocol` — ADB TCP-5037 / Direct ADB (TLS 1.3 + SPAKE2), `scrcpy` v4/v5, Helper DEX v8, pure-Rust H.264 decoder, VOXL MPA pub/sub, AOAv2/UHID
- `agent-android-vision` — Cobalt SoM badges, ONNX PP-OCR & icon classification, template/feature matchers, PII redaction, wireframe renderer, image token budgeting
- `agent-android-core` — `AndroidClient`, `ControlPolicy`, `ApprovalBroker` (ES256 WebAuthn), QuickJS scripting, Maestro flow runner, VLM `aiAct`, QA & bench harnesses
- `agent-android-mcp` — Pure-Rust MCP 2025-11-25 stdio & Streamable HTTP/SSE + OAuth 2.1 PKCE
- `agent-android` — `agent-android` CLI, persistent daemon, WebCodecs live mirror & `agent-android-mcp` binary

## License

MIT — see `https://github.com/minpeter/agent-android`.
