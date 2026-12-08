![A silver Android phone shows a stopwatch with its Start button marked 0001 in blue. Beside it, the Linux command agent-android tap @e1 targets that button.](docs/assets/banners/port-silver-overlay.png)

# agent-android

**CLI & MCP server for controlling a physical Android phone from Linux, macOS, or Windows over USB or Wireless ADB.**

No root. No Appium bloat. No emulator required. No Android Studio. No extra hardware.

---

### Highlights

- **USB & Wireless ADB Control** — Fast `scrcpy`/screen-capture streaming and low-latency touch/key injection over standard USB or Wireless ADB Debugging with IME-safe Unicode/Korean text input.
- **Set-of-Mark UI Perception (`--som`)** — Local OCR/Vision pipeline fused with Android UIAutomator / Accessibility spatial binding that turns text, Material controls, and textless icons into `0001..00NN` (`@e1..@eN`) targets — letting fast, low-cost models operate complex mobile UIs without coordinate guessing.
- **Safe on Real Personal Devices** — Read-only by default, `wait-auth` handoff for biometrics / PIN / 2FA, incoming-call & push-banner guards, financial action gates, and instant human takeover (`pause` / `resume`).
- **CLI + MCP Out of the Box** — Works directly with Claude Code, Codex, Cursor, Antigravity, or plain shell scripts.

### Quick Start

```bash
# Install from crates.io
cargo install agent-android

# Observe & act on a connected Android device
agent-android observe --som
agent-android --allow-control tap @e4 --observe-after --som

# Connect to Claude Code via MCP
claude mcp add agent-android -- agent-android-mcp --allow-control
```

---

> **Status:** Live on [crates.io](https://crates.io/crates/agent-android) (`cargo install agent-android`).  
> Public source release dropping soon — **Star / Watch** this repo for updates. Also check out [`agent-iphone`](https://github.com/minpeter/agent-iphone).
