![A silver Android phone shows a stopwatch with its Start button marked 0001 in blue. Beside it, the Linux command agent-android tap @e1 targets that button.](docs/assets/banners/port-silver-overlay.png)

# agent-android

**Linux-native CLI & MCP server for controlling a physical Android phone over USB or Wireless ADB Debugging.**

No root. No Appium bloat. No emulator required. No Android Studio. No extra hardware.

---

### What's Coming

- **Pure USB or Wireless ADB Control** — Fast `scrcpy`/screen-capture streaming and low-latency touch/key injection over standard USB or Wireless ADB Debugging with IME-safe Unicode/Korean text input.
- **Set-of-Mark UI Perception (`--som`)** — Local in-memory ONNX pipeline (`RapidOCR` + `OmniParser`) fused with Android UIAutomator / Accessibility spatial binding that turns text, Material controls, and textless icons into `0001..00NN` (`@e1..@eN`) targets — letting fast, low-cost models operate complex mobile UIs without coordinate guessing.
- **Safe on Real Personal Devices** — Read-only by default, `wait-auth` handoff for biometrics / PIN / 2FA, incoming-call & push-banner guards, financial action gates, and instant human takeover (`pause` / `resume`).
- **CLI + MCP Out of the Box** — Works directly with Claude Code, Codex, Cursor, Antigravity, or plain shell scripts.

```bash
# Coming soon
uvx agent-android observe --som
agent-android tap 0004 --observe-after --som
```

---

> **Status:** Currently in private dogfooding on Linux + physical Android phones.  
> Source release & PyPI package dropping soon — **Star / Watch** this repo for updates.
