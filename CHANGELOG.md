# Changelog

## Unreleased

### Action required if you use `fill-secret` / `fill_secret`

- **Bind every alias to its apps.** Set `AGENT_ANDROID_ALIAS_PACKAGES_<ALIAS>=com.example.app` (comma-separated) where the secret is configured, then restart the daemon and MCP servers. An unbound alias is refused with `SECRET_SCOPE_DENIED`, and the error names the variable.
- **Secrets only go into password fields.** A plain field, such as a one-time code or token box, is refused with `SECRET_FIELD_REQUIRED`. Enter those by hand.
- **Rust API:** `SecretProvider::allowed_packages` reads the variable above by default; `InMemorySecretProvider` needs `bind(alias, packages)`.

### Action required if you pass `--runtime-dir` or set `AGENT_ANDROID_RUNTIME_DIR`

- The directory is claimed with a `.agent-android-owner` file. A private directory that only an earlier version has used is taken over as it is. One without the file that holds a state file name (`taint.json`, `pause.json`, `approvals.json`, …) beside anything else, or nothing only agent-android writes (such as `audit.jsonl`), is refused with `UNSAFE_RUNTIME_DIR`; if the files are agent-android's, run `touch <dir>/.agent-android-owner` once.

### Other behaviour changes

- When the helper socket cannot start, clipboard writes and helper text input now return an error instead of passing the text on the `adb` command line.
- Output files, `daemon --socket` and model downloads no longer change the mode of existing directories.
- Ending an MCP server (`agent-android-mcp` or `agent-android mcp`: end of input, SIGINT, SIGTERM, SIGHUP) restores the device settings and stops the captures that this process changed or started. State of a daemon or of another server is left alone. A server that was killed with SIGKILL is cleaned up after by the next server or daemon start.
- At most 20 screenshots and 20 audio captures (64 MiB each) are kept in the runtime directory, and the daemon and MCP server delete the ones they wrote on exit. Pass an output path to keep one.
- Files in the runtime directory that agent-android did not record writing are never pruned or deleted, including captures from earlier versions. An existing directory keeps its mode; a world-writable one is refused.
- After `fill_secret`, while the target field is on the screen, screen reads and screenshots of every process sharing the runtime directory blank that app's input and password fields; after a short value also its other text that may repeat it (see README). These rules cover every screen of the app for 10 minutes after the last fill, also after the process that typed has ended. A screenshot is refused with `SECRET_ON_SCREEN` when the field cannot be located, and `logcat` `grep` while a short value is known. The `fill_secret` result no longer has `length`.
- A tap by `@eN` is refused with `STALE_REF` (without `--confirm-risky`, `APPROVAL_REQUIRED`) when the screen cannot be read again, and with `STALE_REF` when the element can no longer be told apart. The only element of its name has to keep its name, role, app and place in its container, beside the same names and texts that hold a sum of money and, in a list, beside the same text; clocks, "2 min ago", trailing dots and the numbers of countdowns, viewer counts and, outside lists, stock counts do not count; such a count may not appear or vanish. Text typed into the input field that has the focus does not count either, except a sum typed beside a payment, transfer, send or other risky button. Elements that share a name are told apart by the text of their rows. The error names what changed; `--selector`, `--label` or a point work on the screen as it is.
- A press that reads the screen again, after closing a banner or the keyboard, puts what that read shows through the gates of the first one, gestures and keys included: blocked apps and icons, irreversible controls, hidden keypads, approval, and the guards against pressing twice. A target that is gone by then is `ELEMENT_NOT_FOUND`. `--confirm-risky` covers a risk seen only then in `confirm_flag` mode alone; under `broker_required` a receipt covers just the same risk on the same target beside the same sums, and `deny_all` refuses it.
- Payment, order, transfer and send buttons in French, German, Spanish, Portuguese, Italian, Dutch, Russian, Chinese and Japanese, and the send buttons of Turkish, Polish, Vietnamese, Indonesian, Arabic and Thai chats, need approval like the English and Korean ones.
- A full OAuth client table now evicts an unused registration instead of refusing new ones.
- A session taint that cannot be saved (full or read-only disk) stays in force, also after a restart, until it has been saved and read back. Each mutating action is recorded in `agent-android-pending/` in the runtime directory before it is sent and refused if that fails; a process that is killed or cancels an action mid-way leaves the session tainted. An `observe` that shows the screen clears it; one that comes back blocked or empty does not. The `SESSION_TAINTED` message names the unfinished action and its target.
- Programs that share a runtime directory act on a device one at a time: each waits for the one before to record its outcome and then reads the screen. After 30 s the wait ends with `LOCK_WAIT_TIMEOUT` and nothing is sent.
- `AGENT_ANDROID_ALLOW_CONTROL` takes `1`, `yes` or `on` like `true`, as the refusals say to set it; before, the programs exited on `1`.
- Starting a logcat capture for another device drops the previous device's lines.
- A quarantine is kept under the serial of the device the call reaches, also without `--serial`. While that serial cannot be told and any device is quarantined, presses are refused. `status`, `health` and `quarantine status` list it, and every `quarantine clear` is written to the audit log and announced in the next result's `human_said`. Limit: `quarantine clear` tells a person from an agent by the process environment and ancestry; a program of the same user that detaches itself and opens its own terminal cannot be told apart. One phone reached over USB and over TCP has two serials.
- A HID quarantine that cannot be saved stays in force, also after a restart, until it is saved and read back. A HID action (`uhid_*`, `otg_key`, `otg_mouse`, `send_input_fast`) whose process is killed or cancels it mid-way now quarantines the device, as an unknown outcome does.
