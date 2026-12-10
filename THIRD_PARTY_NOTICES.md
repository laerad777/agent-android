# Third-Party Notices

## Upstream origin (MIT)

This workspace restores the crates.io releases `minpeter/agent-android`
v0.9.6 (5 crates) verbatim, other than removing packaging artifacts
(`.cargo_vcs_info.json`, `Cargo.toml.orig` replaced by the workspace
`Cargo.toml`, per-crate `Cargo.lock` superseded by the root lockfile) and
rewiring internal dependencies to local `path` members.

- Upstream repository: https://github.com/minpeter/agent-android
- Crates: `agent-android`, `agent-android-core`, `agent-android-protocol`,
  `agent-android-vision`, `agent-android-mcp` — each declares
  `license = "MIT"`, author `minpeter`.
- Root `LICENSE` preserves the upstream MIT notice:
  `Copyright (c) minpeter`.
- The embedded `crates/agent-android-protocol/assets/agent-android-helper.dex`
  (147 KiB, SHA-256
  `75df1fab5ea5439f2fc0da0c03ac5ceb4ceb8016dfe7b32f006a755457f6d07b`,
  Dalvik dex 038) is the upstream MIT clean-room `AgentHelper` binary,
  embedded via `include_bytes!` in `helper_dex.rs`. It is not rebuilt here.

## Dependency licenses (Cargo.lock, 328 packages)

Audited with `cargo metadata --format-version 1` over the resolved graph.
No crate declares a sole `GPL-*`, `AGPL-*`, `SSPL`, or non-commercial license,
and no crate has a `null` license.

Breakdown by declared SPDX expression (top entries):

| Count | License expression |
|------:|--------------------|
| 169 | MIT OR Apache-2.0 |
| 43 | MIT |
| 41 | Apache-2.0 OR MIT |
| 17 | Zlib OR Apache-2.0 OR MIT |
| 13 | MIT/Apache-2.0 |
| 5 | BSD-3-Clause |
| 5 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| 4 | Apache-2.0 |
| 4 | ISC |
| 4 | BSD-2-Clause |
| 3 | Unlicense OR MIT |
| 2 | Apache-2.0/MIT |
| 2 | MIT OR Zlib OR Apache-2.0 |
| 2 | BSD-3-Clause OR Apache-2.0 |
| 2 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| 2 | MIT OR Apache-2.0 OR Zlib |
| 1 each | 0BSD OR MIT OR Apache-2.0; MIT OR Apache-2.0 OR BSD-1-Clause; Apache-2.0 / MIT; BSD-2-Clause OR MIT OR Apache-2.0; MPL-2.0 (`option-ext` 0.2.0); MIT OR Apache-2.0 OR LGPL-2.1-or-later (`r-efi` 7.2.0, permissive alternatives available); Apache-2.0 AND ISC; Apache-2.0 OR ISC OR MIT; CDLA-Permissive-2.0; Zlib |

Notes:

- The only `LGPL` mention is as one alternative in `r-efi`
  (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`); the permissive alternatives
  satisfy this workspace. Zero sole/strict `GPL`/`AGPL`/`SSPL` crates.
- `option-ext` 0.2.0 is `MPL-2.0` (file-scoped copyleft, weak).
- Model weights are not bundled; ONNX runtime features use
  `load-dynamic` (no download/link at build time). Any runtime-loaded
  models are the operator's responsibility.

## Track 2 delta

No new crates were added in Track 2. `fleet.toml` parsing, PID liveness,
health `dumpsys` parsing, and the delta cache use only `std` plus existing
workspace dependencies (`serde`, `regex`, `sha2`, `fs2`). The 328-package
license breakdown above is unchanged; `Cargo.lock` gains no new packages
from Track 2 code (any lockfile churn is version resolution of existing deps).
