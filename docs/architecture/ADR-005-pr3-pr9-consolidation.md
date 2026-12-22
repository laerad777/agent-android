# ADR-005: Consolidating PR #3–#9 into the Canonical Safety Kernel

- **Status:** Accepted for Phase 2 implementation (design frozen; no code landed in Phase 1).
- **Baseline:** `origin/main` @ `fbd34485f84efa2475d7bdbf3a48ef35c8ad6e46` (contains #16–#18, ADR-003, ADR-004).
- **Inputs audited:** PR #3, #4, #5, #6, #7, #8, #9 (all forked from `887e467`, clean merge against `fbd3448`).
- **Supersedes:** PR #9's duplicate consolidation; amends ADR-001 and ADR-002 status/references.
- **Builds on:** ADR-001 (#7), ADR-002 (#8), ADR-003 (ilux cutover), ADR-004 (ilux live wiring).
- **Related crates:** `android-core-platform`, `android-execution-kernel`, `agent-android-screen-diff`, `agent-android-adb-mux`; wiring into `agent-android-core`, `agent-android-mcp`, `agent-android`, `android-ilux-cutover`.

## 1. Executive Decision & PR #3–#9 Disposition

All seven PRs are `std`-only, zero-external-dependency, MIT, `#![forbid(unsafe_code)]` crates
(PR #4's `main.rs` uses one `f64` for a benchmark rate only). None edits root `Cargo.toml` or
`Cargo.lock`. They are merge-clean against `main`, but they ship **five overlapping
implementations** of redaction, **two** of screen policy, **two** of purchase gating, **two** of
loop detection, and **two** of ADB lease locking, with **four incompatible placeholder formats**.
They cannot be merged as-is without creating competing sources of truth for safety decisions.

**Decision:** consolidate into **four new workspace crates** (plus existing `agent-android-*` and
`android-ilux-cutover`), with a strict one-way dependency graph rooted at `android-core-platform`.
`android-core-platform` is the single `std`-only foundational crate and the single owner of
redaction, screen policy, monotonic types, confusable normalization, and the bounded audit ring.
All duplicate implementations in #3/#4/#5/#6/#8/#9 are removed at consolidation time, not kept as
aliases. Legacy placeholder strings are **not** preserved.

| PR | Disposition | Exact source → target mapping | Kept | Dropped / why |
| --- | --- | --- | --- | --- |
| **#3** `agent-android-purchase-guard` | **Absorbed** | `src/amount.rs` → `android-execution-kernel::purchase::amount`; `policy.rs` → `purchase::policy`; `idempotency.rs` → `purchase::idempotency`; `ui.rs` → `purchase::ui`; `guard.rs` → `purchase::guard`; `main.rs` → CLI wiring (`commands::purchase_cli`, Slice 5); `tests/*` → `crates/android-execution-kernel/tests/purchase_*.rs` (+ CLI e2e in `crates/agent-android/tests/purchase_cli_e2e.rs`); `README.md` content → crate docs | Full exact-`i128` settlement/discount math, buyer policy, idempotency ledger, zero-copy UI classifier, CLI subcommands (`preflight`, `classify-ui`) plus `purchase attest` from PR #8 | Package identity `agent-android-purchase-guard` and `purchase-guard` binary (replaces with `agent-android purchase …`); `bench` subcommand dropped (not a safety surface; timing-only); crate-level duplicate ownership |
| **#4** `agent-android-adb-mux` | **Consolidated (kept as crate, rewritten internals)** | `src/{scheduler,lease,breaker,audit,json,util,main}.rs` → `crates/agent-android-adb-mux/src/` unchanged in structure; `lib.rs` re-exports adjusted; `audit.rs` masking delegated to `android-core-platform::redaction`; `lease.rs` becomes the sole ADB lease implementation | Fair priority scheduler + aging, atomic `O_CREAT|O_EXCL` PID lease with symlink rejection and guarded stale reclaim, health circuit breaker with permanent `UNAUTHORIZED` latch, deterministic JSONL audit, offline `simulate`/`bench` | `AUDIT_MASK="[MASKED]"` / `RRN_MASK="[REDACTED_RRN]"` and hand-rolled `sanitize_content` (leaks cards, phones, `api_key=`, URL userinfo, JSON secrets). Replaced by `Redactor`. Standalone `adb-mux` binary is not added; behavior moves under `agent-android mux` |
| **#5** `agent-android-screen-diff` | **Consolidated (kept as crate, de-duplicated)** | `src/diff.rs` (+ `src/sha256.rs`) → `agent-android-screen-diff::diff`; `src/guard.rs` → thin adapter over `android-core-platform::policy`; `src/masking.rs` → **dropped**, replaced by `android-core-platform::redaction`; `src/normalize.rs` → **dropped**, replaced by `android-core-platform::normalize` | Deterministic iterative AX tree hashing/path diff, unchanged-subtree pruning, `render_compact`, halt-on-sensitive-screen verdict API (`HALT_HUMAN_REQUIRED`), provider-token test vectors migrated into core-platform redaction tests | Duplicate `mask_text`/`PiiMasker` (`[MASKED:*]`), duplicate `normalize_for_matching`, standalone `sensitive-screen` keyword table (must defer to single policy), `[MASKED:RRN]`/`[MASKED:CARD]`/`[MASKED:TOKEN]` markers |
| **#6** `android-action-replay-guard` | **Merged into `android-execution-kernel`** | `src/action.rs` → `execution-kernel::replay::action`; `sequence.rs` → `replay::sequence`; `loop_detect.rs` → merged into `execution-kernel::loop_breaker` (single loop engine); `policy.rs` → `replay::policy` delegating sensitive-screen decisions to `android-core-platform::policy`; `audit.rs` → `replay::audit` backed by `core-platform::audit::BoundedAuditRing`; `guard.rs` → `replay::guard`; `tests/adversarial.rs` → split into `tests/replay_*.rs` | Sequence monotonicity, timestamp gap/regression checks, bounded exact-replay window, structural action validation, A-B-A-B / exact-repeat detection, per-event deterministic verdicts, 111 adversarial tests | Crate identity `android-action-replay-guard`; nested `crates/android-action-replay-guard/Cargo.lock`; `mask.rs` asterisk masking (`***-****`) and its own keyword table; competing `LoopDetector` state machine (folded into one engine) |
| **#7** `android-core-platform` | **Absorbed as the foundation (canonical)** | `src/{lib,policy,redaction,audit}.rs` → `crates/android-core-platform/src/`; `tests/fitness_gates.rs` → kept and split (`tests/policy.rs`, `tests/redaction.rs`, `tests/audit.rs`, `tests/fitness_gates.rs`); `ADR-001` → imported with status note | `evaluate_screen_safety`, `ScreenSafetyVerdict`, `Redacted<T>`, `Redactor`, `ActionSeq`, `MonotonicMs`, `BoundedAuditRing`, homoglyph/invisible/leetspeak normalization, 5-4-4 preservation | Its redactor is extended (not replaced) with ilux #16–#18 parity: provider tokens/JWT, standalone `Bearer`/`Basic`, `050*` safe-phone masking, obs-fold headers, escaped/nested JSON, URL-encoded separators, strict fixed-point idempotence. Static test `rust-version = "1.88"` / `edition` assertions updated to workspace edition 2024 |
| **#8** `android-execution-kernel` | **Consolidated (split by domain)** | `src/purchase_gate.rs` → `execution-kernel::purchase::attestation` (thin facade over canonical `ExactWonGate`); `src/loop_breaker.rs` → `execution-kernel::loop_breaker` (canonical loop engine, masking via `core-platform::Redactor`); `src/adb_lock.rs` → **dropped** in favor of `agent-android-adb-mux::lease`; `tests/fitness_gates.rs` → `tests/purchase_attestation.rs`, `tests/loop_breaker.rs`, `tests/lease_parity.rs`; `ADR-002` → imported with status note | Deterministic FNV-1a attestation digest, fail-closed verdict precedence, `ActionLoopBreaker` (backward timestamp, step budget, exact repeat, A-B-A-B), lease invariant vectors (busy/unauthorized/expired/boundary/clock-regression) ported to `adb-mux::lease` tests | Duplicate in-memory `AdbLockManager`/`AdbLease`/`AdbLockError` (one lease authority = `AdbLeaseManager`); `mask_sensitive` (uses `[REDACTED]` for every class; replaced by category-token `Redactor`); `[REDACTED]` collapse of RRN/phone/card distinction |
| **#9** consolidate #7+#8 | **Superseded** | Verified byte-identical to PR #7 tree + PR #8 tree (`git diff pr/7 pr/9`, `git diff pr/8 pr/9` empty); commits `1e157ae`, `b125837` add nothing | Nothing beyond #7/#8; used only as the source of ADR-001/ADR-002 text if convenient | Entire PR disposition; no duplicate crates, no second ADR import; close as superseded after Phase 3 |

### 1.1 Canonical crate layout under `crates/`

```
crates/
  android-core-platform/        # std-only foundation; zero external deps; NO workspace deps
    src/lib.rs                  # #![forbid(unsafe_code)]
    src/normalize.rs            # invisible strip, fullwidth fold, homoglyph map, leet fold, tokenize
    src/redaction.rs            # THE Redactor + Redacted<T> + category markers (ilux parity)
    src/policy.rs               # THE fail-closed screen/package safety policy
    src/audit.rs                # ActionSeq, MonotonicMs, BoundedAuditRing (always redacted)
    tests/{fitness_gates,policy,redaction,audit,ilux_parity}.rs

  android-execution-kernel/     # std-only; depends ONLY on android-core-platform (path)
    src/lib.rs                  # #![forbid(unsafe_code)]
    src/purchase/{mod,amount,policy,idempotency,ui,guard,attestation}.rs
    src/loop_breaker.rs         # THE loop breaker (timestamps, steps, exact repeat, A-B-A-B)
    src/replay/{mod,action,sequence,policy,audit,guard}.rs
    tests/{purchase_amount,purchase_policy,purchase_idempotency,purchase_ui,purchase_cli,
           purchase_attestation,loop_breaker,replay_adversarial,fitness_gates}.rs

  agent-android-screen-diff/    # std-only; depends ONLY on android-core-platform (path)
    src/lib.rs                  # #![forbid(unsafe_code)]
    src/diff.rs                 # AX tree hash + path diff (iterative)
    src/sha256.rs               # internal zero-dep SHA-256
    src/guard.rs                # SensitiveScreenGuard / GuardVerdict adapter over core-platform policy
    tests/{public_api,guard_parity}.rs

  agent-android-adb-mux/        # std-only; depends ONLY on android-core-platform (path)
    src/lib.rs                  # #![forbid(unsafe_code)]
    src/{scheduler,lease,breaker,audit,json,util}.rs
    tests/{cli,lease_parity}.rs

  agent-android-protocol/       # unchanged
  agent-android-vision/         # unchanged (objc2 gated macOS-only)
  android-ilux-cutover/         # zero external deps; gains ONE path dep: android-core-platform
    src/redaction.rs            # `pub use`/delegate to android-core-platform (single implementation)
  agent-android-core/           # adapters only (Slice 5)
  agent-android-mcp/            # new tools/resources (Slice 5)
  agent-android/                # new CLI subcommands (Slice 5)
```

**Non-negotiables**

1. No crate ships a nested `[workspace]` table or crate-local `Cargo.lock`. (PR #6's
   `crates/android-action-replay-guard/Cargo.lock` is never imported.)
2. One `Redactor` (`android-core-platform::redaction`). `android-ilux-cutover::redaction::redact`
   and `agent-android-core::privacy` delegate to it; PR #4/#5/#6/#8 masking code is deleted.
3. One `ExactWonGate` in `purchase::amount`; `purchase::attestation::evaluate_purchase_payment`
   validates `PurchaseAttestation` and maps into `ExactWonRequest` (no second arithmetic path).
4. One `AdbLeaseManager` in `agent-android-adb-mux::lease`; PR #8's in-memory lock is deleted and
   its invariants are asserted against the file-backed manager via `with_clock` + `with_pid_probe`.
5. One loop engine: `android-execution-kernel::loop_breaker::ActionLoopBreaker`; #6's
   `LoopDetector` is folded into it (fingerprint = FNV-1a of canonical action string; `replay::guard`
   calls it). `replay::sequence` stays separate (it validates ordering/replay, not loops).
6. One screen policy: `android-core-platform::policy`. #5's `SensitiveScreenGuard` maps AX tree
   nodes to strings and calls it, preserving its public category/verdict types for callers.
7. Every new crate: `version = "0.1.0"`, `edition = "2024"`, `rust-version = "1.88"`,
   `license.workspace = true` (MIT), `publish = false`, `[lints] workspace = true`,
   `#![forbid(unsafe_code)]`. No `unsafe`, no external crates. `agent-android`/`mcp`/`core` remain
   `0.9.6`; `android-ilux-cutover` remains `0.1.0` (not published).
8. ADR-001 and ADR-002 are imported verbatim into `docs/architecture/` with a 3-line status header
   added: "Imported from PR #7/PR #8 by ADR-005; implementation lives in `crates/android-core-platform`
   / `crates/android-execution-kernel`; markers and masking follow ADR-005 §3." No content rewrite.

## 2. Canonical Public API Contracts & Dependency Graph

### 2.1 Acyclic graph

```
android-core-platform  (0 deps)
   ▲        ▲        ▲              ▲
   │        │        │              │
android-execution-kernel  agent-android-screen-diff  agent-android-adb-mux  android-ilux-cutover
   ▲        ▲                                         ▲        ▲                ▲
   └────────┴─────────────────────────────────────────┴────────┴────────────────┘
                               │
                     agent-android-core  (+ protocol, vision, ilux-cutover, kernels)
                               ▲
                  ┌────────────┴────────────┐
           agent-android-mcp          agent-android (CLI)
```

- `agent-android-core`, `agent-android-mcp`, `agent-android` may depend on any kernel crate.
- Kernel crates depend on **nothing** except `android-core-platform` (path) and `std`.
- `android-ilux-cutover` gains exactly one dependency: `android-core-platform`. Its
  `tests/extreme_v5_property_fuzz.rs::static_zero_panic_no_unsafe_no_float_no_deps_gate` must be
  updated to allow **only** that one path dep while still forbidding external crates, `unsafe`,
  floats, and `.unwrap()` in production sources.
- No cycles: `core-platform` never imports any other crate.

### 2.2 Root `Cargo.toml` additions (owned by Slice 0 only)

```toml
[workspace.dependencies]
# existing entries unchanged ...
android-core-platform = { path = "crates/android-core-platform", version = "0.1.0" }
android-execution-kernel = { path = "crates/android-execution-kernel", version = "0.1.0" }
agent-android-screen-diff = { path = "crates/agent-android-screen-diff", version = "0.1.0" }
agent-android-adb-mux = { path = "crates/agent-android-adb-mux", version = "0.1.0" }
```

`members = ["crates/*"]` stays unchanged. `Cargo.lock` is regenerated only at integration.

### 2.3 Per-crate manifests (exact, written by Slice 0)

```toml
# crates/android-core-platform/Cargo.toml
[package]
name = "android-core-platform"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license.workspace = true
publish = false
description = "Std-only foundational safety primitives: fail-closed screen policy, canonical PII/secret redaction, monotonic types, and bounded redacted audit ring."

[dependencies]

[lints]
workspace = true
```

```toml
# crates/android-execution-kernel/Cargo.toml
[package]
name = "android-execution-kernel"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license.workspace = true
publish = false
description = "Zero-external-dependency execution safety: exact-won purchase gate, buyer policy, idempotency ledger, UI triage, action replay guard, and loop breaker."

[dependencies]
android-core-platform.workspace = true

[lints]
workspace = true
```

```toml
# crates/agent-android-screen-diff/Cargo.toml
[package]
name = "agent-android-screen-diff"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license.workspace = true
publish = false
description = "Deterministic Accessibility tree diff and fail-closed sensitive-screen guard built on android-core-platform."

[dependencies]
android-core-platform.workspace = true

[lints]
workspace = true
```

```toml
# crates/agent-android-adb-mux/Cargo.toml
[package]
name = "agent-android-adb-mux"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license.workspace = true
publish = false
description = "Zero-external-dependency ADB multiplexer: fair priority scheduling, atomic PID leases with stale reclamation, per-device health breaker, and redacted JSONL audit."

[dependencies]
android-core-platform.workspace = true

[lints]
workspace = true
```

`android-ilux-cutover/Cargo.toml` (owned by Slice 4 only):

```toml
[dependencies]
android-core-platform = { path = "../android-core-platform" }
```

### 2.4 Public API contracts (frozen for Slice 2–5)

**`android-core-platform`**

```rust
pub mod normalize; // pub fn normalize_for_matching(&str) -> String; pub fn fold_confusables(&str) -> String;
pub mod redaction; // pub const REDACTION_MARKER: &str = "[REDACTED]";
                   // pub struct Redactor; impl Redactor { pub const fn new() -> Self;
                   //     pub fn redact(&self, input: &str) -> String;
                   //     pub fn redact_value(&self, input: &str) -> Redacted<String>; }
                   // pub struct Redacted<T>;  Debug/Display always show redacted text.
                   // pub const MASK_RRN: &str = "[REDACTED:RRN]"; ...PHONE/CARD/ACCOUNT
pub mod policy;    // pub fn evaluate_screen_safety(package: &str, activity: &str, texts: &[&str])
                   //     -> ScreenSafetyVerdict;
                   // pub enum ScreenSafetyVerdict { Allow, HaltHumanRequired(Reason) }
                   // pub enum Reason { RestrictedPackage(String), RestrictedActivity(String),
                   //                   SensitiveKeyword(Keyword { name, kind }) }
pub mod audit;     // pub struct ActionSeq(pub u64); pub struct MonotonicMs(pub u64);
                   // pub struct BoundedAuditRing; push(ActionSeq, MonotonicMs, &str) -> Result<(), AuditError>;
                   // pub struct AuditEntry { seq, timestamp, message: Redacted<String> }
```

**`android-execution-kernel`**

```rust
pub mod purchase {
    pub mod amount;       // parse_won, SettlementTable::parse/target_amount, CardDiscount::{bp,fixed,
                          // with_max,with_min_spend,discount_for,payable_for}, ExactWonRequest,
                          // ExactWonGate::evaluate, GateDecision, GateCode, CODE_ALLOW,
                          // CODE_BLOCK_AMOUNT_MISMATCH, CODE_BLOCK_INVALID_AMOUNT
    pub mod policy;       // BuyerRule, BuyerPolicy::{new,builtin_default,parse_table,check},
                          // BuyerGateRequest, PolicyCode, PolicyDecision
    pub mod idempotency;  // LineKey::new, LineState, IdempotencyLedger::{new,reserve,mark_paid,
                          // mark_failed,to_text,from_text}, IdemError, CODE_BLOCK_DUPLICATE_LINE
    pub mod ui;           // UiScreenClassifier::classify/classify_with, UiClassification<'a>,
                          // ScreenKind, TriageAction, UiFormat
    pub mod guard;        // PurchaseGuard::{new,with_ledger,preflight,mark_paid,mark_failed},
                          // PreflightRequest, PreflightDecision
    pub mod attestation;  // PurchaseAttestation, PurchaseVerdict, evaluate_purchase_payment,
                          // attestation_digest, digest_hex  (delegates to ExactWonGate)
}
pub mod loop_breaker;     // LoopBreakerConfig, ActionLoopBreaker::{new,observe,reset,audit_*},
                          // LoopVerdict, LoopBreach, action_fingerprint
                          // (masking via android_core_platform::redaction::Redactor)
pub mod replay {
    pub mod action;       // ActionEvent, ActionKind, ActionViolation, ScreenContext, validate_action
    pub mod sequence;     // SequenceConfig, SequenceValidator, SequenceViolation, validate_sequence
    pub mod policy;       // PolicyEngine, PolicyDecision, BlockReason, TextSource, SensitiveCategory
                          // (delegates to core_platform::policy; keeps strict_unknown_package)
    pub mod audit;        // AuditLog (wraps BoundedAuditRing), AuditEntry, AuditKind
    pub mod guard;        // ActionGuard, GuardConfig, GuardDecision, GuardReason
}
```

**`agent-android-screen-diff`**

```rust
pub mod diff;  // NodeData, AxTreeNode, ScreenTree, ScreenTreeDiff, ScreenDiff, diff_screens/trees
pub mod guard; // SensitiveScreenGuard::{evaluate,evaluate_signals,evaluate_tree,check,check_tree},
               // GuardVerdict, GuardHalt, SensitiveCategory, HALT_HUMAN_REQUIRED, GUARD_STATUS_OK
               // (all decisions delegate to android_core_platform::policy)
```

**`agent-android-adb-mux`**

```rust
pub use audit::{AuditEntry, AuditLog, AuditResult, is_sensitive_field, sanitize_field, read_audit_lines};
pub use breaker::{BreakerConfig, BreakerPermit, BreakerRejection, BreakerSnapshot, CircuitState,
                  DeviceFailure, DeviceHealthBreaker};
pub use lease::{AdbLeaseManager, Lease, LeaseError, LeaseInfo, PidAliveProbe, default_pid_alive};
pub use scheduler::{DeviceMuxScheduler, DispatchTicket, MuxTask, Priority, SchedulerConfig,
                    SchedulerError, SchedulerStats, TaskId};
```

`sanitize_field`/`sanitize_content` in `adb-mux` delegate to `android_core_platform::redaction`:
sensitive field names still emit a masked value; **all** values are pre-redacted with `Redactor`,
so cards/phones/`api_key`/URL userinfo/JSON secrets cannot leak through `detail` or non-sensitive keys.
Marker is `[REDACTED]` (with `[REDACTED:RRN]` etc. where the redactor classifies).

## 3. Security & Redaction Parity Contract

### 3.1 Canonical output format

- Plain redaction marker: `[REDACTED]`.
- Category markers (same strings as `android-ilux-cutover` today): `[REDACTED:RRN]`,
  `[REDACTED:PHONE]`, `[REDACTED:CARD]`, `[REDACTED:ACCOUNT]`.
- **Banned legacy markers:** `[MASKED]`, `[REDACTED_RRN]`, `[MASKED:RRN]`, `[MASKED:CARD]`,
  `[MASKED:TOKEN]`, and per-character `*` masking. A grep gate in `tests/fitness_gates.rs` fails
  if any kernel crate emits them.
- `Redactor::redact` MUST be a strict fixed point (`redact(redact(x)) == redact(x)`) and zero-panic
  on arbitrary UTF-8.

### 3.2 Mandatory parity vectors (must pass identically in `android-core-platform` tests and the
delegating `android-ilux-cutover::{cutover,http_client,redaction}` suites)

1. **5-4-4 post-office preservation**
   - `60249-9434-7809` → unchanged (standalone and inside `운송장(60249-9434-7809)`).
   - `Cookie: a=1; b=2 60249-9434-7809` → `Cookie: [REDACTED] 60249-9434-7809`
   - `Authorization: Bearer tok 60249-9434-7809` → `Authorization: [REDACTED] 60249-9434-7809`
   - `api_key=60249-9434-7809` → `api_key=[REDACTED]` (never preserved inside a secret value)
   - `Cookie: sid= 60249-9434-7809` → `Cookie: [REDACTED]`; `Authorization: Bearer 60249-9434-7809`
     → `Authorization: [REDACTED]`
2. **RRN** across all separator variants from #16–#18 (including `-`, `–`, `—`, `~`, `〜`, `～`, `∼`, `˜`, `.`,
   space, NBSP, `/`, `\`, `_`, `!`/`?` chain boundary, combining `\u{0303}`, fullwidth digits,
   zero-widths, `\u{2010}`–`\u{2015}`, `\u{2212}`, `\u{FE63}`, `\u{FF0D}`) → `[REDACTED:RRN]`.
   Masking is shape-based (6 digits + separator + 7 digits or 13 contiguous digits); **no**
   date/month validity pre-check (PR #5's validity filter is dropped as a fail-open leak).
3. **Cards**: 12–19 digits contiguous, `4-4-4-4`, `4-6-5` Amex (grouped/spaced), fullwidth,
   zero-width → `[REDACTED:CARD]`; **no Luhn gate** (PR #5's Luhn requirement is dropped as a
   fail-open leak; `luhn_valid` remains a helper only). Non-5-4-4 13-digit numbers follow shape rules.
4. **Phones**: Korean mobile (`010`/`011`/`016`–`019`, `+82`/`0082`/`001-82`/`002-82`/`00700-82`,
   parenthesized `(010)`, dot phones), landlines (`02`, `031`–`064`), fullwidth digits,
   invisible injection → `[REDACTED:PHONE]`.
5. **Safe numbers (`050*`)**: never emitted raw from any redactor/audit/error path.
   `0507-0000-1234` must be redacted (ilux parity: classified as account shape) rather than left
   intact. PR #4/#5/#6 currently leave `0507-…` values unmasked — this is a blocking parity bug
   fixed in the canonical redactor. `android-ilux-cutover::cutover::is_valid_safe_phone`
   (`050*`, 11–12 ASCII digits, single `-`/space separators, rejecting real mobiles/landlines/`+82`)
   stays unchanged and is covered by existing `extreme_v5` vectors.
6. **Headers/credentials (case-insensitive, including confusable keys)**: `Authorization`,
   `Proxy-Authorization`, `Cookie`, `Set-Cookie` (colon and `=` forms, obs-fold continuation),
   `X-Api-Key`, `X-Auth-Token`, `api_key`/`apikey`/`secretkey`/`accesstoken`/`refreshtoken`/
   `privatekey`/`clientsecret`/`db_password`/`jwt_token`/`oauth_secret`/`tls_private_key`,
   `api_key%3D…`, fullwidth `＝`/`：`, Cyrillic/Greek/ZWSP/combining-mark obfuscated keys,
   `%2526` double-encoded query stops. Non-secret allowlist preserved: `model_key`, `order_key`,
   `lease_key`, `idempotency_key`, `fencing_token`, `sort_key`, etc.
7. **Authorization schemes**: `Bearer`, `Basic`, `Digest`, `Negotiate`, `NTLM`, `OAuth`, `Token`
   (standalone and in headers/JSON), while preserving prose like `Basic auth failed`.
8. **JSON**: nested objects/arrays under secret keys, escaped quotes/backslashes, triple/quad
   escaped JSON, `\u`-escaped keys and delimiters, numeric scalar secrets (`{"password":654321}`).
9. **URL userinfo**: `scheme://user:pass@host/path` and protocol-relative `//user:pass@host` →
   `scheme://[REDACTED]@host/path`; `@` in path untouched.
10. **Provider tokens** (currently in `agent-android-core::privacy` but **missing** from PR #4–#8):
    `sk-…` (≥16), `gh[pousr]_…` (≥20), `github_pat_…` (≥20), `AKIA`/`ASIA` + 16, `xox[baprs]-…`
    (≥10), JWT `eyJ….eyJ….sig`, ≥12-char standalone `Bearer` token → `[REDACTED]`/`[REDACTED:TOKEN]`
    per parity table; `agent-android-core::privacy::redact_text` must produce identical output.
11. **OTP/PIN**: 4–8 digit codes only when line context names OTP/인증번호/인증코드/verification/
    passcode/PIN/2FA/보안코드; `050*` phone digits are not eaten by the OTP rule.
12. **Incompatibilities found (must be fixed, not preserved):**
    - PR #7: no provider tokens/JWT, no standalone `Bearer`/`Basic`, no obs-fold/escaped-JSON/
      Unicode-escaped-key handling; masks `050*` as generic `[REDACTED]` instead of `[REDACTED:ACCOUNT]`.
    - PR #8: single `[REDACTED]` marker for every class (breaks category tokens expected by
      `agent-android-core::privacy`), no `\u`-escaped JSON keys, no URL-encoded keys, uneven idempotence.
    - PR #5: Luhn/RRN-validity fail-open gaps, `[MASKED:*]` markers, preserves a 5-4-4 token mid-value
      inside headers (`Cookie: sid=… 60249-9434-7809 tail`) where ilux masks the whole header.
    - PR #4: no card/phone/`api_key`/URL/JSON masking at all; `[MASKED]` / `[REDACTED_RRN]` markers;
      no `X-Api-Key:`, `Set-Cookie`, URL userinfo, JSON secret fields.
    - PR #6: masks digits with `*`, masks *all* 6-digit runs regardless of context, no provider
      tokens/URL/JSON, leaves `0507-…` unmasked.
    - PR #3: no redactor; UI classifier returns borrowed slices that must never reach logs/errors
      unredacted.

### 3.3 Fail-closed invariants that MUST NOT weaken

- `--allow-control` remains off by default; every mutating path returns `CONTROL_DISABLED`
  (`EXIT_POLICY = 3`). New subcommands that mutate leases or dispatch device work are added to
  `enforce_cli_local_control` (`crates/agent-android/src/main.rs`) and `enforce_local_control_policy`
  (`crates/agent-android-mcp/src/server.rs`). Offline/read-only subcommands are not gated.
- `--strict-block` (`AGENT_ANDROID_STRICT_BLOCK`) remains a hard-block for financial/auth packages
  and irreversible destructive labels; policy consolidation must keep `strict_unknown_package = true`
  by default and preserve `com.nhn.android.search` pay-context halt and `BlockedAppTapGuard`.
- `ControlPolicy::check_action_preflight` stays the single mutation fence. Kernel crates are pure
  decision helpers; they see no device backend and cannot execute input. Any live path calls
  `estop.check_fast()`, `enforce_control_enabled_and_not_paused`, and the ilux primary fence first.
- `ILUX_CORE_MODE=primary`: `ilux_core_server` is the sole ADB lease authority
  (`ilux_cutover::acquire_primary_adb_lease`). Mux local leases must not be presented as an
  alternate authority: `mux lease acquire|release` under `primary` routes through `IluxRuntime`
  (like `control_lock_op`) or fails closed (`UNSUPPORTED_IN_PRIMARY` / `WRONG_AUTHORITY`).
  `off`/`shadow` keep local `ControlLock` semantics.
- `estop_trigger`, `ControlLock::force_release_on_estop`, `anti_self_approval`, and
  `approval.rs` broker requirements are unchanged; purchase purchase-preflight is never an
  approval bypass and never clicks a pay button.
- Sensitive-screen halt (`HALT_HUMAN_REQUIRED` / `HaltHumanRequired`) always exits `3` and never
  retries. Errors never echo request payloads, addresses, safe numbers, or credentials.

## 4. Live CLI & MCP Wiring Contract

All new CLI/MCP surfaces are **offline-first**: no subcommand or tool in this ADR issues `adb`,
opens a socket, or reads real device/config state unless an existing live path is explicitly
chosen. Simulation/bench/triage commands accept synthetic input only. All output/audit strings
pass through `android_core_platform::redaction::Redactor`.

### 4.1 CLI (`crates/agent-android/src/commands/*` + `main.rs`)

Add `pub mod mux_cli; pub mod screen_cli; pub mod guard_cli; pub mod purchase_cli;` to
`crates/agent-android/src/commands/mod.rs`. Add four `Commands` variants in `main.rs`:

| Subcommand | Exact args (defaults) | Behavior | Gate |
| --- | --- | --- | --- |
| `mux simulate` | `--devices S21+,S8,G7`; `--tasks 120`; `--seed 42`; `--aging-ms 50`; `--cooldown-ms 300`; `--failure-threshold 3`; `--ttl-ms 200`; `--audit PATH` | Deterministic multi-device scheduler + lease + breaker simulation. `--audit` writes JSONL where `detail`/fields are redacted by `Redactor`; no ADB, no network. | Read-only (offline) |
| `mux bench` | `--devices`; `--tasks 50000`; `--seed 42`; `--lease-dir DIR`; `--ttl-ms 500`; `--stale-every 500` | Dispatch/lease/reclaim benchmark; uses a temp lease dir when `--lease-dir` omitted; cleans up. | Read-only (offline) |
| `mux lease <status\|acquire\|release\|renew>` | `--serial SERIAL`; `--owner OWNER`; `--ttl-ms 30000`; `--lease-dir DIR`; `--mock` | `status` reads lease file and breaker snapshot. `acquire`/`release`/`renew` write/delete `<lease-dir>/<serial>.lock` (or route to ilux under `primary`). `--mock` selects a deterministic temp dir and never touches runtime dir. | `acquire`/`release`/`renew` require `--allow-control`; `status` read-only |
| `mux breaker <status\|reset>` | `--serial`; `--mock` | Inspect/reset in-process breaker state only when `--mock`; `reset` requires `--allow-control`. No real device probing. | `reset` gated |
| `screen diff` | `--before FILE\|-`; `--after FILE\|-`; `--format auto\|json\|xml`; `--redact` (default true); `--include-unchanged` | Parse synthetic AX XML/JSON into `AxTreeNode`s, run `ScreenTreeDiff::diff`, optionally run `SensitiveScreenGuard`, redact `render_compact()` and text via `Redactor`. Output JSON includes `guard_status`, `categories`, `diff`, `redacted:true`. | Read-only |
| `screen guard` | `--tree FILE\|-` or `--text TEXT` (repeatable) or `--signals`; `--format` | `SensitiveScreenGuard::evaluate_tree` / `evaluate_signals`; exit `3` on `HALT_HUMAN_REQUIRED`, `0` on `OK`. | Read-only |
| `screen mask` | `--text TEXT\|@FILE\|-`; `--format json\|text` | `Redactor::redact` + `mask_sensitive` parity check; prints redacted text only. | Read-only |
| `action-guard check` | `--stream FILE\|-`; `--format json\|jsonl`; `--policy <json>`; `--audit-capacity 256` | Parse `ActionEvent` + `ScreenContext` stream, run `ActionGuard::process`, emit decisions + bounded redacted audit. Exit `3` on any block. | Read-only |
| `purchase preflight` | PR #3 `attest` flags plus `--dry-run` (default false), `--ledger PATH`, `--policy-file PATH`; accepts `--settlement-file` `모델 : 금액` sheet; `--ui-pay-won`, `--listed-won`, `--discount-bp\|--discount-fixed`, `--discount-max`, `--discount-min-spend`, buyer/device/card/quantity/option flags, `--campaign-id`, `--sku-option`, `--line-seq`; optional `--attestation` JSON | First `ExactWonGate`, then `BuyerPolicy`, then one-shot `IdempotencyLedger`. Never clicks/pays. On allow, persist ledger via `write_private_bytes` (`0600`) unless `--dry-run`. Output JSON with `decision`, `allowed`, `gate`, `detail`, redacted audit. Exit `0` allow / `3` block. | Read-only w.r.t device; local ledger write is confined to runtime dir |
| `purchase classify-ui` | `--file PATH\|-`; `--format auto\|xml\|plain`; `--strict-exit` | `UiScreenClassifier::classify_with`; output redacted fields only (never raw node dumps). Exit `3` when halted and `--strict-exit`. | Read-only |
| `purchase attest` | `--attestation-json FILE\|-` | `evaluate_purchase_payment` (exact-won attestation digest; no ledger/UI). Exit `0` allow / `3` block. | Read-only |

`main.rs` edits are mechanical: add variants, dispatch arms, and extend `enforce_cli_local_control`
so `Mux { operation, .. }` `acquire|release|renew` and `MuxBreaker { action: "reset" }` are denied
without `--allow-control` (`CONTROL_DISABLED`). `has_strict_local_override` remains unchanged.
`commands::ilux` (`status`, `purchase-gate`, `lease`) is untouched.

### 4.2 MCP (`crates/agent-android-mcp/src/*`)

Add six tools (catalog 41 → 47) to `schemas.rs` at the end of
`build_tool_definitions_for_profile`, with `tool_metadata` entries and `WorkflowGroup::Safety`
membership:

| Tool suffix (`android_*`) | Params struct | Annotations | Behavior |
| --- | --- | --- | --- |
| `mux_simulate` | `MuxSimulateParams { devices: Vec<String>, tasks: u32, seed: u64, aging_ms: u64, cooldown_ms: u64, failure_threshold: u32, ttl_ms: u64, audit: bool }` | `read_only(false)` | Run deterministic simulation; return summary + redacted audit entries in the payload (no file write over MCP unless path is confined to runtime dir). |
| `mux_lease` | `MuxLeaseParams { operation: "status"\|"acquire"\|"release"\|"renew", serial: String, owner: Option<String>, ttl_ms: Option<u64>, lease_dir: Option<String> }` | `mutating(false, true, false)` | `status` read-only; mutations fail with `CONTROL_DISABLED` on a read-only server; under `ILUX_CORE_MODE=primary` acquire/release route through `IluxRuntime` and never create a local authority. `lease_dir` must pass `validate_mcp_output_path` confinement. |
| `screen_diff` | `ScreenDiffParams { before_json: Value, after_json: Value, guard: bool, redact: bool }` | `read_only(true)` | Build `AxTreeNode`s, return `ScreenDiff` + `GuardVerdict` with all text redacted. |
| `screen_guard` | `ScreenGuardParams { signals: Vec<String>, package: Option<String>, activity: Option<String> }` | `read_only(true)` | Call `SensitiveScreenGuard::evaluate_signals` / core policy; return `status`, `categories`, `halted`. |
| `action_guard` | `ActionGuardParams { events: Vec<Value>, screen: Value, config: Option<Value> }` | `read_only(true)` | Run sequence/policy/loop guard over synthetic events; return per-event decisions + redacted ring snapshot. |
| `purchase_preflight` | `PurchasePreflightParams { target_amount_won: i64, ui_pay_button_after_discount_won: i64, listed_price_won: Option<i64>, discount_bp: Option<u32>, discount_fixed_won: Option<i64>, discount_max_won: Option<i64>, discount_min_spend_won: Option<i64>, buyer_id: String, device_serial: String, card_last4: Option<String>, card_label: Option<String>, safe_number_checked: bool, quantity: u32, expected_quantity: u32, selected_option: String, expected_option: String, campaign_id: String, sku_option: String, line_seq: u64 }` | `read_only(true)` | Pure preflight evaluation (no ledger file write over MCP; optional in-memory ledger only). JSON amounts use `i64` and widen checked to `i128` before calling kernel `ExactWonGate` (values outside `i64` are rejected fail-closed as `INVALID_PARAMS`; CLI accepts full decimal `i128`). Return `allowed`, `code`, `gate`, `detail`. Must reject any unknown/raw secret field without echoing it. |

The six tools above are mandatory. Do not add a separate `screen_mask` tool; redaction is asserted
inside `screen_diff`, `screen_guard`, `action_guard`, and `purchase_preflight` outputs.

Wiring points in `server.rs`:

1. `dispatch_tool_local`: add match arms for `mux_simulate`, `mux_lease`, `screen_diff`,
   `screen_guard`, `action_guard`, `purchase_preflight` (and `screen_mask` if added). All call
   `agent_android_core` or kernel crates directly with `spawn_blocking` where CPU-bound; no device
   backend calls.
2. `try_dispatch_via_daemon`: extend the in-process lock-free list with `"mux_simulate" |
   "mux_lease" | "screen_diff" | "screen_guard" | "action_guard" | "purchase_preflight"` so
   read-only clients never forward to a control-enabled daemon.
3. `enforce_local_control_policy`: add `"mux_lease"` to the denied match when `operation` is
   `acquire|release|renew` (and `"mux_simulate"` is never denied). `screen_*`, `action_guard`,
   `purchase_preflight` stay read-only.
4. `call_tool`: after each call, record a redacted summary into a per-server bounded audit ring
   (`McpServer` field `safety_audit: Arc<Mutex<BoundedAuditRing>>`, capacity 512, monotonic
   `ActionSeq`/`MonotonicMs`); expose read-only via the new resource below. No raw params/text.
5. **Resources** (`resources.rs`): add
   `pub const MUX_STATUS_RESOURCE_URI: &str = "agent-android://mux/status";` and
   `pub const SAFETY_AUDIT_RESOURCE_URI: &str = "agent-android://safety/audit-ring";`
   `list_mcp_resources()` returns 3 definitions (live mirror + mux status + safety audit);
   `list_mcp_resource_templates()` remains the live mirror template (update tests expecting counts).
   `resources/read` handler in `server.rs` returns:
   - `agent-android://mux/status`: JSON with configured lease TTL, breaker snapshot (mock/empty
     when no state), and `ILUX_CORE_MODE`-derived lease authority name; never reads live ADB.
   - `agent-android://safety/audit-ring`: JSON array of redacted `AuditEntry` (`seq`,
     `timestamp_ms`, `message`) from the in-process ring; bounded by capacity.
6. Update all catalog-count assertions from 41/40 to 47/46 in `schema_compat.rs`, `schemas.rs`,
   `server.rs` tests, `crates/agent-android/src/bin/agent-android-mcp.rs` help text, and
   `crates/agent-android/README.crates.md` / `crates/agent-android-mcp/README.crates.md` only in
   final integration (Slice 5). Add `WorkflowGroup::Safety` suffixes for the new tools; the
   `every_catalog_tool_maps_explicitly_to_a_workflow_group` test will enforce it.

## 5. Exact Disjoint Phase 2 Parallel Slice Plan

**Rule:** each path below appears in exactly one owning slice. A slice MUST NOT edit another
slice's files. Shared contract is this ADR §2–§4. Root `Cargo.toml` is owned ONLY by Slice 0;
`Cargo.lock` is owned ONLY by Slice 5. No slice runs a full workspace build; scoped commands only.

### Slice 0 — Foundation (sequential prerequisite; `macbook`)

- **Owned (create/edit):**
  - `Cargo.toml` (root: add the four `[workspace.dependencies]` entries in §2.2; nothing else)
  - `crates/android-core-platform/Cargo.toml`
  - `crates/android-core-platform/src/lib.rs`
  - `crates/android-core-platform/src/normalize.rs`
  - `crates/android-core-platform/src/redaction.rs`
  - `crates/android-core-platform/src/policy.rs`
  - `crates/android-core-platform/src/audit.rs`
  - `crates/android-core-platform/tests/fitness_gates.rs`
  - `docs/architecture/ADR-001-android-core-platform.md`
  - `docs/architecture/ADR-002-android-execution-safety-kernel.md`
- **Forbidden:** every other path (including `crates/android-execution-kernel/**`,
  `crates/agent-android-*/**`, `crates/android-ilux-cutover/**`, `Cargo.lock`).
- **Inputs/outputs:** Port PR #7 `redaction.rs`/`policy.rs`/`audit.rs` and add §3 parity
  (provider tokens, standalone Bearer/Basic, `050*`, escaped/obs-fold JSON, Unicode keys,
  `api_key%3D`, strict idempotence, category markers). Add `normalize.rs` from PR #5's
  `normalize.rs` + PR #6's homoglyph/leetspeak folding. Emit `pub use` exports of §2.4.
  Import ADR-001/ADR-002 with the 3-line ADR-005 status header; include required tokens asserted
  by the static tests.
- **Verification:**
  - `cargo test -p android-core-platform --all-targets`
  - `cargo clippy -p android-core-platform --all-targets -- -D warnings`
  - `cargo test -p android-core-platform --test ilux_parity` (if split; else fitness_gates)
- **Estimated risk:** marker/format changes vs PR #7 tests; update PR #7 assertions to canonical
  markers and keep §3 vectors as the truth.

### Slice 1 — Execution kernel (`macbook` / parallel)

- **Owned:**
  - `crates/android-execution-kernel/Cargo.toml`
  - `crates/android-execution-kernel/src/lib.rs`
  - `crates/android-execution-kernel/src/purchase/mod.rs`
  - `crates/android-execution-kernel/src/purchase/amount.rs`
  - `crates/android-execution-kernel/src/purchase/policy.rs`
  - `crates/android-execution-kernel/src/purchase/idempotency.rs`
  - `crates/android-execution-kernel/src/purchase/ui.rs`
  - `crates/android-execution-kernel/src/purchase/guard.rs`
  - `crates/android-execution-kernel/src/purchase/attestation.rs`
  - `crates/android-execution-kernel/src/loop_breaker.rs`
  - `crates/android-execution-kernel/src/replay/{mod,action,sequence,policy,audit,guard}.rs`
  - `crates/android-execution-kernel/tests/{purchase_amount,purchase_policy,purchase_idempotency,purchase_ui,purchase_cli,purchase_attestation,loop_breaker,replay_adversarial,fitness_gates}.rs`
- **Forbidden:** `android-core-platform/**`, `agent-android-screen-diff/**`,
  `agent-android-adb-mux/**`, `android-ilux-cutover/**`, `agent-android-core/**`,
  `agent-android-mcp/**`, `agent-android/**`, root `Cargo.toml`, `Cargo.lock`, all docs.
- **Inputs:** `android-core-platform` via `[dependencies] android-core-platform.workspace = true`;
  frozen §2.4 APIs. Port PR #3 modules verbatim (adjust imports/paths only), PR #6's action/
  sequence/replay/guard + PR #8's `loop_breaker` (new-type masking via `Redactor`; keep metrics
  and verdict APIs), and PR #8 `purchase_gate.rs` as `purchase/attestation.rs` delegating arithmetic
  to `ExactWonGate` while preserving `PurchaseAttestation`/`PurchaseVerdict`/`digest`.
- **Outputs:** no CLI binary; library APIs only. `replay::policy` delegates to core-platform
  policy; `replay::audit` wraps `BoundedAuditRing`; `loop_breaker` is the sole loop engine.
- **Verification:**
  - `cargo test -p android-execution-kernel --all-targets`
  - `cargo clippy -p android-execution-kernel --all-targets -- -D warnings`
  - specific adversarial suites: `cargo test -p android-execution-kernel --test replay_adversarial --test loop_breaker --test purchase_amount`
- **Dependency:** Slice 0 merged first. If running concurrently in separate worktrees, rebase on
  Slice 0 before compiling.

### Slice 2 — Screen diff + guard (`macbook` / parallel)

- **Owned:**
  - `crates/agent-android-screen-diff/Cargo.toml`
  - `crates/agent-android-screen-diff/src/lib.rs`
  - `crates/agent-android-screen-diff/src/diff.rs`
  - `crates/agent-android-screen-diff/src/sha256.rs`
  - `crates/agent-android-screen-diff/src/guard.rs`
  - `crates/agent-android-screen-diff/tests/public_api.rs`
  - `crates/agent-android-screen-diff/tests/guard_parity.rs`
- **Forbidden:** everything else.
- **Inputs:** `android-core-platform.workspace = true`. Port PR #5 `diff.rs`+`sha256.rs` unchanged;
  rewrite `guard.rs` to map `AxTreeNode` text/labels/ids into `evaluate_screen_safety` and return
  the PR #5 `GuardVerdict`/`SensitiveCategory`/`HALT_HUMAN_REQUIRED` shapes; do NOT port
  `masking.rs` or `normalize.rs` (deleted). Keep `ScreenTreeDiff` test vectors.
- **Outputs:** `diff_screens`/`diff_trees`/`ScreenTreeDiff`, `SensitiveScreenGuard`,
  `GuardVerdict`, `HALT_HUMAN_REQUIRED`. Parity test checks `SensitiveScreenGuard::evaluate`
  agrees with `evaluate_screen_safety` on all PR #5 guard vectors and new homoglyph/leet vectors.
- **Verification:**
  - `cargo test -p agent-android-screen-diff --all-targets`
  - `cargo clippy -p agent-android-screen-diff --all-targets -- -D warnings`
  - `cargo test -p agent-android-screen-diff --test guard_parity --test public_api`

### Slice 3 — ADB mux (`macbook` / parallel)

- **Owned:**
  - `crates/agent-android-adb-mux/Cargo.toml`
  - `crates/agent-android-adb-mux/src/lib.rs`
  - `crates/agent-android-adb-mux/src/scheduler.rs`
  - `crates/agent-android-adb-mux/src/lease.rs`
  - `crates/agent-android-adb-mux/src/breaker.rs`
  - `crates/agent-android-adb-mux/src/audit.rs`
  - `crates/agent-android-adb-mux/src/json.rs`
  - `crates/agent-android-adb-mux/src/util.rs`
  - `crates/agent-android-adb-mux/tests/cli.rs`
  - `crates/agent-android-adb-mux/tests/lease_parity.rs`
- **Forbidden:** everything else. Do not add a `[[bin]]` (`main.rs` stays absent); CLI wiring is
  Slice 5.
- **Inputs:** `android-core-platform.workspace = true`. Port PR #4 `scheduler.rs`, `breaker.rs`,
  `lease.rs`, `json.rs`, `util.rs` unchanged in behavior; rewrite `audit.rs` `sanitize_content`
  and `sanitize_field` to call `Redactor` and emit canonical markers; keep `is_sensitive_field`,
  `AuditEntry`, `AuditLog`, `AuditResult`. Add `tests/lease_parity.rs` asserting every PR #8
  `AdbLockManager` invariant (DeviceBusy/UnauthorizedRelease/LeaseExpired/boundary/clock-regression/
  invalid inputs) against `AdbLeaseManager` with injected clock/PID probe, including symlink reject
  and stale reclaim. Also verify `0507-0000-1234`, cards, `api_key=...`, URL userinfo never appear
  in audit output.
- **Outputs:** library APIs of §2.4. No `f64` in library code; no `main.rs` bench rate. Keep
  offline simulation helpers available as library functions if Slice 5 needs them without a binary.
- **Verification:**
  - `cargo test -p agent-android-adb-mux --all-targets`
  - `cargo clippy -p agent-android-adb-mux --all-targets -- -D warnings`
  - `cargo test -p agent-android-adb-mux --test lease_parity`

### Slice 4 — Redaction delegation in ilux + core privacy (`macbook` / parallel)

- **Owned:**
  - `crates/android-ilux-cutover/Cargo.toml`
  - `crates/android-ilux-cutover/src/redaction.rs`
  - `crates/android-ilux-cutover/tests/extreme_v5_property_fuzz.rs` (static dep gate + parity)
  - `crates/agent-android-core/Cargo.toml`
  - `crates/agent-android-core/src/privacy.rs`
  - `crates/agent-android-core/tests/w5_uncovered_hardening.rs`
- **Forbidden:** all other files, root `Cargo.toml`, `Cargo.lock`. Do not touch
  `crates/agent-android-core/src/{lib.rs,service/**}`, `crates/agent-android-mcp/**`, or
  `crates/agent-android/**`.
- **Inputs:** `android-core-platform.workspace = true` added to `crates/android-ilux-cutover/Cargo.toml`;
  `crates/agent-android-core/Cargo.toml` adds `android-core-platform`, `android-execution-kernel`,
  `agent-android-screen-diff`, `agent-android-adb-mux` workspace deps (root entries from Slice 0
  are prerequisites; unused deps are left out of source until Slice 5). Replace
  `android-ilux-cutover/src/redaction.rs` body with a delegation wrapper:
  `pub fn redact(input: &str) -> Cow<'_, str>` calling `android_core_platform::redaction::Redactor`
  (zero-copy borrow when unchanged, fixed point when changed). Keep all public item names and
  `#![forbid(unsafe_code)]`; keep `cutover.rs`/`http_client.rs`/`runtime.rs` untouched. Update the
  static zero-deps gate in `extreme_v5_property_fuzz.rs` to permit solely the `android-core-platform`
  path dependency. In `privacy.rs`, replace `apply_canonical_ilux_redaction`'s call with the same
  canonical redactor (keep negative-cue order-ref protection intact). Update any exact-string
  assertions in `w5_uncovered_hardening.rs` only if marker/category output changes (vector meanings
  must not weaken).
- **Outputs:** a single redaction truth shared by ilux, core privacy, and kernel crates; all ilux
  R4/R5 tests unchanged and green.
- **Verification:**
  - `cargo test -p android-ilux-cutover --all-targets`
  - `cargo test -p agent-android-core --lib privacy`
  - `cargo test -p agent-android-core --test w5_uncovered_hardening`
  - `cargo clippy -p android-ilux-cutover -p agent-android-core --all-targets -- -D warnings`
- **Dependency:** Slice 0 first (same as Slices 1–3). Note: `agent-android-core` test target compiles
  core, which also depends on `protocol`/`vision`/`ilux`; no live device is touched by these tests.

### Slice 5 — Final integration (`macbook` + Windows check on `home1`)

- **Owned (edit only; no kernel files):**
  - `Cargo.lock`
  - `crates/agent-android-core/src/lib.rs`
  - `crates/agent-android-core/src/service/mod.rs` + `crates/agent-android-core/src/service/act.rs`
    / `act_device.rs` only for explicit mux/purchase/guard hooks (prefer thin adapter functions)
  - `crates/agent-android-mcp/Cargo.toml`
  - `crates/agent-android-mcp/src/{lib.rs,schemas.rs,server.rs,resources.rs,workflows.rs,schema_compat.rs}`
  - `crates/agent-android/Cargo.toml`
  - `crates/agent-android/src/main.rs`
  - `crates/agent-android/src/commands/{mod.rs,mux_cli.rs,screen_cli.rs,guard_cli.rs,purchase_cli.rs}`
  - `crates/agent-android/src/bin/agent-android-mcp.rs` (help text/tool count)
  - `crates/agent-android/tests/{mux_cli_e2e,screen_cli_e2e,guard_cli_e2e,purchase_cli_e2e}.rs`
  - `crates/agent-android/README.crates.md`, `crates/agent-android-mcp/README.crates.md`,
    `README.md` (tool count + feature bullets only)
  - `crates/agent-android-core/tests/ilux_live_wiring_e2e.rs` (only if report shape changes; likely
    unchanged)
- **Forbidden:** all kernel crate source/tests, `android-core-platform/**`,
  `agent-android-screen-diff/**`, `agent-android-adb-mux/**`, `android-execution-kernel/**`,
  `crates/android-ilux-cutover/**`, `crates/agent-android-core/Cargo.toml` (owned by Slice 4).
- **Inputs:** all Slice 0–4 APIs + §4 CLI/MCP contract. Add `android-core-platform`,
  `android-execution-kernel`, `agent-android-screen-diff`, `agent-android-adb-mux` workspace deps
  to `agent-android-mcp/Cargo.toml` and `agent-android/Cargo.toml` as needed
  (`agent-android-core/Cargo.toml` is prepared by Slice 4).
  Implement CLI/MCP wiring, the mock/offline adapters, and `CONTROL_DISABLED` gates. Do **not**
  touch `crates/android-ilux-cutover/src/{cutover,http_client,runtime}.rs` (keep primary authority
  intact); any primary lease routing uses existing `ilux_cutover` APIs and fails closed.
- **Verification (scoped; run after all edits):**
  - `cargo test -p agent-android-core --test w5_uncovered_hardening --test ilux_live_wiring_e2e`
  - `cargo test -p agent-android-mcp --lib` (or `cargo test -p agent-android-mcp` if compile-time
    bounded; includes catalog/resource assertions)
  - `cargo test -p agent-android --test ilux_cli_e2e --test mux_cli_e2e --test screen_cli_e2e --test guard_cli_e2e --test purchase_cli_e2e`
  - `cargo test -p agent-android-core --lib policy --lib privacy`
  - `cargo clippy -p agent-android-core -p agent-android-mcp -p agent-android --all-targets -- -D warnings`
  - `cargo test -p agent-android --bin agent-android -- --list` (sanity, fast) or a new clap parse test
    for new subcommands; no real ADB.
- **Windows note:** all kernel crates are `std`-only and have no `#[cfg(unix)]` production paths
  except `adb-mux::lease::default_pid_alive` (has `#[cfg(not(unix))] { true }` fail-closed true and
  `#[cfg(unix)]` kill probe) and `#[cfg(unix)]` symlink test; no `objc2` is pulled by kernels.
  `agent-android-vision` compiles on Windows without `objc2` (target-gated macOS deps); Apple Vision
  OCR falls back to Tesseract/ONNX. `agent-android-core` has Windows named-pipe IPC and
  `anti_self_approval` Windows CIM branch; `secrets` OS keychain returns `SECRET_DENIED` on Windows
  (unchanged). `agent-android/build.rs` sets an 8 MiB Windows stack and CLI argv parsing uses a
  16 MiB helper thread. No Windows target is installed on this `macbook`, so Windows compilation
  must be run on `home1` (`rustup target add x86_64-pc-windows-msvc` or GNU toolchain as configured).

## 6. Pre-Implementation Audit Findings & Constraints

### 6.1 Verified facts (read-only audit)

- `origin/main` = `fbd34485f84efa2475d7bdbf3a48ef35c8ad6e46` (latest at audit time; includes
  #16 `ba78d91`, #17 `afb61cd`, #18 `fbd3448`). Working branch `feat/consolidate-pr3-pr9` was
  created at that commit; its only commit in Phase 1 is this ADR.
- All PRs #3–#9 fork from `887e467` and merge cleanly into `main` (`git merge-tree` clean for
  every pair). None changes root `Cargo.toml`, root `Cargo.lock`, or existing crates.
- PR #9's tree under `crates/android-core-platform` and
  `docs/architecture/ADR-001-android-core-platform.md` is byte-identical to PR #7; its
  `crates/android-execution-kernel` and `ADR-002` are byte-identical to PR #8. PR #9 adds no
  unique file. It is a superseded duplicate.
- Nested workspace / lock hazard: PR #6 ships `crates/android-action-replay-guard/Cargo.lock`
  (must not be imported); PR #3's README still claims a standalone `[workspace]`, but its current
  `Cargo.toml` has no `[workspace]` (removed in commit `54bf10d`); PR #7/#9 and PR #8 have no
  nested workspace. PR #4 has no `[workspace]` and no lockfile. PR #5 inherits workspace metadata.
- Editions / rust-version:
  - root workspace: edition `2024`, resolver 2, `members = ["crates/*"]`, rustc `1.100.1` (host
    `cargo 1.100.1`, `rustc 1.100.1`).
  - PR #3: edition 2021; PR #4: edition 2021; PR #5: workspace edition 2024; PR #6: edition 2024;
    PR #7/#9: edition 2021 + `rust-version = "1.88"`; PR #8: edition 2024 + `rust-version = "1.88"`;
    `android-ilux-cutover`: edition 2021, `version = "0.1.0"`, `publish = false`.
  - All compile on rustc 1.100.1 (features used: `Option::is_none_or` 1.82,
    `is_multiple_of` 1.87, let-chains — `edition = "2021"` crates do not use let-chains in
    production; `adb-mux` uses `is_none_or` and `is_multiple_of`, both available in 1.100.1).
  - Consolidation standardizes new crates to edition `2024` and keeps `rust-version = "1.88"` only
    where tests/docs require it; root has no `rust-version` currently.
- Zero external dependencies: confirmed `[dependencies]` empty/absent for all PR crates except
  PR #7/#9 `[dependencies]` empty. PR #3/#4/#5/#6/#7/#8/#9 are MIT, `#![forbid(unsafe_code)]`,
  `publish = false` except PR #6 lacks `publish`/`[lints] workspace = true` and only has
  `[dependencies]` (it inherits workspace by glob; set `publish = false` and lints in canonical
  manifest). PR #4 `main.rs` has one `f64` for `tasks_per_sec` (only in its binary, deleted in
  consolidation). No crate uses `unsafe` in production.
- `crates/agent-android-vision/Cargo.toml` gates `objc2`, `objc2-foundation`, `objc2-vision` under
  `[target.'cfg(target_os = "macos")'.dependencies]`; `ocr::extract_macos_vision` is
  `#[cfg(target_os = "macos")]`. Vision lib is `#![cfg_attr(not(target_os = "macos"),
  forbid(unsafe_code))]` / `#![cfg_attr(target_os = "macos", deny(unsafe_code))]` (Apple Vision
  call carries a scoped allowance). Other platform gates: `ipc.rs` Windows named pipes, `anti_self_approval`
  Linux/macOS/Windows branches, `secrets.rs` macOS `security` / Linux `secret-tool` with
  `SECRET_DENIED` fallback, `agent-android/build.rs` Windows stack link args, `parse_cli_args`
  16 MiB stack thread. No Windows target installed on this `macbook` (`rustup target list
  --installed`: `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`,
  `aarch64-linux-android`, `wasm32-unknown-unknown`, `x86_64-linux-android`).
- No full workspace build was run in Phase 1. `cargo metadata --no-deps` confirms the six current
  workspace members (`agent-android`, `agent-android-core`, `agent-android-mcp`,
  `agent-android-protocol`, `agent-android-vision`, `android-ilux-cutover`). `crates/agent-android`
  is expected to compile on macOS from manifest/cfg inspection (objc2 target-gated); the Windows
  check is deferred to `home1`.

### 6.2 Existing `main` behavior that must remain wired

- `ControlPolicy` (`crates/agent-android-core/src/policy.rs`): read-only default
  (`allow_control=false` → `CONTROL_DISABLED`, exit `3`), `strict_block` hard-blocks sensitive
  packages, `evaluate_risky_action_gate` monotonic risk ladder, `BLOCKED_SENSITIVE_APP`,
  `IRREVERSIBLE_ACTION_BLOCKED`, `OUT_OF_SCOPE_APP`.
- `android-ilux-cutover` (`#16`–`#18`): strict `050*` `safe_phone` validation; private
  `Redactor` parity vectors; `RequestId::new` scrubbing (control-bearing IDs rejected; chained
  secrets masked); `ILUX_CORE_MODE=off|shadow|primary` fail-closed authority; primary ADB lease
  receipt `ilux_lease.json` (`0600`) and `WRONG_AUTHORITY` release guard.
- `agent-android-core::ilux_cutover` + `AndroidClient::control_lock_op` +
  `agent-android ilux`: keep unchanged; new mux/purchase commands must not bypass them.
- `estop`, `control_lock`, `anti_self_approval`, `approval` (passkey/ES256), `quarantine`,
  `privacy` pseudonym store, `fill_secret`, `wait_auth`, and README's read-only/`--allow-control`
  contract are untouched except where this ADR delegates redaction.

## 7. Consequences & Rollout

- **Positive:** one redaction truth (parity with #16–#18), one screen policy, one purchase
  arithmetic, one loop engine, one ADB lease authority; four small std-only kernel crates with
  no external dependency growth; PR #3–#9 intent preserved; PR #9 closed as superseded.
- **Tradeoffs:** legacy marker strings (`[MASKED]`, `[MASKED:*]`, `[REDACTED_RRN]`) disappear;
  existing PR tests that assert exact markers or Luhn/RRN-validity preservation must be updated to
  canonical behavior (never weakened: stricter masking increases coverage). `agent-android-adb-mux`
  loses its standalone binary; behavior is exposed via `agent-android mux`. `android-ilux-cutover`
  gains a path dependency on `android-core-platform` (still zero external crates).
- **Safety:** the consolidation never adds a new path that can click/pay, never weakens
  `--allow-control`/`--strict-block`/`CONTROL_DISABLED`, never bypasses `ILUX_CORE_MODE=primary`
  lease authority, and never logs raw PII/secrets (`050*`, cards, phones, RRN, credentials).
- **Rollout:** Slice 0 → Slices 1–4 in parallel → Slice 5 integration → re-run all scoped checks on
  `macbook`, then Windows compile/test on `home1` for `agent-android-core`, kernels, and
  `agent-android` (no live device required; use `--mock` and temp dirs). Only then open the single
  consolidated Draft PR from `feat/consolidate-pr3-pr9`; do not merge to `main` or touch #3–#9
  without coordinator approval.

## 8. Phase 1 Safety Attestation

- Repository: public `laerad777/agent-android` only, worktree
  `/Users/mose/orca/workspaces/agent-android/aa-pr3-9-design`.
- No parent checkout touched; `origin/main` unchanged; PRs #3–#9 untouched; no PR opened/edited.
- No `~/.config/agent-android/*` access, no live Android device (G7/S21+/S8), no real SMS/KakaoTalk/PII,
  no `adb` command executed; all fixtures/tests above are synthetic or temp-dir based.
- Phase 1 writes only this document; code changes begin in Phase 2 under the slice ownership above.
