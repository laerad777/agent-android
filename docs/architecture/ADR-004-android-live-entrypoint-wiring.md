# ADR-004: Wire `android-ilux-cutover` into `agent-android` Live Runtime & CLI Entrypoints

**Status:** Accepted (default `ILUX_CORE_MODE=off`; 100% zero behavior change until explicitly enabled).

**Builds on:** [ADR-003](./ADR-003-ilux-rust-core-purchase-cutover.md)

## Context

`crates/android-ilux-cutover` provides a dependency-free, `#![forbid(unsafe_code)]`, float-free synchronous Rust adapter for `phone_purchase.evaluate_gate` and `storage.{acquire,release}_lease` over loopback HTTP/1.1 (`X-Ilux-Schema-Version: 1`). Prior to this ADR, the crate existed in the workspace but was not wired into `agent-android-core` or the `agent-android` CLI binary.

## Boundary

This wiring introduces three strict, explicit layers while keeping `crates/android-ilux-cutover` 100% free of third-party crates, `unsafe` code, and floating-point arithmetic (`f32`/`f64`):

1. **`android_ilux_cutover::runtime` (Env-Configured Runtime Facade):**
   - Reads environment variables deterministically (with a pure lookup hook for parallel testing):
     - `ILUX_CORE_MODE`: `off` (default when unset/empty), `shadow`, or `primary`. Any other value fails closed (`RuntimeConfigError::InvalidMode`).
     - `ILUX_CORE_ADDR`: numeric loopback `SocketAddr` (default `127.0.0.1:18790`). Non-loopback, port `0`, or DNS hostnames fail closed (`ClientError::NonLoopback` / `InvalidEndpoint` / `InvalidAddr`).
     - `ILUX_CORE_TIMEOUT_MS`: positive integer milliseconds (default `2000`). Zero, negative, overflow, or non-integer values fail closed (`RuntimeConfigError::InvalidTimeout`).
     - `ILUX_CORE_LEASE_CONTRACT`: `main` (default, matching `ilux-core-server` v1) or `specified`.
   - When `ILUX_CORE_MODE` is unset or `off`, `IluxRuntime::from_env()` constructs an `Off` runtime with zero network I/O and zero behavior change for existing callers.
   - Exposes `PurchaseCutoverRouter`, `AdbLeaseCutoverRouter`, `/healthz` probing, and `local_evaluate_purchase_gate` (exact integer `i64` WON equality, assigned buyer set `reflexion | reflex777 | lgdirect | jiyoung_c`, required attestation fields, default card `naver_pay_line_friends_shinhan_9905` with optional `exact_amount_card_override`).

2. **`agent_android_core::ilux_cutover` + `AndroidClient::control_lock_op` (Production Runtime Wiring):**
   - `AndroidClient` resolves `IluxRuntime` from environment variables on construction (overridable via `AndroidClient::with_ilux_runtime` for deterministic testing).
   - **ADB lock authority (`AndroidClient::control_lock_op` / `agent-android lock acquire|release`):**
     - `off`: 100% unchanged local `ControlLock` (`fs2` gate + `lease.json` + monotonic local epoch); zero TCP calls.
     - `shadow`: local `ControlLock` only (per ADR-003, never issues shadow mutating lease writes to `ilux-core-server`); zero TCP calls for lock mutations.
     - `primary`: `ilux-core-server` is the sole ADB lease authority for key `adb:<serial>`.
       - `acquire` calls `storage.acquire_lease` via `AdbLeaseCutoverRouter`. On success, it returns the server-minted positive `fencing_token` as `control_epoch` and persists a `0600` cross-process lease receipt (`ilux_lease.json`, containing `serial`, `owner`, `owner_hash`, `fencing_token`, `expires_at_ms`, `endpoint`, `lease_contract`) so a subsequent CLI invocation (`agent-android lock release`) can release the exact token.
       - `Busy`, `Unavailable`, `Timeout`, `SchemaConflict`, `Protocol`, `Expired`, and config errors **fail closed** (`CONTROL_LOCKED` / `ILUX_LEASE_UNAVAILABLE` / `ILUX_CONFIG_INVALID`) and **never** fall back to local locking.
       - `release` verifies caller session ownership and exact authority match (`endpoint` + `lease_contract`) before calling `storage.release_lease` with the exact `(lease_key, fencing_token)`. Attempting to release a local lease or a lease minted by another authority fails closed (`WRONG_AUTHORITY`).
   - **Purchase gate evaluation (`AndroidClient::evaluate_purchase_gate`):**
     - Routes through `PurchaseCutoverRouter` using the configured `IluxRuntime` (`off`: local only, 0 TCP; `shadow`: local authoritative + remote comparison & redacted audit; `primary`: ilux authoritative + local exact-won/assigned-buyer boundary assertion, fail closed on any error).

3. **`agent-android ilux` CLI Subcommand (`crates/agent-android/src/commands/ilux.rs`):**
   - `agent-android ilux status [--probe]`: displays effective env config and optional `/healthz` status.
   - `agent-android ilux purchase-gate --intent-json <JSON|@path> --proof-json <JSON|@path> [--request-id <id>]`: evaluates a checkout proof against trusted intent via `IluxRuntime`, prints structured JSON with redacted audit line, and exits `0` on allow or `EXIT_POLICY` (`3`) on block.
   - `agent-android ilux lease <acquire|release>`: direct env-configured ADB lease operation (`--serial`, `--owner`, `--ttl-ms`, `--fencing-token`, `--request-id`) for scripts and verification harnesses.

## Safety & Audit Invariants

- **Never clicks payment buttons:** `evaluate_purchase_gate` is a pure snapshot gate decision; the caller remains responsible for durable order claim and UI execution.
- **No floats on money or tokens:** All WON amounts are exact `i64` integers (`±1원` always blocks with `AmountMismatch`). All fencing tokens are `NonZeroU64`.
- **Loopback-only transport:** Non-loopback `ILUX_CORE_ADDR` is rejected before opening any socket.
- **Strict redaction:** Correlation IDs pass through `RequestId::new` (`android_ilux_cutover::redaction::redact`); addresses, phone numbers, RRNs, cards, named secrets, and raw server error messages are never emitted to audit logs or CLI error strings while standalone `5-4-4` waybills are preserved.

## Rollout & Rollback

1. Deploy with `ILUX_CORE_MODE` unset or `off` (verified zero behavior change).
2. Enable `ILUX_CORE_MODE=shadow` (`ILUX_CORE_ADDR=127.0.0.1:18790`) to observe purchase gate `Agreed` / `Drift` / `Unavailable` audits without changing local authority or mutating remote leases.
3. Verify live `ilux-core-server` WAL persistence and clean shutdown, drain active local locks, then switch to `ILUX_CORE_MODE=primary`.
4. To roll back, drain active remote leases (`agent-android lock release`), then set `ILUX_CORE_MODE=off`.
