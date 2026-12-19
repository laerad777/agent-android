# ADR-003: Cut over Android purchase evaluation and ADB leases to the ilux Rust core

**Status:** Accepted for the adapter; production remains `off` until its callers are migrated.

## Boundary

`android-ilux-cutover` is an additive, dependency-free synchronous Rust crate. It does not click a payment button, submit an order, start ADB, or change the existing Android executables. The caller supplies trusted purchase intent independently of the observed checkout proof, keeps its durable order claim and reconciliation at the payment boundary, and gates ADB work on a live lease. A successful `evaluate_gate` is a snapshot evaluation, not a durable order claim or permission to replay a click.

| Mode | Purchase evaluation | ADB lease authority |
| --- | --- | --- |
| `off` (default) | Local result; no network | Local; no network |
| `shadow` | Local result remains authoritative. Compare pass/block and known block reasons with ilux; report agreement, drift, or unavailable separately. | Local only. Acquire/release mutate lease state and v1 has no non-mutating lease probe; do not issue shadow writes. |
| `primary` | ilux is authoritative; only a correlated v1 success with `passed:true` can pass. Exact integer WON and assigned buyer are checked before accepting a remote pass. Any difference, including ±1 won, is blocked. Timeout, health/schema/protocol failure and RPC errors never fall back to local. | ilux only. Busy, unavailable, expired, malformed, or stale-token responses fail closed. No local fallback or automatic retry. |

Drain in-flight ADB work and release leases before switching authority (`off`/`shadow` ↔ `primary`); never present a token minted by one authority to the other. Build keys as `adb:<serial>`, keep the owner and positive fencing token with the granted lease, and supply the exact key/token on release. The boundary controlling ADB operations must enforce fencing (a lease receipt alone cannot stop an already-running process). For a release/acquire timeout, reconcile ownership or let the lease expire rather than assuming the operation did not commit.

## RPC and transport

Use a numeric loopback socket address (IPv4 loopback or `::1`), HTTP/1.1, one request per connection, `Content-Length` framing, bounded messages, and one deadline across connect/write/read. No DNS, proxy, redirect, chunked encoding, or retry. `GET /healthz` returns `200` with `ok:true`, `schema_version:1`, `status:"healthy"`; this liveness check does not prove persistence is ready. `POST /rpc` carries `Content-Type: application/json`, `X-Ilux-Schema-Version: 1`, and an optional scrubbed `X-Request-Id`. `409` is a schema conflict. The JSON RPC `id` is a 1–9 digit ASCII string echoed by the server; one fixed ID suffices because each connection carries only one call and responses must match it. An echoed schema header, when present, must match v1.

`phone_purchase.evaluate_gate` takes `intent` (`order_key`, `buyer_id`, `product: {model_key,name}`, `option_color`, `quantity`, `random_address`, `safe_phone`, `target_amount_won`; optional explicit `exact_amount_card_override`) and `proof` (`buyer_id`, `product`, `option_color`, `quantity`, `address`, `safe_phone`, `button_amount_won`, `card`). The result is `{ "passed": true }` or `ok:false` with a policy error such as `amount_mismatch` or `unassigned_buyer`. Amounts are integers; no tolerance, rounding, or subtraction is used.

The two v1 lease shapes are not interchangeable:

- **`Main` (default):** The [merged ilux #50 implementation](https://github.com/laerad777/ilux/blob/b2fc040e8db4387913368573f1a0f913642f5d31/core/crates/core-server/src/storage.rs#L105-L144) acquires with `lease_key`, `owner`, `lease_ms`; it uses the server clock. It returns `outcome: "Acquired"` with `fencing_token` and `expires_at_ms`, or `outcome: "Busy"`. Release uses `lease_key` and `fencing_token`, and returns `outcome: "Released"`; the server enforces token liveness.
- **`Specified`:** For a deployment exposing the requested cutover contract, acquire with `lease_key`, `owner`, `now_ms`, `ttl_ms`; require a positive `fencing_token` and live `expires_at_ms`. Release with `lease_key`, `owner`, `fencing_token`; require `released:true`. `released:false` is not success.

Select the lease contract before deployment. The transport never probes by retrying a mutation with the other shape. Both use schema header `1`, which does not distinguish the lease dialects.

## Audit

Emit one structured outcome per routed operation. Keep request payloads, addresses, phone numbers, remote response bodies and remote messages out of audit and errors. Only scrubbed correlation text leaves the client as `X-Request-Id` and is included in the audit line. Mask compact and separated RRNs, named secrets (including nested JSON values), and credentials. Preserve a standalone `5-4-4` waybill, including when it is separate trailing context on a Cookie or Authorization line; never preserve it when it is the credential or inside a credential value. Refuse multiline/control-bearing request IDs before they reach headers or audit.

Roll out purchase in `shadow` to inspect decision drift and service failures, then enable `primary` only after a fenced ADB consumer and a persistence-enabled ilux deployment have been verified. Roll back by draining leases first, then selecting `off`.
