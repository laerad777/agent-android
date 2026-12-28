> Imported from PR #7 by ADR-005; implementation lives in `crates/android-core-platform`;
> markers and masking follow ADR-005 §3.
>

# ADR-001: Android Core Platform — Fail-Closed Safety, Redaction, and Audit Invariants

- Status: Accepted (M1, Phase 2)
- Scope: `crates/android-core-platform` (std-only, zero external dependencies)
- Date: 2026-12-18

## Context

`agent-android` drives real Android devices on behalf of a user. A misclassified
payment, OTP, PIN, or biometric screen can move money or leak credentials, and
an audit trail that stores raw UI text can itself become a PII/secret leak.
The platform crate therefore defines three shared, std-only primitives that
future M1 crates build on:

1. fail-closed screen safety evaluation,
2. deterministic PII/secret redaction,
3. a bounded, monotonic, always-redacted audit ring.

## Decision

### 1. Fail-closed sensitive screen policy

`evaluate_screen_safety(package, activity, texts) -> ScreenSafetyVerdict`
returns either `Allow` or `HaltHumanRequired(Reason)`. Any recognized signal
halts automation and requires a human decision; there is no "best effort"
continuation path.

Sensitive categories:

- Payment and transfer flows (결제, 송금, 이체, payment, transfer, pay).
- Credential entry (비밀번호, PIN, password, passcode, 간편비밀번호).
- OTP and verification codes (OTP, 인증번호, 인증, verification, 2FA/MFA).
- Card and security credentials (보안카드, 보안코드).
- Biometric prompts (생체인증, 지문, 홍채, 얼굴인식, biometric, fingerprint).
- Korean financial, card, and authentication packages, including
  `com.kakaobank.*`, `com.shinhan.*`, `com.kbcard.*`,
  `com.samsung.android.spay`, and PASS-family packages. `com.nhn.android.search`
  is shared with search, so it halts on payment/transfer activity or text.

Before matching, input text is normalized so evasion does not bypass the
policy:

- Invisible characters are stripped (ZWSP, ZWNJ, ZWJ, BOM, bidi controls,
  soft hyphen, variation selectors).
- Fullwidth ASCII and ideographic space are folded to ASCII.
- Unicode homoglyphs (Cyrillic, Greek, and common lookalikes) are mapped to
  their Latin counterparts.
- Text is lowercased, leetspeak digits are folded, and tokens are split at
  script boundaries. Short keywords such as `pin`, `otp`, and `pay` match only
  whole tokens or runs of single-letter tokens, so `P I N`, `P.I.N`, `P1N`,
  `0TP`, and `pіn` halt while ordinary words such as `shipping` do not.

### 2. PII and secret redaction with 5-4-4 preservation

`Redactor::redact(&str) -> String` replaces every sensitive span with
`[REDACTED]`. `Redacted<T>` wraps values that have passed through the redactor.
Detection is span-based over the original input: overlapping spans merge, and
untouched bytes are preserved exactly.

Masked classes:

- Korean RRN with any of 11 separators:
  `-`, `–`, `—`, `~`, `〜`, `～`, `∼`, `˜`, `.`, space, and NBSP.
- Card numbers (13–19 digits, grouped `4-4-4-4`, `4-6-5`, or contiguous).
- Phone numbers (Korean mobile/landline and `+` international forms).
- 4–8 digit OTP codes when line context names OTP, auth code, passcode, PIN,
  or verification code.
- Headers: `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key:` and
  `X-Api-Key=`/`api_key=`.
- JSON fields named `password`, `token`, `api_key`, and related secret keys.
- URL userinfo: `postgresql://u:hunter2@localhost/db` becomes
  `postgresql://[REDACTED]@localhost/db`.

Korean 5-4-4 postal codes (`60249-9434-7809`) are not card numbers and are
preserved verbatim, including when they trail a mounted header on the same
line:

- `Cookie: a=1; b=2 60249-9434-7809` → `Cookie: [REDACTED] 60249-9434-7809`
- `Authorization: Bearer tok 60249-9434-7809` →
  `Authorization: [REDACTED] 60249-9434-7809`

When a 5-4-4 value is explicitly assigned to a secret key
(`api_key=60249-9434-7809`), it is a secret and becomes
`api_key=[REDACTED]` with no stray delimiter.

### 3. Bounded audit ring and monotonic invariants

- `ActionSeq(u64)` must strictly increase. Equal or lower values are rejected
  fail-closed with `AuditError::NonMonotonicSequence`.
- `MonotonicMs(u64)` must be non-decreasing. Backwards timestamps are rejected
  fail-closed with `AuditError::NonMonotonicTimestamp`.
- `BoundedAuditRing` has a fixed capacity, stores entries in a `VecDeque`, and
  evicts the oldest entry FIFO when full. It uses iterative operations only;
  there is no deep recursion.
- Every message passes through `Redactor` before storage, so stored entries
  never contain raw PII or secrets.
- A rejected push leaves entries and watermarks untouched.

## Consequences

- All M1 crates can share one policy and redaction implementation with no
  dependency graph growth.
- False positives halt for human review rather than executing a risky action.
- Redaction is deterministic and testable against adversarial Unicode input.
- The crate forbids unsafe code (`#![forbid(unsafe_code)]`), depends only on
  `std`, and compiles on Rust 1.88.
- No existing workspace file is modified; the crate is an additive workspace
  member discovered by `members = ["crates/*"]`.
