# agent-android-purchase-guard

Zero-dependency (`std`-only, edition 2021) Rust crate for Android phone
restock purchase preflight and Android Accessibility UI triage.

Standalone workspace (`[workspace]` in this crate) so it never changes the
root `agent-android` workspace or lockfile.

## Invariants

- **Exact-won gate (`ExactWonGate`)**: settlement-sheet target (base amount +
  `모델 : 금액` corrections) versus `ui_pay_button_after_card_discount_won`.
  Both overpayment (`>`) and underpayment (`<`) by even 1 won return
  `BLOCK_AMOUNT_MISMATCH`. Card instant discounts use exact `i128` math:
  basis points floored to whole won (`price * bp / 10_000`), fixed discounts,
  maximum discount cap, and inclusive minimum-spend threshold. No `f64`.
- **Buyer policy (`BuyerPolicy`)**: configurable
  `(buyer_id, allowed_device_serial, required_card_last4,
  required_card_label)` table. Built-in presets: owner IDs (`owner`,
  `owner_main`) require card label `현대카드` and last 4 `9905`; sub IDs
  (`sub`, `sub_id`) require device serial `sub-device-001`. Unknown accounts,
  device/card mismatches, unchecked 안심번호, quantity/option mismatches, and
  missing required fields are fail-closed `DENY_*`.
- **Idempotency (`IdempotencyLedger`)**: one-shot lock keyed by
  `(campaign_id, buyer_id, sku_option, line_seq)`. In-progress and paid lines
  are blocked; only explicitly failed lines can be retried (attempt counter
  increments).
- **UI triage (`UiScreenClassifier`)**: zero-copy slice scan of Android
  accessibility XML or plain node streams. Classifies `PRODUCT_PAGE`,
  `OPTION_SELECTOR`, `CART`, `ORDER_FORM`, `PAYMENT_SHEET`,
  `CAPTCHA_OR_AUTH_BLOCK`, `SOLD_OUT`, `ORDER_COMPLETE`, `UNKNOWN`, and
  extracts pay-button amount, card label, card last-4, and 안심번호 checked
  state. CAPTCHA/biometric/password screens return `HALT_HUMAN_REQUIRED`
  immediately and never attempt to bypass authentication.

## Input formats

### Accessibility XML

Standard `uiautomator dump` nodes:

```xml
<hierarchy>
  <node text="결제수단" resource-id="com.shop:id/payment_title" />
  <node text="현대카드" content-desc="현대카드 9905" selected="true" />
  <node text="안심번호 동의" resource-id="com.shop:id/agree_safe_number" checked="true" />
  <node text="결제하기 1,234,500원" resource-id="com.shop:id/pay_button" />
</hierarchy>
```

Attributes read zero-copy: `text`, `content-desc`, `resource-id`, `checked`,
`selected`.

### Plain node stream

One node per line; optional tab-separated fields:

```text
text<TAB>content-desc<TAB>id=resource_id<TAB>checked=true|false<TAB>selected=true|false
```

Example:

```text
결제수단
현대카드	현대카드 9905	selected=true
안심번호 동의	checked=true
결제하기 1,234,500원
```

### Settlement sheet

```text
# comments and blank lines ignored
기본금액 : 1,299,000원
S26 : 990,000원
S26 Ultra : 1,150,000원
```

Base labels: `기본`, `기본금액`, `기본 금액`, `기본가`, `base`. Duplicate
base/model entries, malformed grouping, and non-positive amounts fail.

### Policy table

```text
# buyer_id|allowed_device_serial|required_card_last4|required_card_label
owner|*|9905|현대카드
sub|sub-device-001|*|*
```

`*` leaves a field unconstrained. Invalid last-4 (must be 4 ASCII digits),
empty IDs/fields, duplicate buyers, and malformed lines fail configuration.

## CLI

```sh
# Preflight attestation (exit 0 = ALLOW, 2 = blocked/denied)
purchase-guard attest \
  --settlement-file settlement.txt --model S26 \
  --ui-pay-won 1,150,000 \
  --listed-won 1,350,000 --discount-bp 1500 --discount-max 100000 \
  --buyer-id owner --device-serial device-1 \
  --card-last4 9905 --card-label 현대카드 --safe-number-checked \
  --quantity 1 --expected-quantity 1 \
  --option "S26 256GB" --expected-option "S26 256GB" \
  --campaign-id campaign-1 --sku-option "S26 256GB" --line-seq 1 \
  --ledger ledger.tsv

# UI classification (exit 0; --strict-exit returns 3 on HALT_HUMAN_REQUIRED)
purchase-guard classify-ui --file screen.xml
purchase-guard classify-ui --file - --format plain --strict-exit

# Benchmark: 100,000 UI nodes + 50,000 preflights by default
purchase-guard bench
```

`attest` evaluates layers in order: exact-won gate → buyer policy →
idempotency reservation. Lines are reserved only on `ALLOW`; when `--ledger`
is given, allowed reservations are persisted atomically (`ledger.tsv.tmp` →
rename) as `<campaign>\t<buyer>\t<sku>\t<seq>\t<STATE>\t<attempts>`.

## Verification

```sh
cargo test
cargo test --release
cargo clippy --all-targets -- -D warnings
rustfmt --edition 2021 --check src/*.rs tests/*.rs
cargo build --release
./target/release/purchase-guard bench
```
