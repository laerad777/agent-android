> Imported from PR #8 by ADR-005; implementation lives in `crates/android-execution-kernel`;
> markers and masking follow ADR-005 §3.
>

# ADR-002: Android Execution Safety Kernel — Exact Payment Gate, ADB Lease Lock, Loop Breaker, and PII-Safe Audit

- Status: Proposed (M2)
- Scope: `crates/android-execution-kernel` (`std`-only, zero external dependencies, `#![forbid(unsafe_code)]`)
- Date: 2026-12-18
- Related: ADR-001 (`android-core-platform` fail-closed policy, redaction, audit ring)

## Context

`agent-android`이 사람 대신 실제 폰을 조작할 때, 사고는 "동작 실패"가 아니라
"의도하지 않은 결제·충돌·무한루프·개인정보 유출"로 발생한다. 이 커널은 UI 자동화
레이어 위에서 실행 직전에 거는 마지막 방어선이며, 외부 crate와 `unsafe` 없이
결정적(deterministic)으로 동작해야 한다.

대표 위험 시나리오:

1. **이루리방 재고구매 1원 결제 사고** — 장바구니/옵션/쿠폰/배송비 계산 차이로 결제
   버튼 금액이 견적 금액과 1원이라도 달라지는 경우, 또는 자동화가 "더 싸게" 최적화해
   다른 금액을 결제하는 경우.
2. **공유 ADB 단말 동시충돌** — S21+ `R3CR409R71J` 같은 USB/LAN ADB 단말을 두 워커가
   동시에 조작해 탭/입력이 섞이고, 한 워커가 결제·인증 화면을 다른 워커 입력으로
   오염시키는 경우.
3. **액션 무한루프 / 진동** — 같은 버튼을 계속 누르거나 A-B-A-B 화면을 왕복하며
   스팸 주문·잠금·배터리 소모·타임아웃을 만드는 경우.
4. **민감화면·PII 유출** — 로그/감사 메시지에 주민등록번호(RRN), 카드번호, 쿠키,
   Authorization 토큰, `api_key`, URL userinfo, JSON 비밀 필드가 그대로 남거나 발송
   요청에 실리는 경우.

## Decision

### 1. 정확일치 결제 사전검증 게이트 (`purchase_gate`)

`evaluate_purchase_payment(&PurchaseAttestation) -> PurchaseVerdict` 는 결제 버튼을
누르기 직전 체크아웃 UI에서 수집한 attestation을 fail-closed로 판정한다.

- `buyer_id` 가 비어 있거나 `assigned_ids` 에 정확히 포함되지 않으면
  `BlockUnassignedBuyer`.
- `qty == 0` 이면 `BlockInvalidQuantity`.
- `target_pay_krw <= 0` 또는 `actual_pay_button_krw <= 0` 이면
  `BlockNonPositiveAmount`.
- **`actual_pay_button_krw != target_pay_krw` 이면 1원 차이도 모두 차단**
  (`BlockAmountMismatch { expected, actual, diff }`). 초과(+1원)와 미달(-1원)을
  구분하지 않고 차단한다. 오너 12/11 규칙: "적힌 금액 그대로만 결제" —
  임의 할인·포인트·쿠폰·최저가 최적화는 금지한다.
- 안심번호 미발급(`has_safe_phone_number == false`)이면
  `BlockMissingSafePhoneNumber`, 무작위 주소 검증 미완료
  (`random_address_verified == false`)이면 `BlockUnverifiedRandomAddress`.

모든 조건이 정확히 일치할 때만 `AllowExactPayment { digest }` 를 반환한다.
`digest` 는 모든 필드(구매자, 배정 ID 목록 순서 포함, 상품, 옵션, 수량, 두 금액,
카드 끝 4자리, 두 불리언)를 길이 접두사로 정규화해 64-bit FNV-1a로 계산한 결정적
다이제스트이며, 동일 attestation은 항상 동일 다이제스트를, 1비트라도 다르면 다른
다이제스트를 만든다. 판정 우선순위는 위 나열 순서로 고정한다.

### 2. 공유 ADB 단말 락 리스 (`adb_lock`)

`AdbLockManager` 는 ADB 시리얼별 배타적 인메모리 리스를 관리한다.

- 리스는 `serial`, `owner_pid`, `acquired_at_ms`, `lease_until_ms` 로 구성된다.
- 호출자가 주입하는 **단조 밀리초 시계**를 사용한다. 매니저에 관측된
  `last_now_ms` 보다 작은 시간이 들어오면 모든 연산을 `ClockRegression` 으로
  거부한다.
- 살아 있는 리스(`now_ms < lease_until_ms`)가 있으면 같은 소유자라도
  `DeviceBusy` 로 차단한다.
- `now_ms >= lease_until_ms` 인 만료 리스는 다음 관찰/획득/정리 시 자동 회수되어
  다른 워커가 획득할 수 있다. 경계 시각(`now_ms == lease_until_ms`)은 만료로 본다.
- 현재 소유자가 아닌 PID의 해제 시도는 `UnauthorizedRelease` 로 거부하고 리스를
  유지한다. 만료된 리스의 해제는 해당 레코드를 제거한 뒤 `LeaseExpired` 를
  반환한다. 리스가 없으면 `NotHeld`.
- 갱신(`renew`)은 현재 소유자만 가능하며 `acquired_at_ms` 를 보존하고 마감만
  연장한다. `lease_ms == 0`, `owner_pid == 0`, 빈/공백/제어문자 시리얼,
  `now_ms + lease_ms` 오버플로는 모두 fail-closed 에러다.
- S21+ `R3CR409R71J` 를 쓰는 워커는 ADB 입력 세션 시작 전 반드시
  `acquire("R3CR409R71J", pid, now_ms, lease_ms)` 를 성공시켜야 하며, 종료 시
  `release` 로 반납한다. 충돌은 `DeviceBusy` 로 원천 차단된다.

### 3. 액션 루프 브레이커 (`loop_breaker`)

`ActionLoopBreaker::observe(timestamp_ms, action) -> LoopVerdict` 는 실행 직전
액션 스트림을 감시한다.

- **역행 타임스탬프**: 이전에 수락한 타임스탬프보다 작으면 `BackwardTimestamp`
  로 차단하고 루프/스텝 상태를 변경하지 않는다. 같은 타임스탬프는 허용한다.
- **최대 스텝 상한**: 허용된 실행 스텝이 `max_steps` 에 도달하면
  `MaxStepsExceeded { max_steps, attempted_step }` 로 차단한다. 차단된 시도는
  실행 스텝을 소모하지 않지만 감사 로그에는 기록된다. `max_steps == 0` 이면 모든
  액션이 차단된다.
- **정확 반복**: 동일 액션(결정적 64-bit FNV-1a 지문)이
  `repeat_threshold` 회 연속(기본 3)이면 `ExactRepeat { fingerprint, count }`.
  임계값은 최소 2로 정규화한다.
- **A-B-A-B 교대 진동**: 서로 다른 두 액션이 번갈아 `oscillation_cycles` 회
  (기본 2, 즉 A-B-A-B) 반복되면 `AlternatingLoop { first, second, cycles }`.
  임계값은 최소 2로 정규화한다.
- 위반 설명(`LoopBreach::describe`)과 차단 결과에는 원본 액션 문자열을 넣지 않고
  지문만 넣는다.

모든 관찰은 고정 용량 링 버퍼 감사 로그에 기록되며, 오래된 항목이 먼저
FIFO로 제거된다. 감사 시퀀스 번호는 `reset()` 이후에도 단조 증가한다.

### 4. 감사 로그 마스킹 (`mask_sensitive`)

감사 메시지는 저장 전에 항상 마스킹을 통과하며, 모든 민감 스팬은
`[REDACTED]` 로 치환된다. 다음은 0 유출 대상이다.

- **RRN 11종 구분자**: `-`, `–`(U+2013), `—`(U+2014), `~`,
  `〜`(U+301C), `～`(U+FF5E), `∼`(U+223C), `˜`(U+02DC), `.`, 공백(space),
  NBSP(U+00A0)로 구분된 `앞 6자리 + 구분자 + 뒤 7자리` 및 연속 13자리.
- **헤더**: `Cookie:`, `Cookie=`, `Authorization:`, `Authorization=`,
  `X-Api-Key:`, `X-Api-Key=` (대소문자 무시, `Set-Cookie`/`Proxy-Authorization`/
  `X-Auth-Token` 포함)의 값.
- **키 할당**: `api_key=`, `apikey=`, `token=`, `password=`, `secret=`,
  `session=`, `credential=` 등 민감 키의 `=`/`:` 값. 특히
  `api_key=60249-9434-7809` 는 5-4-4 우편번호 형태여도 비밀값이므로 통째로
  `api_key=[REDACTED]` 로 마스킹하며 세미콜론이나 잔여 구분자를 남기지 않는다.
- **URL userinfo**: `scheme://user:password@host/path` 의 `user:password` 부분만
  마스킹한다: `postgresql://u:hunter2@localhost/db` →
  `postgresql://[REDACTED]@localhost/db`.
- **JSON 비밀 필드**: `password`, `token`, `access_token`, `refresh_token`,
  `api_key`, `authorization`, `cookie`, `secret`, `session`, `credential`,
  `rrn`, `card_number`, `account_number`, `phone`, `email` 등의 문자열/숫자/객체
  값을 마스킹한다. 비민감 필드와 값은 보존한다.
- **카드/전화번호**: 13–19자리 연속 카드번호, `4-4-4-4` / `4-6-5` 그룹 카드번호,
  한국 휴대폰/유선 번호.
- **5-4-4 보존 예외**: 한국 5-4-4 우편번호 `60249-9434-7809` 는 카드번호가
  아니므로 원문 그대로 보존한다. 헤더 동일 라인에서 공백으로 분리된 후행
  5-4-4 값도 보존한다.
  - `Cookie: a=1; b=2 60249-9434-7809` → `Cookie: [REDACTED] 60249-9434-7809`
  - `Authorization: Bearer tok 60249-9434-7809` →
    `Authorization: [REDACTED] 60249-9434-7809`
  - `api_key=60249-9434-7809` → `api_key=[REDACTED]`

### 5. 민감화면·PII 발송 차단 설계

- **민감화면 차단**: 결제/송금/이체, 비밀번호/PIN, OTP/2차인증, 생체인증, 카드
  보안정보 화면과 금융/카드/인증 패키지에서는 자동화를 `HaltHumanRequired` 로
  정지한다. ADR-001의 fail-closed 화면 정책을 단일 기준으로 사용하고, 이 커널은
  결제 직전 exact-won 게이트를 추가한다.
- **PII 발송 차단**: 외부 HTTP/MCP/로그로 화면 텍스트나 attestation을 내보내기
  전에 감사 로그와 동일한 `mask_sensitive` 를 통과시킨다. 원본 `PurchaseAttestation`
  의 `buyer_id`, `card_last4`, 안심번호, 주소는 평문 로그/원격 전송 금지이며,
  감사에는 다이제스트와 판정 코드만 남긴다.
- **안심번호·무작위 주소**: 구매 어테스테이션에 두 검증 불리언이 모두 참이어야
  하며, 하나라도 누락되면 결제 전 fail-closed 차단한다.
- **감사 무결성**: 감사 시퀀스/타임스탬프는 단조성을 유지하고, 차단된 시도도
  기록하되 PII는 저장하지 않는다.

## Consequences

- `crates/android-execution-kernel` 은 `std`-only, `#![forbid(unsafe_code)]`,
  외부 의존성 0개이며 루트 `Cargo.toml`/`Cargo.lock` 변경 없이 워크스페이스
  멤버로 컴파일된다(크레이트 자체 `[workspace]` 섹션 금지).
- 1원이라도 다른 결제, 미배정 구매자, 안심번호/주소 누락은 모두 차단되며,
  자동화의 "최적화"로 인한 금액 변경이 불가능하다.
- 공유 ADB 단말 충돌은 배타 리스로 직렬화되고, 비정상 종료 후에도 만료 시각이
  지나면 자동 회수된다.
- 루프·역행 타임스탬프·상한 초과는 감사 가능한 결정적 차단 사유를 남긴다.
- 감사 로그에 RRN/카드/쿠키/토큰/`api_key`/URL userinfo/JSON 비밀값이 남지
  않으며, 5-4-4 우편번호는 오탐 없이 보존된다.
- 클럭은 호출자가 공급하므로 프로세스 외부에서도 단위 테스트가 결정적이며,
  시스템 시계 역행은 `ClockRegression` 으로 차단된다.
