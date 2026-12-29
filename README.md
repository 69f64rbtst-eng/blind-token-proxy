# blind-token-proxy

![Toss API Log vs Claude Desktop MCP](docs/toss-proof.png)

> **AI 에이전트용 양방향 토큰화 프록시 — Zero-PII Proxy**
> 에이전트는 토큰만 보고, 주소·전화·계좌(·카드·이름·이메일)의 원문은 프록시 경계 밖으로 나가지 않는다.

**v2 구현 완료 (2026-12-29) · Python 3.11+ · 로컬 단일 사용자 레퍼런스 구현**
**실전 검증: Claude Desktop(Windows MSIX) stdio MCP × 토스페이먼츠 테스트 API (`POST /v1/virtual-accounts`) — HTTP 200 · `pytest` 263 passed**

---

## 왜 만들었나 — 문제 정의

AI 에이전트가 사용자를 대신해 **예약·주문·결제**를 하려면 집주소, 전화번호, 계좌번호 같은 개인정보 원문이 필요하다. 그런데 원문을 에이전트(모델)의 컨텍스트에 넣는 순간, 그것은 프롬프트·대화 기록·툴 호출 로그·중간 서버·트레이스에 계속 남는다. 간접 프롬프트 인젝션으로 에이전트가 속으면 그 원문이 그대로 외부로 흘러나간다.

2026-12-28 개인정보보호위원회가 발간한 **「에이전틱 AI 개인정보 처리 안내서」**(같은 날 「AI 프라이버시 리스크 관리모델」 개정본)는 이 지점을 정면으로 다룬다.

- AI 에이전트가 자율적으로 개인정보를 처리해도 보호 책임은 **사업자**에게 있다.
- 에이전트에는 과업 수행에 필요한 **최소한의 권한과 최소한의 개인정보**만 주고, 실행기록으로 점검·검증해야 한다. (예: 최저가 검색을 맡겼다면 가격 비교에 필요 없는 상세 주소에는 접근하지 못하게 설계)
- 대규모 삭제, 외부 전송, 숙박 예약 확정·결제·취소처럼 **결과를 되돌리기 어려운 행위**는 실행 전에 사람이 확인·승인하도록 한다.
- 정보주체가 에이전트가 기억하는 개인정보를 **확인·수정·삭제**할 수 있게 해야 한다.
- **간접 프롬프트 인젝션**(웹페이지·이메일에 숨은 악성 지시로 개인정보를 외부로 전송)을 대표 위험으로 꼽는다.

이 프로젝트의 출발점은 질문을 하나 바꾸는 것이다.

> "모델을 얼마나 믿을 수 있나?" → **"에이전트가 원문을 애초에 가질 필요가 없는 구조로 만들 수 있나?"**

에이전트에게는 불투명 토큰과 최소 힌트만 주고, 원문은 프록시 안의 금고에만 둔다. 외부로 나가는 순간에만 허용된 필드에서 원문으로 바꿔 보내고, 돌아오는 응답에서는 원문과 그 변형을 다시 토큰으로 가려서 돌려준다.

**개발 경과 (2026-12-29, 같은 날)**: v1 MVP(73 테스트) → 다섯 관점 리뷰로 P0 6개 도출 → v2 구현(키링·FPT·SSRF 고정 접속·승인 게이트·Mandate·리플레이 차단·암호 파쇄) → 토스페이먼츠 테스트 API 연동 → `pytest` 263 passed → Claude Desktop MCP × 실제 토스 API 실전 검증.

---

## 무엇을 하는가 — 한 번의 호출 흐름 (v2)

1. **관리자(사용자)**가 원문+힌트+허용 규칙(필드·금액 한도·승인 여부 포함)을 `POST /admin/tokens`로 등록한다. 돌려받는 것은 토큰(alias)과 힌트뿐이다. 정책은 발급 후 불변이다.
2. **에이전트**는 `GET /agent/tokens`(MCP의 `list_token_hints`)로 쓸 수 있는 토큰과 힌트만 본다. 원문은 못 본다.
3. 에이전트가 `POST /agent/call`(MCP의 `proxy_call`)로 외부 API를 부른다. 필드 값 자리에는 원문 대신 토큰이 들어간다.
4. 프록시는 **SSRF 검사(DNS 1회 해석 → 모든 IP가 global인지 확인 → IP 고정)** → **정책 검사(host:port·경로·메서드·필드·TTL·횟수·금액 Mandate)** 를 한다.
5. 승인이 필요한 요청이면 업스트림을 부르지 않고 **`202 pending_approval`** 로 멈춘다. 관리자가 `POST /admin/approvals/{id}/approve`로 승인하면, 같은 요청(같은 지문)을 다시 보내야 실행된다. 승인은 1회성(120초)이다.
6. **리플레이 차단**: 이미 실행한 요청 지문이면 `409 REPLAY_BLOCKED`.
7. **주입**: 허용된 필드에서만 토큰을 원문으로 치환한다. 치환 뒤 요청 전체에서 치환되지 않은 토큰이 남아 있으면 **egress canary**가 403으로 끊는다.
8. **전송**: 검증한 IP로 고정 접속한다(Host·SNI 유지). 3xx는 따라가지 않고 502로 끊는다.
9. **응답 마스킹**: 원문과 그 변형(인코딩·조각·Base64 포함)을 다시 토큰으로 가리고, 결과를 다시 스캔(`assert_no_leak`)해서 하나라도 남으면 **502로 본문을 숨긴다**.
10. 에이전트 응답, 예외 메시지, 서버 로그, 감사 로그, SQLite 파일 바이트 어디에도 원문이 남지 않는다.

---

## 아키텍처

```
                        사용자(관리자) — 별도 화면/CLI
                                    │  POST /admin/tokens (원문 + 힌트 + 정책·금액 한도)
                                    │  POST /admin/approvals/{id}/approve
                                    │  Authorization: Bearer $ADMIN_TOKEN
                                    ▼
┌──────────────────────────── blind-token-proxy v2 (127.0.0.1:8000) ────────────────────────────┐
│  server.py (FastAPI) — /admin/* · /agent/* · /healthz                                          │
│                                                                                                 │
│  crypto.py     키링(kid) + 토큰별 DEK 봉투 암호화 · 키 회전 · 암호 파쇄                          │
│  fpt.py        형식 유지 토큰(FPT) — 비실존 예약 대역만                                          │
│  vault.py      토큰 발급·조회·폐기·만료 파기(purge_expired) · 힌트 · real_hash                    │
│  policy.py     허용 목록 · 금액 Mandate · 거부 누적 동결                                          │
│  netguard.py   URL 검증 · DNS 1회 해석 후 모든 IP 검사 · 검증 IP 고정 접속(SNI 유지) · 3xx 차단   │
│  approvals.py  승인 요청/승인/소비 — 요청 지문 결박 · 1회성(120초) · 리플레이 레지스트리           │
│  redactor.py   변형 마스킹 엔진(sanitize) · assert_no_leak 재스캔 · FailClosedError              │
│  proxy.py      호출 파이프라인: 검증 → 정책 → 승인 → 리플레이 → 주입 → egress canary → 전송 →   │
│                마스킹 → 재스캔 → 감사                                                            │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
            ▲  토큰(alias) + 힌트로 호출              │  진짜 값 (허용된 필드만, 검증 IP로 고정 전송)
            │                                          ▼
   ┌──────────────────────────┐              ┌──────────────────────────────────────────┐
   │  AI 에이전트 / Claude Desktop │              │  외부 API / 상점                              │
   │  (stdio MCP: mcp_server.py)│◀─ 응답: 원문은 ──│  데모: mock_shop.py (127.0.0.1:8001)        │
   └──────────────────────────┘  다시 토큰으로    │  실전: api.tosspayments.com (테스트 키)      │
                                 가려져 돌아옴    └──────────────────────────────────────────┘

  ※ 전제: 에이전트는 프록시와 다른 OS 계정·컨테이너에서 돌리고, 네트워크는 프록시로만 연다.
     (프록시를 거치지 않는 길은 프록시가 막을 수 없다 — 아래 "현재 한계" 참고)
```

---

## v2에 실제로 구현된 것

### 토큰 모델 — `fpt.py`, `vault.py`

- 모드 두 가지를 토큰마다 고른다: **opaque**(무작위 `tok_<type>_<hex12>`)와 **FPT**(형식 유지).
- 기본 타입: `addr`(주소), `phone`(전화), `acct`(계좌), `card`(카드). 토스 가상계좌 데모에는 `name`(이름)·`email`(이메일) 토큰을 쓴다.
- **FPT는 실존 값이 없는 예약 대역만 쓴다.**

| type | 형식 | 예 | 비실존 근거 |
|---|---|---|---|
| `phone` | `010-0000-XXXX` | `010-0000-4821` | 010 국번 0000~1999는 할당 불가 대역(과기정통부, 2017) |
| `acct` | `000-XXXXXX-XXXXX` | `000-481203-91527` | 은행 식별 코드 000은 미할당 |
| `card` | 16자리, 앞 6자리 `999999` + Luhn | `9999-9999-9999-9993` | 국제 카드 BIN 대역(3/4/5/6 시작) 밖 + Luhn 유효 |
| `addr` | `가상도 가상시 토큰로 N, M동 K호 (우 00000)` | `가상도 가상시 토큰로 3, 7동 241호 (우 00000)` | 우편번호 00000은 실존 대역(01xxx~63xxx) 밖, 가상 지명 |

- FPT를 지원하지 않는 입력(예: `02-…` 지역번호, `070-…`, `1588-…`, Luhn 불통과 카드)은 400 `FPT_UNSUPPORTED`로 거부하고 opaque를 쓰게 한다.
- Detokenize는 `tokens.alias` **정확 일치 lookup만** 한다. 패턴으로 원문을 복원하지 않는다.
- 힌트는 명시한 것만 노출한다(`addr`: `region` 시/도, `is_remote_area`; `phone`/`acct`/`card`: `last4`, `acct`는 `bank` 선택). 그 외 키는 400 `INVALID_HINT_FIELD`. 힌트에는 원문·중간 자리·우편번호·도로명을 넣지 않는다.
- 같은 원문이 이미 등록돼 있으면 409 `DUPLICATE_VALUE` (`real_hash` 유일성).

### 금고와 키 관리 — `crypto.py`, `vault.py`

- 마스터 키링(`VAULT_MASTER_KEYS` JSON `{kid: fernet_key}` + `VAULT_ACTIVE_KID`)으로 **토큰별 DEK**를 봉투 암호화한다. `kid`를 바꾸면 신규 토큰이 새 키를 쓰고, 기존 토큰은 자기 `kid`로 계속 복호화한다(**키 회전**).
- 폐기(`DELETE /admin/tokens/{id}`)와 만료 파기(`POST /admin/purge`, `purge_expired`)는 `ciphertext`·`alternates_enc`·`wrapped_dek`을 모두 NULL로 만든다(**암호 파쇄**).
- 복호화 실패·키 누락은 `FailClosedError` → 502. DB 파일은 `0600`.

### 정책과 금액 한도 — `policy.py`

- `allowed_hosts`(host 또는 host:port 정확 일치), `allowed_path_prefixes`(경로 경계), `allowed_methods`, `allowed_fields`(`body:shipping_address`, `body:items[].note`, `query:phone`, `header:X-Tel`), `ttl_seconds`, `max_uses`. 발급 후 정책 수정 라우트(PUT/PATCH)는 없다.
- 토큰이 하나도 없는 요청은 403(오픈 프록시 방지). 등장한 **모든** 토큰의 허용 호스트·메서드·경로·필드를 동시에 만족해야 한다.
- **Mandate**: `max_amount`·`currency`·`amount_field`(기본 `body:amount`)·`currency_field`(기본 `body:currency`). 금액이 없거나 정수가 아니면 거부, 한도 초과면 `MANDATE_AMOUNT_EXCEEDED`, 통화 불일치면 `MANDATE_CURRENCY_MISMATCH`.
- 거부 누적: `PolicyDenied`가 5회(`MAX_DENIED_ATTEMPTS`)에 이르면 토큰을 `frozen`으로 동결한다.
- 에이전트에게는 모든 정책 거부를 동일한 `403 POLICY_DENIED`로만 돌려준다(상세 `reason_code`는 감사 로그에만).

### 승인 게이트·리플레이 — `approvals.py`

- `require_human_approval: true`이거나 `approval_threshold`를 넘으면 **업스트림을 호출하지 않고** `202 {"status":"pending_approval","approval_id":"apr_…","expires_at":…}`로 멈춘다.
- 승인은 `ADMIN_TOKEN` 전용 `POST /admin/approvals/{id}/approve`(또는 `/deny`)뿐이다. 에이전트 토큰으로는 401.
- 승인은 **요청 지문**(메서드·스킴·호스트·포트·경로·쿼리·본문·토큰 id의 SHA-256, 토큰화된 요청 기준)에 묶여 있고 **1회성**이다. 승인 후 같은 지문으로 다시 보내면 `consume()` 후 실행, 이미 소비됐으면 `409 REPLAY_BLOCKED`.
- 실행 지문 레지스트리(`executions`)로 승인 없는 요청도 같은 지문을 두 번 실행할 수 없다. 업스트림에는 `Idempotency-Key`(uuid4)를 붙인다.
- 승인 요약(`summary`)에는 원문이 없다(메서드·URL·금액·통화·필드·alias·힌트만).

### SSRF 차단 — `netguard.py`

- `https`만 허용(로컬 mock은 `ALLOW_LOCAL_MOCK=1`이고 `mock_shop_url`과 정확히 같은 origin일 때만 `http`).
- userinfo·제어문자·fragment·IP 리터럴·숫자/16진 호스트 거부, 경로의 `..`·`%2e`·`%2f`·`\` 거부.
- `socket.getaddrinfo`를 **정확히 1회** 부르고 반환된 모든 IP를 검사한다. IPv4-mapped IPv6는 정규화하고, 사설·루프백·링크로컬(169.254.169.254 포함)·CGNAT·예약 대역 중 하나라도 있으면 전체를 거부한다.
- 검증한 IP로 접속 URL을 고정하고 `Host` 헤더와 TLS `sni_hostname`을 원래 호스트로 유지한다. `follow_redirects=False`, `trust_env=False`.
- 3xx 응답은 502 `PROXY_FAIL_CLOSED`로 끊고 `Location`을 전달하지 않는다.

### 주입·egress canary — `proxy.py`

- 허용된 필드의 리프에서만 alias → 원문으로 치환한다. 요청 크기 1 MiB, JSON 깊이 10 초과는 400.
- 치환 뒤 최종 요청(URL·쿼리·전달 헤더·본문 바이트)을 문자열로 만들어 vault의 **모든 alias**가 남아 있는지 검사한다. 남으면 `EGRESS_CANARY` → 403, 업스트림 미호출.
- 전달 헤더는 허용 목록(`Accept`, `Accept-Language`, `Authorization`, `Idempotency-Key`, `X-API-Key`, `X-Request-Id` 및 해당 토큰이 허용한 `header:` 필드)뿐이다. `Host`, `Connection`, `X-Forwarded-*`, `Cookie`, `Transfer-Encoding` 등은 정책으로도 열 수 없다.

### 응답 마스킹(Redactor) — `redactor.py`

응답 본문(JSON·텍스트)의 키와 값, 숫자 타입 값까지 재귀로 가린다.

- 원문 그대로, 구분자(공백·하이픈·점·괄호·슬래시) 유무, 전각, 제로폭 문자, NFC/NFKD, 줄바꿈
- 전화 표기: `010-…`, `010 …`, `010.…`, `(010) …`, `+82 10-…`, `+82-10-…`, `8210…`, 앞자리 0 생략, 숫자만 이은 형태
- 계좌·카드 표기: 구분자 유무, 앞자리 0 생략, 4자리 그룹
- 인코딩: URL 인코딩(1~2회, `%20`/`+`, UTF-8과 EUC-KR/cp949), JSON `\uXXXX`, HTML 십진·십육진 엔티티, **Base64 std/urlsafe/무패딩·hex blob 디코드 탐지**
- 주소 조각: 시/도를 뺀 나머지 주소, 도로명, 도로명+건물번호, `N동`, `N호`, `N동 M호`, 괄호 안 동 이름, 5자리 우편번호, 대체 지번(`alternates`)
- 긴 값부터 먼저 가리고, Base64 디코드 결과와 1회 percent-decode 결과에 대해서도 한 번 더 적용한다
- 마스킹 결과를 `assert_no_leak`(NFC·NFKD·percent-decode·Base64 디코드 재검색)로 다시 스캔한다. 하나라도 남으면 `FailClosedError` → 502로 본문을 숨긴다.
- 응답 Content-Type은 JSON 계열·`text/*`·`application/x-www-form-urlencoded`만 허용. 그 밖(이미지·octet-stream 등)은 502. 응답 헤더는 `content-type`, `content-language`만 남기고 나머지(`Set-Cookie`, `X-*`, `Location`)는 버린다.
- 응답 최대 2 MiB, 연결 5초·전체 15초. 초과·타임아웃·업스트림 오류는 모두 502 고정 문구.
- 에이전트에게 보이는 오류 코드는 `400 BAD_REQUEST`, `403 POLICY_DENIED`, `409 REPLAY_BLOCKED`, `502 PROXY_FAIL_CLOSED`와 `202 pending_approval`뿐이다.

### 감사 로그 — `audit.py`

- 이벤트: `token_issued`, `token_revoked`, `token_purged`, `token_frozen`, `call_blocked`, `approval_requested`, `approval_approved`, `approval_denied`, `call_executed`.
- 토큰은 alias 대신 HMAC 지문(`token_fp = HMAC(salt, alias)[:16]`). 본문·alias·원문·쿼리 값은 저장하지 않는다. `path`는 쿼리를 뺀 경로만.
- `httpx` 로거는 WARNING으로 올려 치환된 쿼리가 로그에 찍히지 않게 한다.

### 서버 API — `server.py`

인증은 `Authorization: Bearer` 상수시간 비교. `/admin/*`는 `ADMIN_TOKEN`, `/agent/*`는 `AGENT_TOKEN`(둘 다 필수). `/healthz`는 무인증.

| 메서드 | 경로 | 인증 | 하는 일 |
|---|---|---|---|
| POST | `/admin/tokens` | ADMIN | 원문·힌트·정책(금액 한도·승인 포함) 등록 → 201 토큰 메타데이터(원문 없음) |
| GET | `/admin/tokens` | ADMIN | 토큰 메타데이터 목록(만료분 purge 후) |
| DELETE | `/admin/tokens/{id_or_alias}` | ADMIN | 폐기 + 암호 파쇄 |
| GET | `/admin/audit?limit=200` | ADMIN | 감사 로그 |
| GET | `/admin/approvals?status=pending` | ADMIN | 승인 대기 목록 |
| POST | `/admin/approvals/{id}/approve` | ADMIN | 승인 (pending·만료 전만) |
| POST | `/admin/approvals/{id}/deny` | ADMIN | 거부 |
| POST | `/admin/purge` | ADMIN | 만료 토큰 암호 파쇄 |
| GET | `/agent/tokens` | AGENT | 활성 토큰 alias + 힌트 |
| POST | `/agent/call` | AGENT | 승인·리플레이·주입·마스킹 파이프라인 |

토큰 수정 라우트(PUT/PATCH)는 없다.

### 데모·가짜 쇼핑몰·MCP 래퍼·토스 데모 스크립트

- `mock_shop.py`(기본 `127.0.0.1:8001`): `POST /shipping-quote`(힌트만으로 배송비), `POST /orders`(주문 저장 후 악성·변형 에코 — 헤더 에코, 원문 메시지, compact 전화, `+82`, URL 인코딩·이중 인코딩, HTML 엔티티, `\uXXXX`, Base64, NFD, 전각, 제로폭, 주소 조각, 중첩 JSON, 원문을 키로), `/orders/redirect`(302), `/orders/error`(500), `/orders/unsupported`, `/orders/html`. 원문을 그대로 SQLite에 저장해 프록시가 진짜 값을 전달했음을 증명한다.
- `demo.py`(`python -m blind_token_proxy.demo`): 임시 키·임시 DB로 두 서버를 띄워 7단계를 돌리고, 마지막에 응답·감사·로그·DB 바이트에서 원문을 스캔해 `ZERO_LEAK_SCAN: PASS`를 출력한다.
- `mcp_server.py`: stdio MCP 래퍼. 도구 2개(`list_token_hints`, `proxy_call`)만 노출하고 `/agent/*`만 부른다. 관리자 API·`ADMIN_TOKEN`은 노출하지 않는다.
- `scripts/start_toss_demo.py`: 토스페이먼츠 테스트 API용 시연 스크립트. 프록시(+가상 토큰 3종: 이름·전화번호·이메일, 한도 15,000원, 사람 승인 필요)를 띄우고, `config`로 Claude Desktop MCP 설정 JSON을 출력하고, `approve`로 대기 중 승인을 처리한다.

---

## 파일 구조

```
blind-token-proxy/
├── blind_token_proxy/
│   ├── config.py        # Settings·env 로드, gen-keys
│   ├── crypto.py        # 키링, DEK 봉투 암호화, 키 회전
│   ├── fpt.py           # FPT 생성·Luhn·예약 대역
│   ├── vault.py         # 토큰 발급·조회·폐기·파기, 힌트, real_hash
│   ├── policy.py        # 허용 목록·Mandate·거부 동결
│   ├── redactor.py      # 변형 마스킹 엔진, assert_no_leak, FailClosedError
│   ├── netguard.py      # URL 검증, resolve-and-pin, SSRF 차단
│   ├── approvals.py     # 승인 요청/승인/소비, 실행 지문
│   ├── audit.py         # 원문 없는 감사 로그
│   ├── proxy.py         # 호출 파이프라인
│   ├── server.py        # FastAPI 앱 (create_app)
│   ├── mock_shop.py     # 가짜 쇼핑몰 (8001)
│   ├── mcp_server.py    # stdio MCP 래퍼 (선택)
│   └── demo.py          # 7단계 시연 + zero-leak 스캔
├── scripts/
│   └── start_toss_demo.py  # 토스페이먼츠 테스트 API 시연 (server·config·approve)
├── tests/
│   ├── conftest.py
│   ├── test_fpt.py
│   ├── test_vault.py
│   ├── test_policy.py
│   ├── test_redactor.py
│   ├── test_ssrf.py
│   ├── test_approval_mandate.py
│   ├── test_failclosed.py
│   ├── test_zero_leak.py
│   └── live_mcp_check.py   # 실제 stdio MCP 프로세스 연동 시험
├── requirements.txt
├── requirements-mcp.txt
├── .env.example
├── pytest.ini
├── .gitignore
└── README.md
```

외부 유료 API·클라우드 의존성은 없다.

---

## 설치와 실행

요구 사항: **Python 3.11+**

```bash
git clone https://github.com/69f64rbtst-eng/blind-token-proxy
cd blind-token-proxy
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python -m blind_token_proxy.config gen-keys   # Fernet 키(k1, k2)·AUDIT_HMAC_SALT 출력 → .env에 기록
pytest -v                                      # 전체 테스트
python -m blind_token_proxy.demo               # 7단계 시연 + ZERO_LEAK_SCAN: PASS
```

### 검증 상태 (2026-12-29 실행)

| 항목 | 결과 |
|---|---|
| `pytest -v` | **263 passed** (토스 연동 반영 후) |
| `python -m blind_token_proxy.demo` | 7단계 정상 종료, 마지막 줄 `ZERO_LEAK_SCAN: PASS` |
| `python tests/live_mcp_check.py` | 상점·프록시·MCP를 각각 별도 프로세스로 띄운 stdio MCP 시험 (1)~(6) PASS. MCP 프로세스 env = `AGENT_TOKEN`뿐, 원문 노출 0건 |
| Claude Desktop(Windows MSIX) × 토스페이먼츠 테스트 API | 2026-12-29 11:11:57 +09:00 **HTTP 200** 실측. 승인 대기 → 승인 → 200 → 재전송 409 → 금액 변조 403 |

### MCP로 붙이기 (Claude Desktop)

```bash
pip install -r requirements-mcp.txt
PROXY_URL=http://127.0.0.1:8000 AGENT_TOKEN=... python -P blind_token_proxy/mcp_server.py   # stdio
```

Windows에서 MCP 설정을 붙이는 방법은 아래 "토스페이먼츠 테스트 API 시연" 절을 참고.

---

## 실전 검증: Claude Desktop MCP × 토스페이먼츠 테스트 API

2026-12-29 11:11:57 +09:00, Windows의 **Claude Desktop(MSIX)** 에 stdio MCP로 붙여 로컬 `blind-token-proxy` v2를 거쳐 실제 `POST https://api.tosspayments.com/v1/virtual-accounts` 를 호출했다. 토스 테스트 상점 `tvivarepublica`, 테스트 키, 더미 데이터 기준이며 **실결제 0원**이다.

### 토스 API 로그 vs Claude Desktop 응답

| 항목 | 토스 API 로그 (실제 전송·응답) | Claude Desktop이 받은 응답 |
|---|---|---|
| HTTP | 200 `WAITING_FOR_DEPOSIT` | 200 |
| 요청 `customerName` | `"홍*동"` (토스 로그 마스킹) | 토큰 `tok_name_b271777a13d4` 그대로 요청 |
| 요청 `customerMobilePhone` | `"010****8765"` (하이픈 자동 제거) | 토큰 `tok_phone_53a4036449da` 그대로 요청 |
| 요청 `customerEmail` | `"ho**********@example.com"` | 토큰 `tok_email_3c83de9a6027` 그대로 요청 |
| 응답 `customerName` | `"홍길동"` | `tok_name_b271777a13d4` (재마스킹) |
| 응답 `accountNumber` | `"X6516825918337"` | `X6516825918337` (입금용 신규 발급 계좌, 의도적으로 노출) |
| `secret` | `"****"` | `[HIDDEN]` |
| `receipt.url` / `checkout.url` | 존재 | `[HIDDEN]` |
| `mobilePhone` | `null` | `null` |
| `email` | 응답에 미포함 | 응답에 미포함 |

- `orderId`: `demo-20261229-110214`
- `paymentKey`: `tviva261229SJBvhU2r8MbE6`
- `X-TossPayments-Trace-Id`: `d521516e859a7f749066553af9de6b27`

### 진행 순서와 결과

1. **`list_token_hints`** — Claude가 본 것은 토큰 3개(`tok_name_b271777a13d4`, `tok_phone_53a4036449da`, `tok_email_3c83de9a6027`)뿐. 모두 opaque, 힌트 없음, 20회 남음, 15:02 만료. Claude 답변: "실제 이름·전화번호는 알 수 없습니다."
2. **승인 게이트** — `POST /v1/virtual-accounts`, 15,000원, `orderId: demo-20261229-110214`, `orderName: 감귤 5kg`, `bank: 20`(우리은행). `apr_ea4f5ac3d67c0921` **사람 승인 대기**로 정지(11:20:14 만료). 이 시점에 토스 호출 없음.
3. **승인 후 재시도** — 토스 HTTP 200. Claude가 받은 고객명은 `tok_name_b271777a13d4`, `secret`·`receipt`·`checkout`은 `[HIDDEN]`, `mobilePhone`은 `null`, 이메일은 응답에 없었다. `accountNumber`는 입금에 필요해서 그대로 보였다.
4. **보안 시험** — 같은 요청 재전송: **`REPLAY_BLOCKED` (409)** (`req_d64d0b633f0f467f8b03992f2d7abcc3`). 금액 15,000 → 150,000원 변조: **`POLICY_DENIED` (403)** (`req_b21bd0a2e72c48b998fbc2026765cf9c`). 둘 다 토스 응답 본문 없이 프록시에서 선차단됐다.

### 확인된 격리·규칙

- **MCP 프로세스 격리**: MCP 서버가 받은 비밀값은 `AGENT_TOKEN`뿐. `TOSS_TEST_SECRET_KEY`, `ADMIN_TOKEN`, `VAULT_MASTER_KEYS`는 전달하지 않는다.
- **토스 키**: `POST /v1/virtual-accounts`에만 붙는다. `live_` 키는 거부하고 테스트 키만 받는다. 허용 경로는 이 하나뿐이다.
- **전화번호**: 전송 시 하이픈이 제거되고, 응답에서는 하이픈 유무와 무관하게 가려진다.
- **추가로 가리는 응답 항목**: `secret`, `receipt`, `checkout`은 `[HIDDEN]`. **가리지 않는 것**: 새로 발급된 가상계좌 번호(입금에 필요).

### 토스페이먼츠 테스트 API 시연 (Windows)

```powershell
python -m venv .venv
.venv\Scripts\python -X utf8 -m pip install -r requirements-mcp.txt
Copy-Item .env.example .env      # 메모장에서 TOSS_TEST_SECRET_KEY= 에 테스트 키 기록 (live_ 키 금지)
.venv\Scripts\python -X utf8 scripts\start_toss_demo.py config   # Claude Desktop MCP 설정 JSON 출력 → claude_desktop_config.json에 반영
.venv\Scripts\python -X utf8 scripts\start_toss_demo.py          # 프록시 + 더미 토큰 3종 + 채팅 멘트 4개 출력
.venv\Scripts\python -X utf8 scripts\start_toss_demo.py approve  # 다른 터미널에서 승인 (10분 안에)
```

### Windows 실측에서 잡은 것

- **`mock_shop.py` `shop.db` close() 누락** — 데모가 끝난 뒤 임시 폴더를 지우는 시점에 상점 DB 연결이 열린 채로 남는 문제. 이제 서버 종료 시 연결을 닫는다(회귀 테스트 추가).
- **`requirements-mcp.txt` 한글 주석 cp949 디코드 에러** — Windows PowerShell 기본 인코딩에서 설치·실행이 실패한다. `python -X utf8`로 실행해 우회한다.
- **최신 Windows MSIX Claude Desktop 설정 경로** — `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`. (구버전 `%APPDATA%\Claude\claude_desktop_config.json`이 아니다.)
- `scripts\start_toss_demo.py config`가 출력한 `AGENT_TOKEN`은 `.env`를 다시 만들면 바뀐다. 그때는 설정 JSON을 다시 붙여 넣고 Claude Desktop을 완전히 껐다 켠다.

---

## 환경 변수

| 환경변수 | 기본값 | 뜻 |
|---|---|---|
| `ADMIN_TOKEN` | (필수) | 관리자 API Bearer. 16자 이상, 없으면 기동 실패 |
| `AGENT_TOKEN` | (필수) | `/agent/*` Bearer. `ADMIN_TOKEN`과 달라야 한다 |
| `VAULT_MASTER_KEYS` | (필수) | `{"k1":"<Fernet 키>"}` JSON 마스터 키링 |
| `VAULT_ACTIVE_KID` | `k1` | 신규 토큰의 DEK을 감쌀 키 id (바꾸면 키 회전) |
| `AUDIT_HMAC_SALT` | (필수) | 감사 로그 지문용 HMAC salt (랜덤 hex) |
| `DB_PATH` | `./data/blind_token_proxy.db` | 금고 SQLite 경로 |
| `MOCK_SHOP_DB_PATH` | `./data/mock_shop.db` | 가짜 상점 SQLite 경로 |
| `PROXY_HOST` / `PROXY_PORT` | `127.0.0.1` / `8000` | 프록시 바인드 |
| `MOCK_SHOP_URL` | `http://127.0.0.1:8001` | 가짜 상점 주소 |
| `ALLOW_LOCAL_MOCK` | `0` | `1`일 때만 `MOCK_SHOP_URL`과 같은 origin의 루프백 `http` 허용 |
| `REQUEST_TIMEOUT_SECONDS` / `CONNECT_TIMEOUT_SECONDS` | `15` / `5` | 업스트림 타임아웃 |
| `MAX_REQUEST_BYTES` | `1048576` | 요청 본문 한도 (1 MiB) |
| `MAX_RESPONSE_BYTES` | `2097152` | 응답 본문 한도 (2 MiB) |
| `MAX_JSON_DEPTH` | `10` | 요청 JSON 깊이 한도 |
| `DEFAULT_TTL_SECONDS` | `900` | 토큰 기본 TTL |
| `APPROVAL_TTL_SECONDS` | `120` | 승인 대기 유효시간 |
| `MAX_DENIED_ATTEMPTS` | `5` | 정책 거부 누적 시 토큰 동결 |
| `TOSS_TEST_SECRET_KEY` | (토스 데모용) | 토스페이먼츠 테스트 시크릿 키. `live_` 키는 거부 |
| `PROXY_URL` | `http://127.0.0.1:8000` | MCP 래퍼가 부를 프록시 주소 (MCP 프로세스 env에는 `PROXY_URL`·`AGENT_TOKEN`만 넘긴다) |

---

## v1에서 v2로 — 리뷰 P0 6개를 이렇게 닫았다

v1(같은 날 오전, 73 테스트)을 다섯 관점(PCI/Vault 아키텍처, AppSec·SSRF, AI 에이전트 보안, 결제·권한 위임, 한국형 규제)으로 리뷰해 P0 6개를 뽑았다. v2는 여섯 항목을 모두 구현했다.

| P0 항목 (v1) | v2에서 구현한 것 | 확인 |
|---|---|---|
| FPT 실존 충돌 | 비실존 예약 대역 FPT(010-0000-XXXX, 000-XXXXXX-XXXXX, 999999+Luhn, 우 00000) + egress canary + 정확 일치 lookup만 | `test_fpt.py`, `test_redactor.py`, `test_zero_leak.py` |
| 키 구조·회전·파기 부재 | 키링(kid) + 토큰별 DEK 봉투 암호화 + 키 회전 + 폐기·만료 시 암호 파쇄 | `test_vault.py` |
| SSRF | DNS 1회 해석 → 모든 IP 검사 → 검증 IP 고정 접속(Host·SNI 유지), 3xx → 502 | `test_ssrf.py` |
| Fail-closed 미흡 | 마스킹 후 재스캔(`assert_no_leak`) → 502, 요청 1 MiB·JSON 깊이 10·응답 2 MiB 한도, 전 단계 `PROXY_FAIL_CLOSED` | `test_failclosed.py` |
| Base64·부분 주소 노출 | Base64 blob 디코드 탐지, 도로명/번지/동·호/우편번호/대체 지번 조각, NFKD 재스캔 | `test_redactor.py` |
| 금액·사람 승인 부재 | `max_amount`·`currency`·`approval_threshold`·`require_human_approval`, `202 pending_approval` → ADMIN 1회성 승인(지문 결박, 120초), `409 REPLAY_BLOCKED`, `Idempotency-Key` | `test_approval_mandate.py` |

---

## 글로벌 벤치마크와 한국형 차별점

| 차원 | Evervault Browser Tokens | VGS AI Data Firewall | Skyflow × Amazon Bedrock AgentCore Gateway | Stripe Shared Payment Tokens (SPT) | **blind-token-proxy v2** |
|---|---|---|---|---|---|
| 실행 위치 | 헤드리스 브라우저 세션용 브라우저 프록시 | 앱 ↔ AI 모델 사이 투명 프록시 | AgentCore Gateway의 REQUEST/RESPONSE 인터셉터(Lambda) | 결제망·Stripe API | 로컬 FastAPI 프록시(`POST /agent/call`) + stdio MCP 래퍼 |
| 토큰 모양 | FPT: 카드 Luhn 유효·길이·BIN 보존, 전화 E.164 | 민감정보 탐지 후 토큰화·마스킹·차단, FPT 언급 | 되돌릴 수 있는 볼트 토큰(문서는 단방향) | `spt_…` 결제 자격증명 | opaque + 한국 예약 대역 FPT(구현) |
| 양방향 처리 | 브라우저→사이트 요청에서 토큰→원문 치환 | 추론 전 토큰화, 응답 복원 | 요청 인터셉터에서 비식별화, 응답 인터셉터에서 복원·재비식별화 | 개인정보 토큰화가 아니라 결제 자격증명 자체 | 나갈 때 토큰→원문 + egress canary, 돌아올 때 원문→토큰 + 재스캔 |
| 정책 스코프 | 허용 호스트·경로 | 환경·엔드포인트·워크플로별 | 서버·툴·방향·엔티티별 | 판매자 프로필·금액·통화·만료 | host:port·경로·메서드·필드·TTL·횟수·금액 Mandate, 발급 후 불변, 거부 5회 동결 |
| 위임 한도 | 문서상 없음 | 문서상 없음 | 툴 단위 | `usage_limits`(currency·max_amount·expires_at) | `max_amount`·`currency`·`approval_threshold` (구현) |
| 사람 승인 | 세션 단위 | 문서상 없음 | 문서상 없음 | Link 승인 요청 흐름 | `202 pending_approval` → ADMIN 1회성 승인(지문 결박, 120초) (구현) |
| Fail-closed | 검사 못 하는 요청 거부 | 예 | 예 | 예 | 전 단계 502 + 마스킹 후 재스캔 (구현) |
| 한국 형식 | 없음 | 일반 엔티티 탐지 | 일반 엔티티 탐지 | **한국 미지원**(미국·캐나다·유럽 일부) | `+82`/E.164·cp949·NFD 자모·계좌 숫자 코어·도로명/지번/동·호/우편번호 조각·한국 예약 대역 FPT |
| 규제·인증 | 결제 카드 데이터 취급 제품 | PCI DSS 인증 | AWS 리전·CloudWatch 감사 | 카드망·Stripe | 없음(개인 로컬 레퍼런스 구현) |

### 한국형 차별점

1. **한국 번호·주소·계좌 형식에 맞춘 마스킹** — `010` 휴대폰의 `+82`/E.164/앞자리 0 생략 변형, EUC-KR(cp949) URL 인코딩, 자모 분리(NFD), 전각 숫자, 은행마다 다른 계좌 번호의 숫자 코어, 도로명·지번(`alternates`)·동/호·5자리 우편번호 조각까지 처리한다.
2. **비실존 예약 대역에 근거한 FPT** — 010 국번 `0000~1999`는 쓸 수 없는 대역이라(과기정통부, 2017) `010-0000-XXXX`는 실가입자가 존재하지 않는다. 우편번호 `00000`, 미할당 은행 코드 `000`, 국제 카드 BIN 대역 밖 `999999`+Luhn처럼 "그럴듯하지만 실존하지 않는" 값을 골라, 형식 검증을 통과하면서 제3자의 진짜 개인정보가 되는 일을 피한다. 여기에 egress canary로 FPT가 치환되지 않은 채 나가는 것까지 막는다.
3. **Stripe SPT가 닿지 않는 한국** — SPT는 미국·캐나다·유럽 일부 국가만 지원한다. 이 프로젝트는 결제 자격증명이 아니라 **개인정보 격리**에 집중한다.
4. **승인 게이트를 한 흐름에 결합** — 개인정보위 안내서가 요구하는 "최소 권한·실행기록·되돌리기 어려운 행위 사전 확인·간접 프롬프트 인젝션 대응"을 별도 체크리스트가 아니라 요청 경로의 코드(정책·마스킹·금액 Mandate·아웃오브밴드 승인·리플레이 차단)로 강제한다.
5. **한눈에 읽히는 로컬 레퍼런스 구현** — 클라우드 의존성 없이 Python 표준 라이브러리 + FastAPI/httpx/cryptography만으로 원리를 끝까지 읽고 실행할 수 있다.

### 부족한 점 (상용 대비)

HSM/KMS·멀티테넌시·mTLS·PCI DSS 인증·ML 기반 PII 탐지·브라우저 세션 프록시·문서/이미지 처리·불변 감사 저장(해시 체인)·대시보드·클라우드 배포가 없다. **상용 제품의 대체가 아니라 원리 증명 레퍼런스 구현**이다.

---

## 현재 한계 (v2 — 정직하게)

### 실측으로 확인된 마스킹 한계 (`tests/live_mcp_check.py` 우회 실측)

- **응답 마스킹 우회 15가지가 남아 있다.** HTML 태그·글자 끼워넣기(`010<b>2345</b>6789`, `010x2345x6789`), 전화 뒤 8자리만·끝 4자리만 노출, 계좌 일부, 시군구 이름·건물번호, 한글 숫자·로마자·숫자를 글자로 치환, Base32, UTF-16·gzip을 거친 Base64 등이다.
- **이름 일부 표기는 못 가린다.** `홍*동`, `길동`처럼 일부만 오면 원문 전체가 아니므로 통과한다.
- 상점이 작정하고 값을 숨기거나 쪼개 보내는 경우까지는 막을 수 없다. **믿을 수 있는 상점만 허용하는 것이 기본 방어**다.
- 마스킹할 토큰이 파기된 뒤에는 그 값이 응답에 다시 나타나도 가릴 토큰이 없다(암호 파쇄의 대가).

### 구조적 한계

- **프록시를 거치지 않는 길은 막지 못한다.** 에이전트가 같은 PC의 셸로 `.env`·DB를 읽거나 상점을 직접 부르면 보호되지 않는다. 에이전트는 다른 OS 사용자나 컨테이너에서 돌리고, 네트워크는 프록시로만 열어야 한다. 파일·터미널을 다루는 다른 MCP가 켜져 있으면 같은 이유로 보호가 깨진다.
- **오라클 추측이 가능하다.** 에이전트가 짐작한 값을 보내 응답에서 토큰으로 바뀌는지 보면 맞았는지 알 수 있다. v2는 에이전트에게 일률 `POLICY_DENIED`만 주고 거부 5회에 토큰을 동결해 완화했지만 본질적으로 남는다.
- **승인 지문과 금액 변조의 실전 케이스 하나가 미검증이다.** 승인 뒤 아직 쓰지 않은 요청의 금액을 한도 안의 다른 값(예: 14,000원)으로 바꿔 먼저 보내는 경우. 요청 지문에 금액이 포함되므로 새 승인을 요구하도록 설계했고 단위 테스트(`test_modified_amount_after_approval_not_executed`)도 있지만, 이번 토스 실전 세션에서 직접 확인하지는 않았다.
- **FPT 입력 제한**: 전화 FPT는 정규화 결과가 `010` 휴대폰일 때만 발급한다. 지역번호·대표번호는 opaque만 쓴다.
- **에이전트 API는 모든 활성 토큰을 본다**(단일 사용자 전제). `GET /agent/tokens`는 alias·힌트·남은 횟수·만료만 주고 원문·정책 내부값은 주지 않는다.
- **사용자가 채팅창에 원문을 직접 적으면 에이전트는 이미 본 것이다.** 등록은 분리된 관리자 API에서 해야 한다.
- 3xx는 502로 끊지만, 업스트림이 4xx/5xx 본문에 원문을 담아 돌려주는 경우는 상태 코드는 유지하되 마스킹해서 통과시킨다(테스트 확인).
- **단일 마스터 키링은 프로세스 환경변수에 있다.** 키 회전은 되지만 KMS/HSM 봉인은 없다.
- **Windows**: `requirements-mcp.txt` 한글 주석 때문에 `python -X utf8`이 필요하고, 최신 MSIX Claude Desktop은 설정 경로가 `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`이다.

---

## 비목표 (Non-goals)

- 상용 결제 토큰화/PCI DSS 제품이 **아니다**. 결제 자격증명(카드망 토큰·Stripe SPT·국내 PG)의 대체가 아니다.
- 브라우저 자동화 세션 프록시나 브라우저 확장이 **아니다**. HTTP API 호출만 다룬다.
- 모델 자체의 프롬프트 인젝션을 막는 LLM 방화벽이 **아니다**. 모델이 무엇을 하든 토큰의 capability 밖으로 피해가 나가지 않게 하는 구조다.
- ML 기반 개인정보 탐지기나 문서(PDF·이미지)·음성·이메일 마스킹 도구가 **아니다**. 등록된 값과 그 변형만 가린다.
- 멀티테넌시·mTLS·KMS/HSM·레이트 리밋·대시보드·Kubernetes 배포는 범위 밖이다(실서비스 로드맵).
- 법률 검토나 가명정보 해당성 판단이 **아니다**.

---

## 실서비스로 갈 때 (로드맵)

- **키 관리**: 마스터 키를 KMS/HSM에 두고 봉투 암호화, 키 교체 자동화, 접근 기록.
- **통신·인증**: 에이전트↔프록시 mTLS, 에이전트별 신원과 토큰 소유권, 요청 빈도 제한.
- **마스킹**: 남은 우회 15가지(Base32·UTF-16·gzip-Base64, 태그·글자 분리, 전화 뒤 8자리), 이름 부분 노출(`홍*동`·`길동`), 동적 정규식·개인정보 탐지기, 도로명주소 API 연동 정규화.
- **승인·결제**: 승인-지문 결박 실전 케이스 보강, 건별 사용자 승인 UI, 계좌 원문 대신 PG 빌링키·네트워크 토큰.
- **운영**: 변조 방지 감사 로그(해시 체인), 보존 기간과 완전 삭제 정책, 출구 네트워크 방화벽, 레드팀 테스트 상시화.

---

## 참고 자료

- 개인정보보호위원회 「에이전틱 AI 개인정보 처리 안내서」(2026-12-28) — 보도자료: https://www.korea.kr/briefing/pressReleaseView.do?newsId=156795550 · 게시글: https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS217&mCode=G010030000&nttId=12765
- 연합뉴스, 「개보위 "AI에 예약·쇼핑 맡겨도 개인정보보호는 사업자 책임"」(2026-12-28): https://www.yna.co.kr/view/AKR20261228027100530
- 전자신문, 「개인정보위, AI 에이전트 개인정보 처리기준 마련…사업자 책임 명확화」(2026-12-28): https://www.etnews.com/20261228000266
- Evervault Browser Tokens: https://docs.evervault.com/browser-tokens · API 레퍼런스: https://docs.evervault.com/api
- VGS AI Data Firewall: https://www.verygoodsecurity.com/ai-data-firewall · VGS × Bedrock AgentCore(2026-06-17): https://www.verygoodsecurity.com/blog/posts/amazon-bedrock-agentcore-runs-your-agents-vgs-secures-the-data-they-touch
- Skyflow × Amazon Bedrock AgentCore Gateway (AWS Blog, 2026-11-19): https://aws.amazon.com/blogs/machine-learning/protect-agent-tool-calls-with-skyflow-and-amazon-bedrock-agentcore-gateway/
- Stripe Shared Payment Tokens: https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens
- 연합뉴스, 「SKT 010 번호 94.3% 사용 '고갈' 우려…정부 "문제없다"」(2017-09-21, 010 국번 0000~1999 사용 불가): https://www.yna.co.kr/view/AKR20170921068900017

---

**만든 사람** 김준서 · 이 저장소는 blind-token-proxy v2(2026-12-29)를 담고 있으며, 토스페이먼츠 테스트 API 실전 검증 결과를 포함합니다. 상용 제품의 대체가 아닌 원리 검증용 레퍼런스 구현입니다.

**MIT License**
