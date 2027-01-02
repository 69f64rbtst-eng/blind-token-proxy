# blind-token-proxy

AI 에이전트에게 개인정보 원문 대신 토큰을 주고, 사람이 승인한 요청에만 진짜 값을 넣어 보내는 로컬 프록시.
*A local proxy that gives AI agents opaque tokens instead of raw personal data, and injects real values only into requests a human approved.*

```bash
pip install -e ".[keyring,backup,mcp]"     # 설치 / install
btp init --domain api.example.com          # .env 와 마스터 키 만들기 / create .env and the master key in the OS keychain
btp serve                                  # 켜기 / run: proxy 127.0.0.1:8000, approval page 127.0.0.1:8002
```

`--domain` 에는 쓸 API 의 도메인을 적는다. 점검은 `btp doctor`. 바로 구경만 하려면 `python -m blind_token_proxy.demo`. 설정 예제는 [examples/](examples/README.md).

**[위협 모델과 남는 위험](docs/THREAT_MODEL.md) · [보안 제보](SECURITY.md)**

![Toss API Log vs Claude Desktop MCP](docs/toss-proof.png)

## 누가 쓰면 맞고, 누가 쓰면 안 맞는가

| 맞는 경우 | 안 맞는 경우 |
|---|---|
| 내 PC 의 에이전트에게 주문·예약·배송 접수를 맡기되 주소·전화는 주고 싶지 않은 개인·개발자 | 여러 사용자·회사가 함께 쓰는 서비스(멀티테넌시가 없다) |
| JSON 을 받는 REST API 를 부르는 경우 | 폼 인코딩이나 별도 API 키 헤더가 필요한 API(실제 Stripe 등), 브라우저 자동화 |
| 결제마다 사람이 한 번 눌러 확인할 수 있는 경우 | 사람 확인 없이 큰 금액을 자동 결제하려는 경우 |
| 에이전트를 다른 OS 계정이나 컨테이너에서 돌릴 수 있는 경우 | 에이전트가 같은 계정의 파일·터미널을 마음대로 쓰는 경우(키와 DB 를 직접 읽을 수 있다) |
| 원리를 읽고 고쳐 쓸 사람 | PCI DSS 인증이나 외부 보안 감사를 받은 제품이 필요한 경우(둘 다 받지 않았다) |

## v0.4.2 에서 바뀐 것

- **한글 모델을 받는 곳**: 기본은 이 저장소의 GitHub Release 다. `modelscope.cn` 은 `--allow-legacy-cdn` 을 붙였을 때만, 기본 주소에서 받지 못한 경우에 쓴다.
- **네트워크 없이 넣기**: `btp image-model --from <파일>`. 일반 파일만 받고(링크·네트워크 경로 거부), 크기와 SHA-256 이 맞을 때만 바꿔 끼운다. 틀리면 전에 있던 모델은 그대로다.
- **주소 검사**: https 만, 리다이렉트는 5번까지, 거칠 때마다 이름이 가리키는 모든 IP 가 공개 주소인지 확인하고 그 IP 로 접속한다. 환경변수의 프록시는 쓰지 않는다. 회사 프록시를 거쳐야 하는 PC 에서는 `--from` 을 쓴다.
- **`btp doctor`** 가 모델의 SHA-256 을 다시 계산한다.

```bash
btp image-model --print-info        # 파일 이름·SHA-256·저장 위치·라이선스
btp image-model                     # GitHub Release 에서 받는다. BTP_IMAGE_MODEL_URL 로 다른 https 주소를 쓸 수 있다
btp image-model --from "파일 경로"   # 다른 곳에서 받은 파일을 넣는다(네트워크 0회)
```

모델은 PaddleOCR PP-OCRv5 한국어 인식 모델을 RapidOCR 이 ONNX 로 바꾼 것이고 Apache License 2.0 이다. 저장소와 패키지에는 들어 있지 않다. 출처와 릴리스에 올릴 때 확인할 것은 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)에 있다.

## v0.4.1 에서 고친 것

- **Windows 에서 사진 가리기가 늘 시간을 넘기던 문제**: 글자 인식 프로그램이 부모가 끝났는지 보려고 stdin 을 계속 읽고 있었다. Windows 에서는 그동안 numpy 같은 DLL 이 불려 오며 stdin 을 만지다 멈춘다. 이제 stdin 은 사진을 받는 데만 쓰고, 부모는 프로세스 번호로 지켜본다. 작업 개체(Job Object)도 함께 써서 서버가 강제로 끝나도 남지 않는다.
- **빨라짐**: 모두 크고 또렷하게 읽혔고 읽지 못한 획도 없으면 두 번 읽지 않는다. 작거나 흐린 글씨가 있으면 그 부분만 키워 다시 읽는다.
- **`btp image-selftest --verbose`**: 가짜 번호 사진으로 이 PC 에서 정말 되는지, 어느 단계에서 멈추는지 보여 준다.

## v0.4.0 에서 더한 것

- **사진 가리기**: ChatGPT·Claude 에 사진을 고르거나 붙여넣거나 끌어다 놓으면 확장이 붙잡아 **별도 확장 창**에서 보여 준다. 이 PC 안에서 전화·주민번호·카드·계좌·이메일을 찾아 검은 상자(#111111)를 픽셀에 칠하고, 사람이 확인한 뒤 새로 만든 PNG 만 첨부한다.
- **메타데이터 제거**: 위치·촬영 정보, 내장 썸네일, 색 프로필, 설명 글, 투명한 곳 아래 숨은 픽셀까지 나가지 않는다. 출력 PNG 에는 `IHDR`·`IDAT`·`IEND` 만 있다.
- **못 읽으면 막는다**: 인식기가 없거나 시간이 넘거나 서버가 꺼져 있으면 첨부하지 않고, 직접 가리는 화면으로 바뀐다.
- **문서는 보호하지 않는다**: PDF·Word 같은 파일은 경고만 하고 그대로 지나간다.

```bash
pip install -e ".[dev,keyring,image]"   # rapidocr: 숫자·영어
btp image-model                         # 한글까지 읽는 모델(약 13MB)을 한 번 받는다. 사진은 나가지 않는다
btp doctor                              # '사진 가리기' 줄에서 무엇을 읽을 수 있는지 확인
btp image-selftest --verbose            # 가짜 번호로 실제 동작과 걸린 시간 확인
```

한글 모델 대신 [Tesseract](https://github.com/tesseract-ocr/tesseract) 에 한국어(`kor`) 자료를 깔아도 된다. 둘 다 있으면 둘 다 돌려 찾은 곳을 합친다. 한글을 못 읽어도 숫자로 된 번호는 찾지만, `계좌` 같은 말이 가까이 있는지는 알 수 없다. 한글 모델은 받는 것이 좋다: 잡음이 많은 시험 사진의 전화번호 18개를 한글 모델은 모두, 기본 모델은 16개 덮었다(가짜 번호로 만든 사진). 큰 사진(600만 화소 초과)은 줄여서 읽고 화면에 알린다.

놓칠 수 있는 것: 손글씨, 얼굴, QR·바코드, 90° 회전, 흐리거나 잡음이 많은 글씨, 이름, 주소, 두 줄에 나뉜 번호. **첨부하기 전에 직접 봐야 한다.**

## v0.3.3 에서 바뀐 것

- **결제 원장**: GET 이 아닌 요청은 보내기 직전에 `PENDING` 으로 디스크에 남긴다. 답을 끝까지 받지 못하거나(타임아웃·끊김·강제 종료) 5xx·408 이면 `UNKNOWN`(결과 미확인)이 된다. 실패로 적지 않고, 다시 보내지도 않는다.
- **결과 미확인 결제**: 같은 요청은 사람이 풀 때까지 `409` 로 막힌다. `btp status`·`btp doctor`·승인 화면 맨 위·`/healthz` 의 `unknown_payments`(건수만)에 보인다. 결제사에서 확인한 뒤 승인 화면이나 `btp resolve <번호> --paid | --not-paid` 로 적는다. 풀어도 승인은 새로 받아야 하고, 멱등성 키는 처음 것을 다시 쓴다.
- **종료 대기 시간 분리**: 일반 요청은 5초, 결제·변경 요청은 `PAYMENT_DRAIN_SECONDS`(기본 30초)까지 기다린다.
- **애매한 번호도 가린다**: 사업자등록번호·날짜형 주문번호 모양은 계좌와 구별할 수 없어 기본으로 가린다. 확장은 그런 번호가 있을 때만 "이번 대화에서 이 값만 그대로 보내기" 단추를 보여 준다. 예외는 메모리에만 있고 새로고침·탭 닫기·서버 끄기로 사라진다.
- **`tok_num_`**: 붙여 쓰거나 카드처럼 끊어 쓴 13~19자리는 검사 숫자(Luhn)가 맞으면 가리되, 가까이에 카드라는 말이 있을 때만 `tok_card_`, 은행·계좌라는 말이 있으면 `tok_acct_`(16자리까지), 아니면 `tok_num_` 으로 적는다.
- **종료 토큰 권한**: Windows 에서 `shutdown.token` 을 내 계정만 읽게 바꾼다. 안 되면 서버는 켜고 로그와 `btp doctor` 로 알린다.

## v0.3.2 에서 바뀐 것

- **카드 판별**: 검사 숫자(Luhn)가 맞는 15~16자리는 끊는 자리와 상관없이 가린다. 틀려도 네 자리씩 끊은 16자리는 전처럼 가린다.
- **정상 종료**: 스위치를 끄면 새 요청은 `503` 으로 거부하고, 하던 일은 5초까지 기다린 뒤 끝난다. 답이 없을 때만 강제로 끝낸다.
- **유휴 자동 종료**: `IDLE_TIMEOUT_MINUTES` 를 정하면 그 시간 동안 요청도 승인 대기도 없을 때 스스로 꺼진다. 기본은 꺼지지 않는다. 확장이 15초마다 보내는 상태 확인은 요청으로 세지 않으므로, 채팅 창을 열어 두기만 해도 꺼질 수 있다(꺼지면 전송은 막힌다).

## v0.3.1 에서 더한 것

- **서버 ON/OFF 스위치**: 크롬 확장 팝업에서 `btp serve` 를 켜고 끈다. `btp native-host install --ext-id <ID>` 로 한 번 등록한다([안내](extensions/chrome/README.md)).
- 호스트가 받는 말은 `start`·`stop`·`status` 셋뿐이고, 스스로 켠 프로세스(PID 와 생성 시각이 모두 같음)만 끈다.
- `/healthz` 가 서비스 이름을 함께 알린다. 팝업에서 답변이 겹쳐 보이던 것과 한글 Windows 에서 시험이 실패하던 것을 고쳤다.

## v0.3.0 에서 더한 것

```
 ChatGPT·Claude 웹 ─ content.js ─ background.js ──Origin+페어링 토큰──▶ 127.0.0.1:8000/ext ─ 금고
      (토큰만 나감)                     팝업에서만 원문 확인                                  │
 휴대폰 [승인]/[거절] ◀─ Telegram · Slack ◀── 프록시가 먼저 연결(여는 포트 없음) ── 승인·한도·실행(v0.2 그대로)
```

- **[크롬 확장](extensions/chrome/README.md)**: ChatGPT·Claude 에 보내기 직전 주민번호·전화·카드·계좌·이메일을 토큰으로 바꾼다. 프록시에 닿지 않으면 보내지 않는다. 원문은 확장 팝업에서만 본다.
- **메신저 승인 봇**: [Telegram](examples/telegram-approval/)·[Slack](examples/slack-approval/)에서 한 번 눌러 승인하고 바로 실행한다. 허용한 사용자와 대화방만 되고, 10만 원(`BTP_BOT_STEPUP_THRESHOLD`)을 넘으면 컴퓨터의 승인 화면으로 보낸다.
- 둘 다 설정하지 않으면 꺼져 있다. v0.2 의 DB 는 처음 켤 때 자동으로 올라간다(먼저 사본을 떠 두세요).

**남는 한계**

- **사이트 화면이 바뀌면 확장이 전송을 붙잡지 못할 수 있다.** 실제 ChatGPT·Claude 에서는 아직 시험하지 않았고, 같은 편집기를 쓴 가짜 페이지로만 확인했다.
- **입력하는 동안의 글은 웹 페이지가 읽을 수 있다.** 확장은 전송만 바꾼다. 이름·주소·첨부 파일은 찾지 못한다.
- **메신저 계정이나 휴대폰을 빼앗기면** 기준 금액 이하의 요청은 승인될 수 있다. 에이전트가 쓰는 브라우저에 그 메신저를 로그인해 두지 않는다.
- **악성 확장이나 이 컴퓨터의 관리자 권한을 얻은 프로그램은 막지 못한다.**

## v0.2.0 에서 바뀐 것

- **응답 2계층 방어**: 운영 모드에서는 정책의 `response_fields` 에 적은 필드만 에이전트에게 보인다. 그 위에서, 실측한 마스킹 우회 15종을 가린다.
- **금고**: 기록마다 AES-256-GCM 키, 요청에 쓰는 토큰만 전송 직전에 복호화, CVC·OTP·비밀번호 필드 거부.
- **키**: `env`(시험용)·`os_keyring`·`vault_http`. `btp key rotate`, `btp key split`/`recover`(Shamir, SLIP-39).
- **승인**: 승인 비밀을 따로 둔다. 승인 화면에서 한 번 누르면 승인과 실행이 끝난다. 승인 뒤 금액을 한도 안에서 바꿔도 403.
- **한도**: 수신처·경로별 건당·하루·한 달. 허용 도메인 목록.
- **운영**: `btp pause`/`resume`/`revoke`/`doctor`, `/readyz`, JSON 로그, 웹훅·Slack 알림, 해시 체인 감사 기록과 `btp report`.
- **운영 모드**(`BTP_ENV=prod`): 평문 키·예시 비밀값·빈 허용 도메인이면 켜지지 않는다.

**v2(0.1)에서 올릴 때**: DB 는 그대로 읽는다(먼저 사본을 떠 두세요). 승인에는 이제 `APPROVER_TOKEN` 이 필요하다. 없으면 승인 요청이 모두 403 이다. 새로 만드는 값은 `btp gen-env` 가 화면에 보여 준다.

## 승인하는 법

에이전트 요청이 `202 pending_approval` 로 멈추면 셋 중 하나로 승인한다.

1. **승인 화면** `http://127.0.0.1:8002/` : 승인 비밀로 들어가 금액·보내는 곳·만료 시각을 보고 **[결제 승인]**. 그 자리에서 실행되고, 에이전트는 MCP `approval_status` 로 가려진 결과를 받는다.
2. **명령** `btp approve <승인 번호>` : 승인만 한다. 에이전트가 같은 요청을 다시 보내면 한 번 실행된다.

3. **메신저** : Telegram·Slack 봇의 [승인]. 승인 화면과 같은 검사를 거쳐 바로 실행된다.

`WEBHOOK_URL` 을 정하면 승인 번호·수신처·금액·통화·만료 시각만 알림으로 보낸다. 링크나 주문 내용은 넣지 않으며, 알림이 실패해도 승인되지 않는다.

## 마스터 키 백업

```bash
btp key split --threshold 2 --shares 3      # 조각을 터미널에 하나씩 보여 준다. 종이에 옮겨 적는다
btp key recover --kid k1 --check            # 제대로 적었는지 확인(저장하지 않음)
```

> **조각들을 같은 PC·폴더·클라우드 계정에 함께 두면 보호 효과가 사라집니다. 서로 다른 오프라인 장소나 기기에 하나씩 따로 보관하세요.**
> 키를 회전하면 전에 만든 조각은 새 키를 되살리지 못합니다. 다시 나누세요.

## 감사 리포트

```bash
btp report --from 2026-12-01 --to 2026-12-31 --format md --out report.md   # json·csv 도 가능
```

체인이 끊겼거나 원문이 의심되는 기록이 있으면 종료 코드가 1 이다. 체인 끝 값(head)을 다른 곳에 적어 두고 `--anchor` 로 비교해야 끝을 잘라 낸 것까지 안다.

## Docker (리눅스)

```bash
docker build -t blind-token-proxy:0.4.2 .
docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --network host --env-file ./btp-prod.env -v btp-data:/data blind-token-proxy:0.4.2
```

컨테이너 안에서도 `127.0.0.1` 에만 열리므로 `-p` 로는 닿지 않는다. 키는 `KEY_PROVIDER=vault_http` 로 받는다. 환경변수는 `docker inspect` 에 보이므로, 비밀값은 파일로 붙이고 `ADMIN_TOKEN_FILE`·`AGENT_TOKEN_FILE`·`APPROVER_TOKEN_FILE`·`AUDIT_HMAC_SALT_FILE`·`VAULT_TOKEN_FILE` 을 쓰는 편이 낫다.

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
10. 예외 메시지·서버 로그·감사 로그에는 원문을 쓰지 않고, SQLite 에는 암호문만 둔다(시험이 DB 파일 바이트까지 훑는다).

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

- 마스터 키링(`{kid: fernet_key}` + 사용 중인 kid)으로 **토큰별 DEK**(AES-256-GCM)를 감싼다. `btp key rotate` 는 새 키로 모든 DEK 를 한 트랜잭션에서 다시 감싼다. 키를 둘 곳은 `KEY_PROVIDER` 로 고른다.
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
- 승인은 승인 화면, `btp approve`, `POST /admin/approvals/{id}/approve`(또는 `/deny`) 셋이다. API 는 `ADMIN_TOKEN` 과 `X-Approver-Token` 이 모두 있어야 하며, 승인 비밀이 없으면 403, 에이전트 토큰으로는 401.
- 승인은 **요청 지문**(메서드·스킴·호스트·포트·경로·쿼리·본문·토큰 id의 SHA-256, 토큰화된 요청 기준)에 묶여 있고 **1회성**이다. 승인 후 같은 지문으로 다시 보내면 `consume()` 후 실행, 이미 소비됐으면 `409 REPLAY_BLOCKED`.
- 금액 한도(`max_amount` 또는 `SPEND_LIMITS`)가 걸린 요청은, 같은 곳으로 승인받고 아직 쓰지 않은 요청이 있을 때 내용이 다르면 403(`APPROVAL_DIGEST_MISMATCH`)이다. 한도가 없는 토큰은 새 승인(202)을 요청한다. 어느 쪽도 앞의 승인으로는 나가지 않는다.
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
- 응답 최대 2 MiB, 연결 5초·전체 15초. 초과·타임아웃·업스트림 오류는 모두 502 고정 문구. GET 이 아닌 요청의 502 는 실패가 아니라 **결과를 모른다**는 뜻이다.
- 에이전트에게 보이는 오류 코드는 `400 BAD_REQUEST`, `403 POLICY_DENIED`, `409 REPLAY_BLOCKED`, `502 PROXY_FAIL_CLOSED`, `503 PROXY_PAUSED`, `503 PROXY_SHUTTING_DOWN`과 `202 pending_approval`뿐이다.

### 감사 로그 — `audit.py`

- 이벤트: `token_issued`, `token_revoked`, `token_purged`, `token_frozen`, `call_blocked`, `approval_requested`, `approval_approved`, `approval_denied`, `call_executed`.
- 토큰은 alias 대신 HMAC 지문(`token_fp = HMAC(salt, alias)[:16]`). 본문·alias·원문·쿼리 값은 저장하지 않는다. `path`는 정책에 적힌 경로만(에이전트가 적은 경로는 `[unlisted]`). 기록마다 앞 기록의 SHA-256 을 잇는다.
- `httpx` 로거는 WARNING으로 올려 치환된 쿼리가 로그에 찍히지 않게 한다.

### 서버 API — `server.py`

인증은 `Authorization: Bearer` 상수시간 비교. `/admin/*`는 `ADMIN_TOKEN`, `/agent/*`는 `AGENT_TOKEN`(둘 다 필수). `/healthz`·`/readyz`는 무인증.

| 메서드 | 경로 | 인증 | 하는 일 |
|---|---|---|---|
| POST | `/admin/tokens` | ADMIN | 원문·힌트·정책(금액 한도·승인 포함) 등록 → 201 토큰 메타데이터(원문 없음) |
| GET | `/admin/tokens` | ADMIN | 토큰 메타데이터 목록(만료분 purge 후) |
| DELETE | `/admin/tokens/{id_or_alias}` | ADMIN | 폐기 + 암호 파쇄 |
| GET | `/admin/audit?limit=200` | ADMIN | 감사 로그 |
| GET | `/admin/approvals?status=pending` | ADMIN | 승인 대기 목록 |
| POST | `/admin/approvals/{id}/approve` | ADMIN + 승인 비밀 | 승인 (pending·만료 전만) |
| POST | `/admin/approvals/{id}/deny` | ADMIN + 승인 비밀 | 거부 |
| POST | `/admin/pause` | ADMIN | 전체 아웃바운드 정지(`503 PROXY_PAUSED`) |
| POST | `/admin/resume` | ADMIN + 승인 비밀 | 정지 해제 |
| GET | `/admin/status` | ADMIN | 정지 여부, 감사 체인 검사 |
| POST | `/admin/purge` | ADMIN | 만료 토큰 암호 파쇄 |
| GET | `/agent/tokens` | AGENT | 활성 토큰 alias + 힌트 |
| POST | `/agent/call` | AGENT | 승인·리플레이·주입·마스킹 파이프라인 |
| GET | `/agent/approvals/{id}` | AGENT | 승인 상태와 가려진 실행 결과(승인은 불가) |

토큰 수정 라우트(PUT/PATCH)는 없다.

### 데모·가짜 쇼핑몰·MCP 래퍼·토스 데모 스크립트

- `mock_shop.py`(기본 `127.0.0.1:8001`): `POST /shipping-quote`(힌트만으로 배송비), `POST /orders`(주문 저장 후 악성·변형 에코 — 헤더 에코, 원문 메시지, compact 전화, `+82`, URL 인코딩·이중 인코딩, HTML 엔티티, `\uXXXX`, Base64, NFD, 전각, 제로폭, 주소 조각, 중첩 JSON, 원문을 키로), `/orders/redirect`(302), `/orders/error`(500), `/orders/unsupported`, `/orders/html`. 원문을 그대로 SQLite에 저장해 프록시가 진짜 값을 전달했음을 증명한다.
- `demo.py`(`python -m blind_token_proxy.demo`): 임시 키·임시 DB로 두 서버를 띄워 7단계를 돌리고, 마지막에 응답·감사·로그·DB 바이트에서 원문을 스캔해 `ZERO_LEAK_SCAN: PASS`를 출력한다.
- `mcp_server.py`: stdio MCP 래퍼. 도구 3개(`list_token_hints`, `proxy_call`, `approval_status`)만 노출하고 `/agent/*`만 부른다. 관리자 API·`ADMIN_TOKEN`은 노출하지 않는다.
- `scripts/start_toss_demo.py`: 토스페이먼츠 테스트 API용 시연 스크립트. 프록시(+가상 토큰 3종: 이름·전화번호·이메일, 한도 15,000원, 사람 승인 필요)를 띄우고, `config`로 Claude Desktop MCP 설정 JSON을 출력하고, `approve`로 대기 중 승인을 처리한다.

---

## 파일 구조

```
blind-token-proxy/
├── blind_token_proxy/
│   ├── cli.py           # btp 명령
│   ├── doctor.py        # btp doctor
│   ├── config.py        # Settings·운영 모드 강제 규칙
│   ├── keys.py          # KeyProvider(env·os_keyring·vault_http)
│   ├── backup.py        # Shamir 키 백업(SLIP-39)
│   ├── crypto.py        # 키링, DEK 봉투 암호화, 키 회전
│   ├── fpt.py           # FPT 생성·Luhn·예약 대역
│   ├── vault.py         # 토큰 발급·조회·폐기·파기, 힌트, real_hash
│   ├── policy.py        # 허용 목록·Mandate·거부 동결
│   ├── schema.py        # 응답 필드 허용 목록(1계층)
│   ├── redactor.py      # 변형 마스킹(2계층), assert_no_leak
│   ├── variants.py      # 역순·한글 숫자·로마자·압축 등 표기 풀기
│   ├── netguard.py      # URL 검증, resolve-and-pin, SSRF 차단
│   ├── approvals.py     # 승인 요청/승인/소비, request_digest, 결제 원장
│   ├── approval_ui.py   # 승인 화면(127.0.0.1:8002)
│   ├── notifier.py      # 웹훅·Slack 알림
│   ├── bot_approvals.py # Telegram·Slack 승인 봇
│   ├── extension_api.py # 크롬 확장용 /ext 경로
│   ├── image_redact.py  # 사진 검사·가리기·메타데이터 제거
│   ├── ocr_worker.py    # 글자 인식 자식 프로그램
│   ├── process_tree.py  # 자식 프로그램 끝내기·부모 감시
│   ├── image_model.py   # btp image-model
│   ├── image_selftest.py # btp image-selftest
│   ├── native_host.py   # 확장의 서버 스위치(Native Messaging)
│   ├── lifecycle.py     # 정상 종료·유휴 자동 종료
│   ├── detector.py      # 글에서 개인정보 모양 찾기
│   ├── limits.py        # 수신처별 건당·하루·한 달 한도
│   ├── control.py       # 비상 정지
│   ├── audit.py         # 원문 없는 감사 로그, 해시 체인
│   ├── report.py        # btp report
│   ├── logs.py          # JSON 로그
│   ├── proxy.py         # 호출 파이프라인
│   ├── server.py        # FastAPI 앱 (create_app)
│   ├── mock_shop.py     # 가짜 쇼핑몰 (8001)
│   ├── mcp_server.py    # stdio MCP 래퍼 (선택)
│   └── demo.py          # 7단계 시연 + zero-leak 스캔
├── extensions/chrome/   # 크롬 확장(Manifest V3)
├── docs/THREAT_MODEL.md · SECURITY.md · examples/
├── pyproject.toml · Dockerfile · .github/workflows/ci.yml
├── scripts/
│   ├── export_audit_report.py  # btp report 와 같다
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
│   ├── test_toss.py · test_keys.py · test_ops.py
│   ├── test_bot_approvals.py · test_extension.py · test_native_host.py · test_lifecycle.py
│   ├── test_payments.py · test_image_redact.py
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
pip install -e ".[dev]"

pytest -v                                      # 전체 테스트
python -m blind_token_proxy.demo               # 7단계 시연 + ZERO_LEAK_SCAN: PASS
```

### 검증 상태 (v0.1, 2026-12-29 실행)

아래는 v0.1 의 기록이다. v0.2.0 이후로 실제 토스 API 를 다시 부르는 시험은 아직 하지 않았다.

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
- **`requirements-mcp.txt` 한글 주석 cp949 디코드 에러** — Windows PowerShell 기본 인코딩에서 설치·실행이 실패한다. v0.2.0 에서 주석을 영문으로 바꿔 없앴다.
- **최신 Windows MSIX Claude Desktop 설정 경로** — `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`. (구버전 `%APPDATA%\Claude\claude_desktop_config.json`이 아니다.)
- `scripts\start_toss_demo.py config`가 출력한 `AGENT_TOKEN`은 `.env`를 다시 만들면 바뀐다. 그때는 설정 JSON을 다시 붙여 넣고 Claude Desktop을 완전히 껐다 켠다.

---

## 환경 변수

| 환경변수 | 기본값 | 뜻 |
|---|---|---|
| `ADMIN_TOKEN` | (필수) | 관리자 API Bearer. 16자 이상, 없으면 기동 실패 |
| `AGENT_TOKEN` | (필수) | `/agent/*` Bearer. `ADMIN_TOKEN`과 달라야 한다 |
| `APPROVER_TOKEN` | (prod 필수) | 승인·정지 해제용 비밀. 다른 두 토큰과 달라야 한다. 없으면 아무도 승인할 수 없다 |
| `BTP_ENV` | `dev` | `prod` 면 위험한 설정으로 기동하지 않는다 |
| `KEY_PROVIDER` | `env` | `env`(시험용)·`os_keyring`·`vault_http`. `aws_kms` 는 미구현이라 거부 |
| `VAULT_MASTER_KEYS` / `VAULT_ACTIVE_KID` | (env 일 때 필수) | `{"k1":"<Fernet 키>"}` 와 사용할 키 id |
| `VAULT_ADDR` / `VAULT_TOKEN` / `VAULT_KV_MOUNT` / `VAULT_KV_PATH` / `VAULT_CACERT` | - | `vault_http` 접속(KV v2) |
| `ALLOWED_DOMAINS` | (prod 필수) | 쉼표로 나눈 허용 도메인. 토큰 정책보다 먼저 본다 |
| `SPEND_LIMITS` | - | `[{"host","path","currency","per_call","daily","monthly"}]` JSON. 한국 시간 기준(`LIMIT_UTC_OFFSET_HOURS=9`) |
| `RESPONSE_SCHEMA` | dev `loose`, prod `strict` | `strict` 는 허용한 응답 필드만 보여 준다 |
| `APPROVAL_UI_PORT` | `8002` | 승인 화면 포트. `0` 이면 켜지 않는다 |
| `MAX_PENDING_APPROVALS` | `20` | 동시에 기다릴 수 있는 승인 수 |
| `WEBHOOK_URL` / `WEBHOOK_KIND` | - / `generic` | 승인 알림. `generic` 또는 `slack` |
| `ALLOWED_EXT_ID` / `EXT_PAIRING_TOKEN` | - | 크롬 확장. `btp pair-extension <확장 ID>` 로 만든다 |
| `EXT_TOKEN_TTL_SECONDS` | `86400` | 확장이 만든 토큰의 보관 시간 |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` / `TELEGRAM_ALLOWED_USER_IDS` | - | Telegram 승인 봇 |
| `SLACK_BOT_TOKEN` / `SLACK_APP_TOKEN` / `SLACK_CHANNEL_ID` / `SLACK_ALLOWED_APPROVER_IDS` | - | Slack 승인 봇(`pip install -e ".[slack]"`) |
| `IDLE_TIMEOUT_MINUTES` | `0` | 이만큼(분) 요청도 승인 대기도 없으면 스스로 종료한다. `0` 이면 끄지 않는다. 음수나 정수가 아닌 값이면 켜지지 않는다 |
| `PAYMENT_DRAIN_SECONDS` | `30` | 종료할 때 결제·변경 요청(GET 이 아닌 것)을 기다리는 시간(초). 5~600 |
| `MAX_IMAGE_BYTES` / `MAX_IMAGE_PIXELS` | `10485760` / `25000000` | 받는 사진의 파일 크기(최대 30MB)와 화소 수(최대 5천만) |
| `OCR_ENGINE` | `auto` | `auto`(깔린 것 모두) · `rapidocr` · `tesseract` |
| `OCR_TIMEOUT_SECONDS` / `OCR_CONCURRENCY` | `20` / `1` | 사진 한 장을 읽는 시간(1~24초. 크롬이 30초에 끊는다)과 동시에 읽는 수(1~2) |
| `BTP_BOT_STEPUP_THRESHOLD` | `100000` | 이 금액(원)을 넘으면 메신저에서 승인할 수 없다 |
| `TELEGRAM_MODE` / `SLACK_MODE` | `polling` / `socket` | `webhook` 은 `BOT_WEBHOOK_PORT` 와 서명용 비밀이 더 필요하다 |
| `AUDIT_HMAC_SALT` | (필수) | 감사 로그 지문용 HMAC salt (랜덤 hex) |
| `DB_PATH` | `./data/blind_token_proxy.db` | 금고 SQLite 경로 |
| `MOCK_SHOP_DB_PATH` | `./data/mock_shop.db` | 가짜 상점 SQLite 경로 |
| `PROXY_HOST` / `PROXY_PORT` | `127.0.0.1` / `8000` | 프록시 바인드. 루프백이 아니면 `ALLOW_NONLOCAL_BIND=1` 도 있어야 켜진다 |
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

HSM/KMS·멀티테넌시·mTLS·PCI DSS 인증·ML 기반 PII 탐지·브라우저 세션 프록시·문서/이미지 처리·외부 불변 감사 저장·대시보드가 없다. **상용 제품의 대체가 아니라 원리 증명 레퍼런스 구현**이다.

---

## 현재 한계 (정직하게)

전체 목록은 [위협 모델](docs/THREAT_MODEL.md)에 있다.

### 마스킹의 한계

- **아는 변형만 가린다.** v0.1 에서 실측한 우회 15종은 시험으로 확인하지만, 모르는 16번째는 통과할 수 있다. 뜻을 풀어 쓴 글("이천에서 하나 모자란 수"), 임의의 암호, 여러 응답에 나눠 보낸 조각, 이미지가 그렇다.
- 그래서 주 방어는 응답 필드 허용 목록이다. `message` 같은 자유 문장 필드를 허용하면 그만큼 위험이 늘어난다.
- **짧은 조각은 문맥이 있어야 가린다.** 전화 끝 4자리나 건물번호만 아무 설명 없이 오면 주문번호·수량과 구별할 수 없어, 필드 이름이나 앞말이 가리킬 때만 가린다.
- **그 요청에 쓴 토큰만 안다.** 상점이 다른 토큰의 주소·이름을 돌려주면 가리지 못할 수 있다(복호화를 줄인 대가).
- 가끔 과하게 가린다. 우연히 등록한 번호와 8자리가 이어서 같은 주문번호는 토큰으로 바뀐다.

### 구조적 한계

- **프록시를 거치지 않는 길은 막지 못한다.** 에이전트가 같은 PC의 셸로 `.env`·DB를 읽거나 상점을 직접 부르면 보호되지 않는다. 에이전트는 다른 OS 사용자나 컨테이너에서 돌리고, 네트워크는 프록시로만 열어야 한다. 파일·터미널을 다루는 다른 MCP가 켜져 있으면 같은 이유로 보호가 깨진다.
- **오라클 추측이 가능하다.** 에이전트가 짐작한 값을 보내 응답에서 토큰으로 바뀌는지 보면 맞았는지 알 수 있다. v2는 에이전트에게 일률 `POLICY_DENIED`만 주고 거부 5회에 토큰을 동결해 완화했지만 본질적으로 남는다.
- **FPT 입력 제한**: 전화 FPT는 정규화 결과가 `010` 휴대폰일 때만 발급한다. 지역번호·대표번호는 opaque만 쓴다.
- **에이전트 API는 모든 활성 토큰을 본다**(단일 사용자 전제). `GET /agent/tokens`는 alias·힌트·남은 횟수·만료만 주고 원문·정책 내부값은 주지 않는다.
- **사용자가 채팅창에 원문을 직접 적으면 에이전트는 이미 본 것이다.** 등록은 분리된 관리자 API에서 해야 한다.
- 3xx는 502로 끊지만, 업스트림이 4xx/5xx 본문에 원문을 담아 돌려주는 경우는 상태 코드는 유지하되 마스킹해서 통과시킨다(테스트 확인).
- **KMS/HSM 연동은 없다.** OS 키 저장소의 키는 같은 OS 계정의 다른 프로그램도 읽을 수 있다.
- **이 프로젝트는 외부 보안 감사를 받지 않았다.**
- **Windows**: 최신 MSIX Claude Desktop은 설정 경로가 `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`이다.

---

## 비목표 (Non-goals)

- 상용 결제 토큰화/PCI DSS 제품이 **아니다**. 결제 자격증명(카드망 토큰·Stripe SPT·국내 PG)의 대체가 아니다.
- 브라우저 자동화 세션 프록시가 **아니다**. 크롬 확장은 채팅 글을 가리는 데만 쓴다.
- 모델 자체의 프롬프트 인젝션을 막는 LLM 방화벽이 **아니다**. 모델이 무엇을 하든 토큰의 capability 밖으로 피해가 나가지 않게 하는 구조다.
- ML 기반 개인정보 탐지기나 문서(PDF·이미지)·음성·이메일 마스킹 도구가 **아니다**. 등록된 값과 그 변형만 가린다.
- 멀티테넌시·mTLS·KMS/HSM·레이트 리밋·대시보드·Kubernetes 배포는 범위 밖이다(실서비스 로드맵).
- 법률 검토나 가명정보 해당성 판단이 **아니다**.

---

## 실서비스로 갈 때 (로드맵)

- **키 관리**: 마스터 키를 KMS/HSM에 두고 봉투 암호화, 키 교체 자동화, 접근 기록.
- **통신·인증**: 에이전트↔프록시 mTLS, 에이전트별 신원과 토큰 소유권, 요청 빈도 제한.
- **마스킹**: 개인정보 탐지기, 도로명주소 API 연동 정규화.
- **승인·결제**: 계좌 원문 대신 PG 빌링키·네트워크 토큰, 외부 API 키 주입의 일반화, 폼 인코딩.
- **운영**: 감사 체인 끝 값의 외부 보관 자동화, 보존 기간과 완전 삭제 정책, 출구 네트워크 방화벽, 레드팀 테스트 상시화.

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

**만든 사람** 김준서 · 토스페이먼츠 테스트 API 실전 검증 결과(v0.1, 2026-12-29)를 포함합니다. 상용 제품의 대체가 아닌 원리 검증용 레퍼런스 구현입니다.

**MIT License**
