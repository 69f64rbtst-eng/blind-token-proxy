# 설정 예제

앞의 세 폴더는 구성이 같습니다. 모든 값은 실존하지 않는 시험용입니다.

| 폴더 | 쓰임 |
|---|---|
| `toss-payments` | 토스페이먼츠 **테스트** 키로 가상계좌 발급 |
| `stripe-style` | 결제 의도(payment intent) 모양의 **JSON** API 를 가진 내 서버 |
| `custom-rest` | 돈이 오가지 않는 배송 접수 같은 REST API |
| `telegram-approval`, `slack-approval` | 휴대폰에서 승인하는 봇(폴더 안 README 참고) |

1. `settings.env` 의 내용을 `.env` 에 붙입니다(`btp init` 이 만든 비밀값 아래. `ALLOWED_DOMAINS` 는 한 줄만 남깁니다).
2. `tokens.json` 의 항목을 하나씩 등록합니다. 개인정보 값은 본인 것으로 바꿉니다.
   ```
   curl -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
        -d @token.json http://127.0.0.1:8000/admin/tokens
   ```
3. 응답의 `alias` 를 `request.json` 의 `tok_..._...` 자리에 넣어 에이전트에게 줍니다.

**알아 둘 것**

- 프록시는 본문을 JSON 으로만 보냅니다. 실제 Stripe API 는 폼 인코딩과 비밀 키 헤더를 요구하므로 **그대로 연결되지 않습니다.**
  `stripe-style` 은 비슷한 모양의 내 서버를 위한 예제입니다.
- 외부 API 키를 대신 넣어 주는 기능은 토스 테스트 키에만 있습니다. 다른 API 의 키가 필요하면 지금은 쓸 수 없습니다.
