# Telegram 승인 봇

1. Telegram 의 `@BotFather` 에서 `/newbot` 으로 **이 용도로만 쓸** 봇을 만들고 토큰을 받습니다.
2. 봇과의 대화를 열어 아무 말이나 보낸 뒤, 내 숫자 ID 를 확인합니다(`https://api.telegram.org/bot<토큰>/getUpdates` 의 `from.id`).
3. `settings.env` 를 `.env` 에 붙이고 값을 바꾼 뒤 `btp serve` 를 다시 켭니다.

프록시가 켜질 때 이 봇의 webhook 과 밀린 소식을 지웁니다. 다른 곳에 쓰는 봇을 넣지 마세요.

**webhook 모드(선택)**: HTTPS 리버스 프록시가 있을 때만 `TELEGRAM_MODE=webhook`, `BOT_WEBHOOK_PORT=8003`, `TELEGRAM_WEBHOOK_SECRET`(32자 이상)을 정하고, `setWebhook` 의 `secret_token` 에 같은 값을 넣습니다. 바깥에는 `/telegram/webhook` 경로만 여세요.

메신저 계정을 빼앗기면 기준 금액 이하의 요청이 승인될 수 있습니다. 2단계 인증을 켜고, 에이전트가 쓰는 브라우저에는 로그인하지 마세요.
