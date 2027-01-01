# Slack 승인 봇

1. `api.slack.com/apps` → **Create New App → From a manifest** 에 `manifest.json` 을 붙여 앱을 만듭니다.
2. **Basic Information → App-Level Tokens** 에서 `connections:write` 권한의 토큰(`xapp-`)을, 워크스페이스에 설치해 봇 토큰(`xoxb-`)을 받습니다.
3. 승인할 사람만 있는 비공개 채널에 봇을 초대합니다.
4. `settings.env` 를 `.env` 에 붙이고 값을 바꿉니다. `pip install -e ".[slack]"` 을 한 뒤 `btp serve` 를 다시 켭니다.

**webhook 모드(선택)**: HTTPS 리버스 프록시가 있을 때만 `SLACK_MODE=webhook`, `BOT_WEBHOOK_PORT=8003`, `SLACK_SIGNING_SECRET` 을 정하고, 앱의 Interactivity Request URL 을 `https://<내 주소>/slack/interactions` 로 둡니다. 5분이 지난 요청과 서명이 틀린 요청은 거부합니다.

Slack 계정을 빼앗기면 기준 금액 이하의 요청이 승인될 수 있습니다. 2단계 인증을 켜고, 에이전트가 쓰는 브라우저에는 로그인하지 마세요.
