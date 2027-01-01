"""Slack·Telegram 승인 봇. 실제 토큰도 외부 연결도 쓰지 않는다."""
import hashlib
import hmac
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from urllib.parse import urlencode

import httpx
import pytest
from conftest import PHONE, Api, assert_clean
from fastapi.testclient import TestClient

from blind_token_proxy.bot_approvals import Click, create_webhook_app, slack_signature_ok
from blind_token_proxy.config import Settings
from blind_token_proxy.keys import ConfigError

TG_TOKEN = "123456789:" + "A" * 35
TELEGRAM = {"telegram_bot_token": TG_TOKEN, "telegram_chat_id": "777", "telegram_allowed_user_ids": ("777",)}
SLACK = {"slack_bot_token": "xoxb-dummy-0000000000", "slack_app_token": "xapp-dummy-0000000000",
         "slack_channel_id": "C0DUMMY00", "slack_allowed_approver_ids": ("U0DUMMY00",)}
SIGNING, HOOK_SECRET = "dummy-signing-secret-000", "h" * 40
LIMITED = {"max_amount": 500000, "currency": "KRW", "require_human_approval": True}


class Messenger:
    """가짜 메신저 서버. 봇이 보낸 것을 모으고, 눌린 단추를 만들어 준다."""

    def __init__(self, bot):
        self.bot, self.calls, self.updates, self.fail = bot, [], [], False
        bot._call = self.call

    def call(self, url, payload, headers=None, timeout=5):
        from blind_token_proxy.notifier import NotifyFailed
        method = url.rsplit("/", 1)[1]
        self.calls.append((method, payload))
        if self.fail:
            raise NotifyFailed
        if method == "getUpdates":
            updates, self.updates = self.updates, []
            return {"ok": True, "result": updates}
        return {"ok": True, "ts": "1700000000.000100", "result": {"message_id": 5}}

    def sent(self, *methods):
        return [p for m, p in self.calls if m in methods]

    @property
    def message(self):
        return self.sent("sendMessage", "chat.postMessage")[-1]

    @property
    def text(self):
        return self.message["text"] if self.bot.name == "TELEGRAM" else self.message["blocks"][0]["text"]["text"]

    @property
    def edited(self):
        last = self.sent("editMessageText", "chat.update")[-1]
        assert "reply_markup" not in last and len(last.get("blocks", [0])) == 1  # 단추가 사라진다
        return last["text"] if self.bot.name == "TELEGRAM" else last["blocks"][0]["text"]["text"]

    @property
    def buttons(self):
        if self.bot.name == "TELEGRAM":
            return {b["text"]: b["callback_data"] for b in self.message["reply_markup"]["inline_keyboard"][0]}
        return {b["text"]["text"]: b["value"] for b in self.message["blocks"][1]["elements"]}

    def click(self, label="승인", user=None, chat=None, data=None):
        return Click(user or self.bot.users[0], chat or self.bot.chat_id, data or self.buttons[label], "5", "cb1")


def make(client, shop, **settings):
    api = Api(replace(client.settings, **settings), shop)
    api.bots = [Messenger(b) for b in api.app.state.engine.bots]
    return api


@pytest.fixture(params=[TELEGRAM, SLACK], ids=["telegram", "slack"])
def api(request, client, mock_server):
    return make(client, mock_server, **request.param)


def pay(api, amount=15000, policy=None):
    alias = api.issue("phone", {**LIMITED, **(policy or {})})
    body = {"items": ["감귤"], "amount": amount, "currency": "KRW", "shipping_address": "서울", "phone": alias}
    return body, api.call(body)


def refusals(api):
    return [(e["error"], e["reason_code"]) for e in api.audit() if e["event"] == "approval_refused"]


def status(api):
    return [s for s, in api.sql("SELECT status FROM approvals ORDER BY created_at")]


# ---- 승인·거절 ----


def test_one_tap_approves_executes_and_updates_message(api, mock_server):
    bot = api.bots[0]
    body, r = pay(api)
    assert r.status_code == 202 and mock_server.received == []
    reply = bot.bot.handle(bot.click())
    assert (reply.status, reply.code) == (200, "OK")
    assert mock_server.count == 1 and status(api) == ["consumed"]
    assert bot.edited.startswith("[승인 완료]") and "HTTP 201" in bot.edited
    event = next(e for e in api.audit() if e["event"] == "approval_approved")
    assert event["reason_code"] == f"VIA_{bot.bot.name}"
    got = api.http.get(f"/agent/approvals/{r.json()['approval_id']}", headers=api.auth_agent()).json()
    assert got["status"] == "consumed" and got["result"]["http_status"] == 201
    assert api.call(body).status_code == 409 and mock_server.count == 1


def test_deny(api, mock_server):
    bot = api.bots[0]
    pay(api)
    assert bot.bot.handle(bot.click("거절")).status == 200
    assert status(api) == ["denied"] and mock_server.received == [] and bot.edited.startswith("[거절됨]")
    assert bot.bot.handle(bot.click()).status == 409 and mock_server.received == []


def test_message_has_only_metadata(api):
    bot = api.bots[0]
    body, r = pay(api)
    bot.bot.handle(bot.click())
    lines = bot.text.splitlines()
    assert [x.partition(":")[0] for x in lines] == ["[승인 대기]", "승인 ID", "수신처", "금액", "만료"]
    assert r.json()["approval_id"] in lines[1] and api.shop.host in lines[2] and "15,000 KRW" in lines[3]
    assert list(bot.buttons) == ["승인", "거절"]
    everything = json.dumps(bot.calls, ensure_ascii=False)
    assert_clean(everything)
    for private in (body["phone"], "감귤", "/orders", PHONE[-4:], api.settings.approver_token):
        assert private not in everything


def test_button_data_fits_telegram_limit(api):
    pay(api)
    assert all(len(d.encode()) <= 64 for d in api.bots[0].buttons.values())


# ---- 이중 클릭·만료·변조 ----


def test_parallel_double_click_executes_once(api, mock_server):
    bot = api.bots[0]
    pay(api)
    click = bot.click()
    with ThreadPoolExecutor(8) as pool:
        replies = list(pool.map(lambda _: bot.bot.handle(click), range(8)))
    assert sorted(r.status for r in replies) == [200] + [409] * 7
    assert mock_server.count == 1
    assert refusals(api) == [("REPLAY_BLOCKED", "APPROVAL_NOT_PENDING")] * 7


def test_click_after_expiry(api, mock_server):
    bot = api.bots[0]
    pay(api)
    api.sql("UPDATE approvals SET expires_at = '2000-01-01T00:00:00.000000+00:00'")
    reply = bot.bot.handle(bot.click())
    assert reply.status == 409 and "만료됨" in reply.text and mock_server.received == []
    bot.bot.sweep()
    assert bot.edited.startswith("[만료됨]")


def test_tampered_callbacks_refused(api, mock_server):
    bot = api.bots[0]
    pay(api)
    approve, deny = bot.buttons["승인"], bot.buttons["거절"]
    kind, number, tag = approve.split(":")
    bad = [
        f"a:{number}:{deny.split(':')[2]}", f"a:{'0' * 16}:{tag}", f"{kind}:{number}:{'A' * 22}",
        f"{kind}:{number}", approve + "x", "apr_" + number, "", "a" * 5000, f"{kind}:{number}:{'가' * 22}",
    ]
    for data in bad:
        click = replace(bot.click(), data=data)
        assert bot.bot.handle(click).status == 403, data
    assert set(refusals(api)) == {("POLICY_DENIED", "BOT_CALLBACK_INVALID")} and len(refusals(api)) == len(bad)
    assert status(api) == ["pending"] and mock_server.received == []


def test_button_of_one_request_cannot_approve_another(api, mock_server):
    bot = api.bots[0]
    body, _ = pay(api)
    first = bot.buttons["승인"]
    api.call({**body, "amount": 90000})
    second = bot.buttons["승인"]
    mixed = f"a:{second.split(':')[1]}:{first.split(':')[2]}"
    assert bot.bot.handle(bot.click(data=mixed)).status == 403
    assert mock_server.received == []


def test_tag_is_bound_to_request_digest(api, mock_server):
    bot = api.bots[0]
    pay(api)
    api.sql("UPDATE approvals SET request_digest = ?", "0" * 64)
    assert bot.bot.handle(bot.click()).status == 403 and mock_server.received == []


def test_changed_amount_after_bot_approval_is_blocked(api, mock_server):
    """승인 뒤 한도 안에서 금액을 바꾼 요청은 봇으로 승인했어도 403."""
    bot = api.bots[0]
    body, r = pay(api)
    api.app.state.engine.forget(r.json()["approval_id"])  # 프록시가 다시 켜진 상황: 바로 실행할 요청이 없다
    assert bot.bot.handle(bot.click()).status == 200
    assert "다시 보내게" in bot.edited and status(api) == ["approved"]
    assert api.call({**body, "amount": 14000}).status_code == 403
    assert mock_server.received == []


def test_buttons_from_previous_run_do_not_work(client, mock_server):
    old = make(client, mock_server, **TELEGRAM)
    pay(old)
    fresh = make(client, mock_server, **TELEGRAM)
    assert fresh.bots[0].bot.handle(old.bots[0].click()).status == 403


# ---- 권한·고액 ----


def test_unlisted_user_or_chat_refused(api, mock_server):
    bot = api.bots[0]
    pay(api)
    for over, reason in (({"user": "U0STRANGER"}, "BOT_USER_NOT_ALLOWED"), ({"user": "778"}, "BOT_USER_NOT_ALLOWED"),
                         ({"chat": "-100999"}, "BOT_CHAT_NOT_ALLOWED")):
        for label in ("승인", "거절"):
            reply = bot.bot.handle(bot.click(label, **over))
            assert (reply.status, reply.code) == (403, "POLICY_DENIED")
            assert refusals(api)[-1] == ("POLICY_DENIED", reason)
    assert status(api) == ["pending"] and mock_server.received == []


@pytest.mark.parametrize("amount, allowed", [(100000, True), (100001, False)])
def test_step_up_threshold(api, mock_server, amount, allowed):
    bot = api.bots[0]
    pay(api, amount)
    assert ("승인" in bot.buttons) is allowed and "거절" in bot.buttons
    if allowed:
        return
    assert "http://127.0.0.1:8002/" in bot.text
    # 단추를 숨기는 데 그치지 않는다. 올바른 꼬리표를 가진 승인이 와도 거부한다.
    row = api.app.state.approvals.get(api.sql("SELECT id FROM approvals")[0][0])
    reply = bot.bot.handle(bot.click(data=bot.bot._data(True, row)))
    assert reply.status == 403 and refusals(api) == [("POLICY_DENIED", "BOT_STEP_UP_REQUIRED")]
    assert status(api) == ["pending"] and mock_server.received == []
    assert bot.bot.handle(bot.click("거절")).status == 200


def test_unknown_amount_or_foreign_currency_steps_up(api):
    bot = api.bots[0]
    alias = api.issue("phone", {"require_human_approval": True})
    api.call({"items": ["감귤"], "phone": alias})
    assert list(bot.buttons) == ["거절"]
    alias = api.issue("card", {"require_human_approval": True, "max_amount": 5000, "currency": "USD"})
    api.call({"items": ["감귤"], "amount": 900, "currency": "USD", "card": alias})
    assert list(bot.buttons) == ["거절"]


# ---- 실패·정지 ----


def test_messenger_failure_never_approves(api, mock_server):
    api.bots[0].fail = True
    _, r = pay(api)
    assert r.status_code == 202 and api.audit()[-1]["event"] == "notify_failed"
    assert status(api) == ["pending"] and mock_server.received == []


def test_failed_message_update_does_not_change_result(api, mock_server):
    bot = api.bots[0]
    pay(api)
    click = bot.click()
    bot.fail = True
    assert bot.bot.handle(click).status == 200 and mock_server.count == 1


def test_paused_proxy_does_not_send(api, mock_server):
    bot = api.bots[0]
    pay(api)
    api.admin("POST", "/pause")
    bot.bot.handle(bot.click())
    assert "PROXY_PAUSED" in bot.edited and mock_server.received == []


def test_message_follows_decision_made_elsewhere(api):
    bot = api.bots[0]
    _, r = pay(api)
    api.admin("POST", f"/approvals/{r.json()['approval_id']}/deny")
    bot.bot.sweep()
    assert bot.edited.startswith("[거절됨]")


# ---- Telegram long polling ----


def callback(click, number):
    return {"update_id": number, "callback_query": {
        "id": "cb1", "from": {"id": int(click.user_id)}, "data": click.data,
        "message": {"message_id": 5, "chat": {"id": int(click.chat_id)}}}}


def test_telegram_polling(client, mock_server):
    api = make(client, mock_server, **TELEGRAM)
    tg, bot = api.bots[0], api.bots[0].bot
    pay(api)
    update = callback(tg.click(), 41)
    tg.updates = [{"update_id": 40, "message": {"text": "/approve"}}, update, update, "garbage", {"update_id": "x"}]
    bot._listen(threading.Event())
    assert tg.sent("deleteWebhook") == [{"drop_pending_updates": True}]  # 켜기 전에 쌓인 단추는 버린다
    assert mock_server.count == 1 and len(tg.sent("answerCallbackQuery")) == 1
    tg.updates = [update]  # 같은 소식을 다시 받아도
    bot._listen(threading.Event())
    assert tg.sent("getUpdates")[-1]["offset"] == 42 and len(tg.sent("answerCallbackQuery")) == 1
    assert len(tg.sent("deleteWebhook")) == 1


def test_telegram_token_never_leaks(client, mock_server, caplog, monkeypatch):
    settings = replace(client.settings, **TELEGRAM)
    api = Api(settings, mock_server)
    bot = api.app.state.engine.bots[0]
    seen = []

    def transport(request):
        seen.append(request)
        raise httpx.ConnectError(str(request.url))

    bot._transport = httpx.MockTransport(transport)
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("149.154.167.220", 443))])
    with caplog.at_level("DEBUG"):
        alias = api.issue("phone", LIMITED)
        r = api.call({"items": ["감귤"], "amount": 1000, "currency": "KRW", "phone": alias})
    assert r.status_code == 202 and seen[0].headers["host"] == "api.telegram.org"
    assert TG_TOKEN in str(seen[0].url)
    assert TG_TOKEN not in caplog.text + r.text + repr(settings) + json.dumps(api.audit())


# ---- Slack Socket Mode ----


def block_actions(click):
    return {"type": "block_actions", "user": {"id": click.user_id}, "channel": {"id": click.chat_id},
            "message": {"ts": "1700000000.000100"}, "actions": [{"action_id": "btp_0", "value": click.data}]}


def test_slack_socket_mode_over_real_websocket(client, mock_server):
    from websockets.sync.client import connect
    from websockets.sync.server import serve

    api = make(client, mock_server, **SLACK)
    slack = api.bots[0]
    pay(api)
    acks = []

    def server(ws):
        ws.send(json.dumps({"type": "hello"}))
        for number in range(2):  # 같은 단추를 두 번 전달
            ws.send(json.dumps({"type": "interactive", "envelope_id": f"e{number}", "payload": block_actions(slack.click())}))
            acks.append((json.loads(ws.recv(timeout=5)), mock_server.count))
        ws.send(json.dumps({"type": "disconnect"}))

    with serve(server, "127.0.0.1", 0) as listener:
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        port = listener.socket.getsockname()[1]
        with connect(f"ws://127.0.0.1:{port}", proxy=None) as ws:
            slack.bot.serve(ws, threading.Event())  # disconnect 를 받으면 돌아온다
        listener.shutdown()
    assert [a["envelope_id"] for a, _ in acks] == ["e0", "e1"]
    assert mock_server.count == 1 and [r.get("text") for r in slack.sent("chat.postEphemeral")][0] == "승인 완료"


@pytest.mark.parametrize("url", ["ws://wss-primary.slack.com/", "wss://slack.com.evil.example/", "wss://evilslack.com/"])
def test_slack_socket_url_must_be_slack(client, mock_server, url):
    from blind_token_proxy.notifier import NotifyFailed
    bot = make(client, mock_server, **SLACK).bots[0].bot
    bot._connect = lambda *a, **k: pytest.fail("연결하면 안 된다")
    with pytest.raises(NotifyFailed):
        bot.listen_on(url, threading.Event())


def test_default_modes_open_no_port(client, mock_server):
    api = make(client, mock_server, **TELEGRAM, **SLACK)
    assert api.settings.bot_webhooks is False and api.settings.bot_webhook_port == 0
    assert create_webhook_app(api.settings, [b.bot for b in api.bots]).routes == []


# ---- 선택: webhook ----


@pytest.fixture
def hooked(client, mock_server):
    api = make(client, mock_server, **TELEGRAM, **SLACK, telegram_mode="webhook", slack_mode="webhook",
               telegram_webhook_secret=HOOK_SECRET, slack_signing_secret=SIGNING, bot_webhook_port=8003)
    api.hook = TestClient(create_webhook_app(api.settings, [b.bot for b in api.bots]))
    return api


def slack_post(api, click, *, at=None, secret=SIGNING, change=b""):
    body = urlencode({"payload": json.dumps(block_actions(click))}).encode()
    stamp = str(int(time.time() if at is None else at))
    sign = "v0=" + hmac.new(secret.encode(), f"v0:{stamp}:".encode() + body, hashlib.sha256).hexdigest()
    return api.hook.post("/slack/interactions", content=body + change,
                         headers={"x-slack-signature": sign, "x-slack-request-timestamp": stamp})


def test_slack_webhook_signature_and_replay(hooked, mock_server):
    slack = hooked.bots[1]
    pay(hooked)
    now = int(time.time())
    assert slack_post(hooked, slack.click(), secret="wrong-secret").status_code == 403
    assert slack_post(hooked, slack.click(), change=b"&x=1").status_code == 403
    assert slack_post(hooked, slack.click(), at=now - 301).status_code == 403
    assert slack_post(hooked, slack.click(), at=now + 400).status_code == 403
    assert hooked.hook.post("/slack/interactions", content=b"payload={}").status_code == 403
    assert mock_server.received == [] and status(hooked) == ["pending"]
    assert slack_post(hooked, slack.click(), at=now).status_code == 200
    assert mock_server.count == 1
    assert slack_post(hooked, slack.click(), at=now).status_code == 403  # 5분 안의 똑같은 재생
    assert mock_server.count == 1


def test_slack_signature_official_example():
    """Slack 문서의 예시 값. 구현을 스스로 만든 값으로만 확인하지 않기 위해서다."""
    body = (b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V"
            b"&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text="
            b"&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554"
            b"%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
    sign = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"
    args = ("8f742231b10e8888abcd99yyyzzz85a5", "1531420618", body, sign)
    assert slack_signature_ok(*args, now=1531420618 + 299)
    assert not slack_signature_ok(*args, now=1531420618 + 301)


def test_telegram_webhook_secret_and_replay(hooked, mock_server):
    tg = hooked.bots[0]
    pay(hooked)
    update = callback(tg.click(), 9)

    def post(secret, data=update):
        return hooked.hook.post("/telegram/webhook", json=data, headers={"x-telegram-bot-api-secret-token": secret})

    assert post("").status_code == post("h" * 39).status_code == 403
    assert hooked.hook.post("/telegram/webhook", json=update).status_code == 403
    assert mock_server.received == []
    assert post(HOOK_SECRET).status_code == 200 and mock_server.count == 1
    assert post(HOOK_SECRET).status_code == 200 and mock_server.count == 1  # 재생은 조용히 버린다
    assert len(tg.sent("answerCallbackQuery")) == 1
    assert post(HOOK_SECRET, {"no": "id"}).status_code == 400


def test_webhook_unlisted_user_gets_403(hooked, mock_server):
    tg, slack = hooked.bots
    pay(hooked)
    assert slack_post(hooked, slack.click(user="U0STRANGER")).status_code == 403
    r = hooked.hook.post("/telegram/webhook", json=callback(tg.click(user="778"), 1),
                         headers={"x-telegram-bot-api-secret-token": HOOK_SECRET})
    assert (r.status_code, r.json()) == (403, {"error": "POLICY_DENIED"})
    assert refusals(hooked) == [("POLICY_DENIED", "BOT_USER_NOT_ALLOWED")] * 2 and mock_server.received == []


# ---- 설정 ----


@pytest.mark.parametrize("change", [
    {"telegram_allowed_user_ids": ()}, {"telegram_allowed_user_ids": ("@name",)}, {"telegram_chat_id": None},
    {"telegram_bot_token": "short"}, {"telegram_bot_token": None}, {"approver_token": None},
    {"telegram_mode": "webhook"}, {"telegram_mode": "push"}, {"btp_bot_stepup_threshold": -1},
    {"telegram_mode": "webhook", "telegram_webhook_secret": HOOK_SECRET},
    {**SLACK, "slack_app_token": None}, {**SLACK, "slack_allowed_approver_ids": ()},
    {**SLACK, "slack_mode": "webhook", "bot_webhook_port": 8003}, {**SLACK, "slack_channel_id": "#general"},
])
def test_incomplete_bot_settings_refuse_to_start(settings, change):
    with pytest.raises(ConfigError) as e:
        replace(settings, **{**TELEGRAM, **change})
    assert TG_TOKEN not in str(e.value)


@pytest.mark.parametrize("name", ["slack-approval", "telegram-approval"])
def test_examples_load(name, tmp_path, settings, monkeypatch):
    from test_ops import ROOT
    text = (ROOT / "examples" / name / "settings.env").read_text(encoding="utf-8")
    for key in re.findall(r"^(\w+)=", text, re.M):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / ".env"
    path.write_text(
        f"ADMIN_TOKEN={settings.admin_token}\nAGENT_TOKEN={settings.agent_token}\n"
        f"APPROVER_TOKEN={settings.approver_token}\nAUDIT_HMAC_SALT={settings.audit_hmac_salt}\n"
        f"VAULT_MASTER_KEYS={json.dumps(settings.master_keys)}\nVAULT_ACTIVE_KID=k1\n" + text, encoding="utf-8")
    s = Settings.from_env(path)
    assert (s.slack_bot_token or s.telegram_bot_token) and not s.bot_webhooks
    assert s.btp_bot_stepup_threshold == 100000
