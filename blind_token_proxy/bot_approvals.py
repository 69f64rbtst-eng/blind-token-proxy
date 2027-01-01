"""Slack·Telegram 에서 한 번 눌러 승인하는 봇.

기본은 밖으로 나가는 연결만 쓴다: Telegram 은 long polling, Slack 은 Socket Mode. 여는 포트가 없다.
webhook 모드는 HTTPS 리버스 프록시 뒤에서만 쓰는 선택 사항이며, 서명과 재생을 확인한 요청만 받는다.

승인·소비·실행은 승인 화면과 같은 ProxyEngine.decide 가 한다. 여기서는 누가, 어디서, 어떤 단추를 눌렀는지만 확인한다.
단추에는 승인 번호와 꼬리표(HMAC)만 담는다. 꼬리표는 동작과 request_digest 에 묶이고, 열쇠는 켤 때마다 새로 만든다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from base64 import urlsafe_b64encode
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from . import notifier
from .approvals import Approvals
from .audit import Audit
from .config import Settings
from .keys import ConfigError
from .lifecycle import ShuttingDown
from .notifier import Notice, NotifyFailed
from .policy import needs_step_up
from .proxy import ProxyEngine

MAX_REPLY = 1024 * 1024
SWEEP_SECONDS = 10
SIGNATURE_SECONDS = 300
_STATES = {"approved": "승인 완료", "consumed": "승인 완료", "denied": "거절됨", "expired": "만료됨"}


@dataclass(frozen=True)
class Click:
    user_id: str
    chat_id: str
    data: str
    message_id: str
    answer_id: str = ""  # Telegram callback_query id


@dataclass(frozen=True)
class Reply:
    status: int
    code: str
    text: str


@dataclass(frozen=True)
class Checked:
    """확인을 마친 단추. 이것이 있어야만 decide 를 부를 수 있다."""

    row: sqlite3.Row
    approve: bool


class ApprovalBot(ABC):
    name: str

    def __init__(self, settings: Settings, approvals: Approvals, engine: ProxyEngine, audit: Audit,
                 transport: httpx.BaseTransport | None = None):
        self._settings, self._approvals, self._engine, self._audit = settings, approvals, engine, audit
        self._transport = transport
        self._key = secrets.token_bytes(32)
        self._open: dict[str, str] = {}  # 아직 단추가 살아 있는 메시지: 승인 번호 → 메시지 id

    # ---- 메신저마다 다른 부분 ----

    @property
    @abstractmethod
    def users(self) -> tuple[str, ...]: ...

    @property
    @abstractmethod
    def chat_id(self) -> str | None: ...

    @property
    @abstractmethod
    def webhook(self) -> bool: ...

    @abstractmethod
    def _post_message(self, text: str, buttons: list[tuple[str, str]]) -> str:
        """메시지를 보내고 메시지 id 를 돌려준다."""

    @abstractmethod
    def _edit_message(self, message_id: str, text: str) -> None:
        """글을 바꾸고 단추를 없앤다."""

    @abstractmethod
    def _answer(self, click: Click, text: str) -> None:
        """누른 사람에게만 짧게 답한다."""

    @abstractmethod
    def _listen(self, stop: threading.Event) -> None:
        """단추 소식을 받는다. 끊기면 돌아오거나 예외를 낸다."""

    # ---- 알림 ----

    def _tag(self, approve: bool, row: sqlite3.Row) -> str:
        message = f"{self.name}|{'a' if approve else 'd'}|{row['id']}|{row['request_digest']}"
        return urlsafe_b64encode(hmac.new(self._key, message.encode(), hashlib.sha256).digest()[:16]).decode()[:22]

    def _data(self, approve: bool, row: sqlite3.Row) -> str:
        """Telegram 의 callback_data 상한(64바이트) 안에 들어간다."""
        return f"{'a' if approve else 'd'}:{row['id'].removeprefix('apr_')}:{self._tag(approve, row)}"

    def _step_up(self, row: sqlite3.Row) -> bool:
        summary = json.loads(row["summary_json"])
        return needs_step_up(summary["amount"], summary["currency"], self._settings.btp_bot_stepup_threshold)

    @property
    def _where(self) -> str:
        port = self._settings.approval_ui_port
        return f"프록시가 켜진 컴퓨터의 승인 화면(http://127.0.0.1:{port}/)" if port else "프록시가 켜진 컴퓨터의 btp approve"

    def _describe(self, row: sqlite3.Row, status: str) -> str:
        summary, hours = json.loads(row["summary_json"]), self._settings.limit_utc_offset_hours
        notice = Notice(row["id"], summary["host"], summary["amount"], summary["currency"], row["expires_at"])
        until = datetime.fromisoformat(notice.expires_at) + timedelta(hours=hours)
        return (f"[{status}]\n승인 ID: {notice.approval_id}\n수신처: {notice.destination}\n"
                f"금액: {notifier.amount_text(notice)}\n만료: {until:%Y-%m-%d %H:%M:%S} (UTC{hours:+d})")

    def send(self, notice: Notice) -> None:
        """Notifier 와 같은 자리에서 불린다. 실패해도 승인 대기 상태는 그대로다."""
        try:
            row = self._approvals.get(notice.approval_id)
            text, buttons = self._describe(row, "승인 대기"), [("거절", self._data(False, row))]
            if self._step_up(row):
                text += f"\n메신저에서 승인할 수 없는 요청입니다(고액 또는 금액 불명). {self._where}에서 승인하세요."
            else:
                buttons.insert(0, ("승인", self._data(True, row)))
            self._open[notice.approval_id] = self._post_message(text, buttons)
        except Exception:
            raise NotifyFailed from None

    # ---- 단추 ----

    def check(self, click: Click) -> Checked | Reply:
        """누른 사람 → 대화방 → 꼬리표 → 금액 순서로 본다. 거부는 모두 감사 로그에 남는다."""
        if click.user_id not in self.users:
            return self._refuse("BOT_USER_NOT_ALLOWED", "승인 권한이 없습니다.")
        if click.chat_id != self.chat_id:
            return self._refuse("BOT_CHAT_NOT_ALLOWED", "이 대화방에서는 승인할 수 없습니다.")
        m = re.fullmatch(r"([ad]):([0-9a-f]{16}):([A-Za-z0-9_\-]{22})", click.data)
        row = self._approvals.get("apr_" + m[2]) if m else None
        if m is None or row is None or not hmac.compare_digest(m[3], self._tag(m[1] == "a", row)):
            return self._refuse("BOT_CALLBACK_INVALID", "쓸 수 없는 단추입니다. 프록시를 다시 켰다면 새 요청에서 누르세요.")
        if m[1] == "a" and self._step_up(row):
            return self._refuse("BOT_STEP_UP_REQUIRED", f"메신저에서 승인할 수 없습니다. {self._where}에서 승인하세요.",
                                row["id"])
        return Checked(row, m[1] == "a")

    def _refuse(self, reason: str, text: str, approval_id: str | None = None) -> Reply:
        self._audit.log("approval_refused", error="POLICY_DENIED", reason_code=reason, approval_id=approval_id)
        return Reply(403, "POLICY_DENIED", text)

    def perform(self, click: Click, checked: Checked) -> Reply:
        """승인 대기 상태에서만 한 번 통과한다. 이중 클릭·만료·다른 곳에서 먼저 처리한 경우는 여기서 걸린다."""
        row = checked.row
        with self._engine.lifecycle.work():
            done = self._engine.decide(row["id"], row["request_digest"], checked.approve, f"VIA_{self.name}")
        if not done.accepted:
            state = _STATES.get(self._approvals.state(row["id"]) or "", "처리할 수 없음")
            self._audit.log("approval_refused", error="REPLAY_BLOCKED", reason_code="APPROVAL_NOT_PENDING",
                            approval_id=row["id"])
            return Reply(409, "APPROVAL_NOT_PENDING", f"이미 끝난 요청입니다: {state}")
        self._open.pop(row["id"], None)
        text = self._describe(row, "승인 완료" if checked.approve else "거절됨")
        if checked.approve:
            text += f"\n{done.outcome}"
        self._quietly(self._edit_message, click.message_id, text)
        return Reply(200, "OK", "승인 완료" if checked.approve else "거절됨")

    def handle(self, click: Click) -> Reply:
        checked = self.check(click)
        try:
            reply = checked if isinstance(checked, Reply) else self.perform(click, checked)
        except ShuttingDown:
            reply = Reply(503, "PROXY_SHUTTING_DOWN", "프록시가 종료되는 중이라 처리하지 않았습니다.")
        self._quietly(self._answer, click, reply.text)
        return reply

    @staticmethod
    def _quietly(action, *args) -> None:
        """화면 갱신은 실패해도 승인 결과에 영향이 없다."""
        try:
            action(*args)
        except NotifyFailed:
            pass

    def sweep(self) -> None:
        """만료됐거나 승인 화면·명령으로 처리된 요청의 메시지에서 단추를 없앤다."""
        for approval_id in list(self._open):
            state = self._approvals.state(approval_id)
            if state == "pending" or (message_id := self._open.pop(approval_id, None)) is None:
                continue
            row = self._approvals.get(approval_id)
            self._quietly(self._edit_message, message_id, self._describe(row, _STATES.get(state, "끝남")))

    # ---- 수신 ----

    def run(self, stop: threading.Event) -> None:
        delay = 1.0
        while not stop.is_set():
            started = time.monotonic()
            try:
                if self.webhook:
                    stop.wait(SWEEP_SECONDS)
                    self.sweep()
                else:
                    self._listen(stop)
            except Exception:  # 예외 문자열에는 봇 토큰이 든 주소가 있을 수 있어 남기지 않는다
                delay = 1.0 if time.monotonic() - started > 60 else min(delay * 2, 60)
                stop.wait(delay)
            else:
                delay = 1.0

    def start(self) -> threading.Event:
        stop = threading.Event()
        threading.Thread(target=self.run, args=(stop,), daemon=True, name=f"btp-{self.name.lower()}").start()
        return stop

    def _call(self, url: str, payload: dict[str, Any], headers: dict[str, str] | None = None,
              timeout: float = 5) -> dict[str, Any]:
        raw = notifier.post(url, payload, headers=headers, timeout=timeout, transport=self._transport, max_bytes=MAX_REPLY)
        try:
            data = json.loads(raw)
        except ValueError:
            raise NotifyFailed from None
        if not isinstance(data, dict) or data.get("ok") is not True:
            raise NotifyFailed
        return data


class TelegramBot(ApprovalBot):
    name = "TELEGRAM"
    poll_seconds = 25

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self._offset = 0
        self._cleared = False

    @property
    def users(self) -> tuple[str, ...]:
        return self._settings.telegram_allowed_user_ids

    @property
    def chat_id(self) -> str | None:
        return self._settings.telegram_chat_id

    @property
    def webhook(self) -> bool:
        return self._settings.telegram_mode == "webhook"

    def _api(self, method: str, payload: dict[str, Any], timeout: float = 5) -> Any:
        url = f"https://api.telegram.org/bot{self._settings.telegram_bot_token}/{method}"
        return self._call(url, payload, timeout=timeout).get("result")

    def _post_message(self, text: str, buttons: list[tuple[str, str]]) -> str:
        sent = self._api("sendMessage", {
            "chat_id": self.chat_id, "text": text, "link_preview_options": {"is_disabled": True},
            "reply_markup": {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in buttons]]},
        })
        return str(sent["message_id"])

    def _edit_message(self, message_id: str, text: str) -> None:
        self._api("editMessageText", {
            "chat_id": self.chat_id, "message_id": int(message_id), "text": text,
            "link_preview_options": {"is_disabled": True},
        })

    def _answer(self, click: Click, text: str) -> None:
        self._api("answerCallbackQuery", {"callback_query_id": click.answer_id, "text": text[:200], "show_alert": True})

    @staticmethod
    def parse(update: Any) -> Click | None:
        """단추를 누른 소식만. 그 밖의 메시지와 모양이 다른 것은 버린다."""
        try:
            query = update["callback_query"]
            return Click(str(query["from"]["id"]), str(query["message"]["chat"]["id"]), str(query["data"]),
                         str(int(query["message"]["message_id"])), str(query["id"]))
        except (KeyError, TypeError, ValueError):
            return None

    def _listen(self, stop: threading.Event) -> None:
        if not self._cleared:
            # 켜기 전에 쌓인 단추는 버린다. webhook 이 남아 있으면 getUpdates 가 막히므로 함께 지운다.
            self._api("deleteWebhook", {"drop_pending_updates": True})
            self._cleared = True
        self.poll()

    def poll(self) -> None:
        wait = SWEEP_SECONDS if self._open else self.poll_seconds
        updates = self._api("getUpdates", {
            "offset": self._offset, "timeout": wait, "allowed_updates": ["callback_query"],
        }, timeout=wait + 10)
        for update in updates if isinstance(updates, list) else ():
            number = update.get("update_id") if isinstance(update, dict) else None
            if type(number) is not int or number < self._offset:
                continue  # 이미 처리한 소식
            self._offset = number + 1
            click = self.parse(update)
            if click is not None:
                self.handle(click)
        self.sweep()


class SlackBot(ApprovalBot):
    name = "SLACK"

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        if not self.webhook:
            try:
                from websockets.sync.client import connect
            except ImportError:
                raise ConfigError('Slack Socket Mode 에는 pip install "blind-token-proxy[slack]" 이 필요합니다.') from None
            self._connect = connect

    @property
    def users(self) -> tuple[str, ...]:
        return self._settings.slack_allowed_approver_ids

    @property
    def chat_id(self) -> str | None:
        return self._settings.slack_channel_id

    @property
    def webhook(self) -> bool:
        return self._settings.slack_mode == "webhook"

    def _api(self, method: str, payload: dict[str, Any], token: str | None = None) -> dict[str, Any]:
        token = token or self._settings.slack_bot_token
        return self._call(f"https://slack.com/api/{method}", payload, {"authorization": f"Bearer {token}"})

    @staticmethod
    def _section(text: str) -> dict[str, Any]:
        return {"type": "section", "text": {"type": "plain_text", "text": text}}  # 링크·멘션으로 바뀌지 않는다

    def _post_message(self, text: str, buttons: list[tuple[str, str]]) -> str:
        elements = [
            {"type": "button", "action_id": f"btp_{i}", "text": {"type": "plain_text", "text": t}, "value": d,
             "style": "primary" if t == "승인" else "danger"} for i, (t, d) in enumerate(buttons)
        ]
        return str(self._api("chat.postMessage", {
            "channel": self.chat_id, "text": "승인 요청이 있습니다.", "unfurl_links": False, "unfurl_media": False,
            "blocks": [self._section(text), {"type": "actions", "elements": elements}],
        })["ts"])

    def _edit_message(self, message_id: str, text: str) -> None:
        self._api("chat.update", {
            "channel": self.chat_id, "ts": message_id, "text": text.partition("\n")[0], "blocks": [self._section(text)],
        })

    def _answer(self, click: Click, text: str) -> None:
        self._api("chat.postEphemeral", {"channel": click.chat_id, "user": click.user_id, "text": text})

    @staticmethod
    def parse(payload: Any) -> Click | None:
        try:
            if payload["type"] != "block_actions" or len(payload["actions"]) != 1:
                return None
            return Click(str(payload["user"]["id"]), str(payload["channel"]["id"]), str(payload["actions"][0]["value"]),
                         str(payload["message"]["ts"]))
        except (KeyError, TypeError):
            return None

    def _listen(self, stop: threading.Event) -> None:
        url = str(self._api("apps.connections.open", {}, self._settings.slack_app_token)["url"])
        self.listen_on(url, stop)

    def listen_on(self, url: str, stop: threading.Event) -> None:
        parts = urlsplit(url)
        if parts.scheme != "wss" or not (parts.hostname or "").endswith(".slack.com"):
            raise NotifyFailed
        # 환경변수 프록시를 쓰지 않는다. 인증서는 기본 설정대로 확인한다.
        with self._connect(url, proxy=None, max_size=MAX_REPLY, open_timeout=10) as socket:
            self.serve(socket, stop)

    def serve(self, socket: Any, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                message = json.loads(socket.recv(timeout=SWEEP_SECONDS))
            except TimeoutError:
                self.sweep()
                continue
            if message.get("type") == "disconnect":
                return  # Slack 이 주기적으로 끊는다. 다시 연결한다
            if "envelope_id" in message:
                socket.send(json.dumps({"envelope_id": message["envelope_id"]}))  # 3초 안에 답해야 해서 먼저 보낸다
            click = self.parse(message.get("payload")) if message.get("type") == "interactive" else None
            if click is not None:
                self.handle(click)
            self.sweep()


def build_bots(settings: Settings, approvals: Approvals, engine: ProxyEngine, audit: Audit,
               transport: httpx.BaseTransport | None = None) -> list[ApprovalBot]:
    kinds = ((TelegramBot, settings.telegram_bot_token), (SlackBot, settings.slack_bot_token))
    return [kind(settings, approvals, engine, audit, transport) for kind, token in kinds if token]


# ---- 선택: webhook (HTTPS 리버스 프록시 뒤) ----


class SeenOnce:
    """잠깐 동안 본 것을 기억해 같은 요청을 두 번 받지 않는다."""

    def __init__(self, limit: int = 1000):
        self._limit, self._lock = limit, threading.Lock()
        self._seen: OrderedDict[str, None] = OrderedDict()

    def first(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                return False
            self._seen[key] = None
            if len(self._seen) > self._limit:
                self._seen.popitem(last=False)
            return True


def slack_signature_ok(secret: str, timestamp: str, body: bytes, given: str, now: float | None = None) -> bool:
    """Slack 이 보낸 요청이고 5분 안에 만들어졌는가."""
    if not re.fullmatch(r"\d{1,12}", timestamp, re.ASCII):
        return False
    if abs((time.time() if now is None else now) - int(timestamp)) > SIGNATURE_SECONDS:
        return False
    expected = "v0=" + hmac.new(secret.encode(), f"v0:{timestamp}:".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), given.encode())


def create_webhook_app(settings: Settings, bots: list[ApprovalBot]) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    seen = SeenOnce()
    active = {bot.name: bot for bot in bots if bot.webhook}

    def denied() -> JSONResponse:
        return JSONResponse({"error": "POLICY_DENIED"}, 403)

    async def read(request: Request) -> bytes | None:
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_REPLY:
                return None
        return bytes(raw)

    async def accept(bot: ApprovalBot, click: Click | None, later: BackgroundTasks) -> JSONResponse:
        if click is None:
            return JSONResponse({})
        checked = await run_in_threadpool(bot.check, click)
        if isinstance(checked, Reply):
            later.add_task(bot._quietly, bot._answer, click, checked.text)
            return denied()

        def finish() -> None:  # 실행은 몇 초 걸릴 수 있어 응답한 뒤에 한다
            bot._quietly(bot._answer, click, bot.perform(click, checked).text)

        later.add_task(finish)
        return JSONResponse({})

    @app.middleware("http")
    async def fail_closed(request: Request, call_next):
        try:
            return await call_next(request)
        except Exception:
            return JSONResponse({"error": "PROXY_FAIL_CLOSED"}, 502)

    if slack := active.get("SLACK"):
        @app.post("/slack/interactions")
        async def slack_hook(request: Request, later: BackgroundTasks) -> JSONResponse:
            body, given = await read(request), request.headers.get("x-slack-signature", "")
            stamp = request.headers.get("x-slack-request-timestamp", "")
            if body is None or not slack_signature_ok(settings.slack_signing_secret, stamp, body, given):
                return denied()
            if not seen.first("slack:" + given):
                return denied()
            try:
                payload = json.loads(parse_qs(body.decode())["payload"][0])
            except (ValueError, KeyError):
                return JSONResponse({"error": "BAD_REQUEST"}, 400)
            response = await accept(slack, slack.parse(payload), later)
            response.background = later
            return response

    if telegram := active.get("TELEGRAM"):
        @app.post("/telegram/webhook")
        async def telegram_hook(request: Request, later: BackgroundTasks) -> JSONResponse:
            given = request.headers.get("x-telegram-bot-api-secret-token", "")
            if not hmac.compare_digest(given.encode(), settings.telegram_webhook_secret.encode()):
                return denied()
            body = await read(request)
            try:
                update = json.loads(body or b"")
                number = int(update["update_id"])
            except (ValueError, KeyError, TypeError):
                return JSONResponse({"error": "BAD_REQUEST"}, 400)
            if not seen.first(f"telegram:{number}"):  # 200 이 아니면 Telegram 이 계속 다시 보낸다
                return JSONResponse({})
            response = await accept(telegram, telegram.parse(update), later)
            response.background = later
            return response

    return app
