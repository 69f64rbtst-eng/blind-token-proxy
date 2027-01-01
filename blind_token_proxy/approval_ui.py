"""사람이 쓰는 승인 화면. 에이전트 API 와 포트가 다르고 루프백에만 연다.

승인 비밀로 들어와 [결제 승인]을 한 번 누르면, 화면에서 본 내용(request_digest) 그대로 승인하고 바로 실행한다.

쿠키를 쓰지 않는다. 쿠키는 같은 주소의 다른 포트에도 전송되어, 이 컴퓨터의 다른 웹 서버가 가로챌 수 있다.
로그인하면 받는 임의 값을 폼마다 넣어 보내며, 이것이 세션이자 CSRF 방지 값이다. 스크립트도 쓰지 않는다.
"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from html import escape
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from .approvals import resolve_payment
from .config import Settings

SESSION_SECONDS = 15 * 60
MAX_FAILURES, LOCK_SECONDS = 5, 60
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self';"
                               " frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}
_STYLE = """
body{font:16px/1.6 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;color:#1b1f24;background:#f6f7f9}
section{background:#fff;border:1px solid #d9dee5;border-radius:10px;padding:1.2rem;margin:1rem 0}
.amount{font-size:1.9rem;font-weight:700}dt{color:#5b6570;font-size:.9rem}dd{margin:0 0 .6rem;word-break:break-all}
button{font:inherit;padding:.7rem 1.2rem;border-radius:8px;border:1px solid #aab3bd;background:#fff;cursor:pointer}
.pay{background:#0b5cd6;border-color:#0b5cd6;color:#fff;font-weight:700;width:100%;margin-bottom:.6rem}
.warn{background:#fff4e5;border-color:#e07b00;color:#7a3e00}.warn strong{display:block}
input{font:inherit;padding:.6rem;width:100%;box-sizing:border-box;margin:.4rem 0 1rem}
"""


def unknown_warning(count: int) -> str:
    return f"결과 미확인 결제 {count}건 — 결제사 확인 전 재결제 금지"


class Sessions:
    def __init__(self, token: str):
        self._token = token.encode()
        self._lock = threading.Lock()
        self._open: dict[str, float] = {}
        self._failures, self._locked_until = 0, 0.0

    def login(self, given: str) -> str | None:
        with self._lock:
            now = time.monotonic()
            if now < self._locked_until:
                return None
            if not hmac.compare_digest(given.encode(), self._token):
                self._failures += 1
                if self._failures >= MAX_FAILURES:
                    self._failures, self._locked_until = 0, now + LOCK_SECONDS
                return None
            self._failures = 0
            self._open = {k: v for k, v in self._open.items() if v > now}
            session = secrets.token_urlsafe(32)
            self._open[session] = now + SESSION_SECONDS
            return session

    def valid(self, session: str) -> bool:
        with self._lock:
            if self._open.get(session, 0.0) <= time.monotonic():
                return False
            self._open[session] = time.monotonic() + SESSION_SECONDS
            return True


def _page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f'<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f"<title>승인 요청</title><style>{_STYLE}</style><h1>승인 요청</h1>{body}</html>", status, _HEADERS,
    )


def _login_page(message: str = "", status: int = 200, warning: str = "") -> HTMLResponse:
    return _page(
        warning + f'<section><p>{escape(message)}</p><form method="post" action="/login"><label>승인 비밀(APPROVER_TOKEN)'
        '<input type="password" name="token" autocomplete="off" autofocus required></label>'
        "<button>들어가기</button></form></section>", status,
    )


def _card(a: dict[str, Any], session: str) -> str:
    s = a["summary"]
    amount = "금액 없음" if s["amount"] is None else f"{s['amount']:,} {s['currency'] or ''}".strip()
    what = ", ".join(f"{f['field']}({f['type']})" for f in s["fields"])
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{escape(v)}">'
        for k, v in (("session", session), ("id", a["id"]), ("digest", a["request_digest"] or ""))
    )
    return (
        f'<section><div class="amount">{escape(amount)}</div><dl>'
        f"<dt>보내는 곳</dt><dd>{escape(s['method'])} {escape(s['url'])}</dd>"
        f"<dt>전달되는 개인정보</dt><dd>{escape(what)}</dd>"
        f"<dt>만료 시각(UTC)</dt><dd>{escape(a['expires_at'][:19].replace('T', ' '))}</dd>"
        f"<dt>승인 번호</dt><dd>{escape(a['id'])}</dd></dl>"
        f'<form method="post" action="/approve">{hidden}<button class="pay">결제 승인</button></form>'
        f'<form method="post" action="/deny">{hidden}<button>거절</button></form></section>'
    )


def _unknown_card(p: dict[str, Any], session: str) -> str:
    amount = "금액 없음" if p["amount"] is None else f"{p['amount']:,} {p['currency'] or ''}".strip()
    buttons = "".join(
        f'<form method="post" action="/resolve"><input type="hidden" name="session" value="{escape(session)}">'
        f'<input type="hidden" name="id" value="{escape(p["id"])}"><input type="hidden" name="outcome" value="{value}">'
        f"<button>{label}</button></form>"
        for value, label in (("paid", "결제된 것을 확인함"), ("not-paid", "결제되지 않은 것을 확인함 — 같은 요청 다시 허용"))
    ) if p["status"] == "UNKNOWN" else ""
    return (
        f'<section class="warn"><strong>{escape(amount)} · {escape(p["method"])} {escape(p["host"])}</strong><dl>'
        f"<dt>보낸 시각(UTC)</dt><dd>{escape(p['updated_at'][:19].replace('T', ' '))}</dd>"
        f"<dt>멱등성 키(결제사 문의용)</dt><dd>{escape(p['idempotency_key'])}</dd>"
        f"<dt>승인 번호</dt><dd>{escape(p['approval_id'] or '없음')}</dd></dl>{buttons}</section>"
    )


def create_approval_app(proxy: FastAPI, settings: Settings) -> FastAPI:
    engine, approvals, audit = proxy.state.engine, proxy.state.approvals, proxy.state.audit
    payments = proxy.state.payments
    sessions = Sessions(settings.approver_token or secrets.token_urlsafe(32))
    allowed_hosts = {f"{h}:{settings.approval_ui_port}" for h in ("127.0.0.1", "localhost")}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # 남의 도메인 이름을 이 주소로 돌려 들어오는 요청(DNS rebinding)과 다른 사이트의 폼을 막는다.
        host, origin = request.headers.get("host", ""), request.headers.get("origin")
        if host not in allowed_hosts or (request.method == "POST" and origin not in (None, f"http://{host}")):
            return _page("<p>허용되지 않은 접근입니다.</p>", 403)
        try:
            return await call_next(request)
        except Exception:
            return _page("<p>처리하지 못했습니다. 아무것도 승인되지 않았을 수 있으니 목록을 확인하세요.</p>", 502)

    async def form(request: Request) -> dict[str, str]:
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > 4096:
                return {}
        return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}

    def warning() -> str:
        count = payments.unknown_count()
        return f'<section class="warn" role="alert"><strong>{unknown_warning(count)}</strong></section>' if count else ""

    def listing(session: str, notice: str = "") -> HTMLResponse:
        cards = "".join(_card(a, session) for a in approvals.listing("pending"))
        refresh = (f'<form method="post" action="/list"><input type="hidden" name="session" value="{session}">'
                   "<button>새로고침</button></form>")
        unknown = warning()
        if unknown:
            unknown += "".join(_unknown_card(p, session) for p in payments.unresolved())
        return _page(unknown + (f"<section>{notice}</section>" if notice else "")
                     + (cards or "<p>기다리는 요청이 없습니다.</p>") + refresh)

    def decide(data: dict[str, str], approve: bool) -> HTMLResponse:
        done = engine.decide(data.get("id", ""), data.get("digest", ""), approve)
        if not done.accepted:
            return listing(data["session"], "이미 처리됐거나 만료됐거나 내용이 달라진 요청입니다.")
        return listing(data["session"], escape(done.outcome) if approve else "거절했습니다.")

    def resolve(data: dict[str, str]) -> HTMLResponse:
        outcome = data.get("outcome")
        if outcome not in ("paid", "not-paid") or not resolve_payment(
            payments, audit, data.get("id", ""), outcome == "paid", "VIA_APPROVAL_UI"
        ):
            return listing(data["session"], "이미 처리됐거나 없는 결제입니다.")
        return listing(data["session"], "결제된 것으로 적었습니다. 같은 요청은 계속 막힙니다." if outcome == "paid"
                       else "같은 요청을 다시 보낼 수 있게 풀었습니다. 승인이 필요한 요청은 새로 승인해야 합니다.")

    @app.get("/")
    def home() -> HTMLResponse:
        return _login_page(warning=warning())

    @app.post("/login")
    async def login(request: Request) -> HTMLResponse:
        session = sessions.login((await form(request)).get("token", ""))
        if session is None:
            await run_in_threadpool(
                audit.log, "approval_refused", error="POLICY_DENIED", reason_code="APPROVAL_UI_LOGIN_FAILED")
            return _login_page(f"들어갈 수 없습니다. {MAX_FAILURES}번 틀리면 {LOCK_SECONDS}초 동안 잠깁니다.", 403)
        return await run_in_threadpool(listing, session)

    async def authorized(request: Request, action) -> HTMLResponse:
        data = await form(request)
        if not sessions.valid(data.get("session", "")):
            return _login_page("세션이 끝났습니다. 다시 들어오세요.", 403)
        return await run_in_threadpool(action, data)

    @app.post("/list")
    async def refresh(request: Request) -> HTMLResponse:
        return await authorized(request, lambda d: listing(d["session"]))

    @app.post("/approve")
    async def approve(request: Request) -> HTMLResponse:
        return await authorized(request, lambda d: decide(d, True))

    @app.post("/resolve")
    async def resolve_unknown(request: Request) -> HTMLResponse:
        return await authorized(request, resolve)

    @app.post("/deny")
    async def deny(request: Request) -> HTMLResponse:
        return await authorized(request, lambda d: decide(d, False))

    return app
