"""FastAPI 앱. 토큰을 고치는(PUT/PATCH) 경로는 일부러 만들지 않는다."""
from __future__ import annotations

import hmac
import os
import sys
import threading
import time
from collections.abc import Callable
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, Depends, FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, StrictInt, field_validator, model_validator

from . import policy as rules
from .approval_ui import create_approval_app, unknown_warning
from .approvals import Approvals, Payments
from .audit import Audit
from .bot_approvals import build_bots, create_webhook_app
from .config import Settings, load_env
from .control import KillSwitch
from .crypto import Keyring
from .db import Database
from .extension_api import create_extension_app
from .image_redact import Ocr
from .keys import ConfigError, get_provider
from .lifecycle import SHUTDOWN_PATH, Gate
from .limits import SpendLedger
from .netguard import SSRFBlocked, domain_allowed, split_host_entry
from .notifier import Notifier
from .proxy import ProxyEngine
from .redactor import FailClosedError
from .schema import RESPONSE_FIELD_RE
from .vault import Token, Vault, VaultError

SERVICE = "blind-token-proxy"  # /healthz 가 알리는 이름. native host 가 다른 프로그램과 구별한다
Amount = Annotated[StrictInt, Field(ge=0, le=10 ** 15)]


class PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allowed_hosts: list[str] = Field(min_length=1)
    allowed_path_prefixes: list[str] = Field(min_length=1)
    allowed_methods: list[str] = Field(min_length=1)
    allowed_fields: list[str] = Field(min_length=1)
    ttl_seconds: Annotated[StrictInt, Field(ge=1, le=30 * 24 * 3600)] | None = None
    max_uses: Annotated[StrictInt, Field(ge=1, le=1000)] = 1
    max_amount: Amount | None = None
    currency: Annotated[str, Field(pattern=r"^[A-Z]{3}$")] | None = None
    field_transforms: dict[str, Literal["digits"]] = {}
    amount_field: str = "body:amount"
    currency_field: str = "body:currency"
    require_human_approval: StrictBool | None = None
    amountless: StrictBool = False  # 돈이 오가지 않는 호출 전용. 금액 필드가 들어 있으면 거부한다
    response_fields: list[str] = Field(default=[], max_length=100)  # 에이전트에게 보여 줄 응답 필드
    approval_threshold: Amount | None = None

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, values: list[str]) -> list[str]:
        try:
            for v in values:
                split_host_entry(v)
        except SSRFBlocked:
            raise ValueError("host") from None
        return values

    @field_validator("allowed_path_prefixes")
    @classmethod
    def _paths(cls, values: list[str]) -> list[str]:
        if any(not v.startswith("/") for v in values):
            raise ValueError("path")
        return values

    @field_validator("allowed_methods")
    @classmethod
    def _methods(cls, values: list[str]) -> list[str]:
        values = [v.upper() for v in values]
        if set(values) - set(rules.METHODS):
            raise ValueError("method")
        return values

    @field_validator("allowed_fields", "amount_field", "currency_field")
    @classmethod
    def _fields(cls, value: Any) -> Any:
        items = [value] if isinstance(value, str) else value
        items = [v.lower() if v.lower().startswith("header:") else v for v in items]
        for v in items:
            if not rules.FIELD_RE.fullmatch(v) or (
                v.startswith("header:") and rules.header_forbidden(v[7:])
            ):
                raise ValueError("field")
            if rules.one_time_secret(v):  # CVC·OTP·비밀번호는 저장할 이유가 없다
                raise ValueError("field")
        return items[0] if isinstance(value, str) else items

    @field_validator("response_fields")
    @classmethod
    def _response_fields(cls, values: list[str]) -> list[str]:
        if any(not RESPONSE_FIELD_RE.fullmatch(v) for v in values):
            raise ValueError("response_fields")
        return values

    @model_validator(mode="after")
    def _transforms(self) -> PolicyIn:
        if self.amountless and (self.max_amount is not None or self.approval_threshold is not None):
            raise ValueError("amountless")
        if any(not f.startswith("body:") or f not in self.allowed_fields for f in self.field_transforms):
            raise ValueError("field_transforms")
        return self


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["addr", "phone", "acct", "card", "name", "email"]
    value: SecretStr = Field(max_length=300)
    mode: Literal["opaque", "fpt"] = "opaque"
    alternates: list[SecretStr] = Field(default=[], max_length=10)
    hint_fields: list[str] | None = None
    hint_level: Literal["sido", "sigungu"] = "sido"
    postcode: SecretStr | None = None
    bank: str | None = None
    policy: PolicyIn

    @field_validator("postcode")
    @classmethod
    def _postcode(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            text = value.get_secret_value()
            if not (len(text) == 5 and text.isascii() and text.isdigit()):
                raise ValueError("postcode")
        return value

    @model_validator(mode="after")
    def _digits_only_for_numbers(self) -> TokenIn:
        if self.policy.field_transforms and self.type not in ("phone", "acct", "card"):
            raise ValueError("field_transforms")
        return self


class APIError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def _bearer(expected: str):
    def check(request: Request) -> None:
        scheme, _, given = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(given.encode(), expected.encode()):
            raise APIError(401, "UNAUTHORIZED")

    return check


def _approver(expected: str | None):
    """승인은 관리자 토큰만으로는 안 된다. 승인 비밀이 설정돼 있지 않으면 아무도 승인할 수 없다."""
    def check(request: Request) -> bool:
        given = request.headers.get("x-approver-token", "")
        return expected is not None and hmac.compare_digest(given.encode(), expected.encode())

    return check


def create_app(
    settings: Settings, transport: httpx.BaseTransport | None = None,
    key_check: Callable[[], object] | None = None, shutdown_token: str | None = None,
    ocr: Ocr | None = None,
) -> FastAPI:
    """transport 와 ocr 은 테스트에서 외부 전송과 글자 인식을 바꿔 끼울 때만 쓴다. key_check 는 /readyz 가 부른다."""
    db = Database(settings.db_path)
    vault = Vault(
        db, Keyring(settings.master_keys, settings.active_kid), settings.audit_hmac_salt,
        settings.max_denied_attempts,
    )
    approvals = Approvals(db, settings.approval_ttl_seconds, settings.max_pending_approvals)
    audit = Audit(db, settings.audit_hmac_salt)
    ledger = SpendLedger(db, settings.limit_utc_offset_hours)
    switch = KillSwitch(db)
    notifier = Notifier(settings.webhook_url, settings.webhook_kind, transport) if settings.webhook_url else None
    payments = Payments(db)
    payments.recover()
    engine = ProxyEngine(settings, vault, approvals, audit, ledger, switch, payments, notifier, transport)
    lifecycle = engine.lifecycle
    engine.bots = build_bots(settings, approvals, engine, audit, transport)
    is_approver = _approver(settings.approver_token)

    def purge() -> int:
        purged = vault.purge_expired()
        for t in purged:
            audit.log("token_purged", [t.alias])
        return len(purged)

    purge()
    app = FastAPI(title="blind-token-proxy", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine = engine
    app.state.vault = vault
    app.state.approvals = approvals
    app.state.audit = audit
    app.state.payments = payments

    @app.exception_handler(APIError)
    async def on_api_error(_: Request, e: APIError) -> JSONResponse:
        return JSONResponse({"error": e.code}, e.status)

    @app.exception_handler(VaultError)
    async def on_vault_error(_: Request, e: VaultError) -> JSONResponse:
        return JSONResponse({"error": e.code}, e.status)

    @app.exception_handler(RequestValidationError)
    async def on_invalid(_: Request, e: RequestValidationError) -> JSONResponse:
        # 기본 응답은 입력값을 되돌려 준다. 우리가 정한 필드 이름만 알려 준다.
        names = set(TokenIn.model_fields) | set(PolicyIn.model_fields)
        fields = {str(p) for err in e.errors() for p in err["loc"] if p in names}
        return JSONResponse({"error": "BAD_REQUEST", "fields": sorted(fields)}, 400)

    @app.middleware("http")
    async def fail_closed(request: Request, call_next):
        try:
            return await call_next(request)
        except Exception:  # 트레이스백이 서버 로그로 나가면 원문이 섞일 수 있다
            return JSONResponse({"error": "PROXY_FAIL_CLOSED"}, 502)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        # 인증 없이 보이는 곳이라 건수만 알린다.
        return {"ok": True, "service": SERVICE, "unknown_payments": payments.unknown_count(), **({"shutting_down": True} if lifecycle.shutting_down else {})}

    @app.post(SHUTDOWN_PATH)
    def shutdown(request: Request) -> JSONResponse:
        """native host 만 부른다. 서버를 켤 때 받은 일회성 토큰이 있을 때만 살아 있는 경로다."""
        if shutdown_token is None:
            raise APIError(404, "NOT_FOUND")
        given = request.headers.get("x-btp-shutdown-token", "")
        if (
            request.client is None or request.client.host not in ("127.0.0.1", "::1")
            or "origin" in request.headers  # 브라우저가 보낸 요청은 토큰이 맞아도 받지 않는다
            or not hmac.compare_digest(given.encode(), shutdown_token.encode())
        ):
            raise APIError(403, "FORBIDDEN")
        lifecycle.begin()
        return JSONResponse({"ok": True, "shutting_down": True}, 202)

    ready_cache: dict[str, Any] = {"at": float("-inf")}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        """인증 없이 부를 수 있으므로 상태만 알리고, 키 저장소를 두드리는 일은 10초에 한 번으로 묶는다."""
        if time.monotonic() - ready_cache["at"] > 10:
            checks = {}
            for name, check in (("db", lambda: switch.paused), ("keys", key_check or vault.check_keys)):
                try:
                    check()
                    checks[name] = True
                except Exception:
                    checks[name] = False
            ready_cache.update(at=time.monotonic(), checks=checks)
        checks = ready_cache["checks"]
        return JSONResponse({"ok": all(checks.values()), **checks}, 200 if all(checks.values()) else 503)

    # ---- 관리자 ----

    admin = APIRouter(prefix="/admin", dependencies=[Depends(_bearer(settings.admin_token))])

    @admin.post("/tokens", status_code=201)
    def issue(req: TokenIn) -> dict[str, Any]:
        fixed = req.policy.model_dump()
        fixed["ttl_seconds"] = fixed["ttl_seconds"] or settings.default_ttl_seconds
        fixed["require_human_approval"] = bool(fixed["require_human_approval"])
        if not all(domain_allowed(h, settings.allowed_domains) for h in req.policy.allowed_hosts):
            raise APIError(400, "DOMAIN_NOT_ALLOWED")
        if settings.btp_env == "prod" and req.policy.max_amount is None and not req.policy.amountless:
            raise APIError(400, "MAX_AMOUNT_REQUIRED")
        purge()
        token = vault.issue(
            req.type, req.value.get_secret_value(), req.mode, fixed,
            [a.get_secret_value().strip() for a in req.alternates], req.hint_fields, req.hint_level,
            req.postcode.get_secret_value() if req.postcode else None, req.bank,
        )
        audit.log("token_issued", [token.alias])
        view = token.admin_view()
        del view["denied_count"]
        return view

    @admin.get("/tokens")
    def list_tokens() -> dict[str, Any]:
        purge()
        return {"tokens": [t.admin_view() for t in vault.tokens()]}

    @admin.delete("/tokens/{id_or_alias}")
    def revoke(id_or_alias: str) -> dict[str, str]:
        token = vault.revoke(id_or_alias)
        if token is None:
            raise APIError(404, "NOT_FOUND")
        audit.log("token_revoked", [token.alias])
        return {"status": "revoked"}

    @admin.get("/audit")
    def audit_log(limit: Annotated[int, Query(ge=1, le=1000)] = 200) -> dict[str, Any]:
        return {"entries": audit.entries(limit)}

    @admin.get("/approvals")
    def list_approvals(status: str | None = None) -> dict[str, Any]:
        return {"approvals": approvals.listing(status)}

    def require_approver(request: Request, approval_id: str | None = None) -> None:
        if not is_approver(request):
            known = approval_id is not None and approvals.exists(approval_id)
            audit.log("approval_refused", error="POLICY_DENIED", reason_code="APPROVER_TOKEN_REQUIRED",
                      approval_id=approval_id if known else None)
            raise APIError(403, "POLICY_DENIED")

    def decide(request: Request, approval_id: str, move, event: str, status: str) -> dict[str, str]:
        require_approver(request, approval_id)
        purge()
        if not approvals.exists(approval_id):
            raise APIError(404, "NOT_FOUND")
        if not move(approval_id):
            raise APIError(409, "APPROVAL_NOT_PENDING")
        audit.log(event, approval_id=approval_id)
        return {"approval_id": approval_id, "status": status}

    @admin.post("/approvals/{approval_id}/approve")
    def approve(request: Request, approval_id: str) -> dict[str, str]:
        return decide(request, approval_id, approvals.approve, "approval_approved", "approved")

    @admin.post("/approvals/{approval_id}/deny")
    def deny(request: Request, approval_id: str) -> dict[str, str]:
        return decide(request, approval_id, approvals.deny, "approval_denied", "denied")

    @admin.post("/pause")
    def pause() -> dict[str, bool]:
        """전체 아웃바운드 정지. 멈추는 것은 관리자 토큰만으로 된다."""
        switch.set(True)
        audit.log("proxy_paused")
        return {"paused": True}

    @admin.post("/resume")
    def resume(request: Request) -> dict[str, bool]:
        """다시 여는 것은 승인 비밀까지 있어야 한다."""
        require_approver(request)
        switch.set(False)
        audit.log("proxy_resumed")
        return {"paused": False}

    @admin.get("/status")
    def status() -> dict[str, Any]:
        return {"paused": switch.paused, "env": settings.btp_env, "audit_chain": audit.verify()}

    @admin.post("/purge")
    def purge_now() -> dict[str, int]:
        return {"purged": purge()}

    # ---- 에이전트 ----

    agent = APIRouter(prefix="/agent", dependencies=[Depends(_bearer(settings.agent_token))])

    @agent.get("/tokens")
    def agent_tokens() -> dict[str, Any]:
        visible: list[Token] = [t for t in vault.tokens() if t.status not in ("purged", "revoked") and not t.browser]
        return {"tokens": [t.agent_view() for t in visible]}

    @agent.get("/approvals/{approval_id}")
    def approval_status(approval_id: str) -> dict[str, Any]:
        """승인 상태와, 승인 화면에서 바로 실행된 경우 그 (마스킹된) 결과. 여기서 승인할 수는 없다."""
        state = approvals.state(approval_id)
        if state is None:
            raise APIError(404, "NOT_FOUND")
        return {"approval_id": approval_id, "status": state, "result": engine.result(approval_id)}

    @agent.post("/call")
    async def agent_call(request: Request) -> JSONResponse:
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > settings.max_request_bytes:
                break  # 엔진이 크기를 보고 400 으로 거부한다
        status, payload = await run_in_threadpool(engine.call, bytes(raw))
        return JSONResponse(payload, status)

    @app.exception_handler(FailClosedError)
    async def on_fail_closed(_: Request, __: FailClosedError) -> JSONResponse:
        return JSONResponse({"error": "PROXY_FAIL_CLOSED"}, 502)

    app.include_router(admin)
    app.include_router(agent)
    if settings.allowed_ext_id:
        app.mount("/ext", create_extension_app(settings, vault, switch, audit, purge, ocr))
    app.add_middleware(Gate, lifecycle=lifecycle)  # 마지막에 더한 것이 가장 바깥이다
    return app


def take_shutdown_token() -> str | None:
    """환경변수에서 꺼내면서 지운다. 뒤에 만드는 자식 프로세스나 진단 출력에 남지 않는다."""
    token = os.environ.pop("BTP_SHUTDOWN_TOKEN", None)
    return token if token and len(token) >= 32 else None


def main(env_file: str = ".env") -> None:
    shutdown_token = take_shutdown_token()  # 다른 무엇보다 먼저
    import uvicorn

    from . import logs

    settings = Settings.from_env(env_file)
    logs.setup()

    def key_check() -> None:
        """키 저장소가 지금도 답하고, 이 프로세스가 쓰는 키를 아직 갖고 있는가."""
        material = get_provider(settings.key_provider, load_env(env_file)).load()
        if settings.active_kid not in material.keys:
            raise ConfigError("쓰고 있는 키가 저장소에 없습니다.")

    # access 로그는 끈다. DELETE /admin/tokens/{alias} 처럼 경로에 alias 가 들어갈 수 있다.
    app = create_app(settings, key_check=key_check, shutdown_token=shutdown_token)
    bots, lifecycle = app.state.engine.bots, app.state.engine.lifecycle
    if unknown := app.state.payments.unknown_count():
        print(f"경고: {unknown_warning(unknown)} (btp status 로 확인)", file=sys.stderr, flush=True)

    def serve_beside(side: FastAPI, port: int) -> None:
        """포트를 따로 쓰고 언제나 루프백에만 연다."""
        beside = uvicorn.Server(uvicorn.Config(Gate(side, lifecycle), host="127.0.0.1", port=port, access_log=False, log_config=None))
        threading.Thread(target=beside.run, daemon=True).start()

    if settings.bot_webhooks:
        serve_beside(create_webhook_app(settings, bots), settings.bot_webhook_port)
    for bot in bots:
        bot.start()
        print(f"승인 봇: {bot.name} ({'webhook' if bot.webhook else '밖으로 나가는 연결만'})", file=sys.stderr, flush=True)
    if settings.approver_token and settings.approval_ui_port:
        serve_beside(create_approval_app(app, settings), settings.approval_ui_port)
        print(f"승인 화면: http://127.0.0.1:{settings.approval_ui_port}/", file=sys.stderr, flush=True)
    server = uvicorn.Server(uvicorn.Config(
        app, host=settings.proxy_host, port=settings.proxy_port, access_log=False, log_config=None,
        forwarded_allow_ips="127.0.0.1",  # 환경변수로 넓히면 먼 곳에서 온 요청이 루프백인 척할 수 있다
    ))

    def finish() -> None:
        if shutdown_token:
            from .native_host import clear_shutdown_token

            clear_shutdown_token(shutdown_token)

    def drained(left: int) -> None:
        print(f"종료합니다(끝내지 못한 요청 {left}개).", file=sys.stderr, flush=True)
        server.config.timeout_graceful_shutdown = 1  # 일은 이미 기다렸다. 놀고 있는 연결만 닫는다
        server.should_exit = True
        if left:  # 응답을 기다리는 스레드가 남아 있으면 서버가 스스로 끝나지 못한다
            time.sleep(1)
            finish()
            os._exit(0)

    lifecycle.on_drained(drained)
    if settings.idle_timeout_minutes:
        lifecycle.watch_idle(settings.idle_timeout_minutes, app.state.approvals.waiting)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        finish()
    if not server.started:
        raise SystemExit(3)


if __name__ == "__main__":
    main()
