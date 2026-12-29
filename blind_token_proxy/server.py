"""FastAPI 앱. 토큰을 고치는(PUT/PATCH) 경로는 일부러 만들지 않는다."""
from __future__ import annotations

import hmac
import json
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, Depends, FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, StrictInt, field_validator, model_validator

from . import policy as rules
from .approvals import Approvals
from .audit import Audit
from .config import Settings
from .crypto import Keyring
from .db import Database
from .netguard import SSRFBlocked, split_host_entry
from .proxy import ProxyEngine
from .redactor import FailClosedError, build_redactor
from .vault import Token, Vault, VaultError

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
        return items[0] if isinstance(value, str) else items

    @model_validator(mode="after")
    def _transforms(self) -> PolicyIn:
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


def create_app(settings: Settings, transport: httpx.BaseTransport | None = None) -> FastAPI:
    """transport 는 테스트에서 외부 전송을 바꿔 끼울 때만 쓴다."""
    db = Database(settings.db_path)
    vault = Vault(
        db, Keyring(settings.master_keys, settings.active_kid), settings.audit_hmac_salt,
        settings.max_denied_attempts,
    )
    approvals = Approvals(db, settings.approval_ttl_seconds)
    audit = Audit(db, settings.audit_hmac_salt)
    engine = ProxyEngine(settings, vault, approvals, audit, transport)

    def purge() -> int:
        purged = vault.purge_expired()
        for t in purged:
            audit.log("token_purged", [t.alias])
        return len(purged)

    purge()
    app = FastAPI(title="blind-token-proxy", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine = engine
    app.state.vault = vault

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
    def healthz() -> dict[str, bool]:
        return {"ok": True}

    # ---- 관리자 ----

    admin = APIRouter(prefix="/admin", dependencies=[Depends(_bearer(settings.admin_token))])

    @admin.post("/tokens", status_code=201)
    def issue(req: TokenIn) -> dict[str, Any]:
        fixed = req.policy.model_dump()
        fixed["ttl_seconds"] = fixed["ttl_seconds"] or settings.default_ttl_seconds
        fixed["require_human_approval"] = bool(fixed["require_human_approval"])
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

    def decide(approval_id: str, move, event: str, status: str) -> dict[str, str]:
        purge()
        if not approvals.exists(approval_id):
            raise APIError(404, "NOT_FOUND")
        if not move(approval_id):
            raise APIError(409, "APPROVAL_NOT_PENDING")
        audit.log(event, approval_id=approval_id)
        return {"approval_id": approval_id, "status": status}

    @admin.post("/approvals/{approval_id}/approve")
    def approve(approval_id: str) -> dict[str, str]:
        return decide(approval_id, approvals.approve, "approval_approved", "approved")

    @admin.post("/approvals/{approval_id}/deny")
    def deny(approval_id: str) -> dict[str, str]:
        return decide(approval_id, approvals.deny, "approval_denied", "denied")

    @admin.post("/purge")
    def purge_now() -> dict[str, int]:
        return {"purged": purge()}

    # ---- 에이전트 ----

    agent = APIRouter(prefix="/agent", dependencies=[Depends(_bearer(settings.agent_token))])

    @agent.get("/tokens")
    def agent_tokens() -> dict[str, Any]:
        visible: list[Token] = [t for t in vault.tokens() if t.status not in ("purged", "revoked")]
        secrets = vault.load_secrets()
        if secrets:
            build_redactor(secrets).assert_no_leak(
                json.dumps([t.hints for t in visible], ensure_ascii=False)
            )
        return {"tokens": [t.agent_view() for t in visible]}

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
    return app


def main() -> None:
    import uvicorn

    settings = Settings.from_env()
    # access 로그는 끈다. DELETE /admin/tokens/{alias} 처럼 경로에 alias 가 들어갈 수 있다.
    uvicorn.run(
        create_app(settings), host=settings.proxy_host, port=settings.proxy_port, access_log=False
    )


if __name__ == "__main__":
    main()
