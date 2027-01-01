"""크롬 확장이 부르는 경로(/ext). 확장 ID 와 페어링 토큰을 설정했을 때만 생긴다.

에이전트·관리자 경로와 섞이지 않게 따로 떼어 둔 작은 앱이다. 여기서 만든 토큰은 어디로도 보낼 수 없고,
여기서 풀 수 있는 것도 여기서 만든 토큰뿐이다. Origin 은 브라우저가 붙이는 값이라 다른 웹 페이지를 막는 데만 쓸모가
있다. 이 컴퓨터의 프로그램은 Origin 을 꾸며 낼 수 있으므로 진짜 열쇠는 페어링 토큰이다.
"""
from __future__ import annotations

import hmac
import re
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError

from . import detector
from .audit import Audit
from .config import Settings
from .control import KillSwitch
from .vault import Vault, VaultError

MAX_BODY = 512 * 1024
MAX_ITEMS = 50


class TokenizeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: StrictStr = Field(max_length=detector.MAX_TEXT)


class RestoreIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    aliases: list[StrictStr] = Field(max_length=MAX_ITEMS)


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def create_extension_app(
    settings: Settings, vault: Vault, switch: KillSwitch, audit: Audit, purge: Callable[[], object],
) -> FastAPI:
    origin = f"chrome-extension://{settings.allowed_ext_id}"
    expected = f"Bearer {settings.ext_pairing_token}".encode()
    hosts = {f"{h}:{settings.proxy_port}" for h in ("127.0.0.1", "localhost")}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    shared = {"Access-Control-Allow-Origin": origin, "Vary": "Origin", "Cache-Control": "no-store"}

    def refuse(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
        return JSONResponse({"error": code}, status, headers)

    @app.middleware("http")
    async def guard(request: Request, call_next) -> Response:
        # 본문을 읽기 전에 막는다. 확장 ID 가 다른 확장, 일반 웹 페이지, DNS rebinding 이 모두 여기서 끝난다.
        if request.headers.get("host") not in hosts or request.headers.get("origin") != origin:
            return refuse(403, "ORIGIN_NOT_ALLOWED")
        if request.method == "OPTIONS":
            return Response(status_code=204, headers={
                **shared, "Access-Control-Allow-Methods": "POST",
                "Access-Control-Allow-Headers": "authorization, content-type",
            })
        if not hmac.compare_digest(request.headers.get("authorization", "").encode(), expected):
            return refuse(401, "UNAUTHORIZED", shared)
        try:
            response = await call_next(request)
            response.headers.update(shared)
            return response
        except Refused as e:
            return refuse(e.status, e.code, shared)
        except VaultError as e:
            return refuse(e.status, e.code, shared)
        except Exception:
            return refuse(502, "PROXY_FAIL_CLOSED", shared)

    async def read(request: Request, model: type[BaseModel]) -> Any:
        raw = bytearray()
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_BODY:
                raise Refused(413, "TOO_LARGE")
        try:
            return model.model_validate_json(bytes(raw))
        except ValidationError:  # 예외가 입력값을 품고 있어 고리를 끊는다
            raise Refused(400, "BAD_REQUEST") from None

    def ready() -> None:
        if switch.paused:
            raise Refused(503, "PROXY_PAUSED")
        purge()

    def tokenize(text: str) -> dict[str, Any]:
        ready()
        try:
            found, harmless = detector.scan(text)
            if len(found) > MAX_ITEMS:
                raise Refused(422, "TOO_MANY_ITEMS")
            aliases: dict[tuple[str, str], str] = {}
            for f in found:
                if (f.type, f.value) not in aliases:
                    token, created = vault.browser_token(f.type, f.value, settings.ext_token_ttl_seconds)
                    aliases[f.type, f.value] = token.alias
                    if created:
                        audit.log("token_issued", [token.alias])
            out, last, replacements = [], 0, []
            for f, (start, end) in zip(found, detector.utf16_offsets(text, found), strict=True):
                alias = aliases[f.type, f.value]
                out += [text[last:f.start], alias]
                last = f.end
                replacements.append({"start": start, "end": end, "alias": alias, "type": f.type})
            masked = "".join([*out, text[last:]])
            # 바꾼 뒤에도 남아 있으면 보내지 않게 한다. 토큰이 끼어 문맥과의 거리가 달라진 예외 번호는 앞의 판단을 따른다.
            if any(f.value not in harmless for f in detector.detect(masked)):
                raise Refused(422, "STILL_SENSITIVE")
        except detector.Unsupported:
            raise Refused(422, "UNSUPPORTED_VALUE") from None
        return {"text": masked, "replacements": replacements}

    def restore(aliases: list[str]) -> dict[str, Any]:
        ready()
        secrets = vault.reveal_browser(a for a in aliases if re.fullmatch(r"tok_[a-z]+_[0-9a-f]{12}", a))
        if secrets:
            audit.log("browser_restored", [s.alias for s in secrets])
        return {"values": {s.alias: s.raw for s in secrets}}

    @app.post("/status")
    async def status() -> dict[str, bool]:
        await run_in_threadpool(ready)
        return {"ok": True}

    @app.post("/tokenize")
    async def tokenize_text(request: Request) -> dict[str, Any]:
        return await run_in_threadpool(tokenize, (await read(request, TokenizeIn)).text)

    @app.post("/restore")
    async def restore_text(request: Request) -> dict[str, Any]:
        return await run_in_threadpool(restore, (await read(request, RestoreIn)).aliases)

    return app
