"""크롬 확장이 부르는 경로(/ext). 확장 ID 와 페어링 토큰을 설정했을 때만 생긴다.

에이전트·관리자 경로와 섞이지 않게 따로 떼어 둔 작은 앱이다. 여기서 만든 토큰은 어디로도 보낼 수 없고,
여기서 풀 수 있는 것도 여기서 만든 토큰뿐이다. Origin 은 브라우저가 붙이는 값이라 다른 웹 페이지를 막는 데만 쓸모가
있다. 이 컴퓨터의 프로그램은 Origin 을 꾸며 낼 수 있으므로 진짜 열쇠는 페어링 토큰이다.
"""
from __future__ import annotations

import hmac
import logging
import re
import secrets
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
from .image_redact import ImageError, ImageRedactor, Ocr, SubprocessOcr, encode_meta
from .image_model import installed_model
from .vault import Vault, VaultError

MAX_BODY = 512 * 1024
MAX_ITEMS = 50
MAX_IMAGES_AT_ONCE = 3  # 한 장이 메모리를 수백 MB 까지 쓸 수 있다


class TokenizeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: StrictStr = Field(max_length=detector.MAX_TEXT)
    allow: list[StrictStr] = Field(default=[], max_length=MAX_ITEMS)  # 사람이 이번 대화에서 그대로 보내기로 한 값
    session: StrictStr | None = Field(default=None, max_length=64)  # 그때의 서버. 서버를 껐다 켰으면 allow 는 무효다


class RestoreIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    aliases: list[StrictStr] = Field(max_length=MAX_ITEMS)


class Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def create_extension_app(
    settings: Settings, vault: Vault, switch: KillSwitch, audit: Audit, purge: Callable[[], object],
    ocr: Ocr | None = None,
) -> FastAPI:
    origin = f"chrome-extension://{settings.allowed_ext_id}"
    expected = f"Bearer {settings.ext_pairing_token}".encode()
    hosts = {f"{h}:{settings.proxy_port}" for h in ("127.0.0.1", "localhost")}
    session = secrets.token_hex(16)  # 켤 때마다 바뀐다. 비밀이 아니다
    images = ImageRedactor(
        ocr or SubprocessOcr(settings.ocr_timeout_seconds, settings.ocr_concurrency, settings.ocr_engine, installed_model()),
        settings.max_image_bytes, settings.max_image_pixels,
    )
    working = 0
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    shared = {"Access-Control-Allow-Origin": origin, "Vary": "Origin", "Cache-Control": "no-store",
              "Access-Control-Expose-Headers": "X-BTP-Meta"}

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
        except ImageError as e:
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

    async def read_image(request: Request) -> bytes:
        """multipart 의 image 칸 하나. 프레임워크의 해석기는 1MB 가 넘으면 임시 파일에 쓰므로 메모리에서만 직접 읽는다."""
        try:
            from python_multipart.multipart import MultipartParser, parse_options_header
        except ImportError:
            raise Refused(503, "IMAGE_NOT_INSTALLED") from None
        logging.getLogger("python_multipart").disabled = True
        kind, options = parse_options_header(request.headers.get("content-type", ""))
        if kind != b"multipart/form-data" or not options.get(b"boundary"):
            raise Refused(415, "UNSUPPORTED_MEDIA_TYPE")
        limit = images.max_bytes + 4096
        length = request.headers.get("content-length", "")
        if length.isdecimal() and int(length) > limit:  # 읽기 전에 막는다. 길이를 속여도 아래에서 다시 센다
            raise Refused(413, "TOO_LARGE")
        data, headers, name, done = bytearray(), [], bytearray(), []

        def value(chunk: bytes, start: int, end: int) -> None:
            headers[-1][bytes(name).lower()] = headers[-1].get(bytes(name).lower(), b"") + chunk[start:end]

        parser = MultipartParser(options[b"boundary"], {
            "on_part_begin": lambda: headers.append({}),
            "on_header_begin": name.clear,
            "on_header_field": lambda c, s, e: name.extend(c[s:e]),
            "on_header_value": value,
            "on_part_data": lambda c, s, e: data.extend(c[s:e]),
            "on_end": lambda: done.append(True),
        })
        total = 0
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if total > limit:
                    raise Refused(413, "TOO_LARGE")
                parser.write(chunk)
            parser.finalize()
            field = parse_options_header(headers[0].get(b"content-disposition", b""))[1].get(b"name") if len(headers) == 1 else None
        except Refused:
            raise
        except Exception:  # 해석기의 예외에는 본문 조각이 들어 있다
            raise Refused(400, "BAD_REQUEST") from None
        if field != b"image" or not done or not data:
            raise Refused(400, "BAD_REQUEST")
        return bytes(data)

    def ready() -> None:
        if switch.paused:
            raise Refused(503, "PROXY_PAUSED")
        purge()

    def tokenize(text: str, allow: list[str]) -> dict[str, Any]:
        ready()
        # 주민번호·카드·전화 모양은 누가 무엇을 보내도 예외가 될 수 없다.
        if not all(detector.gray_shape(v) for v in allow):
            raise Refused(422, "EXCEPTION_NOT_ALLOWED")
        try:
            result = detector.scan(text, allow)
            found = result.found
            if len(found) > MAX_ITEMS:
                raise Refused(422, "TOO_MANY_ITEMS")
            aliases: dict[tuple[str, str], str] = {}
            for f in found:
                if (f.type, f.value) not in aliases:
                    token, created = vault.browser_token(f.type, f.value, settings.ext_token_ttl_seconds)
                    aliases[f.type, f.value] = token.alias
                    if created:
                        audit.log("token_issued", [token.alias])
            out, last, replacements, gray = [], 0, [], []
            for f, (start, end) in zip(found, detector.utf16_offsets(text, found), strict=True):
                alias = aliases[f.type, f.value]
                out += [text[last:f.start], alias]
                last = f.end
                replacements.append({"start": start, "end": end, "alias": alias, "type": f.type})
                if f in result.gray:
                    gray.append({"start": start, "end": end, "alias": alias})
            masked = "".join([*out, text[last:]])
            # 바꾼 뒤에도 남아 있으면 보내지 않게 한다. 사람이 풀어 준 값은 앞의 판단을 따른다.
            if any(f.value not in result.passed for f in detector.detect(masked)):
                raise Refused(422, "STILL_SENSITIVE")
        except detector.Unsupported:
            raise Refused(422, "UNSUPPORTED_VALUE") from None
        return {"text": masked, "replacements": replacements, "gray_zone": gray, "session": session}

    def restore(aliases: list[str]) -> dict[str, Any]:
        ready()
        revealed = vault.reveal_browser(a for a in aliases if re.fullmatch(r"tok_[a-z]+_[0-9a-f]{12}", a))
        if revealed:
            audit.log("browser_restored", [s.alias for s in revealed])
        return {"values": {s.alias: s.raw for s in revealed}}

    @app.post("/status")
    async def status() -> dict[str, Any]:
        await run_in_threadpool(ready)
        return {"ok": True, "session": session}

    @app.post("/tokenize")
    async def tokenize_text(request: Request) -> dict[str, Any]:
        body = await read(request, TokenizeIn)
        return await run_in_threadpool(tokenize, body.text, body.allow if body.session == session else [])

    @app.post("/restore")
    async def restore_text(request: Request) -> dict[str, Any]:
        return await run_in_threadpool(restore, (await read(request, RestoreIn)).aliases)

    @app.post("/redact-image")
    async def redact_image(request: Request) -> Response:
        nonlocal working
        await run_in_threadpool(ready)
        if working >= MAX_IMAGES_AT_ONCE:
            raise Refused(503, "OCR_BUSY")
        working += 1
        try:
            png, meta = await run_in_threadpool(images.redact, await read_image(request))
        except (Refused, ImageError) as e:
            await run_in_threadpool(audit.log, "image_refused", reason_code=e.code, status_code=e.status)
            raise
        finally:
            working -= 1
        await run_in_threadpool(audit.log, "image_redacted", status_code=200, substitutions=len(meta["boxes"]))
        return Response(png, media_type="image/png", headers={"X-BTP-Meta": encode_meta(meta)})

    return app
