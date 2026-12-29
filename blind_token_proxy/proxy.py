"""POST /agent/call 파이프라인.

검증 → 정책 → 승인 → 리플레이·차감 → 주입 → egress canary → IP 고정 전송 → 마스킹 → 재스캔
"""
from __future__ import annotations

import json
import logging
import re
import time
import uuid
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError

from . import netguard, policy, redactor as redaction, toss
from .approvals import Approvals, fingerprint
from .audit import Audit
from .config import Settings
from .policy import PolicyDenied
from .redactor import FailClosedError, Redactor, Secret
from .vault import Replayed, Token, Unusable, Vault, alias_pattern

# httpx 는 INFO 로 전체 URL(치환된 쿼리 포함)을, httpcore 는 DEBUG 로 헤더를 찍는다.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

_FORWARDED_AGENT_HEADERS = ("accept",)
_SAFE_CONTENT_TYPE = re.compile(
    r"application/(?:json|problem\+json|x-www-form-urlencoded)|text/[a-z0-9.+\-]+"
)
_KOREAN_CHARSETS = {"euc-kr", "cp949", "ms949", "ks_c_5601-1987"}


class BadRequest(Exception):
    pass


class CallEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    method: StrictStr
    url: StrictStr = Field(max_length=4096)
    headers: dict[str, str] = {}
    query: dict[str, str | int] = {}
    body: Any = Field(default=None, alias="json")


def _reject_constant(_: str) -> None:
    raise ValueError


def _depth(node: Any) -> int:
    children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else None
    return 0 if children is None else 1 + max(map(_depth, children), default=0)


def parse_envelope(raw: bytes, max_depth: int) -> CallEnvelope:
    try:
        data = json.loads(raw, parse_constant=_reject_constant)
        call = CallEnvelope.model_validate(data)
        too_deep = _depth(call.body) > max_depth
    # ValidationError 는 입력값을 품고 있으므로 고리를 끊는다.
    except (ValueError, ValidationError, RecursionError):
        raise BadRequest from None
    if too_deep or call.method.upper() not in policy.METHODS:
        raise BadRequest
    for name, value in call.headers.items():
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~\-]+", name) or re.search(r"[\r\n\x00]", value):
            raise BadRequest
    return call


class _Context:
    """감사 로그에 남길, 원문 없는 정보만 모은다."""

    def __init__(self, request_id: str):
        self.found: list[Token] = []
        self.fields: dict[str, Any] = {"request_id": request_id}


class ProxyEngine:
    def __init__(
        self, settings: Settings, vault: Vault, approvals: Approvals, audit: Audit,
        transport: httpx.BaseTransport | None = None,
    ):
        self._settings = settings
        self._vault = vault
        self._approvals = approvals
        self._audit = audit
        self._transport = transport

    # ---- 바깥 껍질: 어떤 예외도 고정된 응답으로만 바뀐다 ----

    def call(self, raw: bytes) -> tuple[int, dict[str, Any]]:
        request_id = "req_" + uuid.uuid4().hex
        ctx = _Context(request_id)
        try:
            status, payload = self._run(raw, ctx)
            # 인코딩할 수 없는 글자(짝 없는 서로게이트 등)도 여기서 걸러야 안전한 응답이 된다.
            json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
            return status, payload
        except BadRequest:
            return 400, {"error": "BAD_REQUEST", "request_id": request_id}
        except PolicyDenied as e:
            return self._blocked(ctx, 403, "POLICY_DENIED", e.reason_code, count=True)
        except (Replayed, _ReplayBlocked):
            return self._blocked(ctx, 409, "REPLAY_BLOCKED", "REPLAY_BLOCKED")
        except FailClosedError as e:
            if e.code == "EGRESS_CANARY":
                return self._blocked(ctx, 403, "POLICY_DENIED", e.code)
            return self._blocked(ctx, 502, "PROXY_FAIL_CLOSED", e.code)
        except Exception:  # 예외 문자열에는 원문이 있을 수 있어 어디에도 남기지 않는다
            return self._blocked(ctx, 502, "PROXY_FAIL_CLOSED", "INTERNAL_ERROR")

    def _blocked(
        self, ctx: _Context, status: int, error: str, reason: str, count: bool = False
    ) -> tuple[int, dict[str, Any]]:
        response = {"error": error, "request_id": ctx.fields["request_id"]}
        try:
            self._audit.log(
                "call_blocked", [t.alias for t in ctx.found], reason_code=reason, **ctx.fields
            )
            if count:
                for t in self._vault.record_denial(ctx.found):
                    self._audit.log("token_frozen", [t.alias], request_id=ctx.fields["request_id"])
        except Exception:
            return 502, {**response, "error": "PROXY_FAIL_CLOSED"}
        return status, response

    # ---- 본 흐름 ----

    def _run(self, raw: bytes, ctx: _Context) -> tuple[int, dict[str, Any]]:
        s = self._settings
        if len(raw) > s.max_request_bytes:
            raise BadRequest
        call = parse_envelope(raw, s.max_json_depth)
        method = call.method.upper()
        ctx.fields["method"] = method
        headers = {k.lower(): v for k, v in call.headers.items()}

        # 이 요청에 나온 토큰부터 찾는다. 토큰이 없으면 DNS 조차 묻지 않는다.
        known = {t.alias: t for t in self._vault.tokens()}
        pattern = alias_pattern(known)
        try:
            parts = urlsplit(call.url)
            explicit_port = parts.port is not None
        except ValueError:
            raise PolicyDenied("INVALID_URL") from None
        query = parse_qsl(parts.query, keep_blank_values=True)
        query += [(k, str(v)) for k, v in call.query.items()]
        leaves = policy.collect_leaves(call.body, query, headers, unquote(parts.path))
        leaves.append(policy.Leaf(None, unquote(parts.netloc)))
        found = policy.find_aliases(leaves, pattern)
        ctx.found = list({a: known[a] for a, _ in found if a in known}.values())
        if not found:
            raise PolicyDenied("NO_TOKEN_IN_REQUEST")

        # 정책보다 먼저 만들어 둔다: 토큰이 도중에 폐기돼도 이 응답은 가릴 수 있다.
        used = {t.alias for t in ctx.found}
        secrets = sorted(self._vault.load_secrets(), key=lambda x: x.alias not in used)
        red = redaction.build_redactor(secrets)

        try:
            target = netguard.validate_target(
                call.url, sorted({h for t in ctx.found for h in t.policy["allowed_hosts"]}),
                s.allow_local_mock, s.mock_shop_url,
            )
        except netguard.SSRFBlocked as e:
            raise PolicyDenied(e.code) from None
        ctx.fields.update(
            host=f"{target.host}:{target.port}",
            path=pattern.sub("[TOKEN]", red.sanitize_text(target.path)),
        )
        ctx.fields["amount"], ctx.fields["currency"] = policy.read_amount(leaves, ctx.found)
        tokens = policy.check_tokens(found, known, target, method, explicit_port)
        policy.check_transforms(leaves, known, pattern)
        if toss.is_toss(target):
            toss.check_call(target, method, s.toss_test_secret_key)
        mandate = policy.check_mandate(leaves, tokens)

        token_headers = {k: v for k, v in headers.items() if pattern.search(v)}
        fp = fingerprint(
            method, target.scheme, target.host, target.port, target.path, sorted(query), call.body,
            [t.id for t in tokens], token_headers,
        )
        ctx.fields["request_hash"] = fp
        # 승인보다 먼저 본다. 이미 실행한 요청에 승인을 새로 받아 되풀이하지 못하게 한다.
        if self._vault.was_executed(fp):
            raise _ReplayBlocked
        approval_id = None
        if mandate.needs_approval:
            approval = self._approvals.get_by_fingerprint(fp)
            if approval is None or approval["status"] == "pending":
                return self._pending(ctx, approval, fp, tokens, found, target, red)
            approval_id = ctx.fields["approval_id"] = approval["id"]
            if not self._approvals.consume(approval_id):
                raise _ReplayBlocked
        try:
            key = self._vault.begin_execution(fp, tokens, approval_id)
        except Unusable:
            raise PolicyDenied("TOKEN_INACTIVE") from None

        response = self._send(
            target, method, call.body, query, token_headers, headers, key, secrets, pattern, known
        )
        return self._receive(response, target, red, used, ctx)

    def _pending(self, ctx, approval, fp, tokens, found, target, red) -> tuple[int, dict[str, Any]]:
        if approval is None:
            by_alias = {t.alias: t for t in tokens}
            summary = red.sanitize_json({
                "method": ctx.fields["method"],
                "url": f"{target.scheme}://{target.host}:{target.port}{target.path}",
                "host": ctx.fields["host"], "path": target.path,
                "amount": ctx.fields["amount"], "currency": ctx.fields["currency"],
                "fields": [
                    {"field": f, "alias": a, "type": by_alias[a].type, "hints": by_alias[a].hints}
                    for a, f in dict.fromkeys(found)
                ],
                "aliases": list(by_alias), "request_id": ctx.fields["request_id"],
            })
            approval = self._approvals.request(fp, [t.id for t in tokens], summary)
            self._audit.log(
                "approval_requested", list(by_alias), **{**ctx.fields, "approval_id": approval["id"]}
            )
        return 202, {
            "status": "pending_approval", "approval_id": approval["id"],
            "expires_at": approval["expires_at"], "request_id": ctx.fields["request_id"],
        }

    def _send(
        self, target, method, body, query, token_headers, headers, key, secrets: list[Secret],
        pattern: re.Pattern[str], known: dict[str, Token],
    ) -> httpx.Response:
        values = {x.alias: x.raw for x in secrets}

        def inject(node: Any, path: str = "") -> Any:
            # 정책이 모든 토큰의 자리를 확인했으므로 값 자리의 토큰만 바꾼다. 필드 이름은 그대로 둔다.
            if isinstance(node, str):
                return pattern.sub(
                    lambda m: policy.transform(known[m[0]], f"body:{path}", values[m[0]]), node
                )
            if isinstance(node, dict):
                return {k: inject(v, f"{path}.{k}" if path else k) for k, v in node.items()}
            if isinstance(node, list):
                return [inject(v, f"{path}[]") for v in node]
            return node

        real_body = json.dumps(inject(body), ensure_ascii=False) if body is not None else None
        real_query = [(k, inject(v)) for k, v in query]
        out_headers = {k: v for k, v in headers.items() if k in _FORWARDED_AGENT_HEADERS}
        out_headers |= {k: inject(v) for k, v in token_headers.items()}
        out_headers |= {"idempotency-key": key, "accept-encoding": "identity"}
        if real_body is not None:
            out_headers["content-type"] = "application/json"

        final = [target.path, unquote(target.path), real_body or ""]
        final += [x for pair in real_query for x in pair]
        final += [v for k, v in out_headers.items() if k != "idempotency-key"]
        assert_no_alias(final, pattern, values)
        if toss.is_toss(target):
            out_headers["authorization"] = toss.authorization(self._settings.toss_test_secret_key)

        path = target.path + (f"?{urlencode(real_query)}" if real_query else "")
        client = netguard.create_client(
            self._settings.request_timeout_seconds, self._settings.connect_timeout_seconds,
            self._transport,
        )
        try:
            request = netguard.build_pinned_request(
                client, target, method, path, {k: v.encode() for k, v in out_headers.items()},
                real_body.encode() if real_body is not None else None,
            )
            response = client.send(request, stream=True)
            try:
                return self._read(response)
            finally:
                response.close()
        except FailClosedError:
            raise
        except Exception:  # httpx 예외에는 치환된 URL 이 들어 있다
            raise FailClosedError("UPSTREAM_ERROR") from None
        finally:
            client.close()

    def _read(self, response: httpx.Response) -> httpx.Response:
        """상한과 전체 시간 안에서만 읽는다. 조금씩 흘려보내며 붙잡아 두는 서버도 끊는다."""
        if 300 <= response.status_code < 400:
            raise FailClosedError("REDIRECT_BLOCKED")
        if response.headers.get("content-encoding", "identity").lower() not in ("identity", "gzip", "deflate"):
            raise FailClosedError("UNSAFE_CONTENT_ENCODING")
        deadline = time.monotonic() + self._settings.request_timeout_seconds
        content = bytearray()
        for chunk in response.iter_bytes():
            content += chunk
            if len(content) > self._settings.max_response_bytes:
                raise FailClosedError("RESPONSE_TOO_LARGE")
            if time.monotonic() > deadline:
                raise FailClosedError("UPSTREAM_ERROR")
        # 원래 바이트 그대로 옮긴다. 문자열로 풀면 한글이 든 헤더에서 실패한다.
        headers = [(k, v) for k, v in response.headers.raw
                   if k.lower() not in (b"content-encoding", b"content-length", b"transfer-encoding")]
        return httpx.Response(response.status_code, headers=headers, content=bytes(content))

    def _receive(
        self, response: httpx.Response, target: netguard.ValidatedTarget, red: Redactor, used: set[str], ctx: _Context
    ) -> tuple[int, dict[str, Any]]:
        # 여기서 막혀도 상점은 이미 요청을 받았다. 관리자가 알 수 있게 상태 코드를 남긴다.
        ctx.fields["status_code"] = response.status_code
        content_type = response.headers.get("content-type", "text/plain")
        media = content_type.partition(";")[0].strip().lower()
        if not _SAFE_CONTENT_TYPE.fullmatch(media):
            raise FailClosedError("UNSAFE_CONTENT_TYPE")
        if not red.covers(used):
            raise FailClosedError("REDACTION_UNAVAILABLE")

        text = _decode(response.content, content_type)
        try:
            parsed = json.loads(text, parse_constant=str)
        except ValueError:
            parsed = text
        if toss.is_toss(target):
            parsed = toss.clean_response(parsed, text, self._settings.toss_test_secret_key)
        body = red.sanitize_json(parsed)
        headers = red.sanitize_headers(response.headers)
        red.assert_no_leak(
            json.dumps(redaction.scannable(body), ensure_ascii=False) + "\n" + "\n".join(headers.values())
        )
        self._audit.log("call_executed", used, **ctx.fields)
        # 본문이 없어야 하는 상태(204 등)는 우리 응답에 본문이 있으므로 200 으로 바꾼다.
        status = response.status_code if response.status_code not in (204, 205) else 200
        return status, {
            "status": response.status_code, "content_type": headers.get("content-type", "text/plain"),
            "body": body, "request_id": ctx.fields["request_id"],
        }


class _ReplayBlocked(Exception):
    pass


def assert_no_alias(final: list[str], pattern: re.Pattern[str], values: dict[str, str]) -> None:
    """Egress canary: 치환되지 않은 토큰이 하나라도 나가려 하면 막는다.

    하이픈을 뺀 FPT(01000004821)처럼 정책 검사가 토큰으로 보지 못한 변형도 찾는다.
    """
    flexible = "|".join(redaction.flexible_pattern(alias) for alias in values)
    loose = re.compile(flexible or r"(?!)", re.IGNORECASE)
    for text in final:
        if pattern.search(text) or loose.search(redaction.fold(text)):
            raise FailClosedError("EGRESS_CANARY")


def _decode(content: bytes, content_type: str) -> str:
    m = re.search(r"charset\s*=\s*[\"']?([\w\-]+)", content_type, re.I)
    charset = m[1].lower() if m else "utf-8"
    order: tuple[str, ...]
    if charset in _KOREAN_CHARSETS:
        order = ("cp949", "utf-8-sig")
    elif charset in ("utf-8", "utf8", "us-ascii", "iso-8859-1"):
        order = ("utf-8-sig", "cp949")
    else:
        raise FailClosedError("UNSAFE_CHARSET")
    for candidate in order:
        try:
            text = content.decode(candidate)
        except UnicodeDecodeError:
            continue
        if "\x00" not in text:  # 다른 이름으로 보낸 UTF-16 등
            return text
    raise FailClosedError("UNSAFE_CHARSET")
