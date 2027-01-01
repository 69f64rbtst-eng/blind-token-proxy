"""POST /agent/call 파이프라인.

정지 확인 → 검증 → 정책·한도 → 리플레이 → 승인 → 승인 소비·차감(한 트랜잭션) → 주입 → egress canary
→ IP 고정 전송 → 마스킹 → 응답 필드 허용 목록 → 재스캔
"""
from __future__ import annotations

import contextlib
import json
import logging
import re
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError

from . import netguard, policy, redactor as redaction, schema, toss
from .approvals import AlreadySent, Approvals, Binding, Payment, Payments, TooManyPending, fingerprint
from .audit import Audit
from .config import Settings
from .control import KillSwitch, Paused
from .lifecycle import Lifecycle
from .limits import SpendLedger, charges_for
from .notifier import Notice, Notifier, NotifyFailed
from .policy import PolicyDenied
from .redactor import FailClosedError, Redactor, Secret
from .vault import Replayed, Token, Unusable, Vault, alias_pattern

# httpx 는 INFO 로 전체 URL(치환된 쿼리 포함)을, httpcore 는 DEBUG 로 헤더를 찍는다.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

_KEEP_SECONDS, _KEEP_ITEMS = 3600, 100
_FORWARDED_AGENT_HEADERS = ("accept",)
_SAFE_CONTENT_TYPE = re.compile(
    r"application/(?:json|problem\+json|x-www-form-urlencoded)|text/[a-z0-9.+\-]+"
)
_PLAIN_MEDIA = {"application/json", "application/problem+json", "text/plain", "text/html", "text/xml"}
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


@dataclass(frozen=True)
class Decision:
    """사람이 누른 결과. executed 는 바로 실행했을 때의 (HTTP 상태, 마스킹된 응답)."""

    accepted: bool
    executed: tuple[int, dict[str, Any]] | None = None

    @property
    def outcome(self) -> str:
        if self.executed is None:
            return "승인했습니다. 프록시가 다시 켜져 요청이 남아 있지 않으니, 에이전트에게 같은 요청을 다시 보내게 하세요."
        status, payload = self.executed
        if "error" in payload:
            return f"승인했지만 실행되지 않았거나 결과를 확인하지 못했습니다: {payload['error']}"
        return f"승인하고 실행했습니다. 상대 서버 응답: HTTP {status}"


class _Context:
    """감사 로그에 남길, 원문 없는 정보만 모은다."""

    def __init__(self, request_id: str):
        self.found: list[Token] = []
        self.fields: dict[str, Any] = {"request_id": request_id}


class ProxyEngine:
    def __init__(
        self, settings: Settings, vault: Vault, approvals: Approvals, audit: Audit,
        ledger: SpendLedger, switch: KillSwitch, payments: Payments,
        notifier: Notifier | None = None, transport: httpx.BaseTransport | None = None,
    ):
        self._settings = settings
        self._ledger = ledger
        self._switch = switch
        self._notifier = notifier
        self.bots: list[Any] = []  # 승인 봇(bot_approvals). Notifier 처럼 send(notice) 를 가진다
        self._vault = vault
        self._approvals = approvals
        self._audit = audit
        self._transport = transport
        self.payments = payments
        self.lifecycle = Lifecycle(payment_drain=settings.payment_drain_seconds)
        self._lock = threading.Lock()
        self._waiting: OrderedDict[str, tuple[float, Any]] = OrderedDict()  # 승인을 기다리는 요청(토큰 상태)
        self._results: OrderedDict[str, tuple[float, Any]] = OrderedDict()  # 승인 화면에서 실행한 결과(마스킹됨)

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
        except Paused:
            return self._blocked(ctx, 503, "PROXY_PAUSED", "PROXY_PAUSED")
        except PolicyDenied as e:
            return self._blocked(ctx, 403, "POLICY_DENIED", e.reason_code, count=True)
        except (Replayed, AlreadySent, _ReplayBlocked) as e:
            return self._blocked(ctx, 409, "REPLAY_BLOCKED", str(e) or "REPLAY_BLOCKED")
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
                "call_blocked", [t.alias for t in ctx.found], error=error, reason_code=reason, **ctx.fields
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
        if self._switch.paused:
            raise Paused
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

        try:
            hosts = {h for t in ctx.found for h in t.policy["allowed_hosts"]}
            target = netguard.validate_target(
                call.url, sorted(h for h in hosts if netguard.domain_allowed(h, s.allowed_domains)),
                s.allow_local_mock, s.mock_shop_url,
            )
        except netguard.SSRFBlocked as e:
            raise PolicyDenied(e.code) from None
        ctx.fields.update(
            host=f"{target.host}:{target.port}",
            path=_audit_path(target.path, ctx.found),
        )
        ctx.fields["amount"], ctx.fields["currency"] = policy.read_amount(leaves, ctx.found)
        tokens = policy.check_tokens(found, known, target, method, explicit_port)
        policy.check_transforms(leaves, known, pattern)
        if toss.is_toss(target):
            toss.check_call(target, method, s.toss_test_secret_key)
        mandate = policy.check_mandate(leaves, tokens)
        charges = charges_for(s.spend_limits, target, leaves)

        token_headers = {k: v for k, v in headers.items() if pattern.search(v)}
        fp = fingerprint(
            method, target.scheme, target.host, target.port, target.path, sorted(query), call.body,
            [t.id for t in tokens], token_headers,
        )
        ctx.fields["request_hash"] = fp
        # 승인보다 먼저 본다. 이미 실행한 요청에 승인을 새로 받아 되풀이하지 못하게 한다.
        if (sent := self.payments.status(fp)) not in (None, "RELEASED"):
            raise _ReplayBlocked("PAYMENT_RESULT_UNKNOWN" if sent in ("PENDING", "UNKNOWN") else "REPLAY_BLOCKED")
        if self._vault.was_executed(fp):
            raise _ReplayBlocked
        self._ledger.preview(charges)
        # 아래 단계는 지문 등록·횟수 차감과 한 트랜잭션이다. 하나라도 어긋나면 아무것도 쓰이지 않는다.
        steps = [self._switch.check, lambda db: self._ledger.apply(db, charges)]
        approval_id, digest = None, fp
        if mandate.needs_approval:
            binding = Binding(
                method, f"{target.scheme}://{target.host}:{target.port}{target.path}",
                mandate.amount, mandate.currency,
                ",".join(sorted({f"{field}={alias}" for alias, field in found})),
                tuple(t.id for t in tokens), fp,
            )
            approval = self._approvals.get_by_fingerprint(fp)
            # 위에서 확인한 뒤 같은 요청이 승인을 소비했을 수 있다. 실행된 요청에 새 승인을 만들지 않는다.
            if approval is None and self._vault.was_executed(fp):
                raise _ReplayBlocked
            # 금액 한도가 걸린 토큰이면, 승인받은 내용과 다른 요청은 한도 안이어도 거부한다.
            # 한도가 없는 토큰은 예전처럼 새 승인을 요청한다. 어느 쪽도 앞의 승인으로는 나가지 않는다.
            limited = bool(charges) or any(t.policy["max_amount"] is not None for t in tokens)
            if approval is None and limited and self._approvals.approved_for_other_content(binding):
                raise PolicyDenied("APPROVAL_DIGEST_MISMATCH")
            if approval is None or approval["status"] == "pending":
                return self._pending(ctx, approval, binding, tokens, found, target, raw)
            approval_id = ctx.fields["approval_id"] = approval["id"]
            digest = approval["request_digest"]

            def consume(db: sqlite3.Connection) -> None:
                if not self._approvals.consume(db, approval_id, binding):
                    raise _ReplayBlocked

            steps.append(consume)
        # GET 이 아니면 모두 되돌리기 어려운 요청으로 보고 원장에 남긴다.
        payment = None
        if method != "GET":
            payment = Payment(
                fp, self.payments.key_for(fp, approval_id, digest), approval_id, digest, method, ctx.fields["host"],
                ctx.fields["amount"], ctx.fields["currency"],
            )
        with self.lifecycle.payment() if payment else contextlib.nullcontext():
            try:
                key = self._vault.begin_execution(
                    fp, tokens, approval_id, steps, payment.idempotency_key if payment else None)
            except Unusable:
                raise PolicyDenied("TOKEN_INACTIVE") from None
            ctx.fields["substitutions"] = len(found)

            # 여기서야 푼다. 이 요청에 나온 토큰만 풀고, 가리는 데 쓸 redactor 말고는 바로 버린다.
            secrets = self._vault.reveal([t.alias for t in tokens])
            red = redaction.build_redactor(secrets)
            response = self._send(
                target, method, call.body, query, token_headers, headers, key, secrets, pattern, known, payment
            )
            del secrets
            return self._receive(response, target, red, tokens, ctx)

    @contextlib.contextmanager
    def _recorded(self, payment: Payment | None) -> Iterator[list[int]]:
        """보내기 직전에 PENDING 을 디스크에 남기고, 끝나면 결과를 적는다.

        답을 끝까지 받은 쪽이 상태 코드를 넣어 준다. 넣지 못하고 끝났으면 무슨 까닭이든 UNKNOWN 이다.
        """
        answered: list[int] = []
        if payment is None:
            yield answered
            return
        self.payments.begin(payment)
        try:
            yield answered
        except BaseException:
            with contextlib.suppress(Exception):  # 적지 못해도 PENDING 으로 남아 미확인으로 센다
                self._settle(payment, None)
            raise
        self._settle(payment, answered[0] if answered else None)

    def _settle(self, payment: Payment, status_code: int | None) -> None:
        if not self.payments.finish(payment, status_code):
            self._audit.log(
                "payment_unknown", method=payment.method, host=payment.host, status_code=status_code,
                request_hash=payment.fingerprint, amount=payment.amount, currency=payment.currency,
                approval_id=payment.approval_id,
            )

    def _pending(self, ctx, approval, binding, tokens, found, target, raw) -> tuple[int, dict[str, Any]]:
        if approval is None:
            by_alias = {t.alias: t for t in tokens}
            path = redaction.mask_shapes(target.path)
            summary = {
                "method": ctx.fields["method"],
                "url": f"{target.scheme}://{target.host}:{target.port}{path}",
                "host": ctx.fields["host"], "path": path,
                "amount": ctx.fields["amount"], "currency": ctx.fields["currency"],
                "fields": [
                    {"field": f, "alias": a, "type": by_alias[a].type, "hints": by_alias[a].hints}
                    for a, f in dict.fromkeys(found)
                ],
                "aliases": list(by_alias), "request_id": ctx.fields["request_id"],
            }
            try:
                approval = self._approvals.request(binding, summary)
            except TooManyPending:
                raise PolicyDenied("TOO_MANY_PENDING") from None
            self._audit.log(
                "approval_requested", list(by_alias), **{**ctx.fields, "approval_id": approval["id"]}
            )
            self._notify(ctx, approval)
        self._remember(self._waiting, approval["id"], raw)
        return 202, {
            "status": "pending_approval", "approval_id": approval["id"],
            "expires_at": approval["expires_at"], "request_id": ctx.fields["request_id"],
        }

    # ---- 승인 화면에서 바로 실행 ----

    def _remember(self, store: OrderedDict[str, tuple[float, Any]], approval_id: str, value: Any) -> None:
        """메모리에만, 정해진 개수와 시간만큼 둔다. 프록시를 끄면 사라진다."""
        with self._lock:
            now = time.monotonic()
            for key in [k for k, (until, _) in store.items() if until < now]:
                del store[key]
            store[approval_id] = (now + _KEEP_SECONDS, value)
            while len(store) > _KEEP_ITEMS:
                store.popitem(last=False)

    def decide(self, approval_id: str, digest: str, approve: bool, via: str | None = None) -> Decision:
        """사람이 본 내용(digest) 그대로일 때만 승인·거절하고, 승인이면 바로 실행한다.

        승인 화면과 메신저 봇이 함께 쓴다. 누가 누를 수 있는지는 부르는 쪽이 먼저 확인한다.
        """
        move = self._approvals.approve if approve else self._approvals.deny
        if not digest or not move(approval_id, digest):
            return Decision(False)
        self._audit.log(
            "approval_approved" if approve else "approval_denied", approval_id=approval_id, reason_code=via)
        if not approve:
            self.forget(approval_id)
            return Decision(True)
        return Decision(True, self.run_approved(approval_id))

    def run_approved(self, approval_id: str) -> tuple[int, dict[str, Any]] | None:
        """승인된 요청을 보관해 둔 그대로 실행한다. 정책·한도·요청 지문을 처음부터 다시 검사한다."""
        with self._lock:
            kept = self._waiting.pop(approval_id, None)
        if kept is None or self._approvals.state(approval_id) != "approved":
            return None
        status, payload = self.call(kept[1])
        self._remember(self._results, approval_id, {"http_status": status, **payload})
        return status, payload

    def forget(self, approval_id: str) -> None:
        with self._lock:
            self._waiting.pop(approval_id, None)

    def result(self, approval_id: str) -> dict[str, Any] | None:
        with self._lock:
            until, value = self._results.get(approval_id, (0.0, None))
        return value if until > time.monotonic() else None

    def _notify(self, ctx, approval) -> None:
        """알림이 실패해도 승인 대기는 그대로다. 자동으로 승인하거나 실행하지 않는다."""
        notice = Notice(
            approval["id"], ctx.fields["host"], ctx.fields["amount"], ctx.fields["currency"], approval["expires_at"],
        )
        for channel in ([self._notifier] if self._notifier else []) + self.bots:
            try:
                channel.send(notice)
                event = "notify_sent"
            except NotifyFailed:
                event = "notify_failed"
            self._audit.log(event, request_id=ctx.fields["request_id"], approval_id=approval["id"])

    def _send(
        self, target, method, body, query, token_headers, headers, key, secrets: list[Secret],
        pattern: re.Pattern[str], known: dict[str, Token], payment: Payment | None,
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
        assert_no_alias(final, pattern, known)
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
            with self._recorded(payment) as answered:  # 여기서 한 번만 보낸다. 실패해도 다시 보내지 않는다
                response = client.send(request, stream=True)
                try:
                    full = self._read(response)
                finally:
                    response.close()
                answered.append(full.status_code)
            return full
        except (FailClosedError, AlreadySent):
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
        self, response: httpx.Response, target: netguard.ValidatedTarget, red: Redactor, tokens: list[Token],
        ctx: _Context,
    ) -> tuple[int, dict[str, Any]]:
        used, strict = {t.alias for t in tokens}, self._settings.strict_response_schema
        # 여기서 막혀도 상점은 이미 요청을 받았다. 관리자가 알 수 있게 상태 코드를 남긴다.
        ctx.fields["status_code"] = response.status_code
        content_type = response.headers.get("content-type", "text/plain")
        media = content_type.partition(";")[0].strip().lower()
        if not _SAFE_CONTENT_TYPE.fullmatch(media):
            raise FailClosedError("UNSAFE_CONTENT_TYPE")
        if not red.covers(used):
            raise FailClosedError("REDACTION_UNAVAILABLE")

        red.start_clock()
        text = _decode(response.content, content_type)
        try:
            parsed = json.loads(text, parse_constant=str)
        except ValueError:
            parsed = text
        if toss.is_toss(target):
            parsed = toss.clean_response(parsed, text, self._settings.toss_test_secret_key)
        body = red.sanitize_json(parsed)
        # 토큰마다 정책이 다르면 모두가 허용한 필드만 보여 준다.
        allowed = set.intersection(*(set(t.policy.get("response_fields", ())) for t in tokens))
        if toss.is_toss(target):
            allowed |= set(toss.RESPONSE_FIELDS)
        body = schema.filter_response(body, allowed, strict, red, red.aliases)
        headers = red.sanitize_headers(response.headers)
        if strict:
            headers = {"content-type": media if media in _PLAIN_MEDIA else "text/plain"}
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


def _audit_path(path: str, tokens: list[Token]) -> str:
    """에이전트가 적은 경로에는 무엇이든 들 수 있으므로, 관리자가 정책에 적은 경로만 남긴다."""
    listed = {p for t in tokens for p in t.policy["allowed_path_prefixes"] if policy.path_allowed(path, [p])}
    best = max(listed, key=len, default="[unlisted]")
    return best if re.fullmatch(r"/\S{0,300}", best) else "[unlisted]"


def assert_no_alias(final: list[str], pattern: re.Pattern[str], aliases: Iterable[str]) -> None:
    """Egress canary: 치환되지 않은 토큰이 하나라도 나가려 하면 막는다.

    하이픈을 뺀 FPT(01000004821)처럼 정책 검사가 토큰으로 보지 못한 변형도 찾는다.
    """
    flexible = "|".join(redaction.flexible_pattern(alias) for alias in aliases)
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
