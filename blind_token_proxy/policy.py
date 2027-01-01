"""허용 목록 + 위임 한도(mandate). 정책은 발급할 때 고정되고 넓힐 수 없다."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .netguard import ValidatedTarget, host_allowed
from .vault import Token, normalize

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
FIELD_RE = re.compile(
    r"body:(?:\[\]\.)?[^\s.:\[\]]+(?:\[\])*(?:\.[^\s.:\[\]]+(?:\[\])*)*"
    r"|query:[^\s:]+|header:[a-z0-9\-]+"
)
# 정책으로도 열 수 없는 헤더: 도착지·인증·메서드·본문 해석을 바꾼다.
FORBIDDEN_HEADERS = {
    "host", "connection", "proxy-connection", "proxy-authorization", "transfer-encoding", "te",
    "trailer", "upgrade", "keep-alive", "content-length", "content-type", "content-encoding",
    "accept-encoding", "expect", "cookie", "authorization", "forwarded", "idempotency-key",
    "x-original-url", "x-rewrite-url", "x-http-method", "x-http-method-override", "x-method-override",
}
_MAX_AMOUNT = 10 ** 15


class PolicyDenied(Exception):
    """에이전트에게는 언제나 POLICY_DENIED 로만 보인다. reason_code 는 감사 로그 전용."""

    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True)
class Leaf:
    field: str | None  # None = 토큰이 절대 있으면 안 되는 자리(필드 이름, URL 경로)
    value: Any


_ONE_TIME = {"cvc", "cvv", "cvn", "csc", "cvc2", "cvv2", "otp", "pin", "password", "passwd", "passcode"}


def one_time_secret(field: str) -> bool:
    """CVC·OTP·비밀번호 자리인가. 이런 값은 금고에 두지 않는다(데이터 최소화)."""
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", field.partition(":")[2]).lower()
    return bool(
        _ONE_TIME & set(re.split(r"[^a-z0-9]+", name))
        or re.search(r"auth_?code|verif\w*_?code|security_?code|one_?time|인증번호|비밀번호|보안코드", name)
    )


def header_forbidden(name: str) -> bool:
    return name in FORBIDDEN_HEADERS or name.startswith("x-forwarded-")


def body_leaves(node: Any, path: str = "") -> Iterable[Leaf]:
    if isinstance(node, dict):
        for key, child in node.items():
            yield Leaf(None, key)
            # 빈 키나 경로 기호가 든 키는 다른 필드 흉내를 낼 수 있어, 정책에 적을 수 없는 이름으로 바꾼다.
            name = ":" if not key or re.search(r"[\s.:\[\]]", key) else key
            yield from body_leaves(child, f"{path}.{name}" if path else name)
    elif isinstance(node, list):
        for child in node:
            yield from body_leaves(child, f"{path}[]")
    else:
        yield Leaf(f"body:{path}", node)


def collect_leaves(
    body: Any, query: list[tuple[str, str]], headers: dict[str, str], path: str
) -> list[Leaf]:
    leaves = [Leaf(None, path), *body_leaves(body)]
    for name, value in query:
        leaves += [Leaf(None, name), Leaf(f"query:{name}", value)]
    leaves += [Leaf(f"header:{name}", value) for name, value in headers.items()]
    return leaves


def find_aliases(leaves: list[Leaf], pattern: re.Pattern[str]) -> list[tuple[str, str | None]]:
    """(alias, 필드) 목록."""
    return [
        (alias, leaf.field) for leaf in leaves if isinstance(leaf.value, str)
        for alias in pattern.findall(leaf.value)
    ]


def path_allowed(path: str, prefixes: list[str]) -> bool:
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def check_tokens(
    found: list[tuple[str, str | None]], known: dict[str, Token], target: ValidatedTarget,
    method: str, explicit_port: bool,
) -> list[Token]:
    """요청에 나온 모든 토큰이 이 대상·메서드·필드에 허용되는지 본다."""
    if any(alias not in known for alias, _ in found):
        raise PolicyDenied("UNKNOWN_TOKEN")
    tokens = list({alias: known[alias] for alias, _ in found}.values())
    for t in tokens:
        if t.status != "active" or t.uses_left <= 0:
            raise PolicyDenied("TOKEN_INACTIVE")
        if not host_allowed(target.host, target.port, explicit_port, target.scheme, t.policy["allowed_hosts"]):
            raise PolicyDenied("HOST_NOT_ALLOWED")
        if method not in t.policy["allowed_methods"]:
            raise PolicyDenied("METHOD_NOT_ALLOWED")
        if not path_allowed(target.path, t.policy["allowed_path_prefixes"]):
            raise PolicyDenied("PATH_NOT_ALLOWED")
    for alias, field in found:
        if field not in known[alias].policy["allowed_fields"]:
            raise PolicyDenied("FIELD_NOT_ALLOWED")
    return tokens


def check_transforms(leaves: list[Leaf], known: dict[str, Token], pattern: re.Pattern[str]) -> None:
    """변환이 걸린 자리에는 토큰만 있어야 한다. 앞뒤에 글자를 붙여 다른 번호를 만들지 못하게 한다."""
    for leaf in leaves:
        for alias in pattern.findall(leaf.value) if isinstance(leaf.value, str) else ():
            if leaf.field in known[alias].policy.get("field_transforms", {}) and leaf.value != alias:
                raise PolicyDenied("FIELD_FORMAT_INVALID")


def transform(token: Token, field: str, raw: str) -> str:
    """digits: 010-1234-5678, +82 10-1234-5678 → 01012345678"""
    if token.policy.get("field_transforms", {}).get(field) == "digits":
        return re.sub(r"[^0-9]", "", normalize(token.type, raw))
    return raw


def _single(leaves: list[Leaf], field: str) -> Any:
    """필드 값이 정확히 하나일 때만 돌려준다. 여러 개면 상점이 무엇을 읽을지 알 수 없다."""
    values = [leaf.value for leaf in leaves if leaf.field == field]
    return values[0] if len(values) == 1 else None


def parse_amount(value: Any) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,15}", value):
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_AMOUNT:
        return None
    return value


def needs_step_up(amount: int | None, currency: str | None, threshold: int) -> bool:
    """메신저에서 한 번 눌러 승인하기에는 큰 금액인가. 원화가 아니거나 금액을 모르면 크다고 본다."""
    return amount is None or currency != "KRW" or amount > threshold


@dataclass(frozen=True)
class Mandate:
    amount: int | None
    currency: str | None
    needs_approval: bool


def read_amount(leaves: list[Leaf], tokens: Iterable[Token]) -> tuple[int | None, str | None]:
    """감사 로그·승인 요약에 쓸 금액과 통화."""
    policy = next((t.policy for t in tokens if t.policy["max_amount"] is not None), None)
    currency = _single(leaves, policy["currency_field"] if policy else "body:currency")
    return (
        parse_amount(_single(leaves, policy["amount_field"] if policy else "body:amount")),
        currency if isinstance(currency, str) and re.fullmatch(r"[A-Z]{3}", currency) else None,
    )


def check_mandate(leaves: list[Leaf], tokens: list[Token]) -> Mandate:
    needs_approval = False
    for t in tokens:
        p = t.policy
        if p.get("amountless") and any(leaf.field == p["amount_field"] for leaf in leaves):
            raise PolicyDenied("AMOUNT_NOT_ALLOWED")
        amount = parse_amount(_single(leaves, p["amount_field"]))
        if amount is None and (p["max_amount"] is not None or p["approval_threshold"] is not None):
            raise PolicyDenied("MANDATE_AMOUNT_MISSING")
        if p["max_amount"] is not None and amount > p["max_amount"]:
            raise PolicyDenied("MANDATE_AMOUNT_EXCEEDED")
        if p["currency"] is not None and _single(leaves, p["currency_field"]) != p["currency"]:
            raise PolicyDenied("MANDATE_CURRENCY_MISMATCH")
        if p["require_human_approval"] or (
            p["approval_threshold"] is not None and amount > p["approval_threshold"]
        ):
            needs_approval = True
    return Mandate(*read_amount(leaves, tokens), needs_approval)
