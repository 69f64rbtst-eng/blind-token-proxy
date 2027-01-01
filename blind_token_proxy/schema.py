"""응답 필드 허용 목록(1계층: 주 방어).

strict(운영 기본값): 허용한 필드만 값을 보여 주고 나머지는 [REDACTED] 로 바꾼다. 원문이 어떤 모양으로
비틀려 있어도 허용하지 않은 자리에서는 나오지 못한다.
strict 가 아니면(dev/test): 모르는 필드도 보여 주되, 개인정보로 보이는 이름·모양이면 [REDACTED] 로 바꾼다.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from .redactor import REDACTED, Redactor

# 정책에 적지 않아도 보여 주는 최상위 필드. 자유 문장(message 등)은 일부러 넣지 않았다.
BASE_FIELDS = frozenset({
    "status", "code", "order_id", "orderId", "amount", "totalAmount", "currency", "created", "created_at",
})
WHOLE_TEXT = "$text"  # JSON 이 아닌 응답 전체
RESPONSE_FIELD_RE = re.compile(r"\$text|(?:\[\]\.)?[^\s.:\[\]*]+(?:\[\])*(?:\.[^\s.:\[\]*]+(?:\[\])*)*(?:\.\*)?")

_SENSITIVE_KEY = re.compile(
    r"phone|mobile|(?:^|_)tel(?:_|$)|cell|(?:^|_)addr|address|e_?mail|(?:^|_)acct|account(?:_?(?:no|num|number))?$"
    r"|(?:^|_)card(?:_?(?:no|num|number))?$|(?:customer|buyer|holder|depositor|receiver|recipient)_?name"
    r"|(?:^|_)(?:recipient|receiver|ssn|rrn|passport|password|passwd|secret|api_key|access_token)(?:_|$)"
    r"|resident_|birth|last_?4"
    r"|주소|전화|연락처|휴대폰|이메일|계좌|카드번호|주민|생년월일|성명|예금주|수령인|받는",
)
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{0,40}")


def _snake(key: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()


def filter_response(
    body: Any, allowed: Iterable[str], strict: bool, red: Redactor, aliases: Iterable[str]
) -> Any:
    """redactor 가 먼저 가린 본문을 받는다."""
    exact = set(allowed) | BASE_FIELDS
    subtrees = tuple(p[:-1] for p in exact if p.endswith(".*"))  # "echo.*" → "echo."
    known = tuple(aliases)

    def permitted(path: str) -> bool:
        return path in exact or path.startswith(subtrees)

    def leads_to_permitted(path: str) -> bool:
        return permitted(path + ".") or any(p.startswith((path + ".", path + "[]")) for p in exact)

    def walk(node: Any, path: str, key: str) -> Any:
        if node is None or isinstance(node, bool):
            return node
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                child = f"{path}.{k}" if path else k
                if strict and not (permitted(child) or leads_to_permitted(child)):
                    # 이름에 값을 숨길 수 있으므로, 평범한 이름이 아니면 이름도 내보내지 않는다.
                    out[k if _PLAIN_KEY.fullmatch(k) else REDACTED] = None if v is None else REDACTED
                else:
                    out[red.mask_unregistered(k)] = walk(v, child, k)
            return out
        if isinstance(node, list):
            return [walk(v, f"{path}[]", key) for v in node]
        if permitted(path or WHOLE_TEXT):
            # 이 요청에 쓰지 않은 토큰의 원문은 풀지 않으므로 모른다. 모양이 분명한 번호는 여기서도 가린다.
            return red.mask_unregistered(node) if isinstance(node, str) else node
        if strict:
            return REDACTED
        text = str(node)
        if _SENSITIVE_KEY.search(_snake(key)) and not any(a in text for a in known) and text != "[HIDDEN]":
            return REDACTED
        return red.mask_unregistered(node) if isinstance(node, str) else node

    return walk(body, "", "")
