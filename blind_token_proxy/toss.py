"""토스페이먼츠 테스트 API 전용 규칙.

토큰 정책과 별개로 한 번 더 좁힌다. 정책을 잘못 넓게 적어도 다른 API(취소·환불 등)에는 키가 나가지 않는다.
"""
from __future__ import annotations

import base64
from typing import Any

from .netguard import ValidatedTarget
from .policy import PolicyDenied
from .redactor import FailClosedError

HOST = "api.tosspayments.com"
VIRTUAL_ACCOUNTS = "/v1/virtual-accounts"
# secret 은 웹훅 검증값이고, 영수증·결제창 링크를 열면 구매자 정보가 보일 수 있다.
_HIDDEN = {"secret", "receipt", "checkout"}
# 가상계좌 발급 응답에서 보여 줄 필드(1계층 허용 목록). 새로 받은 입금 계좌는 쓸모가 있어 남긴다.
RESPONSE_FIELDS = (
    "orderId", "orderName", "paymentKey", "mId", "version", "type", "method", "status", "country",
    "currency", "totalAmount", "balanceAmount", "suppliedAmount", "vat", "requestedAt", "approvedAt",
    "secret", "receipt", "checkout", "code", "message",
    *(f"virtualAccount.{k}" for k in (
        "accountType", "accountNumber", "bankCode", "customerName", "dueDate", "expired",
        "settlementStatus", "refundStatus")),
)


def is_toss(target: ValidatedTarget) -> bool:
    return target.host == HOST


def check_call(target: ValidatedTarget, method: str, key: str | None) -> None:
    if (target.scheme, target.port, target.path_with_query) != ("https", 443, VIRTUAL_ACCOUNTS):
        raise PolicyDenied("PATH_NOT_ALLOWED")
    if method != "POST":
        raise PolicyDenied("METHOD_NOT_ALLOWED")
    if not key:
        raise FailClosedError("UPSTREAM_KEY_MISSING")


def authorization(key: str) -> str:
    """Basic base64(시크릿 키 + ":"). 비밀번호가 없다는 뜻의 콜론이 꼭 있어야 한다."""
    return "Basic " + base64.b64encode(f"{key}:".encode()).decode()


def clean_response(parsed: Any, text: str, key: str) -> Any:
    if key in text or authorization(key).removeprefix("Basic ").rstrip("=") in text:
        raise FailClosedError("CREDENTIAL_IN_RESPONSE")
    if isinstance(parsed, dict):
        return {k: "[HIDDEN]" if k in _HIDDEN and v is not None else v for k, v in parsed.items()}
    return parsed
