"""승인 대기 알림(일반 웹훅, Slack Incoming Webhook).

알림은 사람을 부르기만 한다. 승인하지 않으며, 보내지 못해도 승인 대기 상태는 그대로다.
보내는 값은 아래 Notice 의 다섯 가지뿐이다. 주문 내용·토큰·힌트는 넣지 않는다.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import netguard


@dataclass(frozen=True)
class Notice:
    approval_id: str
    destination: str
    amount: int | None
    currency: str | None
    expires_at: str


class NotifyFailed(Exception):
    """이유를 담지 않는다. 웹훅 주소 자체가 비밀이라 예외 문자열에 섞이면 안 된다."""


def amount_text(notice: Notice) -> str:
    return "없음" if notice.amount is None else f"{notice.amount:,} {notice.currency or ''}".strip()


def post(
    url: str, payload: dict[str, Any], *, headers: dict[str, str] | None = None, timeout: float = 3,
    transport: httpx.BaseTransport | None = None, max_bytes: int = 0,
) -> bytes:
    """JSON 을 보낸다. max_bytes 가 0 이면 응답 본문을 읽지 않는다. 실패하면 이유 없이 NotifyFailed."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        entry = f"{host}:{parts.port}" if parts.port else host
        # 루프백 http 는 이 주소와 정확히 같을 때만 열린다. 그 밖에는 공인 https 만 된다.
        target = netguard.validate_target(url, [entry], True, url)
        content = bytearray()
        with netguard.create_client(timeout, 3, transport) as client:
            request = client.build_request("POST", url, json=payload)
            pinned = netguard.build_pinned_request(
                client, target, "POST", target.path_with_query,
                {"content-type": "application/json; charset=utf-8", **(headers or {})}, request.content,
            )
            response = client.send(pinned, stream=True)
            try:
                if not 200 <= response.status_code < 300:
                    raise NotifyFailed
                for chunk in response.iter_bytes() if max_bytes else ():
                    content += chunk
                    if len(content) > max_bytes:
                        raise NotifyFailed
            finally:
                response.close()
        return bytes(content)
    except Exception:
        raise NotifyFailed from None


class Notifier:
    def __init__(self, url: str, kind: str, transport: httpx.BaseTransport | None = None):
        self._url, self._kind, self._transport = url, kind, transport

    def payload(self, notice: Notice) -> dict[str, Any]:
        if self._kind == "slack":
            return {"text": (
                f"승인 대기 {notice.approval_id}\n수신처: {notice.destination}\n금액: {amount_text(notice)}\n"
                f"만료: {notice.expires_at}"
            )}
        return {"event": "approval_pending", **asdict(notice)}

    def send(self, notice: Notice) -> None:
        post(self._url, self.payload(notice), transport=self._transport)
