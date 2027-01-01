"""선택형 MCP 래퍼(stdio). 에이전트 API 만 부르며 관리자 API·ADMIN_TOKEN 은 다루지 않는다.

    pip install -r requirements-mcp.txt
    PROXY_URL=http://127.0.0.1:8000 AGENT_TOKEN=... python -m blind_token_proxy.mcp_server
"""
from __future__ import annotations

import os
import sys
from typing import Any
from urllib.parse import quote

import httpx

try:
    try:
        from mcp.server import MCPServer as FastMCP  # mcp 2.x
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # mcp 1.x
except ImportError:
    sys.exit("mcp 패키지가 없습니다. pip install -r requirements-mcp.txt 를 먼저 실행하세요.")

mcp = FastMCP("blind-token-proxy")


def _request(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {os.environ.get('AGENT_TOKEN', '')}"}
    base = os.environ.get("PROXY_URL", "http://127.0.0.1:8000")
    with httpx.Client(base_url=base, trust_env=False, timeout=30) as client:
        # 202 승인 대기와 오류도 이미 원문이 없는 응답이라 그대로 전달한다.
        return client.request(method, path, json=payload, headers=headers).json()


@mcp.tool()
def list_token_hints() -> dict[str, Any]:
    """쓸 수 있는 개인정보 토큰(alias)과 힌트를 보여 준다. 원문은 볼 수 없다."""
    return _request("GET", "/agent/tokens")


@mcp.tool()
def proxy_call(
    method: str, url: str, json_body: Any = None, query: dict[str, str] | None = None
) -> dict[str, Any]:
    """외부 API 를 부른다. 주소·전화·계좌·카드·이름·이메일 자리에는 alias 를 넣으면 프록시가 실제 값으로 바꾼다.

    status 가 pending_approval 이면 사람이 승인할 때까지 기다린다. 그 뒤 approval_status 를 부르고,
    result 가 비어 있고 status 가 approved 이면 똑같은 요청을 다시 보낸다.
    PROXY_FAIL_CLOSED 나 연결 끊김은 실패가 아니라 결과를 모른다는 뜻이다. 다시 보내지 말고 사용자에게 확인을 부탁한다.
    """
    return _request(
        "POST", "/agent/call", {"method": method, "url": url, "json": json_body, "query": query or {}}
    )


@mcp.tool()
def approval_status(approval_id: str) -> dict[str, Any]:
    """승인 대기 상태를 본다. 사람이 승인 화면에서 바로 실행했으면 result 에 그 응답이 들어 있다. 승인할 수는 없다."""
    return _request("GET", f"/agent/approvals/{quote(approval_id, safe='')}")


if __name__ == "__main__":
    mcp.run()
