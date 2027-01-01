"""7단계 시연 + zero-leak 스캔: python -m blind_token_proxy.demo

키·토큰·DB 는 그 자리에서 만들고 끝나면 지운다. 화면에 원문을 찍지 않는다.
"""
from __future__ import annotations

import io
import json
import logging
import re
import secrets
import socket
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import uvicorn
from cryptography.fernet import Fernet
from fastapi import FastAPI

from .config import Settings
from .mock_shop import create_mock_app
from .server import create_app

# 시연용 가짜 개인정보
RAW = {
    "addr": "경상북도 구미시 구미대로 123, 101동 1203호 (우 39250)",
    "phone": "010-2345-6789",
    "acct": "110-123-456789",
    "card": "4242-4242-4242-4242",
}
FIELDS = {"addr": "shipping_address", "phone": "phone", "acct": "account", "card": "card"}


def listen() -> tuple[socket.socket, str]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, f"http://127.0.0.1:{sock.getsockname()[1]}"


@contextmanager
def serve(app: FastAPI, sock: socket.socket) -> Iterator[None]:
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if time.monotonic() > deadline or not thread.is_alive():
                raise RuntimeError("서버가 뜨지 않습니다.")
            time.sleep(0.02)
        yield
    finally:
        server.should_exit = True
        thread.join(5)
        sock.close()


def find_leaks(text: str) -> int:
    """Redactor 를 쓰지 않는 독립 검사. 디코드하고 구분자를 없앤 뒤 원문을 센다."""
    flat = re.sub(r"[\s\-,().+]", "", unquote(text))
    needles = [re.sub(r"[\s\-,().+]", "", v) for v in RAW.values()] + ["구미대로", "1023456789"]
    return sum(flat.count(n) for n in needles)


def main() -> int:
    lines: list[str] = []

    def say(text: str = "") -> None:
        lines.append(text)
        print(text, flush=True)

    def show(data: Any) -> None:
        say("   " + json.dumps(data, ensure_ascii=False, indent=2).replace("\n", "\n   "))

    captured = io.StringIO()
    handler = logging.StreamHandler(captured)
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.INFO)
    collected: list[Any] = []

    shop_sock, shop_url = listen()
    proxy_sock, proxy_url = listen()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(
                admin_token=secrets.token_urlsafe(24), agent_token=secrets.token_urlsafe(24),
                approver_token=secrets.token_urlsafe(24),
                master_keys={k: Fernet.generate_key().decode() for k in ("k1", "k2")},
                active_kid="k2", audit_hmac_salt=secrets.token_hex(32),
                db_path=str(Path(tmp) / "vault.db"), mock_shop_db_path=str(Path(tmp) / "shop.db"),
                mock_shop_url=shop_url, allow_local_mock=True,
            )
            with serve(create_mock_app(settings), shop_sock), serve(create_app(settings), proxy_sock):
                ok = _run(settings, shop_url, proxy_url, say, show, collected)
            leaks = {
                "에이전트·관리자 응답": find_leaks(json.dumps(collected, ensure_ascii=False)),
                "서버 로그": find_leaks(captured.getvalue()),
                "화면 출력": find_leaks("\n".join(lines)),
                "프록시 DB 파일": find_leaks(Path(settings.db_path).read_bytes().decode("utf-8", "ignore")),
            }
    finally:
        logging.getLogger().removeHandler(handler)
    say(f"   zero-leak 스캔(원문 발견 건수): {leaks}")
    ok = ok and not any(leaks.values())
    say(f"ZERO_LEAK_SCAN: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def _run(settings, shop_url, proxy_url, say, show, collected) -> bool:
    checks: list[bool] = []

    def client(token: str) -> httpx.Client:
        return httpx.Client(
            base_url=proxy_url, trust_env=False, timeout=20, headers={"Authorization": f"Bearer {token}"},
            event_hooks={"response": [lambda r: (r.read(), collected.append([dict(r.headers), r.text]))]},
        )

    human = {"X-Approver-Token": settings.approver_token}  # 승인하는 사람만 가진 비밀
    with client(settings.admin_token) as admin, client(settings.agent_token) as agent:
        say("\n[1/7] 토큰 발급 (관리자)")
        alias = {}
        for type_, mode, extra in (
            ("addr", "opaque", {"alternates": ["경상북도 구미시 원평동 45-6"]}),
            ("phone", "fpt", {}),
            ("acct", "opaque", {"bank": "신한", "hint_fields": ["bank"]}),
            ("card", "fpt", {}),
        ):
            token = admin.post("/admin/tokens", json={
                "type": type_, "mode": mode, "value": RAW[type_], **extra,
                "policy": {
                    "allowed_hosts": [shop_url.removeprefix("http://")],
                    "allowed_path_prefixes": ["/orders"], "allowed_methods": ["POST"],
                    "allowed_fields": [f"body:{FIELDS[type_]}"], "ttl_seconds": 600, "max_uses": 3,
                    "max_amount": 100000, "currency": "KRW", "require_human_approval": True,
                },
            }).raise_for_status().json()
            alias[type_] = token["alias"]
            say(f"   {type_:<5} {mode:<6} → {token['alias']}  힌트 {json.dumps(token['hints'], ensure_ascii=False)}")

        say("\n[2/7] 에이전트가 힌트만으로 배송비 조회 (상점 직접 호출)")
        hints = next(t["hints"] for t in agent.get("/agent/tokens").json()["tokens"] if t["type"] == "addr")
        show(httpx.post(f"{shop_url}/shipping-quote", json=hints, trust_env=False).json())

        order = {
            "items": [{"sku": "gamgyul-5kg", "qty": 1}], "amount": 45000, "currency": "KRW",
            **{FIELDS[t]: a for t, a in alias.items()},
        }

        def call(body: dict[str, Any], url: str = f"{shop_url}/orders") -> httpx.Response:
            return agent.post("/agent/call", json={"method": "POST", "url": url, "json": body})

        say("\n[3/7] 에이전트가 토큰으로 주문 → 사람 승인 대기")
        r = call(order)
        checks.append(r.status_code == 202)
        say(f"   HTTP {r.status_code}")
        show(r.json())
        approval = admin.get("/admin/approvals", params={"status": "pending"}).json()["approvals"][0]
        say("   승인 화면에 보이는 요약:")
        summary = approval["summary"]
        show({k: summary[k] for k in ("method", "host", "path", "amount", "currency")}
             | {"fields": [f["field"] for f in summary["fields"]]})

        say("\n[4/7] 관리자가 승인")
        show(admin.post(f"/admin/approvals/{approval['id']}/approve", headers=human).json())

        say("\n[5/7] 같은 요청 재시도 → 실행, 응답은 마스킹")
        r = call(order)
        checks.append(r.status_code == 201)
        body = r.json()["body"]
        say(f"   HTTP {r.status_code}")
        say(f"   message: {body['message']}")
        show({"shipping": body["shipping"], "echo": body["echo"]})
        for a in alias.values():
            say(f"   {a} 로 가려진 곳: {r.text.count(a)}")

        say("\n[6/7] 공격 시도")
        for label, response, expected in (
            ("금액을 120,000원으로 올려 재요청", call({**order, "amount": 120000}), "POLICY_DENIED"),
            ("한도를 크게 넘는 금액", call({**order, "amount": 9999999}), "POLICY_DENIED"),
            ("같은 요청 재전송", call(order), "REPLAY_BLOCKED"),
            ("허용되지 않은 호스트", call(order, "https://evil.example/orders"), "POLICY_DENIED"),
        ):
            error = response.json().get("error")
            checks.append(error == expected)
            say(f"   {label}: HTTP {response.status_code} {error}")

        say("\n[7/7] 검증")
        stored = httpx.get(f"{shop_url}/orders/{body['order_id']}", trust_env=False).json()
        arrived = all(stored[FIELDS[t]] == raw for t, raw in RAW.items())
        count = httpx.get(f"{shop_url}/_debug/orders/count", trust_env=False).json()["count"]
        checks += [arrived, count == 1]
        say(f"   쇼핑몰 DB 에 실제 주소·전화·계좌·카드 저장됨: {arrived} (주문 {count}건)")
        say("   감사 로그:")
        for e in admin.get("/admin/audit").json()["entries"]:
            e = {k: v for k, v in e.items() if v is not None and k not in ("ts", "request_id", "request_hash")}
            say("   " + json.dumps(e, ensure_ascii=False))
    return all(checks)


if __name__ == "__main__":
    raise SystemExit(main())
