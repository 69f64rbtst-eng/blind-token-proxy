"""Claude Desktop 채팅 시연용 서버.

    python scripts/start_demo_server.py            서버 + 가짜 상점 + 더미 토큰 4종 (Ctrl+C 로 종료)
    python scripts/start_demo_server.py config     claude_desktop_config.json 에 붙여 넣을 설정 출력
    python scripts/start_demo_server.py approve    기다리는 주문 승인 (다른 터미널에서)
    python scripts/start_demo_server.py orders     상점이 실제로 받은 값 보기 (더미 값이 화면에 나옴)

시작할 때마다 DB 를 새로 만들어 같은 장면을 다시 찍을 수 있다. 접속용 토큰만
data/demo/tokens.json 에 남겨, Claude Desktop 설정을 매번 고치지 않아도 되게 한다.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import secrets
import socket
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402

from blind_token_proxy.config import Settings  # noqa: E402
from blind_token_proxy.demo import serve  # noqa: E402
from blind_token_proxy.mock_shop import create_mock_app  # noqa: E402
from blind_token_proxy.server import create_app  # noqa: E402

DATA = ROOT / "data" / "demo"
PROXY_URL, SHOP_URL = "http://127.0.0.1:8000", "http://127.0.0.1:8001"

# 실존하지 않는 시험용 값: 없는 시·우편번호, 할당되지 않는 010-1999 국번, 결제사 공개 시험용 카드번호
DUMMY = (
    ("addr", "opaque", "shipping_address", "경상북도 시험시 가나다대로 9999, 901동 9901호 (우 70707)"),
    ("phone", "fpt", "phone", "010-1999-8765"),
    ("acct", "opaque", "account", "999-000111-22233"),
    ("card", "fpt", "card", "4242-4242-4242-4242"),
)


def tokens() -> dict[str, str]:
    """접속용 토큰을 읽는다. 없으면 만든다."""
    path = DATA / "tokens.json"
    saved = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    missing = {k: secrets.token_urlsafe(32) for k in ("admin", "agent", "approver") if k not in saved}
    if missing:  # v0.1 에서 만든 파일에는 approver 가 없다. 있던 값은 그대로 둔다
        DATA.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(saved | missing, f)
    return saved | missing


def desktop_config() -> dict[str, Any]:
    """MCP 프로세스에는 에이전트 권한만 준다. 관리자 토큰과 금고 키는 넣지 않는다."""
    return {"mcpServers": {"blind-token-proxy": {
        "command": sys.executable,
        # Claude Desktop 은 작업 폴더를 정해 주지 않으므로 파일의 절대 경로로 실행한다.
        # -P: 패키지 폴더 안의 server.py·policy.py 가 다른 라이브러리의 이름을 가리지 않게 한다.
        "args": ["-P", str(ROOT / "blind_token_proxy" / "mcp_server.py")],
        "env": {"PROXY_URL": PROXY_URL, "AGENT_TOKEN": tokens()["agent"]},
    }}}


def admin_client() -> httpx.Client:
    return httpx.Client(
        base_url=PROXY_URL, trust_env=False, timeout=10,
        headers={"Authorization": f"Bearer {tokens()['admin']}"},
    )


def describe(approval: dict[str, Any]) -> str:
    s = approval["summary"]
    amount = "금액 없음" if s["amount"] is None else f"{s['amount']:,} {s['currency'] or ''}".strip()
    return f"{approval['id']}  {amount}  {s['method']} {s['host']}{s['path']}"


def approve(approval_id: str | None) -> int:
    with admin_client() as admin:
        pending = admin.get("/admin/approvals", params={"status": "pending"}).raise_for_status().json()["approvals"]
        chosen = [a for a in pending if approval_id in (None, a["id"])]
        if not chosen:
            print("기다리는 승인이 없습니다.")
            return 1
        if len(chosen) > 1:  # 무엇을 승인하는지 모른 채 승인하지 않게 한다
            print("기다리는 승인이 여러 개입니다. 번호를 골라 다시 실행하세요: approve <번호>")
            for a in chosen:
                print("  " + describe(a))
            return 1
        admin.post(
            f"/admin/approvals/{chosen[0]['id']}/approve", headers={"X-Approver-Token": tokens()["approver"]},
        ).raise_for_status()
        print("승인했습니다: " + describe(chosen[0]))
    return 0


def orders() -> int:
    path = DATA / "shop.db"
    if not path.exists():
        print("먼저 서버를 켜세요.")
        return 1
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute("SELECT id, payload_json FROM orders ORDER BY created_at").fetchall()
    print(f"상점이 받은 주문 {len(rows)}건")
    for order_id, payload in rows:
        print(order_id + " " + json.dumps(json.loads(payload), ensure_ascii=False, indent=2))
    return 0


def bind(*urls: str) -> list[socket.socket]:
    socks = []
    for url in urls:
        port = int(url.rsplit(":", 1)[1])
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"포트 {port} 을(를) 이미 쓰고 있습니다. 먼저 켠 서버를 Ctrl+C 로 끄세요.")
        sock = socket.socket()
        if os.name == "posix":  # 끄자마자 다시 켤 수 있게. Windows 에서는 뜻이 달라 쓰지 않는다
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        socks.append(sock)
    return socks


def fresh_settings(**options: Any) -> Settings:
    """DB 를 새로 만든다. 접속용 토큰만 이어 쓴다."""
    access = tokens()
    for name in ("vault.db", "shop.db"):
        for path in DATA.glob(name + "*"):
            path.unlink()
    return Settings(
        admin_token=access["admin"], agent_token=access["agent"], approver_token=access["approver"],
        # DB 를 매번 새로 만들므로 금고 키도 저장하지 않고 메모리에만 둔다.
        master_keys={"k1": Fernet.generate_key().decode()}, active_kid="k1",
        audit_hmac_salt=secrets.token_hex(32), db_path=str(DATA / "vault.db"),
        approval_ttl_seconds=600,  # 녹화 중에 만료되지 않게 기본 120초보다 길게
        **options,
    )


def command_line(script: str) -> str:
    # 폴더 안의 가상환경으로 켰으면 그 파이썬을 적어, 활성화하지 않은 터미널에서도 그대로 쓰게 한다.
    exe = Path(sys.executable)
    python = str(exe.relative_to(ROOT)) if exe.is_relative_to(ROOT) else "python"
    return f"{python} {Path('scripts') / script}"


def start() -> int:
    socks = bind(SHOP_URL, PROXY_URL)
    settings = fresh_settings(
        mock_shop_db_path=str(DATA / "shop.db"), mock_shop_url=SHOP_URL, allow_local_mock=True,
    )
    with serve(create_mock_app(settings), socks[0]), serve(create_app(settings), socks[1]), admin_client() as admin:
        print(f"프록시 {PROXY_URL}  /  가짜 상점 {SHOP_URL}\n\n더미 토큰 4종 (한도 50,000원, 사람 승인 필요)")
        for type_, mode, field, value in DUMMY:
            token = admin.post("/admin/tokens", json={
                "type": type_, "mode": mode, "value": value,
                "policy": {
                    "allowed_hosts": ["127.0.0.1:8001"], "allowed_path_prefixes": ["/orders"],
                    "allowed_methods": ["POST"], "allowed_fields": [f"body:{field}"],
                    "ttl_seconds": 4 * 3600, "max_uses": 20, "max_amount": 50000, "currency": "KRW",
                    "require_human_approval": True,
                },
            }).raise_for_status().json()
            print(f"  {field:<17}{token['alias']}")
        command = command_line("start_demo_server.py")
        print(f"\n승인(다른 터미널):  {command} approve\n종료: Ctrl+C\n\n실시간 기록", flush=True)
        try:
            watch(admin, command, skip=len(DUMMY))
        except KeyboardInterrupt:
            print("\n종료합니다.")
    return 0


def watch(admin: httpx.Client, command: str, skip: int) -> None:
    """감사 로그에 새로 생긴 일을 보여 준다. 감사 로그에는 원문도 토큰도 없다."""
    labels = {
        "approval_requested": "승인 대기", "approval_approved": "승인됨", "approval_denied": "거절됨",
        "call_executed": "실행됨", "call_blocked": "차단됨", "token_frozen": "토큰 동결(서버를 다시 켜세요)",
    }
    shown = skip
    while True:
        entries = admin.get("/admin/audit", params={"limit": 1000}).json()["entries"]
        for e in entries[shown:]:
            parts = [labels.get(e["event"], e["event"]), e["reason_code"],
                     f"{e['amount']:,}원" if e["amount"] is not None else None,
                     f"HTTP {e['status_code']}" if e["status_code"] else None]
            print("  " + "  ".join(p for p in parts if p), flush=True)
            if e["event"] == "approval_requested":
                print(f"    -> {command} approve", flush=True)
        shown = len(entries)
        time.sleep(0.5)


def show_config() -> int:
    print(json.dumps(desktop_config(), ensure_ascii=False, indent=2))
    if importlib.util.find_spec("mcp") is None:
        print("mcp 가 없습니다: python -m pip install -r requirements-mcp.txt", file=sys.stderr)
    return 0


def main() -> int:
    sys.stdout.reconfigure(errors="replace")  # 한글 Windows 콘솔에 없는 글자로 멈추지 않게
    parser = argparse.ArgumentParser(description="Claude Desktop 시연용 서버")
    parser.add_argument("action", nargs="?", choices=("start", "config", "approve", "orders"), default="start")
    parser.add_argument("approval_id", nargs="?")
    args = parser.parse_args()
    if args.action == "config":
        return show_config()
    try:
        return {"start": start, "orders": orders, "approve": lambda: approve(args.approval_id)}[args.action]()
    except httpx.ConnectError:
        print("서버에 연결할 수 없습니다. 먼저 python scripts/start_demo_server.py 를 켜세요.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
