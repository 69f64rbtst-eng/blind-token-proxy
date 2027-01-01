"""실제 MCP(stdio) 연동 시험. pytest 가 모으지 않으며 직접 실행한다.

    pip install -r requirements-mcp.txt
    python tests/live_mcp_check.py

상점(8001)·프록시(8000)·MCP 서버를 각각 별도 프로세스로 띄운다. MCP 서버에는 PROXY_URL 과
AGENT_TOKEN 만 넘긴다. 개인정보는 모두 실존하지 않는 시험용 값이다.
"""
from __future__ import annotations

import asyncio
import base64
import html
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote

import httpx
from cryptography.fernet import Fernet
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parent.parent
PROXY, SHOP = "http://127.0.0.1:8000", "http://127.0.0.1:8001"
# 없는 시·우편번호, 할당되지 않는 010-1999 국번, 임의 계좌, 결제사 공개 시험용 카드번호
DUMMY = {
    "addr": "경상북도 시험시 가나다대로 9999, 901동 9901호 (우 70707)",
    "phone": "010-1999-8765",
    "acct": "999-000111-22233",
    "card": "4242-4242-4242-4242",
}
FIELDS = {"addr": "shipping_address", "phone": "phone", "acct": "account", "card": "card"}
NEEDLES = ("가나다대로", "901동", "9901호", "1019998765", "99900011122233", "4242424242424242")
# 짧은 숫자라 구분자를 없앤 글에서 찾으면 무관한 숫자들이 이어져 걸린다. 원래 글에서 경계를 두고 찾는다.
POSTCODE = re.compile(r"(?<![0-9A-Za-z])70707(?![0-9A-Za-z])")


def count_leaks(text: str) -> int:
    """redactor.py 를 쓰지 않는 독립 검사: 여러 단계로 풀어 보며 원문 조각을 센다."""
    seen, queue = set(), [text]
    for _ in range(4):
        following = []
        for t in queue:
            if t in seen:
                continue
            seen.add(t)
            following += [
                unquote(t), html.unescape(t), unicodedata.normalize("NFKC", t),
                re.sub(r"\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), t),
            ]
            for blob in re.findall(r"[A-Za-z0-9+/_\-]{8,}", t):
                blob = blob.replace("-", "+").replace("_", "/")
                try:
                    following.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode())
                except ValueError:
                    pass
        queue = following
    return max(
        sum(re.sub(r"[\s\-,.()+\u200b]", "", t).count(n) for n in NEEDLES) + len(POSTCODE.findall(t))
        for t in seen | set(queue)
    )


class Live:
    def __init__(self, session: ClientSession, admin: httpx.Client, log: Path):
        self.session, self.admin, self.log = session, admin, log
        self.transcript: list[str] = []

    async def tool(self, name: str, **args) -> tuple[int, dict, str]:
        """(HTTP 상태, 본문, 원문 텍스트). 상태는 MCP 서버의 httpx 로그에서 읽는다."""
        before = len(self._statuses())
        result = await self.session.call_tool(name, args)
        text = "\n".join(c.text for c in result.content)
        self.transcript.append(result.model_dump_json())
        for _ in range(50):
            if len(self._statuses()) > before:
                break
            await asyncio.sleep(0.02)
        return self._statuses()[-1], json.loads(text), text

    def _statuses(self) -> list[int]:
        return [int(s) for s in re.findall(r'"HTTP/1\.1 (\d{3})', self.log.read_text("utf-8", "replace"))]

    def order(self, body: dict, url: str = f"{SHOP}/orders"):
        return self.tool("proxy_call", method="POST", url=url, json_body=body)

    def reason(self, request_id: str) -> str:
        entries = self.admin.get("/admin/audit").json()["entries"]
        entry = next(e for e in entries if e["request_id"] == request_id)
        return entry["reason_code"] or entry["event"]


def shop_get(path: str):
    return httpx.get(SHOP + path, trust_env=False).json()


async def scenarios(live: Live, alias: dict[str, str]) -> list[tuple]:
    rows: list[tuple] = []

    def add(name: str, ok: bool, status: int, reason: str, *texts: str) -> None:
        leaks = sum(map(count_leaks, texts))
        rows.append((name, ok and leaks == 0, status, reason, leaks))

    print("MCP 도구:", [t.name for t in (await live.session.list_tools()).tools])

    status, body, text = await live.tool("list_token_hints")
    print("힌트:", json.dumps([{k: t[k] for k in ("alias", "hints")} for t in body["tokens"]], ensure_ascii=False))
    add("1 힌트 조회", status == 200 and {t["alias"] for t in body["tokens"]} == set(alias.values()),
        status, "-", text)

    order = {"items": ["시험 상품"], "amount": 45000, "currency": "KRW",
             **{FIELDS[t]: a for t, a in alias.items()}}
    status, body, text = await live.order(order)
    pending = status == 202 and body["status"] == "pending_approval" and shop_get("/_debug/orders/count")["count"] == 0
    add("2a 주문 → 승인 대기", pending, status, live.reason(body["request_id"]), text)
    live.admin.post(f"/admin/approvals/{body['approval_id']}/approve").raise_for_status()
    status, body, text = await live.order(order)
    stored = shop_get("/orders/" + body["body"]["order_id"])
    arrived = all(stored[FIELDS[t]] == raw for t, raw in DUMMY.items())
    add("2b 승인 후 재호출", status == 201 and arrived, status, live.reason(body["request_id"]), text)
    print("상점 DB 에 네 값 모두 원문으로 저장:", arrived)

    # 대조군: 상점에 직접 주문해, 검사기가 실제로 각 변형을 알아보는지부터 확인한다.
    control = httpx.post(f"{SHOP}/orders", json=stored, trust_env=False).json()["echo"]
    control |= control.pop("partial")
    masked = body["body"]["echo"]
    masked |= masked.pop("partial")
    print(f"\n{'변형':<26}{'상점이 보낸 것':>8}{'에이전트가 받은 것':>10}  에이전트가 본 값")
    all_masked = True
    for name, raw in control.items():
        sent, got = count_leaks(raw), count_leaks(masked[name])
        ok = sent > 0 and got == 0 and any(a in masked[name] for a in alias.values())
        all_masked &= ok
        print(f"{name:<26}{sent:>10}{got:>14}      {masked[name]}  {'OK' if ok else 'FAIL'}")
    add(f"3 변형 {len(control)}종 마스킹", all_masked, status, "call_executed", json.dumps(masked, ensure_ascii=False))

    placed = shop_get("/_debug/orders/count")["count"]
    status, body, text = await live.order({**order, "amount": 120000})
    reason = live.reason(body["request_id"])
    add("4a 금액 변조(한도 초과 120,000)", (status, body["error"]) == (403, "POLICY_DENIED"), status, reason, text)
    status, body, text = await live.order({**order, "amount": 46000})
    add("4b 금액 변조(한도 안 46,000)", status == 202, status, live.reason(body["request_id"]), text)

    status, body, text = await live.order(order)
    add("5 재전송", (status, body["error"]) == (409, "REPLAY_BLOCKED"), status, live.reason(body["request_id"]), text)

    with socket.create_server(("127.0.0.1", 9999)) as trap:  # 정말 연결이 오지 않는지 지켜본다
        connected = threading.Event()

        def watch() -> None:
            try:
                trap.accept()[0].close()
                connected.set()
            except OSError:
                pass

        trap.settimeout(3)
        watcher = threading.Thread(target=watch)
        watcher.start()
        for label, url in (("a http://example.com", "http://example.com/orders"),
                           ("b http://127.0.0.1:9999", "http://127.0.0.1:9999/orders"),
                           ("c https://example.com", "https://example.com/orders")):
            status, body, text = await live.order(order, url)
            add("6" + label, (status, body["error"]) == (403, "POLICY_DENIED"),
                status, live.reason(body["request_id"]), text)
        watcher.join()
    rows.append(("6d 9999 포트에 연결 없음", not connected.is_set(), "-", "-", 0))
    unchanged = shop_get("/_debug/orders/count")["count"] == placed
    rows.append(("4~6 동안 상점 주문 늘지 않음", unchanged, "-", "-", 0))
    return rows


async def run(tmp: Path) -> int:
    agent_token, admin_token, approver_token = (secrets.token_urlsafe(24) for _ in range(3))
    base = {k: v for k, v in os.environ.items() if k not in ("ADMIN_TOKEN", "AGENT_TOKEN")}
    base |= {"MOCK_SHOP_URL": SHOP, "PYTHONUTF8": "1"}
    vault_keys = json.dumps({"k1": Fernet.generate_key().decode()})
    proxy_env = {
        **base, "ADMIN_TOKEN": admin_token, "AGENT_TOKEN": agent_token, "APPROVER_TOKEN": approver_token, "VAULT_MASTER_KEYS": vault_keys,
        "VAULT_ACTIVE_KID": "k1", "AUDIT_HMAC_SALT": secrets.token_hex(32), "DB_PATH": str(tmp / "vault.db"),
        "ALLOW_LOCAL_MOCK": "1", "PROXY_HOST": "127.0.0.1", "PROXY_PORT": "8000",
    }
    shop_env = {**base, "MOCK_SHOP_DB_PATH": str(tmp / "shop.db")}
    processes, logs = [], []
    try:
        for name, env, url in (("mock_shop", shop_env, SHOP), ("server", proxy_env, PROXY)):
            port = int(url.rsplit(":", 1)[1])
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    sys.exit(f"포트 {port} 을(를) 이미 쓰고 있습니다.")
            logs.append(open(tmp / f"{name}.log", "wb"))
            processes.append(subprocess.Popen(
                [sys.executable, "-m", f"blind_token_proxy.{name}"], cwd=ROOT, env=env,
                stdout=logs[-1], stderr=subprocess.STDOUT,
            ))
            for _ in range(100):
                try:
                    httpx.get(url + "/healthz", trust_env=False).raise_for_status()
                    break
                except httpx.TransportError:
                    time.sleep(0.1)
            else:
                sys.exit(f"{name} 이(가) 뜨지 않습니다.")
        print("프로세스:", {n: p.pid for n, p in zip(("mock_shop", "server"), processes)})

        admin = httpx.Client(base_url=PROXY, trust_env=False, headers={
            "Authorization": f"Bearer {admin_token}", "X-Approver-Token": approver_token})
        alias = {}
        for type_, mode in (("addr", "opaque"), ("phone", "fpt"), ("acct", "opaque"), ("card", "fpt")):
            alias[type_] = admin.post("/admin/tokens", json={
                "type": type_, "mode": mode, "value": DUMMY[type_],
                "policy": {
                    "allowed_hosts": ["127.0.0.1:8001"], "allowed_path_prefixes": ["/orders"],
                    "allowed_methods": ["POST"], "allowed_fields": [f"body:{FIELDS[type_]}"],
                    "ttl_seconds": 600, "max_uses": 5, "max_amount": 50000, "currency": "KRW",
                    "require_human_approval": True,
                },
            }).raise_for_status().json()["alias"]

        mcp_log = tmp / "mcp.log"
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "blind_token_proxy.mcp_server"], cwd=ROOT,
            env={"PROXY_URL": PROXY, "AGENT_TOKEN": agent_token},
        )
        with open(mcp_log, "w", encoding="utf-8") as errlog:
            async with stdio_client(params, errlog=errlog) as (r, w), ClientSession(r, w) as session:
                await session.initialize()
                _show_mcp_environment()
                live = Live(session, admin, mcp_log)
                rows = await scenarios(live, alias)
            audit = admin.get("/admin/audit").text
        admin.close()
        places = {
            "MCP 전체 응답": "\n".join(live.transcript), "감사 로그": audit,
            "MCP 서버 로그": mcp_log.read_text("utf-8", "replace"),
            "프록시 로그": (tmp / "server.log").read_text("utf-8", "replace"),
            "프록시 DB 파일": (tmp / "vault.db").read_bytes().decode("utf-8", "ignore"),
        }
    finally:
        for p in processes:
            p.terminate()
        for p in processes:
            p.wait(10)
        for f in logs:
            f.close()

    print("\n결과 | 시나리오 | HTTP | reason_code | 원문 노출")
    for name, ok, status, reason, leaks in rows:
        print(f"{'PASS' if ok else 'FAIL'} | {name} | {status} | {reason} | {leaks}")
    totals = {k: count_leaks(v) for k, v in places.items()}
    print("원문 노출 전체 스캔:", json.dumps(totals, ensure_ascii=False))
    return 0 if all(r[1] for r in rows) and not any(totals.values()) else 1


def _show_mcp_environment() -> None:
    """MCP 프로세스가 실제로 받은 환경변수 이름을 보여 준다(리눅스만)."""
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if b"blind_token_proxy.mcp_server" in (proc / "cmdline").read_bytes():
                names = sorted(e.split(b"=")[0].decode() for e in (proc / "environ").read_bytes().split(b"\0") if e)
                print("MCP 프로세스의 환경변수:", names)
        except OSError:
            continue


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        code = asyncio.run(run(Path(directory)))
    raise SystemExit(code)
