"""결제 원장: PENDING 선기록, UNKNOWN, 재시도 없음, 재실행 차단, 사람의 해제."""
import http.server
import json
import os
import re
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import httpx
import pytest
from conftest import ADDRESS, PHONE, Api, assert_clean, order
from fastapi.testclient import TestClient
from test_native_host import controller, home, repo  # noqa: F401

from blind_token_proxy import cli, doctor, native_host, netguard
from blind_token_proxy.approval_ui import create_approval_app
from blind_token_proxy.approvals import AlreadySent, Payment, Payments
from blind_token_proxy.config import Settings
from blind_token_proxy.db import Database

# Windows 11 실측에서 프로세스를 끝내고 확인하는 데 3~5초가 더 걸렸다. 기다리는 아래 한계와 나머지 확인은 그대로다.
SLOW_STOP = 10 if sys.platform == "win32" else 0
WARNING = "결과 미확인 결제 1건 — 결제사 확인 전 재결제 금지"


class Upstream:
    """보낸 횟수를 세고, 정해 둔 방식으로 망가지는 상대 서버."""

    def __init__(self, act):
        self.calls, self.keys, self.seen, self.act, self.db = 0, [], [], act, None
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request):
        self.calls += 1
        self.keys.append(request.headers.get("idempotency-key"))
        with closing(sqlite3.connect(self.db)) as db:  # 다른 연결에서 보인다 = 이미 커밋됐다
            self.seen += db.execute("SELECT status, idempotency_key, approval_id, request_digest FROM payments").fetchall()
        return self.act(request)


def boom(error):
    def act(request):
        raise error("secret " + ADDRESS, request=request)
    return act


def broken_body(_):
    def chunks():
        yield b'{"order_'
        raise httpx.ReadError("cut")
    return httpx.Response(200, headers={"content-type": "application/json"}, stream=Stream(chunks()))


class Stream(httpx.SyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks

    def __iter__(self):
        return self.chunks


def reply(status, body=None):
    return lambda _: httpx.Response(status, json=body or {"order_id": "o1"})


def prepare(client, mock_server, act, **settings):
    up = Upstream(act)
    api = Api(replace(client.settings, **settings), mock_server, up.transport)
    up.db = api.settings.db_path
    return api, up


def rows(api):
    return api.sql("SELECT status, idempotency_key, approval_id, request_digest FROM payments")


def health(api):
    return api.http.get("/healthz").json()["unknown_payments"]


def pay(api, body):
    """승인이 필요한 요청을 보내고 승인까지 한 뒤 실행한다."""
    r = api.call(body)
    assert r.status_code == 202, r.text
    return r.json()["approval_id"], api.approve_if_pending(r, body)


# ---- 보내기 전에 남긴다 ----


def test_pending_is_committed_before_sending(client, mock_server):
    api, up = prepare(client, mock_server, reply(201))
    alias = api.issue(policy={"require_human_approval": True})
    approval_id, r = pay(api, order(alias))
    assert r.json()["status"] == 201 and up.calls == 1
    digest = api.sql("SELECT request_digest FROM approvals")[0][0]
    assert up.seen == [("PENDING", up.keys[0], approval_id, digest)]
    assert rows(api) == [("DONE", up.keys[0], approval_id, digest)] and health(api) == 0
    assert api.sql("SELECT idempotency_key FROM executions") == [(up.keys[0],)]


def test_pending_commit_is_flushed_to_disk(tmp_path, monkeypatch):
    used, connect = [], sqlite3.connect

    def spy(*a, **kw):
        db = connect(*a, **kw)
        db.set_trace_callback(lambda q: used.append((q, db.execute("PRAGMA synchronous").fetchone()[0])) if q == "COMMIT" else None)
        return db

    ledger = Payments(Database(str(tmp_path / "x.db")))
    monkeypatch.setattr("blind_token_proxy.db.sqlite3.connect", spy)
    p = Payment("f" * 64, "k", None, "d", "POST", "a:443", 1, "KRW")
    ledger.begin(p)
    ledger.finish(p, 200)
    assert used == [("COMMIT", 3)] * 2  # 3 = EXTRA


def test_nothing_is_sent_if_the_record_cannot_be_written(client, mock_server, monkeypatch):
    api, up = prepare(client, mock_server, reply(201))
    alias = api.issue()

    def fail(*_):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Payments, "begin", fail)
    assert api.call(order(alias)).status_code == 502 and up.calls == 0


def test_blocked_before_sending_leaves_no_unknown(client, mock_server, monkeypatch):
    """보내기 전에 막힌 것은 결과 미확인이 아니다."""
    from blind_token_proxy import proxy
    from blind_token_proxy.redactor import FailClosedError

    def canary(*_):
        raise FailClosedError("EGRESS_CANARY")

    api, up = prepare(client, mock_server, reply(201))
    alias = api.issue()
    monkeypatch.setattr(proxy, "assert_no_alias", canary)
    assert api.call(order(alias)).status_code == 403
    assert up.calls == 0 and rows(api) == [] and health(api) == 0


def test_get_is_not_a_payment(client, mock_server):
    api, up = prepare(client, mock_server, boom(httpx.ReadTimeout))
    alias = api.issue("phone", {"allowed_methods": ["GET"], "allowed_fields": ["query:phone"]})
    assert api.call(None, method="GET", query={"phone": alias}).status_code == 502
    assert up.calls == 1 and rows(api) == [] and health(api) == 0


# ---- 결과를 모르면 UNKNOWN, 재시도 없음, 재기동 뒤에도 차단 ----


FAILURES = {
    "read_timeout": boom(httpx.ReadTimeout), "connect_timeout": boom(httpx.ConnectTimeout), "write_error": boom(httpx.WriteError),
    "connect_error": boom(httpx.ConnectError), "cut": boom(httpx.RemoteProtocolError), "body_cut": broken_body,
    "500": reply(500), "502": reply(502), "504": reply(504), "408": reply(408), "redirect": reply(302),
}


@pytest.mark.parametrize("name", FAILURES)
@pytest.mark.parametrize("approval", [True, False])
def test_unanswered_payment_is_unknown_and_never_resent(client, mock_server, name, approval):
    api, up = prepare(client, mock_server, FAILURES[name])
    alias = api.issue(policy={"require_human_approval": approval})
    body = order(alias)
    if approval:
        _, r = pay(api, body)
    else:
        r = api.call(body)
    assert r.status_code >= 400 and up.calls == 1
    assert [x[0] for x in rows(api)] == ["UNKNOWN"] and health(api) == 1
    for _ in range(3):
        again = api.call(body)
        assert (again.status_code, again.json()["error"]) == (409, "REPLAY_BLOCKED")
    assert api.audit()[-1]["reason_code"] == "PAYMENT_RESULT_UNKNOWN"
    # 껐다 켜도 그대로다
    restarted, up2 = prepare(client, mock_server, reply(201))
    assert health(restarted) == 1 and restarted.call(body).status_code == 409
    restarted.sql("DELETE FROM executions")  # 재실행 방지 기록이 만료돼 지워져도 원장이 막는다
    assert restarted.call(body).status_code == 409 and up2.calls == 0 and up.calls == 1
    assert "FAILED" not in json.dumps(rows(api)) and [e for e in api.audit() if e["event"] == "payment_unknown"]
    assert_clean(json.dumps(rows(api)), api.audit())


def test_process_killed_while_sending_is_unknown_after_restart(client, mock_server):
    api, _ = prepare(client, mock_server, reply(201))
    alias = api.issue()
    body = order(alias)
    api.call(body)
    api.sql("UPDATE payments SET status = 'PENDING'")  # 보낸 뒤 결과를 적기 전에 죽은 상태
    restarted, up = prepare(client, mock_server, reply(201))
    assert rows(restarted)[0][0] == "UNKNOWN" and health(restarted) == 1
    assert restarted.call(body).status_code == 409 and up.calls == 0


def test_unwritable_result_still_counts_as_unknown(client, mock_server, monkeypatch):
    api, _ = prepare(client, mock_server, boom(httpx.ReadTimeout))
    alias = api.issue()
    original = Database.tx

    def tx(self, durable=False):
        if durable and rows(api):
            raise sqlite3.OperationalError("disk full")
        return original(self, durable)

    monkeypatch.setattr(Database, "tx", tx)
    assert api.call(order(alias)).status_code == 502
    assert rows(api)[0][0] == "PENDING" and health(api) == 1


def test_running_payment_is_not_reported_as_unknown(client, mock_server):
    counts = []
    api, up = prepare(client, mock_server, lambda _: counts.append(health(api)) or httpx.Response(201, json={}))
    api.call(order(api.issue()))
    assert counts == [0]


def test_4xx_is_a_known_answer(client, mock_server):
    api, _ = prepare(client, mock_server, reply(422))
    api.call(order(api.issue()))
    assert [x[0] for x in rows(api)] == ["DONE"] and health(api) == 0


def test_same_request_sent_at_once_goes_out_once(client, mock_server):
    api, up = prepare(client, mock_server, lambda _: time.sleep(0.2) or httpx.Response(201, json={}))
    body = order(api.issue())
    with ThreadPoolExecutor(6) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda _: api.call(body), range(6)))
    assert up.calls == 1 and codes == [201] + [409] * 5 or codes == [200] + [409] * 5


def test_ledger_lets_one_request_through_once(tmp_path):
    db = Database(str(tmp_path / "x.db"))
    ledger = Payments(db)
    p = Payment("f" * 64, ledger.key_for("f" * 64, "apr_1", "d"), "apr_1", "d", "POST", "a:443", 1, "KRW")
    ledger.begin(p)
    for _ in range(2):
        with pytest.raises(AlreadySent):
            ledger.begin(p)
    assert ledger.key_for("f" * 64, "apr_2", "e") == p.idempotency_key  # 한 요청의 키는 바뀌지 않는다
    others = {ledger.key_for(f, a, d) for f, a, d in (("1", "apr_1", "d"), ("2", "apr_1", "d"), ("1", "apr_2", "d"), ("1", "apr_1", "e"))}
    assert len(others) == 4


def test_client_never_retries_a_connection(monkeypatch):
    made, original = [], httpx.HTTPTransport

    def spy(**kw):
        made.append(kw)
        return original(**kw)

    monkeypatch.setattr(httpx, "HTTPTransport", spy)
    netguard.create_client(1, 1).close()
    assert made == [{"retries": 0, "trust_env": False}]


def test_connection_cut_by_a_real_server_is_not_retried(client, mock_server):
    hits = []

    class Cut(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            hits.append(self.headers["idempotency-key"])
            self.close_connection = True  # 받고 나서 아무 답 없이 끊는다

        def log_message(self, *_):
            pass

    shop = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cut)
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    try:
        host = f"127.0.0.1:{shop.server_port}"
        api = Api(replace(client.settings, mock_shop_url=f"http://{host}"), mock_server)
        body = order(api.issue(policy={"allowed_hosts": [host]}))
        assert api.call(body, url=f"http://{host}/orders").status_code == 502
        time.sleep(0.3)
        assert len(hits) == 1 and [x[0] for x in rows(api)] == ["UNKNOWN"]
    finally:
        shop.shutdown()
        shop.server_close()


# ---- 사람이 보고 푼다 ----


def page(api):
    port = api.settings.approval_ui_port
    web = TestClient(create_approval_app(api.app, api.settings), base_url=f"http://127.0.0.1:{port}")
    text = web.post("/login", data={"token": api.settings.approver_token}).text
    return web, text, re.search(r'name="session" value="([^"]+)"', text)[1]


def unknown(client, mock_server, **policy):
    api, up = prepare(client, mock_server, boom(httpx.ReadTimeout))
    body = order(api.issue(policy={"require_human_approval": True, **policy}))
    pay(api, body)
    up.act = reply(201)
    return api, up, body, api.sql("SELECT id FROM payments")[0][0]


def test_approval_page_shows_the_warning_first(client, mock_server):
    api, _, _, pid = unknown(client, mock_server)
    web, text, _ = page(api)
    assert WARNING in text and text.index(WARNING) < text.index("기다리는 요청이 없습니다") and pid in text
    assert WARNING in web.get("/").text  # 들어가기 전에도 건수는 보인다
    assert pid not in web.get("/").text and "45,000" not in web.get("/").text
    assert_clean(text)


def test_no_warning_without_unknown(client):
    web, text, _ = page(client)
    assert "미확인" not in text + web.get("/").text


def test_not_paid_allows_the_same_request_once_with_new_approval_and_same_key(client, mock_server):
    api, up, body, pid = unknown(client, mock_server)
    web, _, session = page(api)
    done = web.post("/resolve", data={"session": session, "id": pid, "outcome": "not-paid"}).text
    assert "풀었습니다" in done and WARNING not in done and health(api) == 0
    assert api.call(body).status_code == 202 and up.calls == 1  # 예전 승인으로는 나가지 않는다
    _, r = pay(api, body)
    assert r.json()["status"] == 201 and up.calls == 2 and up.keys[0] == up.keys[1]
    assert api.call(body).status_code == 409 and up.calls == 2
    assert [e["event"] for e in api.audit() if e["event"].startswith("payment_")] == ["payment_unknown", "payment_released"]


def test_paid_keeps_the_request_blocked(client, mock_server):
    api, up, body, pid = unknown(client, mock_server)
    web, _, session = page(api)
    web.post("/resolve", data={"session": session, "id": pid, "outcome": "paid"})
    assert health(api) == 0 and api.call(body).status_code == 409 and up.calls == 1
    assert "이미 처리" in web.post("/resolve", data={"session": session, "id": pid, "outcome": "not-paid"}).text
    assert api.call(body).status_code == 409


def test_release_needs_the_approver(client, mock_server):
    api, _, body, pid = unknown(client, mock_server)
    web, _, session = page(api)
    for data in ({"id": pid, "outcome": "not-paid"}, {"session": "x", "id": pid, "outcome": "not-paid"}):
        assert web.post("/resolve", data=data).status_code == 403
    for outcome in ("", "yes", "NOT-PAID"):
        web.post("/resolve", data={"session": session, "id": pid, "outcome": outcome})
    evil = web.post("/resolve", data={"session": session, "id": pid, "outcome": "not-paid"}, headers={"origin": "https://evil.example"})
    assert evil.status_code == 403
    for headers in (api.auth_agent(), api.auth_admin()):  # 에이전트·관리자 API 에는 푸는 길이 없다
        for path in ("/agent/payments", "/admin/payments", f"/admin/payments/{pid}/resolve", "/resolve"):
            assert api.http.post(path, headers=headers).status_code == 404
    assert health(api) == 1 and api.call(body).status_code == 409


@pytest.fixture
def cli_env(client, mock_server, monkeypatch, tmp_path, free_port):
    api, up, body, pid = unknown(client, mock_server)
    s = api.settings
    env = {"ADMIN_TOKEN": s.admin_token, "AGENT_TOKEN": s.agent_token, "APPROVER_TOKEN": s.approver_token,
           "VAULT_MASTER_KEYS": json.dumps(dict(s.master_keys)), "VAULT_ACTIVE_KID": "k1",
           "AUDIT_HMAC_SALT": s.audit_hmac_salt, "DB_PATH": s.db_path, "PROXY_PORT": str(free_port)}
    path = tmp_path / "cli.env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    for k in env:
        monkeypatch.delenv(k, raising=False)
    return api, body, pid, str(path)


@pytest.fixture
def free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_status_and_doctor_warn(cli_env, capsys):
    api, _, pid, env = cli_env
    assert cli.main(["status", "--env-file", env]) == 0
    out = capsys.readouterr().out
    assert WARNING in out and pid in out and "서버: 꺼짐" in out
    checks = {name: (level, text) for level, name, text in doctor.run(env)}
    assert checks["결제 원장"][0] == "WARN" and WARNING in checks["결제 원장"][1]
    assert_clean(out, [list(c) for c in checks.values()])
    api.sql("DROP TABLE payments")  # v0.3.2 까지의 DB
    assert {name: level for level, name, _ in doctor.run(env)}["결제 원장"] == "OK"


def test_cli_resolve(cli_env, capsys, monkeypatch):
    api, body, pid, env = cli_env
    monkeypatch.setattr("getpass.getpass", lambda _: "wrong")
    assert cli.main(["resolve", pid, "--not-paid", "--env-file", env]) == 2 and health(api) == 1
    monkeypatch.setattr("getpass.getpass", lambda _: api.settings.approver_token)
    with pytest.raises(SystemExit):
        cli.main(["resolve", pid, "--env-file", env])
    assert cli.main(["resolve", "pay_none", "--paid", "--env-file", env]) == 2
    assert cli.main(["resolve", pid, "--not-paid", "--env-file", env]) == 0
    assert health(api) == 0 and api.call(body).status_code == 202  # 켜져 있는 서버에도 바로 반영된다
    assert cli.main(["status", "--env-file", env]) == 0 and "결과를 모르는 결제: 없음" in capsys.readouterr().out


def test_cli_does_not_release_a_payment_that_may_be_running(cli_env, monkeypatch):
    api, _, pid, env = cli_env
    api.sql("UPDATE payments SET status = 'PENDING'")
    monkeypatch.setattr("getpass.getpass", lambda _: api.settings.approver_token)
    assert cli.main(["resolve", pid, "--not-paid", "--env-file", env]) == 2
    assert rows(api)[0][0] == "PENDING"


def test_ledger_has_no_plaintext(client, mock_server):
    api, _ = prepare(client, mock_server, boom(httpx.ReadTimeout))
    api.call(order(api.issue(), api.issue("phone")))
    assert_clean(json.dumps(api.sql("SELECT * FROM payments"), ensure_ascii=False))
    raw = open(api.settings.db_path, "rb").read()
    assert ADDRESS.encode() not in raw and PHONE.encode() not in raw


# ---- 진짜 서버: 드레인 시간이 나뉘고, 끊긴 결제가 다음에 켤 때 미확인으로 보인다 ----


@pytest.mark.parametrize("method, delay, drain, outcome", [
    ("POST", 7.0, 30, "finished"),  # 결제는 5초가 넘어도 기다린다
    ("GET", 20.0, 30, "cut"),  # 일반 요청은 5초까지만
    ("POST", 20.0, 7, "unknown"),  # 결제도 정한 시간이 넘으면 끊고, 결과 미확인으로 남긴다
])
def test_stop_during_outbound_call(controller, repo, method, delay, drain, outcome, monkeypatch):  # noqa: F811
    arrived, hits = threading.Event(), []

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.rfile.read(int(self.headers.get("content-length") or 0))
            hits.append(self.command)
            arrived.set()
            time.sleep(delay)
            try:
                self.send_response(201)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order_id":"o1"}')
            except OSError:
                pass

        do_POST = do_GET

        def log_message(self, *_):
            pass

    shop = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    shop.daemon_threads = True
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    target = f"127.0.0.1:{shop.server_port}"
    with open(repo / ".env", "a", encoding="utf-8") as f:
        f.write(f"ALLOW_LOCAL_MOCK=1\nMOCK_SHOP_URL=http://{target}\nPAYMENT_DRAIN_SECONDS={drain}\nREQUEST_TIMEOUT_SECONDS=25\n")
    control = native_host.Controller(str(repo))
    env = dict(x.split("=", 1) for x in (repo / ".env").read_text(encoding="utf-8").splitlines())
    first = control.start()
    assert first["running"], first
    monkeypatch.setattr(native_host, "terminate", lambda *_: pytest.fail("강제 종료하면 안 된다"))
    api = httpx.Client(base_url=f"http://127.0.0.1:{first['port']}", trust_env=False, timeout=40)
    agent = {"authorization": f"Bearer {env['AGENT_TOKEN']}"}
    alias = api.post("/admin/tokens", headers={"authorization": f"Bearer {env['ADMIN_TOKEN']}"}, json={
        "type": "phone", "value": "010-1234-5678", "policy": {
            "allowed_hosts": [target], "allowed_path_prefixes": ["/orders"], "allowed_methods": [method],
            "allowed_fields": ["body:phone", "query:phone"], "max_uses": 5}}).json()["alias"]
    what = {"json": {"phone": alias}} if method == "POST" else {"query": {"phone": alias}}
    body = {"method": method, "url": f"http://{target}/orders", **what}
    try:
        with ThreadPoolExecutor(2) as pool:
            call = pool.submit(lambda: api.post("/agent/call", headers=agent, json=body))
            assert arrived.wait(5), call.result()
            began = time.monotonic()
            stop = pool.submit(control.stop)
            refused = None
            while refused != 503 and time.monotonic() - began < 1.5:
                refused = api.get("/agent/tokens", headers=agent).status_code
            assert refused == 503  # 기다리는 동안 새 요청은 받지 않는다
            stopped, took = stop.result(), time.monotonic() - began
            if outcome == "finished":
                assert call.result().json()["status"] == 201 and 5.5 < took < 11 + SLOW_STOP
            else:
                try:  # 성공했다고 답하지만 않으면 된다
                    assert call.result().status_code >= 500
                except httpx.HTTPError:
                    pass
                low = 4.5 if outcome == "cut" else 6.5
                assert low < took < low + 5 + SLOW_STOP
        assert stopped["ok"] and native_host.create_time(first["pid"]) is None and hits == [method]
        log = native_host._paths()["log"].read_text(encoding="utf-8")
        assert f"끝내지 못한 요청 {0 if outcome == 'finished' else 1}개" in log
        assert not native_host._paths()["token"].exists()
        again = control.start()
        base = f"http://127.0.0.1:{again['port']}"
        unknown_now = httpx.get(base + "/healthz", trust_env=False).json()["unknown_payments"]
        assert unknown_now == (1 if outcome == "unknown" else 0)
        if method == "POST":
            r = httpx.post(base + "/agent/call", headers=agent, json=body, trust_env=False, timeout=30)
            assert r.status_code == 409 and len(hits) == 1
        if outcome == "unknown":
            assert WARNING in native_host._paths()["log"].read_text(encoding="utf-8")
        assert control.stop()["ok"]
    finally:
        shop.shutdown()
        shop.server_close()


# ---- shutdown.token 권한 ----


def acl_check():
    return [(level, text) for level, name, text in doctor._shutdown_token() if name == "종료 토큰 권한"]


@pytest.mark.parametrize("failure", ["false", "raises"])
def test_acl_failure_does_not_stop_the_server(controller, monkeypatch, failure):  # noqa: F811
    def only_me(_):
        if failure == "raises":
            raise PermissionError("C:\\secret")
        return False

    monkeypatch.setattr(native_host, "_only_me", only_me)
    r = controller.start()
    assert r["ok"] and r["running"] and "error" not in r
    log = native_host._paths()["log"].read_text(encoding="utf-8")
    assert "경고: shutdown.token" in log and "secret" not in log
    assert native_host.read_shutdown_token() not in log
    assert [level for level, _ in acl_check()] == ["WARN"]
    assert controller.stop()["ok"] and acl_check() == []
    monkeypatch.undo()


def test_everything_is_written_before_the_server_starts(controller, monkeypatch):  # noqa: F811
    """띄운 뒤에 같은 로그에 쓰면 Windows 에서는 서버의 줄과 서로 덮어쓴다. 띄우지 못하면 토큰도 남지 않는다."""
    monkeypatch.setattr(native_host, "_only_me", lambda _: False)
    seen = []

    def spawn(_):
        seen.append(("경고: shutdown.token" in native_host._paths()["log"].read_text(encoding="utf-8"),
                     native_host.read_shutdown_token() is not None))
        raise OSError

    monkeypatch.setattr(native_host.Controller, "_spawn", spawn)
    r = controller.start()
    assert seen == [(True, True)] and r["error"] == "START_FAILED" and not r["ok"]
    assert native_host.read_shutdown_token() is None


def test_acl_success_clears_old_warning(home):  # noqa: F811
    native_host.state_dir().mkdir(parents=True, exist_ok=True)
    native_host._paths()["acl_warning"].touch()
    with pytest.MonkeyPatch.context() as m:
        m.setattr(native_host, "_only_me", lambda _: True)
        assert native_host.write_shutdown_token("T" * 43)
    assert [level for level, _ in acl_check()] == ["OK"]


def test_acl_command_names_only_this_user(monkeypatch, tmp_path):
    import subprocess

    ran = []

    def run(args, **kw):
        ran.append(args)
        assert "shell" not in kw and kw["timeout"] <= 10
        out = '"회사\\사용자","S-1-5-21-1-2-3-1001"\r\n'.encode("cp949") if "whoami" in args[0] else b""
        return subprocess.CompletedProcess(args, 0, out, b"")

    monkeypatch.setattr(native_host, "WINDOWS", True)
    monkeypatch.setattr(native_host.subprocess, "run", run)
    token = tmp_path / "shutdown.token"
    assert native_host._only_me(token)
    assert ran[1][1:] == [str(token), "/inheritance:r", "/grant:r", "*S-1-5-21-1-2-3-1001:F"]
    assert all(os.path.basename(a[0].replace("\\", "/")) in ("whoami.exe", "icacls.exe") and "System32" in a[0] for a in ran)


@pytest.mark.parametrize("how", ["missing", "timeout", "denied", "no_sid"])
def test_acl_tool_problems_are_reported_as_failure(monkeypatch, tmp_path, how):
    import subprocess

    def run(args, **kw):
        if how == "missing":
            raise FileNotFoundError
        if how == "timeout":
            raise subprocess.TimeoutExpired(args, 5)
        out = b"" if how == "no_sid" else b'"a","S-1-5-21-9"'
        return subprocess.CompletedProcess(args, 5 if "icacls" in args[0] else 0, out, b"")

    monkeypatch.setattr(native_host, "WINDOWS", True)
    monkeypatch.setattr(native_host.subprocess, "run", run)
    assert native_host._only_me(tmp_path / "x") is False


def test_permission_is_narrowed_before_the_token_is_written(home, monkeypatch):  # noqa: F811
    sizes = []
    monkeypatch.setattr(native_host, "_only_me", lambda p: sizes.append(p.stat().st_size) or True)
    native_host.state_dir().mkdir(parents=True, exist_ok=True)
    native_host.write_shutdown_token("T" * 43)
    assert sizes == [0] and native_host.read_shutdown_token() == "T" * 43


def test_settings_default_drain(settings):
    assert isinstance(settings, Settings) and settings.payment_drain_seconds == 30
