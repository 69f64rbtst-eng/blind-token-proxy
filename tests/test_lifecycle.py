"""우아한 종료와 유휴 자동 종료."""
import json
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from conftest import Api
from fastapi.testclient import TestClient
from test_bot_approvals import TELEGRAM, make, pay, status
from test_native_host import ROOT, controller, frame, home, repo, talk  # noqa: F401

from blind_token_proxy import lifecycle, native_host, server
from blind_token_proxy.approval_ui import create_approval_app
from blind_token_proxy.config import Settings
from blind_token_proxy.keys import ConfigError
from blind_token_proxy.lifecycle import Gate, Lifecycle, ShuttingDown
from blind_token_proxy.server import create_app, take_shutdown_token

TOKEN = "T" * 43
PATH = "/_btp/shutdown"
HEADER = {"x-btp-shutdown-token": TOKEN}


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def http(app, host="127.0.0.1"):
    async def from_host(scope, receive, send):
        await app(scope | {"client": (host, 50000)}, receive, send)

    return TestClient(from_host)


@pytest.fixture
def app(client):
    return create_app(client.settings, shutdown_token=TOKEN)


# ---- 종료 경로의 문지기 ----


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_shutdown_accepted_with_token_from_loopback(app, host):
    r = http(app, host).post(PATH, headers=HEADER)
    assert (r.status_code, r.json()) == (202, {"ok": True, "shutting_down": True})
    assert app.state.engine.lifecycle.shutting_down


@pytest.mark.parametrize("origin", ["http://127.0.0.1:8000", "https://chatgpt.com", "null", "", "chrome-extension://" + "a" * 32])
def test_any_origin_header_is_refused_even_with_token(app, origin):
    assert http(app).post(PATH, headers={**HEADER, "origin": origin}).status_code == 403
    assert not app.state.engine.lifecycle.shutting_down


@pytest.mark.parametrize("given", [None, "", "x", TOKEN[:-1], TOKEN + "T", TOKEN.lower(), "é" * 43])
def test_wrong_token_is_refused(app, given):
    headers = {} if given is None else {"x-btp-shutdown-token": given.encode()}
    assert http(app).post(PATH, headers=headers).status_code == 403
    assert not app.state.engine.lifecycle.shutting_down


def test_other_credentials_do_not_shut_down(app, client):
    s = client.settings
    for token in (s.admin_token, s.agent_token, s.approver_token):
        r = http(app).post(PATH, headers={"x-btp-shutdown-token": token, "authorization": f"Bearer {token}"})
        assert r.status_code == 403
    assert http(app).post(f"{PATH}?token={TOKEN}", json={"token": TOKEN}).status_code == 403


@pytest.mark.parametrize("host", ["192.168.0.5", "10.0.0.1", "::ffff:127.0.0.1", "127.0.0.1.evil.example", "testclient"])
def test_non_loopback_client_is_refused(app, host):
    assert http(app, host).post(PATH, headers=HEADER).status_code == 403
    assert not app.state.engine.lifecycle.shutting_down


def test_disabled_without_token(client):
    app = create_app(client.settings)
    for headers in ({}, HEADER, {"x-btp-shutdown-token": ""}, {"x-btp-shutdown-token": "None"}):
        assert http(app).post(PATH, headers=headers).status_code == 404
    assert not app.state.engine.lifecycle.shutting_down
    assert http(create_app(client.settings, shutdown_token=TOKEN)).get(PATH, headers=HEADER).status_code == 405


def test_token_is_taken_out_of_environment(monkeypatch):
    monkeypatch.setenv("BTP_SHUTDOWN_TOKEN", TOKEN)
    assert take_shutdown_token() == TOKEN and "BTP_SHUTDOWN_TOKEN" not in os.environ
    assert take_shutdown_token() is None
    monkeypatch.setenv("BTP_SHUTDOWN_TOKEN", "short")  # 짧은 토큰은 없는 것으로 본다
    assert take_shutdown_token() is None and "BTP_SHUTDOWN_TOKEN" not in os.environ


def test_main_removes_token_before_reading_settings(monkeypatch):
    seen = []

    def from_env(*_):
        seen.append(os.environ.get("BTP_SHUTDOWN_TOKEN"))
        raise ConfigError("x")

    monkeypatch.setenv("BTP_SHUTDOWN_TOKEN", TOKEN)
    monkeypatch.setattr(server.Settings, "from_env", from_env)
    with pytest.raises(ConfigError):
        server.main()
    assert seen == [None]


# ---- 종료 중에는 새 일을 받지 않는다 ----


def test_new_requests_get_503_while_shutting_down(client, mock_server):
    api = Api(client.settings, mock_server)
    body = {"items": ["감귤"], "amount": 1, "currency": "KRW", "shipping_address": api.issue()}
    assert api.http.get("/readyz").status_code == 200
    api.app.state.engine.lifecycle.begin()
    for r in (api.http.get("/readyz"), api.call(body), api.http.get("/admin/status"), api.http.get("/nope")):
        assert (r.status_code, r.json()) == (503, {"error": "PROXY_SHUTTING_DOWN"})
    assert mock_server.received == []
    assert api.http.get("/healthz").json() == {"ok": True, "service": "blind-token-proxy", "shutting_down": True}


def test_approval_page_is_closed_too(client, mock_server):
    api = Api(client.settings, mock_server)
    port = client.settings.approval_ui_port
    page = TestClient(Gate(create_approval_app(api.app, client.settings), api.app.state.engine.lifecycle),
                      base_url=f"http://127.0.0.1:{port}")
    assert page.get("/").status_code == 200
    api.app.state.engine.lifecycle.begin()
    assert page.get("/").status_code == 503


def test_bot_button_does_nothing_while_shutting_down(client, mock_server):
    api = make(client, mock_server, **TELEGRAM)
    bot = api.bots[0]
    pay(api)
    click = bot.click()
    api.app.state.engine.lifecycle.begin()
    reply = bot.bot.handle(click)
    assert (reply.status, reply.code) == (503, "PROXY_SHUTTING_DOWN")
    assert status(api) == ["pending"] and mock_server.received == []


# ---- 드레인 ----


def drained(life, timeout=3):
    result, done = [], threading.Event()
    life.on_drained(lambda left: (result.append(left), done.set()))
    return lambda: done.wait(timeout) and result


def test_drain_waits_for_running_work():
    life, release, started = Lifecycle(), threading.Event(), threading.Event()
    wait = drained(life)

    def job():
        with life.work():
            started.set()
            release.wait(5)

    worker = threading.Thread(target=job)
    worker.start()
    started.wait(5)
    assert life.begin() and not life.begin()
    with pytest.raises(ShuttingDown), life.work():
        pass
    time.sleep(0.2)
    assert life.active == 1 and threading.active_count() > 1
    release.set()
    assert wait() == [0]
    worker.join()


def test_drain_gives_up_after_limit(monkeypatch):
    assert lifecycle.DRAIN_SECONDS == 5.0
    monkeypatch.setattr(lifecycle, "DRAIN_SECONDS", 0.2)
    life = Lifecycle()
    wait = drained(life)
    with life.work():
        life.begin()
        assert wait() == [1]


def test_failed_work_is_not_counted_forever():
    life = Lifecycle()
    with pytest.raises(ZeroDivisionError), life.work():
        raise ZeroDivisionError
    assert life.active == 0


def test_no_work_slips_in_when_shutdown_begins():
    """시작된 일은 모두 드레인이 끝나기 전에 끝난다."""
    for _ in range(20):
        life, finished = Lifecycle(), []
        wait = drained(life)

        def job(_, life=life, finished=finished):
            try:
                with life.work():
                    time.sleep(0.002)
                    finished.append(time.monotonic())
            except ShuttingDown:
                pass

        with ThreadPoolExecutor(8) as pool:
            futures = [pool.submit(job, n) for n in range(24)]
            life.begin()
            assert wait() == [0]
            count = len(finished)
            [f.result() for f in futures]
        assert len(finished) == count


# ---- 유휴 종료 ----


def test_idle_needs_full_quiet_period():
    clock = Clock()
    life = Lifecycle(clock)
    clock.now += 59
    assert not life.check_idle(60, lambda: 0)
    clock.now += 1
    assert life.check_idle(60, lambda: 0) and life.shutting_down


def test_running_request_resets_idle_timer():
    clock = Clock()
    life = Lifecycle(clock)
    with life.work():
        clock.now += 600
        assert not life.check_idle(60, lambda: 0)
    clock.now += 59
    assert not life.check_idle(60, lambda: 0)
    clock.now += 1
    assert life.check_idle(60, lambda: 0)


def test_finished_request_resets_idle_timer_even_between_checks():
    clock = Clock()
    life = Lifecycle(clock)
    clock.now += 50
    with life.work():
        pass
    clock.now += 50
    assert not life.check_idle(60, lambda: 0)


def test_pending_approval_resets_idle_timer(client, mock_server):
    api = make(client, mock_server)
    clock = Clock()
    life, waiting = Lifecycle(clock), api.app.state.approvals.waiting
    assert waiting() == 0
    _, r = pay(api)
    assert waiting() == 1
    clock.now += 600
    assert not life.check_idle(60, waiting)
    api.admin("POST", f"/approvals/{r.json()['approval_id']}/approve")
    assert waiting() == 1  # 승인은 됐지만 에이전트가 아직 다시 보내지 않았다
    clock.now += 600
    assert not life.check_idle(60, waiting)
    api.sql("UPDATE approvals SET expires_at = '2000-01-01T00:00:00.000000+00:00'")
    assert waiting() == 0
    clock.now += 59
    assert not life.check_idle(60, waiting)
    clock.now += 1
    assert life.check_idle(60, waiting)


def test_request_arriving_during_pending_check_is_not_cut():
    clock = Clock()
    life = Lifecycle(clock)
    clock.now += 600

    def slow_query():
        with life.work():
            return 0

    assert not life.check_idle(60, slow_query) and not life.shutting_down


def test_health_checks_do_not_keep_it_awake(client):
    app = create_app(client.settings)
    life = app.state.engine.lifecycle
    before = life._last
    for path in ("/healthz", "/readyz"):
        http(app).get(path)
    assert life._last == before
    http(app).get("/agent/tokens")
    assert life._last > before


def test_unknown_pending_state_does_not_shut_down(monkeypatch, capsys):
    life, calls = Lifecycle(), threading.Event()
    monkeypatch.setattr(lifecycle.time, "sleep", lambda _: threading.Event().wait(0.01))

    def broken():
        calls.set()
        raise OSError("secret-detail")

    life.watch_idle(0, broken)
    assert calls.wait(2)
    threading.Event().wait(0.1)
    assert not life.shutting_down
    life._stopping = True
    assert "secret-detail" not in capsys.readouterr().err


@pytest.mark.parametrize("value", ["-1", "1.5", "abc", "+5", "1_0", "５", "1e3", "9999999", " "])
def test_bad_idle_setting_refuses_to_start(value, tmp_path, monkeypatch, settings):
    monkeypatch.setenv("IDLE_TIMEOUT_MINUTES", value)
    for name, v in (("ADMIN_TOKEN", settings.admin_token), ("AGENT_TOKEN", settings.agent_token),
                    ("AUDIT_HMAC_SALT", settings.audit_hmac_salt), ("VAULT_ACTIVE_KID", "k1"),
                    ("VAULT_MASTER_KEYS", json.dumps(settings.master_keys))):
        monkeypatch.setenv(name, v)
    with pytest.raises(ConfigError, match="IDLE_TIMEOUT_MINUTES"):
        Settings.from_env(tmp_path / "none")
    monkeypatch.setenv("IDLE_TIMEOUT_MINUTES", "15")
    assert Settings.from_env(tmp_path / "none").idle_timeout_minutes == 15
    monkeypatch.delenv("IDLE_TIMEOUT_MINUTES")
    assert Settings.from_env(tmp_path / "none").idle_timeout_minutes == 0


@pytest.mark.parametrize("value", [-1, 1.5, True, None, "5"])
def test_settings_object_checks_idle_too(settings, value):
    with pytest.raises(ConfigError):
        replace(settings, idle_timeout_minutes=value)


# ---- 진짜 서버 ----


def token_file():
    return native_host._paths()["token"]


def no_force(monkeypatch):
    """강제 종료로 넘어가면 시험이 실패한다."""
    monkeypatch.setattr(native_host, "terminate", lambda *_: pytest.fail("강제 종료하면 안 된다"))


def test_new_host_process_stops_server_gracefully(controller, repo, monkeypatch):  # noqa: F811
    """켠 호스트와 끄는 호스트가 다른 프로세스여도 저장된 토큰으로 정상 종료한다."""
    native_host._write_private(native_host._paths()["install"], json.dumps({"repo_dir": str(repo)}).encode())
    started, _ = talk(frame(b'{"cmd":"start"}'), cwd=ROOT)
    assert started[0]["running"], started
    token = token_file().read_text(encoding="ascii")
    assert len(token) == 43
    stopped, p = talk(frame(b'{"cmd":"stop"}'), cwd=ROOT)
    assert (stopped[0]["ok"], stopped[0]["running"]) == (True, False)
    log = native_host._paths()["log"].read_text(encoding="utf-8")
    assert "종료합니다(끝내지 못한 요청 0개)" in log  # 강제로 죽였다면 이 줄이 없다
    assert not token_file().exists() and native_host.create_time(started[0]["pid"]) is None
    for text in (log, json.dumps(started + stopped), p.stderr.decode("utf-8", "replace")):
        assert token not in text


def test_token_is_new_each_time_and_only_in_private_file(controller, repo, monkeypatch):  # noqa: F811
    no_force(monkeypatch)
    tokens = []
    for _ in range(2):
        first = controller.start()
        assert first["running"]
        tokens.append(token_file().read_text(encoding="ascii"))
        if os.name != "nt":
            assert token_file().stat().st_mode & 0o777 == 0o600
        if sys.platform == "linux":
            with open(f"/proc/{first['pid']}/cmdline", "rb") as f:
                assert tokens[-1].encode() not in f.read()
        assert tokens[-1] not in native_host._paths()["state"].read_text(encoding="utf-8")
        assert not [f for f in repo.rglob("*") if f.is_file() and tokens[-1].encode() in f.read_bytes()]
        assert controller.stop()["ok"]
    assert tokens[0] != tokens[1]


@pytest.mark.parametrize("damage", [lambda: token_file().unlink(), lambda: token_file().write_text("x" * 43, encoding="ascii"),
                                    lambda: token_file().write_bytes(b"\xff")])
def test_missing_or_wrong_token_falls_back_to_verified_kill(controller, damage, monkeypatch):  # noqa: F811
    killed, original = [], native_host.terminate
    monkeypatch.setattr(native_host, "terminate", lambda pid, created: killed.append(pid) or original(pid, created))
    first = controller.start()
    damage()
    r = controller.stop()
    assert (r["ok"], r["running"]) == (True, False) and killed == [first["pid"]]
    assert not token_file().exists()


def test_graceful_stop_works_without_state_file(controller, monkeypatch):  # noqa: F811
    """상태 파일을 잃어 PID 를 몰라도 토큰이 맞으면 끌 수 있다."""
    no_force(monkeypatch)
    pid = controller.start()["pid"]
    native_host._paths()["state"].unlink()
    assert controller.stop()["ok"]
    for _ in range(50):
        if native_host.create_time(pid) is None:
            break
        time.sleep(0.1)
    assert native_host.create_time(pid) is None


def test_hung_server_is_killed_after_waiting(controller, monkeypatch):  # noqa: F811
    monkeypatch.setattr(native_host, "DRAIN_SECONDS", -3.5)
    monkeypatch.setattr(native_host, "ask_shutdown", lambda *_: True)  # 받아들였다고 했지만 끝나지 않는다
    first = controller.start()
    assert controller.stop()["ok"] and native_host.create_time(first["pid"]) is None


def test_token_is_not_sent_to_another_program(controller, monkeypatch):  # noqa: F811
    from test_native_host import serve_http

    posts = []
    other = serve_http(controller._port, b'{"ok":true,"service":"other"}')
    other.RequestHandlerClass.do_POST = lambda self: posts.append(self.path)
    native_host._write_private(token_file(), TOKEN.encode())
    try:
        controller.stop()
        assert posts == [] and not token_file().exists()
    finally:
        other.shutdown()
        other.server_close()


def test_server_leaves_newer_token_alone():
    native_host._write_private(token_file(), TOKEN.encode())
    native_host.clear_shutdown_token("U" * 43)
    assert token_file().exists()
    native_host.clear_shutdown_token(TOKEN)
    assert not token_file().exists()


def test_start_waits_for_server_that_is_going_away(controller, monkeypatch):  # noqa: F811
    answers = iter(["stopping", "stopping"])
    original = native_host.probe
    monkeypatch.setattr(native_host, "probe", lambda *a: next(answers, None) or original(*a))
    assert controller.start()["running"] and next(answers, "끝") == "끝"


def test_manual_serve_has_no_shutdown_path_and_ctrl_c_is_quiet(controller, repo):  # noqa: F811
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
    p = subprocess.Popen([sys.executable, "-m", "blind_token_proxy.cli", "serve"], cwd=repo, env=env, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if native_host.probe("127.0.0.1", controller._port) == "ours":
                break
            time.sleep(0.1)
        url = f"http://127.0.0.1:{controller._port}{PATH}"
        assert httpx.post(url, headers=HEADER, trust_env=False).status_code == 404
        if os.name != "nt":
            p.send_signal(signal.SIGINT)
            assert b"Traceback" not in p.communicate(timeout=10)[1] and p.returncode in (0, -signal.SIGINT, 130)
    finally:
        p.kill()
        p.wait()


@pytest.mark.parametrize("delay, finishes", [(2.0, True), (12.0, False)])
def test_stop_during_outbound_call(controller, repo, delay, finishes, monkeypatch):  # noqa: F811
    """진행 중인 호출은 5초까지 기다려 끝내고, 그 사이의 새 요청은 503. 더 오래 걸리면 기다리지 않고 끝난다."""
    import http.server

    arrived, orders = threading.Event(), []

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            orders.append(self.rfile.read(int(self.headers["content-length"])))
            arrived.set()
            time.sleep(delay)
            try:
                self.send_response(201)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order_id":"o1"}')
            except OSError:
                pass

        def log_message(self, *_):
            pass

    shop = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    shop.daemon_threads = True
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    target = f"127.0.0.1:{shop.server_port}"
    with open(repo / ".env", "a", encoding="utf-8") as f:
        f.write(f"ALLOW_LOCAL_MOCK=1\nMOCK_SHOP_URL=http://{target}\n")
    env = dict(x.split("=", 1) for x in (repo / ".env").read_text(encoding="utf-8").splitlines())
    first = controller.start()
    assert first["running"], first
    no_force(monkeypatch)
    api = httpx.Client(base_url=f"http://127.0.0.1:{first['port']}", trust_env=False, timeout=20)
    agent = {"authorization": f"Bearer {env['AGENT_TOKEN']}"}
    alias = api.post("/admin/tokens", headers={"authorization": f"Bearer {env['ADMIN_TOKEN']}"}, json={
        "type": "phone", "value": "010-1234-5678", "policy": {
            "allowed_hosts": [target], "allowed_path_prefixes": ["/orders"], "allowed_methods": ["POST"],
            "allowed_fields": ["body:phone"]}}).json()["alias"]
    body = {"method": "POST", "url": f"http://{target}/orders", "json": {"phone": alias}}
    with ThreadPoolExecutor(2) as pool:
        call = pool.submit(lambda: api.post("/agent/call", headers=agent, json=body))
        assert arrived.wait(5), call.result()
        began = time.monotonic()
        stop = pool.submit(controller.stop)
        refused = None
        while refused != 503 and time.monotonic() - began < 1.5:
            refused = api.get("/agent/tokens", headers=agent).status_code
        assert refused == 503
        stopped = stop.result()
        took = time.monotonic() - began
        if finishes:
            assert call.result().json()["status"] == 201 and took < 5
        else:
            try:  # 성공했다고 답하지만 않으면 된다
                late = call.result()
                assert late.status_code >= 500, late.text
            except httpx.HTTPError:
                pass
            assert 4.5 < took < 8.5
    assert stopped["ok"] and native_host.create_time(first["pid"]) is None and len(orders) == 1
    log = native_host._paths()["log"].read_text(encoding="utf-8")
    assert f"끝내지 못한 요청 {0 if finishes else 1}개" in log and not token_file().exists()
    shop.shutdown()
    shop.server_close()
