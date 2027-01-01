"""크롬 확장의 서버 스위치가 부르는 Native Messaging 호스트. 실제 크롬 등록은 건드리지 않는다."""
import http.server
import io
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import types
from contextlib import closing
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from test_ops import ROOT

from blind_token_proxy import cli, native_host
from blind_token_proxy.keys import ConfigError
from blind_token_proxy.native_host import (
    BadMessage,
    Controller,
    check_path,
    command_of,
    create_time,
    host_manifest,
    parse_json,
    read_frame,
    wrapper_script,
    write_frame,
)

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
FIELDS = {"ok", "running", "managed", "pid", "host", "port"}
SECRETS = {
    "ADMIN_TOKEN": "secret-admin-0123456789abcdef", "AGENT_TOKEN": "secret-agent-0123456789abcdef",
    "APPROVER_TOKEN": "secret-approver-0123456789abcdef", "EXT_PAIRING_TOKEN": "secret-pairing-0123456789abcdef-0123",
    "AUDIT_HMAC_SALT": "5ec2e7" * 11,
}


def frame(body: bytes, size: int | None = None) -> bytes:
    return struct.pack("<i", len(body) if size is None else size) + body


def free_port() -> int:
    with closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """상태 폴더·크롬 폴더·레지스트리를 모두 시험용으로 바꾼다."""
    place = tmp_path / "my home"
    place.mkdir()
    for name in ("LOCALAPPDATA", "XDG_STATE_HOME", "HOME"):
        monkeypatch.setenv(name, str(place))
    for name in (*SECRETS, "ALLOWED_EXT_ID", "PROXY_HOST", "PROXY_PORT", "APPROVAL_UI_PORT", "DB_PATH", "VAULT_KEY"):
        monkeypatch.delenv(name, raising=False)
    registry = {}

    class Key:
        def __init__(self, root, path, *_):
            self.path = (root, path)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

    def delete(root, path):
        if registry.pop((root, path), None) is None:
            raise FileNotFoundError

    monkeypatch.setitem(sys.modules, "winreg", types.SimpleNamespace(
        HKEY_CURRENT_USER="HKCU", KEY_SET_VALUE=2, REG_SZ=1, CreateKeyEx=Key, DeleteKey=delete,
        SetValueEx=lambda key, name, _, kind, value: registry.__setitem__(key.path, (name, kind, value)),
    ))
    return types.SimpleNamespace(path=place, registry=registry)


@pytest.fixture(params=["저장소 repo"])
def repo(tmp_path, request):
    """공백과 한글이 든 저장소. 코드는 진짜 패키지를 그대로 부른다."""
    folder = tmp_path / "blind token proxy" / request.param
    (folder / "blind_token_proxy").mkdir(parents=True)
    package = folder / "blind_token_proxy"
    (package / "__init__.py").write_text(
        f"__path__ = [{str(ROOT / 'blind_token_proxy')!r}]\n__version__ = 'test'\n", encoding="utf-8")
    (package / "cli.py").write_text("", encoding="utf-8")  # is_repo 가 보는 표시. 위 __path__ 때문에 실행되지는 않는다
    values = {**SECRETS, "VAULT_MASTER_KEYS": json.dumps({"k1": Fernet.generate_key().decode()}), "VAULT_ACTIVE_KID": "k1",
              "ALLOWED_EXT_ID": EXT_ID, "PROXY_PORT": free_port(), "APPROVAL_UI_PORT": free_port()}
    (folder / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    os.chmod(folder / ".env", 0o600)
    return folder


@pytest.fixture
def controller(repo):
    c = Controller(str(repo))
    yield c
    c.stop()


def state_file() -> Path:
    return native_host._paths()["state"]


def save_state(**values) -> None:
    native_host._write_private(state_file(), json.dumps(values).encode())


@pytest.fixture
def stranger():
    """이 호스트가 켜지 않은 프로세스."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    yield p
    p.kill()
    p.wait()


# ---- 프레임 ----


@pytest.mark.parametrize("size", [1, 10, 13, 26, 255, 256, 2570, 4096])  # 10 = 0x0A, 2570 = 0x0A0A
def test_frame_round_trip(size):
    body = bytes(i % 251 for i in range(size))
    stream = io.BytesIO(frame(body) * 2)
    assert read_frame(stream) == read_frame(stream) == body
    assert read_frame(stream) is None


def test_reply_header_is_little_endian():
    out = io.BytesIO()
    write_frame(out, {"a": 1234})
    assert out.getvalue() == b'\x0a\x00\x00\x00{"a":1234}'


def test_frame_survives_short_reads():
    class Slow(io.BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 1))

    assert read_frame(Slow(frame(b'{"cmd":"status"}'))) == b'{"cmd":"status"}'


@pytest.mark.parametrize("size", [0, -1, -(2**31), 4097, 2**31 - 1])
def test_bad_length_refused_before_reading_body(size):
    stream = io.BytesIO(frame(b"x" * 5000, size))
    with pytest.raises(BadMessage):
        read_frame(stream)
    assert stream.tell() == 4


@pytest.mark.parametrize("data", [b"\x05", b"\x05\x00\x00", frame(b"abc", 5)])
def test_truncated_frame_refused(data):
    with pytest.raises(BadMessage):
        read_frame(io.BytesIO(data))


@pytest.mark.parametrize("body", [
    b"", b"{", b"start", b'{"cmd":"start"}x', b"\xff\xfe", b'{"cmd":"\xed\xa0\x80"}', b'\xef\xbb\xbf{"cmd":"start"}',
    b'{"cmd":"status","cmd":"start"}', b"[" * 4000,
])
def test_bad_json_refused(body):
    with pytest.raises(BadMessage):
        parse_json(body)


@pytest.mark.parametrize("message", [
    {}, {"cmd": "restart"}, {"cmd": "START"}, {"cmd": " start"}, {"cmd": ""}, {"cmd": None}, {"cmd": ["start"]},
    {"cmd": {"start": 1}}, {"cmd": "start", "args": []}, {"cmd": "start", "path": "/bin/sh"},
    {"cmd": "start", "env": {}}, {"cmd": "start", "cwd": "/"}, {"CMD": "start"}, ["start"], "start", 1, None, True,
])
def test_only_three_exact_commands(message):
    assert command_of(message) is None


def test_allowlist():
    assert [command_of({"cmd": c}) for c in ("start", "stop", "status")] == ["start", "stop", "status"]


# ---- 실제 프로세스로 말하기 ----


def talk(*bodies: bytes, cwd, env=None):
    p = subprocess.run(
        [sys.executable, "-m", "blind_token_proxy.cli", "native-host", "run"], input=b"".join(bodies), cwd=cwd,
        capture_output=True, timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT), **(env or {})},
    )
    stream, replies = io.BytesIO(p.stdout), []
    while stream.tell() < len(p.stdout):  # 프레임이 아닌 글자가 하나라도 섞이면 여기서 깨진다
        size = struct.unpack("<I", stream.read(4))[0]
        replies.append(json.loads(stream.read(size)))
    return replies, p


def test_process_speaks_only_frames(repo, tmp_path):
    native_host._write_private(native_host._paths()["install"], json.dumps({"repo_dir": str(repo)}).encode())
    bodies = [b'{"cmd":"status"}', b'{"cmd":"rm"}', b'{"cmd":"start","x":1}', b'{"cmd":"status"}']
    replies, p = talk(*map(frame, bodies), cwd=tmp_path)
    assert p.returncode == 0
    assert [r.get("error") for r in replies] == [None, "COMMAND_NOT_ALLOWED", "COMMAND_NOT_ALLOWED", None]
    assert replies[0].keys() == FIELDS and (replies[0]["running"], replies[0]["managed"]) == (False, False)


@pytest.mark.parametrize("data", [frame(b"", 0), frame(b"x", -1), frame(b"x" * 4097), frame(b"{"), frame(b"\xff")])
def test_process_stops_after_bad_message(data, tmp_path):
    replies, p = talk(data, frame(b'{"cmd":"status"}'), cwd=tmp_path)
    assert p.returncode == 1 and [r["error"] for r in replies] == ["INVALID_MESSAGE"]


def test_stray_print_does_not_reach_stdout(monkeypatch):
    out = types.SimpleNamespace(buffer=io.BytesIO(), fileno=lambda: 1)
    monkeypatch.setattr(native_host, "WINDOWS", False)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(frame(b'{"cmd":"status"}')), fileno=lambda: 0))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(native_host, "Controller", lambda: types.SimpleNamespace(status=lambda: print("경고") or {"ok": True}))
    assert native_host.run() == 0
    assert out.buffer.getvalue() == b'\x0b\x00\x00\x00{"ok":true}'


def test_windows_pipes_are_set_to_binary(monkeypatch):
    calls = []
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(setmode=lambda fd, mode: calls.append((fd, mode))))
    monkeypatch.setattr(os, "O_BINARY", 0x8000, raising=False)
    monkeypatch.setattr(native_host, "WINDOWS", True)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(), fileno=lambda: 0))
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=io.BytesIO(), fileno=lambda: 1))
    assert native_host.run() == 0 and calls == [(0, 0x8000), (1, 0x8000)]


def test_errors_carry_no_detail(monkeypatch, capsys, repo):
    native_host._write_private(native_host._paths()["install"], json.dumps({"repo_dir": str(repo)}).encode())

    def explode(self):
        raise RuntimeError(SECRETS["EXT_PAIRING_TOKEN"])

    monkeypatch.setattr(Controller, "status", explode)
    assert native_host.answer(b'{"cmd":"status"}')["error"] == "INTERNAL_ERROR"
    out = capsys.readouterr()
    assert "RuntimeError" in out.err and "secret" not in out.out + out.err


# ---- 켜고 끄기 (진짜 btp serve) ----


def test_start_twice_then_stop(controller, repo):
    first = controller.start()
    assert first.keys() == FIELDS and first["ok"] and first["running"] and first["managed"]
    second = controller.start()
    assert second == first == controller.status()
    saved = json.loads(state_file().read_text(encoding="utf-8"))
    assert saved == {"pid": first["pid"], "create_time": create_time(first["pid"]), "repo_dir": str(repo), "port": first["port"]}
    assert repo not in state_file().parents and ROOT not in state_file().parents
    stopped = controller.stop()
    assert (stopped["ok"], stopped["running"], stopped["managed"], stopped["pid"]) == (True, False, False, None)
    assert create_time(first["pid"]) is None and not state_file().exists()
    assert controller.stop() == stopped  # 이미 꺼져 있으면 그대로 성공
    texts = json.dumps([first, stopped]) + native_host._paths()["log"].read_text(encoding="utf-8") + json.dumps(saved)
    for secret in (*SECRETS.values(), json.loads((repo / ".env").read_text("utf-8").split("VAULT_MASTER_KEYS=")[1].splitlines()[0])["k1"]):
        assert secret not in texts


def test_parallel_start_launches_once(controller, monkeypatch):
    spawned, original = [], Controller._spawn
    monkeypatch.setattr(Controller, "_spawn", lambda self: spawned.append(1) or original(self))
    results = []
    threads = [threading.Thread(target=lambda: results.append(controller.start())) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(spawned) == 1 and len({r["pid"] for r in results}) == 1 and all(r["running"] for r in results)


def test_spawn_arguments_are_fixed(controller, repo, monkeypatch):
    seen = {}

    def popen(args, **options):
        seen.update(options, args=args)
        raise OSError

    save_state()  # 로그를 둘 폴더를 만든다
    monkeypatch.setattr(native_host.subprocess, "Popen", popen)
    with pytest.raises(OSError):
        controller._spawn()
    assert seen["args"] == [sys.executable, "-m", "blind_token_proxy.cli", "serve"]
    assert seen["cwd"] == repo and seen["env"]["PYTHONUTF8"] == "1" and not seen.get("shell")
    assert seen["stdin"] == seen["stdout"] == subprocess.DEVNULL
    if os.name == "nt":
        assert seen["creationflags"] & subprocess.CREATE_NO_WINDOW
    else:
        assert seen["start_new_session"] is True


def test_server_that_cannot_start_is_reported(controller, repo):
    (repo / ".env").write_text(f"PROXY_PORT={controller._port}\n", encoding="utf-8")
    r = controller.start()
    assert (r["ok"], r["running"], r["managed"], r["error"]) == (False, False, False, "START_FAILED")
    assert not state_file().exists()
    (repo / ".env").unlink()
    assert controller.start()["error"] == "ENV_MISSING"


@pytest.mark.parametrize("error", [OSError, TypeError])
@pytest.mark.parametrize("name, started", [("native_host.json", 1), ("shutdown.token", 0)])
def test_server_is_not_left_running_when_state_cannot_be_saved(controller, monkeypatch, error, name, started):
    children, original, write = [], Controller._spawn, native_host._write_private

    def spawn(self):
        children.append(original(self))
        return children[-1]

    def fail(path, *a, **kw):
        if path.name == name:
            raise error
        return write(path, *a, **kw)

    monkeypatch.setattr(Controller, "_spawn", spawn)
    monkeypatch.setattr(native_host, "_write_private", fail)
    assert controller.start()["error"] == "START_FAILED"
    assert len(children) == started and all(c.poll() is not None for c in children)
    assert native_host.read_shutdown_token() is None


def test_log_keeps_earlier_lines(controller):
    log = native_host._paths()["log"]
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("지난번 기록\n" * 50, encoding="utf-8")
    assert controller.start()["running"] and controller.stop()["ok"]
    assert log.read_text(encoding="utf-8").startswith("지난번 기록\n" * 50)


def serve_http(port, body):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.parametrize("body", [
    b'{"ok": true}', b"hello", b'{"service":"other","ok":true}', b'["blind-token-proxy"]',
    b'{"service":"blind-token-proxy","ok":1}', b'{"service":"blind-token-proxy"}',
])
def test_other_program_on_port_is_not_running(controller, body):
    server = serve_http(controller._port, body)
    try:
        for r, ok in ((controller.status(), True), (controller.start(), False)):
            assert (r["ok"], r["running"], r["managed"], r["error"]) == (ok, False, False, "PORT_IN_USE")
        assert not state_file().exists()
    finally:
        server.shutdown()
        server.server_close()


def test_server_started_elsewhere_is_left_alone(controller):
    server = serve_http(controller._port, b'{"ok":true,"service":"blind-token-proxy"}')
    try:
        for r in (controller.status(), controller.start()):
            assert (r["ok"], r["running"], r["managed"], r["pid"]) == (True, True, False, None)
        r = controller.stop()
        assert (r["ok"], r["running"], r["error"]) == (False, True, "NOT_MANAGED")
    finally:
        server.shutdown()
        server.server_close()


def test_healthz_names_the_service(client):
    assert client.http.get("/healthz").json() == {"ok": True, "service": "blind-token-proxy", "unknown_payments": 0}


# ---- 남의 프로세스는 끄지 않는다 ----


def test_reused_pid_is_not_killed(controller, stranger):
    save_state(pid=stranger.pid, create_time="1", repo_dir="x", port=controller._port)
    assert controller.status()["managed"] is False
    r = controller.stop()
    assert (r["ok"], r["error"]) == (False, "PID_MISMATCH")
    assert stranger.poll() is None
    assert native_host.terminate(stranger.pid, "1")
    with pytest.raises(subprocess.TimeoutExpired):  # 신호를 받았다면 이 안에 끝난다
        stranger.wait(0.5)


@pytest.mark.parametrize("change", [
    {"pid": 0}, {"pid": -1}, {"pid": 1}, {"pid": "12"}, {"pid": True}, {"create_time": None}, {"port": 0}, {"port": "x"},
])
def test_damaged_state_is_ignored(controller, change):
    save_state(**{"pid": os.getpid(), "create_time": create_time(os.getpid()), "port": controller._port, **change})
    assert controller.status()["managed"] is False and controller.stop()["ok"]


def test_create_time_identifies_process(stranger):
    assert create_time(stranger.pid) == create_time(stranger.pid) != create_time(os.getpid())
    assert native_host.terminate(stranger.pid, create_time(stranger.pid))
    stranger.wait(5)
    assert create_time(stranger.pid) is None


# ---- 설치 ----


def test_manifest_has_exactly_one_origin():
    m = host_manifest(EXT_ID, "/x/native_host.sh")
    assert m["allowed_origins"] == [f"chrome-extension://{EXT_ID}/"] and m["type"] == "stdio"
    assert m["name"] == "com.blindtokenproxy.host" and "*" not in json.dumps(m)


@pytest.mark.parametrize("bad", ["", "*", "a" * 31, "a" * 33, "q" * 32, EXT_ID.upper(), EXT_ID + "\n",
                                 f"chrome-extension://{EXT_ID}/", EXT_ID[:31] + "ａ"])
def test_bad_extension_id_refused(bad, home, capsys):
    with pytest.raises(ConfigError):
        host_manifest(bad, "/x")
    assert cli.main(["native-host", "install", "--ext-id", bad]) != 0
    assert list(home.path.iterdir()) == [] and home.registry == {}


PY, REPO = r"C:\Program Files\Python 3.13\python.exe", r"C:\Users\me\blind token proxy\repo"


def test_windows_wrapper():
    lines = wrapper_script(PY, REPO, True).decode("ascii").split("\r\n")
    assert lines == [
        "@echo off", "setlocal DisableDelayedExpansion", "set PYTHONUTF8=1", "set PYTHONIOENCODING=utf-8",
        f'cd /d "{REPO}"', "if errorlevel 1 exit /b 1",
        f'"{PY}" -m blind_token_proxy.cli native-host run', "",
    ]
    korean = wrapper_script(PY, r"C:\Users\홍길동\내 저장소", True)
    assert korean.index(b"65001 >nul") < korean.index("홍길동".encode())


@pytest.mark.parametrize("char", list('&|^%!"<>*?\r\n\0\t') + ["\x85", "\u2028"])
def test_unsafe_windows_path_refused(char):
    for args in ((PY, rf"C:\a{char}b"), (rf"C:\a{char}b\python.exe", REPO)):
        with pytest.raises(ConfigError) as e:
            wrapper_script(*args, True)
        assert "a" + char not in str(e.value)


@pytest.mark.parametrize("path", ["repo", r"..\repo", r"C:repo", r"\repo", r"\\server\share", "//server/share"])
def test_relative_or_network_windows_path_refused(path):
    with pytest.raises(ConfigError):
        check_path(path, True)


def test_posix_wrapper_refuses_control_characters_and_quotes_the_rest():
    for bad in ("/a\nb", "/a\0b", "repo", "./repo"):
        with pytest.raises(ConfigError):
            wrapper_script("/usr/bin/python3", bad, False)
    assert b"cd '/a b/$(id)' || exit 1" in wrapper_script("/usr/bin/python3", "/a b/$(id)", False)


@pytest.mark.skipif(os.name == "nt", reason="POSIX 셸")
@pytest.mark.parametrize("name", ["with space", "$(touch hacked)", "it's `id`;\"x\"", "한글 폴더"])
def test_posix_wrapper_runs_from_any_cwd(tmp_path, name):
    folder = tmp_path / name
    folder.mkdir()
    fake = folder / "python"
    fake.write_text('#!/bin/sh\npwd\necho "$@|$PYTHONUTF8"\n')
    fake.chmod(0o700)
    script = tmp_path / "w.sh"
    script.write_bytes(wrapper_script(str(fake), str(folder), False))
    script.chmod(0o700)
    out = subprocess.run([script, "chrome-extension://x/"], cwd="/", capture_output=True, text=True, timeout=10)
    assert out.stdout == f"{folder}\n-m blind_token_proxy.cli native-host run|1\n"
    assert not list(tmp_path.glob("**/hacked"))


@pytest.mark.parametrize("repo", ["my repo", "저장소 repo"], indirect=True, ids=["space", "korean"])
def test_install_run_uninstall(repo, home, tmp_path, monkeypatch):
    """설치한 래퍼를 크롬처럼 엉뚱한 폴더에서 띄워 켜고 끈다."""
    path = native_host.install(EXT_ID, repo)
    m = json.loads(path.read_text(encoding="utf-8"))
    assert m["allowed_origins"] == [f"chrome-extension://{EXT_ID}/"]
    if os.name == "nt":
        assert home.registry == {("HKCU", native_host.REGISTRY_KEY): ("", 1, str(path))}
    command = ["cmd", "/d", "/c", m["path"]] if os.name == "nt" else [m["path"]]
    data = frame(b'{"cmd":"start"}') + frame(b'{"cmd":"status"}')
    with monkeypatch.context() as m2:  # 크롬이 물려주는 환경은 터미널과 다르다
        m2.delenv("XDG_STATE_HOME")
        env = dict(os.environ)
    p = subprocess.run([*command, f"chrome-extension://{EXT_ID}/"], input=data, cwd=tmp_path, capture_output=True,
                       timeout=60, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    size = struct.unpack("<I", p.stdout[:4])[0]
    first = json.loads(p.stdout[4:4 + size])
    assert first["running"] and first["managed"], (first, p.stderr)
    assert json.loads(p.stdout[8 + size:]) == first
    assert create_time(first["pid"])  # 호스트가 끝나도 서버는 남는다
    assert native_host.uninstall() is True
    assert create_time(first["pid"]) is None and home.registry == {}
    assert [f for f in home.path.rglob("*") if f.is_file()] == []
    assert native_host.uninstall() is False


def test_registry_is_current_user_only(monkeypatch, home, repo):
    monkeypatch.setattr(native_host, "WINDOWS", True)
    monkeypatch.setattr(native_host, "check_path", lambda text, windows: text)
    path = native_host.install(EXT_ID, repo)
    assert home.registry == {
        ("HKCU", r"Software\Google\Chrome\NativeMessagingHosts\com.blindtokenproxy.host"): ("", 1, str(path))}


def test_install_refusals(repo, tmp_path, monkeypatch):
    with pytest.raises(ConfigError):
        native_host.install("b" * 32, repo)  # .env 의 확장 ID 와 다르다
    with pytest.raises(ConfigError):
        native_host.install(EXT_ID, tmp_path)
    monkeypatch.setattr(native_host, "WINDOWS", True)
    monkeypatch.setattr(sys, "base_prefix", r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.13")
    with pytest.raises(ConfigError, match="Store"):
        native_host.install(EXT_ID, repo)


@pytest.mark.skipif(os.name == "nt", reason="POSIX 권한")
def test_files_are_private(repo):
    native_host.install(EXT_ID, repo)
    paths = native_host._paths()
    assert {k: paths[k].stat().st_mode & 0o777 for k in ("install", "wrapper", "manifest")} == {
        "install": 0o600, "wrapper": 0o700, "manifest": 0o600}


def test_no_shell_and_no_new_dependency():
    source = (ROOT / "blind_token_proxy" / "native_host.py").read_text(encoding="utf-8")
    assert "shell=True" not in source and "psutil" not in source + (ROOT / "pyproject.toml").read_text(encoding="utf-8")
