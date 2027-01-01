"""크롬 확장의 ON/OFF 스위치로 `btp serve` 를 켜고 끄는 Native Messaging 호스트.

받는 말은 {"cmd": "start"}, {"cmd": "stop"}, {"cmd": "status"} 셋뿐이고, 실행하는 명령·폴더·인자는 여기 고정돼 있다.
끌 수 있는 것은 스스로 켠 프로세스뿐이다(PID 와 프로세스 생성 시각이 모두 같을 때).
stdout 은 크롬과 주고받는 프레임 전용이다. 답에는 상태 정보만 넣고 설정값·비밀값·예외 문장은 넣지 않는다.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import secrets
import shlex
import signal
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, BinaryIO

from .config import load_env
from .keys import ConfigError
from .lifecycle import DRAIN_SECONDS, PAYMENT_DRAIN_SECONDS, SHUTDOWN_PATH
from .server import SERVICE

HOST_NAME = "com.blindtokenproxy.host"
REGISTRY_KEY = rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"
MAX_MESSAGE = 4096
COMMANDS = ("start", "stop", "status")
START_SECONDS, STOP_SECONDS, LOCK_SECONDS = 15.0, 5.0, 25.0
MAX_LOG = 1024 * 1024
WINDOWS = os.name == "nt"
_EXT_ID = re.compile(r"[a-p]{32}")


class BadMessage(Exception):
    """크롬이 보낸 것이 약속과 다르다. 내용을 담지 않는다."""


class Busy(Exception):
    pass


# ---- 프레임: 4바이트 리틀 엔디언 길이 + UTF-8 JSON ----


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_frame(stream: BinaryIO) -> bytes | None:
    """한 메시지의 본문. 메시지 사이에서 끝났으면 None."""
    header = _read_exact(stream, 4)
    if not header:
        return None
    size = struct.unpack("<i", header)[0] if len(header) == 4 else 0
    if not 0 < size <= MAX_MESSAGE:  # 본문을 읽기 전에 거부한다
        raise BadMessage
    body = _read_exact(stream, size)
    if len(body) != size:
        raise BadMessage
    return body


def write_frame(stream: BinaryIO, message: dict[str, Any]) -> None:
    body = json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    stream.write(struct.pack("<I", len(body)) + body)
    stream.flush()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)


def parse_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise BadMessage from None


def command_of(message: Any) -> str | None:
    """정확히 {"cmd": 셋 중 하나} 일 때만 그 명령. 필드가 하나라도 더 있으면 거부한다."""
    if type(message) is dict and message.keys() == {"cmd"} and message["cmd"] in COMMANDS:
        return message["cmd"]
    return None


def _reply(ok: bool, running: bool | None = None, managed: bool | None = None, pid: int | None = None,
           host: str | None = None, port: int | None = None, error: str | None = None) -> dict[str, Any]:
    """응답에 넣을 수 있는 것은 이 칸들뿐이다."""
    out = {"ok": ok, "running": running, "managed": managed, "pid": pid, "host": host, "port": port}
    return out if error is None else {**out, "error": error}


# ---- 파일 위치 ----


def state_dir() -> Path:
    """이 사용자만의 폴더. 저장소 안에는 아무것도 두지 않는다."""
    if WINDOWS:
        base = os.environ.get("LOCALAPPDATA")
    else:
        base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    if not base or not Path(base).is_absolute():
        raise ConfigError("사용자 상태 폴더(LOCALAPPDATA 또는 XDG_STATE_HOME)를 찾지 못했습니다.")
    return Path(base) / "blind-token-proxy"


def _paths() -> dict[str, Path]:
    base, name = state_dir(), f"{HOST_NAME}.json"
    if WINDOWS:
        manifest = base / name
    elif sys.platform == "darwin":
        manifest = Path.home() / "Library/Application Support/Google/Chrome/NativeMessagingHosts" / name
    else:
        manifest = Path.home() / ".config/google-chrome/NativeMessagingHosts" / name
    return {
        "state": base / "native_host.json", "install": base / "native_host_install.json",
        "lock": base / "native_host.lock", "token": base / "shutdown.token",
        "acl_warning": base / "shutdown.token.acl-warning", "log": base / "server.log",
        "wrapper": base / ("native_host.bat" if WINDOWS else "native_host.sh"), "manifest": manifest,
    }


def _write_private(path: Path, data: bytes, mode: int = 0o600, protect: Callable[[Path], object] | None = None) -> None:
    """다 쓴 뒤에 한 번에 바꿔 끼운다. 반쯤 쓴 파일이 보이지 않는다. protect 는 내용을 쓰기 전에 부른다."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        temporary.touch(mode, exist_ok=False)  # 내용을 쓰기 전에 권한부터 정한다
        if protect:
            protect(temporary)
        temporary.write_bytes(data)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _only_me(path: Path) -> bool:
    """Windows 에서 파일을 지금 사용자만 읽고 쓰게 한다. 다른 OS 는 만들 때의 0600 으로 충분하다."""
    if not WINDOWS:
        return True
    tools = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32"
    options: dict[str, Any] = {"stdin": subprocess.DEVNULL, "capture_output": True, "timeout": 5,
                               "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    try:
        # 이름은 언어와 도메인에 따라 달라지므로 SID 로 적는다.
        who = subprocess.run([str(tools / "whoami.exe"), "/user", "/fo", "csv", "/nh"], **options)
        sid = re.search(rb"S-1-[0-9\-]{3,180}", who.stdout)
        if who.returncode or sid is None:
            return False
        grant = f"*{sid[0].decode('ascii')}:F"
        done = subprocess.run([str(tools / "icacls.exe"), str(path), "/inheritance:r", "/grant:r", grant], **options)
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def write_shutdown_token(token: str) -> bool:
    """종료 토큰을 남긴다. 권한을 좁히지 못해도 켜는 것은 막지 않고, 로그와 btp doctor 로 알린다."""
    paths, narrowed = _paths(), []

    def protect(path: Path) -> None:
        try:
            narrowed.append(_only_me(path))
        except Exception:  # 무엇이 잘못돼도 서버를 켜는 일은 막지 않는다
            narrowed.append(False)

    _write_private(paths["token"], token.encode("ascii"), protect=protect)
    with contextlib.suppress(OSError):
        if narrowed[0]:
            paths["acl_warning"].unlink(missing_ok=True)
        else:
            _write_private(paths["acl_warning"], b"")
            with paths["log"].open("a", encoding="utf-8") as log:
                log.write("경고: shutdown.token 을 내 계정 전용으로 바꾸지 못했습니다. btp doctor 를 보세요.\n")
    return narrowed[0]


def payment_drain(env: Mapping[str, str]) -> float:
    """서버가 결제를 기다려 주는 시간. 잘못된 값이면 서버가 켜지지 않으므로 기본값으로 본다."""
    value = env.get("PAYMENT_DRAIN_SECONDS") or ""
    return int(value) if re.fullmatch(r"[0-9]{1,3}", value) else PAYMENT_DRAIN_SECONDS


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


@contextlib.contextmanager
def _lock(path: Path) -> Iterator[None]:
    """스위치를 빠르게 여러 번 눌러도 한 번에 하나씩 처리한다. 프로세스가 죽으면 OS 가 푼다."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("a+b") as f:
        deadline = time.monotonic() + LOCK_SECONDS
        while True:
            try:
                if WINDOWS:
                    import msvcrt

                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise Busy from None
                time.sleep(0.1)
        try:
            yield
        finally:
            if WINDOWS:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


# ---- 프로세스: PID 는 재사용되므로 생성 시각과 함께 본다 ----


if WINDOWS:
    import ctypes
    from ctypes import wintypes

    _QUERY, _TERMINATE, _SYNCHRONIZE, _STILL_ACTIVE = 0x1000, 0x0001, 0x00100000, 259
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _kernel.OpenProcess.restype = wintypes.HANDLE  # 정하지 않으면 64비트 핸들이 잘린다
    _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel.GetProcessTimes.argtypes = (wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4)
    _kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    _kernel.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)

    @contextlib.contextmanager
    def _process(pid: int, access: int) -> Iterator[Any]:
        handle = _kernel.OpenProcess(access, False, pid)
        try:
            yield handle
        finally:
            if handle:
                _kernel.CloseHandle(handle)

    def _handle_time(handle: Any) -> str | None:
        code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not handle or not _kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
            return None
        if not _kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
            return None
        return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)


def create_time(pid: int) -> str | None:
    """살아 있는 프로세스의 생성 시각. 없거나 끝났으면 None."""
    if WINDOWS:
        with _process(pid, _QUERY) as handle:
            return _handle_time(handle)
    if sys.platform == "linux":
        try:
            # 이름 칸에 공백이나 괄호가 들 수 있어 마지막 ')' 뒤부터 센다.
            fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()
            boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        except OSError:
            return None
        return None if fields[0] in ("Z", "X") else f"{boot}:{fields[19]}"
    done = subprocess.run(["/bin/ps", "-o", "stat=,lstart=", "-p", str(pid)], stdin=subprocess.DEVNULL,
                          capture_output=True, encoding="utf-8", env={"LC_ALL": "C"}, timeout=5)
    state, _, started = done.stdout.strip().partition(" ")
    return started.strip() or None if state and state[0] != "Z" else None


def terminate(pid: int, created: str) -> bool:
    """pid 가 아직 그 프로세스일 때만 끝낸다. 끝난 것을 확인하면 True."""
    if WINDOWS:
        # 핸들 하나로 확인하고 끝내므로 그 사이에 PID 가 다른 프로세스로 바뀔 수 없다.
        with _process(pid, _QUERY | _TERMINATE | _SYNCHRONIZE) as handle:
            if _handle_time(handle) != created:
                return create_time(pid) != created
            _kernel.TerminateProcess(handle, 1)
            return _kernel.WaitForSingleObject(handle, int(STOP_SECONDS * 1000)) == 0
    for number in (signal.SIGTERM, signal.SIGKILL):
        if create_time(pid) != created:
            return True
        try:
            os.kill(pid, number)
        except ProcessLookupError:
            return True
        deadline = time.monotonic() + STOP_SECONDS
        while time.monotonic() < deadline:
            if create_time(pid) != created:
                return True
            time.sleep(0.05)
    return False


# ---- 서버 상태 ----


def probe(host: str, port: int) -> str:
    """ours: blind-token-proxy 가 답함 / stopping: 그것이 종료되는 중 / other: 다른 프로그램의 포트 / free: 아무도 없음"""
    connection = http.client.HTTPConnection(host, port, timeout=1)  # 환경변수 프록시를 쓰지 않는다
    try:
        connection.request("GET", "/healthz")
        response = connection.getresponse()
        data = json.loads(response.read(1024))
        if response.status == 200 and type(data) is dict and data.get("service") == SERVICE and data.get("ok") is True:
            return "stopping" if data.get("shutting_down") is True else "ours"
        return "other"
    except ConnectionRefusedError:
        return "free"
    except (OSError, ValueError, http.client.HTTPException):
        # 답이 이상하거나 늦다. 누가 듣고 있기는 한지 본다.
        try:
            socket.create_connection((host, port), timeout=1).close()
            return "other"
        except OSError:
            return "free"
    finally:
        connection.close()


def read_shutdown_token() -> str | None:
    try:
        token = _paths()["token"].read_text(encoding="ascii")
    except (OSError, ValueError):
        return None
    return token if re.fullmatch(r"[A-Za-z0-9_\-]{43}", token) else None


def clear_shutdown_token(token: str) -> None:
    """서버가 끝나면서 부른다. 그 사이 새로 켠 서버의 토큰이면 두고 간다."""
    with contextlib.suppress(OSError, ConfigError):
        if read_shutdown_token() == token:
            _paths()["token"].unlink(missing_ok=True)


def ask_shutdown(host: str, port: int) -> bool:
    """저장해 둔 토큰으로 스스로 끝내 달라고 한다. 받아들였으면 True."""
    token = read_shutdown_token()
    if token is None or probe(host, port) not in ("ours", "stopping"):  # 다른 프로그램에는 토큰을 보내지 않는다
        return False
    connection = http.client.HTTPConnection(host, port, timeout=3)
    try:
        connection.request("POST", SHUTDOWN_PATH, headers={"X-BTP-Shutdown-Token": token, "Content-Length": "0"})
        return connection.getresponse().status == 202
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def shut_down(host: str, port: int, pid: int | None, created: str | None, drain: float) -> bool:
    """먼저 부탁하고, 안 되면 PID 와 생성 시각을 다시 확인한 뒤 강제로 끝낸다. 끝난 것을 확인하면 True."""
    if ask_shutdown(host, port):
        # 결제가 없으면 5초 안에 끝난다. 결제 중이면 서버가 기다리는 만큼 여기서도 기다려, 중간에 죽이지 않는다.
        deadline = time.monotonic() + max(DRAIN_SECONDS, drain) + 4
        while time.monotonic() < deadline:
            if (pid is None or create_time(pid) != created) and probe(host, port) not in ("ours", "stopping"):
                return True
            time.sleep(0.1)
    return pid is None or created is None or terminate(pid, created)


@dataclass(frozen=True)
class Managed:
    pid: int
    create_time: str
    port: int

    @property
    def alive(self) -> bool:
        return create_time(self.pid) == self.create_time


class Controller:
    def __init__(self, repo_dir: str | None = None):
        self._paths = _paths()
        if repo_dir is None:
            saved = _read_json(self._paths["install"])
            repo_dir = saved.get("repo_dir") if isinstance(saved, dict) else None
        if not isinstance(repo_dir, str) or not is_repo(Path(repo_dir)):
            raise ConfigError("REPO_NOT_FOUND")
        self._repo = Path(repo_dir)
        env = load_env(self._repo / ".env")
        bind, port = env.get("PROXY_HOST") or "127.0.0.1", env.get("PROXY_PORT") or "8000"
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
            raise ConfigError("CONFIG_ERROR")
        self._host, self._port = "::1" if bind == "::1" else "127.0.0.1", int(port)
        self._drain = payment_drain(env)
        self._shutdown_token = ""

    def _load(self) -> Managed | None:
        data = _read_json(self._paths["state"])
        if not isinstance(data, dict):
            return None
        pid, created, port = data.get("pid"), data.get("create_time"), data.get("port")
        if type(pid) is not int or pid <= 1 or not isinstance(created, str) or type(port) is not int or not 0 < port < 65536:
            return None
        return Managed(pid, created, port)

    def _forget(self) -> None:
        """끝난 서버의 상태와 종료 토큰을 지운다."""
        for name in ("state", "token"):
            self._paths[name].unlink(missing_ok=True)

    def status(self, error: str | None = None) -> dict[str, Any]:
        state = self._load()
        mine = state if state and state.alive else None
        port = mine.port if mine else self._port
        found = probe(self._host, port)
        if error is None and found == "other" and mine is None:
            error = "PORT_IN_USE"
        return _reply(error in (None, "PORT_IN_USE"), found in ("ours", "stopping"), mine is not None, mine.pid if mine else None,
                      self._host, port, error)

    def start(self) -> dict[str, Any]:
        with _lock(self._paths["lock"]):
            deadline = time.monotonic() + max(DRAIN_SECONDS, self._drain) + 4
            while probe(self._host, self._port) == "stopping" and time.monotonic() < deadline:
                time.sleep(0.1)  # 유휴 종료가 막 시작됐다. 곧 꺼질 서버를 켜져 있다고 답하지 않는다
            now = self.status()
            if now["running"]:
                return now  # 누가 켰든 이미 켜져 있으면 또 켜지 않는다
            if now["managed"]:  # 켜는 중이었거나 답이 없다. 하나 더 띄우지 않고 기다려 본다
                return self._wait(None)
            if now.get("error"):
                return {**now, "ok": False}
            if not (self._repo / ".env").is_file():
                return self.status("ENV_MISSING")
            self._shutdown_token = secrets.token_urlsafe(32)  # 켤 때마다 새로 만든다
            try:
                # 띄우기 전에 적는다. 적지 못하면 나중에 끌 수 없으므로 켜지 않는다. 띄운 뒤에는 로그를 건드리지
                # 않는다. Windows 에서는 두 프로그램이 같은 로그에 이어 쓰면 서로 덮어쓴다.
                self._trim_log()
                write_shutdown_token(self._shutdown_token)
                child = self._spawn()
            except Exception:
                self._forget()
                return self.status("START_FAILED")
            created = create_time(child.pid)
            if created is None:
                child.kill()
                child.wait(STOP_SECONDS)
                self._forget()
                return self.status("START_FAILED")
            try:
                _write_private(self._paths["state"], json.dumps({
                    "pid": child.pid, "create_time": created, "repo_dir": str(self._repo), "port": self._port,
                }).encode())
            except Exception:
                child.kill()
                child.wait(STOP_SECONDS)
                self._forget()
                return self.status("START_FAILED")
            return self._wait(child)

    def _trim_log(self) -> None:
        log = self._paths["log"]
        if log.exists() and log.stat().st_size > MAX_LOG:
            log.unlink()

    def _spawn(self) -> subprocess.Popen:
        log = self._paths["log"]
        flags: dict[str, Any] = {"start_new_session": True}
        attempts = [flags]
        if WINDOWS:
            base = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
            # 크롬이 호스트를 작업 개체로 묶었다면 벗어난다. 허용되지 않는 환경이면 그냥 띄운다.
            attempts = [{"creationflags": base | subprocess.CREATE_BREAKAWAY_FROM_JOB}, {"creationflags": base}]
        fd = os.open(log, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.lseek(fd, 0, os.SEEK_END)  # Windows 에서 자식은 O_APPEND 를 물려받지 못해, 그대로 두면 처음부터 덮어쓴다
            for number, options in enumerate(attempts, 1):
                try:
                    return subprocess.Popen(
                        [sys.executable, "-m", "blind_token_proxy.cli", "serve"], cwd=self._repo,
                        env={**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
                             "BTP_SHUTDOWN_TOKEN": self._shutdown_token},
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=fd, close_fds=True, **options,
                    )
                except OSError:
                    if number == len(attempts):
                        raise
            raise AssertionError("unreachable")
        finally:
            os.close(fd)

    def _wait(self, child: subprocess.Popen | None) -> dict[str, Any]:
        deadline = time.monotonic() + START_SECONDS
        while True:
            state = self._load()
            if state is None or (child is not None and child.poll() is not None) or not state.alive:
                self._forget()
                return self.status("START_FAILED")
            if probe(self._host, state.port) == "ours":
                return self.status()
            if time.monotonic() > deadline:
                return self.status("START_TIMEOUT")
            time.sleep(0.2)

    def stop(self) -> dict[str, Any]:
        with _lock(self._paths["lock"]):
            state = self._load()
            current = create_time(state.pid) if state else None
            if state is not None and current is not None and current != state.create_time:
                self._forget()  # 내가 켠 프로세스는 이미 없고 PID 만 다른 프로그램이 쓰고 있다
                return self.status("PID_MISMATCH")
            # 팝업을 닫았다 열면 이 호스트는 켤 때와 다른 프로세스다. 필요한 것은 모두 파일에서 읽는다.
            if not shut_down(self._host, state.port if state else self._port, state.pid if current else None, current,
                             self._drain):
                return self.status("STOP_FAILED")
            self._forget()
            deadline = time.monotonic() + STOP_SECONDS
            while state is not None and probe(self._host, state.port) == "ours" and time.monotonic() < deadline:
                time.sleep(0.1)  # Windows venv 의 python.exe 는 진짜 파이썬을 자식으로 두어 포트가 조금 늦게 닫힌다
            now = self.status()
            return self.status("NOT_MANAGED") if now["running"] else now


def answer(body: bytes) -> dict[str, Any]:
    command = command_of(parse_json(body))
    if command is None:
        return _reply(False, error="COMMAND_NOT_ALLOWED")
    try:
        return getattr(Controller(), command)()
    except ConfigError as e:
        return _reply(False, error=str(e) if str(e) in ("REPO_NOT_FOUND", "CONFIG_ERROR") else "CONFIG_ERROR")
    except Busy:
        return _reply(False, error="BUSY")
    except Exception as e:  # 예외 문장에는 경로나 설정값이 있을 수 있어 종류만 남긴다
        print(f"native host: {type(e).__name__}", file=sys.stderr)
        return _reply(False, error="INTERNAL_ERROR")


def run() -> int:
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    if WINDOWS:  # 텍스트 모드면 길이 10(0x0A)이 0x0D 0x0A 로 바뀌어 프레임이 깨진다
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    with contextlib.redirect_stdout(sys.stderr):  # 누가 print 를 불러도 프레임 사이에 끼지 않게 한다
        while True:
            try:
                body = read_frame(source)
                if body is None:
                    return 0
                reply = answer(body)
            except BadMessage:
                write_frame(sink, _reply(False, error="INVALID_MESSAGE"))
                return 1
            write_frame(sink, reply)


# ---- 설치 ----


def is_repo(path: Path) -> bool:
    return path.is_absolute() and (path / "blind_token_proxy" / "cli.py").is_file()


def check_path(text: str, windows: bool) -> str:
    """래퍼 스크립트에 적어도 되는 절대경로인가. 따옴표로 묶어도 뜻이 바뀌는 글자가 있으면 거부한다."""
    absolute = (PureWindowsPath(text) if windows else PurePosixPath(text)).is_absolute()
    bad = re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", text) or (windows and re.search(r'[&|^%!"<>*?]', text))
    if not absolute or bad or (windows and text.startswith(("\\\\", "//"))):  # cmd 의 cd 는 네트워크 경로로 가지 못한다
        raise ConfigError("저장소나 파이썬 경로에 쓸 수 없는 글자가 있거나 지원하지 않는 경로입니다. 다른 폴더로 옮긴 뒤 다시 하세요.")
    return text


def wrapper_script(python: str, repo_dir: str, windows: bool, state_base: str = "") -> bytes:
    """크롬은 아무 폴더에서나 이것을 부른다. 저장된 폴더로 옮긴 뒤 호스트만 실행하고, 받은 인자는 넘기지 않는다."""
    python, repo_dir = check_path(python, windows), check_path(repo_dir, windows)
    if not windows:
        # 크롬이 물려주는 환경은 터미널과 다를 수 있어, 등록할 때의 상태 폴더를 적어 둔다.
        state = f"export XDG_STATE_HOME={shlex.quote(check_path(state_base, False))}\n" if state_base else ""
        return (f"#!/bin/sh\n{state}cd {shlex.quote(repo_dir)} || exit 1\nexport PYTHONUTF8=1 PYTHONIOENCODING=utf-8\n"
                f"exec {shlex.quote(python)} -m blind_token_proxy.cli native-host run\n").encode()
    lines = ["@echo off", "setlocal DisableDelayedExpansion"]
    if not (python + repo_dir).isascii():  # 이 줄 뒤부터 cmd 가 파일을 UTF-8 로 읽는다
        lines.append(r'"%SystemRoot%\System32\chcp.com" 65001 >nul')
    lines += ["set PYTHONUTF8=1", "set PYTHONIOENCODING=utf-8", f'cd /d "{repo_dir}"', "if errorlevel 1 exit /b 1",
              f'"{python}" -m blind_token_proxy.cli native-host run']
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def host_manifest(ext_id: str, wrapper: str) -> dict[str, Any]:
    if not _EXT_ID.fullmatch(ext_id):
        raise ConfigError("확장 ID 는 소문자 a~p 32자여야 합니다. 확장 팝업에 보이는 ID 를 그대로 넣으세요.")
    return {
        "name": HOST_NAME, "description": "blind-token-proxy ON/OFF", "path": wrapper, "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext_id}/"],
    }


def install(ext_id: str, repo_dir: Path | None = None) -> Path:
    if WINDOWS and "\\windowsapps\\" in sys.base_prefix.lower():  # 쓰는 파일과 레지스트리가 크롬에는 보이지 않는다
        raise ConfigError("Microsoft Store 판 파이썬으로는 등록할 수 없습니다. python.org 판으로 가상환경을 다시 만드세요.")
    paths = _paths()
    manifest = host_manifest(ext_id, check_path(str(paths["wrapper"]), WINDOWS))
    repo = (repo_dir or Path(__file__).parent.parent).resolve()
    if not is_repo(repo):
        raise ConfigError("blind-token-proxy 저장소 폴더를 찾지 못했습니다. 저장소에서 pip install -e . 한 뒤 다시 하세요.")
    allowed = load_env(repo / ".env").get("ALLOWED_EXT_ID")
    if allowed and allowed != ext_id:
        raise ConfigError(".env 의 ALLOWED_EXT_ID 와 다른 확장 ID 입니다. 확장 팝업의 ID 를 확인하세요.")
    script = wrapper_script(sys.executable, str(repo), WINDOWS, str(paths["state"].parent.parent))
    _write_private(paths["install"], json.dumps({"repo_dir": str(repo)}).encode())
    _write_private(paths["wrapper"], script, 0o700)
    _write_private(paths["manifest"], json.dumps(manifest, indent=2).encode())
    if WINDOWS:  # 관리자 권한이 필요 없는, 이 사용자만의 등록
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, REGISTRY_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(paths["manifest"]))
    return paths["manifest"]


def uninstall() -> bool:
    """등록과 만든 파일을 지운다. 스위치로 켠 서버가 있으면 먼저 끈다(지우고 나면 끌 방법이 없다)."""
    paths = _paths()
    data, stopped = _read_json(paths["state"]), False
    if isinstance(data, dict) and type(data.get("pid")) is int and create_time(data["pid"]) == data.get("create_time"):
        port = data.get("port")
        repo = (_read_json(paths["install"]) or {}).get("repo_dir")
        env = load_env(Path(repo) / ".env") if isinstance(repo, str) else {}
        stopped = shut_down("127.0.0.1", port if type(port) is int and 0 < port < 65536 else 8000,
                            data["pid"], data["create_time"], payment_drain(env))
        if not stopped:
            raise ConfigError("스위치로 켠 서버를 끄지 못해 지우지 않았습니다. 작업 관리자에서 끈 뒤 다시 하세요.")
    if WINDOWS:
        import winreg

        with contextlib.suppress(FileNotFoundError):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, REGISTRY_KEY)
    for path in paths.values():
        path.unlink(missing_ok=True)
    with contextlib.suppress(OSError):  # 다른 파일이 있으면 그대로 둔다
        paths["state"].parent.rmdir()
    return stopped
