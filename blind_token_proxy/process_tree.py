"""글자 인식 자식 프로그램의 일생: 부모가 사라지면 함께 끝내기, 자식까지 모두 끝내기, 남은 것 찾기."""
from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _BasicLimit(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [("Basic", _BasicLimit), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    class _Entry(ctypes.Structure):  # PROCESSENTRY32W
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t),
                    ("module", wintypes.DWORD), ("threads", wintypes.DWORD), ("parent", wintypes.DWORD), ("priority", wintypes.LONG),
                    ("flags", wintypes.DWORD), ("name", wintypes.WCHAR * 260)]

    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _k32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    _k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    _k32.Process32FirstW.argtypes = _k32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_Entry))


class Job:
    """Windows 작업 개체. 쥐고 있는 프로세스가 어떻게 끝나든 핸들이 닫히면 안에 든 것이 모두 끝난다. 다른 OS 에서는 하는 일이 없다."""

    def __init__(self, process: subprocess.Popen):
        self._handle: Any = None
        if sys.platform != "win32":
            return
        handle = _k32.CreateJobObjectW(None, None)
        if not handle:
            return
        limit = _ExtendedLimit()
        limit.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (_k32.SetInformationJobObject(handle, 9, ctypes.byref(limit), ctypes.sizeof(limit))
                and _k32.AssignProcessToJobObject(handle, int(process._handle))):  # type: ignore[attr-defined]
            self._handle = handle
        else:  # 자식 쪽의 부모 감시가 대신한다
            _k32.CloseHandle(handle)

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle:
            _k32.TerminateJobObject(handle, 1)
            _k32.CloseHandle(handle)


def kill_tree(process: subprocess.Popen) -> None:
    """자식이 띄운 것까지 모두 끝낸다."""
    if sys.platform == "win32":
        if process.poll() is None:  # 이미 끝난 번호로 부르면 그 번호를 새로 받은 남의 프로그램을 끝낼 수 있다
            taskkill = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "taskkill.exe"
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run([str(taskkill), "/F", "/T", "/PID", str(process.pid)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)  # start_new_session 으로 띄워 묶음 번호가 pid 와 같다
    with contextlib.suppress(OSError):
        process.kill()


def wait_for_exit_of(pid: int) -> None:
    """그 프로세스가 끝날 때까지 기다린다. 파이프는 건드리지 않는다."""
    if sys.platform == "win32":
        handle = _k32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if handle:
            _k32.WaitForSingleObject(handle, 0xFFFFFFFF)  # ctypes 는 기다리는 동안 GIL 을 놓는다
            _k32.CloseHandle(handle)
        elif ctypes.get_last_error() != 87:  # 87 은 그런 프로세스가 없다는 뜻. 다른 까닭이면 끝내는 일은 작업 개체에 맡긴다
            time.sleep(threading.TIMEOUT_MAX)
        return
    while os.getppid() == pid:
        time.sleep(0.5)


def exit_now(code: int) -> None:
    """DLL 의 마무리를 기다리지 않고 끝낸다. 다른 스레드가 DLL 을 불러오는 중이어도 멈추지 않는다."""
    if sys.platform == "win32":
        _k32.TerminateProcess(_k32.GetCurrentProcess(), code)
    os._exit(code)


def processes() -> dict[int, tuple[int, str]]:
    """지금 떠 있는 프로세스의 번호 → (부모 번호, 이름). 끝났지만 거두지 않은 것(리눅스 좀비)도 들어간다."""
    found: dict[int, tuple[int, str]] = {}
    if sys.platform == "win32":
        snapshot = _k32.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
        entry = _Entry(dwSize=ctypes.sizeof(_Entry))
        more = _k32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            found[entry.pid] = (entry.parent, entry.name)
            more = _k32.Process32NextW(snapshot, ctypes.byref(entry))
        _k32.CloseHandle(snapshot)
        return found
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        out = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,comm="], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        for line in out.stdout.splitlines():
            pid, parent, name = line.split(None, 2)
            found[int(pid)] = (int(parent), name)
    return found


def children_seen(run: Callable[[], Any]) -> tuple[Any, dict[int, str]]:
    """run 을 하는 동안 이 프로세스 아래에 생겼던 모든 프로세스의 번호와 이름을 모은다."""
    me, before, done = os.getpid(), processes(), threading.Event()
    seen: dict[int, str] = {}

    def watch() -> None:
        while not done.wait(0.05):
            now = processes()
            for _ in range(4):  # 손자, 증손자까지
                for pid, (parent, name) in now.items():
                    if pid not in before and (parent == me or parent in seen) and "ps" != name and "taskkill" not in name:
                        seen[pid] = name

    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    try:
        return run(), seen
    finally:
        done.set()
        thread.join(6)
