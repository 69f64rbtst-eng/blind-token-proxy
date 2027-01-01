"""우아한 종료와 유휴 자동 종료.

종료에 들어가면 새 일은 받지 않고, 하던 일만 정해진 시간까지 기다린 뒤 서버를 내린다.
본체·승인 화면·메신저 봇이 같은 Lifecycle 을 쓴다. 승인 화면에서 막 실행한 결제도 '하던 일'이다.
"""
from __future__ import annotations

import contextlib
import sys
import threading
import time
from collections.abc import Callable, Iterator

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

DRAIN_SECONDS = 5.0  # 일반 요청
PAYMENT_DRAIN_SECONDS = 30  # 결제·변경 요청의 기본값
SHUTDOWN_PATH = "/_btp/shutdown"
# 살아 있는지만 묻는 확인. 일로 세지 않으므로 유휴 타이머를 되돌리지 않는다.
QUIET_PATHS = frozenset({"/healthz", "/readyz", "/ext/status", SHUTDOWN_PATH})
_ALWAYS_OPEN = frozenset({"/healthz", SHUTDOWN_PATH})


class ShuttingDown(Exception):
    pass


class Lifecycle:
    def __init__(self, clock: Callable[[], float] = time.monotonic, payment_drain: float = PAYMENT_DRAIN_SECONDS):
        self._lock = threading.Condition()
        self._clock = clock
        self._active = self._paying = 0
        self._payment_drain = payment_drain
        self._last = clock()
        self._stopping = False
        self._on_drained: Callable[[int], None] | None = None

    @property
    def shutting_down(self) -> bool:
        return self._stopping

    @property
    def active(self) -> int:
        return self._active

    def on_drained(self, action: Callable[[int], None]) -> None:
        """다 기다린 뒤 부를 일. 인자는 끝내 못 끝낸 일의 수."""
        self._on_drained = action

    @contextlib.contextmanager
    def work(self) -> Iterator[None]:
        """새 일 하나. 종료 중이면 시작하지 못한다."""
        with self._lock:
            if self._stopping:
                raise ShuttingDown
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1
                self._last = self._clock()
                self._lock.notify_all()

    @contextlib.contextmanager
    def payment(self) -> Iterator[None]:
        """하던 일 가운데 결제·변경 요청을 보내는 구간. 종료할 때 더 오래 기다린다."""
        with self._lock:
            self._paying += 1
        try:
            yield
        finally:
            with self._lock:
                self._paying -= 1
                self._lock.notify_all()

    def begin(self) -> bool:
        """종료로 들어간다. 이미 들어갔으면 False."""
        with self._lock:
            return self._begin()

    def _begin(self) -> bool:
        if self._stopping:
            return False
        self._stopping = True
        threading.Thread(target=self._drain, name="btp-drain", daemon=True).start()
        return True

    def _drain(self) -> None:
        with self._lock:
            began = self._clock()
            self._lock.wait_for(lambda: self._active == 0, DRAIN_SECONDS)
            if self._paying:
                self._lock.wait_for(lambda: self._paying == 0, began + self._payment_drain - self._clock())
                self._lock.wait_for(lambda: self._active == 0, 1.0)  # 방금 끝난 결제의 답을 보낼 시간
            left = self._active
        if self._on_drained:
            self._on_drained(left)

    def check_idle(self, limit_seconds: float, pending: Callable[[], int]) -> bool:
        """하던 일도 승인 대기도 없이 limit_seconds 가 지났으면 종료로 들어간다."""
        waiting = pending()  # DB 를 보는 동안 잠금을 잡고 있지 않는다. 그 사이의 새 요청은 _last 를 바꾼다
        with self._lock:
            if self._active or waiting:
                self._last = self._clock()
            return self._clock() - self._last >= limit_seconds and self._begin()

    def watch_idle(self, minutes: int, pending: Callable[[], int]) -> None:
        def run() -> None:
            while not self._stopping:
                time.sleep(min(5.0, minutes * 6.0))
                try:
                    if self.check_idle(minutes * 60, pending):
                        print(f"{minutes}분 동안 쓰지 않아 종료합니다.", file=sys.stderr, flush=True)
                except Exception as e:  # 승인 대기가 있는지 모르면 끄지 않는다
                    print(f"유휴 확인 실패: {type(e).__name__}", file=sys.stderr, flush=True)

        threading.Thread(target=run, name="btp-idle", daemon=True).start()


class Gate:
    """들어오는 요청을 세고, 종료 중이면 503 으로 돌려보낸다. 가장 바깥에 둔다."""

    def __init__(self, app: ASGIApp, lifecycle: Lifecycle):
        self._app, self._lifecycle = app, lifecycle

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self._app(scope, receive, send)
        path = scope["path"]
        if path in QUIET_PATHS and (path in _ALWAYS_OPEN or not self._lifecycle.shutting_down):
            return await self._app(scope, receive, send)
        try:
            with self._lifecycle.work():
                await self._app(scope, receive, send)
        except ShuttingDown:
            await JSONResponse({"error": "PROXY_SHUTTING_DOWN"}, 503)(scope, receive, send)
