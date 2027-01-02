"""감사 로그. 받을 수 있는 필드와 모양이 정해져 있고, 기록마다 앞 기록의 해시를 잇는다.

토큰은 HMAC 지문으로만 남긴다. 본문·쿼리·에이전트가 적은 경로 같은 자유 글자를 받는 칸은 없다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import sqlite3
from collections.abc import Iterable
from typing import Any

from .db import Database, now_iso
from .logs import AUDIT_LOGGER

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event TEXT NOT NULL,
  token_fp TEXT,
  host TEXT, method TEXT, path TEXT,
  status_code INTEGER,
  error TEXT,
  reason_code TEXT,
  request_id TEXT,
  request_hash TEXT,
  amount INTEGER, currency TEXT,
  approval_id TEXT,
  substitutions INTEGER,
  prev_hash TEXT,
  record_hash TEXT
)"""
EVENTS = frozenset({
    "token_issued", "token_revoked", "token_purged", "token_frozen", "call_blocked", "call_executed",
    "approval_requested", "approval_approved", "approval_denied", "approval_refused",
    "notify_sent", "notify_failed", "proxy_paused", "proxy_resumed", "keys_rotated", "browser_restored",
    "payment_unknown", "payment_confirmed", "payment_released",
    "image_redacted", "image_refused",
})
_SHAPES: dict[str, str | None] = {  # None = 정수
    "token_fp": r"[0-9a-f]{16}(?:,[0-9a-f]{16})*",
    "host": r"[a-z0-9._\-]{1,253}:\d{1,5}",
    "method": r"GET|POST|PUT|PATCH|DELETE",
    "path": r"\[unlisted\]|/\S{0,300}",  # 정책에 적힌 경로만 온다(proxy.audit_path)
    "status_code": None,
    "error": r"POLICY_DENIED|REPLAY_BLOCKED|PROXY_FAIL_CLOSED|PROXY_PAUSED",
    "reason_code": r"[A-Z_]{1,64}",
    "request_id": r"req_[0-9a-f]{32}",
    "request_hash": r"[0-9a-f]{64}",
    "amount": None,
    "currency": r"[A-Z]{3}",
    "approval_id": r"apr_[0-9a-f]{16}",
    "substitutions": None,
}
_COLUMNS = tuple(_SHAPES)
GENESIS = "0" * 64


def _valid(column: str, value: Any) -> bool:
    shape = _SHAPES[column]
    if shape is None:
        return type(value) is int
    return isinstance(value, str) and re.fullmatch(shape, value) is not None


def record_hash(prev: str, row: dict[str, Any] | sqlite3.Row) -> str:
    content = {k: row[k] for k in ("ts", "event", *_COLUMNS)}
    text = json.dumps({"prev": prev, **content}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def verify_chain(rows: Iterable[sqlite3.Row]) -> dict[str, Any]:
    """처음부터 끝까지의 기록(id 순)을 받는다. 해시 체인 이전(v0.1)의 기록은 세기만 한다."""
    prev, checked, legacy, broken_at = GENESIS, 0, 0, None
    for r in rows:
        if r["record_hash"] is None and checked == 0:
            legacy += 1
            continue
        if r["prev_hash"] != prev or r["record_hash"] != record_hash(prev, r):
            broken_at = r["id"]
            break
        prev = r["record_hash"]
        checked += 1
    return {"ok": broken_at is None, "checked": checked, "legacy_unchained": legacy,
            "broken_at_id": broken_at, "head": prev}


class Audit:
    def __init__(self, db: Database, salt: str):
        self._db = db
        self._salt = salt.encode()
        db.init(_SCHEMA)
        db.add_columns("audit", {"error": "TEXT", "substitutions": "INTEGER", "prev_hash": "TEXT", "record_hash": "TEXT"})
        self._logger = logging.getLogger(AUDIT_LOGGER)

    def token_fp(self, alias: str) -> str:
        return hmac.new(self._salt, alias.encode(), hashlib.sha256).hexdigest()[:16]

    def log(self, event: str, aliases: Iterable[str] = (), **fields: Any) -> None:
        """토큰이 여럿이면 지문을 쉼표로 잇는다. 정해진 컬럼과 모양 말고는 받지 않는다."""
        fields["token_fp"] = ",".join(sorted(self.token_fp(a) for a in aliases)) or None
        if event not in EVENTS or fields.keys() - set(_COLUMNS):
            raise ValueError("unknown audit event or column")
        # 코드 자리에 예외 문자열이나 에이전트가 보낸 임의 문자열이 들어오는 것을 막는다.
        for name, fallback in (("reason_code", "INTERNAL_ERROR"), ("currency", None)):
            if fields.get(name) is not None and not _valid(name, fields[name]):
                fields[name] = fallback
        if any(v is not None and not _valid(k, v) for k, v in fields.items()):
            raise ValueError("bad audit value")
        row = {"ts": now_iso(), "event": event, **{c: fields.get(c) for c in _COLUMNS}}
        with self._db.tx() as db:  # 쓰기 잠금 안에서 앞 기록을 읽으므로 체인이 갈라지지 않는다
            last = db.execute("SELECT record_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = (last["record_hash"] if last else None) or GENESIS
            names = (*row, "prev_hash", "record_hash")
            db.execute(
                f"INSERT INTO audit ({', '.join(names)}) VALUES ({', '.join('?' * len(names))})",
                (*row.values(), prev, record_hash(prev, row)),
            )
        self._logger.info("audit", extra={"audit": row})

    def entries(self, limit: int) -> list[dict[str, Any]]:
        with self._db.tx() as db:
            rows = db.execute(
                "SELECT * FROM (SELECT * FROM audit ORDER BY id DESC LIMIT ?) ORDER BY id", (limit,)
            ).fetchall()
        return [{k: r[k] for k in ("ts", "event", *_COLUMNS)} for r in rows]

    def verify(self) -> dict[str, Any]:
        with self._db.tx() as db:
            return verify_chain(db.execute("SELECT * FROM audit ORDER BY id"))
