"""원문도 alias 도 없는 감사 로그. 토큰은 HMAC 지문으로만 남긴다."""
from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable
from typing import Any

from .db import Database, now_iso

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event TEXT NOT NULL,
  token_fp TEXT,
  host TEXT, method TEXT, path TEXT,
  status_code INTEGER,
  reason_code TEXT,
  request_id TEXT,
  request_hash TEXT,
  amount INTEGER, currency TEXT,
  approval_id TEXT
)"""
_COLUMNS = (
    "token_fp", "host", "method", "path", "status_code", "reason_code", "request_id",
    "request_hash", "amount", "currency", "approval_id",
)


class Audit:
    def __init__(self, db: Database, salt: str):
        self._db = db
        self._salt = salt.encode()
        db.init(_SCHEMA)

    def token_fp(self, alias: str) -> str:
        return hmac.new(self._salt, alias.encode(), hashlib.sha256).hexdigest()[:16]

    def log(self, event: str, aliases: Iterable[str] = (), **fields: Any) -> None:
        """토큰이 여럿이면 지문을 쉼표로 잇는다. 정해진 컬럼 말고는 받지 않는다."""
        fields["token_fp"] = ",".join(sorted(self.token_fp(a) for a in aliases)) or None
        if fields.keys() - set(_COLUMNS):
            raise ValueError("unknown audit column")
        # 코드 자리에 예외 문자열이나 에이전트가 보낸 임의 문자열이 들어오는 것을 막는다.
        reason, currency = fields.get("reason_code"), fields.get("currency")
        if reason and not re.fullmatch(r"[A-Z_]{1,64}", reason):
            fields["reason_code"] = "INTERNAL_ERROR"
        if currency and not re.fullmatch(r"[A-Z]{3}", currency):
            fields["currency"] = None
        with self._db.tx() as db:
            db.execute(
                f"INSERT INTO audit (ts, event, {', '.join(_COLUMNS)})"
                f" VALUES ({', '.join('?' * (len(_COLUMNS) + 2))})",
                (now_iso(), event, *(fields.get(c) for c in _COLUMNS)),
            )

    def entries(self, limit: int) -> list[dict[str, Any]]:
        with self._db.tx() as db:
            rows = db.execute(
                "SELECT * FROM (SELECT * FROM audit ORDER BY id DESC LIMIT ?) ORDER BY id", (limit,)
            ).fetchall()
        return [{k: r[k] for k in ("ts", "event", *_COLUMNS)} for r in rows]
