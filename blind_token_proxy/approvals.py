"""사람 승인. 승인은 요청 지문에 묶이고 한 번만 쓸 수 있다."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from typing import Any

from .db import Database, now_iso

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  token_ids_json TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_at TEXT,
  consumed_at TEXT
)"""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(
    method: str, scheme: str, host: str, port: int, path: str, query: Any, body: Any,
    token_ids: list[str], token_headers: dict[str, str] | None = None,
) -> str:
    """토큰화된 요청의 지문. 원문은 들어가지 않는다."""
    parts = [
        method.upper(), f"{scheme}://{host}:{port}{path}", _canonical(query), _canonical(body),
        ",".join(sorted(token_ids)),
    ]
    if token_headers:  # 승인 뒤에 토큰이 든 헤더 문구만 바꾸는 것을 막는다
        parts.append(_canonical(token_headers))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


class Approvals:
    def __init__(self, db: Database, ttl_seconds: int):
        self._db = db
        self._ttl = ttl_seconds
        db.init(_SCHEMA)

    def request(self, fp: str, token_ids: list[str], summary: dict[str, Any]) -> sqlite3.Row:
        approval_id = "apr_" + secrets.token_hex(8)
        with self._db.tx() as db:
            db.execute(
                "INSERT INTO approvals (id, fingerprint, token_ids_json, summary_json, status,"
                " created_at, expires_at) VALUES (?,?,?,?,'pending',?,?)",
                (approval_id, fp, json.dumps(token_ids), json.dumps(summary, ensure_ascii=False),
                 now_iso(), now_iso(self._ttl)),
            )
            return db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()

    def get_by_fingerprint(self, fp: str) -> sqlite3.Row | None:
        with self._db.tx() as db:
            return db.execute(
                "SELECT * FROM approvals WHERE fingerprint = ? AND expires_at > ?"
                " AND status IN ('pending', 'approved') ORDER BY status = 'approved' DESC LIMIT 1",
                (fp, now_iso()),
            ).fetchone()

    def exists(self, approval_id: str) -> bool:
        with self._db.tx() as db:
            return db.execute(
                "SELECT 1 FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone() is not None

    def _move(self, approval_id: str, old: str, new: str, stamp: str) -> bool:
        with self._db.tx() as db:
            return db.execute(
                f"UPDATE approvals SET status = ?, {stamp} = ?"
                " WHERE id = ? AND status = ? AND expires_at > ?",
                (new, now_iso(), approval_id, old, now_iso()),
            ).rowcount == 1

    def approve(self, approval_id: str) -> bool:
        return self._move(approval_id, "pending", "approved", "decided_at")

    def deny(self, approval_id: str) -> bool:
        return self._move(approval_id, "pending", "denied", "decided_at")

    def consume(self, approval_id: str) -> bool:
        return self._move(approval_id, "approved", "consumed", "consumed_at")

    def listing(self, status: str | None) -> list[dict[str, Any]]:
        with self._db.tx() as db:
            db.execute(
                "UPDATE approvals SET status = 'expired'"
                " WHERE status IN ('pending', 'approved') AND expires_at <= ?", (now_iso(),),
            )
            rows = db.execute(
                "SELECT * FROM approvals WHERE ? IS NULL OR status = ? ORDER BY created_at",
                (status, status),
            ).fetchall()
        return [
            {"id": r["id"], "status": r["status"], "summary": json.loads(r["summary_json"]),
             "created_at": r["created_at"], "expires_at": r["expires_at"]}
            for r in rows
        ]
