"""사람 승인. 승인은 요청 내용(request_digest)에 묶이고 한 번만 쓸 수 있다.

상태는 pending → approved → consumed 로만 움직이며, 모든 이동은 조건을 단 UPDATE 하나로 한다.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from dataclasses import asdict, dataclass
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
  consumed_at TEXT,
  request_digest TEXT,
  target TEXT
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


@dataclass(frozen=True)
class Binding:
    """승인이 묶이는 내용. payload 는 쿼리·본문·토큰 헤더까지 담은 요청 지문이다."""

    method: str
    target_url: str
    amount: int | None
    currency: str | None
    recipient: str
    token_ids: tuple[str, ...]
    payload: str

    def digest(self, expiry: str) -> str:
        fields = {**asdict(self), "token_ids": sorted(self.token_ids), "expiry": expiry}
        return hashlib.sha256(_canonical(fields).encode()).hexdigest()

    @property
    def target(self) -> str:
        """어디로 보내는지의 지문. 경로에는 에이전트가 쓴 글자가 들 수 있어 글자 그대로 저장하지 않는다."""
        return hashlib.sha256(f"{self.method} {self.target_url}".encode()).hexdigest()


class TooManyPending(Exception):
    pass


class Approvals:
    def __init__(self, db: Database, ttl_seconds: int, max_pending: int = 20):
        self._db = db
        self._ttl = ttl_seconds
        self._max_pending = max_pending
        db.init(_SCHEMA)
        db.add_columns("approvals", {"request_digest": "TEXT", "target": "TEXT"})

    def request(self, binding: Binding, summary: dict[str, Any]) -> sqlite3.Row:
        approval_id, expiry = "apr_" + secrets.token_hex(8), now_iso(self._ttl)
        with self._db.tx() as db:
            waiting = db.execute(
                "SELECT count(*) AS n FROM approvals WHERE status = 'pending' AND expires_at > ?", (now_iso(),)
            ).fetchone()["n"]
            if waiting >= self._max_pending:  # 승인 요청을 쏟아부어 사람을 지치게 하는 것을 막는다
                raise TooManyPending
            db.execute(
                "INSERT INTO approvals (id, fingerprint, token_ids_json, summary_json, status,"
                " created_at, expires_at, request_digest, target) VALUES (?,?,?,?,'pending',?,?,?,?)",
                (approval_id, binding.payload, json.dumps(binding.token_ids),
                 json.dumps(summary, ensure_ascii=False), now_iso(), expiry, binding.digest(expiry),
                 binding.target),
            )
            return db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()

    def waiting(self) -> int:
        """사람이나 에이전트를 기다리는 요청 수(승인됐지만 아직 실행되지 않은 것 포함)."""
        with self._db.tx() as db:
            return db.execute(
                "SELECT count(*) AS n FROM approvals WHERE status IN ('pending', 'approved') AND expires_at > ?",
                (now_iso(),),
            ).fetchone()["n"]

    def get_by_fingerprint(self, fp: str) -> sqlite3.Row | None:
        with self._db.tx() as db:
            return db.execute(
                "SELECT * FROM approvals WHERE fingerprint = ? AND expires_at > ?"
                " AND status IN ('pending', 'approved') ORDER BY status = 'approved' DESC LIMIT 1",
                (fp, now_iso()),
            ).fetchone()

    def approved_for_other_content(self, binding: Binding) -> bool:
        """같은 곳으로 같은 토큰을 보내는, 승인됐지만 아직 쓰지 않은 다른 요청이 있는가."""
        with self._db.tx() as db:
            rows = db.execute(
                "SELECT token_ids_json FROM approvals WHERE status = 'approved' AND expires_at > ?"
                " AND target = ? AND fingerprint != ?", (now_iso(), binding.target, binding.payload),
            ).fetchall()
        return any(set(json.loads(r["token_ids_json"])) & set(binding.token_ids) for r in rows)

    @staticmethod
    def consume(db: sqlite3.Connection, approval_id: str, binding: Binding) -> bool:
        """approved → consumed. 실행 기록·횟수·한도 차감과 같은 트랜잭션 안에서 부른다."""
        row = db.execute("SELECT expires_at FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return row is not None and db.execute(
            "UPDATE approvals SET status = 'consumed', consumed_at = ?"
            " WHERE id = ? AND status = 'approved' AND expires_at > ? AND request_digest = ?",
            (now_iso(), approval_id, now_iso(), binding.digest(row["expires_at"])),
        ).rowcount == 1

    def get(self, approval_id: str) -> sqlite3.Row | None:
        with self._db.tx() as db:
            return db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()

    def exists(self, approval_id: str) -> bool:
        with self._db.tx() as db:
            return db.execute(
                "SELECT 1 FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone() is not None

    def state(self, approval_id: str) -> str | None:
        with self._db.tx() as db:
            r = db.execute("SELECT status, expires_at FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if r is None:
            return None
        return "expired" if r["status"] in ("pending", "approved") and r["expires_at"] <= now_iso() else r["status"]

    def _decide(self, approval_id: str, new: str, digest: str | None) -> bool:
        with self._db.tx() as db:
            return db.execute(
                "UPDATE approvals SET status = ?, decided_at = ?"
                " WHERE id = ? AND status = 'pending' AND expires_at > ? AND request_digest = coalesce(?, request_digest)",
                (new, now_iso(), approval_id, now_iso(), digest),
            ).rowcount == 1

    def approve(self, approval_id: str, digest: str | None = None) -> bool:
        """digest 를 주면 사람이 화면에서 본 바로 그 내용일 때만 승인한다."""
        return self._decide(approval_id, "approved", digest)

    def deny(self, approval_id: str, digest: str | None = None) -> bool:
        return self._decide(approval_id, "denied", digest)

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
             "created_at": r["created_at"], "expires_at": r["expires_at"],
             "request_digest": r["request_digest"]}
            for r in rows
        ]
