"""사람 승인과 결제 원장.

승인은 요청 내용(request_digest)에 묶이고 한 번만 쓸 수 있다.
상태는 pending → approved → consumed 로만 움직이며, 모든 이동은 조건을 단 UPDATE 하나로 한다.

원장(Payments)은 보내기 직전에 PENDING 을 디스크에 남긴다. 답을 끝까지 받지 못하면 실패가 아니라 UNKNOWN 이다.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import uuid
from contextlib import closing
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


# ---- 결제·변경 요청 원장 ----

_LEDGER = """
CREATE TABLE IF NOT EXISTS payments (
  fingerprint TEXT PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  idempotency_key TEXT NOT NULL UNIQUE,
  approval_id TEXT,
  request_digest TEXT NOT NULL,
  method TEXT NOT NULL,
  host TEXT NOT NULL,
  amount INTEGER,
  currency TEXT,
  status TEXT NOT NULL CHECK(status IN ('PENDING','DONE','UNKNOWN','PAID','RELEASED')),
  status_code INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)"""


@dataclass(frozen=True)
class Payment:
    """보낼 결제·변경 요청 하나. 원문은 들어가지 않는다."""

    fingerprint: str
    idempotency_key: str
    approval_id: str | None
    request_digest: str
    method: str
    host: str
    amount: int | None
    currency: str | None


class AlreadySent(Exception):
    """같은 요청이 이미 나갔거나, 나갔는지 모른다."""


class Payments:
    """PENDING → DONE(답을 받음) | UNKNOWN(결과 미확인) → 사람이 확인한 뒤 PAID | RELEASED(다시 보내도 됨).

    FAILED 는 없다. 답을 못 받았다는 것만으로는 돈이 나가지 않았다고 말할 수 없다.
    """

    def __init__(self, db: Database):
        self._db = db
        self._live: set[str] = set()  # 이 프로세스가 지금 보내고 있는 것
        self._last_count = 0
        db.init(_LEDGER)

    def key_for(self, fingerprint: str, approval_id: str | None, request_digest: str) -> str:
        """요청마다 정해진 멱등성 키. 사람이 해제해 다시 보낼 때도 처음 키를 써서, 받는 쪽이 중복을 알아보게 한다."""
        with self._db.tx() as db:
            row = db.execute("SELECT idempotency_key FROM payments WHERE fingerprint = ?", (fingerprint,)).fetchone()
        if row:
            return row["idempotency_key"]
        seed = hashlib.sha256(f"btp-payment|{approval_id or '-'}|{request_digest}|{fingerprint}".encode()).digest()
        return str(uuid.UUID(bytes=seed[:16]))

    def status(self, fingerprint: str) -> str | None:
        with self._db.tx() as db:
            row = db.execute("SELECT status FROM payments WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return row["status"] if row else None

    def begin(self, p: Payment) -> None:
        """보내기 직전에 부른다. 디스크에 남지 않았으면 예외가 나서 보내지 않는다. 한 요청에 한 번만 성공한다."""
        now = now_iso()
        with self._db.tx(durable=True) as db:
            done = db.execute(
                "INSERT INTO payments (fingerprint, id, idempotency_key, approval_id, request_digest, method, host,"
                " amount, currency, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,'PENDING',?,?)"
                " ON CONFLICT (fingerprint) DO UPDATE SET status = 'PENDING', status_code = NULL,"
                " approval_id = excluded.approval_id, request_digest = excluded.request_digest,"
                " updated_at = excluded.updated_at WHERE payments.status = 'RELEASED'",
                (p.fingerprint, "pay_" + secrets.token_hex(6), p.idempotency_key, p.approval_id, p.request_digest,
                 p.method, p.host, p.amount, p.currency, now, now),
            ).rowcount
            if done != 1:
                raise AlreadySent
            self._live.add(p.fingerprint)

    def finish(self, p: Payment, status_code: int | None) -> bool:
        """status_code 는 답을 끝까지 받았을 때만 준다. 결과를 알게 됐으면 True.

        5xx·408 은 상대도 처리했는지 모른다는 뜻이라 UNKNOWN 으로 둔다.
        """
        known = status_code is not None and status_code < 500 and status_code != 408
        try:
            with self._db.tx(durable=True) as db:
                db.execute(
                    "UPDATE payments SET status = ?, status_code = ?, updated_at = ?"
                    " WHERE fingerprint = ? AND status IN ('PENDING', 'UNKNOWN')",
                    ("DONE" if known else "UNKNOWN", status_code, now_iso(), p.fingerprint),
                )
        finally:  # 적지 못했으면 PENDING 으로 남고, 미확인으로 센다
            self._live.discard(p.fingerprint)
        return known

    def recover(self) -> int:
        """서버를 켤 때 부른다. 지난번에 끝을 보지 못한 것을 UNKNOWN 으로 바꾸고 미확인 건수를 돌려준다."""
        with self._db.tx(durable=True) as db:
            db.execute("UPDATE payments SET status = 'UNKNOWN', updated_at = ? WHERE status = 'PENDING'", (now_iso(),))
        return self.unknown_count()

    def unresolved(self) -> list[dict[str, Any]]:
        """결과를 모르는 것. 이 프로세스가 지금 보내고 있는 것은 뺀다."""
        # /healthz 도 부르므로 쓰기 잠금을 기다리지 않는 읽기 전용 연결을 쓴다.
        uri = f"{self._db.path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.3)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM payments WHERE status IN ('PENDING', 'UNKNOWN') ORDER BY created_at").fetchall()
        return [dict(r) for r in rows if r["status"] == "UNKNOWN" or r["fingerprint"] not in self._live]

    def unknown_count(self) -> int:
        try:
            self._last_count = len(self.unresolved())
        except sqlite3.Error:  # 마침 다른 쓰기와 겹쳤다. 마지막으로 안 값을 쓴다
            pass
        return self._last_count

    def resolve(self, payment_id: str, paid: bool) -> dict[str, Any] | None:
        """사람이 결제사에서 확인한 결과. 결제되지 않았을 때만 같은 요청을 다시 보낼 수 있게 푼다."""
        with self._db.tx(durable=True) as db:
            row = db.execute("SELECT * FROM payments WHERE id = ? AND status = 'UNKNOWN'", (payment_id,)).fetchone()
            if row is None:
                return None
            db.execute("UPDATE payments SET status = ?, updated_at = ? WHERE id = ?",
                       ("PAID" if paid else "RELEASED", now_iso(), payment_id))
            if not paid:
                db.execute("DELETE FROM executions WHERE fingerprint = ?", (row["fingerprint"],))
        return dict(row)


def resolve_payment(payments: Payments, audit: Any, payment_id: str, paid: bool, via: str) -> bool:
    """승인 화면과 명령이 함께 쓴다. 승인 비밀은 부르는 쪽이 먼저 확인한다."""
    row = payments.resolve(payment_id, paid)
    if row is None:
        return False
    audit.log("payment_confirmed" if paid else "payment_released", reason_code=via, method=row["method"],
              host=row["host"], request_hash=row["fingerprint"], amount=row["amount"], currency=row["currency"],
              approval_id=row["approval_id"])
    return True
