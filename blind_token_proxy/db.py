"""SQLite 연결과 시간 표기. vault·approvals·audit 가 함께 쓴다."""
from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


def now_iso(offset_seconds: float = 0) -> str:
    """UTC ISO8601. 자릿수를 고정해 문자열 비교가 시간 순서와 같다."""
    moment = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return moment.isoformat(timespec="microseconds")


class Database:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        os.chmod(self.path, 0o600)

    def init(self, schema: str) -> None:
        with self.tx() as db:
            for statement in schema.split(";"):
                db.execute(statement)

    def add_columns(self, table: str, columns: dict[str, str]) -> None:
        """예전 판이 만든 DB 에 새 컬럼을 더한다."""
        with self.tx() as db:
            have = {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}
            for name, kind in columns.items():
                if name not in have:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """쓰기 잠금을 먼저 잡는 트랜잭션. 예외가 나면 전부 되돌린다."""
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA secure_delete = ON")  # 지운 암호문이 파일에 남지 않게
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
        finally:
            db.close()
