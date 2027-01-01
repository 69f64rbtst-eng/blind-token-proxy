"""비상 정지. 상태를 DB 에 두어 프록시를 다시 켜도 풀리지 않는다."""
from __future__ import annotations

import sqlite3

from .db import Database

SCHEMA = "CREATE TABLE IF NOT EXISTS control (name TEXT PRIMARY KEY, value TEXT NOT NULL)"


class Paused(Exception):
    pass


class KillSwitch:
    def __init__(self, db: Database):
        self._db = db
        db.init(SCHEMA)

    def check(self, db: sqlite3.Connection) -> None:
        """보내기 직전의 트랜잭션 안에서도 부른다. 검사와 전송 사이에 켜진 정지를 놓치지 않게 한다."""
        row = db.execute("SELECT value FROM control WHERE name = 'paused'").fetchone()
        if row is not None and row["value"] != "0":
            raise Paused

    @property
    def paused(self) -> bool:
        with self._db.tx() as db:
            try:
                self.check(db)
            except Paused:
                return True
        return False

    def set(self, paused: bool) -> None:
        with self._db.tx() as db:
            db.execute("INSERT OR REPLACE INTO control VALUES ('paused', ?)", ("1" if paused else "0",))
