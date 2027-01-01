"""수신처·API 경로별 한도: 건당, 하루, 한 달.

토큰 정책의 max_amount 는 토큰마다 따로라서, 토큰을 여러 개 쓰면 합계가 커질 수 있다.
여기의 한도는 토큰과 무관하게 수신처 단위로 더한다.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .db import Database
from .keys import ConfigError
from .netguard import SSRFBlocked, ValidatedTarget, split_host_entry
from .policy import FIELD_RE, Leaf, PolicyDenied, parse_amount, path_allowed

_SCHEMA = """
CREATE TABLE IF NOT EXISTS spend (
  scope TEXT NOT NULL,
  period TEXT NOT NULL,
  amount INTEGER NOT NULL,
  PRIMARY KEY (scope, period)
)"""
_KEYS = {"host", "path", "currency", "amount_field", "currency_field", "per_call", "daily", "monthly"}


@dataclass(frozen=True)
class SpendRule:
    host: str
    port: int
    path: str
    currency: str | None
    amount_field: str
    currency_field: str
    per_call: int | None
    daily: int | None
    monthly: int | None

    @property
    def scope(self) -> str:
        return f"{self.host}:{self.port}{self.path}|{self.currency or '-'}"

    def matches(self, target: ValidatedTarget) -> bool:
        return (target.host, target.port) == (self.host, self.port) and path_allowed(target.path, [self.path])


def parse_rules(text: str) -> tuple[SpendRule, ...]:
    """모르는 이름이나 빈 한도가 있으면 기동하지 않는다. 오타 하나로 한도가 사라지지 않게 한다."""
    try:
        rules = json.loads(text)
        return tuple(_rule(r) for r in rules)
    except (ValueError, TypeError, KeyError, AttributeError, SSRFBlocked):
        raise ConfigError("SPEND_LIMITS 가 올바르지 않습니다. README 의 형식을 참고하세요.") from None


def _rule(r: dict) -> SpendRule:
    if set(r) - _KEYS or not r["path"].startswith("/"):
        raise ValueError
    host, port = split_host_entry(r["host"])
    limits = {k: r.get(k) for k in ("per_call", "daily", "monthly")}
    if all(v is None for v in limits.values()):
        raise ValueError
    if any(v is not None and (type(v) is not int or v < 0) for v in limits.values()):
        raise ValueError
    fields = {k: r.get(k, d) for k, d in (("amount_field", "body:amount"), ("currency_field", "body:currency"))}
    if not all(FIELD_RE.fullmatch(f) for f in fields.values()):
        raise ValueError
    currency = r.get("currency")
    if currency is not None and not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValueError
    return SpendRule(host, port or 443, r["path"], currency, **fields, **limits)


@dataclass(frozen=True)
class Charge:
    rule: SpendRule
    amount: int


def charges_for(rules: Iterable[SpendRule], target: ValidatedTarget, leaves: list[Leaf]) -> list[Charge]:
    """이 요청에 걸리는 규칙과 금액. 금액을 확실히 읽지 못하면 거부한다."""
    out = []
    for rule in rules:
        if not rule.matches(target):
            continue
        amounts = [leaf.value for leaf in leaves if leaf.field == rule.amount_field]
        amount = parse_amount(amounts[0]) if len(amounts) == 1 else None
        if amount is None:
            raise PolicyDenied("LIMIT_AMOUNT_MISSING")
        currencies = {str(leaf.value) for leaf in leaves if leaf.field == rule.currency_field}
        # 토스처럼 통화 필드가 없는 API 도 있다. 적혀 있는데 다르면 거부한다.
        if rule.currency and currencies - {rule.currency}:
            raise PolicyDenied("LIMIT_CURRENCY_MISMATCH")
        if rule.per_call is not None and amount > rule.per_call:
            raise PolicyDenied("PER_CALL_LIMIT_EXCEEDED")
        out.append(Charge(rule, amount))
    return out


class SpendLedger:
    def __init__(self, db: Database, utc_offset_hours: int):
        self._db = db
        self._zone = timezone(timedelta(hours=utc_offset_hours))
        db.init(_SCHEMA)

    def apply(self, db: sqlite3.Connection, charges: list[Charge], commit: bool = True) -> None:
        """부르는 쪽의 쓰기 트랜잭션 안에서 검사와 차감을 함께 한다. 넘으면 예외로 전부 되돌아간다."""
        today = datetime.now(self._zone)
        for c in charges:
            for period, limit, reason in (
                (f"{today:%Y-%m-%d}", c.rule.daily, "DAILY_LIMIT_EXCEEDED"),
                (f"{today:%Y-%m}", c.rule.monthly, "MONTHLY_LIMIT_EXCEEDED"),
            ):
                row = db.execute(
                    "SELECT amount FROM spend WHERE scope = ? AND period = ?", (c.rule.scope, period)
                ).fetchone()
                spent = (row["amount"] if row else 0) + c.amount
                if limit is not None and spent > limit:
                    raise PolicyDenied(reason)
                if commit:
                    db.execute("INSERT OR REPLACE INTO spend VALUES (?,?,?)", (c.rule.scope, period, spent))

    def preview(self, charges: list[Charge]) -> None:
        """승인을 요청하기 전에 미리 본다. 어차피 못 나갈 요청으로 사람을 부르지 않는다."""
        if charges:
            with self._db.tx() as db:
                self.apply(db, charges, commit=False)
