"""토큰 금고. 원문은 발급할 때 암호화되고, 복호화한 값은 `reveal` 로만 나온다."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import unicodedata
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.fernet import Fernet

from .crypto import Keyring, Sealed
from .control import SCHEMA as CONTROL_SCHEMA
from .db import Database, now_iso
from .fpt import FPT_SHAPES, generate_fpt, luhn_valid, normalize_digits, normalize_phone
from .keys import ConfigError, KeyMaterial, KeyProvider
from .redactor import FailClosedError, Secret, build_redactor

# 문서 스키마와 다른 점: 파기하면 wrapped_dek 를 NULL 로 지워야 하므로 NOT NULL 을 뺐다.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
  id TEXT PRIMARY KEY,
  alias TEXT NOT NULL UNIQUE,
  mode TEXT NOT NULL CHECK(mode IN ('opaque','fpt')),
  type TEXT NOT NULL CHECK(type IN ('addr','phone','acct','card','name','email','rrn','num')),
  kid TEXT NOT NULL,
  wrapped_dek BLOB,
  ciphertext BLOB,
  alternates_enc BLOB,
  real_hash TEXT NOT NULL UNIQUE,
  hints_json TEXT NOT NULL,
  policy_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  uses_left INTEGER NOT NULL,
  denied_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT
);
CREATE TABLE IF NOT EXISTS executions (
  fingerprint TEXT PRIMARY KEY,
  approval_id TEXT,
  idempotency_key TEXT NOT NULL,
  executed_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
)"""
# 암호 파쇄. real_hash 도 지운다: 전화번호는 해시를 전수 대입으로 되돌릴 수 있고,
# 남겨 두면 같은 값을 다시 등록할 수도 없다.
_SHRED = "ciphertext = NULL, alternates_enc = NULL, wrapped_dek = NULL, real_hash = 'shredded:' || id"

# 크롬 확장이 채팅 글을 가리려고 만든 토큰. 보낼 곳이 하나도 없어 에이전트 호출로는 쓸 수 없고,
# 관리자가 등록한 토큰과 같은 값이어도 서로 다른 토큰이다.
BROWSER = "browser"
MAX_BROWSER_TOKENS = 500

HINT_FIELDS = {
    "addr": ("region", "is_remote_area"), "phone": ("last4",),
    "acct": ("bank", "last4"), "card": ("last4",),
    "name": (), "email": (), "rrn": (), "num": (),
}
_SIDO = re.compile(
    r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주"
    r"|[가-힣]{2,4}(?:특별시|광역시|특별자치시|특별자치도)|(?:경기|강원|충청[남북]|전라[남북]|경상[남북]|제주)도)"
)
_OPAQUE = r"tok_(?:addr|phone|acct|card|name|email|rrn|num)_[0-9a-f]{12}"
_ANY_SHAPE = "|".join([_OPAQUE, *FPT_SHAPES.values()])


class VaultError(Exception):
    """관리자에게 보이는 고정 코드. 원문을 담지 않는다."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


class Unusable(Exception):
    """실행 직전에 토큰을 더 쓸 수 없게 됨."""


class Replayed(Exception):
    """같은 지문이 이미 실행됨."""


@dataclass(frozen=True)
class Token:
    """원문·암호문이 없는 토큰 정보."""

    id: str
    alias: str
    mode: str
    type: str
    hints: dict[str, Any]
    policy: dict[str, Any]
    status: str
    expires_at: str
    uses_left: int
    denied_count: int

    @classmethod
    def from_row(cls, r: sqlite3.Row) -> Token:
        status = r["status"]
        if status == "active" and r["expires_at"] <= now_iso():
            status = "expired"
        return cls(
            r["id"], r["alias"], r["mode"], r["type"], json.loads(r["hints_json"]),
            json.loads(r["policy_json"]), status, r["expires_at"], r["uses_left"], r["denied_count"],
        )

    @property
    def browser(self) -> bool:
        return self.policy.get("purpose") == BROWSER

    def agent_view(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in
                ("alias", "type", "mode", "hints", "status", "expires_at", "uses_left")}

    def admin_view(self) -> dict[str, Any]:
        return {"id": self.id, **self.agent_view(), "denied_count": self.denied_count,
                "policy": self.policy}


def normalize(type_: str, raw: str) -> str:
    if type_ == "phone":
        return normalize_phone(raw)
    if type_ == "addr":
        return re.sub(r"[\s,]+", " ", unicodedata.normalize("NFKC", raw)).strip()
    if type_ in ("name", "email"):
        return re.sub(r"\s+", "", unicodedata.normalize("NFKC", raw)).casefold()
    return normalize_digits(raw)


def check_value(type_: str, raw: str) -> None:
    value = normalize(type_, raw)
    ok = not any(unicodedata.category(c) == "Cc" for c in raw) and {
        "addr": lambda: len(raw) >= 5 and len(re.sub(r"\W", "", raw)) >= 5,
        "phone": lambda: re.fullmatch(r"0(?:1[016789][0-9]{7,8}|[2-7][0-9]{7,10})", value),
        # 0 뿐인 값은 응답의 온갖 숫자를 가리므로 받지 않는다
        "acct": lambda: re.fullmatch(r"[0-9]{8,16}", value) and len(value.lstrip("0")) >= 6,
        "card": lambda: re.fullmatch(r"[0-9]{12,19}", value) and value[0] != "0" and luhn_valid(value),
        "num": lambda: re.fullmatch(r"[0-9]{13,19}", value) and len(value.lstrip("0")) >= 6,
        "rrn": lambda: re.fullmatch(r"[0-9]{6}[1-8][0-9]{6}", value),
        # 한 글자 이름은 응답의 온갖 글자를 가리므로 받지 않는다
        "name": lambda: re.fullmatch(r"[^\W\d_](?:[ .'·\-]?[^\W\d_]){1,49}", unicodedata.normalize("NFC", raw)),
        "email": lambda: re.fullmatch(r"[A-Za-z0-9._%+\-]{2,64}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}", raw),
    }[type_]()
    # 원문이 토큰 모양이면 egress canary 가 진짜 값을 토큰으로 오인한다
    if not ok or re.search(_ANY_SHAPE, raw):
        raise VaultError(400, "INVALID_VALUE")


def _hints(type_: str, raw: str, fields: list[str] | None, level: str, bank: str | None) -> dict[str, Any]:
    if fields is None:
        fields = list(HINT_FIELDS["addr"]) if type_ == "addr" else []
    if set(fields) - set(HINT_FIELDS[type_]):
        raise VaultError(400, "INVALID_HINT_FIELD")
    hints: dict[str, Any] = {}
    words = normalize("addr", raw).split(" ")
    # 시/도로 시작하지 않는 주소는 첫 단어가 도로명일 수 있어 region 을 내지 않는다.
    region = words[0] if _SIDO.fullmatch(words[0]) else None
    if region and level == "sigungu" and len(words) > 1 and re.fullmatch(r"[가-힣]+[시군구]", words[1]):
        region += " " + words[1]
    if "region" in fields and region:
        hints["region"] = region
    if "is_remote_area" in fields:
        hints["is_remote_area"] = "제주" in words[0] or "울릉" in raw
    if "bank" in fields and bank:
        if not re.fullmatch(r"[가-힣A-Za-z ]{1,20}", bank):
            raise VaultError(400, "INVALID_BANK")
        hints["bank"] = bank
    if "last4" in fields:
        hints["last4"] = normalize(type_, raw)[-4:]
    return hints


class Vault:
    def __init__(self, db: Database, keyring: Keyring, salt: str, max_denied: int, claim: bool = True):
        """claim: 이 프로세스의 키를 '쓰는 키'로 등록한다. 서버만 한다(CLI 는 rotate_key 로만 바꾼다)."""
        self._db = db
        self._keyring = keyring
        self._salt = salt.encode()
        self._max_denied = max_denied
        db.init(_SCHEMA)
        self._widen_types()
        db.init(CONTROL_SCHEMA)
        if claim:
            with db.tx() as tx:
                self._set_active_kid(tx, keyring.active_kid)

    @staticmethod
    def _set_active_kid(db: sqlite3.Connection, kid: str) -> None:
        db.execute("INSERT OR REPLACE INTO control VALUES ('active_kid', ?)", (kid,))

    def _widen_types(self) -> None:
        """예전 DB 는 새 종류(rrn·num)를 CHECK 로 막는다. CHECK 는 고칠 수 없어 표를 한 트랜잭션으로 옮긴다."""
        with self._db.tx() as db:
            old = db.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tokens'").fetchone()
            if "'num'" in old["sql"]:
                return
            names = ", ".join(r["name"] for r in db.execute("PRAGMA table_info(tokens)"))
            db.execute("ALTER TABLE tokens RENAME TO tokens_old")
            db.execute(_SCHEMA.split(";")[0])
            db.execute(f"INSERT INTO tokens ({names}) SELECT {names} FROM tokens_old")
            db.execute("DROP TABLE tokens_old")

    def _real_hash(self, type_: str, raw: str, purpose: str = "") -> str:
        message = f"{purpose}{type_}:{normalize(type_, raw)}".encode()
        return hmac.new(self._salt, message, hashlib.sha256).hexdigest()

    # ---- 발급·조회·폐기 ----

    def issue(
        self, type_: str, value: str, mode: str, policy: dict[str, Any],
        alternates: list[str] = (), hint_fields: list[str] | None = None,
        hint_level: str = "sido", postcode: str | None = None, bank: str | None = None,
    ) -> Token:
        value = value.strip()
        for raw in (value, *alternates):
            check_value(type_, raw)
        if mode == "fpt" and type_ not in FPT_SHAPES:
            raise VaultError(400, "FPT_UNSUPPORTED")
        if mode == "fpt" and type_ == "phone" and not re.fullmatch(r"010\d{8}", normalize_phone(value)):
            raise VaultError(400, "FPT_UNSUPPORTED")
        if postcode and type_ != "addr":
            raise VaultError(400, "INVALID_POSTCODE")
        hints = _hints(type_, value, hint_fields, hint_level, bank)
        others = [*alternates, *([postcode] if postcode else [])]
        if hints:  # 에이전트에게 보일 힌트에 원문이 섞이면 발급하지 않는다
            secret = Secret("tok_check", type_, value, others, hints.get("region", ""))
            red = build_redactor([secret])
            shown = {k: v for k, v in hints.items() if k != "last4"}  # 끝 네 자리는 관리자가 골라서 공개한 것
            if red.sanitize_json(shown) != shown:
                raise FailClosedError("HINT_LEAK")
        real_hash = self._real_hash(type_, value, policy.get("purpose", ""))
        token_id = "t_" + uuid.uuid4().hex
        sealed = self._keyring.seal(value, others, token_id)

        with self._db.tx() as db:
            # 켜 둔 사이 rotate-key 가 돌았으면, 곧 지워질 수 있는 옛 키로 새 기록을 만들지 않는다.
            kid = db.execute("SELECT value FROM control WHERE name = 'active_kid'").fetchone()
            if kid is None or kid["value"] != self._keyring.active_kid:
                raise FailClosedError("KEY_ROTATED")
            if db.execute("SELECT 1 FROM tokens WHERE real_hash = ?", (real_hash,)).fetchone():
                raise VaultError(409, "DUPLICATE_VALUE")
            for _ in range(10):
                alias = generate_fpt(type_) if mode == "fpt" else f"tok_{type_}_{secrets.token_hex(6)}"
                if not db.execute(
                    "SELECT 1 FROM tokens WHERE alias = ? OR real_hash = ?",
                    (alias, self._real_hash(type_, alias)),
                ).fetchone():
                    break
            else:
                raise VaultError(409, "ALIAS_EXHAUSTED")
            db.execute(
                "INSERT INTO tokens (id, alias, mode, type, kid, wrapped_dek, ciphertext,"
                " alternates_enc, real_hash, hints_json, policy_json, created_at, expires_at,"
                " uses_left) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (token_id, alias, mode, type_, sealed.kid, sealed.wrapped_dek, sealed.ciphertext,
                 sealed.alternates_enc, real_hash, json.dumps(hints, ensure_ascii=False),
                 json.dumps(policy, ensure_ascii=False), now_iso(), now_iso(policy["ttl_seconds"]),
                 policy["max_uses"]),
            )
            row = db.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone()
        return Token.from_row(row)

    def browser_token(self, type_: str, value: str, ttl_seconds: int) -> tuple[Token, bool]:
        """채팅 글을 가릴 토큰과, 새로 만들었는지. 같은 값이 아직 살아 있으면 그 토큰을 다시 쓴다."""
        with self._db.tx() as db:
            row = db.execute(
                "SELECT * FROM tokens WHERE real_hash = ? AND ciphertext IS NOT NULL AND expires_at > ?",
                (self._real_hash(type_, value.strip(), BROWSER), now_iso()),
            ).fetchone()
        if row is not None:
            return Token.from_row(row), False
        if sum(t.browser and t.status not in ("purged", "revoked") for t in self.tokens()) >= MAX_BROWSER_TOKENS:
            raise VaultError(429, "TOO_MANY_BROWSER_TOKENS")
        policy = {
            "purpose": BROWSER, "ttl_seconds": ttl_seconds, "max_uses": 1, "amountless": True, "max_amount": None,
            "allowed_hosts": [], "allowed_path_prefixes": [], "allowed_methods": [], "allowed_fields": [],
        }
        return self.issue(type_, value, "opaque", policy), True

    def reveal_browser(self, aliases: Iterable[str]) -> list[Secret]:
        """브라우저 토큰만 푼다. 관리자가 등록한 토큰과 만료된 토큰은 조용히 뺀다."""
        mine = {t.alias for t in self.tokens() if t.browser and t.status in ("active", "frozen")}
        return self.reveal(a for a in dict.fromkeys(aliases) if a in mine)

    def tokens(self) -> list[Token]:
        with self._db.tx() as db:
            rows = db.execute("SELECT * FROM tokens ORDER BY created_at, id").fetchall()
        return [Token.from_row(r) for r in rows]

    def revoke(self, id_or_alias: str) -> Token | None:
        with self._db.tx() as db:
            row = db.execute(
                "SELECT * FROM tokens WHERE id = ? OR alias = ?", (id_or_alias, id_or_alias)
            ).fetchone()
            if row is None:
                return None
            db.execute(f"UPDATE tokens SET status = 'revoked', {_SHRED} WHERE id = ?", (row["id"],))
        return Token.from_row(row)

    def purge_expired(self, now: str | None = None) -> list[Token]:
        """만료된 토큰을 파쇄한다. 동결된 토큰도 만료되면 함께 지운다(원문이 남지 않게)."""
        with self._db.tx() as db:
            rows = db.execute(
                "SELECT * FROM tokens WHERE expires_at <= ? AND status IN ('active', 'frozen', 'expired')",
                (now or now_iso(),),
            ).fetchall()
            for r in rows:
                db.execute(f"UPDATE tokens SET status = 'purged', {_SHRED} WHERE id = ?", (r["id"],))
        return [Token.from_row(r) for r in rows]

    # ---- 사용 ----

    def record_denial(self, tokens: Iterable[Token]) -> list[Token]:
        """거부 횟수를 올리고, 한도에 닿아 새로 동결된 토큰을 돌려준다."""
        frozen = []
        with self._db.tx() as db:
            for t in tokens:
                db.execute("UPDATE tokens SET denied_count = denied_count + 1 WHERE id = ?", (t.id,))
                if db.execute(
                    "UPDATE tokens SET status = 'frozen'"
                    " WHERE id = ? AND status = 'active' AND denied_count >= ?",
                    (t.id, self._max_denied),
                ).rowcount:
                    frozen.append(t)
        return frozen

    def was_executed(self, fp: str) -> bool:
        with self._db.tx() as db:
            return db.execute(
                "SELECT 1 FROM executions WHERE fingerprint = ? AND expires_at > ?", (fp, now_iso())
            ).fetchone() is not None

    def begin_execution(
        self, fp: str, tokens: list[Token], approval_id: str | None,
        steps: Iterable[Callable[[sqlite3.Connection], None]] = (), key: str | None = None,
    ) -> str:
        """지문 등록, 횟수 차감, steps(승인 소비·한도 차감 등)를 한 트랜잭션으로 한다.

        하나라도 예외를 내면 전부 되돌아간다. 업스트림 멱등 키를 돌려준다.
        """
        key, now = key or str(uuid.uuid4()), now_iso()
        with self._db.tx() as db:
            db.execute("DELETE FROM executions WHERE expires_at <= ?", (now,))
            if db.execute("SELECT 1 FROM executions WHERE fingerprint = ?", (fp,)).fetchone():
                raise Replayed
            for step in steps:
                step(db)
            for t in tokens:
                if not db.execute(
                    "UPDATE tokens SET uses_left = uses_left - 1, last_used_at = ? WHERE id = ?"
                    " AND status = 'active' AND uses_left > 0 AND expires_at > ?", (now, t.id, now),
                ).rowcount:
                    raise Unusable
            ttl = max(t.policy["ttl_seconds"] for t in tokens)
            db.execute(
                "INSERT INTO executions VALUES (?,?,?,?,?)", (fp, approval_id, key, now, now_iso(ttl))
            )
        return key

    def reveal(self, aliases: Iterable[str]) -> list[Secret]:
        """지정한 토큰만 푼다. 금고 전체를 한 번에 푸는 함수는 일부러 두지 않는다.

        부르는 쪽은 쓰고 나면 바로 참조를 버린다.
        """
        out = []
        for alias in aliases:
            with self._db.tx() as db:
                r = db.execute(
                    "SELECT * FROM tokens WHERE alias = ? AND ciphertext IS NOT NULL", (alias,)
                ).fetchone()
            if r is None:
                raise FailClosedError("TOKEN_UNAVAILABLE")
            raw, alternates = self._keyring.open(_sealed(r), r["id"])
            out.append(Secret(alias, r["type"], raw, alternates, json.loads(r["hints_json"]).get("region", "")))
        return out

    def readable(self) -> list[str]:
        """원문이 아직 남아 있는 토큰의 alias."""
        with self._db.tx() as db:
            return [r["alias"] for r in db.execute("SELECT alias FROM tokens WHERE ciphertext IS NOT NULL")]

    def check_keys(self) -> None:
        """남아 있는 기록 하나의 DEK 를 실제로 풀어 본다. 없으면 암·복호화가 되는지만 본다."""
        with self._db.tx() as db:
            r = db.execute("SELECT * FROM tokens WHERE ciphertext IS NOT NULL LIMIT 1").fetchone()
        self._keyring.rewrap(_sealed(r) if r else self._keyring.seal("check", [], "check"), self._keyring)

    def rewrap(self, target: Keyring) -> int:
        """남아 있는 모든 DEK 를 target 의 사용 중인 키로 다시 감싼다.

        한 트랜잭션이라 하나라도 실패하면 모든 기록이 옛 키 그대로 남는다.
        """
        with self._db.tx() as db:
            rows = db.execute("SELECT * FROM tokens WHERE ciphertext IS NOT NULL").fetchall()
            for r in rows:
                sealed = self._keyring.rewrap(_sealed(r), target)
                db.execute(
                    "UPDATE tokens SET kid = ?, wrapped_dek = ? WHERE id = ?",
                    (sealed.kid, sealed.wrapped_dek, r["id"]),
                )
            self._set_active_kid(db, target.active_kid)
        self._keyring = target
        return len(rows)


def _sealed(r: sqlite3.Row) -> Sealed:
    return Sealed(r["kid"], r["wrapped_dek"], r["ciphertext"], r["alternates_enc"])


@dataclass(frozen=True)
class Rotation:
    kid: str
    records: int
    removed: tuple[str, ...]


def rotate_key(vault: Vault, provider: KeyProvider, to: str | None = None, prune: bool = False) -> Rotation:
    """새 마스터 키를 만들어(또는 to 로 지정한 키로) 모든 기록의 DEK 를 다시 감싼다.

    순서: 새 키 저장(쓰는 키는 아직 옛것) → DB 한 번에 다시 감싸기 → 쓰는 키 교체 → (prune) 옛 키 삭제.
    어느 단계에서 멈춰도 DB 를 풀 키는 저장소에 남아 있다.
    """
    old = provider.load()
    if prune and not provider.writable:
        raise ConfigError("이 키 저장소에서는 옛 키를 직접 지워야 합니다(--prune 을 빼고 실행하세요).")
    if to is None:
        if not provider.writable:
            raise ConfigError("이 키 저장소에는 쓸 수 없습니다. 새 키를 직접 더하고 --to <키 id> 로 지정하세요.")
        kid = f"k{datetime.now(timezone.utc):%Y%m%d%H%M%S}{secrets.token_hex(2)}"
        keys = {**old.keys, kid: Fernet.generate_key().decode()}
        provider.store(KeyMaterial(keys, old.active_kid))
    else:
        kid, keys = to, dict(old.keys)
        if kid not in keys:
            raise ConfigError("--to 로 지정한 키가 키 저장소에 없습니다.")
    records = vault.rewrap(Keyring(keys, kid))
    removed = tuple(k for k in keys if k != kid) if prune else ()
    if provider.writable:
        provider.store(KeyMaterial({k: v for k, v in keys.items() if k not in removed}, kid))
    return Rotation(kid, records, removed)


def alias_pattern(aliases: Iterable[str]) -> re.Pattern[str]:
    """등록된 alias 와, 등록되지 않았더라도 토큰 모양인 글자를 찾는다."""
    known = sorted(aliases, key=len, reverse=True)
    return re.compile("|".join([*map(re.escape, known), _ANY_SHAPE]))
