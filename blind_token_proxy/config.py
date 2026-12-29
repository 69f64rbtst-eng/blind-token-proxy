"""설정. 비밀값이 빠졌거나 형식이 틀리면 기동하지 않는다."""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet


class ConfigError(Exception):
    """메시지에 설정값을 넣지 않는다."""


@dataclass(frozen=True)
class Settings:
    # repr=False: 설정을 실수로 로그에 찍어도 비밀값이 나오지 않게 한다.
    admin_token: str = field(repr=False)
    agent_token: str = field(repr=False)
    master_keys: Mapping[str, str] = field(repr=False)
    active_kid: str
    audit_hmac_salt: str = field(repr=False)
    toss_test_secret_key: str | None = field(default=None, repr=False)
    db_path: str = "./data/blind_token_proxy.db"
    mock_shop_db_path: str = "./data/mock_shop.db"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8000
    mock_shop_url: str = "http://127.0.0.1:8001"
    allow_local_mock: bool = False
    request_timeout_seconds: float = 15
    connect_timeout_seconds: float = 5
    max_request_bytes: int = 1024 * 1024
    max_response_bytes: int = 2 * 1024 * 1024
    max_json_depth: int = 10
    default_ttl_seconds: int = 900
    approval_ttl_seconds: int = 120
    max_denied_attempts: int = 5

    def __post_init__(self) -> None:
        for name in ("admin_token", "agent_token"):
            if len(getattr(self, name) or "") < 16:
                raise ConfigError(f"{name.upper()} 은 16자 이상이어야 합니다.")
        if self.admin_token == self.agent_token:
            raise ConfigError("ADMIN_TOKEN 과 AGENT_TOKEN 은 달라야 합니다.")
        if len(self.audit_hmac_salt or "") < 32:
            raise ConfigError("AUDIT_HMAC_SALT 가 없거나 너무 짧습니다.")
        if not self.master_keys or self.active_kid not in self.master_keys:
            raise ConfigError("VAULT_MASTER_KEYS 에 VAULT_ACTIVE_KID 의 키가 있어야 합니다.")
        # 라이브 키(live_)는 받지 않는다. 시연 코드로 진짜 결제가 일어나면 안 된다.
        if self.toss_test_secret_key and not re.fullmatch(r"test_sk_[A-Za-z0-9]{8,}", self.toss_test_secret_key):
            raise ConfigError("TOSS_TEST_SECRET_KEY 는 test_sk_ 로 시작하는 테스트 키여야 합니다.")
        try:
            for key in self.master_keys.values():
                Fernet(key)
        except (ValueError, TypeError):
            raise ConfigError("VAULT_MASTER_KEYS 에 올바르지 않은 Fernet 키가 있습니다.") from None

    @classmethod
    def from_env(cls, env_file: str | Path = ".env") -> Settings:
        """프로세스 환경변수가 .env 파일보다 우선한다."""
        env = {**_read_env_file(Path(env_file)), **os.environ}

        def required(name: str) -> str:
            if not env.get(name):
                raise ConfigError(f"{name} 이(가) 없습니다. .env.example 을 참고하세요.")
            return env[name]

        try:
            keys = json.loads(required("VAULT_MASTER_KEYS"))
        except ValueError:
            keys = None
        if not isinstance(keys, dict):
            raise ConfigError("VAULT_MASTER_KEYS 는 JSON 객체여야 합니다.")

        options = {}
        for name, convert in (
            ("TOSS_TEST_SECRET_KEY", str), ("DB_PATH", str), ("MOCK_SHOP_DB_PATH", str), ("PROXY_HOST", str), ("PROXY_PORT", int),
            ("MOCK_SHOP_URL", str), ("ALLOW_LOCAL_MOCK", lambda v: v == "1"),
            ("REQUEST_TIMEOUT_SECONDS", float), ("CONNECT_TIMEOUT_SECONDS", float),
            ("MAX_REQUEST_BYTES", int), ("MAX_RESPONSE_BYTES", int), ("MAX_JSON_DEPTH", int),
            ("DEFAULT_TTL_SECONDS", int), ("APPROVAL_TTL_SECONDS", int), ("MAX_DENIED_ATTEMPTS", int),
        ):
            if env.get(name):
                try:
                    options[name.lower()] = convert(env[name])
                except ValueError:
                    raise ConfigError(f"{name} 값이 올바르지 않습니다.") from None
        return cls(
            admin_token=required("ADMIN_TOKEN"),
            agent_token=required("AGENT_TOKEN"),
            master_keys=keys,
            active_kid=required("VAULT_ACTIVE_KID"),
            audit_hmac_salt=required("AUDIT_HMAC_SALT"),
            **options,
        )


def _read_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    out = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            out[name.strip()] = value
    return out


def main(argv: list[str]) -> int:
    if argv != ["gen-keys"]:
        print("사용법: python -m blind_token_proxy.config gen-keys", file=sys.stderr)
        return 2
    keys = {kid: Fernet.generate_key().decode() for kid in ("k1", "k2")}
    print(f"ADMIN_TOKEN={secrets.token_urlsafe(32)}")
    print(f"AGENT_TOKEN={secrets.token_urlsafe(32)}")
    print(f"VAULT_MASTER_KEYS={json.dumps(keys, separators=(',', ':'))}")
    print("VAULT_ACTIVE_KID=k1")
    print(f"AUDIT_HMAC_SALT={secrets.token_hex(32)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
