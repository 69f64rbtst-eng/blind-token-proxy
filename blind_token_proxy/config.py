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
from typing import Any

from cryptography.fernet import Fernet

from .keys import PROVIDERS, ConfigError, get_provider, read_secret
from .limits import SpendRule, parse_rules
from .netguard import SSRFBlocked, split_host_entry

LOOPBACK = ("127.0.0.1", "localhost", "::1")
ENVIRONMENTS = ("dev", "test", "prod")
_PLACEHOLDER = re.compile(r"change.?me|placeholder|dummy|example|password|replace.?me|your.?(?:token|secret|key)", re.I)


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
    btp_env: str = "dev"
    key_provider: str = "env"
    # 승인·재개에 쓰는 별도 비밀. 없으면 아무도 승인할 수 없다(403).
    approver_token: str | None = field(default=None, repr=False)
    allowed_domains: tuple[str, ...] = ()  # 비어 있으면 토큰 정책만 본다. prod 에서는 필수
    spend_limits: tuple[SpendRule, ...] = ()
    limit_utc_offset_hours: int = 9  # 하루·한 달을 가르는 시각. 기본은 한국 시간
    strict_response_schema: bool = False
    allow_nonlocal_bind: bool = False
    max_pending_approvals: int = 20
    approval_ui_port: int = 8002  # 0 이면 승인 화면을 켜지 않는다
    webhook_url: str | None = field(default=None, repr=False)
    webhook_kind: str = "generic"
    # 크롬 확장. 확장 ID 와 페어링 토큰을 둘 다 정해야 /ext 경로가 생긴다.
    allowed_ext_id: str | None = None
    ext_pairing_token: str | None = field(default=None, repr=False)
    ext_token_ttl_seconds: int = 24 * 3600
    # 메신저 승인 봇. 봇 토큰을 정하면 켜진다. 기본 모드는 모두 밖으로 나가는 연결만 쓴다.
    telegram_bot_token: str | None = field(default=None, repr=False)
    telegram_chat_id: str | None = None
    telegram_allowed_user_ids: tuple[str, ...] = ()
    telegram_mode: str = "polling"  # polling | webhook
    telegram_webhook_secret: str | None = field(default=None, repr=False)
    slack_bot_token: str | None = field(default=None, repr=False)
    slack_app_token: str | None = field(default=None, repr=False)
    slack_channel_id: str | None = None
    slack_allowed_approver_ids: tuple[str, ...] = ()
    slack_mode: str = "socket"  # socket | webhook
    slack_signing_secret: str | None = field(default=None, repr=False)
    btp_bot_stepup_threshold: int = 100_000  # 원. 넘으면 메신저에서 승인할 수 없다
    idle_timeout_minutes: int = 0  # 이만큼 쓰지 않으면 스스로 종료한다. 0 이면 끄지 않는다
    payment_drain_seconds: int = 30  # 종료할 때 결제·변경 요청을 기다리는 시간
    # 사진 가리기. 받는 크기와 글자 인식 자식 프로그램의 제한
    max_image_bytes: int = 10 * 1024 * 1024
    max_image_pixels: int = 25_000_000
    ocr_engine: str = "auto"  # auto(깔린 것 모두) | rapidocr | tesseract
    ocr_timeout_seconds: int = 20
    ocr_concurrency: int = 1
    bot_webhook_port: int = 0  # webhook 모드에서만. 언제나 127.0.0.1 에 연다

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
        if self.btp_env not in ENVIRONMENTS:
            raise ConfigError("BTP_ENV 는 dev, test, prod 중 하나여야 합니다.")
        if self.key_provider not in PROVIDERS:
            raise ConfigError("KEY_PROVIDER 는 " + ", ".join(PROVIDERS) + " 중 하나여야 합니다.")
        if self.approver_token is not None:
            if len(self.approver_token) < 16:
                raise ConfigError("APPROVER_TOKEN 은 16자 이상이어야 합니다.")
            if self.approver_token in (self.admin_token, self.agent_token):
                raise ConfigError("APPROVER_TOKEN 은 ADMIN_TOKEN·AGENT_TOKEN 과 달라야 합니다.")
        try:
            for entry in self.allowed_domains:
                split_host_entry(entry)
        except SSRFBlocked:
            raise ConfigError("ALLOWED_DOMAINS 에 올바르지 않은 항목이 있습니다.") from None
        if self.webhook_kind not in ("generic", "slack"):
            raise ConfigError("WEBHOOK_KIND 는 generic 또는 slack 이어야 합니다.")
        if not -12 <= self.limit_utc_offset_hours <= 14:
            raise ConfigError("LIMIT_UTC_OFFSET_HOURS 는 -12 에서 14 사이여야 합니다.")
        if self.proxy_host not in LOOPBACK and not self.allow_nonlocal_bind:
            raise ConfigError("PROXY_HOST 가 루프백이 아닙니다. 정말 필요하면 ALLOW_NONLOCAL_BIND=1 을 함께 쓰세요.")
        if type(self.idle_timeout_minutes) is not int or not 0 <= self.idle_timeout_minutes <= 100_000:
            raise ConfigError("IDLE_TIMEOUT_MINUTES 는 0 이상의 정수여야 합니다.")
        if type(self.payment_drain_seconds) is not int or not 5 <= self.payment_drain_seconds <= 600:
            raise ConfigError("PAYMENT_DRAIN_SECONDS 는 5 에서 600 사이의 정수여야 합니다.")
        for name, low, high in (
            ("max_image_bytes", 1024, 30 * 1024 * 1024), ("max_image_pixels", 10_000, 50_000_000),
            ("ocr_timeout_seconds", 1, 24),  # 크롬은 30초 넘게 답이 없는 요청을 끊는다
            ("ocr_concurrency", 1, 2),
        ):
            if type(getattr(self, name)) is not int or not low <= getattr(self, name) <= high:
                raise ConfigError(f"{name.upper()} 는 {low} 에서 {high} 사이의 정수여야 합니다.")
        if self.ocr_engine not in ("auto", "rapidocr", "tesseract"):
            raise ConfigError("OCR_ENGINE 은 auto, rapidocr, tesseract 중 하나여야 합니다.")
        self._check_extension()
        self._check_bots()
        if self.btp_env == "prod":
            self._check_prod()

    def _check_extension(self) -> None:
        if (self.allowed_ext_id is None) != (self.ext_pairing_token is None):
            raise ConfigError("ALLOWED_EXT_ID 와 EXT_PAIRING_TOKEN 은 함께 정해야 합니다.")
        if self.allowed_ext_id is None:
            return
        if not re.fullmatch(r"[a-p]{32}", self.allowed_ext_id):
            raise ConfigError("ALLOWED_EXT_ID 는 크롬 확장 ID(소문자 a~p 32자) 하나여야 합니다.")
        if len(self.ext_pairing_token) < 32:
            raise ConfigError("EXT_PAIRING_TOKEN 은 32자 이상이어야 합니다.")
        if self.ext_pairing_token in (self.admin_token, self.agent_token, self.approver_token):
            raise ConfigError("EXT_PAIRING_TOKEN 은 다른 토큰과 달라야 합니다.")
        if not 60 <= self.ext_token_ttl_seconds <= 30 * 24 * 3600:
            raise ConfigError("EXT_TOKEN_TTL_SECONDS 는 60초에서 30일 사이여야 합니다.")

    def _check_bots(self) -> None:
        """누가 누를 수 있는지가 빠졌거나 모드에 필요한 비밀이 없으면 기동하지 않는다."""
        shapes = (
            ("TELEGRAM", self.telegram_bot_token, r"\d{5,20}:[A-Za-z0-9_\-]{30,}",
             self.telegram_chat_id, r"-?\d{1,20}", self.telegram_allowed_user_ids, r"\d{1,20}"),
            ("SLACK", self.slack_bot_token, r"xoxb-[A-Za-z0-9\-]{10,}",
             self.slack_channel_id, r"[CDG][A-Z0-9]{6,20}", self.slack_allowed_approver_ids, r"[UW][A-Z0-9]{6,20}"),
        )
        for name, token, token_shape, chat, chat_shape, users, user_shape in shapes:
            if token is None:
                if chat or users:
                    raise ConfigError(f"{name}_BOT_TOKEN 없이 {name} 승인 봇 설정이 있습니다.")
                continue
            if not self.approver_token:
                raise ConfigError("승인 봇을 쓰려면 APPROVER_TOKEN 이 필요합니다.")
            if not re.fullmatch(token_shape, token):
                raise ConfigError(f"{name}_BOT_TOKEN 의 모양이 올바르지 않습니다.")
            if not re.fullmatch(chat_shape, chat or ""):
                raise ConfigError(f"{name} 봇이 쓸 대화방 ID 가 없거나 모양이 올바르지 않습니다.")
            if not users or any(not re.fullmatch(user_shape, u) for u in users):
                raise ConfigError(f"{name} 봇에서 승인할 수 있는 사용자 ID 목록이 없거나 모양이 올바르지 않습니다.")
        if self.telegram_mode not in ("polling", "webhook") or self.slack_mode not in ("socket", "webhook"):
            raise ConfigError("TELEGRAM_MODE 는 polling·webhook, SLACK_MODE 는 socket·webhook 중 하나여야 합니다.")
        if self.telegram_bot_token and self.telegram_mode == "webhook" and not re.fullmatch(
            r"[A-Za-z0-9_\-]{32,256}", self.telegram_webhook_secret or ""
        ):
            raise ConfigError("TELEGRAM_MODE=webhook 에는 32자 이상의 TELEGRAM_WEBHOOK_SECRET 이 필요합니다.")
        if self.slack_bot_token:
            if self.slack_mode == "socket" and not re.fullmatch(r"xapp-[A-Za-z0-9\-]{10,}", self.slack_app_token or ""):
                raise ConfigError("SLACK_MODE=socket 에는 xapp- 로 시작하는 SLACK_APP_TOKEN 이 필요합니다.")
            if self.slack_mode == "webhook" and len(self.slack_signing_secret or "") < 16:
                raise ConfigError("SLACK_MODE=webhook 에는 SLACK_SIGNING_SECRET 이 필요합니다.")
        if self.bot_webhooks and not 0 < self.bot_webhook_port < 65536:
            raise ConfigError("webhook 모드에는 BOT_WEBHOOK_PORT 가 필요합니다.")
        if self.btp_bot_stepup_threshold < 0:
            raise ConfigError("BTP_BOT_STEPUP_THRESHOLD 는 0 이상이어야 합니다.")

    @property
    def bot_webhooks(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_mode == "webhook"
                    or self.slack_bot_token and self.slack_mode == "webhook")

    def _check_prod(self) -> None:
        """운영에서 위험한 설정이면 기동하지 않는다."""
        if PROVIDERS[self.key_provider].plaintext:
            raise ConfigError("BTP_ENV=prod 에서는 KEY_PROVIDER=env(평문 키)를 쓸 수 없습니다.")
        if not self.approver_token:
            raise ConfigError("BTP_ENV=prod 에서는 APPROVER_TOKEN 이 필요합니다.")
        for name in ("admin_token", "agent_token", "approver_token", "audit_hmac_salt"):
            value = getattr(self, name)
            if weak_secret(value):
                raise ConfigError(f"{name.upper()} 이 짧거나 예시 값으로 보입니다. btp gen-env 로 새로 만드세요.")
        if self.ext_pairing_token and weak_secret(self.ext_pairing_token):
            raise ConfigError("EXT_PAIRING_TOKEN 이 짧거나 예시 값으로 보입니다. btp pair-extension 으로 새로 만드세요.")
        if not self.allowed_domains:
            raise ConfigError("BTP_ENV=prod 에서는 ALLOWED_DOMAINS 가 필요합니다.")
        if self.allow_local_mock:
            raise ConfigError("BTP_ENV=prod 에서는 ALLOW_LOCAL_MOCK 을 켤 수 없습니다.")
        if not self.strict_response_schema:
            raise ConfigError("BTP_ENV=prod 에서는 RESPONSE_SCHEMA=strict 여야 합니다.")

    @classmethod
    def from_env(cls, env_file: str | Path = ".env") -> Settings:
        """프로세스 환경변수가 .env 파일보다 우선한다."""
        env = load_env(env_file)

        def required(name: str) -> str:
            value = read_secret(env, name)
            if not value:
                raise ConfigError(f"{name} 이(가) 없습니다. .env.example 을 참고하세요.")
            return value

        mode, provider_name = env.get("BTP_ENV") or "dev", env.get("KEY_PROVIDER") or "env"
        provider = get_provider(provider_name, env)
        if mode == "prod" and (provider.plaintext or env.get("VAULT_MASTER_KEYS")):
            raise ConfigError("BTP_ENV=prod 에서는 마스터 키를 환경변수나 .env 에 둘 수 없습니다(KEY_PROVIDER 참고).")
        material = provider.load()

        schema = env.get("RESPONSE_SCHEMA") or ("strict" if mode == "prod" else "loose")
        if schema not in ("strict", "loose"):
            raise ConfigError("RESPONSE_SCHEMA 는 strict 또는 loose 여야 합니다.")
        options: dict[str, Any] = {
            "btp_env": mode, "key_provider": provider_name, "strict_response_schema": schema == "strict",
            "approver_token": read_secret(env, "APPROVER_TOKEN"),
            "toss_test_secret_key": read_secret(env, "TOSS_TEST_SECRET_KEY"),
            "webhook_url": read_secret(env, "WEBHOOK_URL"),
        }
        for name in ("EXT_PAIRING_TOKEN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_WEBHOOK_SECRET", "SLACK_BOT_TOKEN",
                     "SLACK_APP_TOKEN", "SLACK_SIGNING_SECRET"):
            options[name.lower()] = read_secret(env, name)

        def names(value: str) -> tuple[str, ...]:
            return tuple(x.strip() for x in value.split(",") if x.strip())

        for name, convert in (
            ("DB_PATH", str), ("MOCK_SHOP_DB_PATH", str), ("PROXY_HOST", str), ("PROXY_PORT", int),
            ("MOCK_SHOP_URL", str), ("ALLOW_LOCAL_MOCK", lambda v: v == "1"),
            ("REQUEST_TIMEOUT_SECONDS", float), ("CONNECT_TIMEOUT_SECONDS", float),
            ("MAX_REQUEST_BYTES", int), ("MAX_RESPONSE_BYTES", int), ("MAX_JSON_DEPTH", int),
            ("DEFAULT_TTL_SECONDS", int), ("APPROVAL_TTL_SECONDS", int), ("MAX_DENIED_ATTEMPTS", int),
            ("ALLOWED_DOMAINS", names),
            ("SPEND_LIMITS", parse_rules), ("LIMIT_UTC_OFFSET_HOURS", int),
            ("ALLOW_NONLOCAL_BIND", lambda v: v == "1"), ("MAX_PENDING_APPROVALS", int), ("APPROVAL_UI_PORT", int), ("WEBHOOK_KIND", str),
            ("ALLOWED_EXT_ID", str), ("EXT_TOKEN_TTL_SECONDS", int), ("BOT_WEBHOOK_PORT", int),
            ("TELEGRAM_CHAT_ID", str), ("TELEGRAM_ALLOWED_USER_IDS", names), ("TELEGRAM_MODE", str),
            ("SLACK_CHANNEL_ID", str), ("SLACK_ALLOWED_APPROVER_IDS", names), ("SLACK_MODE", str),
            ("BTP_BOT_STEPUP_THRESHOLD", int), ("IDLE_TIMEOUT_MINUTES", _whole),
            ("PAYMENT_DRAIN_SECONDS", _whole), ("MAX_IMAGE_BYTES", int), ("MAX_IMAGE_PIXELS", int), ("OCR_ENGINE", str),
            ("OCR_TIMEOUT_SECONDS", _whole), ("OCR_CONCURRENCY", _whole),
        ):
            if env.get(name):
                try:
                    options[name.lower()] = convert(env[name])
                except ValueError:
                    raise ConfigError(f"{name} 값이 올바르지 않습니다.") from None
        return cls(
            admin_token=required("ADMIN_TOKEN"),
            agent_token=required("AGENT_TOKEN"),
            master_keys=material.keys,
            active_kid=material.active_kid,
            audit_hmac_salt=required("AUDIT_HMAC_SALT"),
            **options,
        )


def _whole(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,6}", value):  # int() 는 "+5"·"1_0"·" 5 " 도 받는다
        raise ValueError
    return int(value)


def weak_secret(value: str) -> bool:
    return len(value) < 32 or len(set(value)) < 10 or _PLACEHOLDER.search(value) is not None


def load_env(env_file: str | Path = ".env") -> dict[str, str]:
    return {**_read_env_file(Path(env_file)), **os.environ}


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
    print(f"APPROVER_TOKEN={secrets.token_urlsafe(32)}")
    print(f"VAULT_MASTER_KEYS={json.dumps(keys, separators=(',', ':'))}")
    print("VAULT_ACTIVE_KID=k1")
    print(f"AUDIT_HMAC_SALT={secrets.token_hex(32)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
