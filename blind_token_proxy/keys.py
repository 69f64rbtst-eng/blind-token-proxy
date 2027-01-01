"""마스터 키를 어디서 가져오는지(KeyProvider).

env        : 환경변수·.env 의 평문. dev/test 전용이며 BTP_ENV=prod 에서는 거부한다.
os_keyring : Windows 자격 증명 관리자, macOS 키체인, Linux Secret Service (pip install "blind-token-proxy[keyring]")
vault_http : HashiCorp Vault KV v2 HTTP API
aws_kms    : 이름만 있다. 구현하지 않았으므로 고르면 언제나 기동을 거부한다.
"""
from __future__ import annotations

import json
import ssl
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
from cryptography.fernet import Fernet


class ConfigError(Exception):
    """메시지에 설정값을 넣지 않는다."""


class KeyMissing(ConfigError):
    """저장소에 연결됐지만 아직 키가 없다."""


@dataclass(frozen=True)
class KeyMaterial:
    keys: Mapping[str, str] = field(repr=False)
    active_kid: str

    def __post_init__(self) -> None:
        if not isinstance(self.keys, Mapping) or not self.keys or self.active_kid not in self.keys:
            raise ConfigError("마스터 키 목록에 사용 중인 키(active kid)가 있어야 합니다.")
        try:
            for key in self.keys.values():
                Fernet(key)
        except (ValueError, TypeError, AttributeError):
            raise ConfigError("올바르지 않은 Fernet 마스터 키가 있습니다.") from None

    def dump(self) -> str:
        return json.dumps({"active_kid": self.active_kid, "keys": dict(self.keys)}, separators=(",", ":"))

    @classmethod
    def parse(cls, text: str) -> KeyMaterial:
        try:
            data = json.loads(text)
            return cls(data["keys"], data["active_kid"])
        except (ValueError, KeyError, TypeError):
            raise ConfigError("키 저장소의 내용이 올바른 형식이 아닙니다.") from None


class KeyProvider(ABC):
    name: str
    plaintext = False  # 평문으로 두는 저장소인가(운영 금지)
    writable = True

    def __init__(self, env: Mapping[str, str]):
        self._env = env

    @abstractmethod
    def load(self) -> KeyMaterial: ...

    @abstractmethod
    def store(self, material: KeyMaterial) -> None:
        """새 키를 저장한다. 실패하면 ConfigError 이고 옛 내용이 그대로 남아야 한다."""


class EnvKeyProvider(KeyProvider):
    name = "env"
    plaintext = True
    writable = False

    def load(self) -> KeyMaterial:
        raw, kid = self._env.get("VAULT_MASTER_KEYS"), self._env.get("VAULT_ACTIVE_KID")
        if not raw or not kid:
            raise ConfigError("VAULT_MASTER_KEYS 와 VAULT_ACTIVE_KID 가 필요합니다. .env.example 을 참고하세요.")
        try:
            return KeyMaterial(json.loads(raw), kid)
        except ValueError:
            raise ConfigError("VAULT_MASTER_KEYS 는 JSON 객체여야 합니다.") from None

    def store(self, material: KeyMaterial) -> None:
        raise ConfigError("env 키 저장소에는 쓸 수 없습니다. 새 키를 직접 더하고 --to 로 지정하세요.")


class OSKeyringProvider(KeyProvider):
    name = "os_keyring"
    SERVICE, USER = "blind-token-proxy", "master-keys"
    # keyring 은 안전한 저장소가 없으면 평문 파일이나 빈 저장소로 넘어갈 수 있어, 아는 것만 받는다.
    _TRUSTED = (
        "keyring.backends.Windows", "keyring.backends.macOS", "keyring.backends.SecretService",
        "keyring.backends.libsecret", "keyring.backends.kwallet",
    )

    def _backend(self):
        try:
            import keyring
        except ImportError:
            raise ConfigError('keyring 이 없습니다. pip install "blind-token-proxy[keyring]"') from None
        backend = keyring.get_keyring()
        for b in getattr(backend, "backends", None) or [backend]:
            if not type(b).__module__.startswith(self._TRUSTED):
                raise ConfigError("이 컴퓨터에서 안전한 OS 키 저장소를 찾지 못했습니다.")
        return backend

    def _service(self) -> str:
        return self._env.get("OS_KEYRING_SERVICE") or self.SERVICE

    def load(self) -> KeyMaterial:
        backend = self._backend()
        try:
            text = backend.get_password(self._service(), self.USER)
        except Exception:
            raise ConfigError("OS 키 저장소를 읽지 못했습니다.") from None
        if not text:
            raise KeyMissing("OS 키 저장소에 마스터 키가 없습니다. btp key init 을 먼저 실행하세요.")
        return KeyMaterial.parse(text)

    def store(self, material: KeyMaterial) -> None:
        backend = self._backend()
        try:
            backend.set_password(self._service(), self.USER, material.dump())
        except Exception:
            raise ConfigError("OS 키 저장소에 쓰지 못했습니다.") from None


class VaultHTTPProvider(KeyProvider):
    """HashiCorp Vault KV v2. 비밀의 data 에 {"material": "<KeyMaterial JSON>"} 을 둔다."""

    name = "vault_http"

    def __init__(self, env: Mapping[str, str], transport: httpx.BaseTransport | None = None):
        super().__init__(env)
        self._transport = transport
        self._version = 0  # check-and-set: 읽은 뒤 누가 바꿨으면 덮어쓰지 않는다

    def _request(self, method: str, payload: dict | None = None) -> httpx.Response:
        address = self._env.get("VAULT_ADDR", "")
        try:
            parts = urlsplit(address)
            loopback = parts.hostname in ("127.0.0.1", "::1", "localhost")
        except ValueError:
            raise ConfigError("VAULT_ADDR 이 올바르지 않습니다.") from None
        if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
            raise ConfigError("VAULT_ADDR 은 https 여야 합니다(루프백만 http 허용).")
        token = read_secret(self._env, "VAULT_TOKEN")
        if not token:
            raise ConfigError("VAULT_TOKEN 또는 VAULT_TOKEN_FILE 이 필요합니다.")
        mount = self._env.get("VAULT_KV_MOUNT") or "secret"
        path = self._env.get("VAULT_KV_PATH") or "blind-token-proxy"
        try:
            verify = ssl.create_default_context(cafile=self._env.get("VAULT_CACERT") or None)
            with httpx.Client(
                trust_env=False, follow_redirects=False, timeout=5, verify=verify, transport=self._transport
            ) as client:
                return client.request(
                    method, f"{address.rstrip('/')}/v1/{quote(mount)}/data/{quote(path)}",
                    headers={"X-Vault-Token": token}, json=payload,
                )
        except (httpx.HTTPError, httpx.InvalidURL, OSError):
            raise ConfigError("Vault 에 연결하지 못했습니다.") from None

    def load(self) -> KeyMaterial:
        r = self._request("GET")
        if r.status_code == 404:
            raise KeyMissing("Vault 에 마스터 키가 없습니다. btp key init 을 먼저 실행하세요.")
        if r.status_code != 200:
            raise ConfigError(f"Vault 가 키를 주지 않았습니다(HTTP {r.status_code}).")
        try:
            data = r.json()["data"]
            self._version = int(data["metadata"]["version"])
            text = data["data"]["material"]
        except (ValueError, KeyError, TypeError):
            raise ConfigError("키 저장소의 내용이 올바른 형식이 아닙니다.") from None
        return KeyMaterial.parse(text)

    def store(self, material: KeyMaterial) -> None:
        r = self._request("POST", {"options": {"cas": self._version}, "data": {"material": material.dump()}})
        if r.status_code not in (200, 204):
            raise ConfigError(f"Vault 에 쓰지 못했습니다(HTTP {r.status_code}).")
        try:
            self._version = int(r.json()["data"]["version"])
        except (ValueError, KeyError, TypeError):
            raise ConfigError("Vault 의 응답이 올바른 형식이 아닙니다.") from None


class AwsKmsProvider(KeyProvider):
    """자리만 잡아 둔 것. 구현할 때는 KMS 로 감싼 KeyMaterial 을 load 에서 Decrypt 한다."""

    name = "aws_kms"

    def load(self) -> KeyMaterial:
        raise ConfigError("aws_kms 키 저장소는 아직 구현되지 않았습니다.")

    def store(self, material: KeyMaterial) -> None:
        raise ConfigError("aws_kms 키 저장소는 아직 구현되지 않았습니다.")


PROVIDERS: dict[str, type[KeyProvider]] = {
    p.name: p for p in (EnvKeyProvider, OSKeyringProvider, VaultHTTPProvider, AwsKmsProvider)
}


def get_provider(name: str, env: Mapping[str, str]) -> KeyProvider:
    if name not in PROVIDERS:
        raise ConfigError("KEY_PROVIDER 는 " + ", ".join(PROVIDERS) + " 중 하나여야 합니다.")
    return PROVIDERS[name](env)


def read_secret(env: Mapping[str, str], name: str) -> str | None:
    """NAME 또는 NAME_FILE(도커 시크릿 등). 둘 다 있으면 어느 쪽이 맞는지 알 수 없으므로 거부한다."""
    path = env.get(name + "_FILE")
    if not path:
        return env.get(name) or None
    if env.get(name):
        raise ConfigError(f"{name} 과 {name}_FILE 중 하나만 쓰세요.")
    try:
        return Path(path).read_text(encoding="utf-8-sig").strip() or None
    except (OSError, UnicodeDecodeError):
        raise ConfigError(f"{name}_FILE 을 읽지 못했습니다.") from None
