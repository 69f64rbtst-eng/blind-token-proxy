"""키링 + 토큰별 DEK 봉투 암호화.

마스터 키(KEK)는 DEK 만 감싸고, 원문은 토큰마다 다른 DEK 로 AES-256-GCM 암호화한다.
감싼 DEK 를 지우면 그 토큰의 암호문은 백업에 남아 있어도 풀 수 없다(암호 파쇄).
"""
from __future__ import annotations

import base64
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .redactor import FailClosedError

_GCM = b"gcm1:"


@dataclass(frozen=True)
class Sealed:
    kid: str
    wrapped_dek: bytes
    ciphertext: bytes
    alternates_enc: bytes | None


class Keyring:
    def __init__(self, keys: Mapping[str, str], active_kid: str):
        self._masters = {kid: Fernet(key) for kid, key in keys.items()}
        self._active = self.active_kid = active_kid

    def seal(self, raw: str, alternates: list[str], context: str) -> Sealed:
        """context(토큰 id)를 함께 인증한다. 암호문을 다른 기록으로 옮겨 붙이면 풀리지 않는다."""
        dek = AESGCM.generate_key(bit_length=256)
        return Sealed(
            kid=self._active,
            wrapped_dek=self._masters[self._active].encrypt(dek),
            ciphertext=_encrypt(dek, raw, f"{context}:value"),
            alternates_enc=_encrypt(dek, json.dumps(alternates), f"{context}:alternates") if alternates else None,
        )

    def rewrap(self, sealed: Sealed, target: Keyring) -> Sealed:
        """DEK 만 새 마스터 키로 다시 감싼다. 원문은 풀지 않는다."""
        dek = self._unwrap(sealed)
        new = replace(sealed, kid=target._active, wrapped_dek=target._masters[target._active].encrypt(dek))
        if target._unwrap(new) != dek:
            raise FailClosedError("REWRAP_FAILED")
        return new

    def _unwrap(self, sealed: Sealed) -> bytes:
        try:
            return self._masters[sealed.kid].decrypt(sealed.wrapped_dek)
        except (KeyError, InvalidToken, TypeError):
            raise FailClosedError("DECRYPT_FAILED") from None

    def open(self, sealed: Sealed, context: str) -> tuple[str, list[str]]:
        dek = self._unwrap(sealed)
        try:
            raw = _decrypt(dek, sealed.ciphertext, f"{context}:value")
            alternates = (
                json.loads(_decrypt(dek, sealed.alternates_enc, f"{context}:alternates"))
                if sealed.alternates_enc else []
            )
        except (InvalidTag, InvalidToken, ValueError, TypeError):
            raise FailClosedError("DECRYPT_FAILED") from None
        return raw, alternates


def _encrypt(dek: bytes, text: str, context: str) -> bytes:
    nonce = os.urandom(12)  # DEK 하나로 많아야 두 번만 쓰므로 겹칠 걱정이 없다
    return _GCM + nonce + AESGCM(dek).encrypt(nonce, text.encode(), context.encode())


def _decrypt(dek: bytes, blob: bytes, context: str) -> str:
    if blob.startswith(_GCM):
        nonce, body = blob[len(_GCM):len(_GCM) + 12], blob[len(_GCM) + 12:]
        return AESGCM(dek).decrypt(nonce, body, context.encode()).decode()
    return Fernet(base64.urlsafe_b64encode(dek)).decrypt(blob).decode()  # v0.1 이 만든 기록
