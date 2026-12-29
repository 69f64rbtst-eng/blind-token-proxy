"""키링 + 토큰별 DEK 봉투 암호화.

마스터 키는 DEK 만 감싸고, 원문은 토큰마다 다른 DEK 로 암호화한다.
감싼 DEK 를 지우면 그 토큰의 암호문은 백업에 남아 있어도 풀 수 없다(암호 파쇄).
"""
from __future__ import annotations

import base64
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken

from .redactor import FailClosedError


@dataclass(frozen=True)
class Sealed:
    kid: str
    wrapped_dek: bytes
    ciphertext: bytes
    alternates_enc: bytes | None


class Keyring:
    def __init__(self, keys: Mapping[str, str], active_kid: str):
        self._masters = {kid: Fernet(key) for kid, key in keys.items()}
        self._active = active_kid

    def seal(self, raw: str, alternates: list[str]) -> Sealed:
        dek = os.urandom(32)
        data = Fernet(base64.urlsafe_b64encode(dek))
        return Sealed(
            kid=self._active,
            wrapped_dek=self._masters[self._active].encrypt(dek),
            ciphertext=data.encrypt(raw.encode()),
            alternates_enc=data.encrypt(json.dumps(alternates).encode()) if alternates else None,
        )

    def open(self, sealed: Sealed) -> tuple[str, list[str]]:
        try:
            dek = self._masters[sealed.kid].decrypt(sealed.wrapped_dek)
            data = Fernet(base64.urlsafe_b64encode(dek))
            raw = data.decrypt(sealed.ciphertext).decode()
            alternates = (
                json.loads(data.decrypt(sealed.alternates_enc)) if sealed.alternates_enc else []
            )
        except (KeyError, InvalidToken, ValueError, TypeError):
            raise FailClosedError("DECRYPT_FAILED") from None
        return raw, alternates
