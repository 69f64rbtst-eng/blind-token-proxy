"""마스터 키를 여러 조각으로 나눈 백업(Shamir's Secret Sharing, SLIP-39 표준).

비밀 분산 계산은 직접 만들지 않고 SLIP-39 참조 구현(shamir-mnemonic)에 맡긴다. 조각마다 체크섬이 있어
잘못 적은 조각이나 다른 묶음의 조각을 섞으면 틀린 키를 내지 않고 실패한다.
조각은 돌려주기만 하고 어디에도 쓰지 않는다.
"""
from __future__ import annotations

import base64
from collections.abc import Iterable

from .keys import ConfigError, KeyMaterial

WARNING = (
    "주의: 조각들을 같은 PC·폴더·클라우드 계정에 함께 두면 보호 효과가 사라집니다.\n"
    "      서로 다른 오프라인 장소나 기기에 하나씩 따로 보관하세요."
)


def _library():
    try:
        import shamir_mnemonic
    except ImportError:
        raise ConfigError('shamir-mnemonic 이 없습니다. pip install "blind-token-proxy[backup]"') from None
    return shamir_mnemonic


def split_key(material: KeyMaterial, threshold: int, shares: int) -> list[str]:
    """지금 쓰는 키 하나를 shares 조각으로 나눈다. threshold 개가 모여야 되살릴 수 있다."""
    if not 2 <= threshold <= shares <= 16:
        raise ConfigError("2 <= threshold <= shares <= 16 이어야 합니다.")
    lib = _library()
    key = base64.urlsafe_b64decode(material.keys[material.active_kid])
    group, = lib.generate_mnemonics(1, [(threshold, shares)], key)
    if base64.urlsafe_b64encode(lib.combine_mnemonics(group[-threshold:])).decode() != material.keys[material.active_kid]:
        raise ConfigError("조각을 다시 모아 보는 확인에 실패했습니다. 조각을 쓰지 마세요.")
    return group


def recover_key(shares: Iterable[str], kid: str) -> KeyMaterial:
    lib = _library()
    try:
        key = lib.combine_mnemonics([" ".join(s.lower().split()) for s in shares])
    except (lib.MnemonicError, ValueError):  # 라이브러리 메시지에는 조각의 낱말이 섞일 수 있다
        raise ConfigError("조각이 모자라거나, 잘못 적었거나, 같은 묶음이 아닙니다.") from None
    return KeyMaterial({kid: base64.urlsafe_b64encode(key).decode()}, kid)
