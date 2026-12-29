"""형식 유지 토큰(FPT) 생성기.

실존하는 사람의 번호·계좌와 겹치지 않도록 할당되지 않은 대역에서만 만든다.
"""
from __future__ import annotations

import re
import secrets
from typing import Any

# 형식만 본다. 등록되지 않은 FPT 모양을 막는 데 쓰고, 원문 복원에는 절대 쓰지 않는다.
FPT_SHAPES = {
    "phone": r"010-0000-\d{4}",
    "acct": r"000-\d{6}-\d{5}",
    "card": r"9999-99\d{2}-\d{4}-\d{4}",
    "addr": r"가상도 가상시 토큰로 \d, \d{1,2}동 \d{1,4}호 \(우 00000\)",
}


def normalize_digits(s: str) -> str:
    return re.sub(r"[\s\-.()/]", "", s)


def normalize_phone(s: str) -> str:
    """구분자를 없애고 +82 표기를 국내 표기로 맞춘다."""
    digits = normalize_digits(s)
    if digits.startswith("+82"):
        digits = "0" + digits[3:].removeprefix("0")
    return digits


def luhn_check_digit(partial: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return str(-total % 10)


def luhn_valid(pan: str) -> bool:
    return bool(re.fullmatch(r"[0-9]{2,}", pan)) and luhn_check_digit(pan[:-1]) == pan[-1]


def generate_fpt(kind: str, rng: Any = secrets) -> str:
    def digits(n: int) -> str:
        return f"{rng.randbelow(10 ** n):0{n}d}"

    if kind == "phone":  # 010 의 0000~1999 국번은 가입자에게 할당되지 않는다
        return f"010-0000-{digits(4)}"
    if kind == "acct":  # 은행 식별 코드 000 은 미할당
        return f"000-{digits(6)}-{digits(5)}"
    if kind == "card":  # 국제 카드망 BIN(3~6 시작) 밖
        partial = "999999" + digits(9)
        pan = partial + luhn_check_digit(partial)
        return "-".join(pan[i:i + 4] for i in range(0, 16, 4))
    if kind == "addr":  # 우편번호는 01xxx~63xxx 만 존재한다
        return (
            f"가상도 가상시 토큰로 {1 + rng.randbelow(9)}, "
            f"{1 + rng.randbelow(99)}동 {1 + rng.randbelow(9999)}호 (우 00000)"
        )
    raise ValueError("unknown kind")
