"""사람이 쓴 글에서 한국형 개인정보 '모양'을 찾는다(크롬 확장용).

redactor 는 등록된 값을 찾고, 여기는 아직 등록되지 않은 값을 모양으로 찾는다.
주민번호·전화·카드·계좌·이메일만 본다. 이름·주소·글로 풀어 쓴 번호는 찾지 못한다.
헷갈리면 가리는 쪽을 고른다. 잘못 가려도 사용자가 되돌려 볼 수 있다.
가리지 않는 예외는 사업자등록번호와 날짜로 시작하는 주문번호 둘뿐이다. 모양·검증·문맥이 모두 맞고
가까이에 계좌·은행·카드 같은 말이 없을 때만 그대로 둔다.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date

from .fpt import luhn_valid, normalize_digits
from .vault import VaultError, alias_pattern, check_value

MAX_TEXT = 100_000
_S = "[ \\t\\u00a0\\u200b-\\u200d\\u2060\\ufeff\\-.()/]{0,3}"  # 숫자 사이에 흔히 끼는 것. 줄바꿈은 넘지 않는다
_BANK = "은행|뱅크|농협|수협|신협|새마을금고|우체국|증권"
_ACCOUNT = r"\d(?:[ \-]?\d){7,15}"
_PATTERNS = [(type_, re.compile(pattern, re.I)) for type_, pattern in (
    ("email", r"[A-Za-z0-9._%+\-]{1,64}+@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}"),
    ("rrn", rf"(?<!\d)\d{{6}}{_S}[1-8]\d{{6}}(?!\d)"),
    ("card", rf"(?<!\d)(?:\d{{4}}{_S}){{3}}\d{{4}}(?!\d)"),
    ("card", rf"(?<!\d)3[47]\d{{2}}{_S}\d{{6}}{_S}\d{{5}}(?!\d)"),
    ("card", r"(?<!\d)[3-6]\d{13,18}(?!\d)"),
    ("phone", rf"(?<!\d)(?:\+?82{_S}0?|0)1[016789]{_S}\d{{3,4}}{_S}\d{{4}}(?!\d)"),
    ("phone", rf"(?<!\d)(?:\+82{_S}|0)(?:2|[3-6]\d|70|50\d)[ \-.)]{{1,3}}\d{{3,4}}[ \-.]\d{{4}}(?!\d)"),
    ("acct", r"(?<![\d\-])\d{2,6}(?:-\d{1,7}){2,3}(?![\d\-])"),
    ("acct", rf"(?:계좌|입금|송금|이체|account|acct|{_BANK})[^\d\n]{{0,20}}({_ACCOUNT})(?!\d)"),
    ("acct", rf"(?:국민|신한|우리|하나|기업|카카오|토스|케이|제일|씨티)[ \t:]{{0,3}}({_ACCOUNT})(?!\d)"),
    ("acct", rf"(?<!\d)({_ACCOUNT})[ \t(]{{0,3}}[가-힣A-Z]{{0,6}}(?:{_BANK}|계좌)"),
)] + [
    # 끊는 자리가 이상한 15~16자리. 검사 숫자가 맞을 때만 카드로 본다. 위의 것들이 먼저 차지한 자리는 건드리지 않는다.
    ("luhn", re.compile(rf"(?<!\d)(?=({digits})(?!\d))")) for digits in (
        r"\d{15,16}", *(rf"\d{{1,15}}(?:[ \-]\d{{1,15}}){{{n}}}" for n in (1, 2, 3)))
]
_ALIAS = alias_pattern([])
_BUSINESS = re.compile(r"[0-9]{3}-[0-9]{2}-[0-9]{5}")
_ORDER = re.compile(r"(20[0-9]{2})-([0-9]{2})([0-9]{2})-[0-9]{4}")
_BUSINESS_WORDS, _ORDER_WORDS = re.compile("사업자"), re.compile("주문|예약번호|영수증")
_MONEY_WORDS = re.compile(f"계좌|입금|송금|이체|카드|통장|예금|account|bank|{_BANK}", re.I)
_CONTEXT, _DANGER = 15, 20


@dataclass(frozen=True)
class Found:
    start: int
    end: int
    type: str
    value: str


class Unsupported(Exception):
    """개인정보로 보이지만 토큰으로 바꿀 수 없다. 글을 보내지 말아야 한다."""


def _fold(text: str) -> str:
    """전각 숫자·여러 가지 줄표를 바꾸되 글자 수는 그대로 둔다(위치가 어긋나지 않게)."""
    out = []
    for c in text:
        n = unicodedata.normalize("NFKC", c)
        out.append("-" if c in "‐‑‒–—―−－" else n if len(n) == 1 else c)
    return "".join(out)


def _storable(type_: str, value: str) -> bool:
    try:
        check_value(type_, value)
    except VaultError:
        return False
    return True


def business_number_valid(value: str) -> bool:
    """사업자등록번호 열 자리의 검증 숫자."""
    d = [int(c) for c in value if c in "0123456789"]
    if len(d) != 10:
        return False
    total = sum(n * w for n, w in zip(d, (1, 3, 7, 1, 3, 7, 1, 3, 5), strict=False)) + d[8] * 5 // 10
    return (10 - total % 10) % 10 == d[9]


def _real_date(year: str, month: str, day: str) -> bool:
    try:
        date(int(year), int(month), int(day))
    except ValueError:
        return False
    return True


def _letters(text: str) -> str:
    """띄어쓰기·기호·보이지 않는 글자를 빼고 이어 붙인다. '계 좌' 나 풀어 쓴 자모도 알아보게 한다."""
    return re.sub(r"[\W_]", "", unicodedata.normalize("NFKC", text))


def _harmless(text: str, start: int, end: int, value: str) -> bool:
    """가리지 않아도 되는 번호인가. 하나라도 어긋나면 False(가린다)."""
    if _BUSINESS.fullmatch(value) and business_number_valid(value):
        words = _BUSINESS_WORDS
    elif (m := _ORDER.fullmatch(value)) and _real_date(*m.groups()):
        words = _ORDER_WORDS
    else:
        return False
    if not (words.search(text[max(0, start - _CONTEXT):start]) or words.search(text[end:end + _CONTEXT])):
        return False
    before, after = _letters(text[max(0, start - 200):start])[-_DANGER:], _letters(text[end:end + 200])[:_DANGER]
    return not (_MONEY_WORDS.search(before) or _MONEY_WORDS.search(after))


def _classify(type_: str, value: str) -> str | None:
    """실제 종류. None 이면 개인정보가 아니라고 본다."""
    digits = normalize_digits(value)
    if type_ == "luhn" or (type_ == "acct" and len(digits) in (15, 16) and luhn_valid(digits)):
        if len(digits) not in (15, 16) or not luhn_valid(digits):
            return None
        type_ = "card"  # 우연히 검사 숫자가 맞은 계좌일 수도 있지만 어느 쪽이든 가려진다
    if type_ == "email":
        if not _storable(type_, value):
            raise Unsupported
        return type_
    if type_ == "rrn" and re.fullmatch(r"\d{13}", value):  # 붙여 쓴 13자리는 날짜가 맞을 때만
        if not (1 <= int(value[2:4]) <= 12 and 1 <= int(value[4:6]) <= 31):
            return None
    if type_ == "card" and not luhn_valid(digits):
        # 네 자리씩 끊어 쓴 16자리는 검사 숫자가 틀려도(오타) 카드로 보고 가린다.
        return "acct" if value != digits and len(digits) == 16 and _storable("acct", value) else None
    if type_ == "acct" and not 10 <= len(digits) <= 16:
        return None
    if _storable(type_, value):
        return type_
    return "acct" if type_ != "acct" and _storable("acct", value) else None


def detect(text: str) -> list[Found]:
    return scan(text)[0]


def scan(text: str) -> tuple[list[Found], frozenset[str]]:
    """가릴 것들과, 예외로 그대로 둔 번호들."""
    folded = _fold(text)
    taken = [m.span() for m in _ALIAS.finditer(folded)]  # 이미 토큰인 자리
    found: list[Found] = []
    harmless: dict[tuple[int, int], Found] = {}
    for type_, pattern in _PATTERNS:
        for m in pattern.finditer(folded):
            start, end = m.span(m.lastindex or 0)
            if any(start < e and s < end for s, e in taken):
                continue
            value = re.sub("[\u200b-\u200d\u2060\ufeff]", "", folded[start:end])
            kind = _classify(type_, value)
            if kind == "acct" and type_ == "acct" and not m.lastindex and _harmless(folded, start, end, value):
                harmless[start, end] = Found(start, end, kind, value)
                continue
            if kind is not None:
                taken.append((start, end))
                found.append(Found(start, end, kind, value))
    # 같은 번호가 다른 자리에서 계좌로 가려졌다면 여기서도 가린다. 한쪽에 남으면 가린 뜻이 없다.
    masked = {normalize_digits(f.value) for f in found}
    for f in harmless.values():
        if normalize_digits(f.value) in masked and not any(f.start < e and s < f.end for s, e in taken):
            found.append(f)
    return sorted(found, key=lambda f: f.start), frozenset(f.value for f in harmless.values()) - {f.value for f in found}


def utf16_offsets(text: str, found: list[Found]) -> Iterator[tuple[int, int]]:
    """자바스크립트 문자열의 위치(UTF-16 단위)."""
    def units(s: str) -> int:
        return len(s.encode("utf-16-le", "surrogatepass")) // 2

    at = last = 0
    for f in found:
        at += units(text[last:f.start])
        size = units(text[f.start:f.end])
        yield at, at + size
        at, last = at + size, f.end
