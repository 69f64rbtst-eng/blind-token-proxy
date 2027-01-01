"""사람이 쓴 글에서 한국형 개인정보 '모양'을 찾는다(크롬 확장용).

redactor 는 등록된 값을 찾고, 여기는 아직 등록되지 않은 값을 모양으로 찾는다.
주민번호·전화·카드·계좌·이메일만 본다. 이름·주소·글로 풀어 쓴 번호는 찾지 못한다.
헷갈리면 가리는 쪽을 고른다. 잘못 가려도 사용자가 되돌려 볼 수 있다.
사업자등록번호와 날짜로 시작하는 주문번호는 계좌와 모양이 같아 구별할 수 없다. 이것도 가리되 gray 로 따로 알려,
사람이 그 값 하나만 풀 수 있게 한다. 스스로 풀지는 않는다.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import date

from .fpt import luhn_valid, normalize_digits
from .vault import VaultError, alias_pattern, check_value

MAX_TEXT = 100_000
_S = "[ \\t\\u00a0\\u200b-\\u200d\\u2060\\ufeff\\-.()/]{0,3}"  # 숫자 사이에 흔히 끼는 것. 줄바꿈은 넘지 않는다
_BANK_SHORT = "국민|신한|우리|하나|기업|카카오|토스|케이|제일|씨티"
_BANK = "은행|뱅크|농협|수협|신협|새마을금고|우체국|증권"
_ACCOUNT = r"\d(?:[ \-]?\d){7,15}"
_PATTERNS = [(type_, re.compile(pattern, re.I)) for type_, pattern in (
    ("email", r"[A-Za-z0-9._%+\-]{1,64}+@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}"),
    ("rrn", rf"(?<!\d)\d{{6}}{_S}[1-8]\d{{6}}(?!\d)"),
    # 17~19자리를 네 자리씩 끊은 것. 16자리만 먼저 가리면 끝이 남는다. 뒤에 다른 번호가 이어지면 건드리지 않는다.
    ("luhn", r"(?<!\d)\d{4}(?:[ \-]\d{4}){3}[ \-]\d{1,3}(?![ \-]?\d)"),
    ("card", rf"(?<!\d)(?:\d{{4}}{_S}){{3}}\d{{4}}(?!\d)"),
    ("card", rf"(?<!\d)3[47]\d{{2}}{_S}\d{{6}}{_S}\d{{5}}(?!\d)"),
    ("card", r"(?<!\d)[3-6]\d{13,18}(?!\d)"),
    ("phone", rf"(?<!\d)(?:\+?82{_S}0?|0)1[016789]{_S}\d{{3,4}}{_S}\d{{4}}(?!\d)"),
    ("phone", rf"(?<!\d)(?:\+82{_S}|0)(?:2|[3-6]\d|70|50\d)[ \-.)]{{1,3}}\d{{3,4}}[ \-.]\d{{4}}(?!\d)"),
    ("acct", r"(?<![\d\-])\d{2,6}(?:-\d{1,7}){2,3}(?![\d\-])"),
    ("acct", rf"(?:계좌|입금|송금|이체|account|acct|{_BANK})[^\d\n]{{0,20}}({_ACCOUNT})(?!\d)"),
    ("acct", rf"(?:{_BANK_SHORT})[ \t:]{{0,3}}({_ACCOUNT})(?!\d)"),
    ("acct", rf"(?<!\d)({_ACCOUNT})[ \t(]{{0,3}}[가-힣A-Z]{{0,6}}(?:{_BANK}|계좌)"),
)] + [
    # 검사 숫자가 맞을 때만 가리는 것들. 위의 것들이 먼저 차지한 자리는 건드리지 않는다.
    # mixed 는 끊는 자리가 이상한 15~16자리다. 그 밖의 길이는 붙여 쓰거나 카드처럼 끊은 것만 맨 나중에 본다.
    # 순서를 바꾸면 이웃한 번호와 자리를 다투다가 한쪽이 남을 수 있다.
    (kind, re.compile(rf"(?<!\d)(?=({digits})(?!\d))")) for kind, digits in (
        ("mixed", r"\d{15,16}"), *(("mixed", rf"\d{{1,15}}(?:[ \-]\d{{1,15}}){{{n}}}") for n in (1, 2, 3)),
        ("luhn", r"(?<!\d\.)\d{13,19}"), ("luhn", r"\d{4}[ \-]\d{6}[ \-]\d{4}"))
]
_ALIAS = alias_pattern([])
_BUSINESS = re.compile(r"[0-9]{3}-[0-9]{2}-[0-9]{5}")
_ORDER = re.compile(r"(20[0-9]{2})-([0-9]{2})([0-9]{2})-[0-9]{4}")
_MONEY_WORDS = re.compile(f"계좌|입금|송금|이체|카드|통장|예금|account|acct|bank|card|{_BANK}", re.I)
_CARD_WORDS = re.compile("카드|신용|체크|만료|유효기간|card|visa|비자|master|마스터|amex|아멕스|jcb|cvc|cvv", re.I)
_SHORT_BANK = re.compile(rf"(?:{_BANK_SHORT})[ \t:]{{0,3}}$")
_NEAR = 20  # 앞뒤로 볼 글자 수. 띄어쓰기와 기호는 빼고 센다
_RANK = {"num": 0, "acct": 1, "card": 2}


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


def _around(text: str, start: int, end: int) -> tuple[str, str]:
    return _letters(text[max(0, start - 200):start])[-_NEAR:], _letters(text[end:end + 200])[:_NEAR]


def _money_near(text: str, start: int, end: int) -> bool:
    return bool(_SHORT_BANK.search(text[max(0, start - 10):start])) or any(
        _MONEY_WORDS.search(side) for side in _around(text, start, end))


def _clean(value: str) -> str:
    return re.sub("[\u200b-\u200d\u2060\ufeff]", "", _fold(value))


def gray_shape(value: str) -> bool:
    """사업자등록번호나 날짜형 주문번호로 확인되는 모양인가. 주민번호·카드·전화는 이 모양이 될 수 없다."""
    value = _clean(value)
    if _BUSINESS.fullmatch(value):
        return business_number_valid(value)
    m = _ORDER.fullmatch(value)
    return m is not None and _real_date(*m.groups())


def _label(text: str, start: int, end: int, value: str) -> str | None:
    """검사 숫자(Luhn)가 맞는 13~19자리의 종류. 카드라는 말이 없으면 카드라고 단정하지 않는다."""
    if any(_CARD_WORDS.search(side) for side in _around(text, start, end)):
        order = ("card", "num", "acct")
    elif _money_near(text, start, end):
        order = ("acct", "num")
    else:
        order = ("num",)
    return next((kind for kind in order if _storable(kind, value)), None)


def _classify(type_: str, value: str, text: str, start: int, end: int) -> str | None:
    """실제 종류. None 이면 개인정보가 아니라고 본다."""
    digits = normalize_digits(value)
    if type_ == "mixed":
        type_ = "luhn" if len(digits) in (15, 16) else "mixed"
    if type_ in ("luhn", "card", "acct") and 13 <= len(digits) <= 19 and luhn_valid(digits):
        return _label(text, start, end, value)
    if type_ in ("luhn", "mixed"):
        return None
    if type_ == "email":
        if not _storable(type_, value):
            raise Unsupported
        return type_
    if type_ == "rrn" and re.fullmatch(r"\d{13}", value):  # 붙여 쓴 13자리는 날짜가 맞을 때만
        if not (1 <= int(value[2:4]) <= 12 and 1 <= int(value[4:6]) <= 31):
            return None
    if type_ == "card":  # 네 자리씩 끊어 쓴 16자리는 검사 숫자가 틀려도(오타) 가린다
        return "acct" if value != digits and len(digits) == 16 and _storable("acct", value) else None
    if type_ == "acct" and not 10 <= len(digits) <= 16:
        return None
    if _storable(type_, value):
        return type_
    return "acct" if type_ != "acct" and _storable("acct", value) else None


@dataclass(frozen=True)
class Scan:
    found: list[Found]  # 가릴 것 전부. gray 도 들어 있다
    gray: list[Found]  # 그중 사업자번호·주문번호일 수도 있어 사람이 풀어 줄 수 있는 것
    passed: frozenset[str]  # 사람이 풀어 줘서 그대로 둔 값


def detect(text: str) -> list[Found]:
    return scan(text).found


def scan(text: str, allow: Iterable[str] = ()) -> Scan:
    """allow 는 사람이 이번 대화에서 그대로 보내기로 한 값. 애매한 번호와 글자까지 같을 때만 쓰인다."""
    folded = _fold(text)
    taken = [m.span() for m in _ALIAS.finditer(folded)]  # 이미 토큰인 자리
    found: list[Found] = []
    gray: list[Found] = []
    for type_, pattern in _PATTERNS:
        for m in pattern.finditer(folded):
            start, end = m.span(m.lastindex or 0)
            if any(start < e and s < end for s, e in taken):
                continue
            value = _clean(folded[start:end])
            kind = _classify(type_, value, folded, start, end)
            if kind is None:
                continue
            taken.append((start, end))
            unsure = type_ == "acct" and gray_shape(value) and not _money_near(folded, start, end)
            (gray if unsure else found).append(Found(start, end, kind, value))
    # 같은 번호가 다른 자리에서 계좌로 확실히 가려졌다면 애매하지 않다. 한쪽에 남으면 가린 뜻이 없다.
    sure = {normalize_digits(f.value) for f in found}
    found += [f for f in gray if normalize_digits(f.value) in sure]
    gray = [f for f in gray if normalize_digits(f.value) not in sure]
    allowed = {_clean(v) for v in allow}
    passed = frozenset(f.value for f in gray if f.value in allowed)
    gray = sorted((f for f in gray if f.value not in passed), key=lambda f: f.start)
    return Scan(sorted(_same_label(found) + gray, key=lambda f: f.start), gray, passed)


def _same_label(found: list[Found]) -> list[Found]:
    """한 글에 같은 번호가 여러 번 나오면 종류를 하나로 맞춘다. 같은 값은 같은 토큰이 된다."""
    best: dict[str, str] = {}
    for f in found:
        digits = normalize_digits(f.value)
        if f.type in _RANK and _RANK[f.type] >= _RANK[best.get(digits, "num")]:
            best[digits] = f.type
    return [replace(f, type=best[normalize_digits(f.value)]) if f.type in _RANK else f for f in found]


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
