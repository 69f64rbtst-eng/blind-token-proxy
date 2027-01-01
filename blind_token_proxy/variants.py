"""원문을 비튼 표기를 찾는 도구. 어떤 글을 어떻게 펼쳐 볼지만 정하고, 가리는 일은 redactor 가 한다.

여기 있는 규칙은 보조 방어다. 아는 변형만 찾으므로 새로운 변형은 통과할 수 있다.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
import zlib
from bisect import bisect_right
from collections.abc import Callable, Iterator

WINDOW = 8  # 이만큼 이어서 같으면 번호의 일부로 본다(전화 뒤 8자리)
LETTER_WINDOW = 10  # 보통 글자를 숫자로 읽는 해석은 우연히 맞기 쉬워 더 길게 요구한다

# ---- 글자 하나를 숫자 하나로 바꿔 읽기(길이가 그대로라 위치도 그대로다) -------------------

_HANGUL_DIGITS = str.maketrans("공영령일이삼사오육륙칠팔구", "0001234566789")
_LEET_DIGITS = str.maketrans("OoQDОоΟοlI|!ZzEЗAΑАSsGbТTΤBВΒgq", "00000000" "1111" "22" "33" "444" "55" "66" "777" "888" "99")
_A_IS_0 = str.maketrans("abcdefghijABCDEFGHIJ", "01234567890123456789")
_A_IS_1 = str.maketrans("abcdefghijABCDEFGHIJ", "12345678901234567890")
_ENGLISH = {w: str(i) for i, w in enumerate(
    "zero one two three four five six seven eight nine".split())} | {"oh": "0"}
_ENGLISH_RUN = re.compile(rf"\b(?:{'|'.join(_ENGLISH)})(?:[\s,\-]*(?:{'|'.join(_ENGLISH)}|\d)\b){{5,}}", re.I)

# 이메일·로마자 이름용: 닮은 글자를 한 모양으로 모은다. 1·i·l 처럼 서로 바뀌는 글자도 하나로 본다.
_CANON = str.maketrans(
    "аеорсухіѕјԁαεοριυνκτ" "013457" "i|!$",
    "aeopcyxlsjdaeoplvvkt" "oleast" "llls",
)


def unicode_digits(s: str) -> str:
    """아라비아-인도 숫자, 수학 기호 숫자 등 모든 유니코드 숫자를 0-9 로."""
    if s.isascii():
        return s
    table = {ord(c): str(unicodedata.digit(c)) for c in set(s) if c > "\x7f" and unicodedata.digit(c, None) is not None}
    return s.translate(table) if table else s


def canonical(s: str) -> str:
    # İ 만 소문자가 두 글자다. 길이가 바뀌면 자리가 어긋난다.
    return s.replace("İ", "i").lower().translate(_CANON)


# (이름, 바꾸는 함수, 숫자 사이에 허용하는 다른 글자 수, 비교 길이)
DIGIT_READINGS: tuple[tuple[Callable[[str], str], int, int], ...] = (
    (unicode_digits, 3, WINDOW),
    (lambda s: unicode_digits(s).translate(_HANGUL_DIGITS), 2, WINDOW),
    (lambda s: s.translate(_LEET_DIGITS), 1, LETTER_WINDOW),
    (lambda s: s.translate(_A_IS_0), 1, LETTER_WINDOW),
    (lambda s: s.translate(_A_IS_1), 1, LETTER_WINDOW),
)


# ---- 길이가 바뀌는 펼치기: 원래 위치를 함께 기억한다 ------------------------------------


class Projection:
    """일부를 지우거나 바꾼 글과, 그 글의 위치를 원래 위치로 되돌리는 표."""

    def __init__(self, s: str, pattern: re.Pattern[str], replace: Callable[[str], str] = lambda _: ""):
        parts, starts, origins, size, last = [], [0], [0], 0, 0
        for m in pattern.finditer(s):
            new = replace(m[0])
            parts += [s[last:m.start()], new]
            size += m.start() - last
            if new:
                starts.append(size)
                origins.append(m.start())
            size += len(new)
            starts.append(size)
            origins.append(m.end())
            last = m.end()
        parts.append(s[last:])
        self.text = "".join(parts)
        self._starts, self._origins = starts, origins

    def span(self, start: int, end: int) -> tuple[int, int]:
        return self._origin(start), self._origin(end - 1) + 1

    def _origin(self, i: int) -> int:
        k = bisect_right(self._starts, i) - 1
        return self._origins[k] + i - self._starts[k]


_TAG = re.compile(r"<!--.{0,400}?-->|<[^<>]{0,400}>", re.S)


def without_tags(s: str) -> Projection | None:
    return Projection(s, _TAG) if "<" in s else None


def english_digits(s: str) -> Projection | None:
    if not _ENGLISH_RUN.search(s):
        return None
    words = re.compile("|".join(_ENGLISH), re.I)
    return Projection(s, words, lambda w: _ENGLISH[w.lower()])


# ---- 번호 조각 ---------------------------------------------------------------------


def _windows(digits: str, size: int) -> Iterator[str]:
    for i in range(len(digits) - size + 1):
        window = digits[i:i + size]
        # 00000000 이나 42424242 같은 조각은 금액이나 다른 번호와 우연히 겹친다
        if len(set(window)) >= 3:
            yield window
            yield window[::-1]


class DigitFragments:
    def __init__(self) -> None:
        self._owners: dict[int, dict[str, int]] = {WINDOW: {}, LETTER_WINDOW: {}}
        self._runs = {
            gap: re.compile(rf"\d(?:[^\d\U000f0000-\U000ffffd]{{0,{gap}}}+\d){{{WINDOW - 1},}}", re.ASCII)
            for gap in (1, 2, 3)
        }

    def add(self, digits: str, index: int) -> None:
        for size, owners in self._owners.items():
            for window in _windows(digits, size):
                owners.setdefault(window, index)

    def spans(self, text: str, gap: int, size: int) -> Iterator[tuple[int, int, int]]:
        owners = self._owners[size]
        if not owners:
            return
        for run in self._runs[gap].finditer(text):
            digits = re.sub(r"[^0-9]", "", run[0])
            if len(digits) > 4 * len(owners):  # 긴 글: 찾을 조각이 적으므로 조각을 하나씩 찾는다
                if not any(w in digits for w in owners):
                    continue
            hits = [(i, owners[w]) for i in range(len(digits) - size + 1) if (w := digits[i:i + size]) in owners]
            if not hits:
                continue
            where = [run.start() + m.start() for m in re.finditer("[0-9]", run[0])]
            for i, owner in hits:
                yield where[i], where[i + size - 1] + 1, owner


# ---- 로마자 표기(국어의 로마자 표기법, 소리 바뀜은 반영하지 않음) ---------------------------

_INITIAL = "g kk n d tt r m b pp s ss _ j jj ch k t p h".replace("_", "").split(" ")
_MEDIAL = "a ae ya yae eo e yeo ye o wa wae oe yo u wo we wi yu eu ui i".split()
_FINAL = " k k k n n n t l k m l l l p l m p p t t ng t t k t p t".split(" ")
_SURNAMES = {
    "김": "kim", "이": "lee yi rhee", "박": "park", "최": "choi", "정": "jung chung", "강": "kang", "조": "cho",
    "윤": "yoon", "임": "lim", "오": "oh", "서": "suh", "신": "shin", "권": "kwon", "안": "ahn", "류": "yoo",
    "전": "jun", "고": "ko", "문": "moon", "손": "sohn", "백": "paik", "허": "hur", "유": "yoo you", "심": "shim",
    "노": "roh", "곽": "kwak", "주": "joo", "우": "woo", "구": "koo",
}


def romanize(s: str) -> str:
    out = []
    for c in s:
        code = ord(c) - 0xAC00
        if 0 <= code < 11172:
            out.append(_INITIAL[code // 588] + _MEDIAL[code % 588 // 28] + _FINAL[code % 28])
        else:
            out.append(c)
    return "".join(out)


def romanized_names(name: str) -> Iterator[str]:
    """성-이름, 이름-성 순서와 흔한 성 표기."""
    if not re.fullmatch(r"[가-힣]{2,5}", name):
        return
    given = romanize(name[1:])
    for surname in [romanize(name[0]), *_SURNAMES.get(name[0], "").split()]:
        yield surname + given
        yield given + surname


# ---- 덩어리(Base64·Base32·hex) 풀기 -------------------------------------------------

MAX_INFLATED_BLOB = 1024 * 1024


class InflateLimit(Exception):
    pass


def _inflate(data: bytes, spend: Callable[[int], None]) -> bytes:
    """gzip·zlib 만 푼다. 정한 크기를 넘으면 끝까지 풀지 않고 막는다(압축 폭탄)."""
    is_zlib = len(data) > 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0
    if data[:3] != b"\x1f\x8b\x08" and not is_zlib:
        return b""
    engine = zlib.decompressobj(47)  # gzip·zlib 자동 판별
    try:
        out = engine.decompress(data, MAX_INFLATED_BLOB)
    except zlib.error:
        return b""
    spend(len(out))
    if engine.unconsumed_tail:
        raise InflateLimit
    return out


def decode_blob(blob: str, spend: Callable[[int], None]) -> tuple[str, str]:
    """읽히는 해석을 이어 붙인다: (UTF-8 로 읽은 것, 다른 문자집합으로 읽은 것).

    뒤의 것은 대개 뜻 없는 글자라, 부르는 쪽이 원문만 찾고 더 펼쳐 보지 않는다.
    """
    out: list[str] = []
    other: list[str] = []

    def texts(data: bytes) -> None:
        out.append(data.decode("utf-8", "ignore"))
        if b"\0" in data:  # UTF-16 으로 쓴 숫자·영문
            out.append(data.replace(b"\0", b"").decode("utf-8", "ignore"))

    def add(data: bytes, aligned: bool = True) -> None:
        texts(data)
        if not aligned:
            return
        inflated = _inflate(data, spend)
        for raw in (data, inflated):
            if len(raw) >= 8 and not raw.isascii():
                other.extend(raw.decode(charset, "ignore") for charset in ("cp949", "utf-16-le", "utf-16-be"))
        if inflated:
            texts(inflated)
            # 압축 안에 또 압축이 든 경우: 글이 아니므로 Base64 로 되돌려 다음 단계가 풀게 한다
            if inflated[:2] == b"\x1f\x8b" or inflated[:1] == b"\x78":
                out.append(base64.b64encode(inflated).decode())

    body = blob.rstrip("=").translate(str.maketrans("-_", "+/"))
    for offset in range(4):
        chunk = body[offset:]
        chunk = chunk[:-1] if len(chunk) % 4 == 1 else chunk
        try:
            add(base64.b64decode(chunk + "=" * (-len(chunk) % 4)), aligned=offset == 0)
        except (binascii.Error, ValueError):
            continue
    for run in re.findall(r"[0-9a-fA-F]{8,}", blob):
        for chunk in (run, run[1:]):
            add(bytes.fromhex(chunk[:len(chunk) // 2 * 2]))
    for run in re.findall(r"[A-Z2-7]{13,}", blob.upper()):
        chunk = run[:len(run) // 8 * 8 + {0: 0, 1: 0, 2: 2, 3: 2, 4: 4, 5: 5, 6: 5, 7: 7}[len(run) % 8]]
        try:
            add(base64.b32decode(chunk + "=" * (-len(chunk) % 8)))
        except (binascii.Error, ValueError):
            continue
    return "\x00".join(out), "\x00".join(other)
