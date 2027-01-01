"""변형 마스킹 엔진(2계층: 보조 방어). 1계층은 schema.py 의 응답 필드 허용 목록이다.

원문을 인코딩마다 미리 만들어 찾는 대신, 응답을 단계별로 디코드하며(URL·HTML 엔티티·\\uXXXX·
Base64·hex·유니코드 정규화) 각 단계에서 원문과 조각을 구분자에 상관없이 찾는다.
그래서 여러 인코딩을 섞거나 겹쳐도 같은 규칙으로 잡힌다. 태그·글자 끼워 넣기, 역순, 한글 숫자,
로마자 같은 표기는 variants.py 의 방법으로 글을 펼쳐 놓고 찾은 뒤 원래 자리를 가린다.

아는 변형만 잡는다. 뜻을 풀어 쓴 글, 모르는 암호, 이미지는 잡지 못한다(docs/THREAT_MODEL.md).
"""
from __future__ import annotations

import copy
import html
import re
import time
import unicodedata
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import variants

ALLOWED_RESPONSE_HEADERS = ("content-type", "content-language")

# 가린 자리는 처리하는 동안 사설 영역 글자 하나로 두었다가 마지막에 alias 로 바꾼다.
# alias(특히 "7동 241호" 가 든 FPT 주소)가 다른 토큰의 조각으로 다시 가려지는 일을 막는다.
_MARK = 0xF0000
_MARK_MAX = 0xFFFFD
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff"
    "\U000f0000-\U000ffffd]"
)
_FULLWIDTH = {c: c - 0xFEE0 for c in range(0xFF01, 0xFF5F)}
_SEP_CLASS = r"\s\-\u2010-\u2015\u2212.,()/_+·"
# 소유적 수량자(*+): 악의적으로 긴 공백에도 되돌아가기가 폭발하지 않는다.
_SEP = rf"(?:[{_SEP_CLASS}]|\\+[nrt]|<br\s*+/?>)*+"
_GAP = r"[\s+,]*+"
_UNICODE_ESCAPE = re.compile(r"(?:\\+u[0-9a-fA-F]{4})+")
_BLOB = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{7,}={0,6}")
_MAX_DECODE_ROUNDS = 6
_LONG_NUMBER = 8
_BLOB_DEPTH = 3
_MAX_INFLATED_TOTAL = 16 * 1024 * 1024
_MARKS = f"[{chr(_MARK)}-{chr(_MARK_MAX)}]"
MAX_SCAN_SECONDS = 20.0  # 한 응답을 살피는 CPU 시간. 디코드를 겹쳐 CPU 를 묶어 두는 응답을 끊는다
REDACTED = "[REDACTED]"

# 네 자리·건물번호처럼 짧은 조각은 그 자체로는 흔한 수라, 앞뒤 말이나 필드 이름이 가리킬 때만 가린다.
_TAIL_CONTEXT = (
    r"(?:전화|휴대폰|핸드폰|연락처|계좌|카드|뒷\s*자리|끝\s*(?:자리|번호|네)|뒤\s*4|phone|mobile|\btel|account|card"
    r"|last\s*(?:4|four)|end(?:ing|s)?\s*(?:in|with)|[*●•✱]|[xX]{2})[^0-9\n]{0,12}"
)
_NUMBER_KEY = re.compile(r"amount|price|total|fee|qty|quantity|count|(?:^|_)(?:id|no|number|seq|order|version)$", re.I)
_ADDRESS_KEY = re.compile(r"addr|building|bldg|street|road|house|주소|건물|번지", re.I)
# 등록하지 않은 사람의 정보라도 모양이 분명하면 가린다.
_PII_SHAPES = re.compile(
    r"(?<![\w\-])01[016789]-\d{3,4}-\d{4}(?![\w\-])"
    r"|(?<![\w\-])\d{6}-[1-8]\d{6}(?![\w\-])"
    r"|(?<![\w\-])\d{4}([ \-])\d{4}\1\d{4}\1\d{4}(?![\w\-])"
    r"|[A-Za-z0-9._%+\-]{1,64}+@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}"
)


class FailClosedError(Exception):
    """판단할 수 없으면 막는다. 인자는 고정된 코드만 쓴다(원문·예외 문자열 금지)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Secret:
    alias: str
    type: str
    raw: str = field(repr=False)
    alternates: list[str] = field(default_factory=list, repr=False)
    public: str = ""  # 관리자가 힌트로 공개한 지역. 이 말은 가리지 않는다


def fold(s: str) -> str:
    s = unicodedata.normalize("NFC", s).translate(_FULLWIDTH)
    return unicodedata.normalize("NFC", _INVISIBLE.sub("", s))


# ---- 원문 → 찾을 패턴 ---------------------------------------------------------


def flexible_pattern(value: str) -> str:
    """구분자가 있든 없든 맞는 패턴."""
    core = re.sub(rf"[{_SEP_CLASS}]", "", fold(value))
    return _SEP.join(re.escape(c) for c in core)


def _digit_pattern(type_: str, value: str) -> str:
    core = re.sub(r"[^0-9]", "", fold(value))
    if type_ == "phone":  # 010-… = +82 10-… = 앞자리 0 이 빠진 숫자
        core = core.removeprefix("82") if len(core) >= 11 else core
        prefix = rf"(?:\+?8{_SEP}2{_SEP}(?:0{_SEP})?|0{_SEP})?"
    else:  # 숫자 타입으로 오면 앞의 0 이 사라진다
        prefix = rf"(?:0{_SEP}){{0,{len(core) - len(core.lstrip('0'))}}}"
    return prefix + flexible_pattern(core.lstrip("0"))


def _name_patterns(value: str) -> Iterator[str]:
    value = fold(value)
    yield flexible_pattern(value)
    if re.fullmatch(r"[가-힣]{3,5}", value):
        yield rf"{value[0]}[*○●◯•]{{1,4}}(?:{value[-1]})?"  # 홍*동, 홍**
        yield rf"(?<![가-힣]){value[1:]}(?=\s*(?:님|씨|고객))"
    yield from _latin_patterns(variants.romanized_names(value))


# 이메일 앞부분이 이름으로 먼저 가려지면 뒤가 남으므로, @ 앞의 낱말은 이메일 규칙에 맡긴다.
_NOT_EMAIL = r"(?!\s*(?:@|%(?:25)*40|&#0*64|&#x0*40|\\+u0040))"


def _latin_patterns(words: Iterable[str]) -> Iterator[str]:
    for word in words:
        if len(word) >= 6:  # 짧은 로마자는 보통 영어 낱말과 겹친다
            yield rf"(?<![A-Za-z]){flexible_pattern(word)}(?![A-Za-z]){_NOT_EMAIL}"


def _district_patterns(value: str, public: str) -> Iterator[str]:
    """시군구 이름. 도로명·지번 앞에 나온 행정구역만 본다."""
    head = re.split(r"[가-힣A-Za-z0-9]+(?:대로|로|길)\s*\d", value)[0]
    for word in re.findall(r"(?:^|\s)([가-힣]{1,5}[시군구])(?=\s|$)", head):
        if word in public or re.search(r"특별|광역", word):
            continue
        # 두 글자(동구·중구)는 '중구난방' 같은 낱말 속에 흔해 혼자 서 있을 때만 본다
        yield rf"(?<![가-힣]){word}" + (r"(?![가-힣])" if len(word) == 2 else "")
        yield from _latin_patterns([variants.romanize(word[:-1]) + variants.romanize(word[-1])])


def _address_patterns(value: str) -> Iterator[str]:
    value = fold(value)
    if re.fullmatch(r"[0-9]{5}", value):  # 따로 등록한 우편번호
        yield rf"(?<!\d){value}(?!\d)"
        return
    plain = re.sub(r"\([^)]*\)", " ", value).strip(" ,")
    # 시/도 이름만 나온 것은 힌트로 허용된 정보라 가리지 않는다.
    for whole in (value, plain, value.partition(" ")[2], plain.partition(" ")[2]):
        if len(re.sub(rf"[{_SEP_CLASS}]", "", whole)) >= 4:
            yield flexible_pattern(whole) + (r"\)?" if whole.endswith(")") else "")

    number = r"(\d+(?:-\d+)?)"
    for road, no in re.findall(rf"([가-힣A-Za-z0-9]+(?:대로|로|길))\s*{number}", plain):
        yield rf"{re.escape(road)}{_GAP}{no}(?!\d)"
        for latin in _latin_patterns([variants.romanize(road)]):
            yield rf"{latin}[\s\-.,]*+{no}(?!\d)"
        if len(road) >= 3:
            yield re.escape(road)
            yield from _latin_patterns([variants.romanize(road)])
    for dong, no in re.findall(rf"([가-힣]+\d*(?:동|리|가|읍|면))\s+(?:산\s*)?{number}(?![\d동호층])", plain):
        yield rf"{re.escape(dong)}{_GAP}(?:산\s*)?{no}(?!\d)"
    for unit in re.findall(r"\d+동|\d+호|\d+-\d+호?", plain):
        yield rf"(?<!\d){unit}" + ("" if unit[-1] in "동호" else r"(?!\d)")
    for dong, ho in re.findall(r"(\d+)동\s*(\d+)호", plain):
        yield rf"(?<!\d){dong}동{_GAP}{ho}호"
        yield rf"(?<!\d){dong}\s*-\s*{ho}(?!\d)호?"
    for inside in re.findall(r"\(([^)]*)\)", value):
        yield from (re.escape(d) for d in re.findall(r"[가-힣]+\d*동", inside) if len(d) >= 2)
    # 우편번호: "(우 39250)" 뿐 아니라 괄호 없이 적은 것도
    yield from (rf"(?<!\d){z}(?!\d)" for z in re.findall(r"(?<![\d\-])\d{5}(?![\d\-동호층])", value))


# ---- 응답 → 디코드 단계 --------------------------------------------------------


def _unescape_unicode(s: str) -> str:
    def decode(m: re.Match[str]) -> str:
        units = bytes.fromhex("".join(re.findall(r"u([0-9a-fA-F]{4})", m[0])))
        return units.decode("utf-16-be", "replace")

    return _UNICODE_ESCAPE.sub(decode, s)


def _unquote(s: str) -> str:
    """%XX 묶음마다 UTF-8, 안 되면 CP949 로 읽는다(국내 쇼핑몰의 EUC-KR 주소)."""
    def decode(m: re.Match[str]) -> str:
        data = bytes.fromhex(m[0].replace("%", ""))
        for charset in ("utf-8", "cp949"):
            try:
                return data.decode(charset)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", "replace")

    return re.sub(r"(?:%[0-9a-fA-F]{2})+", decode, s)


def _decode_once(s: str) -> str:
    """fold 가 표식 글자를 지우므로 표식 사이의 글만 디코드한다."""
    parts = re.split(f"([{chr(_MARK)}-{chr(_MARK_MAX)}])", s)
    return "".join(
        p if i % 2 else fold(html.unescape(_unescape_unicode(_unquote(p))))
        for i, p in enumerate(parts)
    )


def _whole_values(type_: str, value: str) -> Iterator[str]:
    if type_ != "addr":
        if len(value) >= 3:
            yield value
        return
    if re.fullmatch(r"[0-9]{5}", value):
        return
    plain = re.sub(r"\([^)]*\)", " ", value).strip(" ,")
    road = r"[가-힣A-Za-z0-9]+(?:대로|로|길)"
    # 도로명만, 도로명과 건물번호도 따로 본다. 둘을 다른 필드에 나눠 담는 응답이 흔하다.
    for part in (plain, plain.partition(" ")[2], *re.findall(rf"({road})\s*\d", plain),
                 *re.findall(rf"({road}\s*\d+(?:-\d+)?)", plain)):
        if len(re.sub(rf"[{_SEP_CLASS}]", "", part)) >= 4:
            yield part


def _building_numbers(value: str) -> list[str]:
    return re.findall(r"(?:대로|로|길|동|리|가)\s*(\d+(?:-\d+)?)(?![\d동호층])", re.sub(r"\([^)]*\)", " ", value))


def _union(patterns: Mapping[str, int]) -> tuple[re.Pattern[str], list[int]]:
    # 긴 것부터: 짧은 조각이 먼저 맞아 긴 원문의 나머지가 남는 일을 막는다.
    ordered = sorted(patterns, key=len, reverse=True)
    regex = re.compile("|".join(f"({p})" for p in ordered) or r"(?!)", re.IGNORECASE)
    return regex, [patterns[p] for p in ordered]


def _cover(s: str, spans: list[tuple[int, int, int]]) -> str:
    """겹치는 자리는 하나로 묶어 표식으로 바꾼다. 이미 있던 표식은 지우지 않는다."""
    if not spans:
        return s
    out, last = [], 0
    merged: list[list[int]] = []
    for start, end, owner in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, owner])
    for start, end, owner in merged:
        out += [s[last:start], chr(_MARK + owner), *re.findall(_MARKS, s[start:end])]
        last = end
    return "".join([*out, s[last:]])


def mask_shapes(s: str) -> str:
    return _PII_SHAPES.sub(REDACTED, s)


class Redactor:
    def __init__(self, secrets: Iterable[Secret]):
        """같은 조각이 여러 토큰에 있으면 먼저 온 토큰의 alias 로 가린다."""
        self._aliases: list[str] = []
        self.needles: dict[str, int] = {}
        whole: dict[str, int] = {}  # 역순·여러 필드로 쪼갠 것까지 찾을 만큼 긴 값
        canon: dict[str, int] = {}
        self._digits = variants.DigitFragments()
        self._tails: dict[str, int] = {}
        self._buildings: dict[str, int] = {}
        self._inflated = 0
        self._started: float | None = None
        self._blobs: dict[str, tuple[str, str]] = {}
        for index, secret in enumerate(secrets):
            if _MARK + index > _MARK_MAX:
                raise FailClosedError("TOO_MANY_TOKENS")
            self._aliases.append(secret.alias)
            for value in (secret.raw, *secret.alternates):
                for pattern in self._patterns(secret, value):
                    self.needles.setdefault(pattern, index)
                folded = fold(value)
                if secret.type in ("name", "email", "addr"):
                    for part in _whole_values(secret.type, folded):
                        whole.setdefault(flexible_pattern(part), index)
                    latin = [folded] if secret.type == "email" else variants.romanized_names(folded)
                    for word in latin:
                        if len(word) >= 6:
                            canon.setdefault(
                                rf"(?<![a-z]){flexible_pattern(variants.canonical(word))}(?![a-z])"
                                r"(?!\s*(?:@|%(?:2s)*ao))",
                                index)
                if secret.type == "addr":
                    for number in _building_numbers(folded):
                        self._buildings.setdefault(number, index)
                elif secret.type not in ("name", "email"):
                    digits = re.sub(r"[^0-9]", "", folded)
                    if secret.type == "phone" and digits.startswith("82") and len(digits) >= 11:
                        digits = "0" + digits[2:].removeprefix("0")
                    self._digits.add(digits, index)
                    self._tails.setdefault(digits[-4:], index)
        self._regex, self._owners = _union(self.needles)
        self._whole_regex, self._whole_owners = _union(whole)
        self._canon_regex, self._canon_owners = _union(canon)
        by_length = sorted(self._aliases, key=len, reverse=True)
        self._alias_regex = re.compile("|".join(map(re.escape, by_length)) or r"(?!)")
        self._index = {alias: i for i, alias in enumerate(self._aliases)}
        tails = "|".join(self._tails) or r"(?!)"
        self._tail_regex = re.compile(rf"({_TAIL_CONTEXT})({tails})(?![\d,]|\s*(?:원|KRW))", re.I)
        numbers = "|".join(sorted(map(re.escape, self._buildings), key=len, reverse=True)) or r"(?!)"
        self._building_regex = re.compile(
            rf"((?:건물\s*(?:번호)?|지번|building|bldg)[^0-9\n]{{0,6}})({numbers})(?![\d\-])", re.I)

    @staticmethod
    def _patterns(secret: Secret, value: str) -> Iterator[str]:
        if secret.type == "addr":
            yield from _address_patterns(value)
            yield from _district_patterns(fold(value), secret.public)
        elif secret.type == "name":
            yield from _name_patterns(value)
        elif secret.type == "email":
            yield flexible_pattern(value)
        else:
            yield _digit_pattern(secret.type, value)

    @property
    def aliases(self) -> list[str]:
        return self._aliases

    def covers(self, aliases: Iterable[str]) -> bool:
        owners = set(self.needles.values())
        return all(self._index.get(a) in owners for a in aliases)

    # ---- 내부 ----

    def _spend(self, size: int) -> None:
        self._inflated += size
        if self._inflated > _MAX_INFLATED_TOTAL:
            raise variants.InflateLimit

    def _decode_blob(self, blob: str) -> tuple[str, str]:
        if blob not in self._blobs:
            try:
                self._blobs[blob] = variants.decode_blob(blob, self._spend)
            except variants.InflateLimit:
                raise FailClosedError("DECOMPRESSION_LIMIT") from None
        return self._blobs[blob]

    def _mask(self, s: str, blob_depth: int = _BLOB_DEPTH) -> str:
        """한 디코드 단계에서 보이는 원문을 표식으로 바꾼다."""
        if self._started is not None and time.thread_time() - self._started > MAX_SCAN_SECONDS:
            raise FailClosedError("SCAN_LIMIT")
        s = self._alias_regex.sub(lambda m: chr(_MARK + self._index[m[0]]), s)
        s = self._regex.sub(lambda m: chr(_MARK + self._owners[m.lastindex - 1]), s)
        s = _cover(s, self._twisted(s))
        if blob_depth == 0:
            return s
        blobs = {m[0] for m in _BLOB.finditer(s)}
        decoded = {b: self._decode_blob(b) for b in blobs}
        # 대부분의 응답에는 없으므로 한꺼번에 훑고, 걸릴 때만 하나씩 본다.
        if not blobs or self._blob_hit("\x00".join(t for t, _ in decoded.values()),
                                       "\x00".join(o for _, o in decoded.values()), blob_depth) is None:
            return s

        def replace(m: re.Match[str]) -> str:
            hit = self._blob_hit(*decoded[m[0]], blob_depth)
            return m[0] if hit is None else hit

        return _BLOB.sub(replace, s)

    def _blob_hit(self, text: str, other: str, blob_depth: int) -> str | None:
        hit = self._first_hit(text, blob_depth - 1)
        if hit is None and other:
            m = self._regex.search(other)
            hit = chr(_MARK + self._owners[m.lastindex - 1]) if m else None
        return hit

    def _twisted(self, s: str) -> list[tuple[int, int, int]]:
        """비튼 표기가 있는 자리 (시작, 끝, 토큰 번호)."""
        found = [(m.start(), m.end(), self._canon_owners[m.lastindex - 1])
                 for m in self._canon_regex.finditer(variants.canonical(s))]
        size = len(s)
        found += [(size - m.end(), size - m.start(), self._whole_owners[m.lastindex - 1])
                  for m in self._whole_regex.finditer(s[::-1])]
        for read, gap, window in variants.DIGIT_READINGS:
            found += self._digits.spans(read(s), gap, window)
        for view in (variants.without_tags(s), variants.english_digits(s)):
            if view is None:
                continue
            found += [(*view.span(m.start(), m.end()), self._owners[m.lastindex - 1])
                      for m in self._regex.finditer(view.text)]
            found += [(*view.span(a, b), owner)
                      for a, b, owner in self._digits.spans(view.text, 3, variants.WINDOW)]
        return found

    def _views(self, s: str, blob_depth: int = _BLOB_DEPTH) -> Iterator[tuple[str, str]]:
        """(디코드한 글, 그것을 가린 글) 을 더 풀 것이 없을 때까지 낸다."""
        masked = self._mask(s, blob_depth)
        yield s, masked
        for _ in range(_MAX_DECODE_ROUNDS):
            decoded = _decode_once(masked)
            if decoded == masked:
                break
            masked = self._mask(decoded, blob_depth)
            yield decoded, masked
        else:
            raise FailClosedError("REDACTION_TOO_DEEP")
        compat = unicodedata.normalize("NFKC", masked)
        if compat != masked:
            yield compat, self._mask(compat, blob_depth)

    def _first_hit(self, s: str, blob_depth: int = _BLOB_DEPTH) -> str | None:
        """원문이 보이면 그 표식을 돌려준다. 이미 alias 인 것은 원문이 아니다."""
        for before, after in self._views(self._shield(fold(s)), blob_depth):
            if before != after:
                known = {c for c in before if ord(c) >= _MARK}
                new = [c for c in after if ord(c) >= _MARK]
                return next((c for c in new if c not in known), new[0] if new else None)
        return None

    def _shield(self, s: str) -> str:
        return self._alias_regex.sub(lambda m: chr(_MARK + self._index[m[0]]), s)

    # ---- 공개 ----

    def start_clock(self) -> None:
        """응답 하나를 살피기 시작한다. 이 스레드의 CPU 시간으로 상한을 잰다."""
        self._started = time.thread_time()

    def _restore(self, s: str) -> str:
        return re.sub(_MARKS, lambda m: self._aliases[ord(m[0]) - _MARK], s)

    def _short_fragments(self, s: str, key: str | None) -> str:
        """전화 끝 4자리, 건물번호."""
        bare = s.strip()
        if key:
            key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)
        if bare in self._tails and not (key and _NUMBER_KEY.search(key)):
            return chr(_MARK + self._tails[bare])
        if bare in self._buildings and (key is None or _ADDRESS_KEY.search(key)):
            return chr(_MARK + self._buildings[bare])
        s = self._tail_regex.sub(lambda m: m[1] + chr(_MARK + self._tails[m[2]]), s)
        return self._building_regex.sub(lambda m: m[1] + chr(_MARK + self._buildings[m[2]]), s)

    def sanitize_text(self, s: str, key: str | None = None) -> str:
        """원문이 드러난 단계까지만 디코드한다. 원문이 없는 URL 등은 원래 모양을 지킨다."""
        result = None
        for before, after in self._views(self._shield(fold(s))):
            if result is None or before != after:
                result = after
        return self._restore(self._short_fragments(result, key))

    def sanitize_json(self, obj: Any) -> Any:
        return self._sanitize_node(self._join_split(obj), None)

    def _sanitize_node(self, obj: Any, key: str | None) -> Any:
        if isinstance(obj, str):
            return self.sanitize_text(obj, key)
        if isinstance(obj, dict):
            return {self.sanitize_text(str(k)): self._sanitize_node(v, str(k)) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._sanitize_node(v, key) for v in obj]
        text = _long_number(obj)  # 계좌·전화가 숫자 타입으로 온 경우. 금액 같은 짧은 수는 그대로
        if text:
            masked = self.sanitize_text(text)
            return obj if masked == text else masked
        return obj

    def _join_split(self, obj: Any) -> Any:
        """이웃한 필드에 나눠 담은 원문을 이어 보고, 걸린 조각을 모두 가린다."""
        leaves: list[tuple[Any, Any, str]] = []

        def walk(node: Any) -> None:
            for key, child in node.items() if isinstance(node, dict) else enumerate(node):
                if isinstance(child, (dict, list)):
                    walk(child)
                elif isinstance(child, (str, int, float)) and not isinstance(child, bool):
                    leaves.append((node, key, self._shield(fold(str(child)))))

        if not isinstance(obj, (dict, list)):
            return obj
        obj = copy.deepcopy(obj)
        walk(obj)
        starts, position = [], 0
        for _, _, text in leaves:
            starts.append(position)
            position += len(text) + 1
        joined = " ".join(text for _, _, text in leaves)
        spans = [(m.start(), m.end(), self._whole_owners[m.lastindex - 1])
                 for m in self._whole_regex.finditer(joined)]
        spans += self._digits.spans(joined, 3, variants.WINDOW)
        for start, end, owner in spans:
            first, last = bisect_right(starts, start) - 1, bisect_right(starts, end - 1) - 1
            if first == last:
                continue
            for i in range(first, last + 1):
                node, key, text = leaves[i]
                a, b = max(start - starts[i], 0), min(end - starts[i], len(text))
                if text[a:b].strip():
                    node[key] = self._aliases[owner]
        return obj

    def mask_unregistered(self, s: str) -> str:
        """등록하지 않은 번호·이메일도 모양이 분명하면 가린다. alias(FPT 포함)는 그대로 둔다."""
        return self._restore(_PII_SHAPES.sub(REDACTED, self._shield(s)))

    def sanitize_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        lowered = {k.lower(): v for k, v in headers.items()}
        return {
            k: self.sanitize_text(lowered[k]) for k in ALLOWED_RESPONSE_HEADERS if k in lowered
        }

    def assert_no_leak(self, text: str) -> None:
        if not self.needles:  # 찾을 것이 없으면 깨끗한지 판단할 수 없다
            raise FailClosedError("REDACTION_UNAVAILABLE")
        if self._first_hit(text) is not None:
            raise FailClosedError("REDACTION_INCOMPLETE")


def _long_number(value: Any) -> str | None:
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or abs(value) < 10 ** (_LONG_NUMBER - 1):
        return None
    return str(value)


def scannable(obj: Any) -> Any:
    """재스캔용 사본: 짧은 숫자는 뺀다. 금액 39250 이 우편번호 39250 으로 오인되지 않게."""
    if isinstance(obj, dict):
        return {k: scannable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scannable(v) for v in obj]
    if isinstance(obj, (int, float)):
        return _long_number(obj)
    return obj


def build_redactor(secrets: Iterable[Secret]) -> Redactor:
    return Redactor(secrets)
