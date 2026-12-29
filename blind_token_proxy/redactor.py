"""변형 마스킹 엔진.

원문을 인코딩마다 미리 만들어 찾는 대신, 응답을 단계별로 디코드하며(URL·HTML 엔티티·\\uXXXX·
Base64·hex·유니코드 정규화) 각 단계에서 원문과 조각을 구분자에 상관없이 찾는다.
그래서 여러 인코딩을 섞거나 겹쳐도 같은 규칙으로 잡힌다.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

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
_BLOB = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{7,}={0,2}")
_MAX_DECODE_ROUNDS = 6
_LONG_NUMBER = 8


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
        if len(road) >= 3:
            yield re.escape(road)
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


def _decode_blob(blob: str) -> str:
    """Base64·hex 로 읽히는 모든 해석을 이어 붙인다. 앞에 다른 글자가 붙어 어긋난 경우도 본다."""
    out = []
    body = blob.rstrip("=").translate(str.maketrans("-_", "+/"))
    for offset in range(4):
        chunk = body[offset:]
        chunk = chunk[:-1] if len(chunk) % 4 == 1 else chunk
        try:
            data = base64.b64decode(chunk + "=" * (-len(chunk) % 4))
        except (binascii.Error, ValueError):
            continue
        out.append(data.decode("utf-8", "ignore"))
    for run in re.findall(r"[0-9a-fA-F]{8,}", blob):
        for chunk in (run, run[1:]):
            out.append(bytes.fromhex(chunk[:len(chunk) // 2 * 2]).decode("utf-8", "ignore"))
    return "\x00".join(out)


class Redactor:
    def __init__(self, secrets: Iterable[Secret]):
        """같은 조각이 여러 토큰에 있으면 먼저 온 토큰의 alias 로 가린다."""
        self._aliases: list[str] = []
        self.needles: dict[str, int] = {}
        for index, secret in enumerate(secrets):
            if _MARK + index > _MARK_MAX:
                raise FailClosedError("TOO_MANY_TOKENS")
            self._aliases.append(secret.alias)
            for value in (secret.raw, *secret.alternates):
                patterns = (
                    _address_patterns(value) if secret.type == "addr"
                    else [flexible_pattern(value)] if secret.type in ("name", "email")
                    else [_digit_pattern(secret.type, value)]
                )
                for pattern in patterns:
                    self.needles.setdefault(pattern, index)
        # 긴 것부터: 짧은 조각이 먼저 맞아 긴 원문의 나머지가 남는 일을 막는다.
        ordered = sorted(self.needles, key=len, reverse=True)
        self._owners = [self.needles[p] for p in ordered]
        self._regex = re.compile("|".join(f"({p})" for p in ordered) or r"(?!)", re.IGNORECASE)
        by_length = sorted(self._aliases, key=len, reverse=True)
        self._alias_regex = re.compile("|".join(map(re.escape, by_length)) or r"(?!)")
        self._index = {alias: i for i, alias in enumerate(self._aliases)}

    def covers(self, aliases: Iterable[str]) -> bool:
        owners = set(self.needles.values())
        return all(self._index.get(a) in owners for a in aliases)

    # ---- 내부 ----

    def _mask(self, s: str, blob_depth: int = 2) -> str:
        """한 디코드 단계에서 보이는 원문을 표식으로 바꾼다."""
        s = self._alias_regex.sub(lambda m: chr(_MARK + self._index[m[0]]), s)
        s = self._regex.sub(lambda m: chr(_MARK + self._owners[m.lastindex - 1]), s)
        if blob_depth == 0:
            return s
        blobs = {m[0] for m in _BLOB.finditer(s)}
        decoded = {b: _decode_blob(b) for b in blobs}
        # 대부분의 응답에는 없으므로 한꺼번에 훑고, 걸릴 때만 하나씩 본다.
        if not blobs or self._first_hit("\x00".join(decoded.values()), blob_depth - 1) is None:
            return s

        def replace(m: re.Match[str]) -> str:
            hit = self._first_hit(decoded[m[0]], blob_depth - 1)
            return m[0] if hit is None else hit

        return _BLOB.sub(replace, s)

    def _views(self, s: str, blob_depth: int = 2) -> Iterator[tuple[str, str]]:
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

    def _first_hit(self, s: str, blob_depth: int = 2) -> str | None:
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

    def sanitize_text(self, s: str) -> str:
        """원문이 드러난 단계까지만 디코드한다. 원문이 없는 URL 등은 원래 모양을 지킨다."""
        result = None
        for before, after in self._views(self._shield(fold(s))):
            if result is None or before != after:
                result = after
        return re.sub(
            f"[{chr(_MARK)}-{chr(_MARK_MAX)}]", lambda m: self._aliases[ord(m[0]) - _MARK], result
        )

    def sanitize_json(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.sanitize_text(obj)
        if isinstance(obj, dict):
            return {self.sanitize_text(str(k)): self.sanitize_json(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.sanitize_json(v) for v in obj]
        text = _long_number(obj)  # 계좌·전화가 숫자 타입으로 온 경우. 금액 같은 짧은 수는 그대로
        if text:
            masked = self.sanitize_text(text)
            return obj if masked == text else masked
        return obj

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
