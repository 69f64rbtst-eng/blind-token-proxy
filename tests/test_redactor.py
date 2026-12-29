import base64
import json
import time
import unicodedata
from urllib.parse import quote, quote_plus

import pytest
from conftest import ACCOUNT, ADDRESS, ALTERNATE, CARD, PHONE, POSTCODE, assert_clean

from blind_token_proxy.redactor import FailClosedError, Redactor, Secret

A, P, C, K = "tok_addr_aaaaaaaaaaaa", "010-0000-1234", "tok_acct_cccccccccccc", "9999-9900-0000-0004"
DIGITS = "01023456789"


@pytest.fixture(scope="module")
def red():
    return Redactor([
        Secret(A, "addr", ADDRESS, [ALTERNATE, POSTCODE]), Secret(P, "phone", PHONE),
        Secret(C, "acct", ACCOUNT), Secret(K, "card", CARD),
    ])


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


CASES = {
    "raw": (ADDRESS, A),
    "no-space": (ADDRESS.replace(" ", ""), A),
    "phone-compact": (DIGITS, P),
    "phone-spaced": ("010 2345 6789", P),
    "phone-dotted": ("010.2345.6789", P),
    "phone-paren": ("(010)2345-6789", P),
    "phone-+82-dash": ("+82-10-2345-6789", P),
    "phone-+82-space": ("+82 10 2345 6789", P),
    "phone-e164": ("+821023456789", P),
    "phone-82": ("821023456789", P),
    "phone-no-zero": ("10-2345-6789", P),
    "acct": (ACCOUNT, C),
    "acct-compact": ("110123456789", C),
    "acct-spaced": ("110 123 456789", C),
    "card-spaced": ("4242 4242 4242 4242", K),
    "card-compact": ("4242424242424242", K),
    "url-quote": (quote(ADDRESS, safe=""), A),
    "url-quote-plus": (quote_plus(ADDRESS), A),
    "url-quote-lower": (quote(ADDRESS).lower(), A),
    "url-double": (quote(quote(ADDRESS)), A),
    "url-triple": (quote(quote(quote(ADDRESS))), A),
    "url-euckr": (quote(ADDRESS.encode("cp949")), A),
    "html-decimal": ("".join(f"&#{ord(c)};" for c in ADDRESS), A),
    "html-hex": ("".join(f"&#x{ord(c):x};" for c in ADDRESS), A),
    "json-unicode": ("".join(f"\\u{ord(c):04x}" for c in ADDRESS), A),
    "json-unicode-upper": ("".join(f"\\u{ord(c):04X}" for c in ADDRESS), A),
    "json-in-json": (json.dumps(json.dumps({"a": ADDRESS})), A),
    "url-of-html": (quote("".join(f"&#{ord(c)};" for c in ADDRESS)), A),
    "base64": (b64(ADDRESS), A),
    "base64-sentence": (b64(f"배송지는 {ADDRESS} 입니다"), A),
    "base64-of-url": (b64(quote(ADDRESS)), A),
    "base64-twice": (b64(b64(ADDRESS)), A),
    "base64-in-url": ("https://a.example/?d=" + quote(b64(ADDRESS), safe=""), A),
    "base64url-phone": (base64.urlsafe_b64encode(DIGITS.encode()).decode().rstrip("="), P),
    "hex-phone": (DIGITS.encode().hex(), P),
    "nfd": (unicodedata.normalize("NFD", ADDRESS), A),
    "fullwidth-phone": ("０１０-２３４５-６７８９", P),
    "zero-width-phone": ("010\u200b-2345\u2060-6789", P),
    "circled-digits": ("⓪①⓪-②③④⑤-⑥⑦⑧⑨", P),
    "alternate": (ALTERNATE, A),
    "alternate-short": ("원평동 45-6", A),
    "road-only": ("구미대로", A),
    "road-number": ("구미대로 123", A),
    "dong": ("101동", A),
    "ho": ("1203호", A),
    "dong-ho": ("101동 1203호", A),
    "dong-ho-dash": ("101-1203", A),
    "postcode": (POSTCODE, A),
    "error-text": (f"InternalError: failed for {ADDRESS} / {PHONE}", A),
}


@pytest.mark.parametrize("leak,alias", CASES.values(), ids=CASES.keys())
def test_variants_redacted(red, leak, alias):
    out = red.sanitize_text(f"앞 {leak} 뒤")
    assert alias in out
    assert leak not in out
    assert out.startswith("앞 ") and out.endswith(" 뒤")
    assert_clean(out)
    assert POSTCODE not in out
    red.assert_no_leak(out)
    with pytest.raises(FailClosedError):  # 재스캔만으로도 같은 변형을 잡아야 한다
        red.assert_no_leak(f"앞 {leak} 뒤")


def test_nested_json_and_keys(red):
    out = red.sanitize_json([{"deep": {"list": [ADDRESS, {"k": PHONE}]}}, {ADDRESS: 1}])
    assert out == [{"deep": {"list": [A, {"k": P}]}}, {A: 1}]


@pytest.mark.parametrize("value,leaks", [
    ("서울특별시 종로구 종로 1 (청진동) 03154", ["03154", "청진동", "종로 1"]),
    ("서울특별시 강남구 테헤란로8길 21-3, B동 301호", ["테헤란로8길", "테헤란로8길 21-3", "301호"]),
    ("전라남도 신안군 흑산면 예리 12", ["예리 12", "신안군 흑산면 예리 12"]),
])
def test_other_address_styles(value, leaks):
    red = Redactor([Secret(A, "addr", value)])
    assert [red.sanitize_text(x) for x in leaks] == [A] * len(leaks)


def test_region_sido_alone_not_redacted(red):
    assert red.sanitize_text("경상북도") == "경상북도"


def test_sanitize_json_preserves_types(red):
    data = {"n": 45000, "f": 1.5, "t": True, "none": None, "postcode_like": 39250}
    assert red.sanitize_json(data) == data


def test_numeric_account_and_phone_masked(red):
    assert red.sanitize_json({"a": 110123456789, "p": 1023456789}) == {"a": C, "p": P}


def test_harmless_text_unchanged(red):
    for text in ("https://a.example/?q=a%26b%3D1", "<b>&amp;</b>", "주문 45,000원", "ord_1a2b3c4d5e6f"):
        assert red.sanitize_text(text) == text


def test_alias_containing_other_tokens_fragment_is_stable():
    """FPT 주소의 '101동' 이 다른 토큰의 조각으로 다시 가려지면 안 된다."""
    fpt = "가상도 가상시 토큰로 3, 101동 1203호 (우 00000)"
    red = Redactor([Secret(A, "addr", ADDRESS), Secret(fpt, "addr", "부산광역시 해운대구 센텀로 9")])
    out = red.sanitize_text("부산광역시 해운대구 센텀로 9")
    assert out == fpt
    assert red.sanitize_text(out) == fpt
    red.assert_no_leak(out)


def test_assert_no_leak_raises_on_bypass():
    with pytest.raises(FailClosedError):
        Redactor([]).assert_no_leak(ADDRESS)


def test_endless_encoding_fails_closed(red):
    with pytest.raises(FailClosedError):
        red.sanitize_text("%" + "25" * 50 + "41")


def test_sanitize_headers_drops_unknown(red):
    out = red.sanitize_headers({
        "Content-Type": "text/plain", "X-Shop-Echo": PHONE, "Set-Cookie": f"a={ADDRESS}",
        "Location": "http://evil.example",
    })
    assert out == {"content-type": "text/plain"}


def test_not_slow_on_hostile_input(red):
    started = time.perf_counter()
    red.sanitize_text("0" + " " * 200_000 + "8 2" + "-" * 200_000 + "1" * 200_000)
    assert time.perf_counter() - started < 5
