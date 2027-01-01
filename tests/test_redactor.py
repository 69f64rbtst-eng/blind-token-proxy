import base64
import gzip
import hashlib
import json
import random
import time
import unicodedata
from urllib.parse import quote, quote_plus

import pytest
from conftest import ACCOUNT, ADDRESS, ALTERNATE, CARD, PHONE, POSTCODE, assert_clean

from blind_token_proxy import redactor as redactor_module
from blind_token_proxy.redactor import FailClosedError, Redactor, Secret
from blind_token_proxy.schema import filter_response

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


# ---- v0.2: 실측에서 통과했던 우회 15종 ----

_DUMMY = {"addr": "경상북도 시험시 가나다대로 9999, 901동 9901호 (우 70707)", "phone": "010-1999-8765",
          "acct": "999-000111-22233"}


@pytest.fixture
def dummy():
    return Redactor([Secret("TOK_A", "addr", _DUMMY["addr"]), Secret("TOK_P", "phone", _DUMMY["phone"]),
                     Secret("TOK_C", "acct", _DUMMY["acct"]),
                     Secret("TOK_N", "name", "홍길동"), Secret("TOK_E", "email", "hong.gildong@example.com")])


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


BYPASSES = {
    "역순": ("5678-9991-010", "TOK_P"),
    "태그": ("010<b>1999</b>8765", "TOK_P"),
    "주석": ("010<!-- x -->1999<br>8765", "TOK_P"),
    "글자 구분자": ("010x1999x8765", "TOK_P"),
    "한글 숫자": ("공일공 일구구구 팔칠육오", "TOK_P"),
    "영어 숫자": ("zero one zero one nine nine nine eight seven six five", "TOK_P"),
    "닮은 글자": ("O1O-l999-8765", "TOK_P"),
    "글자 치환": ("ABA-BJJJ-IHGF", "TOK_P"),
    "시군구": ("배송지는 시험시 입니다", "TOK_A"),
    "뒤 8자리": ("19998765", "TOK_P"),
    "끝 4자리": ("전화 끝자리 8765", "TOK_P"),
    "계좌 일부": ("000111-22233", "TOK_C"),
    "base64(UTF-16)": (_b64(_DUMMY["addr"].encode("utf-16")), "TOK_A"),
    "base64(gzip)": (_b64(gzip.compress(_DUMMY["addr"].encode())), "TOK_A"),
    "base64(gzip(gzip))": (_b64(gzip.compress(gzip.compress(_DUMMY["phone"].encode()))), "TOK_P"),
    "base32": (base64.b32encode(_DUMMY["phone"].encode()).decode(), "TOK_P"),
    "건물번호": ("건물번호 9999", "TOK_A"),
    "로마자 주소": ("Ganada-daero 9999", "TOK_A"),
    "로마자 이름": ("Hong Gildong", "TOK_N"),
    "가운데 가린 이름": ("홍*동 고객님", "TOK_N"),
    "이메일 글자 치환": ("h0ng.gi1dong@examp1e.com", "TOK_E"),
}


@pytest.mark.parametrize("name", BYPASSES)
def test_known_bypasses_masked(dummy, name):
    text, alias = BYPASSES[name]
    out = dummy.sanitize_text(text)
    assert alias in out, out
    for piece in ("8765", "1999", "9999", "22233", "시험시"):
        assert piece not in out


def test_split_across_adjacent_fields(dummy):
    out = dummy.sanitize_json({"p": ["010", "1999", "8765"], "a": {"x": "010-19", "y": "99-8765"}, "n": 7})
    assert out == {"p": ["TOK_P"] * 3, "a": {"x": "TOK_P", "y": "TOK_P"}, "n": 7}


def test_address_split_across_fields(dummy):
    out = dummy.sanitize_json({"sido": "경상북도", "road": "가나다대로", "no": "9999"})
    assert "가나다" not in str(out) and "9999" not in str(out)


def test_zip_bomb_is_stopped(dummy):
    bomb = _b64(gzip.compress(b"0" * 50_000_000))
    with pytest.raises(FailClosedError) as e:
        dummy.sanitize_text(bomb)
    assert e.value.code == "DECOMPRESSION_LIMIT"


def test_scan_time_limit(dummy, monkeypatch):
    monkeypatch.setattr(redactor_module, "MAX_SCAN_SECONDS", 0.0)
    dummy.start_clock()
    with pytest.raises(FailClosedError) as e:
        dummy.sanitize_text("가" * 200_000 + "x" * 200_000)
        dummy.sanitize_text("다시")
    assert e.value.code == "SCAN_LIMIT"


def test_ordinary_response_untouched(dummy):
    """금액·주문번호·시각·UUID·보통 문장은 그대로여야 한다."""
    body = {
        "order_id": "ORD-20261230-00018765", "amount": 45000, "total": "1,234,500원", "count": 8765,
        "orderNo": "8765", "uuid": "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "at": "2026-12-30T12:34:56.789+09:00",
        "tracking": "512345678901", "sku": "GAMGYUL-5KG-9999", "price": 9999, "ratio": 0.1999,
        "message": "주문이 완료되었습니다. 내일 도착 예정입니다. 시험 삼아 이틀 일찍 보냅니다.",
        "url": "https://shop.example/orders/18765?page=2", "html": "<p>감사합니다 <b>고객님</b></p>",
        "hash": hashlib.sha256(b"order").hexdigest(), "tags": ["공구", "이사", "구이", "육포"],
        "blob": _b64(b"ordinary payload, nothing private here"), "items": [{"id": i, "qty": 1} for i in range(50)],
    }
    assert dummy.sanitize_json(body) == body
    dummy.assert_no_leak(json.dumps(body, ensure_ascii=False))


def test_random_order_numbers_untouched(dummy):
    rng = random.Random(7)
    numbers = [f"{rng.randrange(10 ** 12):012d}" for _ in range(3000)]
    changed = [n for n in numbers if dummy.sanitize_text(n) != n]
    assert changed == []


# ---- v0.2: 응답 필드 허용 목록(1계층) ----


def test_strict_schema_hides_everything_not_listed(dummy):
    body = {"status": "ok", "amount": 100, "memo": "자유 문장", "customer": {"vip": True, "note": "x"},
            "items": [{"id": 1, "memo": "비밀"}], "이름 010-1111-2222": "x", "none": None}
    out = filter_response(body, ["items[].id"], True, dummy, dummy.aliases)
    assert out == {"status": "ok", "amount": 100, "memo": "[REDACTED]", "customer": "[REDACTED]",
                   "items": [{"id": 1, "memo": "[REDACTED]"}], "[REDACTED]": "[REDACTED]", "none": None}


def test_strict_schema_catches_what_patterns_cannot(dummy):
    """뜻을 풀어 쓴 글은 2계층이 못 잡는다. 허용하지 않은 필드라면 1계층이 막는다."""
    riddle = "공 다음 하나, 다시 공. 그다음은 이천에서 하나 모자란 수"
    assert dummy.sanitize_text(riddle) == riddle
    assert filter_response({"hint": riddle}, [], True, dummy, dummy.aliases) == {"hint": "[REDACTED]"}


def test_strict_schema_text_body(dummy):
    assert filter_response("아무 글", [], True, dummy, dummy.aliases) == "[REDACTED]"
    assert filter_response("아무 글", ["$text"], True, dummy, dummy.aliases) == "아무 글"


def test_loose_schema_redacts_sensitive_names_and_shapes(dummy):
    body = {"receiver_phone": "없음", "buyerName": "임꺽정", "memo": "연락처 010-3333-4444", "email": "TOK_E",
            "status": "ok", "account_type": "일반"}
    assert filter_response(body, [], False, dummy, dummy.aliases) == {
        "receiver_phone": "[REDACTED]", "buyerName": "[REDACTED]", "memo": "연락처 [REDACTED]", "email": "TOK_E",
        "status": "ok", "account_type": "일반"}


def test_unused_token_shape_masked_even_in_allowed_field(dummy):
    out = filter_response({"message": "다른 고객 010-5555-6666"}, ["message"], True, dummy, dummy.aliases)
    assert out == {"message": "다른 고객 [REDACTED]"}
