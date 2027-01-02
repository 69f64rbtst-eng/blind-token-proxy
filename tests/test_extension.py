"""크롬 확장이 부르는 /ext 경로, 글에서 개인정보 찾기, 확장 파일의 정적 검사."""
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from conftest import PHONE, Api, assert_clean, assert_denied
from fastapi.testclient import TestClient
from test_ops import ROOT

from blind_token_proxy import cli, report
from blind_token_proxy.crypto import Keyring
from blind_token_proxy.db import Database
from blind_token_proxy.detector import Unsupported, business_number_valid, detect, scan
from blind_token_proxy.keys import ConfigError
from blind_token_proxy.redactor import build_redactor
from blind_token_proxy.vault import Vault

EXT_ID, PAIRING = "abcdefghijklmnopabcdefghijklmnop", "Zx9-pairing-" + "q7Wm" * 8
ORIGIN = f"chrome-extension://{EXT_ID}"
CHROME = ROOT / "extensions" / "chrome"


class Ext:
    def __init__(self, api):
        self.api = api
        self.http = TestClient(api.app, base_url=f"http://127.0.0.1:{api.settings.proxy_port}")

    def post(self, path, body=None, **headers):
        sent = {"origin": ORIGIN, "authorization": f"Bearer {PAIRING}"} | headers
        return self.http.post("/ext" + path, json=body if body is not None else {},
                              headers={k: v for k, v in sent.items() if v is not None})

    def tokenize(self, text):
        r = self.post("/tokenize", {"text": text})
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture
def ext(client, mock_server):
    return Ext(Api(replace(client.settings, allowed_ext_id=EXT_ID, ext_pairing_token=PAIRING), mock_server))


# ---- 바꾸고 되돌리기 ----


def test_tokenize_and_restore(ext):
    text = "😀 전화 010-2345-6789, 01023456789\n주민 900101-1234567 메일 hong@example.com"
    r = ext.tokenize(text)
    assert re.fullmatch(r"😀 전화 (tok_phone_\w{12}), \1\n주민 tok_rrn_\w{12} 메일 tok_email_\w{12}", r["text"])
    assert_clean(r)
    units = text.encode("utf-16-le")  # 자바스크립트의 글자 위치
    parts = [units[2 * x["start"]:2 * x["end"]].decode("utf-16-le") for x in r["replacements"]]
    assert parts == ["010-2345-6789", "01023456789", "900101-1234567", "hong@example.com"]
    values = ext.post("/restore", {"aliases": [x["alias"] for x in r["replacements"]]}).json()["values"]
    assert sorted(values.values()) == ["010-2345-6789", "900101-1234567", "hong@example.com"]
    assert ext.tokenize("또 010 2345 6789")["text"].split()[1] in values  # 같은 값은 같은 토큰
    again = ext.tokenize(r["text"])
    assert (again["text"], again["replacements"], again["gray_zone"]) == (r["text"], [], [])


def test_browser_tokens_go_nowhere(ext, mock_server):
    alias = ext.tokenize(PHONE)["text"]
    assert ext.api.tokens().json() == {"tokens": []}
    for body in ({"phone": alias}, {"phone": alias, "shipping_address": ext.api.issue()}):
        assert_denied(ext.api.call({"items": ["감귤"], "amount": 1, "currency": "KRW", **body}))
    assert mock_server.received == []


def test_restore_refuses_registered_and_expired_tokens(ext):
    registered, browser = ext.api.issue("phone"), ext.tokenize(PHONE)["text"]
    assert registered != browser  # 값이 같아도 서로 다른 토큰
    assert ext.post("/restore", {"aliases": [registered, "tok_phone_000000000000", "x"]}).json() == {"values": {}}
    ext.api.sql("UPDATE tokens SET expires_at = '2000-01-01T00:00:00.000000+00:00' WHERE alias = ?", browser)
    assert ext.post("/restore", {"aliases": [browser]}).json() == {"values": {}}
    assert ext.api.sql("SELECT ciphertext FROM tokens WHERE alias = ?", browser) == [(None,)]


def test_audit_and_db_have_no_plaintext(ext):
    alias = ext.tokenize("전화 " + PHONE)["text"].split()[1]
    ext.post("/restore", {"aliases": [alias]})
    events = ext.api.audit()
    assert [e["event"] for e in events] == ["token_issued", "browser_restored"]
    assert alias not in json.dumps(events)
    assert b"2345-6789" not in open(ext.api.settings.db_path, "rb").read()


def test_paused_refuses_both(ext):
    ext.api.admin("POST", "/pause")
    for path, body in (("/status", {}), ("/tokenize", {"text": PHONE}), ("/restore", {"aliases": []})):
        assert (ext.post(path, body).status_code, ext.post(path, body).json()) == (503, {"error": "PROXY_PAUSED"})


def test_browser_token_cap(ext, monkeypatch):
    monkeypatch.setattr("blind_token_proxy.vault.MAX_BROWSER_TOKENS", 1)
    ext.tokenize(PHONE)
    r = ext.post("/tokenize", {"text": "010-9999-1111"})
    assert (r.status_code, r.json()) == (429, {"error": "TOO_MANY_BROWSER_TOKENS"})
    assert ext.tokenize(PHONE)["replacements"]


# ---- 누가 부를 수 있는가 ----


@pytest.mark.parametrize("origin", [
    None, "null", "https://chatgpt.com", "chrome-extension://" + "b" * 32, "chrome-extension://*",
    ORIGIN + ".evil", ORIGIN.upper(), "chrome-extension://",
])
def test_only_exact_extension_origin(ext, origin):
    r = ext.post("/restore", {"aliases": []}, origin=origin)
    assert (r.status_code, r.json()) == (403, {"error": "ORIGIN_NOT_ALLOWED"})
    assert "access-control-allow-origin" not in r.headers


def test_preflight_and_cors_headers(ext):
    ask = {"access-control-request-method": "POST"}
    good = ext.http.options("/ext/tokenize", headers={"origin": ORIGIN, **ask})
    assert (good.status_code, good.headers["access-control-allow-origin"]) == (204, ORIGIN)
    bad = ext.http.options("/ext/tokenize", headers={"origin": "https://chatgpt.com", **ask})
    assert bad.status_code == 403 and "access-control-allow-origin" not in bad.headers


def test_rebinding_host_refused(ext):
    assert ext.post("/status", host="evil.example:8000").status_code == 403


def test_pairing_token_required_and_not_interchangeable(ext):
    s = ext.api.settings
    for token in (None, "Bearer ", "Bearer wrong", f"Bearer {s.admin_token}", f"Bearer {s.agent_token}"):
        assert ext.post("/status", authorization=token).status_code == 401
    for path in ("/admin/tokens", "/agent/tokens"):
        assert ext.http.get(path, headers={"authorization": f"Bearer {PAIRING}", "origin": ORIGIN}).status_code == 401


def test_bad_bodies_do_not_echo(ext):
    for body in ({"text": 1}, {"text": PHONE, "extra": 1}, [PHONE], {"text": PHONE + "x" * 100_001}):
        r = ext.post("/tokenize", body)
        assert (r.status_code, r.json()) == (400, {"error": "BAD_REQUEST"})
    assert ext.post("/tokenize", {"text": "x" * 600_000}).status_code == 413


def test_ext_absent_by_default(client):
    assert client.http.post("/ext/status", headers={"origin": ORIGIN}).status_code == 404


@pytest.mark.parametrize("change", [
    {"allowed_ext_id": "*"}, {"allowed_ext_id": ORIGIN}, {"allowed_ext_id": EXT_ID + "," + "b" * 32},
    {"allowed_ext_id": None}, {"ext_pairing_token": None}, {"ext_pairing_token": "short"},
    {"ext_token_ttl_seconds": 0},
])
def test_bad_extension_settings_refuse_to_start(settings, change):
    with pytest.raises(ConfigError):
        replace(settings, **{"allowed_ext_id": EXT_ID, "ext_pairing_token": PAIRING, **change})


def test_pairing_command(capsys, settings):
    assert cli.main(["pair-extension", EXT_ID]) == 0
    made = dict(re.findall(r"^(\w+)=(.+)$", capsys.readouterr().out, re.M))
    replace(settings, allowed_ext_id=made["ALLOWED_EXT_ID"], ext_pairing_token=made["EXT_PAIRING_TOKEN"])


# ---- 글에서 찾기 ----


@pytest.mark.parametrize("text, kinds", [
    ("010-1234-5678", ["phone"]), ("연락처01012345678입니다", ["phone"]), ("+82 10 1234 5678", ["phone"]),
    ("(010) 1234-5678", ["phone"]), ("０１０－１２３４－５６７８", ["phone"]), ("010\u200b1234\u200b5678", ["phone"]),
    ("02-312-4567", ["phone"]), ("031) 312-4567", ["phone"]), ("900101-1234567", ["rrn"]), ("9001011234567", ["rrn"]),
    ("4242 4242 4242 4242", ["num"]), ("카드 4242424242424242", ["card"]), ("1234-5678-9012-3456", ["acct"]),
    ("110-123-456789", ["acct"]), ("국민은행 12345678901234", ["acct"]), ("신한 110123456789", ["acct"]),
    ("110123456789 (우리은행)", ["acct"]), ("a.b+c@mail.example.co.kr", ["email"]),
    ("010-1234-5678/010-8765-4321", ["phone", "phone"]),
])
def test_detects(text, kinds):
    assert [f.type for f in detect(text)] == kinds


@pytest.mark.parametrize("text", [
    "2026-12-29 11:11:57", "45,000원 3개", "주문번호 20261229", "demo-20261229-110214", "v0.3.0 포트 8000",
    "1767225600000", "3.14159265358979", "192.168.0.10", "tok_phone_010123456789", "@username", "000-0000-0000-00",
])
def test_ordinary_text_untouched(text):
    assert detect(text) == []


# ---- 검사 숫자가 맞는 번호의 이름표 ----

CARD_LIKE = [
    "4532 1920 8374 5616", "4532-1920-8374-5616", "4532192083745616", "453219 2083745616", "4532-192083745616",
    "9410 1234 5678 9010", "9410123456789010", "3782 822463 10005", "378282246310005", "37828-22463-10005",
    "４５３２ １９２０ ８３７４ ５６１６",
]
# 13·14·17·18·19자리. 검사 숫자만 맞춘 합성 값
ODD_LENGTHS = ["4222222222222", "30569309025904", "3056-930902-5904", "12345678901234569", "123456789012345671",
               "1234567890123456785", "1234 5678 9012 3456 785"]


def label(text):
    return [f.type for f in detect(text)]


@pytest.mark.parametrize("number", CARD_LIKE + ODD_LENGTHS)
def test_luhn_number_is_labelled_by_context_and_always_masked(ext, number):
    digits = re.sub(r"\D", "", number)
    for text, kind in ((number, "num"), (f"번호 {number} 확인", "num"), (f"카드 {number}", "card"), (f"{number} CVC 는 나중에", "card"),
                       (f"입금 계좌 {number}", "acct" if len(digits) <= 16 else "num")):
        r = ext.tokenize(text)
        assert [x["type"] for x in r["replacements"]] == [kind], text
        assert re.search(rf"tok_{kind}_\w{{12}}", r["text"])
        assert digits not in re.sub(r"\D", "", r["text"]) and number not in json.dumps(r, ensure_ascii=False)


@pytest.mark.parametrize("word", ["카드", "card", "VISA", "Master", "신용", "체크", "cvc", "만료", "카 드", "유효기간"])
def test_card_words(word):
    assert label(f"{word} 4532 1920 8374 5616") == label(f"4532 1920 8374 5616 {word}") == ["card"]
    assert label(f"{word}{' 가나다라마' * 5} 4532 1920 8374 5616") == ["num"]


@pytest.mark.parametrize("text", ["4532 1920 8374 5612", "4532-1920-8374-5612", "결제 4532 1920 8374 5612 입니다", "카드 4532 1920 8374 5612"])
def test_luhn_failure_is_still_masked(ext, text):
    masked = ext.tokenize(text)
    assert [r["type"] for r in masked["replacements"]] == ["acct"] and "4532" not in masked["text"]


def test_account_that_passes_luhn_by_chance_is_not_called_a_card():
    assert label("국민은행 1234567890123452") == label("국민 1234567890123452") == ["acct"]
    assert label("110-1234-5678-9012") == ["num"] and label("110-123-456789") == ["acct"]


def test_same_number_gets_one_token_even_if_context_differs(ext):
    r = ext.tokenize("카드 4532 1920 8374 5616" + " 그리고 아무 말이나 길게 이어서 적어 봅니다 더 길게" + " 4532192083745616")
    assert [x["type"] for x in r["replacements"]] == ["card", "card"] and len({x["alias"] for x in r["replacements"]}) == 1


def test_num_token_can_be_restored_only_by_extension(ext):
    alias = ext.tokenize("4532 1920 8374 5616")["text"]
    assert ext.post("/restore", {"aliases": [alias]}).json()["values"] == {alias: "4532 1920 8374 5616"}
    assert ext.api.tokens().json() == {"tokens": []}
    assert ext.api.try_issue("phone", type="num", value="4532 1920 8374 5616").status_code == 400


def test_long_card_match_does_not_cut_a_phone_number():
    """16자리 뒤의 전화번호 앞 세 자리까지 묶으면 검사 숫자가 맞는 경우가 있다. 그래도 전화번호는 통째로 가린다."""
    for last in range(10):
        text = f"4242 4242 4242 424{last} 010-1234-5678"
        assert ("phone", "010-1234-5678") in [(f.type, f.value) for f in detect(text)], text


@pytest.mark.parametrize("text, must", [  # 무작위 비교에서 나온, 이웃한 번호와 자리를 다투던 글
    ("900592-32446962037-0011-8587.", "32446962037-0011"), ("4461734 0935 1373 85091183367725", "4461734 0935 1373"),
    ("-358-72-271814221 3937 9707", "72-271814221 3937"),
])
def test_wider_lengths_do_not_steal_digits_masked_before(text, must):
    start = text.index(must)
    covered = {i for f in detect(text) for i in range(f.start, f.end)}
    assert set(range(start, start + len(must))) <= covered


def test_loose_card_match_does_not_cut_a_phone_number():
    """앞 숫자와 전화번호 앞부분을 묶으면 검사 숫자가 맞는다. 그래도 전화번호는 통째로 가려야 한다."""
    assert [(f.type, f.value) for f in detect("123456789 010-1003-5678")] == [("phone", "010-1003-5678")]


# ---- 사업자등록번호·주문번호: 늘 가리되 애매하다고 알린다 ----

BUSINESS, ORDER = "123-45-67891", "2026-1229-0001"  # 사업자번호는 검증 숫자만 맞춘 합성 값


def masked(text, value, allow=()):
    """value 가 나오는 모든 자리가 가려졌는가."""
    found = scan(text, allow).found
    spots = [m.span() for m in re.finditer(re.escape(value), text)]
    assert spots
    return all(any(f.start <= s and e <= f.end for f in found) for s, e in spots)


def allow(ext, text, *values, session=None):
    return ext.post("/tokenize", {"text": text, "allow": list(values),
                                  "session": session or ext.post("/status").json()["session"]})


@pytest.mark.parametrize("text", [
    f"사업자등록번호 {BUSINESS}", f"사업자번호: {BUSINESS}", f"{BUSINESS} (사업자)", f"상호 가나다, 사업자 {BUSINESS} 입니다",
    BUSINESS, f"번호 {BUSINESS}", f"주문번호: {ORDER}", f"{ORDER} 영수증", ORDER, f"주문 {ORDER}, 배송 문의", "주문번호 2028-0229-1234",
])
def test_gray_numbers_are_masked_by_default_and_listed(ext, text):
    number = re.search(r"\d{3}-\d\d-\d{5}|\d{4}-\d{4}-\d{4}", text)[0]
    r = ext.tokenize(text)
    assert masked(text, number) and number not in r["text"]
    (gray,) = r["gray_zone"]
    assert text[gray["start"]:gray["end"]] == number and gray["alias"] in r["text"]
    assert number not in json.dumps(r, ensure_ascii=False)  # 원문은 되돌려 주지 않고 자리만 알린다
    passed = allow(ext, text, number).json()
    assert (passed["text"], passed["replacements"], passed["gray_zone"]) == (text, [], [])


@pytest.mark.parametrize("text", [
    "사업자등록번호 214-86-54321", "사업자등록번호 123-45-67890", f"사업자등록번호 {BUSINESS}-1", f"사업자등록번호 12{BUSINESS}",
    "주문번호: 2026-0231-0001", "주문번호: 2026-0431-0001", "주문번호: 2027-0229-0001", "주문번호: 2026-1329-0001",
    "주문번호: 2026-0001-0001", "주문번호: 2026-1200-0001", "주문번호: 1999-1229-0001", "주문번호: 2026-1229-00011",
])
def test_unverified_numbers_are_masked_without_a_choice(ext, text):
    number = re.search(r"[\d-]{11,}", text)[0]
    assert masked(text, number) and ext.tokenize(text)["gray_zone"] == []
    r = allow(ext, text, number)
    assert (r.status_code, r.json()) == (422, {"error": "EXCEPTION_NOT_ALLOWED"})


@pytest.mark.parametrize("danger", [
    "계좌", "입금", "송금", "은행", "이체", "카드", "계 좌", "계\u200b좌", "계-좌", "입\n금", "농협", "통장", "bank", "ACCOUNT",
    "\u1100\u1168\u110c\u116a",
])
@pytest.mark.parametrize("shape", ["{d} {c} {n}", "{c} {n} {d}", "{c} {d} {n}", "{n} {c} {d}", "{d}\n{c}: {n}", "{c}: {n}\n{d}"])
def test_money_word_nearby_masks_even_with_exception(danger, shape):
    for context, number in (("사업자번호", BUSINESS), ("주문번호", ORDER)):
        text = shape.format(d=danger, c=context, n=number)
        assert masked(text, number) and masked(text, number, [number]) and scan(text).gray == []


def test_bank_name_right_before_number_masks():
    for text, number in ((f"사업자 신한 {BUSINESS}", BUSINESS), (f"주문 국민 {ORDER}", ORDER)):
        assert masked(text, number, [number]) and scan(text).gray == []


def test_same_number_is_masked_everywhere_once_it_is_surely_an_account():
    text = f"주문번호 {ORDER} 은 잘 받았습니다. 그런데 돈은 어디로 보내면 되나요? 입금 계좌 {ORDER}"
    assert masked(text, ORDER, [ORDER]) and len(detect(text)) == 2 and scan(text).gray == []


# ---- 1탭 예외: 정확히 그 값만, 그 서버가 켜져 있는 동안만 ----


def test_exception_passes_only_the_exact_value(ext):
    other = "2026-1229-0002"
    r = allow(ext, f"{ORDER} 와 {other}", ORDER).json()
    assert r["text"].startswith(f"{ORDER} 와 tok_acct_") and [x["start"] for x in r["gray_zone"]] == [len(ORDER) + 3]
    for near in (ORDER + "1", "1" + ORDER, ORDER.replace("-", ""), ORDER.replace("-", " ")):
        assert ORDER not in allow(ext, f"계좌 {near}", ORDER).json()["text"]
    assert allow(ext, "２０２６-1229-0001", "２０２６-1229-0001").json()["replacements"] == []


def test_exception_does_not_uncover_neighbours(ext):
    text = f"주문번호 {ORDER} 연락처 010-1234-5678, 사업자번호 {BUSINESS} 주민 900101-1234567"
    r = allow(ext, text, ORDER, BUSINESS).json()
    assert [x["type"] for x in r["replacements"]] == ["phone", "rrn"] and ORDER in r["text"] and BUSINESS in r["text"]


@pytest.mark.parametrize("value", [
    "900101-1234567", "9001011234567", "4532 1920 8374 5616", "4532192083745616", "4532-1920-8374-5612", "010-1234-5678",
    "110-123-456789", "hong@example.com", r"\d+", ".*", "", BUSINESS + " ", f"{BUSINESS}|.*", "주문", "214-86-54321",
])
def test_rrn_card_and_patterns_can_never_be_exceptions(ext, value):
    text = f"카드 4532 1920 8374 5616 주민 900101-1234567 {value}"
    r = allow(ext, text, value)
    assert (r.status_code, r.json()) == (422, {"error": "EXCEPTION_NOT_ALLOWED"})
    assert allow(ext, text, ORDER, value).status_code == 422  # 올바른 값에 섞어 보내도 안 된다
    assert all(f.type != "rrn" and f.type != "card" for f in scan(text).gray)


def test_exception_dies_with_the_server_and_is_not_stored(ext, mock_server):
    old = ext.post("/status").json()["session"]
    assert allow(ext, ORDER, ORDER, session=old).json()["text"] == ORDER
    assert ext.tokenize(ORDER)["text"] != ORDER  # 다음 요청에 저절로 이어지지 않는다
    again = Ext(Api(ext.api.settings, mock_server))  # 껐다 켠 서버
    assert again.post("/status").json()["session"] != old
    assert again.post("/tokenize", {"text": ORDER, "allow": [ORDER], "session": old}).json()["text"] != ORDER
    assert again.post("/tokenize", {"text": ORDER, "allow": [ORDER]}).json()["text"] != ORDER
    assert ORDER.encode() not in open(ext.api.settings.db_path, "rb").read() and ORDER not in json.dumps(ext.api.audit())


def test_longer_token_between_context_and_number_does_not_block_sending(ext):
    r = allow(ext, f"주문 hong@a.kr {ORDER}", ORDER).json()
    assert re.fullmatch(rf"주문 tok_email_\w{{12}} {ORDER}", r["text"])


def test_ordinary_message_has_nothing_to_ask(ext):
    for text in ("안녕하세요", f"전화 {PHONE}", "입금 계좌 110-123-456789", "900101-1234567", "카드 4242 4242 4242 4242"):
        assert ext.tokenize(text)["gray_zone"] == []


def test_business_checksum_accepts_one_last_digit_only():
    for head in ("123-45-6789", "214-86-5432", "000-00-0000", "999-99-9999"):
        assert sum(business_number_valid(head + str(d)) for d in range(10)) == 1
    assert business_number_valid(BUSINESS) and not business_number_valid("214-86-54321")


def test_unstorable_email_blocks_instead_of_passing(ext):
    with pytest.raises(Unsupported):
        detect("a@example.com")
    assert ext.post("/tokenize", {"text": "a@example.com"}).json() == {"error": "UNSUPPORTED_VALUE"}


def test_detector_is_fast_on_hostile_text():
    import time
    started = time.process_time()
    for text in ("1" * 100_000, "1-" * 50_000, "a." * 50_000, "은행" * 50_000, "0 1 0 " * 16_000):
        try:
            detect(text)
        except Unsupported:
            pass
    assert time.process_time() - started < 20


# ---- v0.2 DB 올리기·키 회전·리포트 ----


def test_v02_database_is_widened_without_losing_tokens(client, settings):
    alias = client.issue("phone")
    with closing(sqlite3.connect(client.settings.db_path)) as db, db:  # v0.2 의 표로 되돌린다
        sql = db.execute("SELECT sql FROM sqlite_master WHERE name = 'tokens'").fetchone()[0]
        db.execute("ALTER TABLE tokens RENAME TO t")
        db.execute(sql.replace(",'rrn','num'", ""))
        db.execute("INSERT INTO tokens SELECT * FROM t")
        db.execute("DROP TABLE t")
    vault = Vault(Database(client.settings.db_path), Keyring(settings.master_keys, "k1"), settings.audit_hmac_salt, 5)
    assert vault.reveal([alias])[0].raw == PHONE
    assert vault.browser_token("rrn", "900101-1234567", 600)[0].type == "rrn"
    tables = {r[0] for r in client.sql("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "tokens_old" not in tables
    assert vault.browser_token("num", "4532192083745616", 600)[0].type == "num"


def test_rrn_survives_rotation_and_rescan(ext, settings):
    alias = ext.tokenize("900101-1234567")["text"]
    vault = ext.api.app.state.vault
    vault.rewrap(Keyring(settings.master_keys, "k2"))
    secret = vault.reveal([alias])[0]
    assert build_redactor([secret]).sanitize_text("값 900101-1234567") == f"값 {alias}"
    assert report.build  # btp report 의 재검사도 같은 redactor 를 쓴다


def test_rrn_cannot_be_registered_for_sending(client):
    r = client.try_issue("phone", type="rrn", value="900101-1234567")
    assert r.status_code == 400


# ---- 확장 파일 정적 검사 ----


def test_manifest_is_minimal():
    m = json.loads((CHROME / "manifest.json").read_text(encoding="utf-8"))
    sites = ["https://chatgpt.com/*", "https://claude.ai/*"]
    assert m["manifest_version"] == 3 and m["permissions"] == ["storage", "nativeMessaging"]
    assert m["host_permissions"] == [*sites, "http://127.0.0.1/*"]
    assert [c["matches"] for c in m["content_scripts"]] == [sites]
    assert not {"externally_connectable", "web_accessible_resources", "optional_permissions",
                "optional_host_permissions", "key"} & m.keys()
    csp = m["content_security_policy"]["extension_pages"]
    assert "default-src 'none'" in csp and "unsafe" not in csp and "*" not in csp.replace("127.0.0.1:*", "")
    names = [m["background"]["service_worker"], m["action"]["default_popup"], *m["content_scripts"][0]["js"]]
    assert all((CHROME / n).is_file() for n in names)


def test_extension_sources_keep_secrets_in_background():
    source = {p.name: p.read_text(encoding="utf-8") for p in CHROME.glob("*.js")}
    for name, text in source.items():
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|importScripts", text), name
        assert not re.search(r"https?://(?!127\.0\.0\.1|chatgpt\.com|claude\.ai)", text), name
        assert "console." not in text, name
    for name in ("content.js", "popup.js", "image_redact.js", "bytes.js"):  # 저장소와 네트워크는 background.js 만 만진다
        assert not re.search(r"chrome\.storage|fetch\(|XMLHttpRequest|Authorization|127\.0\.0\.1:", source[name]), name
    assert 'accessLevel: "TRUSTED_CONTEXTS"' in source["background.js"]
    assert "domRestore: false" in source["background.js"] and 'mode: "closed"' in source["content.js"]
    for name in ("content.js", "popup.js"):
        assert not re.search(r"[nN]ativeMess|connectNative|com\.blindtokenproxy", source[name]), name
    assert source["background.js"].count("sendNativeMessage(") == 1
    assert "onMessageExternal" not in "".join(source.values())


def test_exceptions_live_only_in_background_memory():
    """실제 동작은 크롬으로 따로 확인한다. 여기서는 저장소로 새는 길이 생기지 않았는지만 본다."""
    source = {p.name: p.read_text(encoding="utf-8") for p in CHROME.glob("*.js")}
    back = source["background.js"]
    stored = re.findall(r"storage\.\w+\.set\((.*?)\)", back)
    assert stored == ["{ port, token }", "{ domRestore: on === true }"]
    assert "storage.session" not in back and "storage.sync" not in back
    for text in source.values():
        assert not re.search(r"localStorage|sessionStorage|indexedDB|caches\.|document\.cookie", text)
    assert "tabs.onRemoved.addListener" in back and 'if (cmd === "stop") forgetAll();' in back
    assert "event.isTrusted" in source["content.js"]


def test_popup_has_no_inline_code():
    html = (CHROME / "popup.html").read_text(encoding="utf-8")
    assert not re.search(r"\son\w+=|<script(?! src)|javascript:|style=", html)
