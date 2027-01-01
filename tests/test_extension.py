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
from blind_token_proxy.detector import Unsupported, business_number_valid, detect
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
    assert ext.tokenize(r["text"]) == {"text": r["text"], "replacements": []}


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
    ("4242 4242 4242 4242", ["card"]), ("4242424242424242", ["card"]), ("1234-5678-9012-3456", ["acct"]),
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


# ---- 카드 검사 숫자 ----


@pytest.mark.parametrize("card", [
    "4532 1920 8374 5616", "4532-1920-8374-5616", "4532192083745616", "453219 2083745616", "4532-192083745616",
    "9410 1234 5678 9010", "9410123456789010", "3782 822463 10005", "378282246310005", "37828-22463-10005",
    "카드번호4532 1920 8374 5616입니다", "４５３２ １９２０ ８３７４ ５６１６",
])
def test_luhn_valid_card_is_card(ext, card):
    assert [f.type for f in detect(card)] == ["card"]
    assert re.search(r"tok_card_\w{12}", ext.tokenize(card)["text"]) and "8374" not in ext.tokenize(card)["text"]


@pytest.mark.parametrize("text", ["4532 1920 8374 5612", "4532-1920-8374-5612", "결제 4532 1920 8374 5612 입니다"])
def test_luhn_failure_is_still_masked(ext, text):
    masked = ext.tokenize(text)
    assert [r["type"] for r in masked["replacements"]] == ["acct"] and "4532" not in masked["text"]


def test_account_that_passes_luhn_by_chance_is_masked_as_card():
    assert [f.type for f in detect("국민은행 1234567890123452")] == ["card"]
    assert [f.type for f in detect("110-1234-5678-9012")] == ["card"]


def test_loose_card_match_does_not_cut_a_phone_number():
    """앞 숫자와 전화번호 앞부분을 묶으면 검사 숫자가 맞는다. 그래도 전화번호는 통째로 가려야 한다."""
    assert [(f.type, f.value) for f in detect("123456789 010-1003-5678")] == [("phone", "010-1003-5678")]


# ---- 사업자등록번호·주문번호 예외 ----

BUSINESS, ORDER = "123-45-67891", "2026-1229-0001"  # 사업자번호는 검증 숫자만 맞춘 합성 값


def masked(text, value):
    """value 가 나오는 모든 자리가 가려졌는가."""
    found = detect(text)
    spots = [m.span() for m in re.finditer(re.escape(value), text)]
    assert spots
    return all(any(f.start <= s and e <= f.end for f in found) for s, e in spots)


@pytest.mark.parametrize("text", [
    f"사업자등록번호 {BUSINESS}", f"사업자번호: {BUSINESS}", f"{BUSINESS} (사업자)", f"상호 가나다, 사업자 {BUSINESS} 입니다",
    f"주문번호: {ORDER}", f"{ORDER} 영수증", f"예약번호 {ORDER} 확인", f"주문 {ORDER}, 배송 문의", "주문번호 2028-0229-1234",
])
def test_verified_numbers_in_context_are_left_alone(ext, text):
    assert detect(text) == [] and ext.tokenize(text) == {"text": text, "replacements": []}


@pytest.mark.parametrize("text", [
    BUSINESS, f"번호 {BUSINESS}", f"주문번호 {BUSINESS}", "사업자등록번호 214-86-54321", "사업자등록번호 123-45-67890",
    f"사업자등록번호{'.' * 16}{BUSINESS}", f"사업자등록번호 {BUSINESS}-1", f"사업자등록번호 12{BUSINESS}",
])
def test_business_number_masked_without_every_condition(text):
    assert masked(text, re.search(r"\d{3}-\d\d-\d{5}", text)[0])


@pytest.mark.parametrize("text", [
    ORDER, f"입금 계좌 {ORDER}", f"사업자번호 {ORDER}", f"주문번호{'.' * 16}{ORDER}",
    "주문번호: 2026-0231-0001", "주문번호: 2026-0431-0001", "주문번호: 2027-0229-0001", "주문번호: 2026-1329-0001",
    "주문번호: 2026-0001-0001", "주문번호: 2026-1200-0001", "주문번호: 1999-1229-0001", "주문번호: 2026-1229-00011",
])
def test_order_number_masked_without_every_condition(text):
    assert masked(text, re.search(r"\d{4}-\d{4}-\d{4,5}", text)[0])


@pytest.mark.parametrize("danger", [
    "계좌", "입금", "송금", "은행", "이체", "카드", "계 좌", "계\u200b좌", "계-좌", "입\n금", "농협", "통장", "bank", "ACCOUNT",
    "\u1100\u1168\u110c\u116a",
])
@pytest.mark.parametrize("shape", ["{d} {c} {n}", "{c} {n} {d}", "{c} {d} {n}", "{n} {c} {d}", "{d}\n{c}: {n}", "{c}: {n}\n{d}"])
def test_money_word_nearby_always_masks(danger, shape):
    for context, number in (("사업자번호", BUSINESS), ("주문번호", ORDER)):
        assert masked(shape.format(d=danger, c=context, n=number), number)


def test_bank_name_right_before_number_masks():
    assert masked(f"사업자 신한 {BUSINESS}", BUSINESS) and masked(f"주문 국민 {ORDER}", ORDER)


def test_same_number_is_masked_everywhere_once_it_is_masked_anywhere():
    text = f"주문번호 {ORDER} 은 잘 받았습니다. 그런데 돈은 어디로 보내면 되나요? 입금 계좌 {ORDER}"
    assert masked(text, ORDER) and len(detect(text)) == 2


def test_exception_does_not_uncover_neighbours(ext):
    text = f"주문번호 {ORDER} 연락처 010-1234-5678, 사업자번호 {BUSINESS} 주민 900101-1234567"
    r = ext.tokenize(text)
    assert [x["type"] for x in r["replacements"]] == ["phone", "rrn"] and ORDER in r["text"] and BUSINESS in r["text"]


def test_longer_token_between_context_and_number_does_not_block_sending(ext):
    r = ext.tokenize(f"주문 hong@a.kr {ORDER}")
    assert re.fullmatch(rf"주문 tok_email_\w{{12}} {ORDER}", r["text"])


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
        db.execute(sql.replace(",'rrn'", ""))
        db.execute("INSERT INTO tokens SELECT * FROM t")
        db.execute("DROP TABLE t")
    vault = Vault(Database(client.settings.db_path), Keyring(settings.master_keys, "k1"), settings.audit_hmac_salt, 5)
    assert vault.reveal([alias])[0].raw == PHONE
    assert vault.browser_token("rrn", "900101-1234567", 600)[0].type == "rrn"
    tables = {r[0] for r in client.sql("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "tokens_v02" not in tables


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
    for name in ("content.js", "popup.js"):  # 저장소와 네트워크는 background.js 만 만진다
        assert not re.search(r"chrome\.storage|fetch\(|XMLHttpRequest|Authorization|127\.0\.0\.1:", source[name]), name
    assert 'accessLevel: "TRUSTED_CONTEXTS"' in source["background.js"]
    assert "domRestore: false" in source["background.js"] and 'mode: "closed"' in source["content.js"]
    for name in ("content.js", "popup.js"):
        assert not re.search(r"[nN]ativeMess|connectNative|com\.blindtokenproxy", source[name]), name
    assert source["background.js"].count("sendNativeMessage(") == 1
    assert "onMessageExternal" not in "".join(source.values())


def test_popup_has_no_inline_code():
    html = (CHROME / "popup.html").read_text(encoding="utf-8")
    assert not re.search(r"\son\w+=|<script(?! src)|javascript:|style=", html)
