"""토스페이먼츠 연동. 실제 API 는 부르지 않고 MockTransport 로 받는다."""
from __future__ import annotations

import base64
import json
import socket
from dataclasses import replace

import httpx
import pytest

from blind_token_proxy import netguard
from blind_token_proxy.config import ConfigError, Settings
from conftest import Api, assert_denied

KEY = "test_sk_" + "Ab12Cd34Ef56"
BASIC = base64.b64encode(f"{KEY}:".encode()).decode()
URL = "https://api.tosspayments.com/v1/virtual-accounts"
RAW = {"name": "홍길동", "phone": "010-1999-8765", "email": "hong.gildong@example.com"}
FIELDS = {"name": "customerName", "phone": "customerMobilePhone", "email": "customerEmail"}


def payment(body: dict) -> dict:
    """가상계좌 응답 모양 + 전화·이름의 여러 변형."""
    phone = body.get("customerMobilePhone", "")
    return {
        "orderId": body.get("orderId"), "totalAmount": body.get("amount"), "status": "WAITING_FOR_DEPOSIT",
        "secret": "ps_webhook_value", "receipt": {"url": "https://dashboard.tosspayments.com/r/1"},
        "checkout": {"url": "https://api.tosspayments.com/v1/payments/1/checkout"},
        "virtualAccount": {"accountNumber": "X6505636518308", "bankCode": "20",
                           "customerName": body.get("customerName")},
        "variants": [phone, f"{phone[:3]}-{phone[3:7]}-{phone[7:]}", "+82 10-1999-8765", 1019998765,
                     "%ED%99%8D%EA%B8%B8%EB%8F%99", "홍 길동", "HONG.GILDONG%40example.com"],
    }


class Toss(Api):
    def __init__(self, settings, reply=payment):
        self.sent: list[httpx.Request] = []

        def handle(request: httpx.Request) -> httpx.Response:
            self.sent.append(request)
            out = reply(json.loads(request.content))
            return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)

        super().__init__(settings, None, httpx.MockTransport(handle))
        self.alias = {t: self.issue_toss(t).json()["alias"] for t in RAW}

    def issue_toss(self, type_, value=None, **policy):
        transforms = {"body:customerMobilePhone": "digits"} if type_ == "phone" else {}
        return self.admin("POST", "/tokens", json={
            "type": type_, "value": value or RAW[type_], "policy": {
                "allowed_hosts": ["api.tosspayments.com"], "allowed_path_prefixes": ["/v1"],
                "allowed_methods": ["GET", "POST"], "allowed_fields": [f"body:{FIELDS[type_]}"],
                "field_transforms": transforms, "max_uses": 20, "max_amount": 15000,
                "require_human_approval": False, **policy,
            },
        })

    def body(self, **over) -> dict:
        return {"amount": 15000, "orderId": "demo-000001", "orderName": "감귤 5kg", "bank": "20",
                **{FIELDS[t]: a for t, a in self.alias.items()}, **over}

    def send(self, url=URL, method="POST", **over):
        return self.call(self.body(**over), url=url, method=method)


@pytest.fixture
def toss_settings(settings, monkeypatch) -> Settings:
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda host, port, *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))])
    return replace(settings, toss_test_secret_key=KEY)


@pytest.fixture
def toss(toss_settings) -> Toss:
    return Toss(toss_settings)


def test_request_reaches_toss_with_basic_key_and_real_values(toss):
    assert toss.send().status_code == 200
    (request,) = toss.sent
    assert request.headers["authorization"] == "Basic " + BASIC
    assert base64.b64decode(BASIC).decode() == KEY + ":"
    assert request.headers["host"] == "api.tosspayments.com"
    assert request.extensions["sni_hostname"] == "api.tosspayments.com"
    sent = json.loads(request.content)
    assert sent["customerMobilePhone"] == "01019998765"  # 하이픈 없이 숫자만
    assert (sent["customerName"], sent["customerEmail"]) == (RAW["name"], RAW["email"])


def test_international_phone_becomes_domestic_digits(toss_settings):
    api = Toss(toss_settings)
    alias = api.issue_toss("phone", "+82 10-1999-0001").json()["alias"]
    assert api.send(customerMobilePhone=alias).status_code == 200
    assert json.loads(api.sent[0].content)["customerMobilePhone"] == "01019990001"


def test_response_is_masked_in_every_variant(toss):
    body = toss.send().json()["body"]
    assert body["virtualAccount"]["customerName"] == toss.alias["name"]
    phone, name, email = toss.alias["phone"], toss.alias["name"], toss.alias["email"]
    assert body["variants"] == [phone, phone, phone, phone, name, name, email]
    assert (body["secret"], body["receipt"], body["checkout"]) == ("[HIDDEN]",) * 3
    assert body["virtualAccount"]["accountNumber"] == "X6505636518308"  # 입금할 계좌는 그대로


@pytest.mark.parametrize("url, method", [
    ("https://api.tosspayments.com/v1/payments/abc/cancel", "POST"),
    ("https://api.tosspayments.com/v1/virtual-accounts/x", "POST"),
    ("https://api.tosspayments.com/v1/virtual-accounts?x=1", "POST"),
    (URL, "GET"),
])
def test_only_virtual_account_endpoint_even_if_policy_is_wide(toss, url, method):
    assert_denied(toss.send(url, method))
    assert toss.sent == []


def test_other_hosts_never_get_the_key(toss_settings):
    api = Toss(toss_settings)
    alias = api.issue_toss("name", "김더미", allowed_hosts=["shop.example.com"]).json()["alias"]
    r = api.call({"amount": 1, "customerName": alias}, url="https://shop.example.com/v1/x")
    assert r.status_code == 200
    assert "authorization" not in api.sent[0].headers


def test_agent_cannot_supply_authorization(toss):
    toss.call(toss.body(), url=URL, headers={"Authorization": "Basic x"})
    assert [r.headers.get_list("authorization") for r in toss.sent] == [["Basic " + BASIC]]


@pytest.mark.parametrize("suffix", ["1", " ", "-1234"])
def test_transformed_field_must_be_exactly_the_token(toss, suffix):
    assert_denied(toss.send(customerMobilePhone=toss.alias["phone"] + suffix))
    assert toss.audit()[-1]["reason_code"] == "FIELD_FORMAT_INVALID"


def test_amount_over_mandate_denied_and_replay_blocked(toss):
    assert toss.send().status_code == 200
    assert toss.send().json()["error"] == "REPLAY_BLOCKED"
    assert_denied(toss.send(amount=15001))
    assert len(toss.sent) == 1


def test_missing_key_fails_closed_before_sending(toss_settings):
    api = Toss(replace(toss_settings, toss_test_secret_key=None))
    assert api.send().status_code == 502
    assert api.sent == []


@pytest.mark.parametrize("leak", [KEY, BASIC])
def test_key_in_response_is_blocked(toss_settings, leak):
    api = Toss(toss_settings, lambda _: {"message": f"bad key {leak}"})
    r = api.send()
    assert (r.status_code, r.json()["error"]) == (502, "PROXY_FAIL_CLOSED")
    assert leak not in r.text


def test_toss_error_is_passed_with_masking(toss_settings):
    api = Toss(toss_settings, lambda b: httpx.Response(400, json={
        "code": "INVALID_REQUEST", "message": f"{b['customerMobilePhone']} 오류"}))
    r = api.send()
    assert r.json()["body"] == {"code": "INVALID_REQUEST", "message": f"{api.alias['phone']} 오류"}


def test_key_and_raw_never_stored_or_logged(toss, settings, caplog):
    toss.send()
    toss.send(amount=99999)
    with open(settings.db_path, "rb") as f:
        stored = f.read().decode("utf-8", "ignore")
    seen = stored + json.dumps(toss.audit()) + caplog.text + toss.tokens().text
    for secret in (KEY, BASIC, "홍길동", "1019998765", "1999-8765", "hong.gildong"):
        assert secret not in seen


@pytest.mark.parametrize("key", ["live_sk_Ab12Cd34Ef56", "test_ck_Ab12Cd34Ef56", "test_sk_x y"])
def test_live_or_wrong_key_rejected_without_echo(settings, key):
    with pytest.raises(ConfigError) as e:
        replace(settings, toss_test_secret_key=key)
    assert key not in str(e.value)
    assert KEY not in repr(replace(settings, toss_test_secret_key=KEY))


@pytest.mark.parametrize("type_, value, policy", [
    ("name", "홍", {}), ("name", "홍길동1", {}), ("email", "not-an-email", {}),
    ("name", "김더미", {"field_transforms": {"body:customerName": "digits"}}),
    ("phone", "010-1999-0002", {"field_transforms": {"body:other": "digits"}}),
])
def test_bad_issue_requests_rejected(toss, type_, value, policy):
    r = toss.issue_toss(type_, value, **policy)
    assert r.status_code == 400
    assert value not in r.text


def test_fpt_mode_unsupported_for_name(toss):
    r = toss.admin("POST", "/tokens", json={
        "type": "name", "value": "김더미", "mode": "fpt", "policy": {
            "allowed_hosts": ["a.example.com"], "allowed_path_prefixes": ["/"],
            "allowed_methods": ["POST"], "allowed_fields": ["body:n"]}})
    assert (r.status_code, r.json()["error"]) == (400, "FPT_UNSUPPORTED")
