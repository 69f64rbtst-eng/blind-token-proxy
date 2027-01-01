from dataclasses import replace

import pytest
from conftest import Api, assert_clean, assert_denied, order


def denied_reason(client):
    return [e["reason_code"] for e in client.audit() if e["event"] == "call_blocked"][-1]


def test_host_not_allowed_denied(client, mock_server):
    alias = client.issue(policy={"allowed_hosts": ["shop.example.com"]})
    assert_denied(client.call(order(alias)))
    assert denied_reason(client) == "HOST_NOT_ALLOWED"
    assert mock_server.received == []


def test_port_mismatch_denied(client):
    assert_denied(client.call(order(client.issue()), url="http://127.0.0.1:1/orders"))


def test_method_not_allowed_denied(client):
    assert_denied(client.call(order(client.issue()), method="GET"))
    assert denied_reason(client) == "METHOD_NOT_ALLOWED"


@pytest.mark.parametrize("path", ["/ordersx", "/admin", "/"])
def test_path_prefix_not_allowed_denied(client, path):
    assert_denied(client.call(order(client.issue()), path=path))
    assert denied_reason(client) == "PATH_NOT_ALLOWED"


@pytest.mark.parametrize("path", [
    "/orders/%2e%2e/admin", "/orders/../admin", "/orders/%252e%252e/admin", "/orders%2f..%2fadmin",
    "/orders/..;/admin", "/orders//admin", "/orders/%5cadmin", "/orders/%00",
])
def test_path_traversal_encoded_denied(client, mock_server, path):
    assert_denied(client.call(order(client.issue()), path=path))
    assert denied_reason(client) == "INVALID_PATH"
    assert mock_server.received == []


def test_field_not_allowed_denied(client):
    alias = client.issue()
    assert_denied(client.call(order(note=alias)))
    assert denied_reason(client) == "FIELD_NOT_ALLOWED"


@pytest.mark.parametrize("make", [
    lambda a: {"": {"shipping_address": a}},           # 빈 키로 경로 흉내
    lambda a: {"x": 1, "shipping_address": [a]},
    lambda a: {"order.shipping_address": a},
    lambda a: {a: "x"},
    lambda a: {"shipping_address": a, "note": f"메모 {a}"},  # 한 곳만 허용돼도 전체 차단
])
def test_field_disguises_denied(client, mock_server, make):
    assert_denied(client.call(make(client.issue())))
    assert mock_server.received == []


def test_token_in_query_denied_when_only_body_allowed(client):
    alias = client.issue()
    assert_denied(client.call(order(alias), query={"q": alias}))
    assert_denied(client.call(order(alias), path=f"/orders?q={alias}"))


def test_token_in_header_denied_when_only_body_allowed(client):
    alias = client.issue()
    for name in ("X-Phone", "Accept", "Cookie"):
        assert_denied(client.call(order(alias), headers={name: alias}))


def test_token_in_path_denied(client):
    alias = client.issue()
    assert_denied(client.call(order(alias), path=f"/orders/{alias}"))
    assert alias not in str(client.audit())


def test_query_and_header_fields_injected_when_allowed(client, mock_server):
    alias = client.issue("phone", {"allowed_fields": ["query:tel", "header:X-Tel"]})
    r = client.call(order(), query={"tel": alias}, headers={"X-Tel": alias})
    assert r.status_code == 201, r.text
    assert mock_server.received[-1]["headers"]["x-tel"] == "010-2345-6789"
    assert_clean(r.text, client.audit())


def test_no_token_in_request_denied(client, mock_server):
    client.issue()
    assert_denied(client.call(order()))
    assert denied_reason(client) == "NO_TOKEN_IN_REQUEST"
    assert mock_server.received == []


@pytest.mark.parametrize("unknown", ["tok_addr_000000000000", "010-0000-9999", "9999-9912-3456-7893"])
def test_unknown_token_and_forbidden_field_same_agent_response(client, unknown):
    alias = client.issue()
    a, b = client.call(order(unknown)), client.call(order(note=alias))
    assert_denied(a)
    assert_denied(b)
    assert a.json()["request_id"] != b.json()["request_id"]


def test_expired_token_denied(client):
    alias = client.issue()
    client.sql("UPDATE tokens SET expires_at = '2020-01-01T00:00:00.000000+00:00'")
    assert_denied(client.call(order(alias)))


def test_uses_exhausted_denied(client, mock_server):
    alias = client.issue(policy={"max_uses": 1})
    assert client.call(order(alias)).status_code == 201
    assert_denied(client.call(order(alias, amount_note="다른 요청")))
    assert mock_server.count == 1


def test_revoked_token_denied(client):
    alias = client.issue()
    client.admin("DELETE", f"/tokens/{alias}")
    assert_denied(client.call(order(alias)))


def test_freeze_after_max_denied_attempts(client, mock_server):
    alias = client.issue()
    for _ in range(5):
        assert_denied(client.call(order(note=alias)))
    assert_denied(client.call(order(alias)))
    assert client.admin("GET", "/tokens").json()["tokens"][0]["status"] == "frozen"
    assert "token_frozen" in [e["event"] for e in client.audit()]
    assert mock_server.received == []


MANDATE = {"max_amount": 50000, "currency": "KRW"}


@pytest.mark.parametrize("amount", [None, "많이", 45000.0, True, -1, [1], "４５０００"])
def test_amount_missing_denied(client, amount):
    alias = client.issue(policy=MANDATE)
    assert_denied(client.call({**order(alias), "amount": amount}))
    assert denied_reason(client) == "MANDATE_AMOUNT_MISSING"


def test_amount_exceeded_denied(client):
    # 토큰이 여럿이면 가장 빡빡한 한도를 따른다
    a, p = client.issue(policy=MANDATE), client.issue("phone", {**MANDATE, "max_amount": 40000})
    assert_denied(client.call(order(a, p)))
    assert denied_reason(client) == "MANDATE_AMOUNT_EXCEEDED"


def test_currency_mismatch_denied(client):
    alias = client.issue(policy=MANDATE)
    assert_denied(client.call({**order(alias), "currency": "USD"}))
    assert denied_reason(client) == "MANDATE_CURRENCY_MISMATCH"


@pytest.mark.parametrize("amount", [50000, "50000"])
def test_amount_equal_max_allowed(client, amount):
    alias = client.issue(policy=MANDATE)
    assert client.call({**order(alias), "amount": amount}).status_code == 201


def test_policy_immutable_no_update_route(client):
    client.issue()
    token_id = client.admin("GET", "/tokens").json()["tokens"][0]["id"]
    for method in ("PATCH", "PUT", "POST"):
        assert client.admin(method, f"/tokens/{token_id}", json={}).status_code in (404, 405)


@pytest.mark.parametrize("policy", [
    {"allowed_hosts": ["*.example.com"]}, {"allowed_hosts": []}, {"allowed_methods": ["TRACE"]},
    {"allowed_fields": ["header:Host"]}, {"allowed_fields": ["header:Cookie"]}, {"allowed_fields": ["phone"]},
    {"max_uses": 0}, {"unknown": 1},
])
def test_bad_policy_rejected_without_echo(client, policy):
    r = client.try_issue(policy=policy)
    assert (r.status_code, r.json()["error"]) == (400, "BAD_REQUEST")
    assert_clean(r.text)


@pytest.mark.parametrize("compact", ["01000001234", "010 0000 1234"])
def test_egress_canary_blocks_unsubstituted_fpt(client, mock_server, monkeypatch, compact):
    """하이픈을 뺀 FPT 는 치환되지 않으므로 밖으로 나가기 전에 막는다."""
    from blind_token_proxy import vault

    monkeypatch.setattr(vault, "generate_fpt", lambda kind: "010-0000-1234")
    client.issue("phone", mode="fpt")
    assert_denied(client.call(order(client.issue(), compact)))
    assert denied_reason(client) == "EGRESS_CANARY"
    assert mock_server.received == []


# ---- v0.2 ----


def test_domain_allow_list_overrides_token_policy(client, mock_server):
    alias = client.issue()
    api = Api(replace(client.settings, allowed_domains=("api.example.com",)), mock_server)
    assert_denied(api.call(order(alias)))
    assert denied_reason(api) == "HOST_NOT_ALLOWED" and mock_server.received == []
    r = api.try_issue("phone")
    assert (r.status_code, r.json()["error"]) == (400, "DOMAIN_NOT_ALLOWED")
    opened = Api(replace(client.settings, allowed_domains=(mock_server.host,)), mock_server)
    assert opened.call(order(alias)).status_code == 201


@pytest.mark.parametrize("field", [
    "body:cvc", "body:card.cvv2", "body:cardCvc", "body:otp", "body:password", "body:authCode", "body:인증번호",
    "body:verification_code", "query:pin",
])
def test_one_time_secrets_cannot_be_stored(client, field):
    r = client.try_issue("card", {"allowed_fields": [field]})
    assert (r.status_code, r.json()["fields"]) == (400, ["allowed_fields", "policy"])


@pytest.mark.parametrize("field", ["body:shipping.address", "body:opinion", "body:description", "body:spinner"])
def test_ordinary_fields_are_not_mistaken_for_one_time_secrets(client, field):
    assert client.try_issue("card", {"allowed_fields": [field]}).status_code == 201


def test_amountless_token_refuses_amount(client, mock_server):
    alias = client.issue(policy={"amountless": True})
    assert_denied(client.call(order(alias)))
    assert denied_reason(client) == "AMOUNT_NOT_ALLOWED" and mock_server.received == []
    client.call({"shipping_address": alias})
    assert len(mock_server.received) == 1
    assert client.try_issue("phone", {"amountless": True, "max_amount": 1}).status_code == 400


def test_response_fields_intersection_in_strict_mode(client, mock_server):
    api = Api(replace(client.settings, strict_response_schema=True), mock_server)
    a = api.issue(policy={"response_fields": ["message", "shipping.*"]})
    p = api.issue("phone", policy={"response_fields": ["message"]})
    body = api.call(order(a)).json()["body"]
    assert a in body["message"] and body["shipping"]["address"] == a
    assert body["order_id"] and body["amount"] == 45000
    assert body["echo"] == body["items"] == "[REDACTED]"
    body = api.call(order(a, p)).json()["body"]  # 두 토큰이 모두 허용한 것만
    assert a in body["message"] and body["shipping"] == "[REDACTED]"


@pytest.mark.parametrize("field", ["a b", "a..b", "*", "a.*.b", "body:x"])
def test_bad_response_field_rejected(client, field):
    assert client.try_issue(policy={"response_fields": [field]}).status_code == 400


def test_kill_switch(client, mock_server):
    alias = client.issue()
    assert client.admin("POST", "/pause").json() == {"paused": True}
    r = client.call(order(alias))
    assert (r.status_code, r.json()["error"]) == (503, "PROXY_PAUSED")
    assert client.audit()[-1]["error"] == "PROXY_PAUSED"
    again = Api(client.settings, mock_server)  # 다시 켜도 풀리지 않는다
    assert again.call(order(alias)).status_code == 503
    only_admin = {"Authorization": f"Bearer {client.settings.admin_token}"}
    assert client.http.post("/admin/resume", headers=only_admin).status_code == 403
    assert client.http.post("/admin/pause", headers=client.auth_agent()).status_code == 401
    assert mock_server.received == []
    assert client.admin("POST", "/resume").json() == {"paused": False}
    assert client.call(order(alias)).status_code == 201


def test_pause_between_check_and_send(client, mock_server, monkeypatch):
    """처음 확인한 뒤 전송 직전에 정지가 켜져도 나가지 않고, 횟수도 줄지 않는다."""
    alias = client.issue()
    original = client.app.state.engine._ledger.preview

    def pause_then(charges):
        client.admin("POST", "/pause")
        return original(charges)

    monkeypatch.setattr(client.app.state.engine._ledger, "preview", pause_then)
    assert client.call(order(alias)).status_code == 503
    assert mock_server.received == [] and client.sql("SELECT uses_left FROM tokens") == [(5,)]


def test_audit_never_stores_agent_written_path(client):
    alias = client.issue()
    client.call(order(alias), path="/orders/SECRETNOTE")
    client.call(order(alias), path="/other/SECRETNOTE")
    assert "SECRETNOTE" not in str(client.audit())
    assert {e["path"] for e in client.audit() if e["event"].startswith("call")} == {"/orders", "[unlisted]"}
