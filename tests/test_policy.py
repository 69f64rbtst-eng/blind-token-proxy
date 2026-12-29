import pytest
from conftest import assert_clean, assert_denied, order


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
