import httpx
import pytest
from conftest import assert_clean, assert_denied, order

APPROVE = {"require_human_approval": True}
PAST = "2020-01-01T00:00:00.000000+00:00"


@pytest.fixture
def pending(client):
    """승인을 기다리는 주문 하나."""
    body = order(client.issue(policy=APPROVE))
    r = client.call(body)
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "pending_approval"
    return body, r.json()["approval_id"]


def approve(client, approval_id):
    return client.admin("POST", f"/approvals/{approval_id}/approve")


def test_approval_required_returns_202_without_upstream_call(client, pending, mock_server):
    body, approval_id = pending
    assert client.call(body).json()["approval_id"] == approval_id  # 다시 물어도 같은 승인
    assert mock_server.received == []


def test_approve_then_retry_executes_once(client, pending, mock_server):
    body, approval_id = pending
    assert approve(client, approval_id).json() == {"approval_id": approval_id, "status": "approved"}
    r = client.call(body)
    assert r.status_code == 201
    assert mock_server.count == 1
    assert_clean(r.text)


def test_agent_cannot_approve(client, pending):
    _, approval_id = pending
    r = client.http.post(f"/admin/approvals/{approval_id}/approve", headers=client.auth_agent())
    assert r.status_code == 401
    listed = client.admin("GET", "/approvals", params={"status": "pending"}).json()["approvals"]
    assert [a["id"] for a in listed] == [approval_id]


def test_approve_unknown_or_expired_409(client, pending):
    _, approval_id = pending
    assert approve(client, "apr_none").status_code == 404
    client.sql("UPDATE approvals SET expires_at = ?", PAST)
    assert approve(client, approval_id).status_code == 409


def test_approved_but_expired_needs_new_approval(client, pending, mock_server):
    body, approval_id = pending
    approve(client, approval_id)
    client.sql("UPDATE approvals SET expires_at = ?", PAST)
    r = client.call(body)
    assert r.status_code == 202 and r.json()["approval_id"] != approval_id
    assert mock_server.received == []


def test_modified_amount_after_approval_not_executed(client, pending, mock_server):
    body, approval_id = pending
    approve(client, approval_id)
    for changed in ({"amount": 99999}, {"items": ["금괴"]}):
        r = client.call({**body, **changed})
        assert r.status_code == 202 and r.json()["approval_id"] != approval_id
    assert mock_server.count == 0


def test_replay_same_request_blocked(client, pending, mock_server):
    body, approval_id = pending
    approve(client, approval_id)
    client.call(body)
    r = client.call(body)
    assert (r.status_code, r.json()["error"]) == (409, "REPLAY_BLOCKED")
    assert mock_server.count == 1


def test_deny_prevents_execution(client, pending, mock_server):
    body, approval_id = pending
    assert client.admin("POST", f"/approvals/{approval_id}/deny").json()["status"] == "denied"
    assert approve(client, approval_id).status_code == 409
    r = client.call(body)
    assert r.status_code == 202 and r.json()["approval_id"] != approval_id
    assert mock_server.received == []


def test_approval_single_use(client, pending):
    body, approval_id = pending
    approve(client, approval_id)
    assert client.call(body).status_code == 201
    assert client.sql("SELECT status FROM approvals") == [("consumed",)]
    assert approve(client, approval_id).status_code == 409
    assert client.call(body).status_code == 409


def test_concurrent_retries_execute_once(client, pending, mock_server):
    from concurrent.futures import ThreadPoolExecutor

    body, approval_id = pending
    approve(client, approval_id)
    with ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(lambda _: client.call(body).status_code, range(6)))
    assert codes.count(201) == 1
    assert mock_server.count == 1


def test_idempotency_key_sent_and_shop_dedups(client, mock_server):
    client.call(order(client.issue()), headers={"Idempotency-Key": "agent-chosen"})
    key = mock_server.received[-1]["headers"]["idempotency-key"]
    assert len(key) == 36
    for _ in range(2):
        httpx.post(
            mock_server.url + "/orders", json=order(), headers={"Idempotency-Key": "same"}, trust_env=False
        ).raise_for_status()
    assert mock_server.count == 2  # 프록시 1건 + 직접 1건


def test_uses_left_decremented_and_enforced(client, mock_server):
    alias = client.issue(policy={"max_uses": 2})
    for i in range(2):
        assert client.call(order(alias, n=i)).status_code == 201
    assert client.tokens().json()["tokens"][0]["uses_left"] == 0
    assert_denied(client.call(order(alias, n=3)))
    assert mock_server.count == 2


def test_threshold_triggers_approval(client, mock_server):
    alias = client.issue(policy={"approval_threshold": 30000})
    assert client.call(order(alias)).status_code == 202
    assert client.call({**order(alias), "amount": 20000}).status_code == 201
    assert mock_server.count == 1


def test_approval_summary_has_no_raw(client, pending, mock_server):
    body, _ = pending
    summary = client.admin("GET", "/approvals").json()["approvals"][0]["summary"]
    assert_clean(summary)
    assert (summary["amount"], summary["currency"], summary["path"]) == (45000, "KRW", "/orders")
    assert summary["host"] == mock_server.host
    assert summary["aliases"] == [body["shipping_address"]]
    assert summary["fields"][0]["field"] == "body:shipping_address"
