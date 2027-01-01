import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from conftest import Api, assert_clean, assert_denied, order
from fastapi.testclient import TestClient

from blind_token_proxy.approval_ui import create_approval_app
from blind_token_proxy.approvals import Approvals, Binding
from blind_token_proxy.db import Database
from blind_token_proxy.limits import parse_rules
from blind_token_proxy.notifier import Notice, Notifier, NotifyFailed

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


# ---- v0.2: 승인 묶기·자기 승인·동시성 ----

LIMITED = {**APPROVE, "max_amount": 50000, "currency": "KRW"}


def won(alias, amount, **extra):
    return {**order(alias), "amount": amount, **extra}


@pytest.fixture
def approved(client):
    """한도 50,000원 토큰으로 15,000원을 승인받은 상태."""
    body = won(client.issue(policy=LIMITED), 15000)
    approval_id = client.call(body).json()["approval_id"]
    assert approve(client, approval_id).status_code == 200
    return body, approval_id


@pytest.mark.parametrize("change", [
    {"amount": 14000}, {"amount": 15001}, {"items": ["금괴"]}, {"note": "추가"},
])
def test_in_limit_tampering_after_approval_is_403(client, approved, mock_server, change):
    body, approval_id = approved
    assert_denied(client.call({**body, **change}))
    assert client.audit()[-1]["reason_code"] == "APPROVAL_DIGEST_MISMATCH"
    assert mock_server.received == []
    assert client.call(body).status_code == 201  # 승인받은 원래 내용은 그대로 한 번 나간다
    assert client.sql("SELECT status FROM approvals") == [("consumed",)]


def test_second_token_cannot_ride_on_approval(client, approved, mock_server):
    body, _ = approved
    assert_denied(client.call({**body, "phone": client.issue("phone", policy=LIMITED)}))
    assert mock_server.received == []


def test_stored_digest_is_checked_at_consume(client, approved, mock_server):
    """DB 의 지문이 바뀌면(승인 기록 변조) 승인됐어도 나가지 않고, 횟수도 줄지 않는다."""
    body, _ = approved
    client.sql("UPDATE approvals SET request_digest = ?", "0" * 64)
    assert client.call(body).status_code == 409
    assert client.sql("SELECT uses_left FROM tokens") == [(5,)]
    assert client.sql("SELECT count(*) FROM executions") == [(0,)]
    assert mock_server.received == []


def test_digest_covers_every_bound_field():
    base = dict(method="POST", target_url="https://a.example:443/x", amount=15000, currency="KRW",
                recipient="body:to=tok_name_a", token_ids=("t_1",), payload="f" * 64)
    seen = {Binding(**base).digest("2026-12-31")}
    for key, value in dict(method="PUT", target_url="https://a.example:443/y", amount=14000, currency="USD",
                           recipient="body:to=tok_name_b", token_ids=("t_2",), payload="e" * 64).items():
        seen.add(Binding(**{**base, key: value}).digest("2026-12-31"))
    seen.add(Binding(**base).digest("2027-01-01"))
    assert len(seen) == 9


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_admin_token_alone_cannot_decide(client, pending, mock_server, action):
    body, approval_id = pending
    admin_only = {"Authorization": f"Bearer {client.settings.admin_token}"}
    for extra in ({}, {"X-Approver-Token": "wrong"}, {"X-Approver-Token": client.settings.admin_token}):
        assert_denied_plain(client.http.post(f"/admin/approvals/{approval_id}/{action}", headers={**admin_only, **extra}))
    assert client.audit()[-1]["reason_code"] == "APPROVER_TOKEN_REQUIRED"
    assert client.call(body).status_code == 202 and mock_server.received == []


def assert_denied_plain(r):
    assert (r.status_code, r.json()) == (403, {"error": "POLICY_DENIED"})


def test_nobody_can_approve_without_configured_secret(client, mock_server):
    api = Api(replace(client.settings, approver_token=None), mock_server)
    body = order(api.issue(policy=APPROVE))
    approval_id = api.call(body).json()["approval_id"]
    assert_denied_plain(api.admin("POST", f"/approvals/{approval_id}/approve"))


def test_agent_sees_status_but_has_no_decision_route(client, pending):
    _, approval_id = pending
    r = client.http.get(f"/agent/approvals/{approval_id}", headers=client.auth_agent())
    assert r.json() == {"approval_id": approval_id, "status": "pending", "result": None}
    for action in ("approve", "deny"):
        r = client.http.post(f"/agent/approvals/{approval_id}/{action}", headers=client.auth_agent())
        assert r.status_code in (404, 405)
    routes = {(m, path) for path, ops in client.app.openapi()["paths"].items() if path.startswith("/agent") for m in ops}
    assert routes == {("get", "/agent/tokens"), ("post", "/agent/call"), ("get", "/agent/approvals/{approval_id}")}


def test_parallel_requests_consume_approval_once(client, approved, mock_server):
    """여러 스레드가 한꺼번에 보내도 승인 1건에 실행 1건."""
    body, _ = approved
    barrier = threading.Barrier(12)

    def go(_):
        barrier.wait()
        return client.call(body).status_code

    with ThreadPoolExecutor(12) as pool:
        codes = sorted(pool.map(go, range(12)))
    assert codes == [201] + [409] * 11
    assert mock_server.count == 1
    assert client.sql("SELECT status FROM approvals") == [("consumed",)]
    assert client.sql("SELECT uses_left FROM tokens") == [(4,)]


def test_consume_is_atomic_across_connections(tmp_path):
    """HTTP 없이, 서로 다른 연결 20개가 같은 승인을 동시에 소비하려 한다."""
    db = Database(str(tmp_path / "a.db"))
    approvals = Approvals(db, 60)
    b = Binding("POST", "https://a.example:443/x", 1, "KRW", "r", ("t_1",), "f" * 64)
    row = approvals.request(b, {})
    assert approvals.approve(row["id"])
    barrier = threading.Barrier(20)

    def go(_):
        barrier.wait()
        with db.tx() as tx:
            return Approvals.consume(tx, row["id"], b)

    with ThreadPoolExecutor(20) as pool:
        assert sum(pool.map(go, range(20))) == 1


def test_pending_flood_is_capped(client, mock_server):
    api = Api(replace(client.settings, max_pending_approvals=2, max_denied_attempts=100), mock_server)
    alias = api.issue(policy=APPROVE)
    assert [api.call(won(alias, n)).status_code for n in (1, 2, 3)] == [202, 202, 403]
    assert api.audit()[-1]["reason_code"] == "TOO_MANY_PENDING"


# ---- v0.2: 수신처별 한도 ----


def limited_api(client, mock_server, **limits):
    rule, = parse_rules(json.dumps([{"host": mock_server.host, "path": "/orders", "currency": "KRW", **limits}]))
    return Api(replace(client.settings, spend_limits=(rule,), max_denied_attempts=100), mock_server)


def reason(api):
    return api.audit()[-1]["reason_code"]


def test_daily_limit_adds_up_across_tokens(client, mock_server):
    api = limited_api(client, mock_server, daily=100000)
    a, p = api.issue(), api.issue("phone")
    assert api.call(won(a, 60000)).status_code == 201
    assert_denied(api.call(won("서울", 50000, phone=p)))  # 다른 토큰이어도 합계로 막는다
    assert reason(api) == "DAILY_LIMIT_EXCEEDED"
    assert api.call(won("서울", 40000, phone=p)).status_code == 201
    assert mock_server.count == 2
    assert {r for r, in api.sql("SELECT amount FROM spend")} == {100000}


def test_monthly_and_per_call_limits(client, mock_server):
    api = limited_api(client, mock_server, monthly=70000, per_call=50000)
    alias = api.issue()
    assert_denied(api.call(won(alias, 50001)))
    assert reason(api) == "PER_CALL_LIMIT_EXCEEDED"
    assert api.call(won(alias, 50000)).status_code == 201
    assert_denied(api.call(won(alias, 20001)))
    assert reason(api) == "MONTHLY_LIMIT_EXCEEDED"


@pytest.mark.parametrize("body,code", [
    ({"amount": None}, "LIMIT_AMOUNT_MISSING"), ({"amount": "많이"}, "LIMIT_AMOUNT_MISSING"),
    ({"amount": -5}, "LIMIT_AMOUNT_MISSING"), ({"currency": "USD"}, "LIMIT_CURRENCY_MISMATCH"),
])
def test_unreadable_amount_is_denied_under_limit(client, mock_server, body, code):
    api = limited_api(client, mock_server, daily=100000)
    assert_denied(api.call({**won(api.issue(), 1000), **body}))
    assert reason(api) == code
    assert mock_server.received == []


def test_parallel_spend_never_exceeds_limit(client, mock_server):
    api = limited_api(client, mock_server, daily=50000)
    alias = api.issue(policy={"max_uses": 50})
    with ThreadPoolExecutor(10) as pool:
        codes = list(pool.map(lambda n: api.call(won(alias, 10000, n=n)).status_code, range(10)))
    assert codes.count(201) == 5 and codes.count(403) == 5
    assert mock_server.count == 5


def test_limit_rejection_keeps_approval_and_uses(client, mock_server):
    """승인 뒤 다른 결제로 한도가 차면 실행되지 않고, 승인도 횟수도 쓰이지 않는다."""
    api = limited_api(client, mock_server, daily=50000)
    a, p = api.issue(policy=APPROVE), api.issue("phone")
    body = won(a, 30000)
    approve(api, api.call(body).json()["approval_id"])
    assert api.call(won("서울", 30000, phone=p)).status_code == 201
    assert_denied(api.call(body))
    assert api.sql("SELECT status FROM approvals") == [("approved",)]
    assert mock_server.count == 1


# ---- v0.2: 승인 화면(한 번 눌러 승인·실행) ----


class Screen:
    def __init__(self, api):
        self.settings = api.settings
        self.http = TestClient(create_approval_app(api.app, api.settings),
                               base_url=f"http://127.0.0.1:{api.settings.approval_ui_port}")

    def post(self, path, data, **headers):
        return self.http.post(path, data=data, headers=headers)

    def login(self, token=None):
        return self.post("/login", {"token": token or self.settings.approver_token})

    def fields(self, page):
        return dict(re.findall(r'name="(session|id|digest)" value="([^"]*)"', page.text))


def test_one_click_approves_and_executes(client, mock_server):
    body = won(client.issue(policy=LIMITED), 15000)
    approval_id = client.call(body).json()["approval_id"]
    screen = Screen(client)
    page = screen.login()
    assert page.status_code == 200
    for text in ("15,000 KRW", mock_server.url + "/orders", approval_id, "결제 승인", "만료 시각"):
        assert text in page.text
    assert_clean(page.text)
    done = screen.post("/approve", screen.fields(page))
    assert "승인하고 실행했습니다" in done.text and "HTTP 201" in done.text
    assert_clean(done.text)
    assert mock_server.count == 1
    status = client.http.get(f"/agent/approvals/{approval_id}", headers=client.auth_agent())
    assert status.json()["status"] == "consumed" and status.json()["result"]["http_status"] == 201
    assert_clean(status.text)
    assert client.call(body).status_code == 409
    assert "이미 처리" in screen.post("/approve", screen.fields(page)).text
    assert mock_server.count == 1


def test_screen_binds_to_what_was_shown(client, mock_server):
    client.call(won(client.issue(policy=LIMITED), 15000))
    screen = Screen(client)
    fields = screen.fields(screen.login())
    assert "내용이 달라진" in screen.post("/approve", {**fields, "digest": "0" * 64}).text
    assert client.sql("SELECT status FROM approvals") == [("pending",)]
    assert mock_server.received == []


def test_screen_deny(client, mock_server):
    client.call(won(client.issue(policy=LIMITED), 15000))
    screen = Screen(client)
    assert "거절했습니다" in screen.post("/deny", screen.fields(screen.login())).text
    assert client.sql("SELECT status FROM approvals") == [("denied",)] and mock_server.received == []


def test_screen_needs_session_origin_and_host(client, mock_server):
    client.call(won(client.issue(policy=LIMITED), 15000))
    screen = Screen(client)
    fields = screen.fields(screen.login())
    attempts = (
        screen.post("/approve", {**fields, "session": "x"}), screen.post("/approve", {**fields, "session": ""}),
        screen.post("/approve", fields, origin="http://evil.example"), screen.post("/approve", fields, origin="null"),
        screen.post("/approve", fields, host="evil.example:8002"),
        screen.login(client.settings.admin_token), screen.login(client.settings.agent_token),
    )
    assert {r.status_code for r in attempts} == {403}
    assert client.sql("SELECT status FROM approvals") == [("pending",)] and mock_server.received == []
    page = screen.login()
    assert "set-cookie" not in page.headers
    # no-referrer 면 브라우저가 폼에 Origin: null 을 보내 정상 로그인까지 막힌다
    assert page.headers["referrer-policy"] == "same-origin"
    own = f"http://127.0.0.1:{client.settings.approval_ui_port}"
    assert screen.post("/login", {"token": client.settings.approver_token}, origin=own).status_code == 200


def test_screen_login_lockout(client):
    screen = Screen(client)
    assert {screen.login("wrong").status_code for _ in range(5)} == {403}
    assert screen.login().status_code == 403  # 맞는 값도 잠긴 동안은 안 된다


def test_screen_escapes_markup(client):
    alias = client.issue(policy={**LIMITED, "allowed_path_prefixes": ["/"]})
    client.call(won(alias, 1000), path="/%3Cscript%3Ealert(1)%3C/script%3E")
    client.call(won(alias, 1000), url=client.shop.url + "/<img src=x>")
    page = Screen(client).login()
    assert "<script" not in page.text and "<img" not in page.text
    assert "script-src" not in page.headers["content-security-policy"]
    assert "default-src 'none'" in page.headers["content-security-policy"]


def test_screen_click_while_paused_does_not_send(client, mock_server):
    client.call(won(client.issue(policy=LIMITED), 15000))
    screen = Screen(client)
    page = screen.login()
    client.admin("POST", "/pause")
    assert "PROXY_PAUSED" in screen.post("/approve", screen.fields(page)).text
    assert mock_server.received == []


# ---- v0.2: 웹훅 알림 ----


def webhook_api(client, mock_server, handler, kind="generic"):
    sent = []

    def transport(request):
        sent.append(request)
        return handler(request)

    settings = replace(client.settings, webhook_url="http://127.0.0.1:9/hook/SECRETPATH", webhook_kind=kind)
    api = Api(settings, mock_server)
    api.app.state.engine._notifier._transport = httpx.MockTransport(transport)
    return api, sent


def test_webhook_gets_only_metadata(client, mock_server):
    api, sent = webhook_api(client, mock_server, lambda _: httpx.Response(200))
    body = won(api.issue(policy=LIMITED), 15000)
    r = api.call(body)
    api.call(body)  # 같은 승인을 다시 물어도 알림은 한 번
    assert len(sent) == 1
    payload = json.loads(sent[0].content)
    assert payload == {"event": "approval_pending", "approval_id": r.json()["approval_id"],
                       "destination": mock_server.host, "amount": 15000, "currency": "KRW",
                       "expires_at": r.json()["expires_at"]}
    assert_clean(payload)
    assert api.audit()[-1]["event"] == "notify_sent"


def test_slack_payload(client, mock_server):
    api, sent = webhook_api(client, mock_server, lambda _: httpx.Response(200), "slack")
    alias = api.issue(policy=LIMITED)
    api.call(won(alias, 15000))
    payload = json.loads(sent[0].content)
    assert payload.keys() == {"text"} and "15,000 KRW" in payload["text"] and alias not in payload["text"]


@pytest.mark.parametrize("handler", [
    lambda _: httpx.Response(500), lambda _: httpx.Response(302, headers={"location": "http://127.0.0.1/"}),
    lambda _: (_ for _ in ()).throw(httpx.ConnectError("http://127.0.0.1:9/hook/SECRETPATH")),
])
def test_webhook_failure_never_approves(client, mock_server, handler, caplog):
    api, _ = webhook_api(client, mock_server, handler)
    r = api.call(won(api.issue(policy=LIMITED), 15000))
    assert r.status_code == 202
    assert api.audit()[-1]["event"] == "notify_failed"
    assert api.sql("SELECT status FROM approvals") == [("pending",)]
    assert mock_server.received == []
    assert "SECRETPATH" not in r.text + str(api.audit()) + caplog.text


def test_webhook_to_private_address_refused():
    with pytest.raises(NotifyFailed):
        Notifier("http://10.0.0.5/hook", "generic").send(Notice("apr_1", "a:443", 1, "KRW", "x"))
