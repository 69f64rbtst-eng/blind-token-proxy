import logging
import socket
from dataclasses import replace

import httpx
import pytest
from conftest import ADDRESS, PHONE, Api, assert_clean, order

from blind_token_proxy import policy
from blind_token_proxy.config import ConfigError, Settings
from blind_token_proxy.redactor import Redactor


def assert_fail_closed(r, client, reason=None):
    assert r.status_code == 502, r.text
    assert r.json().keys() == {"error", "request_id"} and r.json()["error"] == "PROXY_FAIL_CLOSED"
    assert_clean(r.text, client.audit())
    last = client.audit()[-1]
    assert last["event"] == "call_blocked"
    if reason:
        assert last["reason_code"] == reason


def test_sanitize_exception_yields_502(client, monkeypatch):
    def boom(self, s):
        raise ValueError(ADDRESS)

    alias = client.issue()
    client_call = lambda: client.call(order(alias))  # noqa: E731
    monkeypatch.setattr(Redactor, "sanitize_text", boom)
    assert_fail_closed(client_call(), client, "INTERNAL_ERROR")


def test_assert_no_leak_failure_yields_502(client, monkeypatch):
    original = Redactor.__init__
    monkeypatch.setattr(Redactor, "__init__", lambda self, secrets: original(self, []))
    assert_fail_closed(client.call(order(client.issue())), client, "REDACTION_UNAVAILABLE")


def test_rescan_catches_broken_masking(client, monkeypatch):
    monkeypatch.setattr(Redactor, "sanitize_json", lambda self, obj: obj)
    assert_fail_closed(client.call(order(client.issue())), client, "REDACTION_INCOMPLETE")


def test_unsupported_content_type_yields_502(client):
    r = client.call(order(client.issue()), path="/orders/unsupported")
    assert_fail_closed(r, client, "UNSAFE_CONTENT_TYPE")
    assert client.audit()[-1]["status_code"] == 200  # 상점은 이미 처리했다는 단서


def test_oversized_response_yields_502(client, mock_server):
    small = Api(replace(client.settings, max_response_bytes=100), mock_server)
    assert_fail_closed(small.call(order(small.issue())), small, "RESPONSE_TOO_LARGE")


def test_json_too_deep_yields_400(client, mock_server):
    body = order(client.issue())
    for _ in range(10):
        body = {"a": body}
    assert client.call(body).status_code == 400
    raw = b'{"method":"POST","url":"x","json":' + b"[" * 100_000
    r = client.http.post("/agent/call", content=raw, headers=client.auth_agent())
    assert r.status_code == 400
    assert mock_server.received == []


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"{}", b'{"method":"POST"}', b'{"method":"POST","url":"http://a","extra":1}',
    b'{"method":"TRACE","url":"http://a"}', b'{"method":"POST","url":"http://a","json":NaN}', b"\xff",
])
def test_bad_envelope_yields_400(client, raw):
    r = client.http.post("/agent/call", content=raw, headers=client.auth_agent())
    assert (r.status_code, r.json()["error"]) == (400, "BAD_REQUEST")


def test_oversized_request_yields_400(client):
    assert client.call({"a": "x" * (1024 * 1024)}).status_code == 400


def test_upstream_timeout_yields_502(client, mock_server):
    with socket.socket() as s:  # 연결은 받지만 응답하지 않는 서버
        s.bind(("127.0.0.1", 0))
        s.listen()
        url = f"http://127.0.0.1:{s.getsockname()[1]}"
        api = Api(replace(client.settings, mock_shop_url=url, request_timeout_seconds=0.3), mock_server)
        alias = api.issue(policy={"allowed_hosts": [url.removeprefix("http://")]})
        assert_fail_closed(api.call(order(alias), url=url + "/orders"), api, "UPSTREAM_ERROR")


def test_upstream_error_body_is_redacted_not_passed(client):
    alias = client.issue()
    r = client.call(order(alias, client.issue("phone")), path="/orders/error")
    assert r.status_code == 500 and r.json()["status"] == 500
    assert alias in r.json()["body"]["detail"]
    assert_clean(r.text)


def test_exception_message_with_raw_never_reaches_agent_or_logs(client, monkeypatch, caplog):
    def boom(*args, **kwargs):
        raise RuntimeError(f"{ADDRESS} {PHONE}")

    caplog.set_level(logging.DEBUG)
    alias = client.issue()
    monkeypatch.setattr(policy, "check_mandate", boom)
    assert_fail_closed(client.call(order(alias)), client, "INTERNAL_ERROR")
    assert_clean(caplog.text)


def test_admin_exception_is_generic_and_not_logged(client, monkeypatch, caplog):
    def boom(*args, **kwargs):
        raise RuntimeError(ADDRESS)

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(client.app.state.vault, "issue", boom)
    r = client.try_issue()
    assert (r.status_code, r.json()) == (502, {"error": "PROXY_FAIL_CLOSED"})
    assert_clean(caplog.text)


def test_invalid_json_response_is_text_sanitized(client):
    alias = client.issue()
    r = client.call(order(alias), path="/orders/broken-json")
    assert r.status_code == 200
    assert isinstance(r.json()["body"], str) and alias in r.json()["body"]
    assert_clean(r.text)


@pytest.mark.parametrize("headers,encoding,status", [
    ({"content-type": "text/plain; charset=euc-kr"}, "cp949", 200),
    ({"content-type": "text/html; charset=iso-8859-1"}, "cp949", 200),
    ({"content-type": "text/plain; charset=utf-16"}, "utf-16", 502),
    ({"content-type": "text/plain"}, "utf-16-le", 502),
    ({"content-type": "text/plain", "content-encoding": "br"}, "utf-8", 502),
])
def test_odd_charsets_masked_or_blocked(client, mock_server, headers, encoding, status):
    content = f"address: {ADDRESS}".encode(encoding)
    transport = httpx.MockTransport(lambda _: httpx.Response(200, headers=headers, stream=httpx.ByteStream(content)))
    api = Api(client.settings, mock_server, transport)
    alias = api.issue()
    r = api.call(order(alias))
    assert r.status_code == status, r.text
    assert_clean(r.text)
    assert status == 502 or alias in r.json()["body"]


@pytest.mark.parametrize("missing", ["ADMIN_TOKEN", "AGENT_TOKEN", "VAULT_MASTER_KEYS", "AUDIT_HMAC_SALT"])
def test_engine_start_fails_without_required_env(settings, monkeypatch, tmp_path, missing):
    import json

    env = {
        "ADMIN_TOKEN": settings.admin_token, "AGENT_TOKEN": settings.agent_token,
        "VAULT_MASTER_KEYS": json.dumps(settings.master_keys), "VAULT_ACTIVE_KID": "k1",
        "AUDIT_HMAC_SALT": settings.audit_hmac_salt,
    }
    for name in env:
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    assert Settings.from_env(env_file).admin_token == settings.admin_token
    env_file.write_text("".join(f"{k}={v}\n" for k, v in env.items() if k != missing))
    with pytest.raises(ConfigError):
        Settings.from_env(env_file)
