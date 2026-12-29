import os
import re
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import ACCOUNT, ADDRESS, ALTERNATE, PHONE, POSTCODE, Api, assert_clean, assert_denied, order

from blind_token_proxy.config import ConfigError, Settings

PAST = "2020-01-01T00:00:00.000000+00:00"


def test_opaque_alias_format(client):
    assert re.fullmatch(r"tok_addr_[0-9a-f]{12}", client.issue("addr"))


def test_raw_never_in_sqlite_file_bytes(client):
    client.issue("addr", alternates=[ALTERNATE], postcode=POSTCODE)
    client.issue("phone")
    client.issue("acct")
    data = Path(client.settings.db_path).read_bytes()
    for raw in (ADDRESS, ALTERNATE, "구미대로", PHONE, "01023456789", ACCOUNT, "110123456789"):
        assert raw.encode() not in data
    if os.name == "posix":  # Windows 에는 이 권한 비트가 없다
        assert Path(client.settings.db_path).stat().st_mode & 0o777 == 0o600


def test_key_rotation_new_tokens_use_new_kid_old_still_decrypt(client, mock_server):
    old = client.issue("addr")
    rotated = Api(replace(client.settings, active_kid="k2"), mock_server)
    new = rotated.issue("phone")
    assert dict(rotated.sql("SELECT alias, kid FROM tokens")) == {old: "k1", new: "k2"}
    r = rotated.call(order(old, new))
    assert r.status_code == 201
    stored = mock_server.get("/orders/" + r.json()["body"]["order_id"])
    assert (stored["shipping_address"], stored["phone"]) == (ADDRESS, PHONE)


def test_corrupted_wrapped_dek_fails_closed(client, mock_server):
    alias = client.issue("addr")
    (blob,), = client.sql("SELECT wrapped_dek FROM tokens")
    client.sql("UPDATE tokens SET wrapped_dek = ?", blob[::-1])
    r = client.call(order(alias))
    assert (r.status_code, r.json()["error"]) == (502, "PROXY_FAIL_CLOSED")
    assert mock_server.received == []


@pytest.mark.parametrize("status", ["active", "frozen"])
def test_purge_expired_crypto_shreds(client, status):
    alias = client.issue("addr")
    client.sql("UPDATE tokens SET expires_at = ?, status = ?", PAST, status)
    assert client.admin("POST", "/purge").json() == {"purged": 1}
    row, = client.sql("SELECT ciphertext, wrapped_dek, alternates_enc, status FROM tokens")
    assert row == (None, None, None, "purged")
    assert_denied(client.call(order(alias)))


def test_purge_runs_at_startup(client, mock_server):
    client.issue("addr")
    client.sql("UPDATE tokens SET expires_at = ?", PAST)
    Api(client.settings, mock_server)
    assert client.sql("SELECT status, ciphertext FROM tokens") == [("purged", None)]


def test_revoke_shreds_and_blocks(client):
    alias = client.issue("addr")
    assert client.admin("DELETE", f"/tokens/{alias}").json() == {"status": "revoked"}
    assert client.sql("SELECT status, ciphertext, wrapped_dek FROM tokens") == [("revoked", None, None)]
    assert_denied(client.call(order(alias)))
    assert client.admin("DELETE", "/tokens/none").status_code == 404
    # 폐기한 값은 다시 등록할 수 있고, 추측으로 되돌릴 수 있는 해시도 남지 않는다
    assert client.issue("addr") != alias


def test_agent_tokens_no_raw_and_hints_minimal(client):
    client.issue("addr")
    client.issue("phone")
    r = client.tokens()
    assert_clean(r.text)
    by_type = {t["type"]: t for t in r.json()["tokens"]}
    assert by_type["addr"]["hints"] == {"region": "경상북도", "is_remote_area": False}
    assert by_type["phone"]["hints"] == {}
    assert by_type["addr"].keys() == {
        "alias", "type", "mode", "hints", "status", "expires_at", "uses_left"
    }
    assert_clean(client.admin("GET", "/tokens").text)


def test_hints_opt_in_and_whitelist(client):
    def hints(type_, **over):
        r = client.try_issue(type_, **over)
        assert r.status_code == 201, r.text
        client.admin("DELETE", "/tokens/" + r.json()["id"])
        return r.json()["hints"]

    assert hints("acct", bank="신한", hint_fields=["bank", "last4"]) == {"bank": "신한", "last4": "6789"}
    assert hints("addr", hint_level="sigungu")["region"] == "경상북도 구미시"
    r = client.try_issue("addr", hint_fields=["postcode"])
    assert (r.status_code, r.json()["error"]) == (400, "INVALID_HINT_FIELD")


def test_region_hint_never_exposes_road(client):
    """시/도 없이 시작하는 주소의 첫 단어(도로명)가 힌트로 나가면 안 된다."""
    r = client.try_issue("addr", value="구미대로 123, 101동 1203호")
    assert r.json()["hints"] == {"is_remote_area": False}


def test_jeju_address_is_remote_area(client):
    jeju = client.try_issue("addr", value="제주특별자치도 제주시 첨단로 242").json()["hints"]
    assert jeju == {"region": "제주특별자치도", "is_remote_area": True}
    assert client.try_issue("addr").json()["hints"] == {"region": "경상북도", "is_remote_area": False}


def test_duplicate_raw_value_rejected(client):
    client.issue("phone")
    for value in (PHONE, "01023456789", "+82 10-2345-6789"):
        r = client.try_issue("phone", value=value)
        assert (r.status_code, r.json()["error"]) == (409, "DUPLICATE_VALUE")


def test_admin_and_agent_auth_required(client):
    admin, agent = client.auth_admin(), client.auth_agent()
    for method, path, wrong in (
        ("GET", "/admin/tokens", agent), ("POST", "/admin/purge", agent), ("GET", "/admin/audit", agent),
        ("GET", "/agent/tokens", admin), ("POST", "/agent/call", admin),
    ):
        for headers in ({}, {"Authorization": "Bearer nope"}, wrong):
            r = client.http.request(method, path, headers=headers)
            assert (r.status_code, r.json()) == (401, {"error": "UNAUTHORIZED"})


def test_settings_requires_admin_token(settings, monkeypatch, tmp_path):
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("AGENT_TOKEN", settings.agent_token)
    with pytest.raises(ConfigError):
        Settings.from_env(tmp_path / "none.env")


def test_settings_repr_hides_secrets(settings):
    for secret in (settings.admin_token, settings.agent_token, settings.audit_hmac_salt,
                   *settings.master_keys.values()):
        assert secret not in repr(settings)
