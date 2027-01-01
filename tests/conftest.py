"""공용 픽스처. 쇼핑몰은 빈 포트에 진짜로 띄우고, 프록시는 TestClient 로 부른다."""
from __future__ import annotations

import json
import platform
import re
import secrets
import sqlite3
import unicodedata
from contextlib import closing
from dataclasses import replace
from urllib.parse import unquote

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from blind_token_proxy.config import Settings
from blind_token_proxy.demo import listen, serve
from blind_token_proxy.mock_shop import create_mock_app
from blind_token_proxy.server import create_app

platform.uname()  # 값을 기억해 둔다. Windows 에서는 레지스트리를 읽는데, 일부 시험이 winreg 를 가짜로 바꾼다

ADDRESS = "경상북도 구미시 구미대로 123, 101동 1203호"
ALTERNATE = "경상북도 구미시 원평동 45-6"
POSTCODE = "39250"
PHONE = "010-2345-6789"
ACCOUNT = "110-123-456789"
CARD = "4242-4242-4242-4242"
VALUES = {"addr": ADDRESS, "phone": PHONE, "acct": ACCOUNT, "card": CARD}
FIELDS = {"addr": "shipping_address", "phone": "phone", "acct": "account", "card": "card"}


def assert_clean(*blobs) -> None:
    """Redactor 와 무관한 독립 검사."""
    for blob in blobs:
        text = blob if isinstance(blob, str) else json.dumps(blob, ensure_ascii=False)
        for _ in range(3):
            text = unquote(text)
        text = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
        flat = re.sub(r"[\s\-,().+\u200b]", "", unicodedata.normalize("NFKC", text))
        for secret in ("구미대로", "원평동456", "101동1203호", "1023456789", "110123456789", "4242424242424242"):
            assert secret not in flat, f"원문 노출: {secret}"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        admin_token=secrets.token_urlsafe(24), agent_token=secrets.token_urlsafe(24),
        approver_token=secrets.token_urlsafe(24),
        master_keys={k: Fernet.generate_key().decode() for k in ("k1", "k2")}, active_kid="k1",
        audit_hmac_salt=secrets.token_hex(32), db_path=str(tmp_path / "vault.db"),
        mock_shop_db_path=str(tmp_path / "shop.db"), allow_local_mock=True,
    )


class Shop:
    def __init__(self, url, app):
        self.url, self.app = url, app
        self.host = url.removeprefix("http://")

    def get(self, path):
        return httpx.get(self.url + path, trust_env=False).json()

    @property
    def count(self) -> int:
        return self.get("/_debug/orders/count")["count"]

    @property
    def received(self) -> list[dict]:
        """프록시가 보낸 요청만(시험 코드의 조회는 빼고)."""
        return [r for r in self.app.state.received if r["method"] != "GET"]


@pytest.fixture
def mock_server(settings):
    app = create_mock_app(settings)
    sock, url = listen()
    with serve(app, sock):
        yield Shop(url, app)


class Api:
    """관리자·에이전트 호출을 짧게 쓰기 위한 도우미."""

    def __init__(self, settings: Settings, shop: Shop, transport=None):
        self.settings, self.shop = settings, shop
        self.app = create_app(settings, transport)
        self.http = TestClient(self.app)

    def auth_admin(self) -> dict:
        """사람 운영자: 관리자 토큰과 승인 비밀을 모두 갖고 있다."""
        return {"Authorization": f"Bearer {self.settings.admin_token}",
                "X-Approver-Token": self.settings.approver_token or ""}

    def auth_agent(self) -> dict:
        return {"Authorization": f"Bearer {self.settings.agent_token}"}

    def admin(self, method, path, **kw):
        return self.http.request(method, "/admin" + path, headers=self.auth_admin(), **kw)

    def tokens(self):
        return self.http.get("/agent/tokens", headers=self.auth_agent())

    def try_issue(self, type_="addr", policy=None, **over):
        payload = {
            "type": type_, "value": VALUES[type_], "mode": "opaque",
            "policy": {
                "allowed_hosts": [self.shop.host], "allowed_path_prefixes": ["/orders"],
                "allowed_methods": ["POST"], "allowed_fields": [f"body:{FIELDS[type_]}"],
                "ttl_seconds": 600, "max_uses": 5, "require_human_approval": False, **(policy or {}),
            },
            **over,
        }
        return self.admin("POST", "/tokens", json=payload)

    def issue(self, type_="addr", policy=None, **over) -> str:
        r = self.try_issue(type_, policy, **over)
        assert r.status_code == 201, r.text
        return r.json()["alias"]

    def call(self, body=None, path="/orders", url=None, method="POST", **extra):
        payload = {"method": method, "url": url or self.shop.url + path, "json": body, **extra}
        return self.http.post("/agent/call", headers=self.auth_agent(), json=payload)

    def approve_if_pending(self, r, body):
        if r.status_code != 202:
            return r
        self.admin("POST", f"/approvals/{r.json()['approval_id']}/approve").raise_for_status()
        return self.call(body)

    def audit(self) -> list[dict]:
        return self.admin("GET", "/audit").json()["entries"]

    def sql(self, query, *args):
        with closing(sqlite3.connect(self.settings.db_path)) as db, db:
            return db.execute(query, args).fetchall()


@pytest.fixture
def client(settings, mock_server):
    settings = replace(settings, mock_shop_url=mock_server.url)
    return Api(settings, mock_server)


def order(address="서울 어딘가", phone="없음", **extra) -> dict:
    return {"items": ["감귤"], "amount": 45000, "currency": "KRW",
            "shipping_address": address, "phone": phone, **extra}


def assert_denied(r) -> None:
    assert r.status_code == 403, r.text
    assert r.json().keys() == {"error", "request_id"}
    assert r.json()["error"] == "POLICY_DENIED"
