"""키 저장소·운영 모드·회전·봉투 암호화·Shamir 백업."""
import base64
import json
import sys
import types
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from conftest import ADDRESS, PHONE, Api, order
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from blind_token_proxy import backup, keys
from blind_token_proxy.config import Settings
from blind_token_proxy.crypto import Keyring
from blind_token_proxy.db import Database
from blind_token_proxy.keys import ConfigError, KeyMaterial, VaultHTTPProvider, get_provider
from blind_token_proxy.redactor import FailClosedError
from blind_token_proxy.vault import Vault, rotate_key

# 출처: SLIP-39 공식 벡터, github.com/trezor/python-shamir-mnemonic (MIT, Trezor). 비밀번호는 TREZOR
VECTORS = json.loads((Path(__file__).parent / "slip39_vectors.json").read_text(encoding="utf-8"))
STRONG = {n: f"{i}xQ7vK2mZ9pL4tR8wB5nC3jH6dF1sG0yA" for i, n in enumerate(
    ("ADMIN_TOKEN", "AGENT_TOKEN", "APPROVER_TOKEN", "AUDIT_HMAC_SALT"))}


def fernet() -> str:
    return Fernet.generate_key().decode()


class FakeVault:
    """HashiCorp Vault KV v2 흉내."""

    def __init__(self, material=None):
        self.version, self.text = (1, material.dump()) if material else (0, None)
        self.fail_writes = self.down = False

    def __call__(self, request):
        assert request.headers["x-vault-token"] == "vault-token"
        if self.down:
            raise httpx.ConnectError("vault-token https://vault.example")
        if request.method == "GET":
            if self.text is None:
                return httpx.Response(404, json={})
            return httpx.Response(200, json={"data": {"data": {"material": self.text},
                                                      "metadata": {"version": self.version}}})
        body = json.loads(request.content)
        if self.fail_writes or body["options"]["cas"] != self.version:
            return httpx.Response(400, json={"errors": ["cas"]})
        self.version, self.text = self.version + 1, body["data"]["material"]
        return httpx.Response(200, json={"data": {"version": self.version}})


@pytest.fixture
def vault_env(monkeypatch):
    """실제 네트워크 대신 FakeVault 로 가는 vault_http."""
    fake = FakeVault(KeyMaterial({"k1": fernet()}, "k1"))
    original = VaultHTTPProvider.__init__
    monkeypatch.setattr(VaultHTTPProvider, "__init__",
                        lambda self, env, transport=None: original(self, env, httpx.MockTransport(fake)))
    for name in ("BTP_ENV", "KEY_PROVIDER", "VAULT_MASTER_KEYS", "VAULT_ACTIVE_KID", *STRONG):
        monkeypatch.delenv(name, raising=False)
    env = {**STRONG, "BTP_ENV": "prod", "KEY_PROVIDER": "vault_http", "VAULT_ADDR": "https://vault.example",
           "VAULT_TOKEN": "vault-token", "ALLOWED_DOMAINS": "api.example.com"}
    return fake, env


def load(tmp_path, env) -> Settings:
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return Settings.from_env(path)


# ---- 운영 모드 강제 규칙 ----


def test_prod_starts_with_external_keys(vault_env, tmp_path):
    fake, env = vault_env
    s = load(tmp_path, env)
    assert (s.btp_env, s.strict_response_schema, s.proxy_host) == ("prod", True, "127.0.0.1")
    assert json.loads(fake.text)["keys"]["k1"] not in repr(s)


@pytest.mark.parametrize("change", [
    {"KEY_PROVIDER": "env", "VAULT_MASTER_KEYS": json.dumps({"k1": fernet()}), "VAULT_ACTIVE_KID": "k1"},
    {"VAULT_MASTER_KEYS": json.dumps({"k1": fernet()})},  # 쓰지 않더라도 평문 키가 남아 있으면 거부
    {"KEY_PROVIDER": "aws_kms"}, {"KEY_PROVIDER": "typo"}, {"BTP_ENV": "production"},
    {"ADMIN_TOKEN": "change-me-change-me-change-me-please"}, {"AGENT_TOKEN": "a" * 40},
    {"APPROVER_TOKEN": ""}, {"APPROVER_TOKEN": STRONG["ADMIN_TOKEN"]}, {"AUDIT_HMAC_SALT": "0123456789abcdef"},
    {"ALLOWED_DOMAINS": ""}, {"ALLOWED_DOMAINS": "*.example.com"}, {"ALLOW_LOCAL_MOCK": "1"},
    {"RESPONSE_SCHEMA": "loose"}, {"PROXY_HOST": "0.0.0.0"}, {"VAULT_ADDR": "http://vault.example"},
    {"SPEND_LIMITS": '[{"host":"api.example.com","path":"/","dialy":5}]'},
])
def test_prod_refuses_to_start(vault_env, tmp_path, change):
    _, env = vault_env
    with pytest.raises(ConfigError) as e:
        load(tmp_path, {**env, **change})
    for value in (*STRONG.values(), "vault-token"):
        assert value not in str(e.value)


def test_prod_checks_apply_to_direct_settings(settings):
    with pytest.raises(ConfigError):
        replace(settings, btp_env="prod")


def test_prod_requires_amount_cap(vault_env, tmp_path):
    _, env = vault_env
    s = load(tmp_path, {**env, "DB_PATH": str(tmp_path / "p.db")})
    shop = types.SimpleNamespace(host="api.example.com", url="https://api.example.com")
    api = Api(s, shop)
    r = api.try_issue()
    assert (r.status_code, r.json()["error"]) == (400, "MAX_AMOUNT_REQUIRED")
    assert api.try_issue(policy={"max_amount": 1000}).status_code == 201
    assert api.try_issue("phone", policy={"amountless": True}).status_code == 201


def test_secret_files(vault_env, tmp_path):
    _, env = vault_env
    path = tmp_path / "한글 비밀.txt"
    path.write_text(STRONG["ADMIN_TOKEN"] + "\n", encoding="utf-8")
    env = {k: v for k, v in env.items() if k != "ADMIN_TOKEN"} | {"ADMIN_TOKEN_FILE": str(path)}
    assert load(tmp_path, env).admin_token == STRONG["ADMIN_TOKEN"]
    with pytest.raises(ConfigError):
        load(tmp_path, {**env, "ADMIN_TOKEN": "x" * 32})


# ---- 키 저장소 ----


def test_vault_errors_do_not_leak(vault_env):
    fake, env = vault_env
    provider = get_provider("vault_http", env)
    fake.down = True
    with pytest.raises(ConfigError) as e:
        provider.load()
    assert "vault-token" not in str(e.value) and e.value.__suppress_context__


def test_vault_write_conflict_is_refused(vault_env):
    fake, env = vault_env
    provider = get_provider("vault_http", env)
    provider.load()
    fake.version += 1  # 그 사이 다른 누군가 바꿨다
    with pytest.raises(ConfigError):
        provider.store(KeyMaterial({"k2": fernet()}, "k2"))


def test_os_keyring_round_trip_and_untrusted_backend(monkeypatch):
    store = {}
    Good = type("Good", (), {
        "__module__": "keyring.backends.Windows",
        "get_password": lambda self, s, u: store.get((s, u)),
        "set_password": lambda self, s, u, p: store.__setitem__((s, u), p),
    })
    fake = types.ModuleType("keyring")
    monkeypatch.setitem(sys.modules, "keyring", fake)
    fake.get_keyring = Good
    provider = get_provider("os_keyring", {})
    with pytest.raises(keys.KeyMissing):
        provider.load()
    material = KeyMaterial({"k1": fernet()}, "k1")
    provider.store(material)
    assert provider.load() == material
    fake.get_keyring = type("PlaintextKeyring", (Good,), {"__module__": "keyrings.alt.file"})
    with pytest.raises(ConfigError):
        provider.load()


# ---- 봉투 암호화 ----


def test_aes_256_gcm_nist_vector():
    """쓰는 라이브러리가 표준 벡터(GCM 명세 Test Case 14)와 같은 값을 내는지."""
    out = AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), None)
    assert out.hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"


def test_each_record_has_its_own_dek_and_context(tmp_path):
    ring = Keyring({"k1": fernet()}, "k1")
    a, b = ring.seal("같은 값", [], "t_1"), ring.seal("같은 값", [], "t_2")
    assert a.ciphertext != b.ciphertext and a.wrapped_dek != b.wrapped_dek
    assert ring.open(a, "t_1") == ("같은 값", [])
    with pytest.raises(FailClosedError):  # 다른 기록으로 옮겨 붙인 암호문
        ring.open(a, "t_2")


def test_reads_v01_records(client):
    """v0.1 이 Fernet 으로 쓴 기록도 풀고, 쓸 수 있다."""
    alias = client.issue()
    ring = Keyring(client.settings.master_keys, "k1")
    dek = Fernet.generate_key()
    wrapped = ring._masters["k1"].encrypt(base64.urlsafe_b64decode(dek))
    client.sql("UPDATE tokens SET wrapped_dek = ?, ciphertext = ?", wrapped, Fernet(dek).encrypt(ADDRESS.encode()))
    assert client.call(order(alias)).status_code == 201


def test_only_the_used_token_is_decrypted(client, monkeypatch):
    used = client.issue()
    client.issue("phone")
    opened = []
    original = Keyring.open
    monkeypatch.setattr(Keyring, "open", lambda self, sealed, ctx: opened.append(ctx) or original(self, sealed, ctx))
    client.tokens()
    assert client.call({**order(used), "amount": 1}, url="https://evil.example/").status_code == 403
    assert opened == []  # 막힌 요청은 아무것도 풀지 않는다
    assert client.call(order(used)).status_code == 201
    assert opened == [client.sql("SELECT id FROM tokens WHERE alias = ?", used)[0][0]]
    assert not hasattr(client.app.state.vault, "load_secrets")


# ---- 회전 ----


def stored(api):
    return api.sql("SELECT kid, wrapped_dek, ciphertext FROM tokens ORDER BY id")


@pytest.fixture
def rotating(client, vault_env, mock_server):
    fake, env = vault_env
    fake.text = KeyMaterial(client.settings.master_keys, "k1").dump()
    for type_ in ("addr", "phone", "acct"):
        client.issue(type_)
    s = client.settings
    vault = Vault(Database(s.db_path), Keyring(s.master_keys, "k1"), s.audit_hmac_salt, 5, claim=False)
    return client, fake, get_provider("vault_http", env), vault


def test_rotate_key(rotating, mock_server):
    client, fake, provider, vault = rotating
    done = rotate_key(vault, provider, prune=True)
    assert done.records == 3 and set(done.removed) == {"k1", "k2"}
    now = json.loads(fake.text)
    assert now["active_kid"] == done.kid and set(now["keys"]) == {done.kid}
    assert {k for k, *_ in stored(client)} == {done.kid}
    api = Api(replace(client.settings, master_keys=now["keys"], active_kid=done.kid), mock_server)
    alias = api.sql("SELECT alias FROM tokens WHERE type = 'phone'")[0][0]
    r = api.call(order(phone=alias))
    assert r.status_code == 201
    assert mock_server.get("/orders/" + r.json()["body"]["order_id"])["phone"] == PHONE
    # 켜져 있던 옛 서버는 지워진 키로 새 토큰을 만들지 못한다
    r = client.try_issue("card")
    assert (r.status_code, r.json()["error"]) == (502, "PROXY_FAIL_CLOSED")


def test_rotate_rolls_back_when_one_record_is_bad(rotating):
    client, fake, provider, vault = rotating
    client.sql("UPDATE tokens SET wrapped_dek = ? WHERE type = 'acct'", b"broken")
    before = stored(client)
    with pytest.raises(FailClosedError):
        rotate_key(vault, provider, prune=True)
    assert stored(client) == before
    now = json.loads(fake.text)
    assert now["active_kid"] == "k1" and {"k1", "k2"} <= set(now["keys"])


def test_rotate_stops_before_db_when_key_store_refuses(rotating):
    client, fake, provider, vault = rotating
    before = stored(client)
    fake.fail_writes = True
    with pytest.raises(ConfigError):
        rotate_key(vault, provider)
    assert stored(client) == before


# ---- Shamir(SLIP-39) ----


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v[0].split(".")[0])
def test_slip39_official_vectors(vector):
    import shamir_mnemonic as lib

    _, mnemonics, secret, _ = vector
    if secret:
        assert lib.combine_mnemonics(mnemonics, b"TREZOR").hex() == secret
    else:
        with pytest.raises(lib.MnemonicError):
            lib.combine_mnemonics(mnemonics)


def test_any_two_of_three_recover_and_one_does_not():
    material = KeyMaterial({"k1": fernet(), "k0": fernet()}, "k1")
    a, b, c = backup.split_key(material, 2, 3)
    for pair in ((a, b), (b, c), (c.upper(), f"  {a}  ")):
        assert backup.recover_key(pair, "k1").keys["k1"] == material.keys["k1"]
    other = backup.split_key(material, 2, 3)[0]
    typo = b.rsplit(" ", 1)[0] + " academic"
    for bad in ((a,), (), (a, other), (a, typo), (a, a), ("아무 말",)):
        with pytest.raises(ConfigError) as e:
            backup.recover_key(bad, "k1")
        assert a.split()[5] not in str(e.value)


@pytest.mark.parametrize("t,n", [(1, 3), (4, 3), (2, 17), (0, 0)])
def test_bad_split_parameters(t, n):
    with pytest.raises(ConfigError):
        backup.split_key(KeyMaterial({"k1": fernet()}, "k1"), t, n)
