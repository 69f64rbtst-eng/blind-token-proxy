"""CLI·doctor·감사 체인·리포트·로그·상태 확인·예제·패키징."""
import csv
import getpass
import io
import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from conftest import PHONE, assert_clean, order

from blind_token_proxy import backup, cli, doctor, keys, logs, report
from blind_token_proxy.audit import Audit, verify_chain
from blind_token_proxy.config import Settings
from blind_token_proxy.db import Database
from blind_token_proxy.server import TokenIn

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def env_file(client, tmp_path, monkeypatch):
    """client 와 같은 DB 를 쓰는 dev 설정."""
    s = client.settings
    env = {"ADMIN_TOKEN": s.admin_token, "AGENT_TOKEN": s.agent_token, "APPROVER_TOKEN": s.approver_token,
           "VAULT_MASTER_KEYS": json.dumps(s.master_keys), "VAULT_ACTIVE_KID": "k1",
           "AUDIT_HMAC_SALT": s.audit_hmac_salt, "DB_PATH": s.db_path}
    for name in (*env, "BTP_ENV", "KEY_PROVIDER"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / ".env"
    path.write_text("# 한글 주석\n" + "".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture
def btp(env_file, capsys):
    def run(*args):
        code = cli.main([*args, "--env-file", str(env_file)])
        out = capsys.readouterr()
        return code, out.out + out.err

    return run


def type_in(monkeypatch, *answers):
    queue = iter(answers)
    monkeypatch.setattr(getpass, "getpass", lambda _="": next(queue))


# ---- CLI ----


def test_cli_pause_resume_revoke(client, btp, monkeypatch, mock_server):
    alias = client.issue()
    assert btp("pause")[0] == 0
    assert client.call(order(alias)).status_code == 503
    type_in(monkeypatch, "틀린 값", client.settings.approver_token)
    assert btp("resume")[0] == 2
    assert client.call(order(alias)).status_code == 503
    assert btp("resume")[0] == 0
    assert client.call(order(alias)).status_code == 201
    assert btp("revoke", alias)[0] == 0
    assert client.call(order(alias, n=2)).status_code == 403
    assert client.sql("SELECT ciphertext, wrapped_dek FROM tokens") == [(None, None)]
    assert btp("revoke", "없는것")[0] == 2


def test_cli_approve_needs_secret(client, btp, monkeypatch, mock_server):
    body = order(client.issue(policy={"require_human_approval": True}))
    approval_id = client.call(body).json()["approval_id"]
    assert approval_id in btp("approvals")[1]
    type_in(monkeypatch, client.settings.admin_token, client.settings.approver_token)
    code, text = btp("approve", approval_id)
    assert code == 2 and "POLICY_DENIED" in text
    assert client.call(body).status_code == 202
    assert btp("approve", approval_id)[0] == 0
    assert client.call(body).status_code == 201 and mock_server.count == 1


def test_cli_rotate_with_env_provider(client, btp, env_file):
    client.issue()
    assert btp("key", "rotate")[0] == 2  # env 에는 새 키를 쓸 수 없다
    assert btp("key", "rotate", "--to", "k2")[0] == 0
    assert client.sql("SELECT kid FROM tokens") == [("k2",)]


def test_cli_key_split_only_on_terminal(btp, monkeypatch, tmp_path, caplog):
    code, text = btp("key", "split")
    assert code == 2 and "터미널" in text
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _="": "")
    code, text = btp("key", "split", "--threshold", "2", "--shares", "3")
    assert code == 0 and backup.WARNING in text and "서로 다른 오프라인" in text
    shares = re.findall(r"\[\d/3\] ([a-z ]+)", text)
    assert len(shares) == 3
    files = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    for share in shares:
        assert share.encode() not in files and share not in caplog.text
    type_in(monkeypatch, shares[0], shares[2], "")
    assert btp("key", "recover", "--kid", "k1", "--check")[0] == 0
    type_in(monkeypatch, shares[0], "")
    assert btp("key", "recover", "--kid", "k1", "--check")[0] == 2


def test_cli_recover_never_overwrites(btp, monkeypatch):
    class Store(keys.EnvKeyProvider):
        writable, plaintext, name = True, False, "os_keyring"
        saved: list = []
        current = None

        def load(self):
            if self.current is None:
                raise keys.KeyMissing("없음")
            return self.current

        def store(self, material):
            self.saved.append(material)

    monkeypatch.setitem(keys.PROVIDERS, "os_keyring", Store)
    monkeypatch.setenv("KEY_PROVIDER", "os_keyring")
    material = keys.KeyMaterial({"k7": cli.Fernet.generate_key().decode()}, "k7")
    shares = backup.split_key(material, 2, 2)
    type_in(monkeypatch, *shares, "")
    assert btp("key", "recover", "--kid", "k7")[0] == 0
    assert Store.saved == [material]
    Store.current = material
    type_in(monkeypatch, *shares, "")
    assert btp("key", "recover", "--kid", "k7")[0] == 2 and btp("key", "init")[0] == 2
    assert Store.saved == [material]


def test_gen_env_prod_values_are_accepted(capsys, tmp_path, monkeypatch):
    assert cli.main(["gen-env"]) == 0
    text = capsys.readouterr().out
    assert "VAULT_MASTER_KEYS" not in text and "KEY_PROVIDER=os_keyring" in text
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            monkeypatch.delenv(line.split("=")[0], raising=False)
    material = keys.KeyMaterial({"k1": cli.Fernet.generate_key().decode()}, "k1")
    monkeypatch.setattr(keys.OSKeyringProvider, "load", lambda _: material)
    (tmp_path / "p.env").write_text(text, encoding="utf-8")
    assert Settings.from_env(tmp_path / "p.env").btp_env == "prod"


def test_init_creates_private_utf8_env_once(tmp_path, monkeypatch, capsys):
    saved = []

    def load(_):
        if not saved:
            raise keys.KeyMissing("없음")
        return saved[-1]

    monkeypatch.setattr(keys.OSKeyringProvider, "load", load)
    monkeypatch.setattr(keys.OSKeyringProvider, "store", lambda _, m: saved.append(m))
    for name in ("BTP_ENV", "KEY_PROVIDER", "VAULT_MASTER_KEYS", "ADMIN_TOKEN", "AGENT_TOKEN", "APPROVER_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / ".env"
    args = ["init", "--domain", "api.example.com", "--env-file", str(path)]
    assert cli.main(args) == 0
    s = Settings.from_env(path)
    assert (s.btp_env, s.allowed_domains, len(saved)) == ("prod", ("api.example.com",), 1)
    assert os.name == "nt" or path.stat().st_mode & 0o077 == 0
    out = capsys.readouterr().out
    assert s.approver_token not in out and saved[0].keys["k1"] not in out + path.read_text(encoding="utf-8")
    before = path.read_bytes()
    assert cli.main(args) == 2 and path.read_bytes() == before and len(saved) == 1


# ---- doctor ----


def levels(path):
    return {name: level for level, name, _ in doctor.run(path)}


def test_doctor_flags_dev_setup(client, env_file, btp):
    client.issue()
    found = levels(env_file)
    assert found["마스터 키"] == found["허용 도메인"] == "FAIL"
    assert found["BTP_ENV"] == found["토큰 금액 상한"] == found["누적 한도"] == "WARN"
    code, text = btp("doctor")
    assert code == 1
    for secret in (client.settings.admin_token, *client.settings.master_keys.values()):
        assert secret not in text


def test_doctor_passes_hardened_setup(client, env_file, btp, monkeypatch):
    s = client.settings
    material = keys.KeyMaterial(s.master_keys, "k1")
    monkeypatch.setattr(keys.OSKeyringProvider, "load", lambda _: material)
    lines = [x for x in env_file.read_text(encoding="utf-8").splitlines() if "VAULT_" not in x]
    lines += ["BTP_ENV=prod", "KEY_PROVIDER=os_keyring", "ALLOWED_DOMAINS=api.example.com",
              'SPEND_LIMITS=[{"host":"api.example.com","path":"/","daily":100000}]']
    env_file.write_text("\n".join(lines), encoding="utf-8")
    assert "FAIL" not in levels(env_file).values(), list(doctor.run(env_file))
    assert btp("doctor")[0] == 0


@pytest.mark.skipif(os.name == "nt", reason="Windows 는 POSIX 권한이 없다")
def test_doctor_checks_permissions_and_bind(client, env_file):
    env_file.chmod(0o644)
    Path(client.settings.db_path).chmod(0o644)
    with env_file.open("a", encoding="utf-8") as f:
        f.write("PROXY_HOST=0.0.0.0\nALLOW_NONLOCAL_BIND=1\n")
    found = levels(env_file)
    assert found[".env 권한"] == found["DB 권한"] == found["바인딩 주소"] == "FAIL"


def test_doctor_reports_broken_key_store(env_file, monkeypatch):
    monkeypatch.setenv("KEY_PROVIDER", "aws_kms")
    assert levels(env_file)["키 저장소"] == "FAIL"


# ---- 감사 체인 ----


def chain(client):
    with closing(sqlite3.connect(client.settings.db_path)) as db:
        db.row_factory = sqlite3.Row
        return verify_chain(db.execute("SELECT * FROM audit ORDER BY id").fetchall())


@pytest.fixture
def history(client):
    alias = client.issue(policy={"max_amount": 50000, "currency": "KRW"})
    client.call(order(alias))
    client.call(order(alias))  # 재전송
    client.call({**order(alias), "amount": 999999})  # 한도 초과
    body = {**order(alias), "amount": 1}
    waiting = client.issue("phone", policy={"require_human_approval": True})
    client.call({**body, "phone": waiting})
    return client


def test_chain_verifies(history):
    result = chain(history)
    assert result["ok"] and result["checked"] == len(history.audit())
    assert history.admin("GET", "/status").json()["audit_chain"]["ok"]


@pytest.mark.parametrize("sql", [
    "UPDATE audit SET amount = 1 WHERE event = 'call_executed'",
    "UPDATE audit SET reason_code = NULL WHERE reason_code = 'REPLAY_BLOCKED'",
    "DELETE FROM audit WHERE id = 2",
    "UPDATE audit SET prev_hash = record_hash WHERE id = 3",
    "UPDATE audit SET record_hash = NULL WHERE id = 3",
    "UPDATE audit SET ts = '2020-01-01' WHERE id = 1",
])
def test_chain_detects_tampering(history, sql):
    history.sql(sql)
    assert not chain(history)["ok"]


def test_audit_refuses_free_text(tmp_path):
    audit = Audit(Database(str(tmp_path / "a.db")), "salt")
    for fields in ({"note": PHONE}, {"path": "no slash"}, {"host": "이름"}, {"request_id": PHONE},
                   {"approval_id": "x"}, {"status_code": "200"}, {"amount": PHONE}, {"error": PHONE}):
        with pytest.raises(ValueError):
            audit.log("call_blocked", **fields)
    with pytest.raises(ValueError):
        audit.log(PHONE)
    audit.log("call_blocked", reason_code=PHONE, currency=PHONE)
    assert audit.entries(5)[0]["reason_code"] == "INTERNAL_ERROR"
    assert PHONE not in str(audit.entries(5))


def test_audit_upgrades_v01_table(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event TEXT NOT NULL,"
                   " token_fp TEXT, host TEXT, method TEXT, path TEXT, status_code INTEGER, reason_code TEXT,"
                   " request_id TEXT, request_hash TEXT, amount INTEGER, currency TEXT, approval_id TEXT)")
        db.execute("INSERT INTO audit (ts, event) VALUES ('2026-01-01', 'token_issued')")
    audit = Audit(Database(str(path)), "salt")
    audit.log("token_issued")
    result = audit.verify()
    assert result["ok"] and (result["legacy_unchained"], result["checked"]) == (1, 1)


# ---- 리포트 ----


def test_report_counts(history, btp):
    code, text = btp("report", "--format", "json")
    data = json.loads(text)
    assert code == 0
    assert data["requests"] == {"total": 4, "executed": 1, "blocked": 2, "pending_approval": 1}
    assert data["token_substitutions"] == 1
    assert data["blocked_reasons"]["POLICY_DENIED"] == {"MANDATE_AMOUNT_EXCEEDED": 1}
    assert data["blocked_reasons"]["REPLAY_BLOCKED"] == {"REPLAY_BLOCKED": 1}
    assert data["approvals"]["requested"] == 1
    assert data["redactor_rescan"] == {"performed": True, "records": len(history.audit()), "tokens_checked": 2,
                                       "suspect_record_ids": []}
    assert_clean(text)


def test_report_expired_and_period(history, env_file):
    history.sql("UPDATE approvals SET expires_at = '2026-06-15T00:00:00.000000+00:00'")
    path = history.settings.db_path
    june = report.build(path, report.parse_time("2026-06-15"), report.parse_time("2026-06-15", end=True))
    assert june["approvals"]["expired"] == 1 and june["requests"]["total"] == 0
    assert report.build(path, report.parse_time("2026-06-16"))["approvals"]["expired"] == 0
    with pytest.raises(ValueError):
        report.parse_time("2026-06-15T09:00:00")


def test_report_files_and_formats(history, btp, tmp_path):
    for kind in ("csv", "md", "json"):
        out = tmp_path / f"보고서.{kind}"
        assert btp("report", "--format", kind, "--out", str(out))[0] == 0
        assert_clean(out.read_text(encoding="utf-8-sig"))
    rows = dict(csv.reader(io.StringIO((tmp_path / "보고서.csv").read_text(encoding="utf-8-sig"))))
    assert rows["requests.total"] == "4" and rows["hash_chain.ok"] == "True"
    text = (tmp_path / "보고서.md").read_text(encoding="utf-8")
    for part in ("REPLAY_BLOCKED", "해시 체인", "한계", "증명은 아니다"):
        assert part in text


def test_report_flags_tampering_truncation_and_leak(history, btp):
    head = json.loads(btp("report", "--format", "json")[1])["hash_chain"]["head"]
    assert btp("report", "--anchor", head)[0] == 0
    last = history.sql("SELECT max(id) FROM audit")[0][0]
    history.sql("DELETE FROM audit WHERE id = ?", last)
    assert btp("report")[0] == 0  # 끝을 자른 것은 체인만으로는 모른다
    assert btp("report", "--anchor", head)[0] == 1
    history.sql("UPDATE audit SET path = ? WHERE id = 2", f"/orders/{PHONE}")
    data = json.loads(btp("report", "--format", "json")[1])
    assert not data["hash_chain"]["ok"] and data["redactor_rescan"]["suspect_record_ids"] == [2]


def test_report_script_runs(history, env_file):
    out = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "export_audit_report.py"), "--format", "md", "--env-file", str(env_file)],
        capture_output=True, cwd=env_file.parent, env={**os.environ, "PYTHONUTF8": "1"}, timeout=60,
    )
    assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
    assert "# 감사 요약" in out.stdout.decode("utf-8")


# ---- 상태 확인·로그 ----


def test_readyz(client, mock_server):
    assert client.http.get("/healthz").status_code == 200
    assert client.http.get("/readyz").json() == {"ok": True, "db": True, "keys": True}

    def down():
        raise keys.ConfigError("vault-token")

    from fastapi.testclient import TestClient

    from blind_token_proxy.server import create_app

    r = TestClient(create_app(client.settings, key_check=down)).get("/readyz")
    assert (r.status_code, r.json()) == (503, {"ok": False, "db": True, "keys": False})


def test_json_logs_have_no_free_text(client, caplog):
    with caplog.at_level(logging.INFO, logger=logs.AUDIT_LOGGER):
        client.call(order(client.issue()))
    formatter = logs.JsonFormatter()
    lines = [json.loads(formatter.format(r)) for r in caplog.records if r.name == logs.AUDIT_LOGGER]
    assert [x["event"] for x in lines] == ["token_issued", "call_executed"]
    assert_clean(lines)
    record = logging.LogRecord("uvicorn.error", logging.ERROR, "x", 1, f"실패 {PHONE}", (), None)
    line = formatter.format(record)
    assert PHONE not in line and line.isascii() and json.loads(line)["event"] == "library_log"


# ---- 예제·패키징 ----


@pytest.mark.parametrize("name", ["toss-payments", "stripe-style", "custom-rest"])
def test_examples_are_valid(name):
    folder = ROOT / "examples" / name
    tokens = json.loads((folder / "tokens.json").read_text(encoding="utf-8"))
    hosts = set()
    for token in tokens:
        parsed = TokenIn.model_validate(token)
        assert parsed.policy.max_amount is not None or parsed.policy.amountless
        hosts |= set(parsed.policy.allowed_hosts)
    request = json.loads((folder / "request.json").read_text(encoding="utf-8"))
    assert request.keys() <= {"method", "url", "json", "query"}
    env = dict(x.split("=", 1) for x in (folder / "settings.env").read_text(encoding="utf-8").splitlines()
               if "=" in x and not x.startswith("#"))
    from blind_token_proxy.limits import parse_rules

    assert hosts == set(env["ALLOWED_DOMAINS"].split(",")) == {r.host for r in parse_rules(env["SPEND_LIMITS"])}


def test_no_overclaiming_words():
    banned = ("100% 차단", "100% 안전", "완벽", "완전 차단", "보증합니다", "보장합니다", "절대 유출", "unbreakable")
    files = [p for d in ("blind_token_proxy", "docs", "examples", "scripts", "extensions") for p in (ROOT / d).rglob("*.*")
             if p.suffix in (".py", ".md", ".json", ".env")] + [ROOT / "README.md", ROOT / "SECURITY.md"]
    found = [(p.name, w) for p in files for w in banned if w in p.read_text(encoding="utf-8")]
    assert found == []


def test_text_io_declares_encoding():
    """Windows 기본 문자집합(cp949)에 기대는 읽기·쓰기가 없어야 한다."""
    bad = []
    for folder in ("blind_token_proxy", "scripts"):
        for path in (ROOT / folder).glob("*.py"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if any(x in line for x in ("read_text(", "write_text(", "os.fdopen(", " open(")) and "def " not in line:
                    if "encoding=" not in line:
                        bad.append(f"{path.name}:{number}")
    assert bad == []


def test_image_excludes_secrets():
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").split("\n")
    assert "*" in ignore and ".env" in ignore and "*.db" in ignore
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    for part in ("USER 10001", "BTP_ENV=prod", "PROXY_HOST=127.0.0.1"):
        assert part in text
    assert "VAULT_MASTER_KEYS" not in text
