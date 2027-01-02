"""btp 명령. 이 컴퓨터에서 설정과 DB 를 직접 여는 운영자용이며, 에이전트·MCP 에는 연결돼 있지 않다."""
from __future__ import annotations

import argparse
import getpass
import hmac
import os
import secrets
import sys
from pathlib import Path

from cryptography.fernet import Fernet

from . import __version__, backup, doctor, image_selftest, native_host, report
from . import image_model as models
from .approval_ui import unknown_warning
from .approvals import Approvals, Payments, resolve_payment
from .audit import Audit
from .config import Settings, load_env
from .control import KillSwitch
from .crypto import Keyring
from .db import Database
from .keys import ConfigError, KeyMaterial, KeyMissing, KeyProvider, get_provider
from .redactor import FailClosedError
from .vault import Vault, rotate_key


def _provider(args) -> KeyProvider:
    env = load_env(args.env_file)
    return get_provider(env.get("KEY_PROVIDER") or "env", env)


def _existing(provider: KeyProvider) -> KeyMaterial | None:
    """들어 있는 키. 연결 실패는 그대로 올려, 연결이 안 될 때 새 키로 덮어쓰지 않게 한다."""
    try:
        return provider.load()
    except KeyMissing:
        return None


class Local:
    """서버를 거치지 않고 DB 를 직접 연다. 서버가 멈춰 있거나 답하지 않아도 정지·폐기할 수 있다."""

    def __init__(self, args):
        self.settings = s = Settings.from_env(args.env_file)
        db = Database(s.db_path)
        self.audit = Audit(db, s.audit_hmac_salt)
        self.switch = KillSwitch(db)
        self.approvals = Approvals(db, s.approval_ttl_seconds, s.max_pending_approvals)
        self.payments = Payments(db)
        self.vault = Vault(
            db, Keyring(s.master_keys, s.active_kid), s.audit_hmac_salt, s.max_denied_attempts, claim=False)

    def require_approver(self) -> None:
        """승인 비밀을 그 자리에서 직접 입력받는다. 명령줄 인자로 받지 않는다(기록에 남는다)."""
        given = getpass.getpass("승인 비밀(APPROVER_TOKEN): ")
        expected = self.settings.approver_token
        if expected is None or not hmac.compare_digest(given.encode(), expected.encode()):
            self.audit.log("approval_refused", error="POLICY_DENIED", reason_code="APPROVER_TOKEN_REQUIRED")
            raise ConfigError("POLICY_DENIED: 승인 비밀이 없거나 다릅니다.")


def serve(args) -> int:
    from .server import main as run

    run(args.env_file)
    return 0


def _env_text(mode: str, domains: str = "api.example.com") -> str:
    lines = ["# 이 파일은 커밋하지 말고 주인만 읽을 수 있게 두세요.", f"BTP_ENV={mode}"]
    lines += [f"{name}={secrets.token_urlsafe(32)}" for name in ("ADMIN_TOKEN", "AGENT_TOKEN", "APPROVER_TOKEN")]
    lines.append(f"AUDIT_HMAC_SALT={secrets.token_hex(32)}")
    if mode == "prod":
        lines += ["KEY_PROVIDER=os_keyring", f"ALLOWED_DOMAINS={domains}"]
    else:
        lines += ["KEY_PROVIDER=env", f'VAULT_MASTER_KEYS={{"k1":"{Fernet.generate_key().decode()}"}}', "VAULT_ACTIVE_KID=k1"]
    return "\n".join(lines) + "\n"


def gen_env(args) -> int:
    print(_env_text(args.mode), end="")
    return 0


def init(args) -> int:
    """운영용 .env 와 OS 키 저장소의 마스터 키를 한 번에. 이미 있는 것은 건드리지 않는다.

    셸의 > 로 만들지 않는 이유: Windows PowerShell 은 UTF-16 으로 저장해 읽을 수 없게 된다.
    """
    path = Path(args.env_file)
    if path.exists():
        raise ConfigError(f"{path.name} 이(가) 이미 있어 멈춥니다.")
    provider = get_provider("os_keyring", load_env(path))
    existing = _existing(provider)
    if existing is None:
        provider.store(KeyMaterial({"k1": Fernet.generate_key().decode()}, "k1"))
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(_env_text("prod", args.domain))
    print(f"{path.name} 을(를) 만들었습니다. 마스터 키: {'전에 만든 것을 씁니다' if existing else '새로 만들었습니다'}.")
    print(f"허용 도메인: {args.domain}\n승인 비밀은 {path.name} 의 APPROVER_TOKEN 입니다. 에이전트에게는 AGENT_TOKEN 만 주세요.")
    print("이어서 btp key split 으로 키를 백업하세요.")
    return 0


def image_model(args) -> int:
    if args.print_info:
        print(models.info())
        return 0
    if args.source:
        path = models.import_model(args.source)
    else:
        path = models.download_model(load_env(args.env_file).get(models.URL_VARIABLE), args.allow_legacy_cdn)
    print(f"한국어 글자 모델을 넣었습니다: {path}\n서버를 껐다 켜면 씁니다.")
    return 0


def selftest(args) -> int:
    return image_selftest.run(Settings.from_env(args.env_file), args.verbose)


def pair_extension(args) -> int:
    print("# .env 에 붙이고 프록시를 다시 켠 뒤, 확장 팝업에 EXT_PAIRING_TOKEN 값을 넣으세요.")
    print(f"ALLOWED_EXT_ID={args.extension_id}\nEXT_PAIRING_TOKEN={secrets.token_urlsafe(32)}")
    return 0


def native_install(args) -> int:
    manifest = native_host.install(args.ext_id)
    print(f"등록했습니다: {manifest}\n크롬 확장 팝업을 다시 열고 맨 위의 서버 스위치를 쓰세요.")
    return 0


def native_uninstall(args) -> int:
    stopped = native_host.uninstall()
    print("등록과 만든 파일을 지웠습니다." + (" 스위치로 켠 서버도 껐습니다." if stopped else ""))
    return 0


def native_run(args) -> int:
    return native_host.run()


def key_init(args) -> int:
    provider = _provider(args)
    if not provider.writable:
        raise ConfigError("KEY_PROVIDER=env 에는 쓸 수 없습니다. 시험용 키는 btp gen-env --mode dev 로 만드세요.")
    if _existing(provider) is not None:
        raise ConfigError("이미 마스터 키가 있습니다. 덮어쓰면 기존 토큰을 풀 수 없어 멈춥니다.")
    provider.store(KeyMaterial({"k1": Fernet.generate_key().decode()}, "k1"))
    print("새 마스터 키를 키 저장소에 만들었습니다. 이어서 btp key split 로 백업하세요.")
    return 0


def key_rotate(args) -> int:
    local = Local(args)
    done = rotate_key(local.vault, _provider(args), args.to, args.prune)
    local.audit.log("keys_rotated")
    print(f"키를 바꿨습니다: {done.kid} (기록 {done.records}건, 지운 옛 키 {len(done.removed)}개)")
    if args.to:
        print(f"VAULT_ACTIVE_KID={done.kid} 로 설정을 바꾸세요.")
    print("서버를 켜 두었다면 다시 켜세요. 전에 만든 키 백업 조각은 새 키를 되살리지 못하니 다시 나누세요.")
    return 0


def key_split(args) -> int:
    if not sys.stdout.isatty():  # 파일·파이프·로그로 흘러가는 것을 막는다
        raise ConfigError("조각은 터미널 화면에만 보여 줍니다. 파일이나 파이프로 보낼 수 없습니다.")
    material = _provider(args).load()
    shares = backup.split_key(material, args.threshold, args.shares)
    print(backup.WARNING)
    print(f"\n키 id: {material.active_kid} (비밀이 아니며, 되살릴 때 필요합니다)")
    for number, share in enumerate(shares, 1):
        input(f"\n{number}번째 조각을 보려면 Enter: ")
        print(f"[{number}/{len(shares)}] {share}")
        input("종이에 옮겨 적었으면 Enter: ")
        print("\033[2J\033[3J\033[H", end="")  # 화면과 지나간 화면을 지운다
    print(f"끝났습니다. {len(shares)}개 중 {args.threshold}개가 모이면 되살릴 수 있습니다.\n{backup.WARNING}")
    print("제대로 적었는지 btp key recover --check 로 지금 확인하세요.")
    return 0


def key_recover(args) -> int:
    print("조각을 한 줄에 하나씩 넣으세요. 화면에 보이지 않습니다. 다 넣었으면 빈 줄에서 Enter.")
    shares = []
    while share := getpass.getpass(f"조각 {len(shares) + 1}: ").strip():
        shares.append(share)
    recovered = backup.recover_key(shares, args.kid)
    provider = _provider(args)
    current = _existing(provider)
    if args.check:
        same = current is not None and current.keys[current.active_kid] == recovered.keys[args.kid]
        print("맞습니다. 지금 쓰는 키와 같은 키가 나옵니다." if same else "지금 쓰는 키와 다릅니다.")
        return 0 if same else 1
    if not provider.writable:
        raise ConfigError("KEY_PROVIDER=env 에는 쓸 수 없습니다. os_keyring 이나 vault_http 로 되살리세요.")
    if current is not None:
        raise ConfigError("키 저장소에 이미 키가 있어 덮어쓰지 않습니다.")
    provider.store(recovered)
    print(f"키 저장소에 되살렸습니다(키 id {args.kid}). btp doctor 로 토큰을 풀 수 있는지 확인하세요.")
    return 0


def pause(args) -> int:
    local = Local(args)
    local.switch.set(True)
    local.audit.log("proxy_paused")
    print("모든 아웃바운드를 막았습니다(503 PROXY_PAUSED). 풀려면 btp resume")
    return 0


def resume(args) -> int:
    local = Local(args)
    local.require_approver()
    local.switch.set(False)
    local.audit.log("proxy_resumed")
    print("다시 열었습니다.")
    return 0


def revoke(args) -> int:
    local = Local(args)
    token = local.vault.revoke(args.token)
    if token is None:
        raise ConfigError("그런 토큰이 없습니다.")
    local.audit.log("token_revoked", [token.alias])
    print("폐기했습니다. 암호문과 키도 지웠습니다.")
    return 0


def approvals(args) -> int:
    pending = Local(args).approvals.listing("pending")
    for a in pending:
        s = a["summary"]
        amount = "금액 없음" if s["amount"] is None else f"{s['amount']:,} {s['currency'] or ''}".strip()
        print(f"{a['id']}  {amount}  {s['method']} {s['url']}  만료 {a['expires_at'][:19]}Z")
    if not pending:
        print("기다리는 요청이 없습니다.")
    return 0


def status(args) -> int:
    local = Local(args)
    s, unresolved = local.settings, local.payments.unresolved()
    found = native_host.probe("::1" if s.proxy_host == "::1" else "127.0.0.1", s.proxy_port)
    words = {"ours": "켜짐", "stopping": "종료하는 중", "other": "다른 프로그램이 포트를 쓰는 중", "free": "꺼짐"}
    print(f"서버: {words[found]} ({s.proxy_host}:{s.proxy_port})")
    print(f"비상 정지: {'켜져 있음' if local.switch.paused else '아님'}")
    print(f"기다리는 승인: {len(local.approvals.listing('pending'))}건")
    if not unresolved:
        print("결과를 모르는 결제: 없음")
        return 0
    print(f"\n경고: {unknown_warning(len(unresolved))}")
    for p in unresolved:
        amount = "금액 없음" if p["amount"] is None else f"{p['amount']:,} {p['currency'] or ''}".strip()
        state = "결과 미확인" if p["status"] == "UNKNOWN" else "보내는 중이거나 중간에 끊김"
        print(f"{p['id']}  {state}  {amount}  {p['method']} {p['host']}  {p['updated_at'][:19]}Z"
              f"  멱등성 키 {p['idempotency_key']}")
    print("결제사에서 확인한 뒤 btp resolve <번호> --paid(결제됨) 또는 --not-paid(결제 안 됨, 같은 요청 다시 허용)")
    return 0


def resolve(args) -> int:
    local = Local(args)
    local.require_approver()
    if not resolve_payment(local.payments, local.audit, args.payment_id, args.paid, "VIA_CLI"):
        raise ConfigError("결과 미확인 결제가 아니거나 없는 번호입니다. 서버가 중간에 꺼졌다면 한 번 켠 뒤 다시 하세요.")
    print("결제된 것으로 적었습니다. 같은 요청은 계속 막힙니다." if args.paid
          else "같은 요청을 다시 보낼 수 있게 풀었습니다. 승인이 필요한 요청은 새로 승인해야 합니다.")
    return 0


def decide(args) -> int:
    local = Local(args)
    local.require_approver()
    approve = args.command == "approve"
    if not (local.approvals.approve if approve else local.approvals.deny)(args.approval_id):
        raise ConfigError("없거나, 이미 처리됐거나, 만료된 요청입니다.")
    local.audit.log("approval_approved" if approve else "approval_denied", approval_id=args.approval_id)
    print("승인했습니다. 에이전트가 같은 요청을 다시 보내면 한 번 실행됩니다." if approve else "거절했습니다.")
    return 0


def run_doctor(args) -> int:
    checks = list(doctor.run(args.env_file))
    for level, name, text in checks:
        print(f"[{level:<4}] {name}: {text}")
    failed = sum(level == "FAIL" for level, _, _ in checks)
    print(f"\n위험 항목 {failed}개. 아는 항목만 점검하므로 0개여도 안전하다는 증명은 아닙니다.")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # 한글 Windows(cp949) 콘솔에 없는 글자로 멈추지 않게
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="btp", description="blind-token-proxy 운영 명령")
    parser.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--env-file", default=".env")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, handler, text: str, group=commands, **kw):
        p = group.add_parser(name, help=text, description=text, **kw)
        p.set_defaults(handler=handler)
        return p

    add("init", init, "운영용 .env 와 마스터 키를 만든다", parents=[common]).add_argument(
        "--domain", required=True, help="허용할 API 도메인. 여러 개면 쉼표로 나눈다")
    add("serve", serve, "프록시와 승인 화면을 켠다", parents=[common])
    add("doctor", run_doctor, "설정을 점검한다(위험 항목이 있으면 종료 코드 1)", parents=[common])
    add("gen-env", gen_env, ".env 에 넣을 비밀값을 만든다").add_argument("--mode", choices=("dev", "prod"), default="prod")
    add("pair-extension", pair_extension, "크롬 확장과 짝짓는 값을 만든다").add_argument(
        "extension_id", help="확장 팝업에 보이는 확장 ID")
    way = add("image-model", image_model, "사진의 한글을 읽는 모델을 넣는다(사진은 나가지 않는다)",
              parents=[common]).add_mutually_exclusive_group()
    way.add_argument("--from", "--file", dest="source", type=Path, metavar="파일",
                     help="이 PC 에 있는 모델 파일을 넣는다(네트워크를 쓰지 않는다)")
    way.add_argument("--allow-legacy-cdn", action="store_true",
                     help=f"기본 주소에서 받지 못하면 {models.LEGACY_HOST} 에서 받는 것을 허용한다")
    way.add_argument("--print-info", action="store_true", help="파일 이름·SHA-256·저장 위치·라이선스를 보여 준다")
    add("image-selftest", selftest, "가짜 번호 사진으로 사진 가리기가 정말 되는지 확인한다", parents=[common]).add_argument(
        "--verbose", action="store_true", help="단계별 시간을 stderr 에 적는다(사진·글자는 적지 않는다)")
    native = commands.add_parser("native-host", help="크롬 확장의 서버 ON/OFF 스위치").add_subparsers(
        dest="native_command", required=True)
    add("install", native_install, "크롬에 등록한다(관리자 권한 불필요)", native).add_argument(
        "--ext-id", required=True, help="확장 팝업에 보이는 확장 ID")
    add("uninstall", native_uninstall, "등록과 만든 파일을 지운다", native)
    add("run", native_run, "크롬이 부르는 진입점(직접 쓰지 않는다)", native)
    add("pause", pause, "전체 아웃바운드를 즉시 막는다", parents=[common])
    add("resume", resume, "정지를 푼다(승인 비밀 필요)", parents=[common])
    add("revoke", revoke, "토큰 하나를 즉시 폐기한다", parents=[common]).add_argument("token", help="토큰 id 또는 alias")
    add("approvals", approvals, "기다리는 승인을 보여 준다", parents=[common])
    add("status", status, "서버·승인·결과 미확인 결제를 보여 준다", parents=[common])
    p = add("resolve", resolve, "결제사에서 확인한 결과를 적는다(승인 비밀 필요)", parents=[common])
    p.add_argument("payment_id", help="btp status 에 보이는 pay_ 번호")
    outcome = p.add_mutually_exclusive_group(required=True)
    outcome.add_argument("--paid", action="store_true", help="결제됐다. 같은 요청은 계속 막는다")
    outcome.add_argument("--not-paid", action="store_true", help="결제되지 않았다. 같은 요청을 다시 허용한다")
    for name, text in (("approve", "승인한다(승인 비밀 필요)"), ("deny", "거절한다(승인 비밀 필요)")):
        add(name, decide, text, parents=[common]).add_argument("approval_id")
    report.add_arguments(add("report", report.main, "감사 요약을 낸다"))

    key = commands.add_parser("key", help="마스터 키 만들기·회전·백업").add_subparsers(dest="key_command", required=True)
    add("init", key_init, "키 저장소에 첫 마스터 키를 만든다", key, parents=[common])
    p = add("rotate", key_rotate, "새 키로 바꾸고 모든 기록을 다시 감싼다", key, parents=[common])
    p.add_argument("--to", help="이미 넣어 둔 키 id 로 바꾼다")
    p.add_argument("--prune", action="store_true", help="옛 키를 키 저장소에서 지운다")
    p = add("split", key_split, "지금 쓰는 키를 여러 조각으로 나눠 화면에 보여 준다", key, parents=[common],
            epilog=backup.WARNING)
    p.add_argument("--threshold", type=int, default=2, help="되살리는 데 필요한 조각 수")
    p.add_argument("--shares", type=int, default=3, help="만들 조각 수")
    p = add("recover", key_recover, "조각을 모아 키를 되살린다", key, parents=[common], epilog=backup.WARNING)
    p.add_argument("--kid", required=True, help="나눌 때 본 키 id")
    p.add_argument("--check", action="store_true", help="저장하지 않고 지금 쓰는 키와 같은지만 본다")

    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ConfigError, ValueError) as e:
        # ConfigError 는 값을 담지 않는다. ValueError 는 내용을 알 수 없어 종류만 알린다.
        print(f"오류: {e if isinstance(e, ConfigError) else '값이 올바르지 않습니다.'}", file=sys.stderr)
    except FailClosedError as e:
        print(f"오류: {e.code}. 아무것도 바꾸지 않았습니다.", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("\n멈췄습니다.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
