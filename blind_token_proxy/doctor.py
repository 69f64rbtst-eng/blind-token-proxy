"""btp doctor: 운영에 쓰기 전 점검. FAIL 이 하나라도 있으면 종료 코드가 1 이다.

아는 항목만 본다. 모두 OK 여도 안전하다는 증명은 아니다.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

from .approval_ui import unknown_warning
from .audit import verify_chain
from .config import LOOPBACK, Settings, _read_env_file, load_env
from .keys import PROVIDERS, ConfigError, get_provider
from .netguard import domain_allowed

Check = tuple[str, str, str]  # (OK|WARN|FAIL, 항목, 설명)


def _private(path: Path) -> bool | None:
    """주인만 읽을 수 있는가. Windows 는 이 방법으로 알 수 없다."""
    return None if os.name == "nt" else not stat.S_IMODE(path.stat().st_mode) & 0o077


def run(env_file: str | Path = ".env") -> Iterator[Check]:
    env_file = Path(env_file)
    env = load_env(env_file)

    mode = env.get("BTP_ENV") or "dev"
    yield ("OK", "BTP_ENV", "prod") if mode == "prod" else ("WARN", "BTP_ENV", f"{mode}: 운영 강제 규칙이 꺼져 있습니다")

    if env.get("VAULT_MASTER_KEYS"):
        where = ".env 파일" if _read_env_file(env_file).get("VAULT_MASTER_KEYS") else "환경변수"
        yield "FAIL", "마스터 키", f"{where}에 평문으로 있습니다. KEY_PROVIDER=os_keyring 또는 vault_http 로 옮기세요"
    if env_file.exists():
        private = _private(env_file)
        if private is None:
            yield "WARN", ".env 권한", "Windows 에서는 확인하지 못합니다. 파일 속성의 보안 탭을 직접 보세요"
        else:
            yield ("OK", ".env 권한", "주인만 읽을 수 있음") if private else (
                "FAIL", ".env 권한", "다른 사용자가 읽을 수 있습니다. chmod 600 .env")

    host = env.get("PROXY_HOST") or "127.0.0.1"
    yield ("OK", "바인딩 주소", host) if host in LOOPBACK else (
        "FAIL", "바인딩 주소", f"{host}: 이 컴퓨터 밖에서 접속할 수 있습니다")

    name, material = env.get("KEY_PROVIDER") or "env", None
    try:
        material = get_provider(name, env).load()
        yield ("FAIL" if PROVIDERS[name].plaintext and mode == "prod" else "OK"), "키 저장소", f"{name}: 연결됨"
    except ConfigError as e:
        yield "FAIL", "키 저장소", f"{name}: {e}"

    try:
        settings = Settings.from_env(env_file)
        yield "OK", "설정", "기동할 수 있음"
    except ConfigError as e:
        yield "FAIL", "설정", str(e)
        return
    except Exception:
        yield "FAIL", "설정", "읽는 중에 오류가 났습니다"
        return

    yield ("OK", "허용 도메인", f"{len(settings.allowed_domains)}개") if settings.allowed_domains else (
        "FAIL", "허용 도메인", "ALLOWED_DOMAINS 가 비어 있습니다")
    yield ("OK", "누적 한도", f"{len(settings.spend_limits)}개 규칙") if settings.spend_limits else (
        "WARN", "누적 한도", "SPEND_LIMITS 가 없어 하루·한 달 합계를 막지 않습니다")
    yield ("OK", "승인 비밀", "있음") if settings.approver_token else (
        "FAIL", "승인 비밀", "APPROVER_TOKEN 이 없어 아무도 승인할 수 없습니다")
    yield ("OK", "응답 필드", "strict") if settings.strict_response_schema else (
        "WARN", "응답 필드", "loose: 모르는 응답 필드도 에이전트에게 보입니다")

    yield from _extensions(settings)
    yield from _shutdown_token()
    yield from _model()
    if settings.allowed_ext_id:
        yield from _images(settings)
    yield from _database(settings, material)


def _extensions(s: Settings) -> Iterator[Check]:
    if s.allowed_ext_id:
        yield "OK", "크롬 확장", f"확장 ID 1개만 허용, 토큰 보관 {s.ext_token_ttl_seconds // 3600}시간"
    for name, token, mode, users in (
        ("Telegram 봇", s.telegram_bot_token, s.telegram_mode, s.telegram_allowed_user_ids),
        ("Slack 봇", s.slack_bot_token, s.slack_mode, s.slack_allowed_approver_ids),
    ):
        if token:
            text = f"{mode}, 승인할 수 있는 사람 {len(users)}명, {s.btp_bot_stepup_threshold:,}원 넘으면 승인 화면으로"
            yield ("WARN" if mode == "webhook" else "OK"), name, text + (
                ". 반드시 HTTPS 리버스 프록시 뒤에 두세요" if mode == "webhook" else "")


def _model() -> Iterator[Check]:
    """넣어 둔 한글 모델의 SHA-256 을 다시 계산한다. 넣지 않았으면 '사진 가리기' 줄이 알린다."""
    from .image_model import check_model

    try:
        good = check_model()
    except (ConfigError, OSError, RuntimeError):
        yield "WARN", "한글 모델", "저장 위치를 찾지 못해 확인하지 못했습니다"
        return
    if good:
        yield "OK", "한글 모델", "SHA-256 을 다시 계산해 확인했습니다"
    elif good is False:
        yield ("FAIL", "한글 모델", "[위험] SHA-256 이 정해 둔 것과 다르거나 읽지 못합니다. 이 모델은 쓰지 않습니다."
               " btp image-model --from <파일> 로 다시 넣으세요. 필요한 파일은 btp image-model --print-info")


def _images(s: Settings) -> Iterator[Check]:
    from importlib.util import find_spec

    from .image_model import installed_model
    from .image_redact import ImageError, SubprocessOcr

    missing = 'pip install -e ".[dev,keyring,image]"'
    if not (find_spec("PIL") and find_spec("python_multipart")):
        yield "WARN", "사진 가리기", f"설치되지 않았습니다. 사진은 직접 가려야 합니다. 쓰려면 {missing}"
        return
    try:
        engines = SubprocessOcr(s.ocr_timeout_seconds, korean_model=installed_model()).probe()
    except ImageError as e:
        yield "WARN", "사진 가리기", f"글자 인식기를 확인하지 못했습니다({e.code}). 사진은 직접 가려야 합니다"
        return
    if s.ocr_engine != "auto":
        engines = {k: v for k, v in engines.items() if k == s.ocr_engine}
    if not engines:
        yield "WARN", "사진 가리기", f"글자 인식기가 없습니다. 사진은 직접 가려야 합니다. 쓰려면 {missing}"
    elif not any(engines.values()):
        yield "WARN", "사진 가리기", f"{'·'.join(engines)}: 숫자·영어만 읽습니다. 한글까지 읽으려면 btp image-model (네트워크 없이 넣으려면 --from <파일>)"
    else:
        yield "OK", "사진 가리기", "·".join(f"{k}({'한글' if v else '숫자·영어'})" for k, v in sorted(engines.items())) + ". 실제로 읽는지는 btp image-selftest"


def _shutdown_token() -> Iterator[Check]:
    from . import native_host

    try:
        paths = native_host._paths()
        if not paths["token"].exists():
            return
        if paths["acl_warning"].exists() or _private(paths["token"]) is False:
            yield ("WARN", "종료 토큰 권한", "shutdown.token 을 내 계정 전용으로 바꾸지 못했습니다. 이 PC 의 다른 계정이"
                   " 읽으면 서버를 끌 수 있습니다(복호화·승인은 못 합니다). 파일 속성의 보안 탭을 확인하세요")
        else:
            yield "OK", "종료 토큰 권한", "내 계정 전용"
    except (ConfigError, OSError):
        yield "WARN", "종료 토큰 권한", "확인하지 못했습니다"


def _database(settings: Settings, material) -> Iterator[Check]:
    path = Path(settings.db_path)
    if not path.exists():
        yield "WARN", "DB", "아직 없습니다. 처음 켤 때 만들어집니다"
        return
    private = _private(path)
    yield ("WARN", "DB 권한", "Windows 에서는 확인하지 못합니다") if private is None else (
        ("OK", "DB 권한", "주인만 읽을 수 있음") if private else ("FAIL", "DB 권한", "다른 사용자가 읽을 수 있습니다"))
    try:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            tokens = db.execute("SELECT kid, policy_json FROM tokens WHERE ciphertext IS NOT NULL").fetchall()
            chain = verify_chain(db.execute("SELECT * FROM audit ORDER BY id"))
            ledger = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'payments'").fetchone()
            unknown = db.execute(
                "SELECT count(*) FROM payments WHERE status IN ('PENDING', 'UNKNOWN')").fetchone()[0] if ledger else 0
            paused = db.execute("SELECT 1 FROM control WHERE name = 'paused' AND value != '0'").fetchone()
        finally:
            db.close()
    except (sqlite3.Error, IndexError):
        yield "FAIL", "DB", "읽지 못했거나 v0.2 로 한 번도 켜지 않은 DB 입니다"
        return
    yield ("OK", "결제 원장", "결과를 모르는 결제 없음") if not unknown else (
        "WARN", "결제 원장", f"{unknown_warning(unknown)}. btp status 로 확인하세요")
    yield ("OK", "감사 로그", f"해시 체인 {chain['checked']}건 확인") if chain["ok"] else (
        "FAIL", "감사 로그", f"{chain['broken_at_id']}번 기록에서 해시 체인이 끊겼습니다")
    if material is not None:
        lost = sum(t["kid"] not in material.keys for t in tokens)
        yield ("OK", "토큰 키", "모두 풀 수 있는 키") if not lost else (
            "FAIL", "토큰 키", f"키가 없어 풀 수 없는 토큰 {lost}개")
    policies = [json.loads(t["policy_json"]) for t in tokens]
    unlimited = sum(p.get("max_amount") is None and not p.get("amountless") for p in policies)
    yield ("OK", "토큰 금액 상한", "모두 있음") if not unlimited else (
        "WARN", "토큰 금액 상한", f"상한이 없는 토큰 {unlimited}개")
    outside = sum(not all(domain_allowed(h, settings.allowed_domains) for h in p["allowed_hosts"]) for p in policies)
    if outside:
        yield "WARN", "토큰 도메인", f"허용 도메인 밖을 적은 토큰 {outside}개(쓸 때 막힙니다)"
    if paused:
        yield "WARN", "비상 정지", "켜져 있어 모든 요청이 503 입니다. 풀려면 btp resume"
