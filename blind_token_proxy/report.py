"""감사 로그 요약(JSON·CSV·Markdown). DB 를 읽기 전용으로 연다."""
from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable
from contextlib import closing
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any

from .audit import verify_chain
from .db import now_iso
from .redactor import Secret, build_redactor

LIMITATIONS = (
    "이 리포트는 프록시가 남긴 감사 기록만 센다. 프록시를 거치지 않은 호출은 알 수 없다.",
    "형식이 틀려 400 으로 끝난 요청과, 승인을 기다리는 같은 요청의 반복 조회는 기록하지 않아 세지 않는다.",
    "해시 체인은 비밀 키가 없는 SHA-256 이다. 중간 기록을 고치거나 지운 것은 드러나지만, DB 에 쓸 수 있는 사람이"
    " 체인 전체를 새로 계산하거나 맨 끝을 잘라 낸 것은 이 검사만으로 알 수 없다. 체인 끝 값(head)을 다른 곳에"
    " 적어 두고 --anchor 로 비교해야 한다.",
    "원문 재검사는 지금 금고에 남아 있는 토큰의 값과 아는 변형만 찾는다. 이미 지워진 토큰의 값, 등록하지 않은 사람의"
    " 정보, 뜻을 풀어 쓴 글은 찾지 못한다. 0건이 유출이 없었다는 증명은 아니다.",
)


def parse_time(text: str, end: bool = False) -> str:
    """YYYY-MM-DD(UTC 하루 전체) 또는 시간대가 있는 ISO 8601."""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        moment = datetime.combine(datetime.fromisoformat(text).date(), time(), timezone.utc)
        moment += timedelta(days=1 if end else 0)
    else:
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is None:
            raise ValueError("시간대가 필요합니다(예: 2026-12-01T09:00:00+09:00)")
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def build(
    db_path: str | Path, since: str | None = None, until: str | None = None, anchor: str | None = None,
    reveal: Callable[[], Iterable[Secret]] | None = None,
) -> dict[str, Any]:
    """since 이상 until 미만. reveal 은 토큰을 하나씩 풀어 주는 함수이며, 없으면 재검사를 하지 않는다."""
    low, high = since or "", until or "9999"
    uri = f"{Path(db_path).resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT * FROM audit ORDER BY id").fetchall()
        expired = db.execute(
            "SELECT count(*) FROM approvals WHERE expires_at >= ? AND expires_at < ? AND expires_at <= ?"
            " AND (status = 'expired' OR status IN ('pending', 'approved'))", (low, high, now_iso()),
        ).fetchone()[0]
    chain = verify_chain(rows)
    if anchor:
        chain["anchor_found"] = any(r["record_hash"] == anchor for r in rows)
        chain["ok"] = chain["ok"] and chain["anchor_found"]
    rows = [r for r in rows if low <= r["ts"] < high]
    events = Counter(r["event"] for r in rows)
    blocked = [r for r in rows if r["event"] == "call_blocked"]

    def reasons(error: str) -> dict[str, int]:
        return dict(Counter(r["reason_code"] for r in blocked if r["error"] == error).most_common())

    return {
        "period": {"since": since, "until": until},
        "generated_at": now_iso(),
        "requests": {
            "total": events["call_executed"] + events["call_blocked"] + events["approval_requested"],
            "executed": events["call_executed"], "blocked": events["call_blocked"],
            "pending_approval": events["approval_requested"],
        },
        "token_substitutions": sum(r["substitutions"] or 0 for r in rows if r["event"] == "call_executed"),
        "blocked_reasons": {
            e: reasons(e) for e in ("POLICY_DENIED", "REPLAY_BLOCKED", "PROXY_FAIL_CLOSED", "PROXY_PAUSED")
        } | ({"UNCLASSIFIED_V0_1": n} if (n := dict(Counter(
            r["reason_code"] for r in blocked if r["error"] is None))) else {}),
        "approvals": {
            "requested": events["approval_requested"], "approved": events["approval_approved"],
            "denied": events["approval_denied"], "expired": expired, "refused_attempts": events["approval_refused"],
        },
        "hash_chain": chain,
        "redactor_rescan": _rescan(rows, reveal),
        "limitations": list(LIMITATIONS),
    }


def _rescan(rows: list[sqlite3.Row], reveal: Callable[[], Iterable[Secret]] | None) -> dict[str, Any]:
    if reveal is None:
        return {"performed": False, "records": len(rows), "tokens_checked": 0, "suspect_record_ids": []}
    # 해시 칸은 16진수라 번호 조각과 우연히 겹칠 수 있고, 모양이 정해져 있어 글이 들어갈 수 없다.
    texts = {
        r["id"]: " ".join(f"{k}={r[k]}" for k in r.keys()
                          if r[k] is not None and k not in ("id", "ts", "prev_hash", "record_hash", "request_hash",
                                                            "token_fp", "request_id", "approval_id"))
        for r in rows
    }
    tokens, suspects = 0, set()
    for secret in reveal():  # 한 번에 하나씩만 풀려 있다
        tokens += 1
        red = build_redactor([secret])
        distinct = {t: red.sanitize_text(t) != t for t in set(texts.values())}
        suspects |= {i for i, t in texts.items() if distinct[t]}
    return {"performed": True, "records": len(rows), "tokens_checked": tokens, "suspect_record_ids": sorted(suspects)}


def _flatten(node: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _flatten(v, f"{path}.{k}" if path else k)
    elif isinstance(node, list):
        yield path, " | ".join(map(str, node))
    else:
        yield path, node


def to_csv(report: dict[str, Any]) -> str:
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["item", "value"])
    writer.writerows((k, "" if v is None else v) for k, v in _flatten(report))
    return out.getvalue()


def to_markdown(report: dict[str, Any]) -> str:
    r, a, c, s = (report[k] for k in ("requests", "approvals", "hash_chain", "redactor_rescan"))
    period = report["period"]
    lines = [
        "# 감사 요약", "",
        f"- 기간(UTC): {period['since'] or '처음'} ~ {period['until'] or '지금'}",
        f"- 만든 시각: {report['generated_at']}", "",
        "| 항목 | 건수 |", "|---|---:|",
        f"| 기록된 요청 | {r['total']} |", f"| 실행 | {r['executed']} |", f"| 차단 | {r['blocked']} |",
        f"| 승인 대기로 전환 | {r['pending_approval']} |", f"| 토큰 치환 | {report['token_substitutions']} |",
        f"| 승인 | {a['approved']} |", f"| 거부 | {a['denied']} |", f"| 만료 | {a['expired']} |",
        f"| 승인 비밀 없이 시도 | {a['refused_attempts']} |", "",
        "## 차단 사유", "", "| 응답 | 사유 | 건수 |", "|---|---|---:|",
    ]
    found = [f"| {e} | {k} | {n} |" for e, reasons in report["blocked_reasons"].items() for k, n in reasons.items()]
    lines += found or ["| - | - | 0 |"]
    state = "이어져 있음" if c["ok"] else (
        "**기준 값(anchor)이 체인에 없음**" if c.get("anchor_found") is False else f"**{c['broken_at_id']}번 기록에서 끊김**")
    lines += ["", "## 해시 체인", "", f"- 결과: {state} (전체 기간 {c['checked']}건 검사)", f"- 끝 값(head): `{c['head']}`"]
    if c["legacy_unchained"]:
        lines.append(f"- v0.1 에서 남긴, 체인이 없는 기록: {c['legacy_unchained']}건")
    lines += ["", "## 원문 재검사", ""]
    lines.append(
        f"- 기록 {s['records']}건을 토큰 {s['tokens_checked']}개의 값으로 검사: 의심 기록 {len(s['suspect_record_ids'])}건"
        + (f" (번호 {', '.join(map(str, s['suspect_record_ids'][:50]))})" if s["suspect_record_ids"] else "")
        if s["performed"] else "- 하지 않음(키 저장소를 쓰지 않음)"
    )
    lines += ["", "## 한계", "", *(f"- {t}" for t in report["limitations"]), ""]
    return "\n".join(lines)


def render(report: dict[str, Any], kind: str) -> str:
    return {
        "json": lambda: json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        "csv": lambda: to_csv(report), "md": lambda: to_markdown(report),
    }[kind]()


def add_arguments(parser) -> None:
    parser.add_argument("--from", dest="since", help="YYYY-MM-DD(UTC) 또는 시간대가 있는 ISO 8601")
    parser.add_argument("--to", dest="until", help="날짜만 쓰면 그날 끝까지")
    parser.add_argument("--format", choices=("json", "csv", "md"), default="md")
    parser.add_argument("--out", help="저장할 파일. 없으면 화면에 낸다")
    parser.add_argument("--anchor", help="전에 적어 둔 체인 끝 값. 체인에 남아 있는지 확인한다")
    parser.add_argument("--no-rescan", action="store_true", help="키 저장소를 쓰지 않고 원문 재검사를 건너뛴다")
    parser.add_argument("--env-file", default=".env")


def main(args) -> int:
    """체인이 끊겼거나 의심 기록이 있으면 1."""
    from .audit import Audit
    from .config import Settings
    from .crypto import Keyring
    from .db import Database
    from .vault import Vault

    settings = Settings.from_env(args.env_file)
    if not Path(settings.db_path).exists():
        print("감사 DB 가 없습니다.")
        return 1
    Audit(Database(settings.db_path), settings.audit_hmac_salt)  # v0.1 DB 면 새 칸을 더한다
    reveal = None
    if not args.no_rescan:
        vault = Vault(Database(settings.db_path), Keyring(settings.master_keys, settings.active_kid),
                      settings.audit_hmac_salt, settings.max_denied_attempts, claim=False)
        reveal = lambda: (vault.reveal([alias])[0] for alias in vault.readable())  # noqa: E731
    report = build(
        settings.db_path, parse_time(args.since) if args.since else None,
        parse_time(args.until, end=True) if args.until else None, args.anchor, reveal,
    )
    text = render(report, args.format)
    if args.out:
        # CSV 는 한글 Windows 의 엑셀이 알아보도록 BOM 을 붙인다.
        encoding = "utf-8-sig" if args.format == "csv" else "utf-8"
        Path(args.out).write_text(text, encoding=encoding, newline="")
        print(f"저장했습니다: {args.out}")
    else:
        print(text, end="")
    return 0 if report["hash_chain"]["ok"] and not report["redactor_rescan"]["suspect_record_ids"] else 1
