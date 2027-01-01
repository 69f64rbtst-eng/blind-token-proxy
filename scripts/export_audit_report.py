"""감사 리포트 내보내기(btp report 와 같다).

    python scripts/export_audit_report.py --from 2026-12-01 --to 2026-12-31 --format md --out report.md

체인이 끊겼거나 원문이 의심되는 기록이 있으면 종료 코드가 1 이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blind_token_proxy.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["report", *sys.argv[1:]]))
