"""한 줄에 JSON 하나인 로그. 감사 이벤트의 정해진 필드만 쓰고, 자유 문장은 내보내지 않는다."""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

AUDIT_LOGGER = "blind_token_proxy.audit"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(), "logger": record.name,
        }
        fields = getattr(record, "audit", None)
        if record.name == AUDIT_LOGGER and isinstance(fields, dict):
            line |= {k: v for k, v in fields.items() if v is not None}
        else:
            # 라이브러리 로그의 문장과 예외에는 원문이 섞일 수 있어 종류만 남긴다.
            line["event"] = "library_log"
            if record.exc_info and record.exc_info[0]:
                line["exception"] = record.exc_info[0].__name__
        return json.dumps(line, ensure_ascii=True)  # 콘솔 문자집합(cp949 등)과 무관하게 쓸 수 있다


def setup() -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.WARNING)
    logging.getLogger(AUDIT_LOGGER).setLevel(logging.INFO)
