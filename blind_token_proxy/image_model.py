"""rapidocr 의 한국어 글자 모델. 패키지에는 중국어·영어·숫자 모델만 들어 있어 따로 받는다.

받는 것은 공개된 모델 파일뿐이고 사진은 어디로도 나가지 않는다. 사람이 btp image-model 을 실행할 때만 받으며,
정해 둔 SHA-256 과 다르면 쓰지 않는다.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from .keys import ConfigError

NAME = "korean_PP-OCRv5_rec_mobile.onnx"
URL = f"https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/v3.10.0/onnx/PP-OCRv5/rec/{NAME}"
SHA256 = "cd6e2ea50f6943ca7271eb8c56a877a5a90720b7047fe9c41a2e541a25773c9b"
NOT_DOWNLOADED = f"모델을 받지 못했습니다. 브라우저로 받아 btp image-model --file <파일> 로 넣을 수 있습니다: {URL}"
MAX_SIZE = 64 * 1024 * 1024


def model_path() -> Path:
    from .native_host import state_dir  # native_host 가 server 를, server 가 이 파일을 부른다

    return state_dir() / NAME


def installed_model() -> Path | None:
    """받아 둔 모델. 내용이 정해 둔 것과 다르면 없는 것으로 본다."""
    try:
        path = model_path()
        return path if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == SHA256 else None
    except (ConfigError, OSError, RuntimeError):
        return None


def install_model(source: Path | None = None, transport: httpx.BaseTransport | None = None) -> Path:
    from .native_host import _write_private

    try:
        data = source.read_bytes() if source else _download(transport)
    except OSError:
        raise ConfigError("모델 파일을 읽지 못했습니다. 경로를 확인하세요.") from None
    except httpx.HTTPError:
        raise ConfigError(NOT_DOWNLOADED) from None
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ConfigError("모델 파일이 정해 둔 것과 다릅니다. 쓰지 않았습니다.")
    path = model_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_private(path, data)
    return path


def _download(transport: httpx.BaseTransport | None) -> bytes:
    url, data = URL, bytearray()
    # 회사 프록시를 쓰는 PC 가 있어 환경변수의 프록시는 따른다. 내용은 SHA-256 으로 확인한다.
    with httpx.Client(follow_redirects=False, timeout=60, transport=transport, trust_env=transport is None) as client:
        for _ in range(5):
            with client.stream("GET", url) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers["location"])
                    if urlsplit(url).scheme != "https":
                        break
                    continue
                if response.status_code != 200:
                    break
                for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) > MAX_SIZE:
                        raise ConfigError("모델 파일이 너무 큽니다.")
                return bytes(data)
    raise ConfigError(NOT_DOWNLOADED)
