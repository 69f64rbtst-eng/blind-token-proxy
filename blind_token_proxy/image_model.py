"""rapidocr 의 한국어 글자 모델. 패키지에는 중국어·영어·숫자 모델만 들어 있어 따로 넣는다.

사람이 btp image-model 을 실행할 때만 받거나(--from 이면 네트워크 없이 파일에서) 넣는다. 사진은 어디로도 나가지 않는다.
어디서 왔든 크기와 SHA-256 이 아래 값과 맞을 때만 쓴다. 이름·해시·크기는 여기에만 적는다.
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import stat
import sys
import time
from collections.abc import Iterable, Iterator
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urljoin, urlsplit

import httpx

from .keys import ConfigError
from .netguard import SSRFBlocked, ValidatedTarget, _normalize_host, build_pinned_request, create_client, validate_target

NAME = "korean_PP-OCRv5_rec_mobile.onnx"
SHA256 = "cd6e2ea50f6943ca7271eb8c56a877a5a90720b7047fe9c41a2e541a25773c9b"
MAX_SIZE = 64 * 1024 * 1024
# 모델을 올려 둔 릴리스. 모델이 바뀔 때만 고친다. 프로그램 버전을 따라가지 않는다.
URL = f"https://github.com/69f64rbtst-eng/blind-token-proxy/releases/download/v0.4.2/{NAME}"
LEGACY_HOST = "modelscope.cn"
LEGACY_URL = f"https://www.{LEGACY_HOST}/models/RapidAI/RapidOCR/resolve/v3.10.0/onnx/PP-OCRv5/rec/{NAME}"
URL_VARIABLE = "BTP_IMAGE_MODEL_URL"
MAX_REDIRECTS = 5
CHUNK = 1024 * 1024
MANUAL = ("다른 곳에서 받은 파일은 btp image-model --from <파일> 로 넣을 수 있습니다."
          " 필요한 파일과 SHA-256 은 btp image-model --print-info 로 봅니다.")

# httpx 는 주소를 질의 문자열까지 로그에 적는다.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


class Unavailable(ConfigError):
    """받을 곳에 닿지 못했거나 파일이 없다. 내용이 틀린 것과는 다르다."""


def model_path() -> Path:
    from .native_host import state_dir  # native_host 가 server 를, server 가 이 파일을 부른다

    return state_dir() / NAME


def check_model() -> bool | None:
    """넣어 둔 모델의 SHA-256 을 다시 계산한다. 없으면 None, 다르거나 읽지 못하면 False."""
    path = model_path()
    if not os.path.lexists(path):
        return None
    try:
        if not path.is_file() or path.stat().st_size > MAX_SIZE:
            return False
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest() == SHA256
    except OSError:
        return False


def installed_model() -> Path | None:
    """넣어 둔 모델. 내용이 정해 둔 것과 다르면 없는 것으로 본다."""
    try:
        return model_path() if check_model() else None
    except (ConfigError, OSError, RuntimeError):
        return None


def info() -> str:
    command = f'btp image-model --from "{Path("Downloads") / NAME}"'
    return "\n".join((
        f"파일 이름: {NAME}", f"SHA-256: {SHA256}", f"크기 상한: {MAX_SIZE:,}바이트", f"저장 위치: {model_path()}",
        f"기본으로 받는 곳: {URL}",
        "출처: PaddleOCR PP-OCRv5 한국어 인식 모델(https://github.com/PaddlePaddle/PaddleOCR),"
        " ONNX 변환본은 RapidOCR(https://github.com/RapidAI/RapidOCR)",
        "라이선스: Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0)",
        f"직접 넣기(네트워크를 쓰지 않음): {command}",
    ))


def import_model(source: Path) -> Path:
    """이 PC 에 있는 파일을 넣는다. 네트워크를 쓰지 않는다."""
    return _install(_read_file(source))


def download_model(url: str | None = None, legacy: bool = False, transport: httpx.BaseTransport | None = None) -> Path:
    """url(없으면 GitHub Release)에서 받는다. legacy 일 때만, 거기서 받지 못하면 modelscope.cn 으로 간다."""
    try:
        return _install(_download(url or URL, legacy, transport))
    except Unavailable as e:
        if not legacy:
            raise
        print(f"{e}\n--allow-legacy-cdn 에 따라 {safe_url(LEGACY_URL)} 에서 받습니다.", file=sys.stderr)
    return _install(_download(LEGACY_URL, legacy, transport))


def safe_url(url: str) -> str:
    """화면과 로그에 적어도 되는 주소. 로그인 정보·포트·질의·조각은 뺀다."""
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        host = None
    if not host:
        return "(올바르지 않은 주소)"
    # 비밀번호에 / 가 있으면 뒷부분이 경로로 읽힌다.
    path = "/…" if "@" in parts.path else parts.path
    return re.sub(r"[^\x21-\x7e…]", "?", f"{parts.scheme}://{host}{path}")


def _install(chunks: Iterable[bytes]) -> Path:
    """같은 폴더의 임시 파일에 쓰면서 크기와 해시를 재고, 맞을 때만 한 번에 바꿔 끼운다."""
    path = model_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _sweep(path.parent)
        temporary = NamedTemporaryFile(dir=path.parent, prefix=f"{NAME}.", suffix=".tmp", delete=False)
    except OSError:
        raise ConfigError(f"저장할 폴더에 쓰지 못했습니다: {path.parent}") from None
    try:
        size, digest = 0, hashlib.sha256()
        with temporary:
            for chunk in chunks:
                size += len(chunk)
                if size > MAX_SIZE:
                    raise ConfigError(f"모델 파일이 상한({MAX_SIZE:,}바이트)보다 큽니다. 쓰지 않았습니다.")
                digest.update(chunk)
                temporary.write(chunk)
        if digest.hexdigest() != SHA256:
            raise ConfigError(f"모델 파일의 SHA-256 이 정해 둔 것과 다릅니다. 쓰지 않았습니다. {MANUAL}")
        os.replace(temporary.name, path)
    except BaseException as e:  # Ctrl+C 도 포함한다
        with suppress(OSError):
            os.unlink(temporary.name)
        if isinstance(e, OSError):
            raise ConfigError("모델 파일을 저장하지 못했습니다. 디스크 공간을 확인하고, 서버를 끈 뒤 다시 해 보세요.") from None
        raise
    return path


def _sweep(folder: Path) -> None:
    """강제 종료로 남은 임시 파일을 지운다. 지금 받고 있는 것일 수 있어 한 시간이 지난 것만."""
    for old in folder.glob(f"{NAME}.*.tmp"):
        with suppress(OSError):
            if time.time() - old.stat().st_mtime > 3600:
                old.unlink()


def _read_file(source: Path) -> Iterator[bytes]:
    if os.path.splitdrive(source)[0].startswith(("\\\\", "//")):
        raise ConfigError("네트워크 경로나 장치 경로는 쓸 수 없습니다. 이 PC 의 폴더로 복사한 뒤 넣으세요.")
    try:
        found = os.lstat(source)
        reparse = getattr(found, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        if reparse or not stat.S_ISREG(found.st_mode):
            raise ConfigError("일반 파일만 넣을 수 있습니다. 링크나 폴더가 아닌 원래 파일의 경로를 적으세요.")
        # 확인한 뒤 바뀌었어도 링크를 따라가거나 멈추지 않게 한다. Windows 에는 없는 값이다.
        extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with io.open(source, "rb", opener=lambda p, flags: os.open(p, flags | extra)) as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ConfigError("일반 파일만 넣을 수 있습니다.")
            while chunk := f.read(CHUNK):
                yield chunk
    except (OSError, ValueError):
        raise ConfigError("모델 파일을 읽지 못했습니다. 경로를 확인하세요.") from None


def _target(url: str, legacy: bool) -> ValidatedTarget:
    """https 이고, 이름이 가리키는 모든 IP 가 공개 주소일 때만 통과한다. 접속은 여기서 확인한 IP 로 한다."""
    try:
        parts = urlsplit(url)
        if not legacy and f".{_normalize_host(parts.hostname or '')}".endswith(f".{LEGACY_HOST}"):  # 이름을 찾아보기도 전에
            raise ConfigError(f"{LEGACY_HOST} 은 --allow-legacy-cdn 을 붙였을 때만 씁니다. {MANUAL}")
        return validate_target(url, [f"{parts.hostname}:{parts.port or 443}"], False, "http://127.0.0.1")
    except SSRFBlocked as e:
        if e.code == "DNS_FAILED":
            raise Unavailable(f"주소를 찾지 못했습니다: {safe_url(url)}. {MANUAL}") from None
        raise ConfigError(f"허용하지 않는 주소라 받지 않았습니다({e.code}): {safe_url(url)}."
                          f" 공개된 https 주소만 쓸 수 있습니다. {MANUAL}") from None
    except ValueError:
        raise ConfigError(f"주소가 올바르지 않습니다. {MANUAL}") from None


def _download(url: str, legacy: bool, transport: httpx.BaseTransport | None) -> Iterator[bytes]:
    with create_client(60, 10, transport) as client:
        for _ in range(MAX_REDIRECTS + 1):
            target = _target(url, legacy)
            try:
                response = client.send(build_pinned_request(
                    client, target, "GET", target.path_with_query, {"Accept-Encoding": "identity"}, None), stream=True)
            except (httpx.HTTPError, httpx.InvalidURL):
                raise Unavailable(f"접속하지 못했습니다: {safe_url(url)}. {MANUAL}") from None
            try:
                if response.has_redirect_location:
                    try:
                        url = urljoin(url, response.headers["location"])
                    except ValueError:
                        raise ConfigError(f"주소가 올바르지 않은 곳으로 보내 받지 않았습니다. {MANUAL}") from None
                    continue
                if response.status_code != 200:
                    missing = " 아직 올리지 않은 파일일 수 있습니다." if response.status_code == 404 else ""
                    raise Unavailable(f"모델을 받지 못했습니다(HTTP {response.status_code}): {safe_url(url)}.{missing} {MANUAL}")
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise ConfigError(f"압축된 답이라 받지 않았습니다: {safe_url(url)}. {MANUAL}")
                try:
                    yield from response.iter_bytes(CHUNK)
                except httpx.HTTPError:
                    raise Unavailable(f"받는 중에 끊겼습니다: {safe_url(url)}. {MANUAL}") from None
                return
            finally:
                response.close()
    raise ConfigError(f"다른 주소로 {MAX_REDIRECTS}번 넘게 보내 받지 않았습니다. {MANUAL}")
