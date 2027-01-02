"""글자 인식만 하는 자식 프로그램. image_redact 가 사진 한 장마다 새로 띄우고, 끝나면 사라진다.

표준 입력으로 크기 한 줄과 RGB 바이트를 받고, 표준 출력으로 조각(글자와 네 꼭짓점)을 JSON 하나로 돌려준다.
사진도 글자도 파일에 쓰지 않는다. 네트워크는 시작할 때 막는다. 부모가 사라지면 함께 끝난다.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

LARGE = 6_000_000  # 이보다 크면 시간 안에 읽지 못해 줄여서 읽는다. 사람에게 알린다
TILE, OVERLAP = 1800, 400  # 긴 스크린샷을 한 번에 줄여 읽으면 글자가 뭉개진다. 나눠서 읽는다
SMALL = 1_500_000  # 이보다 작은 사진은 두 배로 키워서도 읽는다
_child: subprocess.Popen | None = None


def _quit_with_parent(source: Any) -> None:
    """부모는 답을 받을 때까지 입력을 열어 둔다. 닫혔다면 부모가 끝난 것이다."""
    with contextlib.suppress(OSError, ValueError):
        source.read(1)
    if _child is not None:
        with contextlib.suppress(OSError):
            _child.kill()
    os._exit(3)


def _no_network() -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise OSError("network disabled")

    socket.socket.connect = refuse  # type: ignore[method-assign]
    socket.socket.connect_ex = refuse  # type: ignore[method-assign]
    socket.create_connection = refuse  # type: ignore[assignment]
    socket.getaddrinfo = refuse  # type: ignore[assignment]


def _no_crash_dump() -> None:
    """죽을 때 남는 덤프에는 사진이 들어 있다."""
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x0002)
    else:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def tiles(width: int, height: int) -> list[tuple[int, int, int, int]]:
    def cuts(size: int) -> list[int]:
        if size <= TILE + OVERLAP:
            return [0]
        return [*range(0, size - TILE, TILE - OVERLAP), size - TILE]

    return [(x, y, min(width, x + TILE + OVERLAP) if width <= TILE + OVERLAP else x + TILE,
             min(height, y + TILE + OVERLAP) if height <= TILE + OVERLAP else y + TILE)
            for y in cuts(height) for x in cuts(width)]


def read_rapidocr(image: Any, korean: str | None) -> list[dict[str, Any]]:
    import numpy as np
    from PIL import Image
    from rapidocr import RapidOCR

    params: dict[str, Any] = {"Global.log_level": "critical", "Global.text_score": 0.3}
    if korean:
        from rapidocr import LangRec, OCRVersion

        params |= {"Rec.model_path": korean, "Rec.lang_type": LangRec.KOREAN, "Rec.ocr_version": OCRVersion.PPOCRV5}
    engine = RapidOCR(params=params)
    out = []

    layer = 0  # 한 번 읽은 것끼리만 이어 붙인다. 겹쳐 읽은 같은 글자가 한 줄에 두 번 들어가지 않는다

    def run(part: Any, x: int, y: int, scale: float) -> None:
        nonlocal layer
        layer += 1
        found = engine(np.asarray(part)[:, :, ::-1])  # BGR 로 읽는다
        if found.boxes is None or found.txts is None:
            return
        for quad, text in zip(found.boxes, found.txts, strict=True):
            out.append({"quad": [[float(px) / scale + x, float(py) / scale + y] for px, py in quad], "text": str(text), "layer": layer})

    parts = tiles(*image.size)
    for box in parts:
        run(image.crop(box), box[0], box[1], 1)
    if len(parts) > 1:  # 조각 하나보다 큰 글자도 있다
        run(image, 0, 0, 1)
    elif image.width * image.height <= SMALL:
        run(image.resize((image.width * 2, image.height * 2), Image.Resampling.LANCZOS), 0, 0, 2)
    return out


def find_tesseract() -> str | None:
    places = [Path(os.environ.get(name, "")) / "Tesseract-OCR" / "tesseract.exe"
              for name in ("ProgramFiles", "LOCALAPPDATA") if os.environ.get(name)]
    return shutil.which("tesseract") or next((str(p) for p in places if p.is_file()), None)


def _tesseract(path: str, arguments: list[str], data: bytes = b"") -> bytes:
    global _child
    _child = subprocess.Popen([path, *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    out, _ = _child.communicate(data)
    if _child.returncode:
        raise RuntimeError("tesseract failed")
    return out


def tesseract_languages(path: str) -> set[str]:
    return set(re.findall(r"^(kor|eng)\s*$", _tesseract(path, ["--list-langs"]).decode("utf-8", "replace"), re.M))


def read_tesseract(image: Any, path: str, languages: set[str]) -> list[dict[str, Any]]:
    header = f"P6 {image.width} {image.height} 255\n".encode()
    table = _tesseract(path, ["stdin", "stdout", "-l", "+".join(sorted(languages, reverse=True)), "--psm", "11", "--dpi", "150",
                              "-c", "tessedit_create_tsv=1"], header + image.tobytes())
    out = []
    for line in table.decode("utf-8", "replace").splitlines()[1:]:
        cell = line.split("\t")
        if len(cell) == 12 and cell[0] == "5" and cell[11].strip():
            x, y, w, h = (int(v) for v in cell[6:10])
            out.append({"quad": [[x, y], [x + w, y], [x + w, y + h], [x, y + h]], "text": cell[11], "layer": 0})
    return out


def probe(korean: str | None) -> dict[str, Any]:
    """무엇이 깔려 있는지. 사진 없이도 부를 수 있다."""
    from importlib.util import find_spec

    engines = {}
    if all(find_spec(name) for name in ("rapidocr", "onnxruntime", "numpy")):
        engines["rapidocr"] = bool(korean)
    path = find_tesseract()
    if path and (languages := tesseract_languages(path)):
        engines["tesseract"] = "kor" in languages
    return engines


def main() -> int:
    wanted, korean = sys.argv[1], sys.argv[2] or None
    source, sink = sys.stdin.buffer, io.BufferedWriter(io.FileIO(os.dup(1), "w"))
    os.dup2(2, 1)  # 라이브러리가 print 한 것이 답에 섞이지 않게 한다
    _no_crash_dump()
    _no_network()
    image = None
    if wanted != "probe":
        from PIL import Image

        width, height = (int(v) for v in source.readline(32).split())
        raw = source.read(width * height * 3)
        if len(raw) != width * height * 3:
            return 2
        image = Image.frombytes("RGB", (width, height), raw)
        del raw
    threading.Thread(target=_quit_with_parent, args=(source,), daemon=True).start()
    engines = probe(korean)
    answer: dict[str, Any] = {"engines": engines}
    if image is not None:
        if wanted != "auto":
            engines = answer["engines"] = {k: v for k, v in engines.items() if k == wanted}
        scale = min(1.0, (LARGE / (image.width * image.height)) ** 0.5)
        answer["reduced"] = scale < 1
        if scale < 1:
            image = image.resize((max(1, round(image.width * scale)), max(1, round(image.height * scale))), Image.Resampling.LANCZOS)
        with ThreadPoolExecutor(2) as pool:  # 하나라도 실패하면 전체가 실패한다. 읽다 만 것을 다 읽은 것으로 보지 않는다
            jobs = []
            if "tesseract" in engines:
                path = find_tesseract()
                jobs.append(pool.submit(read_tesseract, image, path, tesseract_languages(path)))  # type: ignore[arg-type]
            if "rapidocr" in engines:
                jobs.append(pool.submit(read_rapidocr, image, korean))
            fragments = [f for job in jobs for f in job.result()]
        for f in fragments:
            f["quad"] = [[x * width / image.width, y * height / image.height] for x, y in f["quad"]]
        answer["fragments"] = fragments
    sink.write(json.dumps(answer).encode())
    sink.close()
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:  # 예외 문장과 지역 변수에는 사진의 글자가 들어 있을 수 있다. 아무것도 적지 않는다
        code = 1
    os._exit(code)
