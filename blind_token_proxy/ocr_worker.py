"""글자 인식만 하는 자식 프로그램. image_redact 가 사진 한 장마다 새로 띄우고, 끝나면 사라진다.

표준 입력으로 크기 한 줄과 RGB 바이트를 받고, 표준 출력으로 조각(글자와 네 꼭짓점)을 JSON 하나로 돌려준다.
사진도 글자도 파일에 쓰지 않는다. 네트워크는 시작할 때 막는다. 부모가 사라지면 함께 끝난다.
"""
from __future__ import annotations

import contextlib
import io
import json
import math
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

from .process_tree import exit_now, wait_for_exit_of

LARGE = 6_000_000  # 이보다 크면 시간 안에 읽지 못해 줄여서 읽는다. 사람에게 알린다
TILE, OVERLAP = 1800, 400  # 긴 스크린샷을 한 번에 줄여 읽으면 글자가 뭉개진다. 나눠서 읽는다
SMALL = 1_500_000  # 이보다 작은 사진은 두 배로 키워서도 읽는다
TINY = 24  # 상자 높이가 이보다 낮으면(글자 크기 20px 쯤) 두 배로 키워 한 번 더 읽는다
SURE = 0.85  # 한 줄이라도 이보다 자신 없게 읽었으면 한 번 더 읽는다
STROKE = 24  # 이웃한 점의 밝기가 이만큼 다르면 획으로 본다
FRAME = b"\nBTPOCR1 "  # 답의 머리. 뒤에 길이가 온다. 앞에 다른 출력이 끼어도 답을 찾을 수 있다
STAGE = "btp-ocr-stage"
_child: subprocess.Popen | None = None


def _quit_with_parent(pid: int) -> None:
    """부모가 어떻게 끝나든 따라 끝난다.

    stdin 을 읽으며 기다리면 안 된다. Windows 에서는 한 스레드가 파이프를 읽는 동안 같은 핸들을 만지는 모든 일이 멈추는데,
    numpy 같은 DLL 은 불러올 때 stdin 을 만진다. v0.4.0 은 그래서 늘 시간을 넘겼다.
    """
    wait_for_exit_of(pid)
    if _child is not None:
        with contextlib.suppress(OSError):
            _child.kill()
    exit_now(3)


def _stage(name: str) -> None:
    """어디까지 왔는지. 이름뿐이고 사진의 내용은 없다. btp image-selftest --verbose 에서만 켠다."""
    if os.environ.get("BTP_OCR_TRACE") == "1":
        with contextlib.suppress(OSError):
            os.write(2, f"\n{STAGE} {name}\n".encode())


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
    _stage("engine_loaded")
    out: list[dict[str, Any]] = []
    layer = 0  # 한 번 읽은 것끼리만 이어 붙인다. 겹쳐 읽은 같은 글자가 한 줄에 두 번 들어가지 않는다
    surest = 1.0

    def run(part: Any, x: int, y: int, scale: float) -> None:
        nonlocal layer, surest
        layer += 1
        found = engine(np.asarray(part)[:, :, ::-1])  # BGR 로 읽는다
        if found.boxes is None or found.txts is None:
            return
        surest = min(surest, *map(float, found.scores or (0.0,)))
        for quad, text in zip(found.boxes, found.txts, strict=True):
            out.append({"quad": [[float(px) / scale + x, float(py) / scale + y] for px, py in quad], "text": str(text), "layer": layer})

    parts = tiles(*image.size)
    for box in parts:
        run(image.crop(box), box[0], box[1], 1)
    _stage("first_read")
    if len(parts) > 1:  # 조각 경계에 걸린 긴 줄이나 세로 글이 있을 수 있다. 가로로 나누지 않았고 남은 획도 없으면 볼 것이 없다
        if any(box[0] for box in parts) or doubtful(image, out, surest, tiny=0):
            run(image, 0, 0, 1)
    elif image.width * image.height <= SMALL and (band := doubtful(image, out, surest)):
        top, bottom = band
        part = image.crop((0, top, image.width, bottom))
        run(part.resize((part.width * 2, part.height * 2), Image.Resampling.LANCZOS), 0, top, 2)
    return out


def doubtful(image: Any, found: list[dict[str, Any]], surest: float, tiny: float = TINY) -> tuple[int, int] | None:
    """두 배로 키워 다시 읽어야 할 세로 범위. 글자가 모두 크고 또렷하게 읽혔고 읽지 못한 획도 없을 때만 None 이다."""
    import numpy as np

    if not found or surest < SURE:
        return 0, image.height
    gray = np.asarray(image.convert("L")).astype(np.int16)
    edge = np.zeros(gray.shape, bool)
    edge[:, 1:] |= np.abs(np.diff(gray, axis=1)) > STROKE
    edge[1:] |= np.abs(np.diff(gray, axis=0)) > STROKE
    rows = set()
    for item in found:
        xs, ys = zip(*item["quad"], strict=True)
        left, right, top, bottom = max(0, int(min(xs)) - 4), int(max(xs)) + 5, max(0, int(min(ys)) - 4), int(max(ys)) + 5
        edge[top:bottom, left:right] = False
        (x0, y0), (x1, y1), (x2, y2), (x3, y3) = item["quad"]
        if min(math.dist((x0, y0), (x3, y3)), math.dist((x0, y0), (x1, y1))) < tiny:
            rows |= {top, min(bottom, image.height)}
    left_over = np.flatnonzero(edge.sum(axis=1) >= 2)  # 상자 밖에 남은 획. 못 본 글자일 수도, 그림일 수도 있다
    if left_over.size:
        rows |= {int(left_over[0]), int(left_over[-1]) + 1}
    if not rows:
        return None
    top, bottom = max(0, min(rows) - 24), min(image.height, max(rows) + 24)
    if bottom - top < 400:  # 너무 얇은 조각은 인식기가 안에서 크게 키워 오히려 느리다
        top = max(0, min(top, image.height - 400))
        bottom = min(image.height, max(bottom, top + 400))
    return top, bottom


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
    wanted, korean, parent = sys.argv[1], sys.argv[2] or None, int(sys.argv[3])
    _stage("worker_started")
    source, sink = sys.stdin.buffer, io.BufferedWriter(io.FileIO(os.dup(1), "w"))
    os.dup2(2, 1)  # 라이브러리가 print 한 것이 답에 섞이지 않게 한다
    _no_crash_dump()
    _no_network()
    threading.Thread(target=_quit_with_parent, args=(parent,), daemon=True).start()
    image = None
    if wanted != "probe":
        from PIL import Image

        width, height = (int(v) for v in source.readline(32).split())
        raw = source.read(width * height * 3)
        if len(raw) != width * height * 3:
            return 2
        image = Image.frombytes("RGB", (width, height), raw)
        del raw
    # 여기부터는 아무도 stdin 을 읽지 않는다. 라이브러리가 fd 0 을 만져도 빈 장치일 뿐이다.
    empty = os.open(os.devnull, os.O_RDONLY)
    os.dup2(empty, 0)
    os.close(empty)
    _stage("worker_ready")
    engines = probe(korean)
    _stage("probe_done")
    answer: dict[str, Any] = {"engines": engines}
    if image is not None:
        if wanted != "auto":
            engines = answer["engines"] = {k: v for k, v in engines.items() if k == wanted}
        scale = min(1.0, (LARGE / (image.width * image.height)) ** 0.5)
        answer["reduced"] = scale < 1
        if scale < 1:
            image = image.resize((max(1, round(image.width * scale)), max(1, round(image.height * scale))), Image.Resampling.LANCZOS)
        # 하나라도 실패하면 전체가 실패한다. 읽다 만 것을 다 읽은 것으로 보지 않는다.
        with ThreadPoolExecutor(1) as pool:
            other = None
            if "tesseract" in engines:
                path = find_tesseract()
                other = pool.submit(read_tesseract, image, path, tesseract_languages(path))  # type: ignore[arg-type]
            fragments = read_rapidocr(image, korean) if "rapidocr" in engines else []
            fragments += other.result() if other else []
        for f in fragments:
            f["quad"] = [[x * width / image.width, y * height / image.height] for x, y in f["quad"]]
        answer["fragments"] = fragments
        _stage("ocr_done")
    body = json.dumps(answer).encode()
    sink.write(FRAME + b"%d\n" % len(body) + body)
    sink.flush()
    _stage("json_sent")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:  # 예외 문장과 지역 변수에는 사진의 글자가 들어 있을 수 있다. 아무것도 적지 않는다
        code = 1
    exit_now(code)
