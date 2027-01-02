"""사진 속 개인정보를 이 컴퓨터 안에서 찾아 덮는다.

받은 사진은 검사 → 흰 바탕 RGB → 글자 인식(자식 프로그램) → 단색으로 덮기 → 새 PNG 순서로만 지나간다.
새 PNG 는 픽셀만으로 다시 만들어 위치 정보·썸네일·설명 같은 덧붙은 것이 따라오지 않는다.
사진과 읽은 글자는 메모리에만 둔다. 예외에는 정해진 코드만 담는다.
글자를 읽지 못했으면 '개인정보 없음' 이 아니라 오류다.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from . import detector
from .fpt import luhn_valid
from .ocr_worker import FRAME, STAGE
from .process_tree import Job, kill_tree

COVER = (0x11, 0x11, 0x11)
LOCKED = frozenset({"rrn", "card"})  # 화면에서 지우려면 한 번 더 확인한다
MAX_BOXES = 300
MAX_FRAGMENTS = 4_000
MAX_ANSWER = 16 * 1024 * 1024
SLOT_WAIT_SECONDS = 4.0


class ImageError(Exception):
    """받을 수 없거나 처리하지 못한 사진. 코드 말고는 아무것도 담지 않는다."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


@dataclass(frozen=True)
class Fragment:
    """인식기가 돌려준 글자 한 조각과 네 꼭짓점(왼쪽 위부터 시계 방향)."""

    text: str
    quad: tuple[tuple[float, float], ...]
    layer: int = 0  # 몇 번째로 읽은 것인가. 같은 층끼리만 이어 붙인다

    def __repr__(self) -> str:  # 기록이나 시험 출력에 글자가 나오지 않게
        return f"Fragment({len(self.text)}자)"


@dataclass(frozen=True)
class Box:
    x: int
    y: int
    w: int
    h: int
    type: str

    def public(self) -> dict[str, Any]:
        return {"x": self.x, "y": self.y, "w": self.w, "h": self.h, "type": self.type, "locked": self.type in LOCKED}


@dataclass(frozen=True)
class Reading:
    fragments: list[Fragment]
    engines: dict[str, bool]  # 인식기 이름 → 한글을 읽을 수 있는가
    reduced: bool = False  # 너무 커서 줄여 읽었는가


class Ocr(Protocol):
    def read(self, size: tuple[int, int], rgb: bytes) -> Reading: ...


# ---- 1. 받은 사진 검사 ----


def sniff(data: bytes) -> str | None:
    """확장자나 Content-Type 이 아니라 앞부분 바이트로 본 종류."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def _pillow() -> Any:
    try:
        import PIL.Image
        import PIL.ImageDraw
        import PIL.ImageOps
    except ImportError:
        raise ImageError(503, "IMAGE_NOT_INSTALLED") from None
    return PIL


def flatten(data: bytes, max_bytes: int, max_pixels: int) -> tuple[tuple[int, int], bytes]:
    """검사를 통과한 사진의 크기와 RGB 바이트. 픽셀을 풀기 전에 크기와 장수를 먼저 본다."""
    if len(data) > max_bytes:
        raise ImageError(413, "TOO_LARGE")
    kind = sniff(data)
    if kind is None:
        raise ImageError(415, "UNSUPPORTED_IMAGE")
    PIL = _pillow()
    PIL.Image.MAX_IMAGE_PIXELS = max_pixels
    warnings.filterwarnings("error", category=PIL.Image.DecompressionBombWarning)
    try:
        with PIL.Image.open(io.BytesIO(data), formats=[kind]) as image:  # 여기까지는 머리말만 읽는다
            if image.width * image.height > max_pixels:
                raise ImageError(413, "TOO_MANY_PIXELS")
            # 휴대폰 JPEG(MPO)의 둘째 장은 보조 사진이다. 첫 장의 픽셀만 쓰므로 남지 않는다.
            if kind != "JPEG" and getattr(image, "n_frames", 1) > 1:
                raise ImageError(422, "ANIMATED_IMAGE")
            image.load()
            return _rgb(PIL, PIL.ImageOps.exif_transpose(image))
    except ImageError:
        raise
    except (PIL.Image.DecompressionBombError, PIL.Image.DecompressionBombWarning):
        raise ImageError(413, "TOO_MANY_PIXELS") from None
    except MemoryError:
        raise ImageError(413, "TOO_LARGE") from None
    except Exception:  # Pillow 의 예외에는 파일 내용이 섞일 수 있다
        raise ImageError(422, "UNREADABLE_IMAGE") from None


def _rgb(PIL: Any, image: Any) -> tuple[tuple[int, int], bytes]:
    if image.mode.startswith("I"):  # 16비트 흑백. 그냥 바꾸면 모두 하얗게 된다
        image = image.convert("I").point(lambda v: v / 256).convert("L")
    if "A" in image.getbands() or "a" in image.getbands() or "transparency" in image.info:
        image = image.convert("RGBA")
        paper = PIL.Image.new("RGB", image.size, (255, 255, 255))
        paper.paste(image, mask=image.getchannel("A"))  # 투명한 곳 아래 숨은 픽셀은 흰색이 된다
        image = paper
    elif image.mode != "RGB":
        image = image.convert("RGB")
    return image.size, image.tobytes()


# ---- 2. 글자 조각 잇기와 찾기 ----


@dataclass(frozen=True)
class _Placed:
    fragment: Fragment
    angle: float
    height: float
    center: tuple[float, float]
    half: float  # 글줄 방향 길이의 절반


def _place(f: Fragment) -> _Placed:
    (x0, y0), (x1, y1), (x2, y2), (x3, y3) = f.quad
    return _Placed(f, math.atan2(y1 - y0 + y2 - y3, x1 - x0 + x2 - x3), (math.dist(f.quad[0], f.quad[3]) + math.dist(f.quad[1], f.quad[2])) / 2,
                   ((x0 + x1 + x2 + x3) / 4, (y0 + y1 + y2 + y3) / 4), (math.dist(f.quad[0], f.quad[1]) + math.dist(f.quad[3], f.quad[2])) / 4)


def _same_line(a: _Placed, b: _Placed) -> bool:
    turn = abs((a.angle - b.angle + math.pi) % (2 * math.pi) - math.pi)
    low, high = sorted((a.height, b.height))
    # 짧은 조각은 기울기를 믿기 어려워 긴 쪽의 방향으로 잰다.
    angle = (a if a.half >= b.half else b).angle
    dx, dy = b.center[0] - a.center[0], b.center[1] - a.center[1]
    along = abs(dx * math.cos(angle) + dy * math.sin(angle))
    across = abs(dy * math.cos(angle) - dx * math.sin(angle))
    return a.fragment.layer == b.fragment.layer and turn < 0.35 and high <= 2.2 * max(low, 1) and across < 0.6 * high and along - a.half - b.half < 3 * high


def lines(fragments: Sequence[Fragment]) -> list[list[Fragment]]:
    """같은 줄에 나란히 놓인 조각을 읽는 순서로 묶는다."""
    placed = sorted((_place(f) for f in fragments), key=lambda p: p.center[1])
    group = list(range(len(placed)))

    def root(i: int) -> int:
        while group[i] != i:
            group[i] = group[group[i]]
            i = group[i]
        return i

    for i, a in enumerate(placed):
        for j in range(i + 1, len(placed)):
            if placed[j].center[1] - a.center[1] > 4 * (a.half + placed[j].half) + 4 * a.height:
                continue
            if _same_line(a, placed[j]):
                group[root(j)] = root(i)
    found: dict[int, list[_Placed]] = {}
    for i, p in enumerate(placed):
        found.setdefault(root(i), []).append(p)
    out = []
    for members in found.values():
        angle = max(members, key=lambda p: p.half).angle
        members.sort(key=lambda p: p.center[0] * math.cos(angle) + p.center[1] * math.sin(angle) - p.half)
        out.append([p.fragment for p in members])
    return out


_LOOKALIKE = str.maketrans("OoQDIl|!SsBZz", "0000111155822")
_DIGITISH = re.compile(r"[0-9OoQDIl|!SsBZz][0-9OoQDIl|!SsBZz \-./()]{6,}[0-9OoQDIl|!SsBZz]")
_MASKED_RRN = re.compile(r"(?<!\d)\d{6} ?- ?[1-8][*xX●•○✱＊]{2,6}")
_LONG = re.compile(r"\d(?:[ \-./]{0,3}\d){8,}")
_GROUPS = re.compile(r"(?<![\d,.])\d{2,6}(?:[\-.]{1,2}\d{1,7}){1,3}(?![\d,])")  # 숫자 몇 개가 빠진 채 읽힌 번호
_DATE = re.compile(r"(?<!\d)20\d\d[\-./]\d{1,2}[\-./]\d{1,2}(?!\d)")


def _digits_from_lookalikes(text: str) -> str:
    """숫자 사이에 낀 O·l·S 는 잘못 읽은 숫자로 본다. 길이는 그대로다."""
    def fix(m: re.Match[str]) -> str:
        part = m[0]
        return part.translate(_LOOKALIKE) if sum(c.isdigit() for c in part) * 2 >= sum(c.isalnum() for c in part) else part

    return _DIGITISH.sub(fix, text)


def _sensitive(text: str) -> list[tuple[int, int, str]]:
    """사진에서는 글보다 넓게 본다. 잘못 덮은 상자는 사람이 화면에서 지울 수 있지만 놓친 것은 보이지 않는다."""
    text = _digits_from_lookalikes(text)
    out = [(*m.span(), "rrn") for m in _MASKED_RRN.finditer(text)]
    try:
        out += [(f.start, f.end, f.type) for f in detector.detect(text)]
    except detector.Unsupported:
        out.append((0, len(text), "num"))
    dated = _DATE.sub(lambda m: "x" * len(m[0]), text)  # 날짜 옆의 시각까지 긴 번호로 보지 않는다
    grouped = [m for m in _GROUPS.finditer(dated) if "-" in m[0] and sum(c.isdigit() for c in m[0]) >= 7]
    for m in [*_LONG.finditer(dated), *grouped]:  # 띄어쓰기가 사라져 다른 숫자와 붙어 버린 번호
        if any(s <= m.start() and m.end() <= e for s, e, _ in out):
            continue
        digits = re.sub(r"\D", "", m[0])
        card = any(digits[i] in "3456" and luhn_valid(digits[i:i + 16]) for i in range(len(digits) - 15))
        out.append((*m.span(), "card" if card else "num"))
    return out


def find_boxes(fragments: Sequence[Fragment], size: tuple[int, int]) -> list[Box]:
    """개인정보가 걸친 조각을 통째로 덮는 상자. 조각 안에서 몇 번째 글자가 어디인지는 어림하지 않는다."""
    if len(fragments) > MAX_FRAGMENTS:
        raise ImageError(422, "TOO_MANY_ITEMS")
    boxes: dict[tuple[int, int, int, int], str] = {}
    for line in lines([f for f in fragments if f.text.strip()]):
        for joint in ("", " "):  # 쪼개진 번호는 붙여야, 떨어진 번호는 띄워야 보인다
            text, spans = "", []
            for f in line:
                spans.append((len(text), len(text) + len(f.text)))
                text += f.text + joint
            for at in range(0, max(len(text), 1), detector.MAX_TEXT // 2):
                for start, end, kind in _sensitive(text[at:at + detector.MAX_TEXT]):
                    hit = [f for f, (s, e) in zip(line, spans, strict=True) if s < end + at and start + at < e]
                    place = _cover([p for f in hit for p in f.quad], min(_place(f).height for f in hit), size)
                    if place and (place not in boxes or kind in LOCKED):
                        boxes[place] = kind
    # 여러 번 읽어 생긴 거의 같은 상자는 둘을 모두 덮는 하나로 합친다. 잠긴 종류가 섞였으면 잠근다.
    kept: list[Box] = []
    for (x, y, w, h), kind in sorted(boxes.items(), key=lambda b: -b[0][2] * b[0][3]):
        for i, k in enumerate(kept):
            shared = (min(x + w, k.x + k.w) - max(x, k.x), min(y + h, k.y + k.h) - max(y, k.y))
            if min(shared) > 0 and shared[0] * shared[1] >= 0.8 * w * h:
                left, top = min(x, k.x), min(y, k.y)
                kept[i] = Box(left, top, max(x + w, k.x + k.w) - left, max(y + h, k.y + k.h) - top,
                              kind if kind in LOCKED else k.type)
                break
        else:
            kept.append(Box(x, y, w, h, kind))
    if len(kept) > MAX_BOXES:
        raise ImageError(422, "TOO_MANY_ITEMS")
    return sorted(kept, key=lambda b: (b.y, b.x))


def _cover(points: list[tuple[float, float]], height: float, size: tuple[int, int]) -> tuple[int, int, int, int] | None:
    pad = max(6, math.ceil(height * 0.12))
    left = max(0, math.floor(min(x for x, _ in points)) - pad)
    top = max(0, math.floor(min(y for _, y in points)) - pad)
    right = min(size[0], math.ceil(max(x for x, _ in points)) + pad)
    bottom = min(size[1], math.ceil(max(y for _, y in points)) + pad)
    return (left, top, right - left, bottom - top) if left < right and top < bottom else None


# ---- 3. 덮고 새로 만들기 ----


def render(size: tuple[int, int], rgb: bytes, boxes: Sequence[Box]) -> bytes:
    """상자를 픽셀에 직접 칠한 뒤, 픽셀만으로 새 PNG 를 만든다."""
    PIL = _pillow()
    image = PIL.Image.frombytes("RGB", size, rgb)
    draw = PIL.ImageDraw.Draw(image)
    for b in boxes:
        draw.rectangle((b.x, b.y, b.x + b.w - 1, b.y + b.h - 1), fill=COVER)
    clean = PIL.Image.frombytes("RGB", size, image.tobytes())
    out = io.BytesIO()
    clean.save(out, "PNG", compress_level=4)
    png = out.getvalue()
    if png_chunks(png) - {b"IHDR", b"IDAT", b"IEND"}:
        raise ImageError(502, "PROXY_FAIL_CLOSED")
    return png


def png_chunks(png: bytes) -> set[bytes]:
    at, names = 8, set()
    while at + 8 <= len(png):
        names.add(png[at + 4:at + 8])
        at += 12 + int.from_bytes(png[at:at + 4], "big")
    return names


def encode_meta(meta: dict[str, Any]) -> str:
    """헤더에 그대로 넣을 수 있는 글자(A-Z a-z 0-9 - _)만 나온다."""
    return base64.urlsafe_b64encode(json.dumps(meta, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")


class ImageRedactor:
    def __init__(self, ocr: Ocr, max_bytes: int, max_pixels: int):
        self._ocr, self.max_bytes, self._max_pixels = ocr, max_bytes, max_pixels

    def redact(self, data: bytes) -> tuple[bytes, dict[str, Any]]:
        size, rgb = flatten(data, self.max_bytes, self._max_pixels)
        reading = self._ocr.read(size, rgb)
        boxes = find_boxes(reading.fragments, size)
        meta = {
            "width": size[0], "height": size[1], "boxes": [b.public() for b in boxes], "metadata_removed": True,
            "ocr": {"status": "ok", "engines": sorted(reading.engines), "korean": any(reading.engines.values()),
                    "reduced": reading.reduced},
        }
        return render(size, rgb, boxes), meta


# ---- 4. 글자 인식 자식 프로그램 ----

_KEEP_ENV = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "PATHEXT", "ProgramFiles", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
             "TEMP", "TMP", "TESSDATA_PREFIX", "NUMBER_OF_PROCESSORS", "LD_LIBRARY_PATH")


class SubprocessOcr:
    """사진 한 장마다 자식 프로그램을 새로 띄운다. 동시에 띄우는 수를 제한하고, 시간이 넘으면 통째로 끝낸다."""

    def __init__(self, timeout: float, concurrency: int = 1, engine: str = "auto", korean_model: Path | None = None,
                 command: Sequence[str] | None = None, trace: Callable[[str], None] | None = None):
        self._timeout, self._engine, self._korean = timeout, engine, korean_model
        self._slots = threading.BoundedSemaphore(concurrency)
        self._command = command
        self.trace = trace

    def _arguments(self, engine: str) -> list[str]:
        if self._command:
            return list(self._command)
        korean = str(self._korean) if self._korean and self._korean.is_file() else ""
        return [sys.executable, "-m", "blind_token_proxy.ocr_worker", engine, korean, str(os.getpid())]

    def probe(self) -> dict[str, bool]:
        return self._run("probe", []).engines

    def read(self, size: tuple[int, int], rgb: bytes) -> Reading:
        if not self._slots.acquire(timeout=SLOT_WAIT_SECONDS):
            raise ImageError(503, "OCR_BUSY")
        try:
            reading = self._run(self._engine, [f"{size[0]} {size[1]}\n".encode(), rgb])
        finally:
            self._slots.release()
        if not reading.engines:
            raise ImageError(503, "OCR_NOT_INSTALLED")
        return reading

    def _run(self, engine: str, parts: list[bytes]) -> Reading:
        env = {k: os.environ[k] for k in _KEEP_ENV if k in os.environ} | {
            "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1",
            "OMP_THREAD_LIMIT": "1",  # tesseract 는 CPU 가 바쁠 때 스레드끼리 헛돌며 수십 배 느려진다
            "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
        } | ({"BTP_OCR_TRACE": "1"} if self.trace else {})
        stage = self.trace or (lambda _: None)
        options: dict[str, Any] = {"start_new_session": True}
        if sys.platform == "win32":
            options = {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
        deadline = time.monotonic() + self._timeout
        try:
            process = subprocess.Popen(self._arguments(engine), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=env, **options)
        except OSError:
            raise ImageError(503, "OCR_FAILED") from None
        job = Job(process)
        stage("spawn")
        answer = _Answer()
        ended = threading.Event()  # 답이 다 왔거나, 더 올 것이 없다

        def write() -> None:
            with contextlib.suppress(OSError, ValueError):
                for part in parts:
                    process.stdin.write(part)
                process.stdin.close()
                stage("stdin_sent")

        def collect() -> None:
            with contextlib.suppress(OSError, ValueError):
                while (chunk := process.stdout.read1(65536)) and not answer.feed(chunk):
                    pass
            ended.set()
            with contextlib.suppress(OSError, ValueError):
                while process.stdout.read1(65536):
                    pass

        def discard() -> None:  # 글자가 섞일 수 있어 기록하지 않고 버린다. 읽지 않으면 파이프가 차서 멈춘다
            tail = b""
            with contextlib.suppress(OSError, ValueError):
                while chunk := process.stderr.read1(65536):
                    if self.trace:  # 정해 둔 이름과 똑같은 줄만 알아본다
                        *whole, tail = (tail[-200:] + chunk).split(b"\n")
                        for name in whole:
                            if name in _STAGES:
                                stage(_STAGES[name])

        # 셋을 따로 돌려야 한쪽 파이프가 가득 차도 서로 기다리다 멈추지 않는다.
        threads = [threading.Thread(target=t, name="btp-ocr", daemon=True) for t in (write, collect, discard)]
        try:
            for t in threads:
                t.start()
            while not ended.wait(0.1):
                if time.monotonic() >= deadline:
                    raise ImageError(503, "OCR_TIMEOUT")
                if process.poll() is not None:  # 자식은 끝났는데 손자가 파이프를 쥐고 있으면 끝 표시가 오지 않는다
                    ended.wait(1)
                    break
            if answer.body is None:
                raise ImageError(503, "OCR_FAILED")
            stage("answer_received")
            with contextlib.suppress(subprocess.TimeoutExpired):  # 답은 이미 받았다. 스스로 끝나지 않으면 끝낸다
                process.wait(1)
            return _parse(answer.body)
        finally:
            kill_tree(process)
            job.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(5)
            for t in threads:
                t.join(1)
            for pipe, t in zip((process.stdin, process.stdout, process.stderr), threads, strict=True):
                if not t.is_alive():  # 아직 읽고 있는 파이프를 닫으면 여기서 멈춘다
                    with contextlib.suppress(OSError, ValueError):
                        pipe.close()
            stage("process_ended")


_STAGES = {f"{STAGE} {n}".encode(): n for n in (
    "worker_started", "worker_ready", "probe_done", "engine_loaded", "first_read", "ocr_done", "json_sent")}


class _Answer:
    """머리(FRAME)와 길이를 보고 답 하나를 떼어 낸다. 앞뒤에 다른 출력이 끼어도 답은 깨지지 않는다."""

    def __init__(self) -> None:
        self._data, self._looked = bytearray(), 0
        self.body: bytes | None = None

    def feed(self, chunk: bytes) -> bool:
        """더 읽을 것이 없으면 True. 그때 body 가 None 이면 답이 잘못된 것이다."""
        self._data += chunk
        at = self._data.find(FRAME, self._looked)
        if at < 0:
            self._looked = max(0, len(self._data) - len(FRAME))
            return len(self._data) > MAX_ANSWER
        start = at + len(FRAME)
        end = self._data.find(b"\n", start, start + 12)
        if end < 0:
            return len(self._data) >= start + 12
        size = bytes(self._data[start:end])
        if not size.isdigit() or int(size) > MAX_ANSWER:
            return True
        if len(self._data) < end + 1 + int(size):
            return False
        self.body = bytes(self._data[end + 1:end + 1 + int(size)])
        return True


def _parse(answer: bytes) -> Reading:
    try:
        data = json.loads(answer)
        engines = {str(k): v is True for k, v in data["engines"].items() if k in ("rapidocr", "tesseract", "stub")}
        rows = []
        for item in data.get("fragments", []):
            quad = tuple((float(x), float(y)) for x, y in item["quad"])
            if len(quad) != 4 or not all(math.isfinite(v) for p in quad for v in p) or not isinstance(item["text"], str):
                raise ValueError
            rows.append(Fragment(item["text"], quad, int(item.get("layer", 0))))
        return Reading(rows, engines, data.get("reduced") is True)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise ImageError(503, "OCR_FAILED") from None
