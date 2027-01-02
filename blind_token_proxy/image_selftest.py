"""btp image-selftest. 서버가 쓰는 것과 같은 길로 가짜 번호 사진을 읽혀, 이 컴퓨터에서 정말 되는지 확인한다.

내보내는 것은 단계 이름, 걸린 시간, 프로세스 번호와 이름뿐이다.
"""
from __future__ import annotations

import io
import sys
import time

from .config import Settings
from .image_model import installed_model
from .image_redact import COVER, ImageError, ImageRedactor, SubprocessOcr
from .process_tree import children_seen, processes

NUMBER = "010-1234-5678"  # 가짜 번호
SIZE, PLACE = (900, 1280), (60, 300)


def sample() -> tuple[bytes, tuple[int, int, int, int]]:
    """가짜 번호를 그린 PNG 와 번호가 있는 자리."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        raise ImageError(503, "IMAGE_NOT_INSTALLED") from None
    image = Image.new("RGB", SIZE, "white")
    draw, font = ImageDraw.Draw(image), ImageFont.load_default(28)
    draw.text(PLACE, NUMBER, font=font, fill="black")
    draw.text((60, 500), "hello world", font=font, fill="black")
    out = io.BytesIO()
    image.save(out, "PNG")
    return out.getvalue(), tuple(map(int, draw.textbbox(PLACE, NUMBER, font=font)))  # type: ignore[return-value]


def _covered(png: bytes, place: tuple[int, int, int, int]) -> bool:
    from PIL import Image

    return Image.open(io.BytesIO(png)).crop(place).getcolors() == [((place[2] - place[0]) * (place[3] - place[1]), COVER)]


def run(settings: Settings, verbose: bool = False, ocr: SubprocessOcr | None = None) -> int:
    began, last = time.monotonic(), "start"

    def stage(name: str) -> None:
        nonlocal last
        if name != "process_ended":  # 뒷정리는 멈춘 곳이 아니다
            last = name
        if verbose:
            print(f"{time.monotonic() - began:8.3f}s  {name}", file=sys.stderr, flush=True)

    ocr = ocr or SubprocessOcr(settings.ocr_timeout_seconds, settings.ocr_concurrency, settings.ocr_engine, installed_model())
    ocr.trace = stage
    meta, error, hidden = None, "", False

    def work() -> None:
        nonlocal meta, error, hidden, began
        try:
            data, place = sample()
            began = time.monotonic()
            png, meta = ImageRedactor(ocr, settings.max_image_bytes, settings.max_image_pixels).redact(data)
            hidden = _covered(png, place)
        except ImageError as e:
            error = e.code

    _, seen = children_seen(work)
    took = time.monotonic() - began
    left = seen
    for _ in range(20):  # 끝낸 프로세스가 목록에서 사라질 때까지 잠깐 기다린다
        now = processes()
        left = {pid: name for pid, name in seen.items() if pid in now and now[pid][1] == name}
        if not left:
            break
        time.sleep(0.1)
    if error:
        print(f"[실패] 가리기: {error} ({'마지막 단계 ' + last if verbose else '--verbose 로 멈춘 단계를 볼 수 있습니다'})")
    else:
        kinds = ", ".join(sorted(b["type"] for b in meta["boxes"])) or "없음"
        print(f"[{'성공' if hidden else '실패'}] 가리기: 상자 {len(meta['boxes'])}개({kinds}), 가짜 번호 자리 {'모두 덮음' if hidden else '덮지 못함'}")
        print(f"[정보] 인식기: {', '.join(meta['ocr']['engines'])} · {'한글 읽음' if meta['ocr']['korean'] else '한글을 읽지 못함(btp image-model)'}")
    print(f"[정보] 걸린 시간: {took:.1f}초 (제한 {settings.ocr_timeout_seconds}초)")
    names = ", ".join(f"{name}({pid})" for pid, name in sorted(left.items()))
    print(f"[{'실패' if left else '성공'}] 남은 프로세스: {names or '없음'} (지켜본 자식 {len(seen)}개)")
    return 0 if hidden and not error and not left else 1
