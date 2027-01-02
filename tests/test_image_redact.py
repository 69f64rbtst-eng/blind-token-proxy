"""사진 가리기: 입력 검사, 메타데이터 제거, 쪼개진 글자 잇기, 완전히 덮기, 글자 인식 자식 프로그램, /ext/redact-image."""
import base64
import io
import json
import os
import random
import re
import struct
import subprocess
import sys
import threading
import time
import zlib
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import Api
from test_extension import CHROME, EXT_ID, ORIGIN, PAIRING, Ext

pytest.importorskip("PIL")
pytest.importorskip("python_multipart")
from PIL import Image, PngImagePlugin

from blind_token_proxy import cli, doctor, image_model, ocr_worker
from blind_token_proxy import image_redact as R
from blind_token_proxy.image_redact import Box, Fragment, ImageError, ImageRedactor, Reading, SubprocessOcr, find_boxes
from blind_token_proxy.keys import ConfigError

MB, PIXELS = 1024 * 1024, 25_000_000
SECRET = "GPS-37.5665-SECRET-010-1234-5678"  # 메타데이터에 숨긴 표시. 어디에도 나오면 안 된다


def frag(text, x, y, w, h=20, layer=0):
    return Fragment(text, ((x, y), (x + w, y), (x + w, y + h), (x, y + h)), layer)


class FakeOcr:
    """무거운 모델 없이, 정해 둔 조각을 돌려주거나 정해 둔 오류를 낸다."""

    def __init__(self, fragments=(), error=None):
        self.fragments, self.error, self.seen = list(fragments), error, []

    def read(self, size, rgb):
        self.seen.append((size, rgb))
        if self.error:
            raise ImageError(503, self.error)
        return Reading(self.fragments, {"stub": True})


def save(image, kind="PNG", **kw):
    out = io.BytesIO()
    image.save(out, kind, **kw)
    return out.getvalue()


def chunk(name, data):
    return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))


def with_chunks(png, *extra):
    return png[:33] + b"".join(chunk(n, d) for n, d in extra) + png[33:]  # IHDR 바로 뒤


def exif(image, orientation=None):
    e = image.getexif()
    e[0x010E] = SECRET
    if orientation:
        e[0x0112] = orientation
    e.get_ifd(0x8825)[1] = "N"
    e.get_ifd(0x8825)[29] = SECRET
    return e.tobytes()


def redactor(ocr=None, max_bytes=10 * MB, max_pixels=PIXELS):
    return ImageRedactor(ocr or FakeOcr(), max_bytes, max_pixels)


def code(data, **kw):
    ocr = FakeOcr()
    with pytest.raises(ImageError) as e:
        redactor(ocr, **kw).redact(data)
    assert ocr.seen == [] and e.value.__cause__ is None and str(e.value) == e.value.code
    return e.value.status, e.value.code


def assert_plain(png):
    """픽셀 말고는 아무것도 없는 PNG 인가."""
    assert R.png_chunks(png) == {b"IHDR", b"IDAT", b"IEND"}
    image = Image.open(io.BytesIO(png))
    assert image.mode == "RGB" and not image.info and not image.getexif() and getattr(image, "n_frames", 1) == 1
    for mark in (b"SECRET", b"Exif", b"JFIF", b"http://ns.adobe.com", b"8BIM", b"ICC_PROFILE", b"\xff\xd8\xff"):
        assert mark not in png
    return image


# ---- 시나리오 1: 메타데이터·썸네일·숨은 픽셀 ----


def test_png_metadata_is_gone():
    image = Image.new("RGB", (80, 60), "#3366cc")
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", SECRET)
    info.add_text("Zipped", SECRET, zip=True)
    info.add_itxt("XML:com.adobe.xmp", f"<x>{SECRET}</x>")
    data = save(image, pnginfo=info, exif=exif(image), icc_profile=b"ICC" + SECRET.encode())
    data = with_chunks(data, (b"cHRM", bytes(32)), (b"gAMA", struct.pack(">I", 45455)), (b"tIME", bytes([7, 231, 1, 2, 3, 4, 5])),
                       (b"prVt", SECRET.encode())) + SECRET.encode()  # 끝 뒤에 덧붙인 것까지
    assert {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"iCCP", b"cHRM", b"gAMA", b"tIME"} <= R.png_chunks(data)
    png, meta = redactor().redact(data)
    assert assert_plain(png).getpixel((5, 5)) == (0x33, 0x66, 0xCC) and meta["metadata_removed"] is True


def test_jpeg_metadata_and_embedded_thumbnail_are_gone():
    image = Image.new("RGB", (80, 60), "#808080")
    thumbnail = save(Image.new("RGB", (16, 16), "red"), "JPEG")
    jpeg = save(image, "JPEG", exif=exif(image), icc_profile=b"ICC" + SECRET.encode(), comment=SECRET.encode())

    def segment(marker, body):
        return b"\xff" + bytes([marker]) + struct.pack(">H", len(body) + 2) + body

    extra = (segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0" + SECRET.encode()) + segment(0xED, b"Photoshop 3.0\x008BIM" + SECRET.encode())
             + segment(0xE2, thumbnail))
    data = jpeg[:2] + extra + jpeg[2:]
    assert data.count(b"SECRET") >= 4 and thumbnail in data
    assert_plain(redactor().redact(data)[0])


def test_webp_metadata_is_gone():
    image = Image.new("RGB", (64, 64), "white")
    data = save(image, "WEBP", exif=exif(image), xmp=SECRET.encode(), icc_profile=b"ICC" + SECRET.encode())
    assert data.count(b"SECRET") >= 3
    assert_plain(redactor().redact(data)[0])


def test_orientation_is_applied_before_it_is_dropped():
    image = Image.new("RGB", (40, 20), "white")
    image.putpixel((0, 0), (255, 0, 0))
    for orientation, size, corner in ((6, (20, 40), (19, 0)), (3, (40, 20), (39, 19)), (8, (20, 40), (0, 39))):
        out = assert_plain(redactor().redact(save(image, exif=exif(image, orientation)))[0])
        assert out.size == size and out.getpixel(corner) == (255, 0, 0)


@pytest.mark.parametrize("mode", ["RGBA", "LA", "P", "tRNS", "PA"])
def test_pixels_hidden_under_transparency_are_gone(mode):
    """alpha 가 0 인 자리에 글자를 숨긴 사진. 보이지 않지만 RGB 값은 남아 있다."""
    hidden = Image.new("RGBA", (60, 30), (200, 30, 30, 0))
    for x in range(20):
        hidden.putpixel((x, 10), (1, 2, 3, 0))
    hidden.putpixel((59, 29), (0, 0, 255, 255))
    if mode == "RGBA":
        data = save(hidden)
    elif mode == "LA":
        data = save(hidden.convert("LA"))
    elif mode == "tRNS":
        data = save(hidden.convert("RGB"), transparency=(200, 30, 30))
    else:
        flat = Image.new("P", (60, 30), 1)
        flat.putpalette([0, 0, 0, 1, 2, 3, 0, 0, 255])
        flat.putpixel((59, 29), 2)
        data = save(flat, transparency=bytes([255, 0, 255]))
    ocr = FakeOcr()
    image = assert_plain(redactor(ocr).redact(data)[0])
    assert image.getpixel((0, 0)) == image.getpixel((30, 20)) == (255, 255, 255)
    if mode != "tRNS":
        assert {c for _, c in image.getcolors()} <= {(255, 255, 255), image.getpixel((59, 29))}
    assert ocr.seen[0][1] == image.tobytes()  # 인식기가 본 것과 나가는 것이 같다


def test_other_modes_are_readable():
    for image in (Image.new("L", (20, 20), 128), Image.new("1", (20, 20), 1), Image.new("I;16", (20, 20), 128 * 256)):
        pixel = assert_plain(redactor().redact(save(image))[0]).getpixel((1, 1))
        assert pixel == ((255,) * 3 if image.mode == "1" else (128,) * 3)
    assert_plain(redactor().redact(save(Image.new("CMYK", (20, 20)), "JPEG"))[0])


# ---- 시나리오 2: 받지 않는 것 ----


@pytest.mark.parametrize("data", [
    b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", b"<!doctype html><script>1</script>",
    b"<?xml version='1.0'?><svg/>", b"GIF89a" + bytes(40), b"BM" + bytes(60), b"%PDF-1.7", b"PK\x03\x04" + bytes(40), b"MZ" + bytes(60),
    b"\x00\x00\x00\x18ftypheic" + bytes(40), b"II*\x00" + bytes(40), b"RIFF\x00\x00\x00\x00WAVE", b"", b"\x89PNG", b" \x89PNG\r\n\x1a\n",
])
def test_type_is_decided_by_magic_bytes(data):
    assert code(data) == (415, "UNSUPPORTED_IMAGE")


def test_broken_images_are_refused_without_detail():
    good = save(Image.effect_noise((64, 64), 50))
    jpeg = save(Image.effect_noise((64, 64), 50), "JPEG")
    for data in (good[:200], good[:40], jpeg[: len(jpeg) // 2], b"\x89PNG\r\n\x1a\n" + SECRET.encode(), b"\xff\xd8\xff" + SECRET.encode(),
                 b"RIFF\x10\x00\x00\x00WEBP" + SECRET.encode(), good[:50] + b"\0" * 30 + good[80:]):
        assert code(data) == (422, "UNREADABLE_IMAGE")


@pytest.mark.parametrize("kind", ["PNG", "WEBP"])
def test_animation_is_refused(kind):
    frames = [Image.new("RGB", (32, 32), c) for c in ("red", "blue", "green")]
    data = save(frames[0], kind, save_all=True, append_images=frames[1:], duration=100)
    assert Image.open(io.BytesIO(data)).n_frames == 3
    assert code(data) == (422, "ANIMATED_IMAGE")


def test_second_picture_in_phone_jpeg_does_not_remain():
    data = save(Image.new("RGB", (32, 32), "red"), "MPO", save_all=True, append_images=[Image.new("RGB", (32, 32), "blue")])
    image = assert_plain(redactor().redact(data)[0])
    assert image.size == (32, 32) and image.getpixel((9, 9))[0] > 240 and image.getpixel((9, 9))[2] < 20


def bomb(width, height):
    head = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(bytes(4096))) + chunk(b"IEND", b"")


@pytest.mark.parametrize("size", [(5001, 5000), (8000, 8000), (60000, 60000), (2 ** 31 - 1, 2 ** 31 - 1)])
def test_too_many_pixels_are_refused_before_decoding(monkeypatch, size):
    def never(*_, **__):
        pytest.fail("픽셀을 풀면 안 된다")

    monkeypatch.setattr("PIL.ImageFile.ImageFile.load", never)
    monkeypatch.setattr("PIL.ImageOps.exif_transpose", never)
    began = time.monotonic()
    assert code(bomb(*size)) == (413, "TOO_MANY_PIXELS") and time.monotonic() - began < 1


def test_own_pixel_check_does_not_rely_on_pillow(monkeypatch):
    monkeypatch.setattr("PIL.Image._decompression_bomb_check", lambda _: None)
    monkeypatch.setattr("PIL.ImageFile.ImageFile.load", lambda *_: pytest.fail("픽셀을 풀면 안 된다"))
    assert code(bomb(5001, 5000)) == (413, "TOO_MANY_PIXELS")


def test_size_limits():
    data = save(Image.effect_noise((100, 100), 50))
    assert code(data, max_bytes=len(data) - 1) == (413, "TOO_LARGE")
    assert code(data, max_pixels=9_999) == (413, "TOO_MANY_PIXELS")
    redactor(max_bytes=len(data), max_pixels=10_000).redact(data)


# ---- 시나리오 3: 쪼개진 조각과 기울어진 상자 ----


def boxes(fragments, size=(900, 300)):
    return find_boxes(fragments, size)


def covers(box, *fragments):
    return all(box.x <= x <= box.x + box.w and box.y <= y <= box.y + box.h for f in fragments for x, y in f.quad)


@pytest.mark.parametrize("pieces, kind", [
    (["010-", "1234-", "5678"], "phone"), (["010", "-1234", "-5678"], "phone"), (["010", "1234", "5678"], "phone"),
    (["990101", "-1234567"], "rrn"), (["990101-", "1234567"], "rrn"), (["99", "0101-12", "34567"], "rrn"),
    (["4532", "1920", "8374", "5616"], "num"), (["카드", "4532 1920", "8374 5616"], "card"), (["hong@", "example", ".com"], "email"),
    (["계좌", "110-123", "-456789"], "acct"),
])
def test_split_pieces_are_joined_and_covered(pieces, kind):
    at, line = 50, []
    for text in pieces:
        line.append(frag(text, at, 100 + random.Random(text).randint(-3, 3), 14 * len(text)))
        at += 14 * len(text) + 6
    shuffled = line[::-1]
    (box,) = boxes(shuffled)
    hit = line[1:] if pieces[0] in ("카드", "계좌") else line
    assert box.type == kind and covers(box, *hit)


def test_whole_piece_is_covered_even_if_only_part_is_sensitive():
    whole = frag("홍길동 010-1234-5678 서울", 50, 100, 400)
    (box,) = boxes([whole, frag("다른 줄", 50, 200, 100)])
    assert covers(box, whole) and box.y + box.h < 200


def test_padding():
    for h, pad in ((20, 6), (50, 6), (100, 12)):
        (b,) = boxes([frag("010-1234-5678", 100, 50, 300, h)])
        assert (b.x, b.y, b.w, b.h) == (100 - pad, 50 - pad, 300 + 2 * pad, h + 2 * pad)
        assert pad >= 6 and (pad == 6 or 0.08 <= pad / h <= 0.12)
    (edge,) = boxes([frag("010-1234-5678", 0, 0, 900, 300)])
    assert (edge.x, edge.y, edge.w, edge.h) == (0, 0, 900, 300)  # 사진 밖으로 나가지 않는다


@pytest.mark.parametrize("degrees", [-30, -12, 7, 20, 90, 180, 270])
def test_tilted_pieces(degrees):
    import math

    a = math.radians(degrees)

    def turn(x, y):
        x, y = x - 450, y - 450
        return (450 + x * math.cos(a) - y * math.sin(a), 450 + x * math.sin(a) + y * math.cos(a))

    line = [Fragment(t, tuple(turn(*p) for p in ((x, 440), (x + 90, 440), (x + 90, 465), (x, 465))))
            for t, x in (("010-", 300), ("1234-", 395), ("5678", 490))]
    (box,) = boxes(line, (900, 900))
    assert box.type == "phone" and covers(box, *line)


def test_separate_lines_columns_and_readings_are_not_joined():
    head, tail = "010-12", "34-5678"
    assert len(boxes([frag(head, 50, 100, 90), frag(tail, 145, 100, 100)])) == 1  # 이어 붙이면 번호다
    assert boxes([frag(head, 50, 100, 90), frag(tail, 50, 140, 100)]) == []  # 다음 줄
    assert boxes([frag(head, 50, 100, 90), frag(tail, 600, 100, 100)]) == []  # 먼 칸
    assert boxes([frag(head, 50, 100, 90), frag(tail, 145, 90, 150, 60)]) == []  # 다른 크기
    assert boxes([frag(head, 50, 100, 90), frag(tail, 145, 100, 100, layer=1)]) == []  # 따로 읽은 것
    # 같은 글자를 두 번 읽었을 때 한 줄에 이어 붙이면 번호 모양이 깨진다
    twice = [frag("010-1234-5678", 50, 100, 200, layer=0), frag("010-1234-5678", 52, 101, 199, layer=1)]
    (box,) = boxes(twice)
    assert covers(box, *twice)


@pytest.mark.parametrize("text, kind", [
    ("O1O-1234-5678", "phone"), ("010-l234-S678", "phone"), ("9OO1O1-1234567", "rrn"), ("900101-1******", "rrn"), ("900101-1●●●●●●", "rrn"),
    ("453219208374561612/29", "card"), ("引010-1234-5678", "phone"), ("1234567890", "num"), ("110 123 456 789", "acct"),
    ("2026-01-02 1234567890", "num"), ("010-124-60", "num"), ("01-124-567", "num"), ("010-1234-560", "acct"), ("110-123-4567", "acct"),
])
def test_misread_text_is_still_covered(text, kind):
    (box,) = boxes([frag(text, 50, 100, 300)])
    assert box.type in (kind, "num") and (kind not in R.LOCKED or box.type == kind)


@pytest.mark.parametrize("text", ["안녕하세요", "2026-01-02 10:30:15", "1,234,567,890원", "Oil Sold 12 BOSS", "수량 12345678", "2026-01", "12-34", "버전 1.2.3", "1,234-5", "2026.01.02-2026.01.05", "3.141592"])
def test_ordinary_text_is_left_alone(text):
    assert boxes([frag(text, 50, 100, 300)]) == []


def test_locked_kind_wins_when_boxes_merge():
    line = frag("주민 990101-1234567", 50, 100, 300)
    (box,) = boxes([line, replace(frag("010-1234-5678", 52, 101, 297), layer=1)])
    assert box.type == "rrn" and box.public()["locked"] is True
    (box,) = boxes([line, replace(frag("010-1234-5678", 46, 98, 308, 24), layer=1)])  # 잠기지 않는 쪽이 더 커도
    assert box.type == "rrn"
    assert Box(1, 2, 3, 4, "phone").public() == {"x": 1, "y": 2, "w": 3, "h": 4, "type": "phone", "locked": False}


def test_covered_pixels_are_solid_and_others_untouched():
    noise = Image.effect_noise((300, 200), 90).convert("RGB")
    target = frag("010-1234-5678", 60, 80, 120)
    png, meta = redactor(FakeOcr([target])).redact(save(noise))
    image, (b,) = assert_plain(png), meta["boxes"]
    for y in range(200):
        for x in range(300):
            inside = b["x"] <= x < b["x"] + b["w"] and b["y"] <= y < b["y"] + b["h"]
            assert image.getpixel((x, y)) == ((0x11, 0x11, 0x11) if inside else noise.getpixel((x, y)))


def test_too_many_boxes_or_pieces_are_refused():
    with pytest.raises(ImageError, match="TOO_MANY_ITEMS"):
        boxes([frag("010-1234-5678", 10, 40 * i, 200) for i in range(R.MAX_BOXES + 1)], (900, 99999))
    with pytest.raises(ImageError, match="TOO_MANY_ITEMS"):
        boxes([frag("1", 1, 1, 1)] * (R.MAX_FRAGMENTS + 1))


def test_many_pieces_do_not_hang():
    began = time.monotonic()
    boxes([frag(f"글{i}", 50 * (i % 60), 30 * (i // 60), 40) for i in range(R.MAX_FRAGMENTS)], (3000, 2100))
    assert time.monotonic() - began < 15


# ---- 시나리오 4: 자식 프로그램 ----

READ = "import sys,json,os,time,subprocess\nw,h=map(int,sys.stdin.buffer.readline().split())\n"
BODY = "raw=sys.stdin.buffer.read(w*h*3)\n"
REPLY = "def reply(s):\n b=s.encode();sys.stdout.buffer.write(b'\\nBTPOCR1 %d\\n'%len(b)+b);sys.stdout.flush()\n"
ANSWER = REPLY + "reply(json.dumps({'engines':{'stub':True},'fragments':[{'text':'010-1234-5678','quad':[[0,0],[9,0],[9,9],[0,9]]}]}))\n"


def stub(tmp_path, source, timeout=10.0, concurrency=1):
    path = tmp_path / f"stub{random.random()}.py"
    path.write_text(source, encoding="utf-8")
    return SubprocessOcr(timeout, concurrency, command=[sys.executable, str(path)])


def failure(ocr, size=(4, 4)):
    with pytest.raises(ImageError) as e:
        ocr.read(size, bytes(size[0] * size[1] * 3))
    assert e.value.status == 503
    return e.value.code


def alive(pid):
    if sys.platform == "win32":
        from blind_token_proxy.native_host import create_time

        return create_time(pid) is not None
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


def gone(pid):
    for _ in range(50):
        if not alive(pid):
            return True
        time.sleep(0.1)
    return False


def test_worker_answer(tmp_path):
    reading = stub(tmp_path, READ + BODY + ANSWER).read((4, 4), bytes(48))
    assert [f.text for f in reading.fragments] == ["010-1234-5678"] and reading.engines == {"stub": True}
    assert "1234" not in repr(reading) and reading.reduced is False
    assert stub(tmp_path, READ + BODY + REPLY + "reply('{\"engines\":{\"stub\":true},\"fragments\":[],\"reduced\":true}')").read((4, 4), bytes(48)).reduced is True


def test_timeout_kills_the_whole_tree_and_returns_the_slot(tmp_path):
    pids = tmp_path / "pids"
    slow = (READ + BODY + "c=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])\n"
            f"open({str(pids)!r},'w').write(f'{{os.getpid()}} {{c.pid}}')\ntime.sleep(60)\n")
    ocr = stub(tmp_path, slow, timeout=3)
    began = time.monotonic()
    assert failure(ocr) == "OCR_TIMEOUT" and time.monotonic() - began < 12
    assert all(gone(int(p)) for p in pids.read_text().split())
    Path(ocr._command[1]).write_text(READ + BODY + ANSWER, encoding="utf-8")
    assert len(ocr.read((4, 4), bytes(48)).fragments) == 1  # 다음 요청은 정상이다


def test_grandchild_left_behind_by_a_finished_worker(tmp_path):
    """자식이 답하지 않고 끝났는데 손자가 파이프를 쥐고 있어도 멈추지 않는다."""
    ocr = stub(tmp_path, READ + BODY + "subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)'])\nos._exit(1)\n")
    began = time.monotonic()
    assert failure(ocr) == "OCR_FAILED" and time.monotonic() - began < 9


@pytest.mark.parametrize("source, expected", [
    (READ + BODY + "sys.exit(3)", "OCR_FAILED"), (READ + BODY + "print('not json')", "OCR_FAILED"), (READ + BODY, "OCR_FAILED"),
    ("import os;os._exit(1)", "OCR_FAILED"), (READ + BODY + REPLY + "reply('{\"engines\":{},\"fragments\":[]}')", "OCR_NOT_INSTALLED"),
    (READ + BODY + REPLY + "reply('{\"engines\":{\"stub\":true},\"fragments\":[{\"text\":\"a\",\"quad\":[[0,0]]}]}')", "OCR_FAILED"),
    (READ + BODY + REPLY + "reply('{\"engines\":{\"stub\":true},\"fragments\":[{\"text\":\"a\",\"quad\":[[0,0],[1,0],[1,NaN],[0,1]]}]}')", "OCR_FAILED"),
    (READ + BODY + REPLY + "reply('[]')", "OCR_FAILED"),
    (READ + BODY + "print('{\"engines\":{\"stub\":true},\"fragments\":[]}')", "OCR_FAILED"),  # 머리 없는 답
    (READ + BODY + "print('\\nBTPOCR1 99\\n{\"engines\":{\"stub\":true},\"fragments\":[]}')", "OCR_FAILED"),  # 잘린 답
    (READ + BODY + "print('\\nBTPOCR1 99999999999\\n{}')", "OCR_FAILED"), (READ + BODY + "print('\\nBTPOCR1 -1\\n{}')", "OCR_FAILED"), (READ + BODY + "sys.stdout.write('x'*(17<<20))", "OCR_FAILED"),
])
def test_bad_worker_is_never_taken_as_nothing_found(tmp_path, source, expected):
    ocr = stub(tmp_path, source)
    assert failure(ocr) == expected == failure(ocr)  # 자리도 돌아온다


def test_missing_program(tmp_path):
    ocr = SubprocessOcr(5, command=[str(tmp_path / "none")])
    assert failure(ocr) == "OCR_FAILED" == failure(ocr)


def test_full_pipes_do_not_deadlock(tmp_path):
    """자식이 사진을 다 읽기 전에 stderr 와 stdout 을 가득 채운다."""
    noisy = (READ + "sys.stderr.write('e'*(8<<20));sys.stderr.flush()\nsys.stdout.write(' '*(8<<20));sys.stdout.flush()\n" + BODY
             + "sys.stderr.write('e'*(4<<20))\n" + ANSWER)
    size = (3000, 2000)  # 18MB
    began = time.monotonic()
    assert len(stub(tmp_path, noisy, timeout=20).read(size, bytes(size[0] * size[1] * 3)).fragments) == 1
    assert time.monotonic() - began < 15


def test_worker_that_never_reads_does_not_block(tmp_path):
    ocr = stub(tmp_path, "import time;time.sleep(60)", timeout=2)
    began = time.monotonic()
    assert failure(ocr, (3000, 2000)) == "OCR_TIMEOUT" and time.monotonic() - began < 10


@pytest.mark.parametrize("concurrency", [1, 2])
def test_concurrency_limit(tmp_path, monkeypatch, concurrency):
    monkeypatch.setattr(R, "SLOT_WAIT_SECONDS", 0.2)
    ocr = stub(tmp_path, READ + BODY + "time.sleep(3)\n" + ANSWER, concurrency=concurrency)
    results = []

    def go():
        try:
            results.append(len(ocr.read((4, 4), bytes(48)).fragments))
        except ImageError as e:
            results.append(e.code)

    threads = [threading.Thread(target=go) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert sorted(map(str, results)) == ["1"] * concurrency + ["OCR_BUSY"] * (3 - concurrency)


def test_worker_environment_is_minimal(tmp_path, monkeypatch):
    for name in ("ADMIN_TOKEN", "VAULT_MASTER_KEYS", "EXT_PAIRING_TOKEN", "APPROVER_TOKEN", "BTP_SHUTDOWN_TOKEN", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "leak-" + name)
    seen = tmp_path / "env"
    stub(tmp_path, READ + BODY + f"json.dump(dict(os.environ),open({str(seen)!r},'w'))\n" + ANSWER).read((4, 4), bytes(48))
    env = json.loads(seen.read_text())
    assert "leak-" not in json.dumps(env) and env["PYTHONUTF8"] == "1"


def test_real_worker_program_has_no_network_and_reads_nothing_without_engine():
    """진짜 자식 프로그램. 인식기가 없는 환경에서도 시험할 수 있는 부분이다."""
    check = ("from blind_token_proxy import ocr_worker as w;import socket,urllib.request\nw._no_network()\n"
             "for f in (lambda:socket.create_connection(('127.0.0.1',9)),lambda:urllib.request.urlopen('http://127.0.0.1:9'),"
             "lambda:socket.socket().connect(('127.0.0.1',9)),lambda:socket.getaddrinfo('a.example',80)):\n"
             "  try: f();print('open')\n  except OSError as e: print('disabled' in str(e))\n")
    done = subprocess.run([sys.executable, "-c", check], capture_output=True, text=True, timeout=60, cwd=Path(__file__).parent.parent)
    assert done.stdout.split() == ["True"] * 4, done.stderr
    # 잘린 입력이면 아무 말 없이 실패한다
    done = subprocess.run([sys.executable, "-m", "blind_token_proxy.ocr_worker", "auto", "", str(os.getpid())], input=b"100 100\nshort", capture_output=True,
                          timeout=60, cwd=Path(__file__).parent.parent)
    assert (done.returncode, done.stdout, done.stderr) == (2, b"", b"")


def test_tiles_cover_everything_with_overlap():
    for w, h in ((100, 100), (1080, 6000), (5000, 5000), (2201, 1), (2200, 2200), (1801, 9000)):
        parts = ocr_worker.tiles(w, h)
        for lo, hi, size in ((0, 2, w), (1, 3, h)):
            spans = sorted({(p[lo], p[hi]) for p in parts})
            assert spans[0][0] == 0 and spans[-1][1] == size and all(0 <= a < b <= size and b - a <= 2200 for a, b in spans)
            assert all(a[1] - b[0] >= 400 for a, b in zip(spans, spans[1:], strict=False))


# ---- /ext/redact-image ----


class Shots(Ext):
    def image(self, data, name="image", headers=None, raw=None, content_type=None):
        boundary = "b0undary"
        body = raw if raw is not None else (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="홍길동.png"\r\nContent-Type: image/png\r\n\r\n'.encode()
            + data + f"\r\n--{boundary}--\r\n".encode())
        sent = {"origin": ORIGIN, "authorization": f"Bearer {PAIRING}",
                "content-type": content_type or f"multipart/form-data; boundary={boundary}"} | (headers or {})
        return self.http.post("/ext/redact-image", content=body, headers={k: v for k, v in sent.items() if v is not None})


@pytest.fixture
def shots(client, mock_server, monkeypatch):
    def make(ocr, **settings):
        from blind_token_proxy import server

        original = server.create_app
        monkeypatch.setattr("conftest.create_app", lambda s, t=None: original(s, t, ocr=ocr))
        return Shots(Api(replace(client.settings, allowed_ext_id=EXT_ID, ext_pairing_token=PAIRING, **settings), mock_server))
    return make


def meta_of(response):
    header = response.headers["x-btp-meta"]
    assert re.fullmatch(r"[A-Za-z0-9_-]+", header)  # CRLF·한글·기호가 없다
    return json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))


def test_endpoint(shots):
    ext = shots(FakeOcr([frag("주민 990101-1234567", 40, 40, 200), frag("연락처 010-1234-5678", 40, 100, 200)]))
    r = ext.image(save(Image.new("RGB", (400, 200), "white")))
    assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.headers["cache-control"] == "no-store"
    assert_plain(r.content)
    meta = meta_of(r)
    assert meta == {"width": 400, "height": 200, "metadata_removed": True, "ocr": {"status": "ok", "engines": ["stub"], "korean": True, "reduced": False},
                    "boxes": [{"x": 34, "y": 34, "w": 212, "h": 32, "type": "rrn", "locked": True},
                              {"x": 34, "y": 94, "w": 212, "h": 32, "type": "phone", "locked": False}]}


@pytest.mark.parametrize("headers, status", [
    ({"origin": "https://chatgpt.com"}, 403), ({"origin": None}, 403), ({"origin": "chrome-extension://" + "a" * 32}, 403),
    ({"host": "evil.example"}, 403), ({"authorization": None}, 401), ({"authorization": "Bearer x"}, 401),
])
def test_endpoint_needs_the_paired_extension(shots, headers, status):
    ocr = FakeOcr()
    assert shots(ocr).image(save(Image.new("RGB", (9, 9))), headers=headers).status_code == status and ocr.seen == []


def leak_free(ext, capfd, *texts):
    """응답·감사 로그·서버 출력·DB 어디에도 사진 바이트나 글자가 없다."""
    out = "".join(capfd.readouterr())
    db = Path(ext.api.settings.db_path).read_bytes()
    for text in (*texts, out, json.dumps(ext.api.audit(), ensure_ascii=False)):
        for mark in ("SECRET", "1234", "홍길동", "PNG", "\\x89", "Traceback", "form-data", "b0undary"):
            assert mark not in text, mark
    assert b"SECRET" not in db and b"010-1234" not in db and b"IHDR" not in db


BAD = {
    "not_multipart": (dict(raw=b"SECRET 1234", content_type="application/json"), 415, "UNSUPPORTED_MEDIA_TYPE"),
    "no_boundary": (dict(raw=b"SECRET", content_type="multipart/form-data"), 415, "UNSUPPORTED_MEDIA_TYPE"),
    "other_multipart": (dict(data=b"SECRET", content_type="multipart/mixed; boundary=b0undary"), 415, "UNSUPPORTED_MEDIA_TYPE"),
    "garbage": (dict(raw=b"SECRET 1234 \r\n\r\n"), 400, "BAD_REQUEST"), "empty": (dict(raw=b""), 400, "BAD_REQUEST"),
    "wrong_field": (dict(data=b"SECRET", name="SECRET"), 400, "BAD_REQUEST"),
    "cut": (dict(raw=b'--b0undary\r\nContent-Disposition: form-data; name="image"\r\n\r\nSECRET 1234'), 400, "BAD_REQUEST"),
    "two_parts": (dict(raw=b'--b0undary\r\nContent-Disposition: form-data; name="image"\r\n\r\nSECRET\r\n' * 2 + b"--b0undary--\r\n"),
                  400, "BAD_REQUEST"),
    "html": (dict(data=b"<html>SECRET 1234"), 415, "UNSUPPORTED_IMAGE"), "broken": (dict(data=b"\x89PNG\r\n\x1a\nSECRET 1234"), 422, "UNREADABLE_IMAGE"),
    "bomb": (dict(data=bomb(60000, 60000)), 413, "TOO_MANY_PIXELS"), "large": (dict(data=b"SECRET" * 200_000), 413, "TOO_LARGE"),
}


@pytest.mark.parametrize("name", BAD)
def test_refusals_say_only_a_code(shots, capfd, name):
    kw, status, error = BAD[name]
    ocr = FakeOcr()
    ext = shots(ocr, max_image_bytes=MB)
    r = ext.image(kw.pop("data", b""), **kw) if "data" in kw else ext.image(b"", **kw)
    assert (r.status_code, r.json()) == (status, {"error": error}) and ocr.seen == [] and "x-btp-meta" not in r.headers
    leak_free(ext, capfd, r.text, str(r.headers))
    assert ext.api.audit()[-1]["event"] == "image_refused" and ext.api.audit()[-1]["reason_code"] == error


@pytest.mark.parametrize("error", ["OCR_NOT_INSTALLED", "OCR_TIMEOUT", "OCR_FAILED", "OCR_BUSY"])
def test_ocr_problem_never_returns_an_image(shots, error, capfd):
    ext = shots(FakeOcr(error=error))
    r = ext.image(save(Image.new("RGB", (9, 9))))
    assert (r.status_code, r.json()) == (503, {"error": error}) and "x-btp-meta" not in r.headers
    leak_free(ext, capfd, r.text)


def test_unexpected_crash_is_a_plain_502(shots, capfd):
    class Crash:
        def read(self, size, rgb):
            secret = SECRET  # noqa: F841
            raise RuntimeError(SECRET)

    ext = shots(Crash())
    r = ext.image(save(Image.new("RGB", (9, 9))))
    assert (r.status_code, r.json()) == (502, {"error": "PROXY_FAIL_CLOSED"})
    leak_free(ext, capfd, r.text)


def test_success_leaves_no_trace(shots, capfd, tmp_path, monkeypatch):
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "t"))
    (tmp_path / "t").mkdir()
    made = []
    for name in ("SpooledTemporaryFile", "NamedTemporaryFile", "TemporaryFile", "mkstemp"):
        monkeypatch.setattr(tempfile, name, lambda *a, **k: made.append(1) or pytest.fail("임시 파일"))
    image = Image.effect_noise((1500, 1500), 80)  # 1MB 가 넘어 프레임워크라면 임시 파일에 쓰는 크기
    data = save(image, exif=exif(image))
    assert len(data) > 2 * MB
    ext = shots(FakeOcr([frag("홍길동 010-1234-5678", 40, 40, 200)]))
    r = ext.image(data)
    assert r.status_code == 200 and made == [] and list((tmp_path / "t").iterdir()) == []
    leak_free(ext, capfd, json.dumps(meta_of(r)))
    assert ext.api.audit()[-1]["event"] == "image_redacted" and ext.api.audit()[-1]["substitutions"] == 1


def test_healthz_answers_while_reading(shots, tmp_path):
    ext = shots(stub(tmp_path, READ + BODY + "time.sleep(3)\n" + ANSWER))
    picture = save(Image.new("RGB", (50, 50), "white"))
    results = []
    threads = [threading.Thread(target=lambda: results.append(ext.image(picture).status_code)) for _ in range(6)]
    with ext.http:
        for t in threads:
            t.start()
        time.sleep(1)
        slowest = 0
        for _ in range(10):
            began = time.monotonic()
            assert ext.http.get("/healthz").status_code == 200
            slowest = max(slowest, time.monotonic() - began)
        for t in threads:
            t.join(30)
    assert slowest < 1 and results.count(200) >= 1 and set(results) <= {200, 503}
    assert ext.image(picture).status_code == 200  # 세던 수도 돌아왔다


def test_counts_as_work_and_is_refused_while_draining(shots):
    ext = shots(FakeOcr())
    life = ext.api.app.state.engine.lifecycle
    life._last = -1e9
    picture = save(Image.new("RGB", (9, 9)))
    ext.post("/status")
    assert life._last == -1e9  # 상태 확인은 유휴 시간을 되돌리지 않는다
    assert ext.image(picture).status_code == 200 and time.monotonic() - life._last < 5
    life._stopping = True
    r = ext.image(picture)
    assert (r.status_code, r.json()) == (503, {"error": "PROXY_SHUTTING_DOWN"})


def test_paused_proxy_refuses(shots):
    ext = shots(FakeOcr())
    ext.api.admin("POST", "/pause")
    assert ext.image(save(Image.new("RGB", (9, 9)))).json() == {"error": "PROXY_PAUSED"}


# ---- 설정·점검·모델 ----


@pytest.mark.parametrize("name, value", [
    ("max_image_bytes", 0), ("max_image_bytes", 10 ** 9), ("max_image_pixels", 10 ** 9), ("ocr_timeout_seconds", 0), ("ocr_timeout_seconds", 25),
    ("ocr_concurrency", 0), ("ocr_concurrency", 3), ("ocr_engine", "cloud"),
])
def test_bad_settings(settings, name, value):
    with pytest.raises(ConfigError, match=name.upper()):
        replace(settings, **{name: value})


def test_defaults(settings):
    assert (settings.max_image_bytes, settings.max_image_pixels, settings.ocr_timeout_seconds, settings.ocr_concurrency) == (
        10 * MB, PIXELS, 20, 1)


@pytest.mark.parametrize("engines, level, word", [
    ({}, "WARN", "인식기가 없습니다"), ({"rapidocr": False}, "WARN", "image-model"), ({"rapidocr": False, "tesseract": True}, "OK", "한글"),
])
def test_doctor(settings, monkeypatch, engines, level, word):
    monkeypatch.setattr(SubprocessOcr, "probe", lambda _: engines)
    ((got, _, text),) = doctor._images(settings)
    assert got == level and word in text


def test_model_is_used_only_if_its_hash_matches(tmp_path, monkeypatch, capsys):
    import hashlib

    import httpx

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    good = b"model"
    monkeypatch.setattr(image_model, "SHA256", hashlib.sha256(good).hexdigest())
    assert image_model.installed_model() is None
    asked = []

    def site(request):
        asked.append((str(request.url), request.method, request.content))
        return httpx.Response(302, headers={"location": "https://cdn.example/m"}) if len(asked) == 1 else httpx.Response(200, content=good)

    path = image_model.install_model(transport=httpx.MockTransport(site))
    assert image_model.installed_model() == path and asked == [(image_model.URL, "GET", b""), ("https://cdn.example/m", "GET", b"")]
    path.write_bytes(b"changed")
    assert image_model.installed_model() is None
    bad = tmp_path / "bad"
    bad.write_bytes(b"other")
    assert cli.main(["image-model", "--file", str(bad)]) == 2
    for answer in (httpx.Response(200, content=b"other"), httpx.Response(404), httpx.Response(302, headers={"location": "http://plain.example/"})):
        with pytest.raises(ConfigError):
            image_model.install_model(transport=httpx.MockTransport(lambda _, a=answer: a))
    assert cli.main(["image-model", "--file", str(tmp_path / "none")]) == 2

    def offline(_):
        raise httpx.ConnectError("SECRET")

    with pytest.raises(ConfigError, match="--file") as e:
        image_model.install_model(transport=httpx.MockTransport(offline))
    assert "SECRET" not in str(e.value)
    with pytest.raises(ConfigError):  # 암호화되지 않은 곳으로는 내용이 맞아도 따라가지 않는다
        image_model.install_model(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, content=good) if r.url.scheme == "http" else httpx.Response(302, headers={"location": "http://plain.example/"})))
    bad.write_bytes(good)
    assert cli.main(["image-model", "--file", str(bad)]) == 0 and image_model.installed_model()


# ---- 확장 파일 ----


def test_image_page_is_isolated():
    html = (CHROME / "image_redact.html").read_text(encoding="utf-8")
    script = (CHROME / "image_redact.js").read_text(encoding="utf-8")
    content = (CHROME / "content.js").read_text(encoding="utf-8")
    back = (CHROME / "background.js").read_text(encoding="utf-8")
    assert ("default-src 'self'; img-src 'self' blob: data:; script-src 'self'; style-src 'self'; connect-src 'none';") in html
    assert not re.search(r"<script(?![^>]*src=)|\son\w+=|style=", html)
    assert "손글씨·얼굴·QR·90° 회전·흐린 글씨는 놓칠 수 있어요. 직접 확인하고 빠진 곳을 드래그해 가려 주세요." in html
    assert "chrome.windows.create" in back and "iframe" not in content + back + script
    assert not re.search(r"chrome\.(downloads|storage)|toDataURL|filter\s*=|blur", script)
    assert "URL.revokeObjectURL" in script and 'addEventListener("pagehide", release)' in script
    assert "new WeakSet()" in content and "현재 v0.4.0은 이미지만 검사합니다. 문서는 자동 보호되지 않습니다." in content
    assert "chrome.storage" not in back[back.index("// ---- 사진 ----"):back.index("// 팝업만 부를 수 있는 것.")]


# ---- 진짜 인식기(깔려 있을 때만) ----


def test_real_engine_covers_printed_numbers():
    pytest.importorskip("rapidocr")
    pytest.importorskip("onnxruntime")
    from PIL import ImageDraw, ImageFont

    image = Image.new("RGB", (700, 200), "white")
    font = ImageFont.load_default(26)
    draw = ImageDraw.Draw(image)
    draw.text((30, 20), "tel 010-1234-5678", font=font, fill="black")
    draw.text((30, 80), "id 900101-1234567", font=font, fill="black")
    draw.text((30, 140), "hello world", font=font, fill="black")
    png, meta = ImageRedactor(SubprocessOcr(24), 10 * MB, PIXELS).redact(save(image))
    assert {b["type"] for b in meta["boxes"]} == {"phone", "rrn"}
    out = assert_plain(png)
    for y in (20, 80):  # 글자가 있던 자리에 글자 색이 남지 않았다
        left = out.crop((30, y, 690, y + 36))
        assert not {c for _, c in left.getcolors(99999)} - {(0x11, 0x11, 0x11), (255, 255, 255)}


def test_large_picture_is_read_smaller_and_says_so(monkeypatch, capfdbinary):
    """좌표는 원래 크기로 돌아와야 한다."""
    seen = []

    def read(image, *_):
        seen.append(image.size)
        return [{"quad": [[0, 0], [image.width, 0], [image.width, image.height], [0, image.height]], "text": "x", "layer": 1}]

    monkeypatch.setattr(ocr_worker, "LARGE", 5_000)
    monkeypatch.setattr(ocr_worker, "probe", lambda _: {"rapidocr": False})
    monkeypatch.setattr(ocr_worker, "read_rapidocr", read)
    for name in ("_no_network", "_no_crash_dump"):
        monkeypatch.setattr(ocr_worker, name, lambda n=name: seen.append(n))
    monkeypatch.setattr(ocr_worker, "_quit_with_parent", lambda _: None)
    monkeypatch.setattr(ocr_worker, "FRAME", b"")
    monkeypatch.setattr(ocr_worker.os, "open", lambda *_: os.dup(2))
    monkeypatch.setattr(ocr_worker.os, "dup2", lambda *_: None)
    for size, reduced in (((200, 100), True), ((50, 100), False)):
        source = io.BytesIO(f"{size[0]} {size[1]}\n".encode() + bytes(size[0] * size[1] * 3))
        monkeypatch.setattr(ocr_worker.sys, "stdin", type("In", (), {"buffer": source}))
        monkeypatch.setattr(ocr_worker.sys, "argv", ["w", "auto", "", "1"])
        assert ocr_worker.main() == 0
        answer = json.loads(capfdbinary.readouterr().out.split(b"\n", 1)[1])
        assert answer["reduced"] is reduced and answer["fragments"][0]["quad"][2] == list(size)
    assert seen == ["_no_crash_dump", "_no_network", (100, 50), "_no_crash_dump", "_no_network", (50, 100)]  # 읽기 전에 막는다


# ---- v0.4.1: Windows 에서 늘 시간을 넘기던 문제 ----

ROOT = Path(__file__).parent.parent
TOUCH = """
import os, sys, time
from PIL import Image
from blind_token_proxy import ocr_worker as w

def read(image, korean):
    # numpy·onnxruntime 의 DLL 이 불려 올 때 하는 일. 누가 stdin 을 읽고 있으면 Windows 는 여기서 멈춘다
    os.fstat(0); os.dup(0); os.isatty(0)
    try: os.lseek(0, 0, 1)
    except OSError: pass
    print("라이브러리가 마음대로 찍은 글 010-9999-8888", flush=True)
    os.write(1, b"native noise\\n")
    return [{"quad": [[0, 0], [9, 0], [9, 9], [0, 9]], "text": "010-1234-5678", "layer": 1}]

w.probe = lambda _: {"rapidocr": False}
w.read_rapidocr = read
sys.argv = ["w", "rapidocr", "", sys.argv[1]]
code = w.main()
MORE
w.exit_now(code)
"""


def real_main(tmp_path, more="", **kw):
    """진짜 main() 을 인식기만 바꿔 돌린다."""
    path = tmp_path / "touch.py"
    path.write_text(TOUCH.replace("MORE", more), encoding="utf-8")
    return SubprocessOcr(10, command=[sys.executable, str(path), str(os.getpid())], **kw)


def test_nobody_reads_stdin_while_libraries_load(tmp_path):
    began = time.monotonic()
    reading = real_main(tmp_path).read((300, 200), bytes(180_000))
    assert [f.text for f in reading.fragments] == ["010-1234-5678"] and time.monotonic() - began < 8


def test_worker_does_not_need_stdin_to_be_closed(tmp_path):
    """부모가 stdin 을 열어 둔 채여도 답한다. 보고된 재현 방법 그대로다."""
    path = tmp_path / "touch.py"
    path.write_text(TOUCH.replace("MORE", ""), encoding="utf-8")
    p = subprocess.Popen([sys.executable, str(path), str(os.getpid())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         cwd=ROOT, env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path), "PYTHONUTF8": "1"})
    p.stdin.write(b"10 10\n" + bytes(300))
    p.stdin.flush()
    try:
        assert p.wait(10) == 0 and p.stdout.read().startswith(ocr_worker.FRAME)  # 라이브러리가 찍은 글은 없다
    finally:
        p.kill()
        p.communicate()


def test_answer_is_used_even_if_the_worker_never_exits(tmp_path):
    began = time.monotonic()
    assert len(real_main(tmp_path, "time.sleep(60)").read((10, 10), bytes(300)).fragments) == 1
    assert time.monotonic() - began < 9


@pytest.mark.parametrize("size", [1, 7, 4096, 10 ** 6])
def test_frame_is_found_in_any_slicing_and_noise(size):
    body = json.dumps({"a": "가" * 50}).encode()
    data = b"noise\r\nBTPOCR1" + b"x" * 30 + ocr_worker.FRAME + b"%d\n" % len(body) + body + b"tail"
    answer = R._Answer()
    for at in range(0, len(data), size):
        if answer.feed(data[at:at + size]):
            break
    assert answer.body == body


def test_stages_are_names_only(tmp_path):
    seen = []
    noisy = "print('\\nbtp-ocr-stage 010-1234-5678\\nSECRET', file=sys.stderr, flush=True)"
    real_main(tmp_path, noisy, trace=seen.append).read((10, 10), bytes(300))
    assert set(seen) == {"spawn", "stdin_sent", "worker_ready", "probe_done", "ocr_done", "json_sent", "answer_received", "process_ended"} | (
        {"worker_started"})
    order = [seen.index(n) for n in ("spawn", "worker_started", "worker_ready", "probe_done", "ocr_done", "json_sent")]
    assert order == sorted(order) and seen[-1] == "process_ended"


@pytest.mark.parametrize("how", ["ready", "reading"])
def test_worker_dies_with_a_killed_parent(tmp_path, how):
    """부모가 강제로 끝나 뒷정리를 못 해도 자식은 남지 않는다."""
    pids = tmp_path / "pids"
    child = tmp_path / "child.py"
    child.write_text("import os,sys,time\nfrom blind_token_proxy import ocr_worker as w\n"
                     f"def read(*_):\n open({str(pids)!r},'w').write(str(os.getpid()));time.sleep(60)\n"
                     "w.probe=lambda _:{'rapidocr':False}\nw.read_rapidocr=read\nsys.argv=['w','rapidocr','',sys.argv[1]]\nw.main()\n", encoding="utf-8")
    parent = tmp_path / "parent.py"
    parent.write_text("import os,sys\nfrom blind_token_proxy.image_redact import SubprocessOcr\n"
                      + ("from blind_token_proxy import image_redact as r\nr.Job=lambda p:type('J',(),{'close':lambda s:None})()\n" if how == "ready" else "")
                      + f"SubprocessOcr(50,command=[sys.executable,{str(child)!r},str(os.getpid())]).read((9,9),bytes(243))\n", encoding="utf-8")
    p = subprocess.Popen([sys.executable, str(parent)], cwd=ROOT, env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(150):
        if pids.exists() and pids.read_text():
            break
        time.sleep(0.1)
    worker = int(pids.read_text())
    assert alive(worker)
    p.kill()
    p.wait()
    assert gone(worker)


def test_timeout_default_is_unchanged(settings):
    assert settings.ocr_timeout_seconds == 20


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 작업 개체")
def test_job_object_kills_when_closed():
    from blind_token_proxy.process_tree import Job

    p = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
    job = Job(p)
    assert job._handle
    job.close()
    assert p.wait(5) == 1


def test_worker_keeps_the_variables_windows_needs(tmp_path, monkeypatch):
    names = ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "SYSTEMROOT", "WINDIR", "NUMBER_OF_PROCESSORS", "PATH")
    for name in names:
        monkeypatch.setenv(name, os.environ.get(name) or "1")
    seen = tmp_path / "env"
    stub(tmp_path, READ + BODY + f"json.dump(dict(os.environ),open({str(seen)!r},'w'))\n" + ANSWER).read((4, 4), bytes(48))
    assert set(names) <= {k.upper() for k in json.loads(seen.read_text())}


# ---- 두 번 읽기는 필요할 때만 ----


def line_at(y, h, x=10, w=200):
    return {"quad": [[x, y], [x + w, y], [x + w, y + h], [x, y + h]], "text": "x", "layer": 1}


def test_second_reading_only_when_something_may_be_missed():
    pytest.importorskip("numpy")
    from PIL import ImageDraw

    page = Image.new("RGB", (400, 900), "white")
    draw = ImageDraw.Draw(page)
    draw.text((14, 100), "read", fill="black")
    sure = [line_at(95, 30)]
    assert ocr_worker.doubtful(page, sure, 0.95) is None
    assert ocr_worker.doubtful(page, [], 0.95) == ocr_worker.doubtful(page, sure, 0.5) == (0, 900)
    top, bottom = ocr_worker.doubtful(page, [line_at(95, 16)], 0.95)  # 작은 글씨
    assert top <= 71 and bottom >= 135 and bottom - top == 400
    for color in ("black", "#c8c8c8", "#e0e0e0"):  # 읽지 못한 흐린 글씨가 남았다
        other = page.copy()
        ImageDraw.Draw(other).text((20, 800), "missed", fill=color)
        top, bottom = ocr_worker.doubtful(other, sure, 0.95)
        assert top <= 776 and bottom >= 815
    tall = {"quad": [[280, 200], [300, 200], [300, 500], [280, 500]], "text": "x", "layer": 1}  # 세로로 누운 작은 글씨
    assert ocr_worker.doubtful(page, [*sure, tall], 0.95)


# ---- btp image-selftest ----


@pytest.fixture
def drawn(tmp_path):
    """자가 진단 사진의 번호 자리를 아는 가짜 인식기."""
    from blind_token_proxy import image_selftest

    _, (x0, y0, x1, y1) = image_selftest.sample()

    def make(quad=None, text="010-1234-5678", before=""):
        quad = quad or [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
        return stub(tmp_path, READ + BODY + REPLY + before + f"reply(json.dumps({{'engines':{{'stub':True}},'fragments':[{{'text':{text!r},'quad':{quad}}}]}}))\n", 4)
    return make


def test_selftest_success(settings, drawn, capsys):
    from blind_token_proxy import image_selftest

    assert image_selftest.run(settings, True, drawn(before="time.sleep(.5)\n")) == 0
    out, err = capsys.readouterr()
    assert "[성공] 가리기: 상자 1개(phone)" in out and "[성공] 남은 프로세스: 없음" in out and "(지켜본 자식 0개)" not in out
    assert [line.split()[1] for line in err.splitlines()] == ["spawn", "stdin_sent", "answer_received", "process_ended"]
    assert "1234" not in out + err


@pytest.mark.parametrize("kw, word", [
    (dict(quad=[[0, 0], [9, 0], [9, 9], [0, 9]]), "덮지 못함"), (dict(text="hello"), "덮지 못함"),
    (dict(before="time.sleep(30)\n"), "OCR_TIMEOUT (마지막 단계 stdin_sent"), (dict(before="sys.exit(1)\n"), "OCR_FAILED"),
])
def test_selftest_failure(settings, drawn, capsys, kw, word):
    from blind_token_proxy import image_selftest

    assert image_selftest.run(settings, True, drawn(**kw)) == 1
    out, _ = capsys.readouterr()
    assert word in out and "1234" not in out


def test_selftest_reports_a_process_left_behind(settings, drawn, capsys, monkeypatch):
    from blind_token_proxy import image_selftest

    left = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    try:
        name = image_selftest.processes()[left.pid][1]
        original = image_selftest.children_seen
        monkeypatch.setattr(image_selftest, "children_seen", lambda f: (original(f)[0], {left.pid: name}))
        assert image_selftest.run(settings, False, drawn()) == 1
        assert f"[실패] 남은 프로세스: {name}({left.pid})" in capsys.readouterr().out
    finally:
        left.kill()
        left.wait()


def test_selftest_command(monkeypatch, settings):
    got = []
    monkeypatch.setattr(cli.Settings, "from_env", lambda _: settings)
    monkeypatch.setattr(cli.image_selftest, "run", lambda s, v: got.append((s is settings, v)) or 0)
    assert cli.main(["image-selftest", "--verbose"]) == cli.main(["image-selftest"]) == 0 and got == [(True, True), (True, False)]
