"""btp image-model: 한글 모델을 넣고 받는 길. 진짜 네트워크와 진짜 모델은 쓰지 않는다."""
from __future__ import annotations

import hashlib
import logging
import os
import re
import socket
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

from blind_token_proxy import cli, doctor, image_model
from blind_token_proxy.keys import ConfigError

GOOD = b"model" * 1000
PUBLIC = "140.82.121.4"
SECRETS = ("hunter2", "topsecret", "alice")
RELEASE = "https://release-assets.githubusercontent.com/github-production-release-asset/1/ab-cd?sp=r&sig=topsecret%2Fa%3D"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    """빈 상태 폴더, 작은 가짜 모델. 이름 찾기와 접속은 시험이 정해 주지 않으면 실패한다."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "state"))
    monkeypatch.delenv(image_model.URL_VARIABLE, raising=False)
    monkeypatch.setattr(image_model, "SHA256", hashlib.sha256(GOOD).hexdigest())
    monkeypatch.setattr(image_model, "MAX_SIZE", len(GOOD) + 100)
    monkeypatch.setattr(image_model, "CHUNK", 512)

    def no_network(*a, **kw):
        pytest.fail("네트워크를 썼다")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    return tmp_path / "state" / "blind-token-proxy"


class Net:
    """주소 → 답. 접속은 IP 로 오므로 Host 로 원래 주소를 되살린다."""

    def __init__(self, monkeypatch, answers, ips=None):
        self.asked, self.looked_up, self.answers, self.ips = [], [], answers, ips or {}
        monkeypatch.setattr(socket, "getaddrinfo", self._resolve)
        real = image_model.create_client
        monkeypatch.setattr(image_model, "create_client", lambda a, b, _: real(a, b, httpx.MockTransport(self._answer)))

    def _resolve(self, host, port, **kw):
        self.looked_up.append(host)
        ips = self.ips.get(host, [PUBLIC])
        if not ips:
            raise socket.gaierror("topsecret")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]

    def _answer(self, request):
        host = request.headers["host"]
        assert request.url.host in self.ips.get(host, [PUBLIC]) and request.extensions["sni_hostname"] == host
        url = f"https://{host}{request.url.raw_path.decode()}"
        self.asked.append(url)
        answer = self.answers(url) if callable(self.answers) else self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer


def to(url, status=302):
    return httpx.Response(status, headers={"location": url})


def ok(content=GOOD):
    return httpx.Response(200, content=content)


def run(capsys, *args):
    code = cli.main(["image-model", *map(str, args)])
    got = capsys.readouterr()
    return code, got.out + got.err


def files(folder):
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


@pytest.fixture
def old(state):
    """전에 넣어 둔 파일."""
    state.mkdir(parents=True)
    (state / image_model.NAME).write_bytes(b"old")

    def unchanged():
        assert files(state) == [image_model.NAME] and (state / image_model.NAME).read_bytes() == b"old"

    return unchanged


# ---- --from ----


def test_import_replaces_in_one_step(state, old, tmp_path, monkeypatch, capsys):
    source, moved, real = tmp_path / "받은 파일.onnx", [], os.replace
    source.write_bytes(GOOD)

    def replace(a, b):
        old_still_there = (state / image_model.NAME).read_bytes() == b"old"
        moved.append((Path(a).parent, Path(a).read_bytes() == GOOD, Path(b), old_still_there))
        real(a, b)

    monkeypatch.setattr(os, "replace", replace)
    code, text = run(capsys, "--from", source)
    assert code == 0 and moved == [(state, True, state / image_model.NAME, True)], text
    assert files(state) == [image_model.NAME] and image_model.installed_model() == state / image_model.NAME
    assert source.read_bytes() == GOOD
    if os.name == "posix":
        assert (state / image_model.NAME).stat().st_mode & 0o777 == 0o600


def test_import_can_read_the_installed_file_itself(state, capsys, tmp_path):
    (tmp_path / "m").write_bytes(GOOD)
    assert run(capsys, "--file", tmp_path / "m")[0] == 0  # 전에 쓰던 이름도 된다
    assert run(capsys, "--from", state / image_model.NAME)[0] == 0 and image_model.installed_model()


@pytest.mark.parametrize("content, word", [
    (GOOD[:-1] + b"?", "SHA-256"), (b"", "SHA-256"), (GOOD + b"x" * 101, "상한"),
])
def test_wrong_file_changes_nothing(old, tmp_path, capsys, content, word):
    (tmp_path / "bad").write_bytes(content)
    code, text = run(capsys, "--from", tmp_path / "bad")
    assert code == 2 and word in text and "쓰지 않았습니다" in text
    old()


def test_reading_stops_at_the_limit(old, monkeypatch):
    read = []

    def endless():
        while True:
            read.append(1)
            yield b"x" * 512

    with pytest.raises(ConfigError, match="상한"):
        image_model._install(endless())
    assert len(read) <= len(GOOD) // 512 + 2
    old()


@pytest.mark.parametrize("error", [KeyboardInterrupt, MemoryError, OSError("topsecret")])
def test_interruption_leaves_no_temporary_file(old, monkeypatch, error):
    def broken():
        yield GOOD[:100]
        raise error

    with pytest.raises(BaseException) as e:
        image_model._install(broken())
    assert "topsecret" not in str(e.value)
    old()
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(PermissionError("topsecret")))
    with pytest.raises(ConfigError, match="저장하지 못했습니다"):
        image_model._install([GOOD])
    old()


def test_only_old_leftovers_are_swept(state, old):
    stale, fresh, other = (state / n for n in (f"{image_model.NAME}.a.tmp", f"{image_model.NAME}.b.tmp", "c.tmp"))
    for path in (stale, fresh, other):
        path.write_bytes(b"x")
    for path in (stale, other):
        os.utime(path, (1, 1))
    image_model._install([GOOD])
    assert files(state) == sorted([image_model.NAME, fresh.name, other.name])


def test_links_and_special_files_are_refused(old, tmp_path, capsys, monkeypatch):
    good = tmp_path / "good"
    good.write_bytes(GOOD)
    refused = [tmp_path]
    try:
        (tmp_path / "link").symlink_to(good)
        refused.append(tmp_path / "link")
    except OSError:
        pass  # Windows 는 권한이 없으면 링크를 만들지 못한다. 아래 재파스 검사가 대신한다
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe")
        refused += [tmp_path / "pipe", "/dev/zero"]
    for path in refused:
        code, text = run(capsys, "--from", path)
        # Wine 은 링크를 살펴보지 못해 '읽지 못했습니다'로 끝난다. 거부하는 것은 같다
        assert code == 2 and ("일반 파일만" in text or os.name == "nt"), path
    assert run(capsys, "--from", tmp_path / "none")[0] == 2
    real = os.lstat

    class Junction:
        st_file_attributes, st_mode = 0x400, real(good).st_mode

    monkeypatch.setattr(os, "lstat", lambda p, **kw: Junction if Path(p) == good else real(p, **kw))
    code, text = run(capsys, "--from", good)
    assert code == 2 and "일반 파일만" in text
    old()


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW 가 없다")
def test_file_swapped_for_a_link_after_the_check(old, tmp_path, monkeypatch, capsys):
    good, link = tmp_path / "good", tmp_path / "link"
    good.write_bytes(GOOD)
    link.symlink_to(good)
    real = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, **kw: real(good if Path(p) == link else p, **kw))
    assert run(capsys, "--from", link)[0] == 2
    old()


def test_network_paths_are_refused_before_touching_them(old, monkeypatch, capsys):
    monkeypatch.setattr(os.path, "splitdrive", lambda p: ("\\\\server\\share", "\\m"))
    monkeypatch.setattr(os, "lstat", lambda *a, **kw: pytest.fail("경로를 열어 보았다"))
    with pytest.raises(ConfigError, match="네트워크 경로"):
        next(image_model._read_file(Path("m")))


@pytest.mark.parametrize("args", [
    ("--from", "x", "--allow-legacy-cdn"), ("--allow-legacy-cdn", "--from", "x"), ("--print-info", "--from", "x"),
])
def test_options_that_exclude_each_other(args, state, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["image-model", *args])
    assert e.value.code == 2 and "not allowed with" in capsys.readouterr().err and not state.exists()


# ---- 받기 ----


@pytest.mark.parametrize("host", ["release-assets.githubusercontent.com", "objects.githubusercontent.com"])
def test_github_release_redirect(state, monkeypatch, capsys, host):
    asset = RELEASE.replace("release-assets.githubusercontent.com", host)
    net = Net(monkeypatch, {image_model.URL: to(asset), asset: ok()}, {host: ["185.199.108.133", "2606:50c0:8000::154"]})
    code, text = run(capsys)
    assert code == 0 and net.asked == [image_model.URL, asset] and image_model.installed_model(), text
    assert net.looked_up == ["github.com", host] and files(state) == [image_model.NAME]


def test_default_address():
    assert image_model.URL == ("https://github.com/69f64rbtst-eng/blind-token-proxy/releases/download/v0.4.2/"
                               "korean_PP-OCRv5_rec_mobile.onnx")


@pytest.mark.parametrize("answer, word", [
    (httpx.Response(404), "HTTP 404"), (httpx.Response(500), "HTTP 500"), (httpx.Response(304), "HTTP 304"),
    (httpx.ConnectError("topsecret"), "접속하지"), (httpx.ReadTimeout("topsecret"), "접속하지"),
])
def test_failure_tells_how_to_import_and_never_falls_back(old, monkeypatch, capsys, answer, word):
    net = Net(monkeypatch, lambda _: answer)
    code, text = run(capsys)
    assert code == 2 and word in text and "--from <파일>" in text and "--print-info" in text
    assert net.looked_up == ["github.com"] and net.asked == [image_model.URL] and "topsecret" not in text
    assert "modelscope" not in text
    with pytest.raises(ConfigError, match="github.com"):
        image_model.download_model()  # 아무것도 적지 않으면 허용하지 않은 것이다
    old()


def test_legacy_cdn_only_when_asked(state, monkeypatch, capsys):
    def answers(url):
        return httpx.Response(404) if "github.com" in url else to("https://cdn-lfs-cn-1.modelscope.cn/m") if "www." in url else ok()

    net = Net(monkeypatch, answers)
    assert run(capsys)[0] == 2 and not any("modelscope" in h for h in net.looked_up)
    code, text = run(capsys, "--allow-legacy-cdn")
    assert code == 0 and "modelscope.cn" in text and image_model.installed_model()
    assert net.looked_up[1:] == ["github.com", "www.modelscope.cn", "cdn-lfs-cn-1.modelscope.cn"]
    net.asked.clear()
    net.answers = {image_model.URL: ok()}
    assert run(capsys, "--allow-legacy-cdn")[0] == 0 and net.asked == [image_model.URL]  # 기본 주소가 먼저다


@pytest.mark.parametrize("answer", [lambda: ok(b"other"), lambda: to("https://inside.example/")])
def test_wrong_content_is_not_a_reason_to_fall_back(old, monkeypatch, capsys, answer):
    net = Net(monkeypatch, lambda _: answer(), {"inside.example": ["10.0.0.1"]})
    assert run(capsys, "--allow-legacy-cdn")[0] == 2 and not any("modelscope" in h for h in net.looked_up)
    old()


@pytest.mark.parametrize("host", ["modelscope.cn", "www.modelscope.cn", "WWW.ModelScope.CN."])
def test_legacy_host_is_refused_by_any_road(old, monkeypatch, capsys, host):
    net = Net(monkeypatch, lambda _: to(f"https://{host}/m"))
    code, text = run(capsys)
    assert code == 2 and "--allow-legacy-cdn" in text and net.looked_up == ["github.com"]
    monkeypatch.setenv(image_model.URL_VARIABLE, f"https://{host}/m")
    assert run(capsys)[0] == 2 and net.looked_up == ["github.com"]
    old()


def test_own_address_comes_first(state, tmp_path, monkeypatch, capsys):
    net = Net(monkeypatch, lambda url: ok() if url == "https://mirror.example/m?token=topsecret" else httpx.Response(404))
    monkeypatch.setenv(image_model.URL_VARIABLE, "https://mirror.example/m?token=topsecret")
    assert run(capsys)[0] == 0 and net.asked == ["https://mirror.example/m?token=topsecret"]
    monkeypatch.delenv(image_model.URL_VARIABLE)
    (tmp_path / ".env").write_text(f"{image_model.URL_VARIABLE}=https://other.example/m\n")
    assert run(capsys)[0] == 2 and net.asked[1:] == ["https://other.example/m"]  # 조용히 다른 곳으로 가지 않는다


BAD_ADDRESSES = [
    "http://mirror.example/m", "file:///etc/passwd", "ftp://mirror.example/m", "https://127.0.0.1/m",
    "https://169.254.169.254/latest/meta-data", "https://[::1]/m", "https://[::ffff:127.0.0.1]/m", "https://10.0.0.1/m",
    "https://2130706433/m", "https://0x7f.1/m", "https://mirror.example:99999/m", "https://[/m",
    "https://alice:hunter2@mirror.example/m",
]


@pytest.mark.parametrize("url", BAD_ADDRESSES)
def test_bad_addresses_are_refused(old, monkeypatch, capsys, url):
    net = Net(monkeypatch, lambda _: to(url))
    code, text = run(capsys)
    assert code == 2 and len(net.asked) == 1 and net.looked_up == ["github.com"], text  # 리다이렉트로 와도
    monkeypatch.setenv(image_model.URL_VARIABLE, url)
    code, more = run(capsys)
    assert code == 2 and len(net.asked) == 1 and net.looked_up == ["github.com"]  # 처음부터 적어도
    assert not any(s in text + more for s in SECRETS)
    old()


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1",
    "::1", "::", "::ffff:127.0.0.1", "::ffff:192.168.0.1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1",
])
def test_every_resolved_ip_must_be_public(old, monkeypatch, capsys, ip):
    net = Net(monkeypatch, lambda _: to("https://inside.example/m?token=topsecret"), {"inside.example": [PUBLIC, ip]})
    code, text = run(capsys)
    assert code == 2 and "PRIVATE_ADDRESS" in text and "https://inside.example/m" in text and "topsecret" not in text
    assert net.asked == [image_model.URL]
    old()


def test_public_ipv4_written_as_ipv6_is_fine(state, monkeypatch, capsys):
    Net(monkeypatch, lambda _: ok(), {"github.com": [f"::ffff:{PUBLIC}", PUBLIC]})
    assert run(capsys)[0] == 0


@pytest.mark.parametrize("times, code", [(5, 0), (6, 2), (50, 2)])
def test_redirect_limit(state, monkeypatch, capsys, times, code):
    net = Net(monkeypatch, lambda _: to(f"/hop{len(net.asked)}") if len(net.asked) <= times else ok())
    assert run(capsys)[0] == code and len(net.asked) == 6
    assert files(state) == ([image_model.NAME] if code == 0 else [])


@pytest.mark.parametrize("answer, word", [
    (lambda: ok(b"other"), "SHA-256"), (lambda: ok(GOOD + b"x" * 101), "상한"),
    (lambda: httpx.Response(200, content=GOOD, headers={"content-encoding": "br"}), "압축"),
])
def test_wrong_download_changes_nothing(old, monkeypatch, capsys, answer, word):
    Net(monkeypatch, lambda _: answer())
    code, text = run(capsys)
    assert code == 2 and word in text
    old()


def test_download_cut_in_the_middle(old, monkeypatch, capsys):
    class Cut(httpx.SyncByteStream):
        def __iter__(self):
            yield GOOD[:600]
            raise httpx.ReadError("topsecret")

    Net(monkeypatch, lambda _: httpx.Response(200, stream=Cut()))
    code, text = run(capsys)
    assert code == 2 and "끊겼습니다" in text and "topsecret" not in text
    old()


@pytest.mark.parametrize("answer", [httpx.Response(403), httpx.ConnectError("x"), None])
def test_address_secrets_never_reach_output_or_logs(monkeypatch, capsys, caplog, answer):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv(image_model.URL_VARIABLE, "https://mirror.example/dir/m?token=topsecret")
    Net(monkeypatch, lambda _: answer, {} if answer else {"mirror.example": []})
    code, text = run(capsys)
    assert code == 2 and "https://mirror.example/dir/m" in text and "topsecret" not in text + caplog.text


@pytest.mark.parametrize("url, shown", [
    ("https://alice:hunter2@h.example:8443/a/b?token=topsecret#topsecret", "https://h.example/a/b"),
    ("https://alice:1/hunter2@h.example/a", "https://alice/…"), ("https://alice:hun/ter2@h.example/a", "(올바르지 않은 주소)"),
    ("https:alice:hunter2@h.example", "(올바르지 않은 주소)"), ("https://h.example/\x1b[31m한", "https://h.example/?[31m?"),
])
def test_safe_url(url, shown):
    assert image_model.safe_url(url) == shown


@pytest.mark.parametrize("url", ["https:///m", "https://ｍodelscope.cn/m", "mirror.example/m", "  ", "https://" + "a" * 300])
def test_malformed_own_address(old, monkeypatch, capsys, url):
    net = Net(monkeypatch, lambda _: ok())
    monkeypatch.setenv(image_model.URL_VARIABLE, url)
    assert run(capsys)[0] == 2 and not net.asked and not net.looked_up
    old()


# ---- --print-info, doctor, 저장소 ----


def test_print_info(state, capsys):
    code, text = run(capsys, "--print-info")
    assert code == 0 and not state.exists()
    for word in (image_model.NAME, image_model.SHA256, f"{image_model.MAX_SIZE:,}", str(state / image_model.NAME),
                 "PaddleOCR", "PP-OCRv5", "Apache License 2.0", "btp image-model --from"):
        assert word in text


def test_doctor_recalculates_the_hash(state):
    assert list(doctor._model()) == []
    image_model._install([GOOD])
    ((level, _, text),) = doctor._model()
    assert level == "OK" and "SHA-256" in text
    path = state / image_model.NAME
    before = path.stat()
    path.write_bytes(GOOD[:-1] + b"L")  # 크기도 시각도 같다
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    ((level, _, text),) = doctor._model()
    assert level == "FAIL" and "[위험]" in text and "--from <파일>" in text and image_model.installed_model() is None
    path.unlink()
    path.mkdir()
    assert next(doctor._model())[0] == "FAIL"


def test_doctor_shows_the_model_line(state, settings, monkeypatch):
    image_model._install([GOOD])
    (state / image_model.NAME).write_bytes(b"changed")
    monkeypatch.setattr(doctor.Settings, "from_env", classmethod(lambda *_: settings))
    assert {name: level for level, name, _ in doctor.run("none")}["한글 모델"] == "FAIL"


def test_constants_live_in_one_place_and_no_model_is_committed():
    root = Path(image_model.__file__).parent
    for path in root.glob("*.py"):
        if path.name != "image_model.py":
            text = path.read_text(encoding="utf-8")
            assert "korean_PP-OCRv5" not in text and "modelscope.cn" not in text and not re.search(r"cd6e2ea50f69", text), path
    assert not [p for p in root.parent.rglob("*.onnx")] and "*.onnx" in (root.parent / ".gitignore").read_text()
    assert urlsplit(image_model.URL).path.endswith(image_model.NAME) and image_model.LEGACY_URL.endswith(image_model.NAME)
