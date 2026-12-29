import socket

import httpx
import pytest
from conftest import Api, assert_clean, assert_denied, order

from blind_token_proxy import netguard
from blind_token_proxy.netguard import SSRFBlocked, validate_target

MOCK = "http://127.0.0.1:8001"
SHOP = ["shop.example.com"]


@pytest.fixture
def dns(monkeypatch):
    """getaddrinfo 를 바꿔 끼우고 호출을 기록한다."""
    class Dns:
        answers = ["8.8.8.8"]
        calls: list = []

    state = Dns()
    state.calls = []

    def fake(host, port, *args, **kwargs):
        state.calls.append(host)
        family = lambda ip: socket.AF_INET6 if ":" in ip else socket.AF_INET  # noqa: E731
        return [(family(ip), socket.SOCK_STREAM, 6, "", (ip, port)) for ip in state.answers]

    monkeypatch.setattr(netguard.socket, "getaddrinfo", fake)
    return state


def check(url, hosts=SHOP, mock=False):
    return validate_target(url, hosts, mock, MOCK)


def blocked(url, hosts=SHOP, mock=False):
    with pytest.raises(SSRFBlocked) as e:
        check(url, hosts, mock)
    return e.value.code


def test_private_ip_literal_host_denied(dns):
    blocked("http://10.0.0.5/")
    for host in ("10.0.0.5", "8.8.8.8", "[::1]"):  # 허용 목록에 적어도 IP 리터럴은 안 된다
        assert blocked(f"https://{host}/", [host]) == "IP_LITERAL_NOT_ALLOWED"
    assert dns.calls == []


def test_dns_private_answer_denied(dns):
    dns.answers = ["10.0.0.5"]
    assert blocked("https://shop.example.com/") == "PRIVATE_ADDRESS"


def test_dns_mixed_public_private_denied(dns):
    dns.answers = ["8.8.8.8", "127.0.0.1"]
    assert blocked("https://shop.example.com/") == "PRIVATE_ADDRESS"


@pytest.mark.parametrize("ip", [
    "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "fe80::1", "fc00::1", "64:ff9b::7f00:1", "2002:7f00:1::", "::",
])
def test_ipv6_loopback_and_mapped_denied(dns, ip):
    dns.answers = [ip]
    assert blocked("https://shop.example.com/") == "PRIVATE_ADDRESS"


@pytest.mark.parametrize("ip", ["169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "198.18.0.1", "255.255.255.255"])
def test_link_local_metadata_denied(dns, ip):
    dns.answers = [ip]
    assert blocked("https://shop.example.com/") == "PRIVATE_ADDRESS"


@pytest.mark.parametrize("host", ["2130706433", "0x7f000001", "127.1", "0177.0.0.1", "0x7f.1"])
def test_decimal_and_hex_host_denied(dns, host):
    for scheme in ("http", "https"):
        blocked(f"{scheme}://{host}/", [host], mock=True)
    assert dns.calls == []


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8001@evil.example/", "http://evil@127.0.0.1:8001/", "http://@127.0.0.1:8001/",
    "http://127.0.0.1:8001\\@evil.example/", "http://127.0.0.1:8001/\r\nX: 1", "http://127.0.0.1:8001/#f",
])
def test_userinfo_trick_denied(dns, url):
    blocked(url, ["127.0.0.1:8001"], mock=True)
    assert dns.calls == []


def test_trailing_dot_and_case_normalized(dns):
    assert check("https://SHOP.example.COM./a").host == "shop.example.com"
    blocked("https://shop.example.com../")
    dns.answers = ["127.0.0.1"]
    assert check("http://127.0.0.1.:8001/", ["127.0.0.1:8001"], mock=True).is_mock
    blocked("http://127.0.0.1.:8002/", ["127.0.0.1:8002"], mock=True)


def test_ports_must_match_policy(dns):
    assert check("https://shop.example.com/").port == 443
    blocked("https://shop.example.com:8443/")
    assert check("https://shop.example.com:8443/", ["shop.example.com:8443"]).port == 8443


def test_local_mock_blocked_when_flag_off(client, mock_server):
    from dataclasses import replace

    off = Api(replace(client.settings, allow_local_mock=False), mock_server)
    assert_denied(off.call(order(off.issue())))
    assert mock_server.received == []


def test_local_mock_allows_only_exact_mock_origin(dns):
    dns.answers = ["127.0.0.1"]
    assert check(MOCK + "/orders", ["127.0.0.1:8001"], mock=True).is_mock
    blocked("http://127.0.0.1:8002/", ["127.0.0.1:8002"], mock=True)
    blocked("http://localhost:8001/", ["localhost:8001"], mock=True)
    blocked("https://localhost:8001/", ["localhost:8001"], mock=True)
    blocked("https://127.0.0.1:8001/", ["127.0.0.1:8001"], mock=True)


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://shop.example.com/", "gopher://shop.example.com/", "http://shop.example.com/",
    "//shop.example.com/", "shop.example.com",
])
def test_scheme_file_ftp_gopher_denied(dns, url):
    assert blocked(url) == "SCHEME_NOT_ALLOWED"


def test_pinned_ip_request_shape(dns):
    seen = []
    transport = httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(200))[1])
    with netguard.create_client(5, 5, transport) as http:
        assert http.follow_redirects is False and http.trust_env is False
        target = check("https://shop.example.com/a?b=1")
        http.send(netguard.build_pinned_request(http, target, "POST", "/a?b=2", {}, b"{}"))
        dns.answers = ["2606:4700::1111"]
        target = check("https://shop.example.com:8443/", ["shop.example.com:8443"])
        http.send(netguard.build_pinned_request(http, target, "GET", "/", {}, None))
    assert str(seen[0].url) == "https://8.8.8.8/a?b=2"
    assert seen[0].headers["host"] == "shop.example.com"
    assert seen[0].extensions["sni_hostname"] == "shop.example.com"
    assert str(seen[1].url) == "https://[2606:4700::1111]:8443/"
    assert seen[1].headers["host"] == "shop.example.com:8443"


def test_getaddrinfo_called_once_per_request(client, mock_server, dns):
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    api = Api(client.settings, mock_server, httpx.MockTransport(upstream))
    alias = api.issue(policy={"allowed_hosts": SHOP})
    r = api.call(order(alias), url="https://shop.example.com/orders")
    assert r.status_code == 200, r.text
    assert dns.calls == ["shop.example.com"]
    assert seen[0].url.host == "8.8.8.8"


def test_redirect_302_not_followed(client, mock_server):
    r = client.call(order(client.issue()), path="/orders/redirect")
    assert (r.status_code, r.json()["error"]) == (502, "PROXY_FAIL_CLOSED")
    assert "evil.example" not in r.text and "location" not in r.headers
    assert_clean(r.text)
    assert len(mock_server.received) == 1
    assert client.audit()[-1]["reason_code"] == "REDIRECT_BLOCKED"


def test_hop_by_hop_and_host_headers_not_forwarded(client, mock_server):
    alias = client.issue()
    r = client.call(order(alias), headers={
        "Host": "evil.example", "Connection": "X-Bad", "X-Forwarded-For": "1.2.3.4", "Cookie": "a=b",
        "Authorization": "Bearer x", "X-Custom": "1", "Accept": "application/json",
    })
    assert r.status_code == 201
    got = mock_server.received[-1]["headers"]
    assert got["host"] == mock_server.host and got["accept"] == "application/json"
    assert not {"x-forwarded-for", "cookie", "authorization", "x-custom"} & got.keys()
    assert got.get("connection") != "X-Bad"
    for value in ("a\r\nX-Evil: 1", "a\x00"):
        assert client.call(order(alias), headers={"Accept": value}).status_code == 400
