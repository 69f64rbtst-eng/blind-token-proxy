"""SSRF 차단. 이름을 한 번만 해석하고, 모든 IP 를 검사한 뒤, 검사한 그 IP 로 접속한다."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import httpx

_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "64:ff9b::/96", "::ffff:0:0/96",
    "2002::/16", "2001::/32",  # 6to4·Teredo: 안에 사설 IPv4 를 숨길 수 있다
)]


class SSRFBlocked(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ValidatedTarget:
    scheme: str
    host: str
    port: int
    path_with_query: str
    connect_ip: str
    is_mock: bool

    @property
    def path(self) -> str:
        return self.path_with_query.partition("?")[0]


def _normalize_host(host: str) -> str:
    host = host.lower().removesuffix(".")
    try:
        return host if ":" in host else host.encode("idna").decode("ascii")
    except UnicodeError:
        raise SSRFBlocked("INVALID_HOST") from None


def _is_ip_like(host: str) -> bool:
    """IP 리터럴과, 일부 해석기가 IP 로 읽는 표기(2130706433, 0x7f.1, 127.1)."""
    last = host.rpartition(".")[2]
    return ":" in host or last.isdigit() or bool(re.fullmatch(r"0x[0-9a-f]*", last))


def split_host_entry(entry: str) -> tuple[str, int | None]:
    """정책의 'host' 또는 'host:port'. 와일드카드는 없다."""
    m = re.fullmatch(r"([^\s:/@\\*?#%\[\]]+)(?::(\d{1,5}))?", entry)
    if not m:
        raise SSRFBlocked("INVALID_HOST_ENTRY")
    host, port = _normalize_host(m[1]), int(m[2]) if m[2] else None
    if not host or (port is not None and not 0 < port < 65536):
        raise SSRFBlocked("INVALID_HOST_ENTRY")
    return host, port


def host_allowed(host: str, port: int, explicit_port: bool, scheme: str, entries: list[str]) -> bool:
    for entry in entries:
        want_host, want_port = split_host_entry(entry)
        if want_host != host:
            continue
        if want_port == port or (want_port is None and not explicit_port and scheme == "https"):
            return True
    return False


def domain_allowed(entry: str, domains: tuple[str, ...]) -> bool:
    """정책의 host 항목이 운영자가 정한 도메인 목록 안에 있는가. 목록이 비면 정책만 본다."""
    host, port = split_host_entry(entry)
    return not domains or any(
        (host, port or 443) == (h, p or 443) for h, p in map(split_host_entry, domains)
    )


def _check_path(raw: str) -> None:
    decoded = unquote(raw)
    if (
        not raw.startswith("/")
        or "//" in raw
        or re.search(r"%2e|%2f|%5c|%00", raw + decoded, re.I)
        or re.search(r"[\\\x00-\x1f]", decoded)
        or any(seg.partition(";")[0] in (".", "..") for seg in decoded.split("/"))
    ):
        raise SSRFBlocked("INVALID_PATH")


def _check_ip(text: str, allow_loopback: bool) -> str:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise SSRFBlocked("INVALID_ADDRESS") from None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if allow_loopback and ip == ipaddress.ip_address("127.0.0.1"):
        return str(ip)
    if not ip.is_global or ip.is_multicast or any(ip in net for net in _BLOCKED if net.version == ip.version):
        raise SSRFBlocked("PRIVATE_ADDRESS")
    return str(ip)


def validate_target(
    url: str, allowed_hosts: list[str], allow_local_mock: bool, mock_shop_url: str
) -> ValidatedTarget:
    # urlsplit 은 탭·줄바꿈을 조용히 지우므로 먼저 거부한다.
    if re.search(r"[\s\\\x00-\x1f\x7f]", url):
        raise SSRFBlocked("INVALID_URL")
    try:
        parts = urlsplit(url)
        port, host = parts.port, parts.hostname
        mock = urlsplit(mock_shop_url)
        mock_port = mock.port or 80
    except ValueError:
        raise SSRFBlocked("INVALID_URL") from None
    if parts.scheme not in ("http", "https") or not host:
        raise SSRFBlocked("SCHEME_NOT_ALLOWED")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise SSRFBlocked("INVALID_URL")

    host = _normalize_host(host)
    explicit_port = port is not None
    port = port if explicit_port else {"http": 80, "https": 443}[parts.scheme]
    is_mock = (
        allow_local_mock
        and mock.hostname == "127.0.0.1"
        and (parts.scheme, host, port) == (mock.scheme, "127.0.0.1", mock_port)
    )
    if not is_mock:
        if parts.scheme != "https":
            raise SSRFBlocked("SCHEME_NOT_ALLOWED")
        if _is_ip_like(host):
            raise SSRFBlocked("IP_LITERAL_NOT_ALLOWED")
    if not host_allowed(host, port, explicit_port, parts.scheme, allowed_hosts):
        raise SSRFBlocked("HOST_NOT_ALLOWED")
    path = parts.path or "/"
    _check_path(path)

    # 여기서 한 번만 해석한다. 이후에는 이름을 쓰지 않으므로 DNS 응답이 바뀌어도 소용없다.
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise SSRFBlocked("DNS_FAILED") from None
    if not answers:
        raise SSRFBlocked("DNS_FAILED")
    ips = [_check_ip(answer[4][0], allow_loopback=is_mock) for answer in answers]
    return ValidatedTarget(
        parts.scheme, host, port, path + (f"?{parts.query}" if parts.query else ""), ips[0], is_mock
    )


def create_client(
    timeout_seconds: float, connect_seconds: float, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    """리다이렉트를 따라가지 않고, 환경변수 프록시·netrc 도 쓰지 않는다. 연결이 안 돼도 다시 시도하지 않는다."""
    return httpx.Client(
        trust_env=False, follow_redirects=False,
        timeout=httpx.Timeout(timeout_seconds, connect=connect_seconds),
        transport=transport or httpx.HTTPTransport(retries=0, trust_env=False),
    )


def build_pinned_request(
    client: httpx.Client, target: ValidatedTarget, method: str, path_with_query: str,
    headers: dict[str, str | bytes], body_bytes: bytes | None,
) -> httpx.Request:
    """검사한 IP 로 접속하되, Host 와 TLS 인증서 확인은 원래 이름으로 한다."""
    default_port = {"http": 80, "https": 443}[target.scheme]
    suffix = "" if target.port == default_port else f":{target.port}"
    ip = f"[{target.connect_ip}]" if ":" in target.connect_ip else target.connect_ip
    return client.build_request(
        method,
        f"{target.scheme}://{ip}{suffix}{path_with_query}",
        headers={**headers, "Host": target.host + suffix},
        content=body_bytes,
        extensions={"sni_hostname": target.host} if target.scheme == "https" else {},
    )
