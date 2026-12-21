"""outbound.py without the network (PD-0013's fetcher): the resolver and the connection pool are
the module's seams, faked here. Every resolved address must be public (a mixed answer, IPv4
carried in IPv6, and address literals refused), https only, one GET with no redirect, a JSON
content type, at most 8 KB, inside the deadline."""

import socket
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest
import urllib3

from mcp_core import outbound

URL = "https://agent.example.com/oauth/client.json"
PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"
DOCUMENT = b'{"client_id": "https://agent.example.com/oauth/client.json"}'


def answers(*addresses: str) -> list[tuple]:
    """getaddrinfo's shape: (family, type, proto, canonname, sockaddr)."""
    return [
        (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443))
        for a in addresses
    ]


@dataclass
class Clock:
    now: float = 1000.0

    def monotonic(self) -> float:
        return self.now


@dataclass
class Response:
    status: int = 200
    headers: dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})
    chunks: list[bytes] = field(default_factory=lambda: [DOCUMENT])
    # Seconds each read takes on the fake clock.
    read_takes: float = 0.0
    clock: Clock | None = None
    closed: bool = False

    def read1(self, amount: int) -> bytes:
        if self.clock is not None:
            self.clock.now += self.read_takes
        return self.chunks.pop(0)[:amount] if self.chunks else b""

    def close(self) -> None:
        self.closed = True


@dataclass
class Pool:
    """The connection pool, faked: what it was built for and asked, and its answer."""

    response: Response | None = None
    error: Exception | None = None
    built: list[tuple] = field(default_factory=list)
    requests: list[dict] = field(default_factory=list)

    def __call__(self, target, address, timeout):
        self.built.append((target, address, timeout))
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None

    def urlopen(self, method: str, path: str, **kwargs):
        self.requests.append({"method": method, "path": path, **kwargs})
        if self.error is not None:
            raise self.error
        return self.response


@pytest.fixture
def dns(monkeypatch):
    """host -> addresses; a host not listed does not resolve."""
    table: dict[str, list[str]] = {"agent.example.com": [PUBLIC_V4]}
    asked: list[tuple[str, int]] = []

    def resolve(host: str, port: int) -> list[tuple]:
        asked.append((host, port))
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        return answers(*table[host])

    monkeypatch.setattr(outbound, "resolve", resolve)
    return SimpleNamespace(table=table, asked=asked)


@pytest.fixture
def pool(monkeypatch):
    fake = Pool(response=Response())
    monkeypatch.setattr(outbound, "connection_pool", fake)
    return fake


def refused(url: str = URL) -> str:
    result = outbound.fetch_public_json(url)
    assert isinstance(result, outbound.Refused), result
    return result.reason


# ---------------------------------------------------------------- the request


def test_it_dials_the_checked_address_for_the_host_with_one_bare_get(dns, pool):
    assert outbound.fetch_public_json(URL) == outbound.Fetched(DOCUMENT)
    target, address, timeout = pool.built[0]
    assert (target.host, target.port, address) == ("agent.example.com", 443, PUBLIC_V4)
    assert timeout.read_timeout <= outbound.READ_TIMEOUT_SECONDS
    [request] = pool.requests
    assert (request["method"], request["path"]) == ("GET", "/oauth/client.json")
    assert request["redirect"] is False and request["preload_content"] is False
    assert request["headers"] == {
        "Host": "agent.example.com",
        "Accept": "application/json",
        "User-Agent": outbound.USER_AGENT,
    }
    assert pool.response.closed


def test_a_port_and_a_query_are_kept(dns, pool):
    assert isinstance(
        outbound.fetch_public_json("https://agent.example.com:8443/c?v=1"), outbound.Fetched
    )
    assert dns.asked == [("agent.example.com", 8443)]
    assert pool.requests[0]["path"] == "/c?v=1"
    assert pool.requests[0]["headers"]["Host"] == "agent.example.com:8443"
    assert isinstance(outbound.fetch_public_json("https://agent.example.com"), outbound.Fetched)
    assert pool.requests[1]["path"] == "/"


def test_the_real_pool_verifies_the_certificate_as_the_host():
    target = outbound._Target(host="agent.example.com", port=443, path="/")
    built = outbound._pool(target, PUBLIC_V4, urllib3.Timeout(connect=1, read=1))
    assert (built.host, built.port) == (PUBLIC_V4, 443)
    assert built.assert_hostname == "agent.example.com"
    assert built.conn_kw["server_hostname"] == "agent.example.com"
    assert built.cert_reqs == "CERT_REQUIRED"
    assert built.retries is False


def test_the_real_resolver_answers_a_literal_without_the_network():
    assert [answer[4][0] for answer in outbound._getaddrinfo("127.0.0.1", 443)] == ["127.0.0.1"]


# ---------------------------------------------------------------- refused before the fetch


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://agent.example.com/c", "not an https URL"),
        ("ftp://agent.example.com/c", "not an https URL"),
        ("https:///c", "not an https URL"),
        ("https://agent.example.com:99999/c", "not a URL"),
        ("https://[::1/c", "not a URL"),
    ],
)
def test_only_an_https_url_is_fetched(dns, pool, url, reason):
    assert refused(url) == reason
    assert pool.requests == []


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        # CGNAT (RFC 6598), where VPN overlays put their peers
        ["100.100.1.1"],  # topology example
        ["169.254.169.254"],  # cloud metadata
        ["::1"],
        ["fe80::1"],
        # One public answer does not vouch for the other.
        [PUBLIC_V4, "192.168.1.10"],  # topology example
        [PUBLIC_V6, "fd00::1"],
        ["::ffff:127.0.0.1"],  # IPv4-mapped
        ["2002:7f00:1::"],  # 6to4 of 127.0.0.1
        ["64:ff9b::7f00:1"],  # NAT64 of 127.0.0.1
        [],
    ],
)
def test_every_resolved_address_must_be_public(dns, pool, addresses):
    dns.table["agent.example.com"] = addresses
    assert refused() == "resolves to a non-public address"
    assert pool.requests == []


@pytest.mark.parametrize(
    ("url", "literal"),
    [("https://127.0.0.1/c", "127.0.0.1"), ("https://[::1]/c", "::1")],
)
def test_an_address_literal_is_judged_as_its_address(dns, pool, url, literal):
    dns.table[literal] = [literal]
    assert refused(url) == "resolves to a non-public address"


def test_a_public_ipv6_answer_and_a_mapped_public_v4_pass(dns, pool):
    dns.table["agent.example.com"] = [PUBLIC_V6, f"::ffff:{PUBLIC_V4}"]
    assert isinstance(outbound.fetch_public_json(URL), outbound.Fetched)
    assert pool.built[0][1] == PUBLIC_V6


@pytest.mark.parametrize("error", [socket.gaierror(socket.EAI_NONAME, "x"), UnicodeError("label")])
def test_a_name_that_does_not_resolve(monkeypatch, pool, error):
    def resolve(host, port):
        raise error

    monkeypatch.setattr(outbound, "resolve", resolve)
    assert refused() == "unresolvable"


# ---------------------------------------------------------------- refused answers


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 204, 404, 500])
def test_anything_but_200_is_refused_redirects_included(dns, pool, status):
    pool.response = Response(status=status, headers={"Location": "http://10.0.0.1/"})
    assert refused() == f"status {status}"
    assert pool.response.closed


@pytest.mark.parametrize(
    ("content_type", "json"),
    [
        ("application/json", True),
        ("Application/JSON; charset=utf-8", True),
        ("application/oauth-client-metadata+json", True),
        ("text/html", False),
        ("text/plain+json", False),
        ("", False),
    ],
)
def test_the_content_type_must_be_json(dns, pool, content_type, json):
    pool.response = Response(headers={"Content-Type": content_type} if content_type else {})
    result = outbound.fetch_public_json(URL)
    assert isinstance(result, outbound.Fetched) is json
    assert outbound.is_json(content_type) is json


def test_a_body_of_8_kb_passes_and_one_byte_more_is_refused(dns, pool):
    chunk = outbound.READ_CHUNK_BYTES
    full = [b"x" * chunk] * (outbound.MAX_DOCUMENT_BYTES // chunk)
    pool.response = Response(chunks=list(full))
    assert outbound.fetch_public_json(URL) == outbound.Fetched(b"".join(full))
    pool.response = Response(chunks=[*full, b"x"])
    assert refused() == "over 8192 bytes"
    assert pool.response.closed


def test_the_deadline_spans_the_whole_fetch(monkeypatch, dns, pool):
    clock = Clock()
    monkeypatch.setattr(outbound, "time", clock)
    # Each read within its own timeout, but together past the deadline.
    pool.response = Response(chunks=[b"{"] * 4, read_takes=2.0, clock=clock)
    assert refused() == "over 5 s"
    assert pool.response.closed


def test_a_transport_failure_is_refused_by_its_class(dns, pool):
    pool.error = urllib3.exceptions.ConnectTimeoutError("slow")
    assert refused() == "unreachable (ConnectTimeoutError)"
