"""The one fetch of a stranger's URL an MCP server makes: an OAuth client's metadata document
(clients.py; PD-0013), on every authorize request and never cached.

The URL is anyone's, and the server may sit on a private network beside other services, so the
fetch is pinned to what was checked:
  - https only, on the URL's own port;
  - the host resolved once, and refused unless EVERY address it resolves to is globally
    reachable (`is_global`, with an IPv4 address carried inside IPv6 judged as that IPv4), so a
    name that answers one public and one private address cannot be steered to the private one;
  - the first checked address dialled directly, the certificate verified against the URL's host
    (SNI and hostname check), so there is no second lookup to rebind;
  - one GET with no cookies, credentials or redirects (a 3xx is refused like any non-200);
  - a JSON content type, at most MAX_DOCUMENT_BYTES, within FETCH_DEADLINE_SECONDS.

Every refusal is a Refused naming why (the caller logs the host and that reason, never the body).
`resolve` and `connection_pool` are the seams tests replace: no test reaches the network.

GOTCHA: the deadline is checked before the connect and before every read of the body, but a
socket read cannot be given the time left mid-response (urllib3 sets one read timeout per
request), so each read waits at most READ_TIMEOUT_SECONDS: a server dripping its body overruns
the deadline by at most one such wait. The status line and headers are read by http.client
under that per-read wait alone, and so is the TLS handshake: dripping either one byte per wait
is bounded only per read, so a host with a valid certificate can hold a worker thread past the
deadline. So the app must bound how many fetches a client can hold open (a per-client authorize
budget); a hard bound would need a watchdog closing the socket urllib3 holds.
"""

import ipaddress
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import certifi
import urllib3

MAX_DOCUMENT_BYTES = 8192
FETCH_DEADLINE_SECONDS = 5.0
# What one socket read may wait (the GOTCHA above); a vendor's CDN answers well inside it.
READ_TIMEOUT_SECONDS = 2.0
# One read of the body asks for at most this much (read1: one recv), so the deadline is checked
# between small reads, never after a large one has waited.
READ_CHUNK_BYTES = 1024
# Generic on purpose: the request names no product, so a document host learns nothing of ours.
USER_AGENT = "oauth-client-metadata-fetch/1"
HTTPS_PORT = 443
HTTP_OK = 200
JSON_TYPE = "application/json"
JSON_SUFFIX = "+json"
# NAT64's well-known prefix (RFC 6052): its last 32 bits are the IPv4 address it reaches.
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
IPV4_BITS = 0xFFFFFFFF

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class Fetched:
    body: bytes


@dataclass(frozen=True)
class Refused:
    reason: str  # ours, constant text: safe to log


@dataclass(frozen=True)
class _Target:
    host: str
    port: int
    path: str

    @property
    def host_header(self) -> str:
        return self.host if self.port == HTTPS_PORT else f"{self.host}:{self.port}"


class _RefusedError(Exception):
    """Unwinds the fetch with its reason; fetch_public_json turns it into a Refused."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _getaddrinfo(host: str, port: int) -> list[tuple]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _pool(target: _Target, address: str, timeout: urllib3.Timeout) -> urllib3.HTTPSConnectionPool:
    """A one-connection pool to `address` that verifies the certificate as `target.host`'s."""
    return urllib3.HTTPSConnectionPool(
        address,
        target.port,
        server_hostname=target.host,
        assert_hostname=target.host,
        cert_reqs="CERT_REQUIRED",
        ca_certs=certifi.where(),
        retries=False,
        maxsize=1,
        timeout=timeout,
    )


# The seams (module attributes, so a test's monkeypatch replaces them for the call).
resolve = _getaddrinfo
connection_pool = _pool


def fetch_public_json(url: str) -> Fetched | Refused:
    deadline = time.monotonic() + FETCH_DEADLINE_SECONDS
    try:
        return Fetched(_fetch(url, deadline))
    except _RefusedError as refusal:
        return Refused(refusal.reason)


def _fetch(url: str, deadline: float) -> bytes:
    target = _target(url)
    address = _public_address(target)
    try:
        return _download(target, address, deadline)
    except urllib3.exceptions.HTTPError as err:
        # Timeouts, TLS and certificate failures, refused connections, broken responses.
        raise _RefusedError(f"unreachable ({type(err).__name__})") from err


def _target(url: str) -> _Target:
    try:
        parts = urlsplit(url)
        port = parts.port or HTTPS_PORT
    except ValueError as err:  # a bad port, an unclosed IPv6 bracket
        raise _RefusedError("not a URL") from err
    _require(parts.scheme == "https" and bool(parts.hostname), "not an https URL")
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    return _Target(host=parts.hostname or "", port=port, path=path or "/")


def _public_address(target: _Target) -> str:
    """The first address the host resolves to, once every one of them is public."""
    try:
        answers = resolve(target.host, target.port)
    except (OSError, UnicodeError) as err:  # gaierror is an OSError; a bad IDNA label
        raise _RefusedError("unresolvable") from err
    addresses = [ipaddress.ip_address(answer[4][0]) for answer in answers]
    _require(bool(addresses) and all(map(is_public, addresses)), "resolves to a non-public address")
    return str(addresses[0])


def is_public(address: Address) -> bool:
    """Globally reachable, and so is any IPv4 address it carries (IPv4-mapped, 6to4, NAT64):
    ::ffff:127.0.0.1 is loopback to a dual-stack socket."""
    return address.is_global and all(carried.is_global for carried in _carried(address))


def _carried(address: Address) -> list[ipaddress.IPv4Address]:
    if isinstance(address, ipaddress.IPv4Address):
        return []
    nat64 = ipaddress.IPv4Address(int(address) & IPV4_BITS) if address in NAT64 else None
    return [v4 for v4 in (address.ipv4_mapped, address.sixtofour, nat64) if v4 is not None]


def _download(target: _Target, address: str, deadline: float) -> bytes:
    left = _remaining(deadline)
    timeout = urllib3.Timeout(connect=left, read=min(left, READ_TIMEOUT_SECONDS))
    with connection_pool(target, address, timeout) as pool:
        response = pool.urlopen(
            "GET",
            target.path,
            headers={"Host": target.host_header, "Accept": JSON_TYPE, "User-Agent": USER_AGENT},
            redirect=False,
            preload_content=False,
        )
        try:
            _check_head(response)
            return _read_capped(response, deadline)
        finally:
            response.close()


def _check_head(response: urllib3.BaseHTTPResponse) -> None:
    _require(response.status == HTTP_OK, f"status {response.status}")
    _require(is_json(response.headers.get("Content-Type", "")), "not a JSON content type")


def is_json(content_type: str) -> bool:
    """application/json, or a structured +json type (RFC 6839), parameters ignored."""
    media = content_type.split(";")[0].strip().lower()
    return media == JSON_TYPE or (media.startswith("application/") and media.endswith(JSON_SUFFIX))


def _read_capped(response: urllib3.BaseHTTPResponse, deadline: float) -> bytes:
    """The body, refused past MAX_DOCUMENT_BYTES (one byte over is enough to tell) or the
    deadline. Decoded as it is read, so a compressed body is capped at its decoded size."""
    body = bytearray()
    while len(body) <= MAX_DOCUMENT_BYTES:
        _remaining(deadline)
        chunk = response.read1(READ_CHUNK_BYTES)
        if not chunk:
            return bytes(body)
        body += chunk
    raise _RefusedError(f"over {MAX_DOCUMENT_BYTES} bytes")


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    _require(left > 0, f"over {FETCH_DEADLINE_SECONDS:g} s")
    return left


def _require(passed: bool, reason: str) -> None:
    if not passed:
        raise _RefusedError(reason)
