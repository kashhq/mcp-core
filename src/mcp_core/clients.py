"""OAuth clients as Client ID Metadata Documents (PD-0013): what a `client_id` URL may be, what
its document must say, and which redirect URIs it may use. Pure: the authorize flow fetches the
document (outbound.fetch_public_json) between client_id_url and read_metadata.

A client_id is a URL a stranger supplies. It is compared, as a string, with the `client_id` in
the document fetched from it, so it must already be in the form a URL parser writes: otherwise
the app would compare one string and fetch another. Python has no WHATWG serializer, so
"parser-normal" here is: ASCII URI characters only, re-split it is the same string, a lowercase
scheme and host, a path, no dot segments, no stray `%`, no empty or default port.
"""

import ipaddress
import json
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, TypeGuard
from urllib.parse import SplitResult, urlsplit, urlunsplit

# The longest client_id or redirect_uri accepted (the vendors' are under 60 characters). A store
# that keeps either sizes its column from this, and token_request bounds the form's URLs by it.
URL_MAX_LENGTH = 512
# What the page shows of a client's self-asserted name (PD-0013: sanitised and cut short).
MAX_CLIENT_NAME = 80
# A document lists a few redirect URIs; more is not a client we want to reason about.
MAX_REDIRECT_URIS = 5
# RFC 8252 7.3: a loopback redirect, which may be presented on any port. Hostnames as
# urlsplit gives them (lowercased, brackets dropped).
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# Names only this network resolves: a public client's document never lives there.
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
DEFAULT_PORTS = {"https": 443, "http": 80}

# RFC 3986's characters (unreserved, reserved and `%`), so nothing a parser would percent-encode.
_URI_CHARACTERS = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*")
# urlsplit's hostname (port and brackets gone) as DNS writes one: LDH labels, lower case after
# the netloc check; or an IPv6 literal, for loopback redirects. The host reaches the CSP's
# form-action and the page's headline, so `*`, `;` or an escape there would widen one and
# misname the other (security review).
_HOSTNAME = re.compile(
    r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|[0-9a-f:.]*:[0-9a-f:.]*"
)
# A `%` that is not an escape.
_STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
# `.` and `..` segments, escaped or not, which a WHATWG parser removes.
_DOT_SEGMENT = re.compile(r"/(\.|%2e){1,2}(/|$)", re.IGNORECASE)
# Refused raw in a client_id: a query, a fragment, credentials, and the `\` WHATWG reads as `/`.
_CLIENT_ID_FORBIDDEN = ("?", "#", "@", "\\")
# A last label that a WHATWG parser reads as an IPv4 number (`127.1`, `0x7f000001`).
_NUMERIC_LABEL = re.compile(r"(0x[0-9a-f]*|[0-9]+)")
# Control (Cc), format (Cf: bidi overrides and isolates, zero-width, BOM) and line or paragraph
# separators (Zl, Zp): what would let a name read as something else, or as several lines.
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class ClientMetadata:
    client_id: str
    client_name: str  # display_text'd; "" when the document gave none
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True)
class Unreadable:
    reason: str  # ours, constant text: safe to log


def _split(raw: str) -> SplitResult | None:
    """`raw` split, with its port read (urlsplit only parses a port when asked); None for
    what urlsplit refuses (an unclosed bracket, a port that is no number)."""
    try:
        url = urlsplit(raw)
        _ = url.port
    except ValueError:
        return None
    return url


def _parser_normal(raw: str, url: SplitResult) -> bool:
    """Whether `raw` is already the form a URL parser would write (the module docstring)."""
    return all(
        [
            len(raw) <= URL_MAX_LENGTH,
            raw.isascii() and _URI_CHARACTERS.fullmatch(raw) is not None,
            urlunsplit(url) == raw,
            url.netloc == url.netloc.lower(),
            _HOSTNAME.fullmatch(url.hostname or "") is not None,
            url.path.startswith("/"),
            _DOT_SEGMENT.search(url.path) is None,
            _STRAY_PERCENT.search(raw) is None,
            not url.netloc.endswith(":"),
            url.port != DEFAULT_PORTS.get(url.scheme),
        ]
    )


def _local_host(host: str) -> bool:
    """An address literal (any spelling a WHATWG parser reads as one), or a name only this
    network resolves. The fetcher would refuse a private address anyway; this also refuses a
    public literal, which no vendor publishes its document at."""
    return (
        _is_ip(host)
        or "." not in host
        or host.endswith(LOCAL_SUFFIXES)
        or _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]) is not None
    )


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def client_id_url(raw: str | None) -> str | None:
    """`raw` when it can be a Client ID Metadata Document's URL: https, a path that is not just
    `/`, nothing raw that would be a query, fragment, credentials or a `\\`, parser-normal, on
    a host that is neither an address literal nor a local name. None otherwise."""
    if raw is None or any(c in raw for c in _CLIENT_ID_FORBIDDEN):
        return None
    url = _split(raw)
    return raw if url is not None and _client_id_shape(raw, url) else None


def _client_id_shape(raw: str, url: SplitResult) -> bool:
    return all(
        [
            url.scheme == "https",
            _parser_normal(raw, url),
            url.path != "/",
            not _local_host(url.hostname or ""),
        ]
    )


def _listable(raw: str) -> SplitResult | None:
    """`raw` split when a document may list it as a redirect URI: https, or http on a loopback
    host; parser-normal, so the exact match compares what a browser goes to; no credentials and
    no fragment."""
    url = _split(raw)
    if url is None or not (_parser_normal(raw, url) and _bare(url)):
        return None
    return url if url.scheme == "https" or _on_loopback(url) else None


def _bare(url: SplitResult) -> bool:
    """No credentials (an empty `@` too) and no fragment."""
    return url.username is None and url.password is None and not url.fragment


def _on_loopback(url: SplitResult) -> bool:
    return url.scheme == "http" and url.hostname in LOOPBACK_HOSTS


def read_metadata(client_id: str, body: bytes) -> ClientMetadata | Unreadable:
    """The document fetched from `client_id`, or why it is refused (for the log, never the
    page). Only these members are read, every other ignored: `logo_uri`, `client_uri`,
    `tos_uri` and `policy_uri` are never fetched or shown."""
    try:
        document = json.loads(body)
    # JSONDecodeError, UnicodeDecodeError (not UTF-8), and RecursionError: 8 KB of `[` nests
    # past the parser's stack, and a bare 500 would skip the page's headers (security review).
    except (ValueError, RecursionError):
        return Unreadable("not JSON")
    refusal = _first_refusal(_document_checks(client_id, document))
    if refusal is not None:
        return Unreadable(refusal)
    return ClientMetadata(
        client_id=client_id,
        client_name=display_text(_string(document.get("client_name")), MAX_CLIENT_NAME),
        redirect_uris=tuple(document["redirect_uris"]),
    )


def _document_checks(client_id: str, document: Any) -> list[tuple[bool, str]]:
    """In order; each assumes the ones before it passed (the first failure is the answer)."""
    is_object = isinstance(document, dict)
    member = document.get if is_object else {}.get
    uris = member("redirect_uris")
    return [
        (is_object, "not a JSON object"),
        (member("client_id") == client_id, "its client_id is not its URL"),
        (_string_or_absent(member("client_name")), "a client_name that is not a string"),
        (member("token_endpoint_auth_method", "none") == "none", "not a public client"),
        (_lists(member("grant_types"), "authorization_code"), "not the authorization code grant"),
        (_lists(member("response_types"), "code"), "not the code response type"),
        (_uri_list(uris), f"not 1 to {MAX_REDIRECT_URIS} redirect_uris"),
        (_uri_list(uris) and all(map(_is_listable, uris)), "a redirect URI not https or loopback"),
    ]


def _first_refusal(checks: Sequence[tuple[bool, str]]) -> str | None:
    return next((reason for passed, reason in checks if not passed), None)


def _string(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _string_or_absent(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _lists(value: Any, required: str) -> bool:
    """Absent (the default includes `required`), or a list holding it."""
    return value is None or (isinstance(value, list) and required in value)


def _uri_list(value: Any) -> TypeGuard[list[str]]:
    return (
        isinstance(value, list)
        and 1 <= len(value) <= MAX_REDIRECT_URIS
        and all(isinstance(uri, str) for uri in value)
    )


def _is_listable(uri: str) -> bool:
    return _listable(uri) is not None


def redirect_matches(registered: Sequence[str], presented: str) -> bool:
    """Whether `presented` is one of the document's redirect URIs: the exact string (an extra
    slash, a query, a case or an IDN spelled another way is another URI), except that a
    loopback entry matches the same scheme, host string, path and query on any port (RFC 8252
    7.3), never `localhost` for `127.0.0.1`."""
    return presented in registered or _loopback_match(registered, presented)


def _loopback_match(registered: Sequence[str], presented: str) -> bool:
    url = _listable(presented)
    if url is None or not _on_loopback(url):
        return False
    return any(_same_place(_listable(entry), url) for entry in registered)


def _same_place(listed: SplitResult | None, url: SplitResult) -> bool:
    """Everything but the port, for a listed loopback entry."""
    return (
        listed is not None
        and _on_loopback(listed)
        and (listed.hostname, listed.path, listed.query) == (url.hostname, url.path, url.query)
    )


def host_of(url: str) -> str:
    """The host the page names: a redirect URI's (where access goes, PD-0017's headline) or the
    client_id's (where the document lives). Both were proven URLs."""
    return urlsplit(url).hostname or ""


def is_loopback(redirect_uri: str) -> bool:
    """Access goes only to an app on this device (PD-0017's loopback warning)."""
    return urlsplit(redirect_uri).hostname in LOOPBACK_HOSTS


def display_text(raw: str, limit: int | None) -> str:
    """Text a stranger or the person typed, as the page shows it: hidden characters out, NFKC
    (so a fullwidth or styled letter is the letter), whitespace collapsed, at most `limit`
    characters (None: uncut, for a name a later check bounds). Removed before and after NFKC,
    which can compose new code points."""
    text = _visible(unicodedata.normalize("NFKC", _visible(raw)))
    return _WHITESPACE.sub(" ", text).strip()[:limit].strip()


def _visible(text: str) -> str:
    return "".join(" " if unicodedata.category(c) in _HIDDEN_CATEGORIES else c for c in text)
