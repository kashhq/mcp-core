"""clients.py (PD-0013): each client_id rule, each document rule, the redirect match (exact, and
a loopback entry on any port), and the client's name as the page shows it."""

import json

import pytest

from mcp_core import clients

CLIENT_ID = "https://agent.example.com/oauth/client.json"
REDIRECT = "https://agent.example.com/callback"
NOT_LISTABLE = "a redirect URI not https or loopback"


def document(**members) -> bytes:
    base = {"client_id": CLIENT_ID, "client_name": "Agent", "redirect_uris": [REDIRECT]}
    return json.dumps({**base, **members}).encode()


def unreadable(body: bytes) -> str:
    result = clients.read_metadata(CLIENT_ID, body)
    assert isinstance(result, clients.Unreadable), result
    return result.reason


# ---------------------------------------------------------------- client_id


@pytest.mark.parametrize(
    "raw",
    [
        CLIENT_ID,
        "https://agent.example.com/c",
        "https://agent.example.com:8443/c",
        "https://xn--bcher-kva.example/c",
        "https://agent.example.com/a%2Fb",
    ],
)
def test_a_client_id_url(raw):
    assert clients.client_id_url(raw) == raw


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "http://agent.example.com/c",  # not https
        "https://agent.example.com",  # no path
        "https://agent.example.com/",  # only the root
        "https://agent.example.com/c?x=1",  # a query
        "https://agent.example.com/c?",  # an empty one, which a re-split would drop
        "https://agent.example.com/c#f",  # a fragment
        "https://user@agent.example.com/c",  # credentials
        "https://agent.example.com\\@evil.example/c",  # the backslash WHATWG reads as a slash
        "https://127.0.0.1/c",
        "https://[::1]/c",
        "https://93.184.216.34/c",  # a public literal too
        "https://agent.0x7f000001/c",  # a last label WHATWG reads as a number
        "https://example.127/c",
        "https://intranet/c",  # dotless
        "https://localhost/c",
        "https://app.localhost/c",
        "https://nas.local/c",
        "https://svc.internal/c",
        "https://router.home.arpa/c",
        "https://Agent.example.com/c",  # not the parser's lowercase host
        "HTTPS://agent.example.com/c",
        "https://agent.example.com:443/c",  # the default port, which a parser drops
        "https://agent.example.com:/c",  # an empty port
        "https://agent.example.com:99999/c",  # no port at all
        "https://[::1/c",  # an unclosed bracket
        "https://agent.example.com/a/../c",  # dot segments
        "https://agent.example.com/./c",
        "https://agent.example.com/%2e%2E/c",
        "https://*.example.com/c",  # not a hostname: it would reach the CSP (security review)
        "https://agent.example.com;sandbox/c",
        "https://agent%2eexample.com/c",
        "https://agent_x.example.com/c",
        "https://agent.example.com/a/..",
        "https://agent.example.com/50%",  # a stray %
        "https://agent.example.com/a b",
        "https://agent.example.com/ü",
        "https://bücher.example/c",
        "https://agent.example.com/" + "c" * clients.URL_MAX_LENGTH,
    ],
)
def test_not_a_client_id_url(raw):
    assert clients.client_id_url(raw) is None


# ---------------------------------------------------------------- the document


def test_a_document_is_read():
    metadata = clients.read_metadata(CLIENT_ID, document(logo_uri="https://x.example/l.png"))
    assert metadata == clients.ClientMetadata(
        client_id=CLIENT_ID, client_name="Agent", redirect_uris=(REDIRECT,)
    )


def test_the_optional_members_may_be_absent_or_say_the_code_flow():
    body = {"client_id": CLIENT_ID, "redirect_uris": [REDIRECT, "http://127.0.0.1/cb"]}
    assert clients.read_metadata(CLIENT_ID, json.dumps(body).encode()).client_name == ""
    flow = document(
        token_endpoint_auth_method="none",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )
    assert isinstance(clients.read_metadata(CLIENT_ID, flow), clients.ClientMetadata)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"{", "not JSON"),
        (b"[" * 8000, "not JSON"),  # nests past the parser's stack (security review)
        (b"\xff\xfe", "not JSON"),
        (b"[]", "not a JSON object"),
        (document(client_id=CLIENT_ID + "x"), "its client_id is not its URL"),
        (document(client_id=None), "its client_id is not its URL"),
        (document(client_name=7), "a client_name that is not a string"),
        (document(token_endpoint_auth_method="client_secret_basic"), "not a public client"),
        (document(grant_types=["client_credentials"]), "not the authorization code grant"),
        (document(grant_types="authorization_code"), "not the authorization code grant"),
        (document(response_types=["token"]), "not the code response type"),
        (document(redirect_uris=None), "not 1 to 5 redirect_uris"),
        (document(redirect_uris=[]), "not 1 to 5 redirect_uris"),
        (document(redirect_uris=[f"{REDIRECT}{i}" for i in range(6)]), "not 1 to 5 redirect_uris"),
        (document(redirect_uris=[REDIRECT, 7]), "not 1 to 5 redirect_uris"),
        (document(redirect_uris=["http://agent.example.com/cb"]), NOT_LISTABLE),
        (document(redirect_uris=[REDIRECT + "#f"]), NOT_LISTABLE),
        (document(redirect_uris=["https://u:p@agent.example.com/cb"]), NOT_LISTABLE),
        (document(redirect_uris=["https://Agent.example.com/cb"]), NOT_LISTABLE),
        (document(redirect_uris=["myapp://cb"]), NOT_LISTABLE),
        (document(redirect_uris=["https://*.example.com/cb"]), NOT_LISTABLE),
        (document(redirect_uris=["https://a.example.com;sandbox/cb"]), NOT_LISTABLE),
    ],
)
def test_a_document_is_refused(body, reason):
    assert unreadable(body) == reason


def test_the_name_is_shown_sanitised_and_cut():
    hidden = "Ag‮ent​\x07\nHelper "
    assert clients.read_metadata(CLIENT_ID, document(client_name=hidden)).client_name == (
        "Ag ent Helper"
    )
    # NFKC: a fullwidth or styled letter is the letter.
    assert clients.display_text("Ａｇｅｎｔ 𝐁𝐨𝐭", 80) == "Agent Bot"
    assert clients.display_text("a" * 100, clients.MAX_CLIENT_NAME) == "a" * 80
    assert clients.display_text("  spaced   out  ", None) == "spaced out"


# ---------------------------------------------------------------- the redirect URI


@pytest.mark.parametrize(
    ("registered", "presented", "matches"),
    [
        ([REDIRECT], REDIRECT, True),
        ([REDIRECT], REDIRECT + "/", False),
        ([REDIRECT], REDIRECT + "?x=1", False),
        ([REDIRECT], "https://AGENT.example.com/callback", False),
        (["http://127.0.0.1/cb"], "http://127.0.0.1:33418/cb", True),
        (["http://localhost:8080/cb"], "http://localhost:9999/cb", True),
        (["http://[::1]/cb"], "http://[::1]:5000/cb", True),
        (["http://127.0.0.1/cb?a=1"], "http://127.0.0.1:1/cb?a=1", True),
        (["http://localhost/cb"], "http://127.0.0.1:5000/cb", False),  # another host string
        (["http://127.0.0.1/cb"], "http://127.0.0.1:5000/other", False),
        (["http://127.0.0.1/cb"], "http://127.0.0.1:5000/cb#f", False),
        (["https://localhost/cb"], "https://localhost:5000/cb", False),  # https is exact
        ([REDIRECT], "http://127.0.0.1:5000/cb", False),
    ],
)
def test_the_redirect_uri_matches(registered, presented, matches):
    assert clients.redirect_matches(registered, presented) is matches


def test_the_hosts_the_page_names():
    assert clients.host_of(CLIENT_ID) == "agent.example.com"
    assert clients.host_of("http://[::1]:5000/cb") == "::1"
    assert clients.is_loopback("http://127.0.0.1:5000/cb")
    assert not clients.is_loopback(REDIRECT)
