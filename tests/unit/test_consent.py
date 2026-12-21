"""consent.py (PD-0013, PD-0014, PD-0018): the authorize query's refusals in their fixed order,
the return link only once the redirect URI is proven, and the signed field (tampered, reshaped
and expired on a fake clock)."""

from urllib.parse import parse_qs, urlsplit

import pytest

from mcp_core import clients, consent, discovery, outbound
from mcp_core.signing import MIN_KEY_BYTES, HmacSigner

PUBLIC = "https://app-mcp.example.com/mcp"
SITE = "https://app.example.org"
SCOPES = ("app:read", "app:write")
OAUTH = discovery.load(
    discovery.Setting("PUBLIC", PUBLIC),
    discovery.Setting("SITE", SITE),
    allowed_hosts=["app-mcp.example.com", "app.example.org"],
    scopes=SCOPES,
)
CLIENT_ID = "https://agent.example.com/oauth/client.json"
REDIRECT = "https://agent.example.com/callback?from=app"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
METADATA = clients.ClientMetadata(
    client_id=CLIENT_ID, client_name="Agent", redirect_uris=(REDIRECT,)
)
GOOD = {
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT,
    "response_type": "code",
    "code_challenge": CHALLENGE,
    "code_challenge_method": "S256",
    "resource": PUBLIC,
    "scope": "app:write app:read",
    "state": "s-1",
}


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


SIGNER = HmacSigner(b"s" * MIN_KEY_BYTES, clock=Clock())


def query(pairs: list | None = None, **changes) -> list[tuple[str, str]]:
    """GOOD with `changes` (None drops a parameter); `pairs` as a list repeats parameters."""
    if pairs is not None:
        return pairs
    return [(k, v) for k, v in (GOOD | changes).items() if v is not None]


def refusal(q) -> consent.Refusal:
    result = consent.check_proven_query(q, METADATA, OAUTH)
    assert isinstance(result, consent.Refusal), result
    return result


def link_params(link: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(link).query)


def never_fetch(url: str) -> outbound.Fetched:
    pytest.fail("fetched")


# ---------------------------------------------------------------- the proven request


def test_a_proven_request():
    assert consent.check_proven_query(query(), METADATA, OAUTH) == consent.AuthorizeRequest(
        client_id=CLIENT_ID,
        client_name="Agent",
        redirect_uri=REDIRECT,
        state="s-1",
        code_challenge=CHALLENGE,
        resource=PUBLIC,
        scopes=SCOPES,  # in the app's order, whatever the client's
    )


def test_scope_and_state_are_optional():
    proven = consent.check_proven_query(query(scope=None, state=None), METADATA, OAUTH)
    assert (proven.state, proven.scopes) == (None, ())
    read = consent.check_proven_query(query(scope="app:read app:read"), METADATA, OAUTH)
    assert read.scopes == ("app:read",)


# ---------------------------------------------------------------- before the redirect is proven


@pytest.mark.parametrize(
    "q",
    [
        query(redirect_uri=None),
        query(redirect_uri="https://evil.example/callback"),
        query(redirect_uri="https://agent.example.com/callback"),  # its query is part of it
        query([*GOOD.items(), ("redirect_uri", REDIRECT)]),  # sent twice
    ],
)
def test_an_unlisted_redirect_uri_has_no_return_link(q):
    refused = refusal(q)
    assert (refused.error, refused.return_to) == (consent.REDIRECT_UNLISTED, None)


def test_the_client_id_is_checked_before_any_fetch():
    for q in (query(client_id="https://127.0.0.1/c"), query(client_id=None)):
        refused = consent.check_authorize_query(q, OAUTH, fetch=never_fetch)
        assert (refused.error, refused.return_to) == (consent.CLIENT_UNREADABLE, None)


@pytest.mark.parametrize(
    ("fetched", "reason"),
    [
        (outbound.Refused("status 302"), "fetch: status 302"),
        (outbound.Fetched(b"[]"), "document: not a JSON object"),
    ],
)
def test_a_document_that_cannot_be_read_has_no_return_link(fetched, reason):
    refused = consent.check_authorize_query(query(), OAUTH, fetch=lambda url: fetched)
    assert refused == consent.Refusal(consent.CLIENT_UNREADABLE, reason, CLIENT_ID)


def test_the_document_is_fetched_from_the_client_id():
    asked = []
    body = b'{"client_id": "%s", "redirect_uris": ["%s"]}' % (CLIENT_ID.encode(), REDIRECT.encode())

    def fetch(url):
        asked.append(url)
        return outbound.Fetched(body)

    proven = consent.check_authorize_query(query(), OAUTH, fetch=fetch)
    assert isinstance(proven, consent.AuthorizeRequest)
    assert (asked, proven.client_name) == ([CLIENT_ID], "")


# ---------------------------------------------------------------- after: in order, with a link


@pytest.mark.parametrize(
    ("q", "error"),
    [
        (query([*GOOD.items(), ("resource", PUBLIC)]), "invalid_target"),
        # A repeated resource outranks any other repeat.
        (query([*GOOD.items(), ("scope", "x"), ("resource", PUBLIC)]), "invalid_target"),
        (query([*GOOD.items(), ("response_type", "code")]), "invalid_request"),
        (query(state="tab\there"), "invalid_request"),
        (query(state="s" * (consent.STATE_MAX + 1)), "invalid_request"),
        (query(response_type="token"), "unsupported_response_type"),
        (query(response_type=None), "unsupported_response_type"),
        (query(code_challenge_method="plain"), "invalid_request"),
        (query(code_challenge_method=None), "invalid_request"),
        (query(code_challenge="short"), "invalid_request"),
        (query(code_challenge=CHALLENGE[:-1] + "!"), "invalid_request"),
        (query(code_challenge="a" * 129), "invalid_request"),
        (query(code_challenge=None), "invalid_request"),
        (query(resource=PUBLIC + "/"), "invalid_target"),
        (query(resource=None), "invalid_target"),
        (query(scope="app:read offline_access"), "invalid_scope"),
        # The first failing check is the answer.
        (query(response_type="token", resource=None), "unsupported_response_type"),
    ],
)
def test_a_refusal_after_the_redirect_is_proven_links_back(q, error):
    refused = refusal(q)
    assert (refused.error, refused.client_id) == (error, CLIENT_ID)
    assert refused.return_to.startswith("https://agent.example.com/callback?from=app&")
    params = link_params(refused.return_to)
    assert params["error"] == [error]
    assert params["iss"] == [OAUTH.issuer]


def test_the_link_carries_the_state_only_when_it_is_valid():
    assert link_params(refusal(query(response_type="token")).return_to)["state"] == ["s-1"]
    assert "state" not in link_params(refusal(query(state="bad\x00")).return_to)


def test_redirect_with_keeps_the_uris_own_query_byte_for_byte():
    uri = "https://agent.example.com/cb?a=b%20c&d"
    assert consent.redirect_with(uri, {"code": "x y", "state": None, "iss": OAUTH.issuer}) == (
        "https://agent.example.com/cb?a=b%20c&d&code=x+y&iss=https%3A%2F%2Fapp-mcp.example.com"
    )
    assert consent.redirect_with("http://127.0.0.1:5/cb", {"error": "access_denied"}) == (
        "http://127.0.0.1:5/cb?error=access_denied"
    )


# ---------------------------------------------------------------- the signed field


PROVEN = consent.check_proven_query(query(), METADATA, OAUTH)


def test_the_field_carries_the_request():
    assert consent.unsign(consent.sign(PROVEN, SIGNER), SIGNER) == PROVEN


def test_a_tampered_or_foreign_field_is_invalid():
    field = consent.sign(PROVEN, SIGNER)
    assert consent.unsign(field[:-2] + ("AA" if not field.endswith("AA") else "BB"), SIGNER) == (
        consent.FIELD_INVALID
    )
    assert consent.unsign("", SIGNER) == consent.FIELD_INVALID
    # Signed by this app, but not as a consent field (another audience).
    other = SIGNER.sign({"client_id": CLIENT_ID}, audience="another purpose")
    assert consent.unsign(other, SIGNER) == consent.FIELD_INVALID
    # A consent field of another shape (a deploy between the GET and the POST).
    shapes = ({"client_id": CLIENT_ID}, ["not", "a", "mapping"], PROVEN.__dict__ | {"scopes": "x"})
    for claims in shapes:
        field = SIGNER.sign(claims, audience=consent.CONSENT_AUDIENCE)
        assert consent.unsign(field, SIGNER) == consent.FIELD_INVALID


def test_a_field_older_than_ten_minutes_has_expired():
    clock = Clock()
    signer = HmacSigner(b"s" * MIN_KEY_BYTES, clock=clock)
    field = consent.sign(PROVEN, signer)
    clock.now += consent.CONSENT_MAX_AGE_SECONDS + 1
    assert consent.unsign(field, signer) == consent.FIELD_EXPIRED
