"""The authorize request (PD-0013, PD-0014, PD-0018): what GET /oauth/authorize proves before the
consent page shows, and the one signed field that carries the proof to the POST.

The order is fixed, so each refusal is the right one for its place:
  1. `client_id` is a Client ID Metadata Document URL (clients.client_id_url);
  2. the document, fetched fresh (outbound.py), reads (clients.read_metadata);
  3. `redirect_uri` is one it lists (clients.redirect_matches).
Until 3 passes, nothing points at the client: a refusal has no return link. After it, the rest:
each parameter at most once (`invalid_request`; a repeated `resource` is `invalid_target`), a
valid `state`, `response_type=code`, PKCE S256 with a well-formed challenge, `resource` the
public MCP URL (`invalid_target`), and scopes of the app's (`invalid_scope`); a refusal then
links back with `error`, `state` and `iss`, which the person taps: never a redirect of ours.

The query is the request's parameters as (name, value) pairs in order, repeats kept: any
framework's multi-dict flattens to it. check_authorize_query is steps 1 and 2 (a blocking
fetch); check_proven_query is the pure rest. sign/unsign take the app's signing.Signer.
"""

import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from urllib.parse import urlencode, urlsplit, urlunsplit

from mcp_core import clients, discovery, outbound
from mcp_core.signing import BadSignatureError, SignatureExpiredError, Signer

type Query = Sequence[tuple[str, str]]
type Fetch = Callable[[str], outbound.Fetched | outbound.Refused]

# RFC 6749 VSCHAR (printable ASCII), and a cap on what rides in the signed field and the link.
STATE_MAX = 512
_STATE = re.compile(r"[\x20-\x7e]*")
# RFC 7636 4.1: 43 to 128 unreserved characters.
_CHALLENGE = re.compile(r"[A-Za-z0-9\-._~]{43,128}")

# The signed field's purpose (signing.Signer's audience): no other value the app signs reads as
# one. Its life: the time a person has to decide on the consent page.
CONSENT_AUDIENCE = "mcp_core.oauth-consent"
CONSENT_MAX_AGE_SECONDS = 600

# The refusals before the redirect URI is proven, which have no return link (an app keys its
# page's copy by them).
CLIENT_UNREADABLE = "client_unreadable"
REDIRECT_UNLISTED = "redirect_unlisted"
# The signed field's.
FIELD_EXPIRED = "expired"
FIELD_INVALID = "invalid"


@dataclass(frozen=True)
class AuthorizeRequest:
    """The request, proven: what the consent page and its POST carry."""

    client_id: str
    client_name: str  # sanitised (clients.display_text); "" when the document gave none
    redirect_uri: str
    state: str | None  # absent when the client sent none (PKCE makes it optional)
    code_challenge: str
    resource: str
    # The scopes the client asked for, in the app's order (OAuth.scopes); () when it sent none.
    # The app's page decides what each offers and its default (PD-0017: a write scope is
    # offered unticked).
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class Refusal:
    """Why the request was refused. `error` is an OAuth error (RFC 6749 4.1.2.1, RFC 8707) once
    the redirect URI is proven, else CLIENT_UNREADABLE or REDIRECT_UNLISTED; `reason` is for the
    log; `return_to` is the link back, only once the redirect URI is proven."""

    error: str
    reason: str
    client_id: str | None = None
    return_to: str | None = None


def check_authorize_query(
    query: Query, oauth: discovery.OAuth, *, fetch: Fetch = outbound.fetch_public_json
) -> AuthorizeRequest | Refusal:
    """The whole proof, the client's document fetched (never cached) between its steps."""
    client_id = clients.client_id_url(_single(query, "client_id"))
    if client_id is None:
        return Refusal(CLIENT_UNREADABLE, "no client metadata URL")
    metadata = _metadata(client_id, fetch)
    if isinstance(metadata, Refusal):
        return metadata
    return check_proven_query(query, metadata, oauth)


def _metadata(client_id: str, fetch: Fetch) -> clients.ClientMetadata | Refusal:
    fetched = fetch(client_id)
    if isinstance(fetched, outbound.Refused):
        return Refusal(CLIENT_UNREADABLE, f"fetch: {fetched.reason}", client_id)
    metadata = clients.read_metadata(client_id, fetched.body)
    if isinstance(metadata, clients.Unreadable):
        return Refusal(CLIENT_UNREADABLE, f"document: {metadata.reason}", client_id)
    return metadata


def check_proven_query(
    query: Query, metadata: clients.ClientMetadata, oauth: discovery.OAuth
) -> AuthorizeRequest | Refusal:
    """Steps 3 on, once the document has been read: pure."""
    redirect_uri = _single(query, "redirect_uri")
    if redirect_uri is None or not clients.redirect_matches(metadata.redirect_uris, redirect_uri):
        return Refusal(
            REDIRECT_UNLISTED, "a redirect_uri its document does not list", metadata.client_id
        )
    return _check_rest(query, metadata, redirect_uri, oauth)


def _check_rest(
    query: Query, metadata: clients.ClientMetadata, redirect_uri: str, oauth: discovery.OAuth
) -> AuthorizeRequest | Refusal:
    state = _single(query, "state")
    error = _first_error(_rest_checks(query, state, oauth))
    if error is not None:
        link = _return_link(redirect_uri, error, state, oauth)
        return Refusal(error, error, metadata.client_id, return_to=link)
    asked = set(_scopes(query))
    return AuthorizeRequest(
        client_id=metadata.client_id,
        client_name=metadata.client_name,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=_values(query, "code_challenge")[0],
        resource=oauth.resource,
        scopes=tuple(scope for scope in oauth.scopes if scope in asked),
    )


def _first_error(checks: list[tuple[bool, str]]) -> str | None:
    return next((error for passed, error in checks if not passed), None)


def _return_link(redirect_uri: str, error: str, state: str | None, oauth: discovery.OAuth) -> str:
    """The refusal's link back (RFC 6749 4.1.2.1), the state only when it is one we accept."""
    params = {"error": error, "state": state if _valid_state(state) else None, "iss": oauth.issuer}
    return redirect_with(redirect_uri, params)


def _rest_checks(query: Query, state: str | None, oauth: discovery.OAuth) -> list[tuple[bool, str]]:
    """In order: the first that fails is the error."""
    return [
        (len(_values(query, "resource")) <= 1, "invalid_target"),
        (_each_once(query), "invalid_request"),
        (state is None or _valid_state(state), "invalid_request"),
        (_single(query, "response_type") == "code", "unsupported_response_type"),
        (_single(query, "code_challenge_method") == "S256", "invalid_request"),
        (
            _CHALLENGE.fullmatch(_single(query, "code_challenge") or "") is not None,
            "invalid_request",
        ),
        (_single(query, "resource") == oauth.resource, "invalid_target"),
        (set(_scopes(query)) <= set(oauth.scopes), "invalid_scope"),
    ]


def _each_once(query: Query) -> bool:
    return all(count == 1 for count in Counter(name for name, _ in query).values())


def _values(query: Query, name: str) -> list[str]:
    return [value for key, value in query if key == name]


def _single(query: Query, name: str) -> str | None:
    """The parameter when it was sent exactly once; a repeat reads as absent here, and is
    refused for its place by _rest_checks."""
    values = _values(query, name)
    return values[0] if len(values) == 1 else None


def _valid_state(state: str | None) -> bool:
    return state is not None and len(state) <= STATE_MAX and _STATE.fullmatch(state) is not None


def _scopes(query: Query) -> list[str]:
    """The scope's tokens; absent reads as none asked (the page's default either way)."""
    return (_single(query, "scope") or "").split()


def redirect_with(redirect_uri: str, params: dict[str, str | None]) -> str:
    """`redirect_uri` with the response's parameters (RFC 6749 4.1.2, RFC 9207's `iss`), those
    that are None left out, joined to any query the URI already has, which is kept byte for
    byte (re-encoding it could rewrite its escapes)."""
    added = urlencode({name: value for name, value in params.items() if value is not None})
    url = urlsplit(redirect_uri)
    query = f"{url.query}&{added}" if url.query else added
    return urlunsplit(url._replace(query=query))


def sign(request: AuthorizeRequest, signer: Signer) -> str:
    """The consent page's hidden field: the proven request, signed for CONSENT_AUDIENCE and
    timestamped. It binds no user: a replay within its life still needs the person's sign-in,
    and yields a code only the PKCE verifier's holder can exchange."""
    return signer.sign(asdict(request), audience=CONSENT_AUDIENCE)


def unsign(field: str, signer: Signer) -> AuthorizeRequest | str:
    """The request the field carries, or FIELD_EXPIRED (older than CONSENT_MAX_AGE_SECONDS) or
    FIELD_INVALID (tampered, garbled, or another shape of request than this code signs)."""
    try:
        claims = signer.unsign(field, audience=CONSENT_AUDIENCE, max_age=CONSENT_MAX_AGE_SECONDS)
    except SignatureExpiredError:
        return FIELD_EXPIRED
    except BadSignatureError:
        return FIELD_INVALID
    return _request_of(claims)


def _request_of(claims: object) -> AuthorizeRequest | str:
    if not isinstance(claims, dict):
        return FIELD_INVALID
    try:
        request = AuthorizeRequest(**claims)
    except TypeError:  # its keys are not AuthorizeRequest's
        return FIELD_INVALID
    # JSON has no tuple: the scopes come back a list.
    if not isinstance(request.scopes, list):
        return FIELD_INVALID
    return replace(request, scopes=tuple(request.scopes))
