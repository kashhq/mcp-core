"""The token endpoint's request (PD-0022): what POST /oauth/token reads before any grant is
looked at. Pure: the app's token view hands it the headers and the body it read.

The checks run in a fixed order, and the first refusal is the answer:
  1. the form: `application/x-www-form-urlencoded` (the media type in any case, parameters
     ignored; JSON is refused), at most TOKEN_BODY_MAX_BYTES, parsed strictly by us
     (parse_qsl), so a repeat is visible rather than folded;
  2. the schema: each known parameter at most once, within its length, no control character
     (a `%00` decoded included: Postgres refuses a NUL in text, so it would be a 500); unknown
     parameters are ignored (RFC 6749 3.2), `scope` too (the answer states the grant's);
  3. client authentication: public clients only (PD-0014), so an Authorization header or a
     client secret or assertion is `invalid_client` (401); a `client_id` URL is required;
  4. the grant type: authorization_code or refresh_token;
  5. that grant's parameters, each present.
Everything is `invalid_request` but 3's `invalid_client` and 4's `unsupported_grant_type`. The
grant's own checks (the code, the verifier, the refresh token) are the grant store's.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl

from mcp_core import clients
from mcp_core.clients import URL_MAX_LENGTH
from mcp_core.errors import (
    INVALID_CLIENT,
    INVALID_REQUEST,
    OAUTH_UNAUTHORIZED,
    UNSUPPORTED_GRANT_TYPE,
    OAuthRefusal,
)

# A body holds a few short parameters; the longest, a client_id or redirect_uri, is URL_MAX_LENGTH.
TOKEN_BODY_MAX_BYTES = 8192
# More pairs than any request of ours has is no request of ours (parse_qsl's own bound).
MAX_FIELDS = 32
FORM = "application/x-www-form-urlencoded"
# A code (43 characters) or a refresh token (48): room to spare, never a document.
SECRET_MAX_LENGTH = 128
GRANT_TYPE_MAX_LENGTH = 64
SCOPE_MAX_LENGTH = 256
# RFC 7636 4.1: a PKCE challenge or verifier is 43 to 128 characters. A store that keeps the
# challenge sizes its column from this.
CODE_CHALLENGE_MAX_LENGTH = 128
# Each parameter this endpoint reads, with its bound. A client assertion is a JWT, so it gets the
# whole body: it must reach step 3's invalid_client, not step 2's invalid_request.
PARAM_MAX_LENGTHS = {
    "grant_type": GRANT_TYPE_MAX_LENGTH,
    "code": SECRET_MAX_LENGTH,
    "refresh_token": SECRET_MAX_LENGTH,
    # RFC 7636 4.1's 128; its alphabet and its 43 are the exchange's (a malformed one spends the
    # code: the grant store's exchange).
    "code_verifier": CODE_CHALLENGE_MAX_LENGTH,
    "redirect_uri": URL_MAX_LENGTH,
    "client_id": URL_MAX_LENGTH,
    "resource": URL_MAX_LENGTH,
    "scope": SCOPE_MAX_LENGTH,
    "client_secret": URL_MAX_LENGTH,
    "client_assertion": TOKEN_BODY_MAX_BYTES,
    "client_assertion_type": URL_MAX_LENGTH,
}
CLIENT_CREDENTIALS = ("client_secret", "client_assertion", "client_assertion_type")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# An HTTP auth scheme (RFC 9110 token68's leading token), echoed in the 401's challenge.
_SCHEME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
FALLBACK_SCHEME = "Basic"
# What a realm may not hold: it is written into the challenge's quoted-string as is (RFC 9110
# 5.6.4), so a `"` or `\` would end or escape it and a control character would break the header.
_REALM_FORBIDDEN = re.compile(r'["\\\x00-\x1f\x7f]')


@dataclass(frozen=True)
class CodeExchange:
    """grant_type=authorization_code (RFC 6749 4.1.3, RFC 7636 4.5, RFC 8707): all required."""

    code: str
    client_id: str
    redirect_uri: str
    code_verifier: str
    resource: str


@dataclass(frozen=True)
class RefreshRequest:
    """grant_type=refresh_token (RFC 6749 6): client_id required, as OAuth 2.1 has a public client
    send it (the rotation binds to it); `resource` optional, but only ever the MCP URL."""

    refresh_token: str
    client_id: str
    resource: str | None


type TokenRequest = CodeExchange | RefreshRequest

CODE_PARAMS = ("code", "client_id", "redirect_uri", "code_verifier", "resource")
REFRESH_PARAMS = ("refresh_token", "client_id")


def _refused(reason: str) -> OAuthRefusal:
    return OAuthRefusal(INVALID_REQUEST, reason)


def parse(
    *, content_type: str | None, body: bytes | None, authorization: str | None, realm: str
) -> TokenRequest | OAuthRefusal:
    """The request, or the first check's refusal. `body` is None when it was not read: a
    Content-Length over TOKEN_BODY_MAX_BYTES, or none a number. `realm` is the app's, named in
    the challenge of a 401 (challenge); a realm the header cannot carry is a ValueError, raised
    on every call so a misconfigured app fails on its first request, not its first 401."""
    _require_realm(realm)
    pairs = _form(content_type, body)
    if isinstance(pairs, OAuthRefusal):
        return pairs
    return _schema_checked(pairs, authorization, realm)


def is_form(content_type: str | None) -> bool:
    """The media type alone, in any case: `; charset=UTF-8` and the like are fine."""
    return (content_type or "").split(";", 1)[0].strip().lower() == FORM


def _form(content_type: str | None, body: bytes | None) -> list[tuple[str, str]] | OAuthRefusal:
    oversized = body is None or len(body) > TOKEN_BODY_MAX_BYTES
    checks = [(is_form(content_type), "not a form body"), (not oversized, "body over the limit")]
    reason = _first_reason(checks)
    return _pairs(body or b"") if reason is None else _refused(reason)


def _pairs(body: bytes) -> list[tuple[str, str]] | OAuthRefusal:
    """The body's pairs, strictly: ASCII on the wire, every pair `name=value`, UTF-8 escapes."""
    try:
        return parse_qsl(
            body.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            encoding="utf-8",
            errors="strict",
            max_num_fields=MAX_FIELDS,
        )
    # UnicodeDecodeError (not ASCII, or an escape that is not UTF-8) is a ValueError, as are a
    # malformed pair and too many of them.
    except ValueError:
        return _refused("malformed form")


def _schema_checked(
    pairs: list[tuple[str, str]], authorization: str | None, realm: str
) -> TokenRequest | OAuthRefusal:
    params = _schema(pairs)
    return params if isinstance(params, OAuthRefusal) else _granted(params, authorization, realm)


def _schema(pairs: list[tuple[str, str]]) -> dict[str, str] | OAuthRefusal:
    """The known parameters, once each, bounded and printable; the rest dropped unread."""
    known = [(name, value) for name, value in pairs if name in PARAM_MAX_LENGTHS]
    reason = _first_reason(_schema_checks(known))
    return dict(known) if reason is None else _refused(reason)


def _schema_checks(known: list[tuple[str, str]]) -> list[tuple[bool, str]]:
    names = [name for name, _ in known]
    return [
        (len(names) == len(set(names)), "a parameter repeated"),
        (all(len(value) <= PARAM_MAX_LENGTHS[name] for name, value in known), "too long"),
        (not any(_CONTROL.search(value) for _, value in known), "a control character"),
    ]


def _granted(
    params: dict[str, str], authorization: str | None, realm: str
) -> TokenRequest | OAuthRefusal:
    refusal = _client_refusal(params, authorization, realm) or _grant_type_refusal(params)
    return refusal or _GRANTS[params["grant_type"]](params)


def _client_refusal(
    params: dict[str, str], authorization: str | None, realm: str
) -> OAuthRefusal | None:
    """Step 3: no client authentication, and a client_id that can be a CIMD URL."""
    if authorization is not None:
        return OAuthRefusal(
            INVALID_CLIENT,
            "client authentication in Authorization",
            status=OAUTH_UNAUTHORIZED,
            challenge=challenge(authorization, realm),
        )
    reason = _first_reason(
        [
            (
                not any(name in params for name in CLIENT_CREDENTIALS),
                "client authentication in the body",
            ),
            (clients.client_id_url(params.get("client_id")) is not None, "no client_id URL"),
        ]
    )
    # No challenge: the client did not use the Authorization header (RFC 6749 5.2).
    return (
        None if reason is None else OAuthRefusal(INVALID_CLIENT, reason, status=OAUTH_UNAUTHORIZED)
    )


def challenge(authorization: str, realm: str) -> str:
    """RFC 6749 5.2: a client that authenticated in the Authorization header gets a 401 whose
    WWW-Authenticate matches the scheme it used (Basic when it named none we can echo). `realm`
    is the app's own; one with a `"`, `\\` or control character is a ValueError."""
    _require_realm(realm)
    scheme = authorization.split(" ", 1)[0]
    shown = scheme if _SCHEME.fullmatch(scheme) else FALLBACK_SCHEME
    return f'{shown} realm="{realm}"'


def _require_realm(realm: str) -> None:
    if _REALM_FORBIDDEN.search(realm):
        raise ValueError(f"realm {realm!r} has a quote, backslash or control character")


def _grant_type_refusal(params: dict[str, str]) -> OAuthRefusal | None:
    grant_type = params.get("grant_type")
    if grant_type is None:
        return _refused("no grant_type")
    known = grant_type in _GRANTS
    return None if known else OAuthRefusal(UNSUPPORTED_GRANT_TYPE, "an unsupported grant_type")


def _missing(params: dict[str, str], required: tuple[str, ...]) -> OAuthRefusal | None:
    present = all(name in params for name in required)
    return None if present else _refused("a required parameter missing")


def _code_exchange(params: dict[str, str]) -> CodeExchange | OAuthRefusal:
    refusal = _missing(params, CODE_PARAMS)
    return refusal or CodeExchange(**{name: params[name] for name in CODE_PARAMS})


def _refresh_request(params: dict[str, str]) -> RefreshRequest | OAuthRefusal:
    refusal = _missing(params, REFRESH_PARAMS)
    return refusal or RefreshRequest(
        refresh_token=params["refresh_token"],
        client_id=params["client_id"],
        resource=params.get("resource"),
    )


_GRANTS: dict[str, Callable[[dict[str, str]], TokenRequest | OAuthRefusal]] = {
    "authorization_code": _code_exchange,
    "refresh_token": _refresh_request,
}


def grant_type_of(asked: TokenRequest | OAuthRefusal) -> str | None:
    """The log's word for the grant: never the client's own text."""
    return {CodeExchange: "authorization_code", RefreshRequest: "refresh_token"}.get(type(asked))


def _first_reason(checks: list[tuple[bool, str]]) -> str | None:
    return next((reason for passed, reason in checks if not passed), None)
