"""token_request.parse (PD-0022, PD-0014): the form, the schema, client authentication, the grant
type and its parameters, each refused at its own step and in that order."""

from urllib.parse import urlencode

import pytest

from mcp_core import token_request
from mcp_core.errors import (
    INVALID_CLIENT,
    INVALID_REQUEST,
    UNSUPPORTED_GRANT_TYPE,
    OAuthRefusal,
)
from mcp_core.token_request import CodeExchange, RefreshRequest

FORM = "application/x-www-form-urlencoded"
REALM = "example-app"
CLIENT_ID = "https://agent.example.com/oauth/client.json"
CODE = {
    "grant_type": "authorization_code",
    "code": "c" * 43,
    "client_id": CLIENT_ID,
    "redirect_uri": "https://agent.example.com/callback",
    "code_verifier": "v" * 43,
    "resource": "https://app.example.com/mcp",
}
REFRESH = {"grant_type": "refresh_token", "refresh_token": "rt_x", "client_id": CLIENT_ID}


def parse(
    params: dict | None = None,
    *,
    body: bytes | None = None,
    content_type: str | None = FORM,
    authorization: str | None = None,
):
    raw = body if body is not None else urlencode(params or {}).encode()
    return token_request.parse(
        content_type=content_type, body=raw, authorization=authorization, realm=REALM
    )


def refusal_of(asked) -> tuple[str, str]:
    assert isinstance(asked, OAuthRefusal), asked
    return asked.error, asked.reason


def test_a_code_exchange_and_a_refresh_parse():
    assert parse(CODE) == CodeExchange(**{k: v for k, v in CODE.items() if k != "grant_type"})
    assert parse(REFRESH) == RefreshRequest(
        refresh_token="rt_x", client_id=CLIENT_ID, resource=None
    )
    with_resource = parse(REFRESH | {"resource": CODE["resource"]})
    assert with_resource.resource == CODE["resource"]


@pytest.mark.parametrize(
    "content_type", [FORM, "Application/X-WWW-Form-URLencoded", f"{FORM}; charset=UTF-8"]
)
def test_the_form_media_type_in_any_case_with_parameters_ignored(content_type):
    assert isinstance(parse(CODE, content_type=content_type), CodeExchange)


@pytest.mark.parametrize("content_type", ["application/json", None, "multipart/form-data", ""])
def test_anything_but_a_form_is_invalid_request(content_type):
    assert refusal_of(parse(CODE, content_type=content_type)) == (
        INVALID_REQUEST,
        "not a form body",
    )


def test_an_oversized_or_unread_body_is_invalid_request():
    big = urlencode(CODE | {"x": "y" * token_request.TOKEN_BODY_MAX_BYTES}).encode()
    assert refusal_of(parse(body=big)) == (INVALID_REQUEST, "body over the limit")
    unread = token_request.parse(content_type=FORM, body=None, authorization=None, realm=REALM)
    assert refusal_of(unread) == (INVALID_REQUEST, "body over the limit")


@pytest.mark.parametrize(
    ("tail", "reason"),
    [
        (b"&code=again", "a parameter repeated"),
        (b"&scope=a%00b", "a control character"),
        (b"&scope=a%0Ab", "a control character"),
        (b"&scope=a%7Fb", "a control character"),
        (b"&client_id=" + b"x" * 600, "a parameter repeated"),
        (b"&%zz", "malformed form"),
        (b"&scope=%FF", "malformed form"),
        ("&scope=é".encode(), "malformed form"),
    ],
)
def test_the_schemas_refusals(tail, reason):
    assert refusal_of(parse(body=urlencode(CODE).encode() + tail)) == (INVALID_REQUEST, reason)


def test_every_parameter_is_bounded():
    # A client assertion's bound is the body's own, which the form step holds.
    bounded = {
        name: limit
        for name, limit in token_request.PARAM_MAX_LENGTHS.items()
        if limit < token_request.TOKEN_BODY_MAX_BYTES
    }
    for name, limit in bounded.items():
        asked = parse(CODE | {name: "a" * (limit + 1)})
        assert refusal_of(asked) == (INVALID_REQUEST, "too long"), name


def test_unknown_parameters_are_ignored_even_repeated_or_odd():
    body = urlencode(CODE).encode() + b"&extra=1&extra=%00&scope=app:write"
    assert isinstance(parse(body=body), CodeExchange)


@pytest.mark.parametrize("realm", ['a"b', "a\\b", "a\nb", "a\x00b"])
def test_a_realm_the_challenge_cannot_quote_is_refused(realm):
    with pytest.raises(ValueError, match="realm"):
        token_request.parse(content_type=FORM, body=b"", authorization=None, realm=realm)
    with pytest.raises(ValueError, match="realm"):
        token_request.challenge("Basic x", realm)


def test_client_authentication_is_invalid_client():
    in_header = parse(CODE, authorization="Basic YTpi")
    assert (in_header.error, in_header.status) == (INVALID_CLIENT, 401)
    assert in_header.challenge == 'Basic realm="example-app"'
    assert parse(CODE, authorization="Bearer x").challenge == 'Bearer realm="example-app"'
    assert parse(CODE, authorization='"odd" x').challenge == 'Basic realm="example-app"'
    for name in token_request.CLIENT_CREDENTIALS:
        in_body = parse(CODE | {name: "s"})
        assert (in_body.error, in_body.status, in_body.challenge) == (INVALID_CLIENT, 401, None)


@pytest.mark.parametrize("client_id", [None, "agent", "http://agent.example.com/c.json"])
def test_a_public_client_names_itself_by_a_client_id_url(client_id):
    params = {k: v for k, v in (CODE | {"client_id": client_id}).items() if v is not None}
    assert refusal_of(parse(params)) == (INVALID_CLIENT, "no client_id URL")


def test_the_grant_type_and_its_parameters():
    no_type = {k: v for k, v in CODE.items() if k != "grant_type"}
    assert refusal_of(parse(no_type)) == (INVALID_REQUEST, "no grant_type")
    unsupported = parse(CODE | {"grant_type": "password"})
    assert refusal_of(unsupported) == (UNSUPPORTED_GRANT_TYPE, "an unsupported grant_type")
    for name in token_request.CODE_PARAMS[:1] + token_request.CODE_PARAMS[2:]:
        missing = {k: v for k, v in CODE.items() if k != name}
        assert refusal_of(parse(missing)) == (INVALID_REQUEST, "a required parameter missing")
    no_refresh = {k: v for k, v in REFRESH.items() if k != "refresh_token"}
    assert refusal_of(parse(no_refresh)) == (INVALID_REQUEST, "a required parameter missing")


# Several faults at once: the earliest step's refusal answers (PD-0022's fixed order).
@pytest.mark.parametrize(
    ("asked", "expected"),
    [
        (
            {"params": CODE | {"grant_type": "password"}, "content_type": "application/json",
             "authorization": "Basic x"},
            (INVALID_REQUEST, "not a form body"),
        ),
        (
            {"body": urlencode(CODE).encode() + b"&code=2", "authorization": "Basic x"},
            (INVALID_REQUEST, "a parameter repeated"),
        ),
        (
            {"params": CODE | {"grant_type": "password"}, "authorization": "Basic x"},
            (INVALID_CLIENT, "client authentication in Authorization"),
        ),
        (
            {"params": {"grant_type": "password", "client_secret": "s"}},
            (INVALID_CLIENT, "client authentication in the body"),
        ),
        (
            {"params": {"grant_type": "password", "client_id": CLIENT_ID}},
            (UNSUPPORTED_GRANT_TYPE, "an unsupported grant_type"),
        ),
    ],
)  # fmt: skip
def test_the_first_steps_refusal_answers(asked, expected):
    assert refusal_of(parse(**asked)) == expected


def test_the_logs_grant_type_is_ours():
    assert token_request.grant_type_of(parse(CODE)) == "authorization_code"
    assert token_request.grant_type_of(parse(REFRESH)) == "refresh_token"
    assert token_request.grant_type_of(parse(CODE | {"grant_type": "x"})) is None
