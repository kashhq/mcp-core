"""endpoint.py without a framework: every entry path's order and answer (auth, rate, method,
Origin, body cap, wire, tools), the request context's life, and one log record per request
that never carries the arguments."""

import asyncio
import json
import logging
import math
from collections.abc import Iterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import mcp_types as types
import pytest
from mcp_types import jsonrpc
from pydantic import BaseModel, Field

from mcp_core import discovery, errors, protocol
from mcp_core.endpoint import (
    RETRY_AFTER_MAX_SECONDS,
    CallLog,
    Endpoint,
    MissingScopeError,
    Reply,
    Tool,
    handle,
    log_call,
)
from mcp_core.errors import ProtocolError, ToolError

MODERN, LEGACY = protocol.MODERN_VERSION, "2025-11-25"
HOST = "mcp.example.com"
CAP = 4096
SERVER = protocol.ServerIdentity(name="example-app", version="abc1234", instructions="Use it.")
SECRET = "the arguments' secret text"


# ---------------------------------------------------------------- the app under test


class Headers(Mapping[str, str]):
    """Case-insensitive, as Incoming requires."""

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = {name.lower(): value for name, value in values.items()}

    def __getitem__(self, name: str) -> str:
        return self._values[name.lower()]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)


@dataclass
class Incoming:
    body: bytes = b""
    method: str = "POST"
    raw_headers: dict[str, str] = field(default_factory=dict)
    host: str = HOST
    reads: list[int] = field(default_factory=list)

    @property
    def headers(self) -> Headers:
        return Headers(self.raw_headers)

    async def read(self, limit: int) -> bytes:
        assert not self.reads, "read twice"
        self.reads.append(limit)
        return self.body[: limit + 1]


@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset[str]

    def __repr__(self) -> str:
        raise AssertionError("the principal was stringified")

    __str__ = __repr__


@dataclass
class Context:
    """The request's context: what reached it, how it exited, and what a handler wrote (kept
    in `committed` only on a clean exit, as a session that commits on one would)."""

    authenticated: list[str] = field(default_factory=list)
    handled: list[str] = field(default_factory=list)
    exits: list[type[BaseException] | None] = field(default_factory=list)
    written: list[str] = field(default_factory=list)
    committed: list[str] = field(default_factory=list)


class EchoIn(BaseModel):
    text: str


class EchoOut(BaseModel):
    text: str
    count: int = Field(alias="charCount")


class DomainError(Exception):
    pass


async def echo(ctx: Context, who: Principal, args: EchoIn) -> EchoOut:
    ctx.handled.append(who.name)
    return EchoOut(text=args.text, charCount=len(args.text))


async def write(ctx: Context, who: Principal, args: EchoIn) -> EchoOut:
    ctx.handled.append(who.name)
    ctx.written.append(args.text)  # before any refusal: the context must not commit it
    if args.text == "conflict":
        raise ToolError("that week is already planned", code="week_planned")
    if args.text == "domain":
        raise DomainError("no such record")
    if args.text == "crash":
        raise RuntimeError(f"postgres://user:pw@db {args.text}")
    if args.text == "cancel":
        raise asyncio.CancelledError
    return EchoOut(text=args.text, charCount=0)


async def wrong_output(ctx: Context, who: Principal, args: EchoIn) -> EchoOut:
    return EchoIn(text="not the output model")  # a bug of the app's


TOOLS = [
    Tool("echo", "Echo the text.", EchoIn, EchoOut, "app:read", echo, title="Echo"),
    Tool("write", "Write the text.", EchoIn, EchoOut, "app:write", write),
    Tool("wrong", "Returns the wrong model.", EchoIn, EchoOut, "app:read", wrong_output),
]
PRINCIPALS = {
    "reader": Principal("reader", frozenset({"app:read"})),
    "writer": Principal("writer", frozenset({"app:read", "app:write"})),
}


@dataclass
class App:
    """One endpoint and what its hooks saw."""

    wait: float | None = None
    oauth: discovery.OAuth | None = None
    context_fails: bool = False
    context_swallows: bool = False
    contexts: list[Context] = field(default_factory=list)
    logs: list[CallLog] = field(default_factory=list)
    log_fails: bool = False

    @asynccontextmanager
    async def context(self, incoming):
        if self.context_fails:
            raise OSError("the pool is exhausted")
        ctx = Context()
        self.contexts.append(ctx)
        try:
            yield ctx
        except BaseException as err:
            ctx.exits.append(type(err))
            if not self.context_swallows:
                raise
        else:
            ctx.exits.append(None)
            ctx.committed.extend(ctx.written)

    async def authenticate(self, ctx: Context, secret: str) -> Principal | None:
        ctx.authenticated.append(secret)
        if secret == "gone":
            raise ProtocolError(errors.FORBIDDEN, "the token's user has lost access")
        if secret == "boom":
            raise RuntimeError("the token table is gone")
        return PRINCIPALS.get(secret)

    async def rate_limit(self, ctx: Context, who: Principal) -> float | None:
        if self.wait == -1:
            raise RuntimeError("the counter store is gone")
        return self.wait

    def log(self, record: CallLog) -> None:
        self.logs.append(record)
        if self.log_fails:
            raise RuntimeError("the log sink is gone")

    def endpoint(self) -> Endpoint:
        return Endpoint(
            server=SERVER,
            tools=TOOLS,
            context=self.context,
            authenticate=self.authenticate,
            has_scope=lambda who, scope: scope in who.scopes,
            max_body_bytes=CAP,
            oauth=self.oauth,
            rate_limit=self.rate_limit,
            log=self.log,
            domain_errors=(DomainError,),
        )

    def send(self, incoming: Incoming) -> Reply:
        return asyncio.run(handle(self.endpoint(), incoming))

    @property
    def record(self) -> CallLog:
        assert len(self.logs) == 1, self.logs
        return self.logs[0]


def message(method: str, params: dict | None = None, era: str | None = MODERN, rid=1) -> dict:
    params = dict(params or {})
    if era == MODERN:
        params["_meta"] = {
            types.PROTOCOL_VERSION_META_KEY: MODERN,
            types.CLIENT_CAPABILITIES_META_KEY: {},
            types.CLIENT_INFO_META_KEY: {"name": "c" * 100, "version": "1"},
        }
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if rid is not None:
        body["id"] = rid
    return body


def headers_for(body: dict, era: str | None, token: str | None) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if era is not None:
        headers[protocol.VERSION_HEADER] = era
    if era == MODERN:
        headers[protocol.METHOD_HEADER] = body["method"]
        name = (body.get("params") or {}).get("name")
        if name is not None:
            headers[protocol.NAME_HEADER] = name
    return headers


def post(
    method: str,
    params: dict | None = None,
    *,
    era: str | None = MODERN,
    token: str | None = "writer",
    rid=1,
    **extra: str,
) -> Incoming:
    body = message(method, params, era, rid)
    raw = json.dumps(body).encode()
    headers = headers_for(body, era, token) | {"Content-Length": str(len(raw))} | extra
    return Incoming(body=raw, raw_headers=headers)


def call(name: str, arguments, **kwargs) -> Incoming:
    return post("tools/call", {"name": name, "arguments": arguments}, **kwargs)


def error_of(reply: Reply) -> tuple[int, int, object]:
    return reply.status, reply.body["error"]["code"], reply.body["id"]


def result_of(reply: Reply) -> dict:
    assert reply.status == 200, reply.body
    return reply.body["result"]


# ---------------------------------------------------------------- 1. the token


def test_no_token_is_a_bare_401_before_any_context():
    app = App()
    reply = app.send(post("tools/list", token=None))
    assert error_of(reply) == (401, errors.UNAUTHORIZED, None)
    assert reply.headers == {"WWW-Authenticate": "Bearer"}
    assert app.contexts == []
    assert (app.record.outcome, app.record.error_class) == ("refused", "MissingToken")


@pytest.mark.parametrize(
    ("authorization", "asked"),
    [
        ("Bearer nobody", ["nobody"]),
        ("Bearer", []),  # malformed: no secret, never a token
        ("Bearer two parts", []),
    ],
)
def test_a_refused_token_is_one_401_saying_invalid_token(authorization, asked):
    app = App()
    reply = app.send(post("tools/list", Authorization=authorization))
    assert error_of(reply) == (401, errors.UNAUTHORIZED, None)
    assert reply.headers == {"WWW-Authenticate": 'Bearer error="invalid_token"'}
    assert reply.body == App().send(post("tools/list", token="nobody")).body
    assert app.contexts[0].authenticated == asked
    assert app.record.error_class == "InvalidToken"


def test_another_scheme_is_no_token():
    reply = App().send(post("tools/list", Authorization="Basic d2hvOm1l"))
    assert reply.headers == {"WWW-Authenticate": "Bearer"}


def test_the_bearer_scheme_is_case_insensitive():
    assert result_of(App().send(post("tools/list", Authorization="bEARER writer")))


def test_the_challenge_points_at_the_documents_on_the_oauth_resource():
    oauth = discovery.load(
        discovery.Setting("PUBLIC", "https://mcp.example.com/mcp"),
        discovery.Setting("SITE", "https://app.example.com"),
        allowed_hosts=[".example.com"],
        scopes=("app:read",),
    )
    reply = App(oauth=oauth).send(post("tools/list", token="nobody"))
    assert reply.headers["WWW-Authenticate"] == discovery.challenge(oauth, refused=True)


def test_an_authenticator_may_refuse_a_principal_that_lost_access():
    app = App()
    reply = app.send(post("tools/list", token="gone"))
    assert error_of(reply) == (403, errors.FORBIDDEN, None)
    assert (app.record.outcome, app.record.code) == ("refused", errors.FORBIDDEN)
    assert app.contexts[0].exits == [ProtocolError]


# ---------------------------------------------------------------- 2-3. the rate, the method


@pytest.mark.parametrize("method", ["GET", "DELETE", "OPTIONS", "PUT"])
def test_another_method_is_401_without_a_token_and_405_with_one(method):
    assert App().send(Incoming(method=method)).status == 401
    incoming = Incoming(method=method, raw_headers={"Authorization": "Bearer reader"})
    app = App()
    reply = app.send(incoming)
    assert error_of(reply) == (405, errors.METHOD_NOT_ALLOWED, None)
    assert reply.headers == {"Allow": "POST"}
    assert incoming.reads == []  # its body is never read
    assert (app.record.outcome, app.record.error_class) == ("refused", "MethodNotAllowed")


@pytest.mark.parametrize(
    ("wait", "retry"),
    [
        (0, "1"),
        (0.2, "1"),
        (2.5, "3"),
        (-3, "1"),
        (86_400, str(RETRY_AFTER_MAX_SECONDS)),
        (math.inf, str(RETRY_AFTER_MAX_SECONDS)),
        (math.nan, str(RETRY_AFTER_MAX_SECONDS)),
    ],
)
def test_over_the_rate_is_429_before_the_method_is_checked(wait, retry):
    app = App(wait=wait)
    reply = app.send(Incoming(method="GET", raw_headers={"Authorization": "Bearer reader"}))
    assert error_of(reply) == (429, errors.RATE_LIMITED, None)
    assert reply.headers == {"Retry-After": retry}
    assert app.record.principal == PRINCIPALS["reader"]


# ---------------------------------------------------------------- 4. the Origin


@pytest.mark.parametrize(
    ("origin", "status"),
    [
        (None, 200),
        ("https://mcp.example.com", 200),
        ("https://MCP.example.COM", 200),
        ("https://evil.example", 403),
        ("null", 403),
        ("", 403),
    ],
)
def test_an_origin_must_be_this_host(origin, status):
    incoming = post("tools/list")
    if origin is not None:
        incoming.raw_headers["Origin"] = origin
    app = App()
    reply = app.send(incoming)
    assert reply.status == status
    if status == 403:
        assert error_of(reply)[1] == errors.FORBIDDEN
        assert incoming.reads == []
        assert app.record.outcome == "protocol_error"


# ---------------------------------------------------------------- 5. the body


def padded(size: int) -> bytes:
    """A valid tools/list body of exactly `size` bytes."""
    raw = json.dumps(message("tools/list", era=LEGACY)).encode()
    return raw[:-1] + b" " * (size - len(raw)) + b"}"


def legacy(raw: bytes, **headers: str) -> Incoming:
    base = {"Authorization": "Bearer reader", protocol.VERSION_HEADER: LEGACY}
    return Incoming(body=raw, raw_headers=base | headers)


def test_a_body_of_exactly_the_cap_is_served_and_one_more_byte_is_413():
    assert result_of(App().send(legacy(padded(CAP), **{"Content-Length": str(CAP)})))
    reply = App().send(legacy(padded(CAP + 1), **{"Content-Length": str(CAP + 1)}))
    assert error_of(reply) == (413, errors.BODY_TOO_LARGE, None)


def test_a_declared_length_over_the_cap_is_refused_unread():
    incoming = legacy(padded(10), **{"Content-Length": str(CAP + 1)})
    assert App().send(incoming).status == 413
    assert incoming.reads == []


@pytest.mark.parametrize("declared", [None, "10"])
def test_a_body_longer_than_declared_or_chunked_is_caught_by_the_read(declared):
    headers = {"Content-Length": declared} if declared else {}
    incoming = legacy(padded(CAP * 3), **headers)
    assert App().send(incoming).status == 413
    assert incoming.reads == [CAP]


def test_no_content_length_is_read():
    assert result_of(App().send(legacy(padded(100))))


@pytest.mark.parametrize("declared", ["-1", "+5", "1e3", " 5", "", "٣"])
def test_a_content_length_that_is_not_digits_is_a_parse_error(declared):
    reply = App().send(legacy(padded(100), **{"Content-Length": declared}))
    assert error_of(reply) == (400, jsonrpc.PARSE_ERROR, None)


# ---------------------------------------------------------------- 6. the wire


@pytest.mark.parametrize(
    "raw",
    [b"", b"{", b"\xff\xfe", b"[" * (CAP - 1), b"[]", b"[1]", b"5", b'"tools/list"'],
)
def test_a_body_that_is_not_one_message_is_a_400_with_a_null_id(raw):
    reply = App().send(legacy(raw))
    status, code, rid = error_of(reply)
    assert (status, rid) == (400, None)
    assert code in (jsonrpc.PARSE_ERROR, jsonrpc.INVALID_REQUEST)


def test_a_batch_is_refused():
    batch = json.dumps([message("tools/list", era=LEGACY)]).encode()
    assert error_of(App().send(legacy(batch)))[1] == jsonrpc.INVALID_REQUEST


@pytest.mark.parametrize("era", [MODERN, LEGACY])
def test_a_tool_call_sent_as_a_notification_is_202_and_never_runs(era):
    app = App()
    reply = app.send(call("write", {"text": "x"}, era=era, rid=None))
    assert (reply.status, reply.body) == (202, None)
    assert app.contexts[0].handled == []
    assert (app.record.outcome, app.record.method) == ("ok", "tools/call")


@pytest.mark.parametrize("params", [[1], "x", 5])
def test_a_notification_whose_params_are_not_an_object_is_still_202(params):
    body = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": params}
    reply = App().send(legacy(json.dumps(body).encode()))
    assert (reply.status, reply.body) == (202, None)


def test_a_notification_at_a_version_we_do_not_serve_is_400():
    reply = App().send(post("notifications/initialized", era="2024-11-05", rid=None))
    assert error_of(reply)[:2] == (400, jsonrpc.UNSUPPORTED_PROTOCOL_VERSION)


@pytest.mark.parametrize(
    "body",
    [
        {"jsonrpc": "2.0", "id": 9, "result": {}},
        {"jsonrpc": "2.0", "id": 9, "error": {"code": -32601, "message": "no"}},
    ],
)
def test_a_clients_response_is_202(body):
    reply = App().send(legacy(json.dumps(body).encode()))
    assert (reply.status, reply.body) == (202, None)


def test_params_that_are_not_an_object_are_invalid_params():
    body = {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": [1]}
    assert error_of(App().send(legacy(json.dumps(body).encode()))) == (
        400,
        jsonrpc.INVALID_PARAMS,
        4,
    )


def test_a_method_we_do_not_serve_is_404_with_its_id():
    app = App()
    assert error_of(app.send(post("prompts/list", rid=5))) == (404, jsonrpc.METHOD_NOT_FOUND, 5)
    assert (app.record.outcome, app.record.code) == ("protocol_error", jsonrpc.METHOD_NOT_FOUND)


def test_modern_refusals_keep_their_codes():
    no_meta = post("tools/list", era=MODERN)
    body = message("tools/list", era=LEGACY)
    no_meta.body = json.dumps(body).encode()
    no_meta.raw_headers["Content-Length"] = str(len(no_meta.body))
    assert error_of(App().send(no_meta))[:2] == (400, jsonrpc.INVALID_PARAMS)
    mismatch = post("tools/list", **{protocol.METHOD_HEADER: "tools/call"})
    assert error_of(App().send(mismatch))[:2] == (400, jsonrpc.HEADER_MISMATCH)
    unsupported = App().send(post("tools/list", era="2024-11-05"))
    assert error_of(unsupported)[:2] == (400, jsonrpc.UNSUPPORTED_PROTOCOL_VERSION)
    assert unsupported.body["error"]["data"]["supported"] == list(protocol.SUPPORTED_VERSIONS)


def test_each_eras_handshake():
    params = {
        "protocolVersion": LEGACY,
        "capabilities": {},
        "clientInfo": {"name": "c", "version": "1"},
    }
    init = result_of(App().send(post("initialize", params, era=None)))
    assert (init["protocolVersion"], init["serverInfo"]["name"]) == (LEGACY, SERVER.name)
    discovered = result_of(App().send(post("server/discover")))
    assert discovered["supportedVersions"] == list(protocol.SUPPORTED_VERSIONS)
    assert result_of(App().send(post("ping", era=LEGACY))) == {}
    assert App().send(post("ping")).status == 404  # removed in 2026-07-28


@pytest.mark.parametrize("era", [MODERN, LEGACY])
def test_tools_list_shows_every_tool_whatever_the_scope(era):
    result = result_of(App().send(post("tools/list", era=era, token="reader")))
    assert [tool["name"] for tool in result["tools"]] == ["echo", "write", "wrong"]
    assert result["tools"][0]["title"] == "Echo"
    assert "charCount" in result["tools"][0]["outputSchema"]["properties"]
    assert ("ttlMs" in result) is (era == MODERN)


# ---------------------------------------------------------------- 7. tools/call


@pytest.mark.parametrize("era", [MODERN, LEGACY])
def test_a_call_answers_structured_content_and_the_same_as_text(era):
    app = App()
    result = result_of(app.send(call("echo", {"text": "hi"}, era=era)))
    assert result["structuredContent"] == {"text": "hi", "charCount": 2}  # by alias, as listed
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert "isError" not in result or result["isError"] is False
    assert app.contexts[0].handled == ["writer"]
    record = app.record
    assert (record.outcome, record.method, record.tool, record.protocol_version) == (
        "ok",
        "tools/call",
        "echo",
        era,
    )


def test_an_unknown_tool_is_invalid_params():
    reply = App().send(call("t" * 200, {}, rid=3))
    assert error_of(reply) == (400, jsonrpc.INVALID_PARAMS, 3)
    assert len(reply.body["error"]["message"]) < 100


@pytest.mark.parametrize("arguments", [{"text": 5, "secret": SECRET}, {}, [SECRET], SECRET])
def test_bad_arguments_are_invalid_params_without_their_values(arguments):
    app = App()
    reply = app.send(call("echo", arguments, rid=3))
    assert error_of(reply) == (400, jsonrpc.INVALID_PARAMS, 3)
    assert SECRET not in json.dumps(reply.body)
    assert app.contexts[0].handled == []


@pytest.mark.parametrize("depth", [500, 980, 1500])
@pytest.mark.parametrize("key", ["text", "extra"])
def test_deeply_nested_arguments_are_answered_never_a_recursion_error(depth, key):
    """Under the parser's depth the arguments reach validation (the field's type refuses them,
    or the model ignores an extra key); past it the body is a parse error."""
    raw = b'{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", '
    raw += b'"arguments": {"text": "x", "%s": %s"x"%s}}}' % (
        key.encode(),
        b"[" * depth,
        b"]" * depth,
    )
    reply = App().send(legacy(raw))
    assert reply.status in (200, 400), reply.body
    assert reply.body.get("error", {}).get("code") != jsonrpc.INTERNAL_ERROR


def test_a_tool_outside_the_principals_scope_is_an_is_error_result_naming_it():
    app = App()
    result = result_of(app.send(call("write", {"text": "x"}, token="reader")))
    assert result["isError"] is True
    assert "app:write" in result["content"][0]["text"]
    assert app.contexts[0].handled == []
    assert (app.record.outcome, app.record.error_class) == ("tool_error", "MissingScopeError")
    assert app.contexts[0].exits == [MissingScopeError]  # a refusal: never a clean exit


@pytest.mark.parametrize(
    ("text", "message", "structured", "error_class"),
    [
        ("conflict", "that week is already planned", {"code": "week_planned"}, "ToolError"),
        ("domain", "no such record", None, "DomainError"),
    ],
)
def test_a_refusal_after_a_write_rolls_it_back_and_answers_is_error(
    text, message, structured, error_class
):
    app = App()
    result = result_of(app.send(call("write", {"text": text})))
    assert (result["isError"], result["content"][0]["text"]) == (True, message)
    assert result.get("structuredContent") == structured
    assert (app.record.outcome, app.record.error_class) == ("tool_error", error_class)
    (ctx,) = app.contexts
    # The handler wrote, then refused: the context saw the refusal, so nothing committed.
    assert ([e.__name__ for e in ctx.exits], ctx.written, ctx.committed) == (
        [error_class],
        [text],
        [],
    )


def test_a_successful_write_exits_the_context_cleanly_and_commits():
    app = App()
    result_of(app.send(call("write", {"text": "milk"})))
    (ctx,) = app.contexts
    assert (ctx.exits, ctx.committed) == ([None], ["milk"])


def test_a_context_that_swallows_a_refusal_is_an_internal_error():
    app = App(context_swallows=True)
    reply = app.send(call("write", {"text": "conflict"}))
    assert error_of(reply)[:2] == (200, jsonrpc.INTERNAL_ERROR)
    assert (app.record.outcome, app.record.error_class) == ("internal_error", "RuntimeError")


def test_a_crash_is_an_internal_error_with_no_detail():
    app = App()
    reply = app.send(call("write", {"text": "crash"}, rid=8))
    assert error_of(reply) == (200, jsonrpc.INTERNAL_ERROR, 8)
    assert reply.body["error"]["message"] == "internal error"
    record = app.record
    assert (record.outcome, record.error_class) == ("internal_error", "RuntimeError")
    assert app.contexts[0].exits == [RuntimeError]  # the context sees it, and rolls back


def test_a_handler_returning_another_model_is_our_bug():
    reply = App().send(call("wrong", {"text": "x"}))
    assert error_of(reply)[1] == jsonrpc.INTERNAL_ERROR


@pytest.mark.parametrize(
    ("app", "token", "error_class"),
    [
        (App(), "boom", "RuntimeError"),  # the authenticator
        (App(wait=-1), "writer", "RuntimeError"),  # the rate hook
        (App(context_fails=True), "writer", "OSError"),  # the context
        (App(context_swallows=True), "writer", "RuntimeError"),  # suppressed the crash
    ],
)
def test_a_hook_that_fails_is_an_internal_error_with_no_detail(app, token, error_class):
    reply = app.send(call("write", {"text": "crash"}, token=token))
    assert error_of(reply)[:2] == (200, jsonrpc.INTERNAL_ERROR)
    assert reply.body["error"]["message"] == "internal error"
    assert (app.record.outcome, app.record.error_class) == ("internal_error", error_class)


def test_a_protocol_error_leaves_the_context_by_its_exception():
    app = App()
    app.send(call("echo", {}))
    assert app.contexts[0].exits == [ProtocolError]


def test_the_context_reaches_the_authenticator_and_the_handler_and_closes():
    app = App()
    app.send(call("echo", {"text": "x"}))
    (ctx,) = app.contexts
    assert (ctx.authenticated, ctx.handled, ctx.exits) == (["writer"], ["writer"], [None])


def test_cancellation_propagates():
    app = App()
    with pytest.raises(asyncio.CancelledError):
        app.send(call("write", {"text": "cancel"}))
    assert app.contexts[0].exits == [asyncio.CancelledError]


def test_tool_names_are_unique():
    with pytest.raises(ValueError, match="unique"):
        Endpoint(
            server=SERVER,
            tools=[TOOLS[0], TOOLS[0]],
            context=App().context,
            authenticate=App().authenticate,
            has_scope=lambda who, scope: True,
            max_body_bytes=CAP,
        )


# ---------------------------------------------------------------- the log


def test_logged_names_are_cut():
    app = App()
    app.send(call("t" * 200, {}))
    assert (len(app.record.tool), len(app.record.client)) == (64, 64)


def test_a_log_hook_that_raises_never_changes_the_reply(caplog):
    expected = App().send(call("echo", {"text": "x"}))
    assert App(log_fails=True).send(call("echo", {"text": "x"})) == expected
    assert [r.msg for r in caplog.records] == ["mcp log hook failed"]


@pytest.mark.parametrize(
    ("incoming", "level", "outcome"),
    [
        (call("echo", {"text": SECRET}), logging.INFO, "ok"),
        (call("write", {"text": "crash"}), logging.ERROR, "internal_error"),
        (post("tools/list", token="nobody"), logging.INFO, "refused"),
    ],
)
def test_the_default_log_is_one_line_without_principal_or_arguments(
    caplog, incoming, level, outcome
):
    app = App()
    endpoint = Endpoint(**{**app.endpoint().__dict__, "log": log_call})
    caplog.set_level(logging.INFO, logger="mcp_core")
    asyncio.run(handle(endpoint, incoming))
    (line,) = caplog.records
    assert (line.levelno, line.outcome) == (level, outcome)
    assert not hasattr(line, "principal")
    # Principal.__repr__ raises, so a stringified principal would have failed the call.
    assert SECRET not in caplog.text and "postgres" not in caplog.text
    assert "pw@db" not in json.dumps(vars(line), default=str)
