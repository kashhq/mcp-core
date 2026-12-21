"""The MCP endpoint, framework-free: one stateless POST exchange, from the bearer token to the
reply, with one log record per request. A framework adapter (mcp_core.starlette; a Django view,
when one comes) only turns its request into an `Incoming` and renders the `Reply`, so every
adapter answers in the same order with the same codes.

The order, each step's refusal before the next step runs:
  1. the bearer token: none → 401 with a bare challenge; any token `authenticate` turns down →
     401 `invalid_token` (one message for unknown, revoked and expired: which it was is not the
     caller's to learn); `authenticate` may raise ProtocolError(FORBIDDEN) for a principal that
     has lost access;
  2. the rate limit, per principal → 429 with Retry-After;
  3. the method: anything but POST → 405. After auth, so an anonymous probe learns nothing;
  4. the Origin, when sent, must be the request's own host (DNS rebinding) → 403;
  5. the body, read here under `max_body_bytes` (a declared Content-Length over it is refused
     unread; a lying one is caught by the read) → 413;
  6. the wire (protocol.py): a notification or a client's response → 202 and dropped;
  7. the method's answer; for tools/call, the tool by name, its arguments by its input model
     (-32602), the principal's scope for it, then its handler.

A tool's refusal is a result with isError (the model can correct itself): a scope the principal
lacks, a ToolError, or one of the app's `domain_errors`. The refusal still leaves the request
context by its exception (so the app rolls back what the handler wrote before refusing), and
its result is rendered outside the context. Anything else a handler, the
authenticator, the rate hook or the context raises is ours to fix: -32603 "internal error", its
class logged at ERROR, its text (foreign input, a DSN) in neither the reply nor the log.
"""

import json
import logging
import math
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Literal, Protocol

import mcp_types as types
from mcp_types import jsonrpc
from pydantic import BaseModel, ValidationError

from mcp_core import discovery, errors, protocol
from mcp_core.errors import ProtocolError, ToolError

log = logging.getLogger("mcp_core")

# One answer for a missing, unknown, revoked or expired token.
UNAUTHORIZED_MESSAGE = "a bearer token is required (Authorization: Bearer <token>)"
# A method or tool name as logged: the client chose it, so it is cut to this.
LOGGED_NAME_LENGTH = 64
# "Bearer <secret>".
_BEARER_PARTS = 2
# The longest Retry-After sent: a rate hook's wait past it (or NaN, or infinity) is clamped.
RETRY_AFTER_MAX_SECONDS = 3600

type Outcome = Literal["ok", "tool_error", "protocol_error", "internal_error", "refused"]


class Incoming(Protocol):
    """One HTTP request, as an adapter presents it."""

    @property
    def method(self) -> str:
        """The HTTP method, upper case."""
        ...

    @property
    def headers(self) -> Mapping[str, str]:
        """The request headers, looked up case-insensitively (protocol.py reads them by their
        canonical names)."""
        ...

    @property
    def host(self) -> str:
        """The Host the request was sent to, port included: what an Origin must name."""
        ...

    async def read(self, limit: int) -> bytes:
        """The body. Called at most once per request, and not at all when the request is refused
        before its body (or declares a length over `limit`). Returns the whole body when it is
        at most `limit` bytes, else exactly its first `limit + 1`, having stopped reading there:
        a body over the cap is never buffered whole. Raises if the stream fails (a client that
        went away), which the endpoint answers as an internal error."""
        ...


@dataclass(frozen=True)
class Reply:
    """What the adapter sends: `body` as JSON, or no body when None (a 202)."""

    status: int
    body: dict[str, Any] | None
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Tool[C, P, In: BaseModel, Out: BaseModel]:
    """One row of the tool table: `handler(context, principal, arguments)` runs only once the
    arguments validate as `input` and the principal holds `scope`, and must return an `output`.
    Handlers are async; a synchronous app bridges its own (Django: asgiref's sync_to_async)."""

    name: str
    description: str
    input: type[In]
    output: type[Out]
    scope: str
    handler: Callable[[C, P, In], Awaitable[Out]]
    title: str | None = None
    annotations: types.ToolAnnotations | None = None

    def definition(self) -> types.Tool:
        return types.Tool(
            name=self.name,
            title=self.title,
            description=self.description,
            input_schema=self.input.model_json_schema(),
            output_schema=self.output.model_json_schema(),
            annotations=self.annotations,
        )


class MissingScopeError(ToolError):
    """A tool called by a principal without its scope: an isError result, never a 403 step-up
    (decisions 2026-12-21, wrong scope)."""


@dataclass(frozen=True)
class CallLog[P]:
    """One request's log record, never its arguments: they may be pasted text or a photo.
    `principal` is the app's own object, for its hook to log what identifies it; the default
    hook never touches it. `code` is the JSON-RPC error code of a refusal."""

    outcome: Outcome
    code: int | None
    error_class: str | None
    method: str | None
    tool: str | None
    protocol_version: str | None
    client: str | None
    principal: P | None
    duration_ms: int


def log_call(record: CallLog[Any]) -> None:
    """The default log hook: one line on the `mcp_core` logger, at ERROR for internal errors."""
    level = logging.ERROR if record.outcome == "internal_error" else logging.INFO
    log.log(
        level,
        "mcp refused" if record.outcome == "refused" else "mcp call",
        extra={
            "outcome": record.outcome,
            "code": record.code,
            "error_class": record.error_class,
            "method": record.method,
            "tool": record.tool,
            "protocol_version": record.protocol_version,
            "client": record.client,
            "duration_ms": record.duration_ms,
        },
    )


@dataclass(frozen=True)
class Endpoint[C, P]:
    """An app's MCP endpoint.

    - `context(incoming)`: an async context manager opened once per request that presents a
      bearer token (a database session); its value reaches `authenticate`, `rate_limit` and
      every handler. It exits cleanly only when nothing failed: a tool that succeeded, any other
      method's answer, and the door's own replies (401, 429, 405), which run no handler. Any
      refusal or crash past the door exits with the exception: a tool's refusal (a missing
      scope, a ToolError, a domain error; the reply is still its isError result), a JSON-RPC
      error, or a crash. So a session that commits on a clean exit rolls back a handler's write
      that preceded its refusal. It must not suppress exceptions.
    - `authenticate(context, secret)`: the principal a bearer secret names, or None.
    - `has_scope(principal, scope)`: whether the principal may run a tool needing `scope`.
    - `max_body_bytes`: protocol.max_body_bytes of the app's largest upload.
    - `oauth`: the 401's discovery pointer (discovery.challenge) on the OAuth resource's route
      alone; None elsewhere (a static-token route must not send a client into OAuth).
    - `rate_limit(context, principal)`: None to go on, or the seconds until it may.
    - `log`: called once per request with its CallLog; a hook that raises never changes the reply.
    - `domain_errors`: the app's exceptions that, raised by a handler, are isError results with
      their message (which must be the app's text, never foreign input), as ToolError is.
    """

    server: protocol.ServerIdentity
    tools: Sequence[Tool[C, P, Any, Any]]
    context: Callable[[Incoming], AbstractAsyncContextManager[C]]
    authenticate: Callable[[C, str], Awaitable[P | None]]
    has_scope: Callable[[P, str], bool]
    max_body_bytes: int
    oauth: discovery.OAuth | None = None
    rate_limit: Callable[[C, P], Awaitable[float | None]] | None = None
    log: Callable[[CallLog[P]], None] = log_call
    domain_errors: tuple[type[Exception], ...] = ()

    def __post_init__(self) -> None:
        names = [tool.name for tool in self.tools]
        if len(set(names)) != len(names):
            raise ValueError("tool names must be unique")

    @cached_property
    def _tools_by_name(self) -> dict[str, Tool[C, P, Any, Any]]:
        return {tool.name: tool for tool in self.tools}

    def tool(self, name: str) -> Tool[C, P, Any, Any] | None:
        return self._tools_by_name.get(name)


@dataclass(frozen=True)
class _ToolRefusal:
    """The exception a handler refused with, and the isError reply that answers it."""

    error: Exception
    reply: Reply


@dataclass
class _Trace[P]:
    """The request's log record as it fills in, step by step."""

    outcome: Outcome = "ok"
    code: int | None = None
    error_class: str | None = None
    method: str | None = None
    tool: str | None = None
    protocol_version: str | None = None
    client: str | None = None
    principal: P | None = None
    request_id: jsonrpc.RequestId | None = None
    # Past the admission steps (1-3), a refusal is the exchange's, not the door's.
    admitted: bool = False
    # A tool's refusal, raised through the request context and answered after it exits.
    tool_refusal: _ToolRefusal | None = None

    def refuse(self, code: int, error_class: str) -> None:
        self.outcome, self.code, self.error_class = "refused", code, error_class


async def handle[C, P](endpoint: Endpoint[C, P], incoming: Incoming) -> Reply:
    """The reply to one request; never raises but for cancellation."""
    started = time.monotonic()
    trace: _Trace[P] = _Trace()
    try:
        reply = await _handle(endpoint, incoming, trace)
    except ProtocolError as err:
        if trace.admitted:
            trace.outcome, trace.code = "protocol_error", err.code
        else:
            trace.refuse(err.code, type(err).__name__)
        reply = _refusal(err)
    except Exception as err:
        trace.outcome, trace.code = "internal_error", jsonrpc.INTERNAL_ERROR
        trace.error_class = type(err).__name__
        internal = ProtocolError(
            jsonrpc.INTERNAL_ERROR, "internal error", request_id=trace.request_id
        )
        reply = _refusal(internal)
    _emit(endpoint, trace, started)
    return reply


def _emit[P](endpoint: Endpoint[Any, P], trace: _Trace[P], started: float) -> None:
    record = CallLog(
        outcome=trace.outcome,
        code=trace.code,
        error_class=trace.error_class,
        method=trace.method,
        tool=trace.tool,
        protocol_version=trace.protocol_version,
        client=trace.client,
        principal=trace.principal,
        duration_ms=round((time.monotonic() - started) * 1000),
    )
    try:
        endpoint.log(record)
    except Exception as err:
        log.error("mcp log hook failed", extra={"error_class": type(err).__name__})


async def _handle[C, P](endpoint: Endpoint[C, P], incoming: Incoming, trace: _Trace[P]) -> Reply:
    secret = _bearer(incoming.headers.get("Authorization"))
    if secret is None:
        trace.refuse(errors.UNAUTHORIZED, "MissingToken")
        return _unauthorized(endpoint, refused=False)
    try:
        return await _in_context(endpoint, incoming, secret, trace)
    except Exception as err:
        # Only the very exception the handler refused with is answered here, once the context
        # has seen it; anything else (the context's own exit failing included) is a crash.
        refusal = trace.tool_refusal
        if refusal is None or err is not refusal.error:
            raise
        return refusal.reply


async def _in_context[C, P](
    endpoint: Endpoint[C, P], incoming: Incoming, secret: str, trace: _Trace[P]
) -> Reply:
    """Steps 1 to 7 inside the request context; a tool's refusal leaves it by its exception."""
    async with endpoint.context(incoming) as context:
        principal = await endpoint.authenticate(context, secret) if secret else None
        if principal is None:
            trace.refuse(errors.UNAUTHORIZED, "InvalidToken")
            return _unauthorized(endpoint, refused=True)
        trace.principal = principal
        refusal = await _admit(endpoint, context, principal, incoming.method, trace)
        if refusal is not None:
            return refusal
        trace.admitted = True
        return await _exchange(endpoint, context, principal, incoming, trace)
    # Reached only when the context suppressed an exception, which it must not.
    raise RuntimeError("the request context suppressed an exception")


def _bearer(header: str | None) -> str | None:
    """The Bearer secret; None without a Bearer header; "" (never a token) if malformed. The
    scheme is case-insensitive (RFC 7235 2.1)."""
    parts = (header or "").split()
    if not parts or parts[0].lower() != "bearer":
        return None
    return parts[1] if len(parts) == _BEARER_PARTS else ""


async def _admit[C, P](
    endpoint: Endpoint[C, P], context: C, principal: P, method: str, trace: _Trace[P]
) -> Reply | None:
    """Steps 2 and 3, once authenticated: a refusal, or None to go on."""
    wait = await endpoint.rate_limit(context, principal) if endpoint.rate_limit else None
    if wait is not None:
        trace.refuse(errors.RATE_LIMITED, "RateLimited")
        err = ProtocolError(errors.RATE_LIMITED, "too many calls; slow down")
        return _refusal(err, {"Retry-After": retry_after(wait)})
    if method != "POST":
        trace.refuse(errors.METHOD_NOT_ALLOWED, "MethodNotAllowed")
        return _refusal(ProtocolError(errors.METHOD_NOT_ALLOWED, "POST only"), {"Allow": "POST"})
    return None


def retry_after(wait: float) -> str:
    """A rate hook's wait as a Retry-After: whole seconds from 1 to RETRY_AFTER_MAX_SECONDS. A
    NaN (a hook's bug: no wait is known) is the most; infinity is clamped to it."""
    if math.isnan(wait):
        log.warning("rate hook returned NaN; sending the longest Retry-After")
        wait = RETRY_AFTER_MAX_SECONDS
    return str(math.ceil(min(max(wait, 1), RETRY_AFTER_MAX_SECONDS)))


async def _exchange[C, P](
    endpoint: Endpoint[C, P], context: C, principal: P, incoming: Incoming, trace: _Trace[P]
) -> Reply:
    """Steps 4 to 7, filling the trace as they go."""
    headers = incoming.headers
    if not protocol.origin_allowed(headers.get("Origin"), incoming.host):
        raise ProtocolError(errors.FORBIDDEN, "Origin is not this server")
    message = protocol.decode(await _body(incoming, endpoint.max_body_bytes))
    if isinstance(message, jsonrpc.JSONRPCResponse | jsonrpc.JSONRPCError):
        return Reply(errors.HTTP_ACCEPTED, None)
    # Client-chosen strings: bounded before they reach the log.
    trace.method = message.method[:LOGGED_NAME_LENGTH]
    if isinstance(message, jsonrpc.JSONRPCNotification):
        protocol.check_notification(headers)
        return Reply(errors.HTTP_ACCEPTED, None)
    trace.request_id = message.id
    call = protocol.route(message, headers)
    trace.protocol_version = call.version
    trace.client = (call.client_name or "")[:LOGGED_NAME_LENGTH] or None
    result = await _serve(endpoint, context, principal, call, trace)
    return _answer(endpoint, call, result)


def _answer(endpoint: Endpoint[Any, Any], call: protocol.Call, result: types.Result) -> Reply:
    return Reply(errors.HTTP_OK, protocol.answer(call, result, endpoint.server))


async def _body(incoming: Incoming, cap: int) -> bytes:
    """The body under `cap`: a declared length over it is refused before a byte is read, and a
    body longer than it declared (or chunked, declaring none) is refused by the read."""
    declared = incoming.headers.get("Content-Length")
    if declared is not None and not (declared.isascii() and declared.isdigit()):
        raise ProtocolError(jsonrpc.PARSE_ERROR, "Parse error")
    if declared is not None and int(declared) > cap:
        raise ProtocolError(errors.BODY_TOO_LARGE, "the body is over the server's limit")
    raw = await incoming.read(cap)
    if len(raw) > cap:
        raise ProtocolError(errors.BODY_TOO_LARGE, "the body is over the server's limit")
    return raw


async def _serve[C, P](
    endpoint: Endpoint[C, P], context: C, principal: P, call: protocol.Call, trace: _Trace[P]
) -> types.Result:
    """The method's result. protocol.route already refused a method the call's era lacks."""
    match call.method:
        case "tools/call":
            return await _call_tool(endpoint, context, principal, call, trace)
        case "tools/list":
            return types.ListToolsResult(
                tools=[tool.definition() for tool in endpoint.tools],
                ttl_ms=protocol.LIST_TTL_MS,
                cache_scope="private",
            )
        case "initialize":
            return protocol.initialize_result(call, endpoint.server)
        case "server/discover":
            return protocol.discover_result(endpoint.server)
        case "ping":
            return types.EmptyResult()
        case _:
            raise ProtocolError(
                jsonrpc.METHOD_NOT_FOUND,
                f"no method {call.method[:LOGGED_NAME_LENGTH]}",
                request_id=call.request_id,
            )


async def _call_tool[C, P](
    endpoint: Endpoint[C, P], context: C, principal: P, call: protocol.Call, trace: _Trace[P]
) -> types.CallToolResult:
    params: types.CallToolRequestParams = call.request.params
    trace.tool = params.name[:LOGGED_NAME_LENGTH]
    tool = endpoint.tool(params.name)
    if tool is None:
        raise ProtocolError(
            jsonrpc.INVALID_PARAMS, f"no tool {trace.tool}", request_id=call.request_id
        )
    args = _arguments(tool, params.arguments, call.request_id)
    try:
        if not endpoint.has_scope(principal, tool.scope):
            raise MissingScopeError(
                f"{tool.name} needs the {tool.scope} scope, which this token was not granted"
            )
        out = await tool.handler(context, principal, args)
    except (ToolError, *endpoint.domain_errors) as err:
        trace.outcome, trace.error_class = "tool_error", type(err).__name__
        # Raised on through the context, so it rolls back what the handler wrote; _handle
        # answers with this reply once the context has exited.
        trace.tool_refusal = _ToolRefusal(err, _answer(endpoint, call, _refused(err)))
        raise
    if not isinstance(out, tool.output):
        raise TypeError(f"{tool.name} returned {type(out).__name__}, not {tool.output.__name__}")
    # by_alias: the outputSchema (model_json_schema) names the fields by their aliases.
    structured = out.model_dump(mode="json", by_alias=True)
    return types.CallToolResult(
        # Repeated as text for clients that predate structuredContent.
        content=[types.TextContent(text=json.dumps(structured))],
        structured_content=structured,
    )


def _arguments(
    tool: Tool[Any, Any, Any, Any], arguments: dict[str, Any] | None, request_id: jsonrpc.RequestId
) -> BaseModel:
    try:
        return tool.input.model_validate(arguments or {})
    except ValidationError as err:
        raise _invalid(tool.name, err, request_id) from err


def _invalid(name: str, err: ValidationError, request_id: jsonrpc.RequestId) -> ProtocolError:
    """pydantic's locations and messages (ours and its own, never the input's values)."""
    problems = "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'arguments'}: {error['msg']}"
        for error in err.errors(include_input=False, include_url=False)
    )
    return ProtocolError(
        jsonrpc.INVALID_PARAMS, f"invalid arguments for {name}: {problems}", request_id=request_id
    )


def _refused(err: Exception) -> types.CallToolResult:
    """A domain refusal as an isError result; a ToolError's code also as structured content."""
    code = err.code if isinstance(err, ToolError) else None
    return types.CallToolResult(
        content=[types.TextContent(text=str(err))],
        structured_content={"code": code} if code is not None else None,
        is_error=True,
    )


def _unauthorized(endpoint: Endpoint[Any, Any], *, refused: bool) -> Reply:
    err = ProtocolError(errors.UNAUTHORIZED, UNAUTHORIZED_MESSAGE)
    return _refusal(err, {"WWW-Authenticate": discovery.challenge(endpoint.oauth, refused=refused)})


def _refusal(err: ProtocolError, headers: Mapping[str, str] | None = None) -> Reply:
    return Reply(err.status, protocol.refusal(err), headers or {})
