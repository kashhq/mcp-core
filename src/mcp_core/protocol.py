"""The wire: one JSON-RPC message per POST, in either era of Streamable HTTP. Pure: bytes and
headers in, a parsed call or a ProtocolError out, and answers shaped for the call's era. Shapes
and per-version validation are `mcp_types`' (the SDK's own models), so nothing here
hand-maintains `resultType`, `ttlMs` or the `_meta` keys.

The era is chosen per request by the MCP-Protocol-Version header:
- 2026-07-28 (modern): every request carries `_meta` with its protocol version and client
  capabilities, and the Mcp-Method and Mcp-Name headers mirror the body. The handshake is
  `server/discover`.
- 2025-06-18 or 2025-11-25 (legacy): an `initialize` handshake that mints no session (the
  initialize request itself has no header yet; its body names the version).
- missing on anything but `initialize`: 2025-03-26 by the spec, which we do not serve.

Ordering (the SDK's ladder, mcp.shared.inbound): envelope, then `_meta`, then headers against
the body, then the version, then the method (a method the version lacks is -32601).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, TypeGuard
from urllib.parse import urlsplit

import mcp_types as types
from mcp_types import jsonrpc, methods
from pydantic import ValidationError

from mcp_core.errors import ProtocolError

MODERN_VERSION = "2026-07-28"
LEGACY_VERSIONS = ("2025-06-18", "2025-11-25")
SUPPORTED_VERSIONS = (*LEGACY_VERSIONS, MODERN_VERSION)
# What a request without the header is, by the 2025 transport spec.
DEFAULT_LEGACY_VERSION = "2025-03-26"

VERSION_HEADER = "MCP-Protocol-Version"
METHOD_HEADER = "Mcp-Method"
NAME_HEADER = "Mcp-Name"
# Methods whose params name a target the Mcp-Name header mirrors (ours: tools only).
NAME_PARAMS = {"tools/call": "name"}

# Room beside the largest upload for the envelope and the other arguments (max_body_bytes).
BODY_HEADROOM_BYTES = 1024 * 1024

# How long a client may cache tools/list and server/discover (2026-07-28 `ttlMs`): the list
# changes only with a deploy.
LIST_TTL_MS = 10 * 60 * 1000

# Tools are the only capability the core serves (NAME_PARAMS mirrors tools/call alone).
CAPABILITIES = types.ServerCapabilities(tools=types.ToolsCapability())


@dataclass(frozen=True)
class ServerIdentity:
    """What the app says of itself on the wire: `name` and `version` (its release) are the
    serverInfo of initialize and of every modern answer's `_meta`; `instructions` is the text
    initialize and server/discover give the model."""

    name: str
    version: str
    instructions: str

    @property
    def info(self) -> types.Implementation:
        return types.Implementation(name=self.name, version=self.version)


def max_body_bytes(max_upload_bytes: int) -> int:
    """The body cap for an app whose largest tool argument is a file of `max_upload_bytes` sent
    in base64 (4 characters per 3 bytes), plus BODY_HEADROOM_BYTES. The adapter reads the body
    itself under this cap: a framework's own request-body limit is usually far smaller."""
    return 4 * -(-max_upload_bytes // 3) + BODY_HEADROOM_BYTES


@dataclass(frozen=True)
class Call:
    """A request that passed the ladder: its id, method, era and parsed params."""

    request_id: jsonrpc.RequestId
    method: str
    version: str
    request: types.Request[Any, Any]
    client_name: str | None  # logged, never trusted

    @property
    def modern(self) -> bool:
        return self.version == MODERN_VERSION


def origin_allowed(origin: str | None, host: str) -> bool:
    """The spec's DNS-rebinding check: an Origin, when sent, must be the request's own host. A
    request with no Host can match no Origin (an opaque one, `null`, has no host either)."""
    if origin is None:
        return True
    return bool(host) and urlsplit(origin).netloc.lower() == host.lower()


def _json(raw: bytes) -> object:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as err:
        # ValueError covers JSONDecodeError and an oversized integer literal.
        raise ProtocolError(jsonrpc.PARSE_ERROR, "Parse error") from err


# What one POST body may be. A client's response (to a server request we never send) is
# acknowledged with 202 like a notification, as the SDK's transport does.
type Message = (
    jsonrpc.JSONRPCRequest
    | jsonrpc.JSONRPCNotification
    | jsonrpc.JSONRPCResponse
    | jsonrpc.JSONRPCError
)
type _Shape = (
    type[jsonrpc.JSONRPCRequest]
    | type[jsonrpc.JSONRPCNotification]
    | type[jsonrpc.JSONRPCResponse]
    | type[jsonrpc.JSONRPCError]
)


def _shape(decoded: object) -> _Shape:
    """The message kind the object claims to be, by its members (JSON-RPC 2.0: a notification is
    a request object without an "id" member); anything else is judged as a request."""
    if isinstance(decoded, dict):
        if "method" in decoded:
            return jsonrpc.JSONRPCRequest if "id" in decoded else jsonrpc.JSONRPCNotification
        if "error" in decoded:
            return jsonrpc.JSONRPCError
        if "result" in decoded:
            return jsonrpc.JSONRPCResponse
    return jsonrpc.JSONRPCRequest


def decode(raw: bytes) -> Message:
    """One message. PARSE_ERROR for bytes that are not JSON; INVALID_PARAMS (with its id) for a
    request whose envelope is sound but whose params are not an object; INVALID_REQUEST for
    JSON that is not one message (a batch, a bad envelope). A notification whose params are not
    an object decodes without them: a notification is never answered (JSON-RPC 2.0 section 4.1),
    an error included, and the endpoint drops every one unread."""
    decoded = _json(raw)
    shape = _shape(decoded)
    try:
        return shape.model_validate(decoded)
    except ValidationError as err:
        if not _only_params_invalid(decoded, err):
            raise ProtocolError(
                jsonrpc.INVALID_REQUEST,
                "the body must be a single JSON-RPC request, notification or response object",
            ) from err
        if shape is jsonrpc.JSONRPCNotification:
            return jsonrpc.JSONRPCNotification.model_validate(decoded | {"params": None})
        raise ProtocolError(
            jsonrpc.INVALID_PARAMS, "params must be an object", request_id=decoded.get("id")
        ) from err


def _only_params_invalid(decoded: object, err: ValidationError) -> TypeGuard[dict[str, Any]]:
    return isinstance(decoded, dict) and all(e["loc"][:1] == ("params",) for e in err.errors())


def unsupported(requested: str, request_id: jsonrpc.RequestId | None = None) -> ProtocolError:
    data = types.UnsupportedProtocolVersionErrorData(
        supported=list(SUPPORTED_VERSIONS), requested=requested
    )
    return ProtocolError(
        jsonrpc.UNSUPPORTED_PROTOCOL_VERSION,
        "Unsupported protocol version",
        data=data.model_dump(mode="json"),
        request_id=request_id,
    )


def check_notification(headers: Mapping[str, str]) -> None:
    """A notification is acknowledged (202) and dropped: the modern era defines none from the
    client, and a stateless legacy server has nothing for `initialized` to change. Only a
    version we do not serve is refused, as a request's would be."""
    version = headers.get(VERSION_HEADER)
    if version is not None and version not in SUPPORTED_VERSIONS:
        raise unsupported(version)


def _meta(params: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    meta = (params or {}).get("_meta")
    return meta if isinstance(meta, Mapping) else None


ENVELOPE_KEYS = (types.PROTOCOL_VERSION_META_KEY, types.CLIENT_CAPABILITIES_META_KEY)


def _envelope_version(req: jsonrpc.JSONRPCRequest) -> object:
    """The body's protocol version, once `_meta` carries the envelope pair (else -32602)."""
    meta = _meta(req.params) or {}
    if any(key not in meta for key in ENVELOPE_KEYS):
        raise ProtocolError(
            jsonrpc.INVALID_PARAMS,
            f"params._meta must carry {' and '.join(ENVELOPE_KEYS)}",
            request_id=req.id,
        )
    return meta[types.PROTOCOL_VERSION_META_KEY]


def _mirrored(req: jsonrpc.JSONRPCRequest, body_version: object) -> dict[str, object]:
    """What each routing header must say for this body: its version, its method, and for a
    tools/call the tool's name (when the body names one)."""
    mirrored = {VERSION_HEADER: body_version, METHOD_HEADER: req.method}
    name_key = NAME_PARAMS.get(req.method)
    named = (req.params or {}).get(name_key) if name_key else None
    if named is not None:
        mirrored[NAME_HEADER] = named
    return mirrored


def _check_modern(req: jsonrpc.JSONRPCRequest, headers: Mapping[str, str]) -> None:
    """The 2026-07-28 ladder: `_meta`'s envelope pair, then the headers against the body. Only
    a MCP-Protocol-Version of 2026-07-28 routes here, so a body that matches its headers is at
    that version: the ladder's version rung needs no check of its own."""
    body_version = _envelope_version(req)
    wrong = [h for h, value in _mirrored(req, body_version).items() if headers.get(h) != value]
    if wrong:
        raise ProtocolError(
            jsonrpc.HEADER_MISMATCH, f"{wrong[0]} does not match the body", request_id=req.id
        )


def _client_info(version: str, method: str, params: Mapping[str, Any] | None) -> object:
    """Where each era names the client: every modern request's `_meta`; legacy initialize."""
    if version == MODERN_VERSION:
        return (_meta(params) or {}).get(types.CLIENT_INFO_META_KEY)
    return (params or {}).get("clientInfo") if method == "initialize" else None


def _client_name(version: str, method: str, params: Mapping[str, Any] | None) -> str | None:
    info = _client_info(version, method, params)
    name = info.get("name") if isinstance(info, Mapping) else None
    return name if isinstance(name, str) else None


def negotiate(requested: object) -> str:
    """initialize's answer: the client's version when we speak it, else our latest legacy one
    (the client then disconnects if it cannot speak that)."""
    return requested if requested in LEGACY_VERSIONS else LEGACY_VERSIONS[-1]


def route(req: jsonrpc.JSONRPCRequest, headers: Mapping[str, str]) -> Call:
    """The request's era and parsed params, or the ProtocolError the first failed rung means."""
    version = _era(req, headers)
    return Call(
        request_id=req.id,
        method=req.method,
        version=version,
        request=_parsed(req, version),
        client_name=_client_name(version, req.method, req.params),
    )


def _headerless_version(req: jsonrpc.JSONRPCRequest) -> str:
    """No version header: an initialize negotiates from its body; anything else is 2025-03-26."""
    if req.method == "initialize":
        return negotiate((req.params or {}).get("protocolVersion"))
    return DEFAULT_LEGACY_VERSION


def _era(req: jsonrpc.JSONRPCRequest, headers: Mapping[str, str]) -> str:
    version = headers.get(VERSION_HEADER) or _headerless_version(req)
    if version == MODERN_VERSION:
        _check_modern(req, headers)
    elif version not in LEGACY_VERSIONS:
        raise unsupported(version, req.id)
    return version


def _parsed(req: jsonrpc.JSONRPCRequest, version: str) -> types.Request[Any, Any]:
    """The params by the version's own schema: a method the version lacks is -32601."""
    try:
        return methods.parse_client_request(req.method, version, req.params)
    except KeyError as err:
        raise ProtocolError(
            jsonrpc.METHOD_NOT_FOUND, f"no method {req.method} at {version}", request_id=req.id
        ) from err
    except ValidationError as err:
        raise ProtocolError(
            jsonrpc.INVALID_PARAMS, f"invalid params for {req.method}", request_id=req.id
        ) from err


def answer(call: Call, result: types.Result, server: ServerIdentity) -> dict[str, Any]:
    """The JSON-RPC response body for `result`, in the call's era: the version's own wire
    shape (fields it lacks dropped), and on 2026-07-28 the server's info in `_meta`."""
    data = result.model_dump(by_alias=True, mode="json", exclude_none=True)
    if call.modern:
        info = server.info.model_dump(by_alias=True, mode="json", exclude_none=True)
        data["_meta"] = {**data.get("_meta", {}), types.SERVER_INFO_META_KEY: info}
    wire = methods.serialize_server_result(call.method, call.version, data)
    response = jsonrpc.JSONRPCResponse(jsonrpc="2.0", id=call.request_id, result=wire)
    return response.model_dump(by_alias=True, mode="json", exclude_none=True)


def refusal(err: ProtocolError) -> dict[str, Any]:
    """The JSON-RPC error body. `id` is always present, null when unknown (JSON-RPC 2.0)."""
    body = jsonrpc.JSONRPCError(
        jsonrpc="2.0",
        id=err.request_id,
        error=jsonrpc.ErrorData(code=err.code, message=err.message, data=err.data),
    ).model_dump(by_alias=True, mode="json", exclude_none=True)
    body["id"] = err.request_id
    return body


def initialize_result(call: Call, server: ServerIdentity) -> types.InitializeResult:
    return types.InitializeResult(
        protocol_version=call.version,
        capabilities=CAPABILITIES,
        server_info=server.info,
        instructions=server.instructions,
    )


def discover_result(server: ServerIdentity) -> types.DiscoverResult:
    return types.DiscoverResult(
        supported_versions=list(SUPPORTED_VERSIONS),
        capabilities=CAPABILITIES,
        instructions=server.instructions,
        ttl_ms=LIST_TTL_MS,
        cache_scope="private",
    )
