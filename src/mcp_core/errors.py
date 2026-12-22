"""The errors an MCP server answers with, and their wire codes.

Three kinds reach an agent (a fourth, ConfigError, stops an app's boot):
- ProtocolError: the request itself is wrong (envelope, headers, version, method, params) or
  not allowed (auth, rate). Answered as a JSON-RPC error with an HTTP status.
- ToolError: the tool ran and the domain said no (no such record, an illegal transition, a
  read-only token). Answered as a `tools/call` result with isError, so the model can correct
  itself.
- OAuthRefusal: the token endpoint said no (RFC 6749 5.2), a value its checks return in order,
  never raised: the code claim must commit whatever refuses after it (PD-0020).

Every message is ours, never an exception's text or foreign input.
"""

from dataclasses import dataclass
from typing import Any, Never

from mcp_types import jsonrpc

# Implementation-defined JSON-RPC codes (-32000..-32019 by the 2026-07-28 allocation policy;
# -32000 and -32001 are the SDK's own). Stable: clients may key on them.
UNAUTHORIZED = -32010  # HTTP 401: no token, or an unknown, revoked or expired one
FORBIDDEN = -32011  # HTTP 403: the token's user has lost access, or a foreign Origin
RATE_LIMITED = -32012  # HTTP 429: over the app's per-token rate; Retry-After says when
BODY_TOO_LARGE = -32013  # HTTP 413: over the app's body cap (protocol.max_body_bytes)
METHOD_NOT_ALLOWED = -32014  # HTTP 405: anything but POST

# The HTTP status of each error code, the SDK's table (mcp.shared.inbound) plus ours. A code
# not here (-32603, internal) is sent with 200, as the SDK sends it.
HTTP_STATUS: dict[int, int] = {
    jsonrpc.PARSE_ERROR: 400,
    jsonrpc.INVALID_REQUEST: 400,
    jsonrpc.INVALID_PARAMS: 400,
    jsonrpc.HEADER_MISMATCH: 400,
    jsonrpc.MISSING_REQUIRED_CLIENT_CAPABILITY: 400,
    jsonrpc.UNSUPPORTED_PROTOCOL_VERSION: 400,
    jsonrpc.METHOD_NOT_FOUND: 404,
    UNAUTHORIZED: 401,
    FORBIDDEN: 403,
    RATE_LIMITED: 429,
    BODY_TOO_LARGE: 413,
    METHOD_NOT_ALLOWED: 405,
}
HTTP_OK = 200
# A notification or a client's response: acknowledged with no body.
HTTP_ACCEPTED = 202


class McpError(Exception):
    """Base of the errors mcp_core raises."""


class ProtocolError(McpError):
    """A JSON-RPC error answer. `request_id` is None when the request's id is unknown (an
    unparseable body) or the error comes before the body is read (auth)."""

    def __init__(
        self, code: int, message: str, *, data: Any = None, request_id: int | str | None = None
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data
        self.request_id = request_id

    @property
    def status(self) -> int:
        return HTTP_STATUS.get(self.code, HTTP_OK)


class ToolError(McpError):
    """A domain refusal inside a tool, shown to the model as an isError result whose text is
    `message`. `code`, when set, is also sent as `structuredContent: {"code": ...}` so an agent
    can switch on it rather than on the text (a conflict's stable code)."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class ConfigError(McpError):
    """An app's configuration value is wrong. The message names the setting's key, never its
    value (a URL's credentials would be in it); an app raises it at boot."""


# The token endpoint's errors (RFC 6749 5.2, RFC 8707 for invalid_target), the wire's `error`.
INVALID_REQUEST = "invalid_request"
INVALID_CLIENT = "invalid_client"
INVALID_GRANT = "invalid_grant"
UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
INVALID_TARGET = "invalid_target"
# RFC 6749 5.2: every error is a 400 but invalid_client's 401.
OAUTH_BAD_REQUEST = 400
OAUTH_UNAUTHORIZED = 401


@dataclass(frozen=True)
class OAuthRefusal[G = Never]:
    """Why the token endpoint issues nothing. `error` is RFC 6749's word; `reason` names the check
    for the log line, never the answer (constant text, ours). `known_grant`: the request presented
    a real grant's credential (a used code, or a live, revoked, idle, reused or another client's
    refresh token), so past the refusal budget it stays this answer, never the 429 (PD-0022), and
    its client learns to reconnect. `token_id` is that grant's, for the log: `G` is the store's
    grant id (store.Store); the token request's own refusals name none (`Never`). `challenge` is
    the 401's WWW-Authenticate, when the client authenticated in the Authorization header."""

    error: str
    reason: str
    status: int = OAUTH_BAD_REQUEST
    known_grant: bool = False
    token_id: G | None = None
    challenge: str | None = None
