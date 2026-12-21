"""The Starlette (and so FastAPI) adapter, the optional extra `mcp-core[starlette]`: the only
module of mcp_core that imports a web framework (tests/unit/test_imports.py).

- `mcp_routes(path, endpoint)`: the MCP endpoint (endpoint.py) as a Route that takes every
  method, so a GET without a token is a 401 and with one a 405 (a router-level
  `methods=["POST"]` would answer 405 before authentication); and `<path>/`, a JSON 404 for
  every method, never a 307 to the endpoint or an app's catch-all.

GOTCHA: a Route given a plain function takes GET (and HEAD) alone, even with `methods=None`;
only an ASGI app (`_EveryMethod`) leaves the method to the endpoint.
- `discovery_routes(oauth)`: the OAuth discovery documents (PD-0011) under `/.well-known`, at
  both protected-resource paths (the bare one too: two apps shipped without it), and a JSON 404
  for `/.well-known` itself and every other name under it (openid-configuration included), so
  an app's catch-all (an SPA's index.html) never answers one with a page a discovering client
  reads as broken metadata.

Exactly those paths are covered. Any other near miss (`/mcpx`, `/.well-knownx`) is the app's:
its catch-all, or Starlette's own 404, answers it.

GOTCHA: Starlette's own `max_body_size` (on the app, a Mount or this Route) answers 413 in plain
text before the endpoint reads a byte. Leave it unset on the MCP route, or at least the
endpoint's `max_body_bytes`: the endpoint enforces its cap as a JSON-RPC error.
"""

import logging
from collections.abc import Awaitable, Callable, Mapping
from contextlib import aclosing
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Mount, Route, Router
from starlette.types import Receive, Scope, Send

from mcp_core import addresses, discovery
from mcp_core.endpoint import Endpoint, Reply, handle, retry_after

log = logging.getLogger("mcp_core")

# A connecting client fetches two or three documents; they change only with a deploy.
DISCOVERY_CACHE_CONTROL = "public, max-age=3600"
# Read only: a document's methods, and the Allow of their 405.
_READ_METHODS = ("GET", "HEAD")

type RateHook = Callable[[Request], Awaitable[float | None]]


class _Incoming:
    """endpoint.Incoming over a Starlette request."""

    def __init__(self, request: Request) -> None:
        self._request = request

    @property
    def method(self) -> str:
        return self._request.method

    @property
    def headers(self) -> Mapping[str, str]:
        # Starlette's Headers look names up case-insensitively, as Incoming requires.
        return self._request.headers

    @property
    def host(self) -> str:
        return self._request.headers.get("host", "")

    async def read(self, limit: int) -> bytes:
        chunks: list[bytes] = []
        size = 0
        async with aclosing(self._request.stream()) as stream:
            async for chunk in stream:
                chunks.append(chunk)
                size += len(chunk)
                if size > limit:
                    break
        return b"".join(chunks)[: limit + 1]


class _EveryMethod:
    """An ASGI app over `serve`, for a Route that matches every method (GOTCHA above)."""

    def __init__(self, serve: Callable[[Request], Awaitable[Response]]) -> None:
        self._serve = serve

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = await self._serve(Request(scope, receive))
        await response(scope, receive, send)


def _render(reply: Reply) -> Response:
    if reply.body is None:
        return Response(status_code=reply.status, headers=dict(reply.headers))
    return JSONResponse(reply.body, status_code=reply.status, headers=dict(reply.headers))


def _json_404() -> JSONResponse:
    # no-store: a near miss is an answer no cache should keep.
    return JSONResponse(
        {"detail": "Not found."}, status_code=404, headers={"Cache-Control": "no-store"}
    )


async def _serve_404(request: Request) -> Response:
    return _json_404()


# A JSON 404 for every method: Router's default, and a Route at a covered near miss.
_NOT_FOUND = _EveryMethod(_serve_404)


def mcp_routes(path: str, endpoint: Endpoint[Any, Any]) -> list[BaseRoute]:
    """The MCP endpoint at `path` (no trailing slash), and a JSON 404 at `path/`. Ahead of any
    catch-all; FastAPI: `app.router.routes[:0] = [..., *mcp_routes(...)]`."""
    if not path.startswith("/") or path.endswith("/"):
        raise ValueError(f"the MCP path must start with / and not end with one: {path!r}")

    async def serve(request: Request) -> Response:
        return _render(await handle(endpoint, _Incoming(request)))

    return [
        Route(path, _EveryMethod(serve), include_in_schema=False),
        Route(path + "/", _NOT_FOUND, include_in_schema=False),
    ]


def request_hops(request: Request) -> list[str]:
    """addresses.hops for a Starlette request: X-Forwarded-For, then the connected peer (None on
    a unix socket). A rate hook keys on addresses.client_address(request_hops(request), ...)."""
    peer = request.client.host if request.client is not None else None
    return addresses.hops(request.headers.get("x-forwarded-for"), peer)


def _document_route(
    path: str,
    oauth: discovery.OAuth | None,
    build: Callable[[discovery.OAuth], dict[str, Any]],
    rate_limit: RateHook | None,
) -> Route:
    """One document. The order is the reference app's: the budget, then the method, then the
    switch (off is a 404)."""

    async def serve(request: Request) -> Response:
        wait = await rate_limit(request) if rate_limit is not None else None
        if wait is not None:
            # No address: the public edge keeps no access log either (PD-0023).
            log.info("oauth discovery throttled", extra={"path": request.url.path, "wait": wait})
            return JSONResponse(
                {"detail": "Request was throttled."},
                status_code=429,
                headers={"Retry-After": retry_after(wait)},
            )
        if request.method not in _READ_METHODS:
            return JSONResponse(
                {"detail": f'Method "{request.method}" not allowed.'},
                status_code=405,
                headers={"Allow": ", ".join(_READ_METHODS)},
            )
        if oauth is None:
            return _json_404()
        return JSONResponse(build(oauth), headers={"Cache-Control": DISCOVERY_CACHE_CONTROL})

    return Route(path, _EveryMethod(serve), include_in_schema=False)


def discovery_routes(
    oauth: discovery.OAuth | None, *, rate_limit: RateHook | None = None
) -> list[BaseRoute]:
    """The discovery documents while OAuth is on (`oauth`), JSON 404s while it is off (PD-0012),
    and a JSON 404 for `/.well-known`, `/.well-known/` and any other name under it. `rate_limit`
    is the per-address budget (PD-0011): None to serve, or the seconds until the address may.

    One Mount owns `/.well-known/`, so an app's own well-known routes (an app-site association)
    go before these in its route list, or they are shadowed."""
    inner = discovery.WELL_KNOWN_PREFIX
    documents = [
        (discovery.PROTECTED_RESOURCE_PATH, discovery.protected_resource),
        (discovery.PROTECTED_RESOURCE_PATH + discovery.MCP_PATH, discovery.protected_resource),
        (discovery.AUTHORIZATION_SERVER_PATH, discovery.authorization_server),
    ]
    routes: list[BaseRoute] = [
        _document_route(path.removeprefix(inner), oauth, build, rate_limit)
        for path, build in documents
    ]
    # No slash redirects: a near miss (…/oauth-protected-resource/) is a 404, never a 307.
    router = Router(routes, redirect_slashes=False, default=_NOT_FOUND)
    # The Mount matches `/.well-known/...` only; the bare prefix needs its own Route.
    return [Route(inner, _NOT_FOUND, include_in_schema=False), Mount(inner, app=router)]
