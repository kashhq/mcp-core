"""mcp_core.starlette over real ASGI (httpx2's ASGITransport, in-process): the route takes every
method so auth comes first, replies render with their headers, the body is read in chunks and
never past the cap, and the discovery documents and their JSON 404s sit in front of an app's
catch-all. The endpoint's own rules are test_endpoint.py's."""

import asyncio
import json
from collections.abc import AsyncIterator

import httpx2
import pytest
from starlette.requests import Request

from mcp_core import addresses, discovery, errors, protocol
from mcp_core.starlette import DISCOVERY_CACHE_CONTROL, request_hops

from demo_app import BASE_URL, OAUTH, Session, build

LEGACY = "2025-11-25"
WRITER = {"Authorization": "Bearer writer-token", protocol.VERSION_HEADER: LEGACY}


def send(app, method: str, path: str, **kwargs) -> httpx2.Response:
    async def go() -> httpx2.Response:
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url=BASE_URL) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(go())


def rpc(method: str, params: dict | None = None, rid: int | None = 1) -> dict:
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if rid is not None:
        body["id"] = rid
    return body


# ---------------------------------------------------------------- the MCP route


@pytest.mark.parametrize("method", ["GET", "DELETE", "OPTIONS", "PUT"])
def test_every_method_reaches_the_endpoint_so_auth_comes_first(method):
    anonymous = send(build(), method, "/mcp")
    assert anonymous.status_code == 401
    assert anonymous.headers["WWW-Authenticate"] == discovery.challenge(OAUTH, refused=False)
    assert anonymous.json()["error"]["code"] == errors.UNAUTHORIZED
    authed = send(build(), method, "/mcp", headers=WRITER)
    assert (authed.status_code, authed.headers["Allow"]) == (405, "POST")


def test_a_call_answers_json_and_its_session_commits():
    sessions: list[Session] = []
    params = {"name": "save_note", "arguments": {"text": "milk"}}
    response = send(
        build(sessions=sessions), "POST", "/mcp", json=rpc("tools/call", params), headers=WRITER
    )
    assert response.headers["content-type"] == "application/json"
    assert response.json()["result"]["structuredContent"] == {"text": "milk", "length": 4}
    assert [(s.saved, s.committed) for s in sessions] == [(["milk"], True)]


def test_a_failed_call_leaves_its_session_uncommitted():
    sessions: list[Session] = []
    params = {"name": "save_note", "arguments": {"text": 5}}
    response = send(
        build(sessions=sessions), "POST", "/mcp", json=rpc("tools/call", params), headers=WRITER
    )
    assert response.status_code == 400
    assert [s.committed for s in sessions] == [False]


def test_a_notification_is_202_with_no_body():
    response = send(
        build(), "POST", "/mcp", json=rpc("notifications/initialized", rid=None), headers=WRITER
    )
    assert (response.status_code, response.content) == (202, b"")


def test_a_foreign_origin_is_refused_against_the_host_header():
    headers = WRITER | {"Origin": "https://evil.example"}
    response = send(build(), "POST", "/mcp", json=rpc("tools/list"), headers=headers)
    assert (response.status_code, response.json()["error"]["code"]) == (403, errors.FORBIDDEN)
    same = WRITER | {"Origin": BASE_URL}
    assert send(build(), "POST", "/mcp", json=rpc("tools/list"), headers=same).status_code == 200


def test_a_chunked_body_is_read_only_to_one_byte_past_the_cap():
    cap = 1000
    sent: list[int] = []

    async def chunks() -> AsyncIterator[bytes]:
        for index in range(50):
            sent.append(index)
            yield b" " * 100

    response = send(build(max_body_bytes=cap), "POST", "/mcp", content=chunks(), headers=WRITER)
    assert (response.status_code, response.json()["error"]["code"]) == (413, errors.BODY_TOO_LARGE)
    assert len(sent) < 50  # it stopped reading, never buffering the whole body


# ---------------------------------------------------------------- the discovery documents


@pytest.mark.parametrize(
    ("path", "document"),
    [
        ("/.well-known/oauth-protected-resource", discovery.protected_resource(OAUTH)),
        ("/.well-known/oauth-protected-resource/mcp", discovery.protected_resource(OAUTH)),
        ("/.well-known/oauth-authorization-server", discovery.authorization_server(OAUTH)),
    ],
)
def test_each_document_is_served_and_cached_for_an_hour(path, document):
    response = send(build(), "GET", path)
    assert (response.status_code, response.json()) == (200, document)
    assert response.headers["Cache-Control"] == DISCOVERY_CACHE_CONTROL
    assert send(build(), "HEAD", path).status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "/.well-known/openid-configuration",
        "/.well-known/",
        "/.well-known/oauth-protected-resource/",
        "/.well-known/oauth-protected-resource/other",
        "/.well-known/oauth-authorization-server/mcp",
    ],
)
def test_any_other_well_known_name_is_a_json_404_never_the_catch_all(path):
    response = send(build(), "GET", path)
    assert (response.status_code, response.json()) == (404, {"detail": "Not found."})
    assert response.headers["Cache-Control"] == "no-store"
    # The catch-all still answers everything else.
    assert send(build(), "GET", "/recipes/1").headers["content-type"].startswith("text/html")


@pytest.mark.parametrize(
    "path", ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"]
)
def test_off_the_documents_are_json_404s(path):
    assert send(build(oauth=None), "GET", path).status_code == 404


def test_a_document_is_read_only():
    response = send(build(), "POST", "/.well-known/oauth-authorization-server")
    assert (response.status_code, response.headers["Allow"]) == (405, "GET, HEAD")


@pytest.mark.parametrize(("wait", "retry"), [(0.1, "1"), (30.2, "31")])
def test_the_documents_spend_the_per_address_budget(wait, retry):
    seen: list[str] = []
    trusted = addresses.trusted_networks("", key="DEMO_TRUSTED_PROXIES")

    async def rate_limit(request: Request) -> float | None:
        seen.append(addresses.client_address(request_hops(request), trusted))
        return wait

    headers = {"X-Forwarded-For": "198.51.100.1, 203.0.113.9"}
    response = send(
        build(rate_limit=rate_limit),
        "GET",
        "/.well-known/oauth-authorization-server",
        headers=headers,
    )
    assert (response.status_code, response.headers["Retry-After"]) == (429, retry)
    # ASGITransport's peer is 127.0.0.1, a trusted proxy: the forwarded hop is the client.
    assert seen == ["203.0.113.9"]
    assert json.loads(response.content) == {"detail": "Request was throttled."}
