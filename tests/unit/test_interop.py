"""The official MCP SDK client (`mcp`, the dev group) against the demo app on the Starlette
adapter, in both eras: `auto` probes server/discover and adopts 2026-07-28; `legacy` runs the
2025-11-25 initialize → tools/list → tools/call. This holds the core to the reference
implementation, not only to our reading of the spec; the SDK also checks each structured result
against the tool's outputSchema.

In-process (httpx2's ASGITransport: the whole HTTP path through Starlette, no socket), then once
over a real socket (uvicorn on port 0 in a thread, ready when its startup returns: no sleeps),
which is where a chunked body over the cap meets a real server."""

import asyncio
import socket
import threading
from collections.abc import Iterator

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_core import errors, protocol

from demo_app import BASE_URL, build

# How long a thread may take to start or stop the server before the test fails, not a wait.
SERVER_DEADLINE_SECONDS = 10


async def session(url: str, token: str, mode: str, transport=None) -> dict:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, transport=transport)
    async with (
        http,
        Client(streamable_http_client(url, http_client=http), mode=mode, cache=None) as client,
    ):
        listed = await client.list_tools()
        shouted = await client.call_tool("shout", {"text": "milk"})
        empty = await client.call_tool("save_note", {"text": ""})
        return {
            "version": client.protocol_version,
            "server": client.server_info.name,
            "tools": [tool.name for tool in listed.tools],
            "shouted": shouted.structured_content,
            "empty": (empty.is_error, empty.content[0].text, empty.structured_content),
        }


@pytest.mark.parametrize(
    ("mode", "version"), [("auto", protocol.MODERN_VERSION), ("legacy", "2025-11-25")]
)
def test_the_sdk_client_speaks_to_the_adapter(mode, version):
    transport = httpx2.ASGITransport(app=build())
    seen = asyncio.run(session(f"{BASE_URL}/mcp", "writer-token", mode, transport))
    assert (seen["version"], seen["server"]) == (version, "demo")
    assert seen["tools"] == ["shout", "save_note"]
    assert seen["shouted"] == {"text": "MILK", "length": 4}
    assert seen["empty"] == (True, "a note needs text", {"code": "empty_note"})


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_the_sdk_sees_a_missing_scope_as_an_is_error_result(mode):
    async def go() -> tuple[bool, str]:
        transport = httpx2.ASGITransport(app=build())
        http = httpx2.AsyncClient(
            headers={"Authorization": "Bearer reader-token"}, transport=transport
        )
        stream = streamable_http_client(f"{BASE_URL}/mcp", http_client=http)
        async with http, Client(stream, mode=mode, cache=None) as client:
            refused = await client.call_tool("save_note", {"text": "milk"})
            return refused.is_error, refused.content[0].text

    is_error, text = asyncio.run(go())
    assert is_error and "demo:write" in text


# ---------------------------------------------------------------- over a real socket

MAX_BODY_BYTES = 8 * 1024


class _Server(uvicorn.Server):
    """uvicorn whose startup, once it has returned, sets `ready`: the socket is listening."""

    def __init__(self, config: uvicorn.Config) -> None:
        super().__init__(config)
        self.ready = threading.Event()

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets)
        self.ready.set()


@pytest.fixture
def live_url() -> Iterator[str]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    host, port = listener.getsockname()
    config = uvicorn.Config(
        build(max_body_bytes=MAX_BODY_BYTES), lifespan="off", log_level="warning"
    )
    server = _Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        assert server.ready.wait(SERVER_DEADLINE_SECONDS), "uvicorn did not start"
        yield f"http://{host}:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(SERVER_DEADLINE_SECONDS)
        listener.close()


def test_over_a_socket_the_sdk_calls_and_a_chunked_body_over_the_cap_is_413(live_url):
    seen = asyncio.run(session(live_url, "writer-token", "auto"))
    assert (seen["version"], seen["shouted"]) == (
        protocol.MODERN_VERSION,
        {"text": "MILK", "length": 4},
    )

    def chunks() -> Iterator[bytes]:
        # Twice the cap in all, declaring no length: only the read can catch it. Small enough
        # to sit in the socket's buffers, so the early 413 never races a reset.
        for _ in range(4):
            yield b" " * (MAX_BODY_BYTES // 2)

    headers = {"Authorization": "Bearer writer-token", protocol.VERSION_HEADER: "2025-11-25"}
    with httpx2.Client() as http:
        response = http.post(live_url, content=chunks(), headers=headers)
    assert response.request.headers["Transfer-Encoding"] == "chunked"
    assert (response.status_code, response.json()["error"]["code"]) == (413, errors.BODY_TOO_LARGE)
