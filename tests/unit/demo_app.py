"""A minimal app on the Starlette adapter, written as a consumer writes one (README, Adopting):
a tool table, an authenticator over a fixed token map, a scope check, a request context, the
discovery documents and an SPA-style catch-all after them. Shared by test_starlette.py and
test_interop.py."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from pydantic import BaseModel
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from mcp_core import discovery, protocol
from mcp_core.endpoint import Endpoint, Incoming, Tool
from mcp_core.errors import ToolError
from mcp_core.starlette import RateHook, discovery_routes, mcp_routes

HOST = "mcp.example.com"
BASE_URL = f"https://{HOST}"
SERVER = protocol.ServerIdentity(name="demo", version="0000000", instructions="Notes, shouted.")
READ, WRITE = "demo:read", "demo:write"
OAUTH = discovery.load(
    discovery.Setting("DEMO_PUBLIC_URL", f"{BASE_URL}{discovery.MCP_PATH}"),
    discovery.Setting("DEMO_SITE_URL", "https://demo.example.org"),
    allowed_hosts=[HOST, "demo.example.org"],
    scopes=(READ, WRITE),
)


@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset[str]


TOKENS = {
    "reader-token": Principal("reader", frozenset({READ})),
    "writer-token": Principal("writer", frozenset({READ, WRITE})),
}


@dataclass
class Session:
    """Stands in for a database session: what each request did, and whether it committed."""

    saved: list[str] = field(default_factory=list)
    committed: bool = False


class NoteIn(BaseModel):
    text: str


class NoteOut(BaseModel):
    text: str
    length: int


async def shout(session: Session, who: Principal, args: NoteIn) -> NoteOut:
    return NoteOut(text=args.text.upper(), length=len(args.text))


async def save(session: Session, who: Principal, args: NoteIn) -> NoteOut:
    if not args.text:
        raise ToolError("a note needs text", code="empty_note")
    session.saved.append(args.text)
    return NoteOut(text=args.text, length=len(args.text))


TOOLS = [
    Tool("shout", "The note in capitals.", NoteIn, NoteOut, READ, shout),
    Tool("save_note", "Save a note.", NoteIn, NoteOut, WRITE, save),
]


async def authenticate(session: Session, secret: str) -> Principal | None:
    return TOKENS.get(secret)


def has_scope(who: Principal, scope: str) -> bool:
    return scope in who.scopes


async def spa(request: Request) -> HTMLResponse:
    return HTMLResponse("<!doctype html><title>demo</title>")


def build_endpoint(
    *,
    max_body_bytes: int = protocol.max_body_bytes(64 * 1024),
    oauth: discovery.OAuth | None = OAUTH,
    sessions: list[Session] | None = None,
) -> Endpoint[Session, Principal]:
    """The endpoint; each request's Session is appended to `sessions`, committed on a clean
    exit (only when nothing failed: a tool's refusal leaves it uncommitted)."""
    opened = sessions if sessions is not None else []

    @asynccontextmanager
    async def context(incoming: Incoming) -> AsyncIterator[Session]:
        session = Session()
        opened.append(session)
        yield session
        session.committed = True

    return Endpoint(
        server=SERVER,
        tools=TOOLS,
        context=context,
        authenticate=authenticate,
        has_scope=has_scope,
        max_body_bytes=max_body_bytes,
        oauth=oauth,
    )


def build(
    *,
    max_body_bytes: int = protocol.max_body_bytes(64 * 1024),
    oauth: discovery.OAuth | None = OAUTH,
    rate_limit: RateHook | None = None,
    sessions: list[Session] | None = None,
) -> Starlette:
    """The app on Starlette, the SPA catch-all last."""
    endpoint = build_endpoint(max_body_bytes=max_body_bytes, oauth=oauth, sessions=sessions)
    return Starlette(
        routes=[
            *discovery_routes(oauth, rate_limit=rate_limit),
            *mcp_routes(discovery.MCP_PATH, endpoint),
            Route("/{path:path}", spa),
        ]
    )
