# Decisions

Dated decisions and gotchas the code enforces but no doc explains. One entry per decision:
`## YYYY-MM-DD — title`, then **Why** / **Decision** / **Consequence** lines, at most eight
lines, newest last (`make docs-check` holds the shape). Append in the same change as the code;
standing rules go in the nearest `AGENTS.md` instead.

## 2026-12-21 — Created as a library from `devkit new` (devkit 2a86c19)
**Why**: a new repo starts at the fleet's bar; but this is a library, not a service.
**Decision**: scaffolded with `devkit new --stack python-fastapi --no-image`, then pinned (not
vendored: `.devkit-bootstrap.sh`) and stripped of the app, health endpoints, Postgres tier and
own-commit guard. `ci-db`/`ci-e2e`/`ci-image`/`ci-smoke` are stubs. No quick-check workflow:
devkit's reusable one is private, which a public repo cannot call.
**Consequence**: the health, image and observability contracts are each consumer's to meet.

## 2026-12-21 — The repo is public: nothing deployment-specific
**Why**: consumers' image builds then fetch it with no BuildKit secret or deploy key (owner, #1).
**Decision**: no host, tailnet or LAN name, private address, path, person or app config lands
here; each consumer passes app values in (`ServerIdentity`, `max_body_bytes`, `realm`).
`GATE_PUBLIC=1` makes devkit-check refuse homelab topology.
**Consequence**: a value only one app needs is a parameter, never a constant here.

## 2026-12-21 — Consumers pin a commit as a uv git dependency
**Why**: no package index to run, and a SHA cannot move under a consumer.
**Decision**: `mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>`, built by `uv_build`.
Runtime dependencies are ranges, `mcp-types>=2.3,<3` included: the SDK `mcp` pins mcp-types to
its own exact version, so an exact pin here would hold every consumer to our release cadence.
**Consequence**: each app's lockfile pins the exact wire version (ours, `uv.lock`, for the
tests); a consumer upgrades this library by changing the SHA.

## 2026-12-21 — Never a top-level `mcp` module; the core imports no web framework
**Why**: a top-level `mcp` module or package shadows the SDK, so the interop test imports ours
(a gotcha found in the first in-app implementation). A framework import ties every consumer to it.
**Decision**: the package is `mcp_core` (src layout). It imports no django, starlette, fastapi,
flask or `mcp`, transitively included (`tests/unit/test_imports.py`); `mcp` is a dev dependency.
**Consequence**: an adapter lives in its own optional extra, outside the core modules.

## 2026-12-21 — URL and PKCE bounds are the core's; app values are parameters
**Why**: a client_id or redirect URI over 512 characters, or a PKCE value over RFC 7636's 128, is
refused by the rules here, so the bound cannot differ per app.
**Decision**: `clients.URL_MAX_LENGTH` and `token_request.CODE_CHALLENGE_MAX_LENGTH` are
constants a consumer's store sizes its columns from. The server's name, release, instructions,
upload cap and realm are passed in.
**Consequence**: a store column narrower than these refuses input the core accepted.

## 2026-12-21 — urllib3 and certifi are runtime dependencies, for outbound.py alone
**Why**: the CIMD fetch (`outbound.py`) pins its connection to the checked address with SNI and no
redirects, which needs urllib3's pool and certifi's CA bundle. Kitchen never declared them: it got
both transitively through `requests`.
**Decision**: declared as runtime ranges (`urllib3>=2.5,<3`, `certifi`), not an optional extra:
every consumer serves OAuth. Re-deriving the reviewed fetch on stdlib was judged the worse trade.
**Consequence**: nothing else in `mcp_core` may import them; a second user is a new decision.

## 2026-12-21 — The MCP exchange is core; a framework adapter only reads and renders (#3)
**Why**: the order (401, 429, 405, Origin, body cap, wire, tools) and the error mapping are the
reviewed part; per-framework copies of them are how two apps shipped the same bugs.
**Decision**: `endpoint.handle(Endpoint, Incoming) -> Reply` is framework-free and async;
`mcp_core.starlette` (extra `[starlette]`) is request reading and response rendering. Its
routes wrap an ASGI app: a Route given a plain function takes GET alone, even `methods=None`.
**Consequence**: a Django adapter is a view over `handle` (asgiref `async_to_sync`), not a port.

## 2026-12-21 — The request context exits cleanly only on success; a tool's refusal rolls back
**Why**: kitchen got rollback-on-refusal free from Django's per-request atomic block; a shared
core cannot assume one. Caught inside the context, a ToolError let a session that commits on a
clean exit commit the write its handler made before refusing (PR #6 review).
**Decision**: a tool's refusal (missing scope, ToolError, domain error) is re-raised through
`Endpoint.context`, then answered as its isError result outside it (`_Trace.tool_refusal`, matched
by identity). JSON-RPC errors and crashes exit the same way; success, other methods' answers and
the door's 401/429/405 exit cleanly. A context that suppresses is a -32603.
**Consequence**: a rate counter kept in the request's session is rolled back by a failed call.

## 2026-12-21 — A missing scope is an isError result; a 403 step-up is a deliberate non-goal
**Why**: under PD-0017 a read-only grant is the person's choice. A 403 `insufficient_scope`
makes hosted clients re-prompt for the consent the person declined.
**Decision**: `has_scope(principal, tool.scope)` false is `MissingScopeError`, an isError
result naming the scope; the handler never runs. tools/list lists every tool regardless.
**Consequence**: a model learns which scope a write needs; no client is pushed to re-consent.

## 2026-12-21 — A `Signer` seam, with a stdlib HMAC implementation
**Why**: the consent field was `django.core.signing`; the core must import no framework.
**Decision**: `signing.Signer` (sign for an audience; unsign under a max_age, raising
`SignatureExpiredError` or `BadSignatureError`). `HmacSigner`: HMAC-SHA256 with a key derived per
audience, MAC checked in constant time before any byte is decoded, a key of 32+ bytes, an
injectable clock. No new dependency. `AuthorizeRequest.scopes` replaces an app's write flag.
**Consequence**: a field signed by one app's Django signer does not read under HmacSigner.

## 2026-12-21 — Interop runs in ci-unit: in-process, plus one real socket
**Why**: the SDK client is the reference; a port or a sleep makes a test slow or flaky.
**Decision**: the SDK client drives `tests/unit/demo_app.py` through httpx2's ASGITransport in
both eras; one test boots uvicorn on a pre-bound port-0 socket in a thread, ready when its
startup returns (an Event), for a modern call and a chunked body over the cap (~0.3 s).
**Consequence**: a chunked-body test sends at most a few socket buffers, or the 413 races a reset.

## 2026-12-21 — The adapter covers exactly `/.well-known` and `<mcp path>/` as near misses
**Why**: the bare prefix missed the Mount, and `/mcp/` missed the Route, so an SPA catch-all
answered HTML, or Starlette a plain 307 or 405 (PR #6 review).
**Decision**: `discovery_routes` adds a Route at the bare prefix; `mcp_routes` (was `mcp_route`)
returns the endpoint plus a JSON 404 at `path/`, and refuses a path ending in `/`. Any other
near miss (`/mcpx`) is the app's catch-all's. Tested on Starlette, and FastAPI with a catch-all.
**Consequence**: consumers splat it: `*mcp_routes("/mcp", endpoint)`.

## 2026-12-21 — Type gate: pyright, standard mode, over src/mcp_core
**Why**: the review found Optional-narrowing errors in clients.py that only a short-circuit
guarded; nothing checked types.
**Decision**: `make ci-typecheck` (`uv run pyright`, `pyright[nodejs]` bundling node) in
ci-quick and pre-push. Standard, not strict: strict adds ~27 Unknown-type findings on JSON-shaped
values in the ported modules (consent, outbound, discovery, protocol, token_request), not
touched in this round. Fix narrowing by restructuring or a TypeGuard; never `type: ignore`/cast.
**Consequence**: going strict is its own change, over those modules.

## 2026-12-22 — Store Protocol: the order is code, each statement is the app's SQL (#4)
**Why**: kitchen and closet hand-wrote the exchange and refresh; both reviews found the same races.
**Decision**: `grants.Grants` holds the order once, over `store.Tx`: checks, lock then claim,
refusals as values, a rotation revoking only its own grant, prunes in their own transactions,
`Lifetimes`. `mcp_core.testing` proves each app's SQL on its Postgres: one keyed UPDATE per claim
and rotation (only the row's columns in the WHERE), the account `FOR UPDATE`, the cap's count, the
retired family, the label savepoint, time only from parameters.
**Consequence**: a rule an app's SQL can break gets a suite test and a broken store in
`tests/db/test_broken_stores.py`.

## 2026-12-22 — Lock order is fixed: the account row, then its codes and tokens
**Why**: PD-0020 asks for account deletion's order. An `ON DELETE CASCADE` (closet, Locus) locks the
account first; kitchen's Django Collector deletes codes before `auth_user`.
**Decision**: account first, in `grants.py`. The suite races an exchange against the app's real
`delete_account`; a code-first store deadlocks. Kitchen: a `pre_delete` receiver (`sender=User`)
that `select_for_update()`s the user; the Collector sends it in its atomic block before any DELETE,
and a listener disables fast delete.
**Consequence**: every writer of an account's rows locks the account first.

## 2026-12-22 — Async only; typed ids; the suite is a base class run on its own loop
**Why**: a sync twin would duplicate the reviewed orchestration; ids differ (kitchen int, Locus
UUID).
**Decision**: `Store[A, G]`/`Tx[A, G]` are async (kitchen: one `sync_to_async` per transaction).
`OAuthRefusal[G]` is invariant (3.13's dataclass `__replace__` takes G), so `Grants` builds each
refusal at its return. `StoreConformance` tests are sync and `asyncio.run` their bodies, the harness
opened inside that loop.
**Consequence**: extra `[testing]` is pytest only; `tests/db` (psycopg 3, dev-only) on
`throwaway_pg.sh`.

## 2026-12-22 — A bar on the row, static mints and non-waiting prunes in the store (#7 review)
**Why**: kitchen refuses a grant whose user left its space (`_membership`, `_member_refusal`);
static tokens must count toward the cap (Codex on #7); a prune waiting on a deletion's rows deadlocks.
**Decision**: `Tx.code_allowed` after the checks, `Rotated.allowed` (refuse, revoke this grant),
`Token.allowed`; `Grants.mint_static` under the account lock; prunes `FOR UPDATE SKIP LOCKED`;
rotate/retire/revoke/touch/find_token never lock the account, FK checks included. Each has a suite
test and a broken store; `Harness.disallow` returns False for an app with no bar (tests skip).
**Consequence**: kitchen's membership is its `code_allowed`/`allowed` SQL; its CLI mints through core.

## 2026-12-22 — The claim compares the process clock, not PD-0020's "database clock"
**Why**: PD-0020 says a code's expiry is checked against the database clock. The gate's clock-shift
tiers move only the process clock, so a store reading `now()` would be untested there
and drift from the `now` every other check uses.
**Decision**: every store statement takes `now` as a parameter, the claim's `expires_at > now`
included; the suite fails a store that reads `now()` at either epoch.
**Consequence**: owner: PD-0020 amendment needed.
