# mcp-core

The framework-free core of a Python MCP server with OAuth: the Streamable HTTP wire in both
protocol eras (2026-07-28 and 2025-06-18/11-25) on the SDK's `mcp-types` models, OAuth clients as
Client ID Metadata Documents, the token endpoint's request parsed in its fixed order, a hardened
fetch of a stranger's URL, and the stable error codes. Pure functions: an app keeps its web
framework, its database and its config, and passes its own values in.

It is not an MCP SDK (the official `mcp` package is that), not a server you run, and not tied to
any web framework.

**Status:** pre-release, no version tagged yet. The framework-free modules, the endpoint core and
the Starlette adapter (with an interop test against the official SDK) are in; a store Protocol
with a conformance suite follows before the first tag. The API may change until then.

## Getting started
Python 3.13 and [uv](https://docs.astral.sh/uv/). `make install` once per checkout (devkit,
dependencies, git hooks), then `make ci-quick` and `make ci-unit`.

A consumer pins a commit as a git dependency:

```toml
dependencies = ["mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>"]
```

## Adopting
An app adds `mcp-core[starlette]` (Starlette or FastAPI) or plain `mcp-core` (another framework,
whose view adapts `endpoint.handle` as `mcp_core/starlette.py` does).

**What the app supplies**
- **A tool table:** `endpoint.Tool(name, description, input, output, scope, handler)`, where
  `input` and `output` are pydantic models and `handler(context, principal, arguments)` is async
  and returns an `output`. A domain refusal raises `errors.ToolError(message, code=...)` (or one
  of the app's `domain_errors`) and reaches the model as an isError result with that message.
- **A request context:** `context(incoming)`, an async context manager per request (a database
  session). It exits cleanly only when nothing failed: a tool that succeeded, any other method's
  answer, and the door's 401, 429 and 405. Any refusal or crash past the door exits with the
  exception, a tool's refusal included (its reply is still the isError result), so a session that
  commits on a clean exit rolls back a handler's write that preceded its `ToolError`. The context
  must not suppress exceptions. Keep a rate counter out of it.
- **An authenticator and a scope check:** `authenticate(context, secret)` returns the app's
  principal or None; `has_scope(principal, scope)`. A principal that has lost access may be
  refused with `ProtocolError(errors.FORBIDDEN, ...)`. Optional: `rate_limit(context, principal)`
  returning the seconds to wait, and a `log` hook (the default logs one line on `mcp_core`).
- **A signer** for the consent page's field: `signing.HmacSigner(secret_bytes)`, or the app's own
  wrapped to `signing.Signer`.
- **Config, read by the app at boot:** `discovery.load(Setting(key, public_url),
  Setting(key, site_url), allowed_hosts=..., scopes=...)`, `addresses.trusted_networks(raw,
  key=...)`, `protocol.ServerIdentity`, and `protocol.max_body_bytes(largest_upload)`. A wrong
  value raises `errors.ConfigError` naming its key.
- **A store** for OAuth's grants: `store.Store[A, G]`, over the app's own tables and SQL, with its
  account id `A` and grant id `G` (below). The sign-in check (password, or SSO step-up) stays the
  app's; it hands `grants.Grants.issue_code` the approved `Consent`.

**What it gets**
```python
endpoint = Endpoint(server=identity, tools=TOOLS, context=session_scope,
                    authenticate=find_token, has_scope=granted, max_body_bytes=cap, oauth=oauth)
app = Starlette(routes=[*discovery_routes(oauth, rate_limit=per_address),
                        *mcp_routes("/mcp", endpoint), *app_routes])
```
- One stateless POST endpoint in both protocol eras (2026-07-28 and 2025-06-18/11-25), answered
  in a fixed order: 401, 429, 405, Origin 403, body 413, then the wire's errors with stable
  codes (`errors.py`). Crashes are -32603 with no detail; arguments are never logged.
- The discovery documents at both protected-resource paths, and a JSON 404 at `/.well-known`,
  at every other name under it, and at `/mcp/` (the MCP path plus a slash), so an SPA catch-all
  after them never answers one. Exactly those: any other near miss (`/mcpx`) is the app's
  catch-all's to answer.
- A rate hook's wait as a Retry-After of 1 to 3600 seconds, whatever it returned (NaN included).
- OAuth's grants in their fixed order over the app's store (`grants.Grants`, below), and the
  suite that proves the store's SQL (`mcp_core.testing`, extra `[testing]`).
- The authorize request's checks and its signed field (`consent.py`), the token request's
  (`token_request.py`), CIMD clients (`clients.py`) and the hardened fetch (`outbound.py`).

FastAPI: `app.router.routes[:0] = [*discovery_routes(...), *mcp_routes(...)]`, ahead of any
catch-all. Never give the MCP route Starlette's `max_body_size` below the endpoint's cap: it
would answer 413 in plain text. A Django view calls `endpoint.handle` through asgiref's
`async_to_sync`.

### The store
`Grants(store, audience=public_mcp_url, access_prefix="app_", refresh_prefix="appr_")` runs the
consent's code, the exchange, the refresh, the bearer check and revoke in their fixed order; each
step is one statement of the app's `Tx` (`store.py` states the rule each must hold). Times are
parameters (`now`, the app's clock); a store never reads the database's `now()`.

- **One connection per transaction.** `transaction()` takes its own connection (an async app's
  pool's) and runs one database transaction, committed on a clean exit. The ops of one `Tx` run on
  that connection one after another: never `gather` them.
- **Lock order:** `lock_account` is `SELECT ... FOR UPDATE` of the account row, and the app's
  account deletion must lock that row before the account's codes and tokens. An
  `ON DELETE CASCADE` does. Django's Collector deletes the children first, so a Django app adds a
  `pre_delete` receiver (`sender=User`) that `select_for_update()`s the user row: the Collector
  sends it inside its atomic block before any DELETE, and a listener turns off the fast-delete path.
- **The fingerprint** is the app's opaque stamp of the credential (a password hash's digest, an
  SSO credential's epoch), read by `lock_account` and `find_token`; a new one ends every code and
  token of the old.
- **A bar on the row** (kitchen: still a member of the code's or grant's space) is
  `Tx.code_allowed`, `Rotated.allowed` and `Token.allowed`, plain reads: a refused exchange spends
  the code, a refused refresh revokes the grant, a refused bearer is a 401. No bar: answer True.
- **Static tokens** are minted by `Grants.mint_static` (the cap, the label and the credential, as a
  grant's); the app's CLI or settings page calls it, never its own INSERT.
- **Prunes never wait:** `DELETE ... WHERE key IN (SELECT key ... FOR UPDATE SKIP LOCKED)`.
- **Sync Django:** the whole transaction and its ops run inside ONE
  `sync_to_async(thread_sensitive=True)` call, so `atomic()` and the queries share a thread. Under
  `ATOMIC_REQUESTS` the block is a savepoint of the request's transaction, so the view must not
  turn a refusal into an exception (the claim must commit). The suite needs real commits on
  several connections: never a `TestCase`.
- **Tested on Postgres 18** (production 18.6); no older major is tested.

**Proving it:** install `mcp-core[testing]` and subclass the suite in the db tier:

```python
from mcp_core.testing.conformance import StoreConformance
from mcp_core.testing.harness import HarnessFactory

class TestAppStore(StoreConformance):
    @pytest.fixture
    def harness(self) -> HarnessFactory[UUID, UUID]:
        return lambda: app_harness(database_url)  # an async context manager
```

The factory is opened inside the suite's own event loop (each test runs `asyncio.run`), so it
opens its pool there, and empties the tables. Its harness gives `store`, `create_account`,
`change_credential`, `deactivate`, `disallow` (the bar; False skips its tests), the app's real
`delete_account` and `lock_waiters`. That `LOCK_WAITERS_SQL` count (sessions the held transaction
blocks) must see other sessions: the test role is the store's, or has `pg_read_all_stats`. `tests/db/reference_store.py` is a worked example in plain SQL.

## Commands
Every check is one Makefile `ci-*` target; the hooks and the plan call them and nothing else.
The full table is in [AGENTS.md](AGENTS.md#commands). The everyday ones:

- `make ci-quick`: guards, lint, format (the pre-commit hook), and pyright (pre-push).
- `make ci-unit`: hermetic tests.
- `make ci-db`: the store conformance suite on a throwaway Postgres (Docker).
- `make devkit-sync`: take the latest devkit.

## Architecture
The map is [docs/architecture.md](docs/architecture.md). Why things are the way they are is
[docs/decisions.md](docs/decisions.md).

## Deploy
Nothing deploys: consumers pin a commit by SHA.

## Documentation
- Contributors and agents: see [AGENTS.md](AGENTS.md).
- [docs/architecture.md](docs/architecture.md): the map of the code.
- [docs/decisions.md](docs/decisions.md): dated decisions and gotchas, newest last.
- [docs/operations.md](docs/operations.md): how a change reaches consumers.
- [docs/reports/](docs/reports/): dated one-offs (`<YYYY-MM-DD>-<slug>.md`). Never linked from
  AGENTS.md, so they stay out of agent context.
- Any other living doc under `docs/` gets a line here; `make docs-check` holds that.
- `devkit/README.md` (materialized by any `make`): the pinned delivery tooling and the docs
  standard `make docs-check` holds this repo to.
