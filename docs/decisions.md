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
