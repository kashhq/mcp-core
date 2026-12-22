# mcp-core
<!-- Every agent session loads this file: keep it a map (root cap 30 KB). Its H2s come only from
     Stack, Architecture, Where things live, Convention deltas, Commands, CI and the PR gate,
     Workflow, Deliberate exceptions, Documentation (`make docs-check`; devkit/README.md,
     "Standard docs"). Reference material goes in docs/, dated one-offs in docs/reports/. -->

## Stack
Conventions: delivery.md, backend.md
Capabilities: none

A Python 3.13 library on uv (`src/mcp_core`, built by `uv_build`), scaffolded by `devkit new
--stack python-fastapi --no-image` on 2026-12-21 and stripped to a library: no app, no
database, no image. devkit is pinned in `.devkit-rev` and materialized by `.devkit-bootstrap.sh`.

## Architecture
The framework-free core of an MCP server with OAuth, shared by the apps that serve MCP: the
JSON-RPC wire in both protocol eras (`protocol.py`), CIMD client rules (`clients.py`), the token
request (`token_request.py`), the hardened fetch of a client's document (`outbound.py`), the wire
codes (`errors.py`), the authorize request and its signed field (`consent.py`, `signing.py`),
discovery (`discovery.py`), the client address (`addresses.py`), and the POST exchange in order
(`endpoint.py`), with an optional Starlette adapter (`starlette.py`, extra `[starlette]`). OAuth's
grants (`grants.py`) run in a fixed order over the app's store (`store.py`, a typed Protocol),
whose SQL the conformance suite proves (`mcp_core.testing`, extra `[testing]`). Each app keeps its
framework views, its store's SQL and its config, and passes app values in (`protocol.ServerIdentity`,
`max_body_bytes`, the token request's `realm`). The map: [docs/architecture.md](docs/architecture.md).

- **Lock order: the account row, then its codes and tokens**, in every writer (PD-0020; decisions
  2026-12-22): `rotate`, `retire`, `revoke`, `touch` and `find_token` never lock the account row,
  FK checks included, and a prune never waits (`SKIP LOCKED`). A store statement takes no time
  from the database (`now()`): time is a parameter.
- **A store rule an app's SQL can break** gets a `StoreConformance` test and a broken variant in
  `tests/db/test_broken_stores.py` that fails it for that test's own reason (its `match`).

- **This repo is public.** Nothing deployment-specific lands here: no host, tailnet or LAN
  name, private address, path, person or app config. Those stay in each consumer.
- **`mcp_core` imports no web framework and not the `mcp` SDK** (`tests/unit/test_imports.py`).
  The one exception is an adapter behind its extra (`mcp_core.starlette`, listed in that test's
  `ADAPTERS`); entry-path order and error mapping live in `endpoint.py`, never in an adapter.
- **Never a top-level `mcp` module or package** anywhere in this repo: it shadows the SDK.
- Runtime dependencies stay `mcp-types`, pydantic, urllib3 and certifi (starlette and pytest only
  through their extras); `mcp` and psycopg are dev-only. All are ranges (the lockfiles pin); a new one is a `docs/decisions.md` entry.
- Consumers pin a commit: `mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>`.

## Convention deltas
- **No image, no health endpoints, no observability contract:** a library, not a service; the
  consumer's service meets them. (decisions 2026-12-21, created as a library)

## Commands
Every check is one Makefile `ci-*` target; the hooks and the plan call them and nothing else.

| Target | Runs |
|---|---|
| `make install` | once per checkout or worktree: devkit, `uv sync`, `core.hooksPath=.githooks` |
| `make ci-quick` | devkit, toolchain, docs, release, workflows, layer and guard checks, secrets, ruff lint and format, cognitive ≤ 15, `ci-typecheck` |
| `make ci-typecheck` | pyright, standard mode, over `src/mcp_core` (`[tool.pyright]`) |
| `make ci-unit` | hermetic pytest (`tests/unit`) |
| `make ci-db` | the store conformance suite against the reference store (`tests/db`), on a throwaway Postgres (Docker) |

`ci-e2e`, `ci-image` and `ci-smoke` are `exit 2` stubs that say why; the gate plan skips them.

## CI and the PR gate
- No GitHub Actions and no pre-merge gate: a PR merges after one review round. The hooks run
  `scripts/ci/hooks.conf` (pre-commit `ci-guards secrets-staged ci-lint`, pre-push `ci-typecheck ci-unit`);
  never `--no-verify`.
- `scripts/ci/gate_plan.sh` sets `GATE_PUBLIC=1`, so `devkit-check` fails on homelab topology.
- Never edit `devkit/` here; change devkit upstream, then `make devkit-sync`.
- Python is declared once, in `.python-version`; `toolchain-check` fails a copy that disagrees.

## Workflow
<!-- ORCHESTRATION-OVERRIDE: claudebot agents skip this section.
     Your agent definition governs your workflow. -->
- Branch, `gh pr create --draft`, one review round, answer its findings once, then
  `gh pr merge <n> --squash --delete-branch`. `Closes #n` goes in the body.
- Record decisions and gotchas in `docs/decisions.md` in the same change
  (`## YYYY-MM-DD — title`, Why / Decision / Consequence, ≤ 8 lines).
