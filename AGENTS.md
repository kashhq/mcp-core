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
request (`token_request.py`), the hardened fetch of a client's document (`outbound.py`) and the
wire codes (`errors.py`). Pure functions over bytes, headers and values; each app keeps its
framework views, its store and its config, and passes app values in (`protocol.ServerIdentity`,
`max_body_bytes`, the token request's `realm`). The map: [docs/architecture.md](docs/architecture.md).

- **This repo is public.** Nothing deployment-specific lands here: no host, tailnet or LAN
  name, private address, path, person or app config. Those stay in each consumer.
- **`mcp_core` imports no web framework and not the `mcp` SDK** (`tests/unit/test_imports.py`).
  Framework adapters, when they come, are optional extras outside the core modules.
- **Never a top-level `mcp` module or package** anywhere in this repo: it shadows the SDK.
- Runtime dependencies stay `mcp-types` (exact pin), pydantic, urllib3 and certifi; `mcp` is
  dev-only. A new runtime dependency is a decision with a `docs/decisions.md` entry.
- Consumers pin a commit: `mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>`.

## Convention deltas
- **No image, no health endpoints, no observability contract:** a library, not a service; the
  consumer's service meets them. (decisions 2026-12-21, created as a library)

## Commands
Every check is one Makefile `ci-*` target; the hooks and the plan call them and nothing else.

| Target | Runs |
|---|---|
| `make install` | once per checkout or worktree: devkit, `uv sync`, `core.hooksPath=.githooks` |
| `make ci-quick` | devkit, toolchain, docs, release, workflows, layer and guard checks, secrets, ruff lint and format, cognitive ≤ 15 |
| `make ci-unit` | hermetic pytest (`tests/unit`) |

`ci-db`, `ci-e2e`, `ci-image` and `ci-smoke` are `exit 2` stubs that say why; the gate plan
skips them. No type checker yet: a `ci-typecheck` goes into `ci-quick` and pre-push.

## CI and the PR gate
- No GitHub Actions and no pre-merge gate: a PR merges after one review round. The hooks run
  `scripts/ci/hooks.conf` (pre-commit `ci-guards secrets-staged ci-lint`, pre-push `ci-unit`);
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
