# mcp-core

The framework-free core of a Python MCP server with OAuth: the Streamable HTTP wire in both
protocol eras (2026-07-28 and 2025-06-18/11-25) on the SDK's `mcp-types` models, OAuth clients as
Client ID Metadata Documents, the token endpoint's request parsed in its fixed order, a hardened
fetch of a stranger's URL, and the stable error codes. Pure functions: an app keeps its web
framework, its database and its config, and passes its own values in.

It is not an MCP SDK (the official `mcp` package is that), not a server you run, and not tied to
any web framework.

**Status:** pre-release, no version tagged yet. The framework-free modules are ported; a thin
Starlette adapter with an interop test against the official SDK, and a store Protocol with a
conformance suite, follow before the first tag. The API may change until then.

## Getting started
Python 3.13 and [uv](https://docs.astral.sh/uv/). `make install` once per checkout (devkit,
dependencies, git hooks), then `make ci-quick` and `make ci-unit`.

A consumer pins a commit as a git dependency:

```toml
dependencies = ["mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>"]
```

## Commands
Every check is one Makefile `ci-*` target; the hooks and the plan call them and nothing else.
The full table is in [AGENTS.md](AGENTS.md#commands). The everyday ones:

- `make ci-quick`: guards, lint, format (the pre-commit hook).
- `make ci-unit`: hermetic tests.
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
