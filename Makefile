# devkit/ is not tracked: .devkit-bootstrap.sh materializes the commit .devkit-rev pins (devkit
# docs/plans/2026-11-13-stop-vendoring.md). GNU make remakes this include, then restarts, so every
# target (install, the hooks' ci-* steps, check_tree) runs with devkit/ at the pin. SHELL is /bin/sh
# for this one rule because the bootstrap must run before devkit/ exists. Not `-include`: that
# would hide a failed bootstrap. macOS's make 3.81 prints "No such file or directory" once before
# remaking it. The stanza saves and restores .DEFAULT_GOAL, so bare `make` runs help.
devkit_default_goal := $(.DEFAULT_GOAL)
include devkit/.devkit-materialized.mk
devkit/.devkit-materialized.mk: SHELL := /bin/sh
devkit/.devkit-materialized.mk: .devkit-rev .devkit-bootstrap.sh devkit/.devkit-materialized ; @./.devkit-bootstrap.sh --optional-on-actions && touch $@
devkit/.devkit-materialized: ;
DEVKIT := $(if $(devkit_skipped),0,1)
.DEFAULT_GOAL := $(devkit_default_goal)

# Every recipe line and $(shell ...) runs on the repo's pins, so a hand-run make lints and tests
# on the gate's toolchain, not PATH's (devkit decisions 2026-10-19).
SHELL := devkit/bin/toolchain_shell.sh

.PHONY: help install ci-deps ci-quick ci-guards ci-lint ci-typecheck ci-unit ci-db ci-e2e ci-image ci-smoke \
        devkit-sync devkit-check toolchain-check docs-check hooks-check release-check \
        workflows-check secrets-check secrets-staged layer-check guard-check

# ---------------------------------------------------------------------------------------
# CI jobs: the ONE definition of each check. The plan (scripts/ci/gate_plan.sh,
# devkit/bin/_paths_lib.sh) and the git hooks (scripts/ci/hooks.conf) call these targets, so
# neither can drift. Change a check here, never in a caller.
#
#   ci-quick     the union of the three parts below      (gate)
#   ci-guards    devkit, toolchain, docs, release, workflows, layer and guard checks  (pre-commit)
#   secrets-check  no credential in the tracked tree; secrets-staged, the staged paths  (pre-commit)
#   ci-lint      ruff lint + format --check, cognitive ≤ 15 (pre-commit)
#   ci-typecheck pyright over src/mcp_core                (pre-push)
#   ci-unit      pytest tests/unit, hermetic              (gate; pre-push)
#   ci-db        pytest tests/db on a throwaway Postgres: the store suite (gate; never a hook)
#   ci-e2e, ci-image, ci-smoke  stubs: a library has no browser or image tier.
#   Each exits 2 and says so; the gate plan skips them with a note. Replace, never alias.
# ---------------------------------------------------------------------------------------

help:
	@echo "make install         — uv sync, then point git at .githooks/ (once per checkout)"
	@echo "make ci-quick        — ci-guards, secrets-check, ci-lint, ci-typecheck (the hooks split them: scripts/ci/hooks.conf)"
	@echo "make ci-guards       — devkit, toolchain, docs, release, workflows, layer and structure guards"
	@echo "make ci-lint         — ruff lint + ruff format --check + no function over cognitive 15"
	@echo "make ci-typecheck    — pyright over src/mcp_core (pre-push)"
	@echo "make ci-unit         — hermetic pytest (tests/unit)"
	@echo "make ci-db           — the store conformance suite on a throwaway Postgres (needs Docker)"
	@echo "make devkit-sync     — pin the latest kashhq/devkit main in .devkit-rev"

# Never let a CI job rewrite uv.lock: a stale lock must fail, not silently re-resolve. Locked, not
# frozen: --frozen installs a lock that no longer matches pyproject.toml without checking it.
ci-%: export UV_LOCKED = 1

ci-deps:
	uv sync --locked

# ci-quick is the gate's quick check: the union of its parts, so the hooks can split it
# (scripts/ci/hooks.conf: pre-commit the parts that take seconds, pre-push typecheck and unit;
# devkit README "Git hooks"). A new quick check goes into a part, and a new part into both
# ci-quick and one hook, or the hooks stop covering what the gate checks.
# Guards first: an in-repo edit to devkit/, a disagreeing Python pin, a misshapen agent doc,
# an upward import or a broken structure rule must fail before anything slower runs.
ci-quick: ci-guards secrets-check ci-lint ci-typecheck

# Stdlib only and sub-second each, so they run before uv sync.
ci-guards: devkit-check toolchain-check docs-check release-check workflows-check layer-check guard-check

# A new repo has no function over cognitive 15, so the step lints the whole tree and none can
# come back (devkit/lint/README.md "Complexity rules a repo turns on").
ci-lint: ci-deps
	uv run ruff check src tests
	uv run ruff format --check src tests
	uv run python devkit/bin/py_cognitive_lint.py --root src --src mcp_core --whole-tree
	uv run python devkit/bin/changed_lint.py ruff --root src --src mcp_core

# pyright's mode and scope are [tool.pyright] in pyproject.toml (decisions 2026-12-21, type gate).
ci-typecheck: ci-deps
	uv run pyright

# Test tiers run under devkit/bin/tier_guard.sh: it queues the tier in the machine's test pool
# and, in the gate's CLOCK group, runs it with the wall clock shifted (devkit README "Clock shift").
TIER := devkit/bin/tier_guard.sh

ci-unit: ci-deps
	$(TIER) unit -- uv run pytest tests/unit -q

# The store conformance suite against the reference store (tests/db), on one throwaway
# Postgres per run at the fleet's major (postgres:18). The plan may pass PG_CONTAINER; outside it
# the name carries this checkout's lane (throwaway_pg.sh `name`), so two worktrees never share one.
PG := devkit/bin/throwaway_pg.sh
PG_CONTAINER ?= $(shell $(PG) name mcp-core-test-pg)

ci-db: ci-deps
	@trap '$(PG) down $(PG_CONTAINER)' EXIT; $(PG) up $(PG_CONTAINER) >/dev/null && \
	  TEST_DATABASE_URL="$$($(PG) url $(PG_CONTAINER))" $(TIER) db -- uv run pytest tests/db -q

ci-e2e:
	@echo "ci-e2e: mcp-core is a library and has no browser tier (see AGENTS.md)" >&2; exit 2

ci-image:
	@echo "ci-image: mcp-core publishes no image; consumers pin it by git SHA (see AGENTS.md)" >&2; exit 2

ci-smoke:
	@echo "ci-smoke: mcp-core publishes no image; consumers pin it by git SHA (see AGENTS.md)" >&2; exit 2


devkit-sync:     ## pin the latest devkit main in .devkit-rev
	devkit/bin/devkit-sync.sh

devkit-check:    ## part of ci-quick: the materialized devkit/ tree must equal .devkit-rev
	devkit/bin/devkit-check.sh

toolchain-check: ## part of ci-quick: .python-version is the one declaration; pyproject must agree
	devkit/bin/toolchain_check.sh

docs-check:      ## part of ci-quick: AGENTS.md real + CLAUDE.md symlink, size caps, docs/decisions.md
	devkit/bin/docs_check.sh

release-check:   ## part of ci-quick: APP_VERSION baked into an image once (ARG/ENV/LABEL); no image here
	devkit/bin/release_check.sh

workflows-check: ## part of ci-quick: actions SHA-pinned, PR-workflow rules, publish never cancelled
	devkit/bin/workflows_check.sh
secrets-check:   ## part of ci-quick: no credential in the tracked files (devkit/bin/secrets_check.sh)
	devkit/bin/secrets_check.sh .
secrets-staged:  ## pre-commit's half of secrets-check: the staged paths only (the gate scans the tree)
	devkit/bin/secrets_check.sh --staged .

# Imports point down the layer stack in scripts/ci/layers.conf; a refused edge is paid down
# through the conf's shrink-only `known` lines (devkit/bin/layer_check.py header).
layer-check:     ## part of ci-quick: imports point down scripts/ci/layers.conf's layer stack
	python3 -I devkit/bin/layer_check.py

# Import and call rules in scripts/ci/guards.conf; a violation is paid down through the conf's
# shrink-only `known` lines (devkit/bin/guard_check.py header).
guard-check:     ## part of ci-quick: the import and call rules in scripts/ci/guards.conf
	python3 -I devkit/bin/guard_check.py

# Reports only; `make install` heals. Not in the gate: it reads the invoking checkout's git config.
hooks-check:     ## core.hooksPath must be .githooks
	devkit/bin/hooks_check.sh

# --fix rewrites core.hooksPath, so a tool that repointed it is undone by the next install.
install: devkit-check ci-deps ## once per checkout/worktree: dependencies + git hooks
	devkit/bin/hooks_check.sh --fix
