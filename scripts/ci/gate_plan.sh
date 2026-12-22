# shellcheck shell=bash disable=SC2034  # GATE_* are read by the skeleton that sources this
# mcp-core's gate plan (contract: devkit/bin/_paths_lib.sh, devkit_default_gate_plan). Jobs are
# declared per group; devkit_default_gate_plan decides which run from the changed paths' areas,
# the table the hooks use too. Every job is a `make ci-*` target.
#
#   *.md, docs/** only                 -> docs (docs-check)
#   devkit/, .devkit-rev, hooks only   -> quick (it runs docs-check and every guard)
#   src/, tests/, anything else        -> quick + clock-unit/-db (each at +30d, +365d) + unit + db
GATE_SLUG=kashhq/mcp-core
# A public repo: devkit-check fails on homelab topology (host names, private addresses, NAS
# paths), which never lands here (decisions 2026-12-21, public repo).
GATE_PUBLIC=1

GATE_JOBS_QUICK="quick ci-quick"
GATE_JOBS_DOCS="docs docs-check"
# db: the store conformance suite against the reference store, on a throwaway Postgres.
GATE_JOBS_BACKEND="unit ci-unit|db ci-db PG_CONTAINER=mcp-core-gate-$PR-pg"
# The unit tier again with the wall clock 30 and 365 days ahead, so a test that rots with real
# time fails the day it is written (devkit/bin/tier_guard.sh "Clock shift").
GATE_JOBS_CLOCK="clock-unit ci-unit|clock-db ci-db PG_CONTAINER=mcp-core-gate-$PR-clock-pg"
# The db tiers boot throwaway_pg.sh; there is no image.
GATE_DOCKER_GROUPS="BACKEND CLOCK"
# How main ships (devkit README "Deploy kinds"): consumers pin a commit by SHA, so nothing
# deploys it.
DEPLOY_KINDS=tooling

gate_plan() {
  skip e2e "a library has no browser tier (ci-e2e is a stub)"
  skip image "no image is published: consumers pin a commit by SHA"
  devkit_default_gate_plan
}
