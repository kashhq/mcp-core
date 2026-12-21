# mcp-core operations

<!-- How a change reaches its consumers. Change it in the same PR as the behaviour it describes.
     Dated one-offs go in docs/reports/<YYYY-MM-DD>-<slug>.md, never here. -->

## Deploy
Nothing deploys. A consumer moves to a new commit by changing the SHA in its
`mcp-core @ git+https://github.com/kashhq/mcp-core@<sha>` dependency and running its own checks;
rolling back is pinning the previous SHA.

## Backup and restore
Stateless.

## Troubleshooting
- A consumer's tests import the SDK's `mcp` and get something else: a top-level `mcp` module or
  package on its path shadows the SDK. Rename it (decisions 2026-12-21).
