# mcp-core architecture

<!-- The map a new contributor reads before changing code. Change it in the same PR as the code
     it describes. The why behind each choice belongs in decisions.md; AGENTS.md keeps only the
     one-paragraph summary every session loads. -->

## Overview
A library of pure functions an MCP server's HTTP views call: bytes, headers and values in, a
parsed value or a refusal out. It holds no state, opens no database and reads no settings; the
one I/O it does is `outbound.fetch_public_json`.

## Components
| Path | Owns |
|---|---|
| `src/mcp_core/protocol.py` | one JSON-RPC message per POST: the era from `MCP-Protocol-Version`, the header and `_meta` ladder, method parsing by version, answers in the call's era; `ServerIdentity` (the app's name, release and instructions), `max_body_bytes` |
| `src/mcp_core/clients.py` | Client ID Metadata Documents: the `client_id` URL shape, the document's rules, the redirect match (exact, loopback on any port), `display_text` |
| `src/mcp_core/token_request.py` | `POST /oauth/token`'s request: form, schema, client authentication, grant type, grant parameters, first refusal wins |
| `src/mcp_core/outbound.py` | the fetch of a client's document: resolve once, every address public, dial it with SNI, no redirects, size and time caps |
| `src/mcp_core/errors.py` | JSON-RPC codes and their HTTP statuses, `ProtocolError`, `ToolError`, RFC 6749 errors and `OAuthRefusal` |
| `tests/unit/` | hermetic tests; `outbound` is tested through its `resolve` and `connection_pool` seams, never the network |
| `scripts/ci/` | the gate plan (`gate_plan.sh`), the hook steps (`hooks.conf`), the layer stack and structure rules |
| `devkit/` | pinned delivery tooling, materialized from `.devkit-rev`, never edited here |

## Data flow
An app's MCP view reads the body under `max_body_bytes`, then `protocol.decode` →
`protocol.route` (a `Call`, or a `ProtocolError` whose `status` is the HTTP status) → the app's
tool → `protocol.answer` or `protocol.refusal`. Its authorize view checks `clients.client_id_url`,
fetches with `outbound.fetch_public_json`, reads with `clients.read_metadata` and matches with
`clients.redirect_matches`. Its token view hands headers and body to `token_request.parse`, then
the grant to its own store.

## Runtime
Runs inside the consumer's process. Dependencies: `mcp-types`, pydantic, urllib3, certifi.
