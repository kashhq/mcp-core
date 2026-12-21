# mcp-core architecture

<!-- The map a new contributor reads before changing code. Change it in the same PR as the code
     it describes. The why behind each choice belongs in decisions.md; AGENTS.md keeps only the
     one-paragraph summary every session loads. -->

## Overview
A library of pure functions an MCP server's HTTP views call: bytes, headers and values in, a
parsed value or a refusal out, plus the async exchange that runs them in order (`endpoint.py`)
and an optional Starlette adapter over it. It holds no state, opens no database and reads no
settings; the one I/O it does is `outbound.fetch_public_json`, and the app's own hooks.

## Components
| Path | Owns |
|---|---|
| `src/mcp_core/protocol.py` | one JSON-RPC message per POST: the era from `MCP-Protocol-Version`, the header and `_meta` ladder, method parsing by version, answers in the call's era; `ServerIdentity` (the app's name, release and instructions), `max_body_bytes` |
| `src/mcp_core/clients.py` | Client ID Metadata Documents: the `client_id` URL shape, the document's rules, the redirect match (exact, loopback on any port), `display_text` |
| `src/mcp_core/token_request.py` | `POST /oauth/token`'s request: form, schema, client authentication, grant type, grant parameters, first refusal wins |
| `src/mcp_core/outbound.py` | the fetch of a client's document: resolve once, every address public, dial it with SNI, no redirects, size and time caps |
| `src/mcp_core/signing.py` | the `Signer` seam (an audience, a max age) and `HmacSigner`, on the stdlib |
| `src/mcp_core/consent.py` | the authorize request's checks in their fixed order, the return link, the consent page's signed field |
| `src/mcp_core/discovery.py` | the OAuth switch from two settings, Django's allowed-host rules, the RFC 9728/8414 documents, the 401's challenge |
| `src/mcp_core/addresses.py` | the client address from X-Forwarded-For and the peer, past the trusted proxies |
| `src/mcp_core/endpoint.py` | the MCP POST exchange, framework-free and async: token, rate, method, Origin, body cap, wire, tools, one `CallLog`; the `Tool` table, `Endpoint`, `Incoming`, `Reply` |
| `src/mcp_core/starlette.py` | extra `[starlette]`: `mcp_routes` (every method reaches the endpoint; `<path>/` a JSON 404) and `discovery_routes` (one `/.well-known` Mount plus the bare prefix, JSON 404s) |
| `src/mcp_core/errors.py` | JSON-RPC codes and their HTTP statuses, `ProtocolError`, `ToolError`, RFC 6749 errors and `OAuthRefusal` |
| `tests/unit/` | hermetic tests; `outbound` is tested through its `resolve` and `connection_pool` seams, never the network; `demo_app.py` is a consumer on the adapter, which `test_interop.py` drives with the SDK client in-process and over a loopback socket |
| `scripts/ci/` | the gate plan (`gate_plan.sh`), the hook steps (`hooks.conf`), the layer stack and structure rules |
| `devkit/` | pinned delivery tooling, materialized from `.devkit-rev`, never edited here |

## Data flow
An app's MCP route (`starlette.mcp_routes`, or its own view over `endpoint.handle`) authenticates
in the app's request context, reads the body under `max_body_bytes`, then `protocol.decode` →
`protocol.route` (a `Call`, or a `ProtocolError` whose `status` is the HTTP status) → the tool's
input model, scope and handler → `protocol.answer` or `protocol.refusal`, and logs one `CallLog`.
A tool's refusal leaves the request context by its exception (the app rolls back) and is
answered as its isError result after the context exits.
Its consent view checks the query with `consent.check_authorize_query` and carries the proof in
`consent.sign`'s field. Its authorize view checks `clients.client_id_url`,
fetches with `outbound.fetch_public_json`, reads with `clients.read_metadata` and matches with
`clients.redirect_matches`. Its token view hands headers and body to `token_request.parse`, then
the grant to its own store.

## Runtime
Runs inside the consumer's process. Dependencies: `mcp-types`, pydantic, urllib3, certifi;
starlette through the extra.
