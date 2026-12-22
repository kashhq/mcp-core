# mcp-core architecture

<!-- The map a new contributor reads before changing code. Change it in the same PR as the code
     it describes. The why behind each choice belongs in decisions.md; AGENTS.md keeps only the
     one-paragraph summary every session loads. -->

## Overview
A library of pure functions an MCP server's HTTP views call: bytes, headers and values in, a
parsed value or a refusal out, plus the async exchange that runs them in order (`endpoint.py`)
and an optional Starlette adapter over it, and OAuth's grants run in order over the app's store.
It holds no state, opens no database and reads no settings; the one I/O it does is
`outbound.fetch_public_json`, and the app's own hooks and store.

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
| `src/mcp_core/store.py` | the store Protocol (`Store[A, G]`, `Tx[A, G]`): the rows and single statements an app's SQL implements, and the rules each must hold; `Lifetimes` |
| `src/mcp_core/grants.py` | `Grants`, the order over the store: the consent's code, the exchange (account locked, then the code claimed, then the checks and the app's bar on the row), the refresh (one keyed rotation, reuse revokes), the static mint, the bearer check, revoke, the lazy prunes; PKCE S256 |
| `src/mcp_core/testing/` | extra `[testing]`: `conformance.StoreConformance`, the suite a consumer subclasses with its `harness` fixture; `harness.py`, the harness Protocol and the barrier that races two real transactions |
| `src/mcp_core/errors.py` | JSON-RPC codes and their HTTP statuses, `ProtocolError`, `ToolError`, RFC 6749 errors and `OAuthRefusal` |
| `tests/db/` | the suite against the reference store (psycopg 3, plain SQL), and broken stores that each fail the race, lock-order, bar, cap, prune or clock test they break, for that test's own reason (`match`); `make ci-db` |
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
the grant to `Grants.exchange` or `Grants.refresh` over its store, and answers `Issued.answer()`
or the refusal. Its MCP view's `authenticate` is `Grants.authenticate`.

## Runtime
Runs inside the consumer's process. Dependencies: `mcp-types`, pydantic, urllib3, certifi;
starlette through the extra.
