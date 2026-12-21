"""protocol.py: the envelope, era detection, the header ladder, version negotiation and each
era's answer shapes, without a database."""

import json

import mcp_types as types
import pytest
from mcp_types import jsonrpc

from mcp_core import errors, protocol
from mcp_core.errors import ProtocolError

MODERN = protocol.MODERN_VERSION
SERVER = protocol.ServerIdentity(name="example-app", version="abc1234", instructions="Use it.")
CAPS = {types.PROTOCOL_VERSION_META_KEY: MODERN, types.CLIENT_CAPABILITIES_META_KEY: {}}


def request(method: str, params: dict | None = None, rid: int = 7) -> jsonrpc.JSONRPCRequest:
    return jsonrpc.JSONRPCRequest(jsonrpc="2.0", id=rid, method=method, params=params)


def modern_headers(method: str, name: str | None = None) -> dict[str, str]:
    headers = {protocol.VERSION_HEADER: MODERN, protocol.METHOD_HEADER: method}
    if name is not None:
        headers[protocol.NAME_HEADER] = name
    return headers


def refused(fn, *args) -> ProtocolError:
    with pytest.raises(ProtocolError) as caught:
        fn(*args)
    return caught.value


# ---------------------------------------------------------------- the envelope


def test_bytes_that_are_not_json_are_a_parse_error():
    err = refused(protocol.decode, b"{not json")
    assert (err.code, err.status, err.request_id) == (jsonrpc.PARSE_ERROR, 400, None)


@pytest.mark.parametrize(
    "body",
    [
        [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],  # a batch
        "tools/list",
        {"jsonrpc": "1.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": None, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 1},  # no method, no result
        {"jsonrpc": "2.0", "id": 1, "method": 5},
        {"jsonrpc": "2.0", "id": 1, "result": "not an object"},
        # A bad envelope outranks bad params.
        {"jsonrpc": "2.0", "id": [1], "method": "tools/list", "params": [1]},
    ],
)
def test_json_that_is_not_one_message_is_an_invalid_request(body):
    err = refused(protocol.decode, json.dumps(body).encode())
    assert (err.code, err.status) == (jsonrpc.INVALID_REQUEST, 400)


@pytest.mark.parametrize(
    ("body", "shape"),
    [
        ({"jsonrpc": "2.0", "id": 1, "result": {}}, jsonrpc.JSONRPCResponse),
        ({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "no"}}, jsonrpc.JSONRPCError),
    ],
)
def test_a_clients_response_decodes_as_one(body, shape):
    assert isinstance(protocol.decode(json.dumps(body).encode()), shape)


@pytest.mark.parametrize(("params", "rid"), [([1], 3), ("x", "r"), (5, 0)])
def test_params_that_are_not_an_object_are_invalid_params_with_the_id(params, rid):
    body = {"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": params}
    err = refused(protocol.decode, json.dumps(body).encode())
    assert (err.code, err.request_id) == (jsonrpc.INVALID_PARAMS, rid)


@pytest.mark.parametrize("params", [[1], "x", 5, None])
def test_a_notification_whose_params_are_not_an_object_decodes_without_them(params):
    body = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": params}
    decoded = protocol.decode(json.dumps(body).encode())
    assert isinstance(decoded, jsonrpc.JSONRPCNotification)
    assert (decoded.method, decoded.params) == ("notifications/initialized", None)


@pytest.mark.parametrize("raw", [b"\xff\xfe{}", b"[" * 100_000, b""])
def test_bad_utf8_deep_nesting_and_nothing_are_parse_errors(raw):
    assert refused(protocol.decode, raw).code == jsonrpc.PARSE_ERROR


def test_a_body_without_an_id_is_a_notification():
    raw = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    assert isinstance(protocol.decode(raw), jsonrpc.JSONRPCNotification)


def test_notifications_are_refused_only_at_a_version_we_do_not_serve():
    protocol.check_notification({})
    protocol.check_notification({protocol.VERSION_HEADER: MODERN})
    err = refused(protocol.check_notification, {protocol.VERSION_HEADER: "2024-11-05"})
    assert err.code == jsonrpc.UNSUPPORTED_PROTOCOL_VERSION


# ---------------------------------------------------------------- eras


def test_a_modern_request_routes_with_its_client_name():
    meta = CAPS | {types.CLIENT_INFO_META_KEY: {"name": "claude-code", "version": "2"}}
    call = protocol.route(request("tools/list", {"_meta": meta}), modern_headers("tools/list"))
    assert (call.version, call.modern, call.client_name, call.request_id) == (
        MODERN,
        True,
        "claude-code",
        7,
    )


def test_a_modern_request_without_its_meta_pair_is_invalid_params():
    err = refused(protocol.route, request("tools/list", {}), modern_headers("tools/list"))
    assert (err.code, err.request_id) == (jsonrpc.INVALID_PARAMS, 7)


@pytest.mark.parametrize(
    ("headers", "params"),
    [
        (
            modern_headers("tools/call", "search_items") | {protocol.METHOD_HEADER: "tools/list"},
            {},
        ),
        (modern_headers("tools/call", "get_item"), {}),
        (modern_headers("tools/call", None), {}),
    ],
)
def test_headers_that_disagree_with_the_body_are_a_header_mismatch(headers, params):
    body = {"_meta": CAPS, "name": "search_items", "arguments": {}} | params
    err = refused(protocol.route, request("tools/call", body), headers)
    assert (err.code, err.status) == (jsonrpc.HEADER_MISMATCH, 400)


def test_a_version_header_that_disagrees_with_meta_is_a_header_mismatch():
    meta = CAPS | {types.PROTOCOL_VERSION_META_KEY: "2026-01-01"}
    err = refused(
        protocol.route, request("tools/list", {"_meta": meta}), modern_headers("tools/list")
    )
    assert err.code == jsonrpc.HEADER_MISMATCH


def test_initialize_has_no_header_and_negotiates_from_its_body():
    params = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "old-client", "version": "1"},
    }
    call = protocol.route(request("initialize", params), {})
    assert (call.version, call.modern, call.client_name) == ("2025-06-18", False, "old-client")
    newer = protocol.route(request("initialize", params | {"protocolVersion": "2099-01-01"}), {})
    assert newer.version == "2025-11-25"


def test_a_legacy_header_routes_by_it():
    call = protocol.route(request("tools/list"), {protocol.VERSION_HEADER: "2025-11-25"})
    assert (call.version, call.client_name) == ("2025-11-25", None)


def test_no_header_off_initialize_is_2025_03_26_which_we_do_not_serve():
    err = refused(protocol.route, request("tools/list"), {})
    assert (err.code, err.status) == (jsonrpc.UNSUPPORTED_PROTOCOL_VERSION, 400)
    assert err.data == {"supported": list(protocol.SUPPORTED_VERSIONS), "requested": "2025-03-26"}


def test_an_unknown_version_names_the_ones_we_serve():
    err = refused(protocol.route, request("tools/list"), {protocol.VERSION_HEADER: "2030-01-01"})
    assert err.data["supported"] == ["2025-06-18", "2025-11-25", "2026-07-28"]


def test_a_method_the_era_lacks_is_not_found():
    err = refused(
        protocol.route, request("initialize", {"_meta": CAPS}), modern_headers("initialize")
    )
    assert (err.code, err.status) == (jsonrpc.METHOD_NOT_FOUND, 404)
    legacy = {protocol.VERSION_HEADER: "2025-11-25"}
    assert (
        refused(protocol.route, request("server/discover"), legacy).code == jsonrpc.METHOD_NOT_FOUND
    )


def test_params_the_method_refuses_are_invalid_params():
    err = refused(
        protocol.route,
        request("tools/call", {"arguments": {}}),
        {protocol.VERSION_HEADER: "2025-11-25"},
    )
    assert err.code == jsonrpc.INVALID_PARAMS


# ---------------------------------------------------------------- answers


def call_at(version: str, method: str = "tools/list") -> protocol.Call:
    return protocol.Call(
        request_id=3, method=method, version=version, request=None, client_name=None
    )


def test_a_modern_answer_carries_result_type_caching_and_server_info():
    result = types.ListToolsResult(tools=[], ttl_ms=protocol.LIST_TTL_MS)
    body = protocol.answer(call_at(MODERN), result, SERVER)
    assert body["id"] == 3
    wire = body["result"]
    assert (wire["resultType"], wire["ttlMs"], wire["cacheScope"]) == (
        "complete",
        protocol.LIST_TTL_MS,
        "private",
    )
    assert wire["_meta"][types.SERVER_INFO_META_KEY] == {
        "name": "example-app",
        "version": "abc1234",
    }


def test_a_legacy_answer_has_only_its_eras_fields():
    result = types.ListToolsResult(tools=[], ttl_ms=protocol.LIST_TTL_MS)
    assert protocol.answer(call_at("2025-11-25"), result, SERVER)["result"] == {"tools": []}


def test_initialize_answers_tools_only_and_no_session():
    call = call_at("2025-06-18", "initialize")
    wire = protocol.answer(call, protocol.initialize_result(call, SERVER), SERVER)["result"]
    assert wire["protocolVersion"] == "2025-06-18"
    assert wire["capabilities"] == {"tools": {}}
    assert wire["serverInfo"]["name"] == "example-app"
    assert wire["instructions"] == "Use it."


def test_discover_lists_every_version_we_serve():
    discover = call_at(MODERN, "server/discover")
    wire = protocol.answer(discover, protocol.discover_result(SERVER), SERVER)["result"]
    assert wire["supportedVersions"] == list(protocol.SUPPORTED_VERSIONS)
    assert wire["capabilities"] == {"tools": {}}


def test_a_refusal_always_carries_an_id_null_when_unknown():
    body = protocol.refusal(ProtocolError(jsonrpc.PARSE_ERROR, "Parse error"))
    assert body == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": -32700, "message": "Parse error"},
    }


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (errors.UNAUTHORIZED, 401),
        (errors.FORBIDDEN, 403),
        (errors.RATE_LIMITED, 429),
        (errors.BODY_TOO_LARGE, 413),
        (errors.METHOD_NOT_ALLOWED, 405),
        (jsonrpc.METHOD_NOT_FOUND, 404),
        (jsonrpc.INTERNAL_ERROR, 200),
    ],
)
def test_each_code_has_its_http_status(code, status):
    assert ProtocolError(code, "x").status == status


# ---------------------------------------------------------------- transport rules


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        (None, True),
        ("https://app.example.com", True),
        ("https://APP.example.com", True),
        ("https://evil.example.com", False),
        ("http://app.example.com:8080", False),
    ],
)
def test_an_origin_must_be_the_requests_own_host(origin, allowed):
    assert protocol.origin_allowed(origin, "app.example.com") is allowed


@pytest.mark.parametrize("origin", ["null", "", "file://", "https://app.example.com"])
def test_no_origin_matches_a_request_without_a_host(origin):
    assert protocol.origin_allowed(origin, "") is False


@pytest.mark.parametrize("max_upload_bytes", [0, 1, 20 * 1024 * 1024])
def test_the_body_cap_fits_the_largest_upload_in_base64(max_upload_bytes):
    base64_upload = 4 * -(-max_upload_bytes // 3)
    cap = protocol.max_body_bytes(max_upload_bytes)
    assert base64_upload < cap < base64_upload + 2 * 1024 * 1024
