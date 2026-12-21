"""discovery.py: the OAuth switch and each boot refusal (PD-0012), Django's allowed-host rules
re-derived, both documents and the 401's challenge (PD-0011)."""

import pytest

from mcp_core import discovery
from mcp_core.errors import ConfigError

PUBLIC = "https://app-mcp.example.com/mcp"
SITE = "https://app.example.org"
HOSTS = ["app-mcp.example.com", "app.example.org"]
SCOPES = ("app:read", "app:write")
PUBLIC_KEY, SITE_KEY = "APP_MCP_PUBLIC_URL", "APP_SITE_URL"


def load(public: str = PUBLIC, site: str = SITE, hosts: list[str] = HOSTS, scopes=SCOPES):
    return discovery.load(
        discovery.Setting(PUBLIC_KEY, public),
        discovery.Setting(SITE_KEY, site),
        allowed_hosts=hosts,
        scopes=scopes,
    )


OAUTH = load()


# ---------------------------------------------------------------- the switch


@pytest.mark.parametrize("site", ["", SITE])
def test_off_without_the_public_url(site):
    assert load(public="", site=site) is None


def test_on_normalises_the_endpoints():
    assert load(site=SITE + "/") == OAUTH
    assert OAUTH == discovery.OAuth(
        resource=PUBLIC,
        issuer="https://app-mcp.example.com",
        authorization_endpoint="https://app.example.org/oauth/authorize",
        token_endpoint="https://app-mcp.example.com/oauth/token",
        scopes=SCOPES,
    )
    assert OAUTH.resource_metadata_url == (
        "https://app-mcp.example.com/.well-known/oauth-protected-resource/mcp"
    )
    assert OAUTH.site_origin == SITE


def test_a_port_is_kept_and_allowed_host_wildcards_match():
    oauth = load(public="https://app-mcp.example.com:8443/mcp", hosts=[".example.com", "*"])
    assert oauth.issuer == "https://app-mcp.example.com:8443"
    assert oauth.resource == "https://app-mcp.example.com:8443/mcp"


@pytest.mark.parametrize(
    ("public", "site", "key"),
    [
        ("http://app-mcp.example.com/mcp", SITE, PUBLIC_KEY),
        ("app-mcp.example.com/mcp", SITE, PUBLIC_KEY),
        ("https://user:pw@app-mcp.example.com/mcp", SITE, PUBLIC_KEY),
        (PUBLIC + "?a=1", SITE, PUBLIC_KEY),
        (PUBLIC + "?", SITE, PUBLIC_KEY),
        (PUBLIC + "#frag", SITE, PUBLIC_KEY),
        (PUBLIC + "/", SITE, PUBLIC_KEY),
        ("https://app-mcp.example.com/api/mcp/", SITE, PUBLIC_KEY),
        ("https://app-mcp.example.com", SITE, PUBLIC_KEY),
        ("https:///mcp", SITE, PUBLIC_KEY),
        ("https://[::1/mcp", SITE, PUBLIC_KEY),
        ("https://elsewhere.example.net/mcp", SITE, PUBLIC_KEY),
        (PUBLIC, "", SITE_KEY),
        (PUBLIC, "http://app.example.org", SITE_KEY),
        (PUBLIC, SITE + "/consent", SITE_KEY),
        (PUBLIC, "https://me:pw@app.example.org", SITE_KEY),
        (PUBLIC, SITE + "/?x", SITE_KEY),
        (PUBLIC, SITE + "#", SITE_KEY),
        (PUBLIC, "https://other.example.org", SITE_KEY),
    ],
)
def test_every_refusal_names_its_key(public, site, key):
    with pytest.raises(ConfigError) as caught:
        load(public=public, site=site)
    message = str(caught.value)
    assert message.startswith(key + " ")
    assert "pw" not in message  # the value, credentials and all, is never in the message


@pytest.mark.parametrize("scopes", [(), ("app read",), ('app"x',), ("app\\x",)])
def test_scopes_must_be_scope_tokens(scopes):
    with pytest.raises(ValueError, match="scope"):
        load(scopes=scopes)


# Django's own cases for split_domain_port and validate_host (django/tests/requests_tests).
@pytest.mark.parametrize(
    ("host", "split"),
    [
        ("Example.COM", ("example.com", "")),
        ("example.com.:8000", ("example.com", "8000")),
        ("[::1]:8000", ("[::1]", "8000")),
        ("[::ffff:127.0.0.1]", ("[::ffff:127.0.0.1]", "")),
        ("example.com:port", ("", "")),
        ("exa mple.com", ("", "")),
        ("", ("", "")),
    ],
)
def test_split_domain_port_is_djangos(host, split):
    assert discovery.split_domain_port(host) == split


@pytest.mark.parametrize(
    ("domain", "patterns", "allowed"),
    [
        ("example.com", ["example.com"], True),
        ("example.com", [".example.com"], True),
        ("a.b.example.com", [".example.com"], True),
        ("badexample.com", [".example.com"], False),
        ("example.com", ["EXAMPLE.com"], True),
        ("anything.test", ["*"], True),
        ("example.com", ["", "example.org"], False),
        ("example.com", [], False),
    ],
)
def test_host_allowed_is_djangos_validate_host(domain, patterns, allowed):
    assert discovery.host_allowed(domain, patterns) is allowed


# ---------------------------------------------------------------- the documents


def test_the_protected_resource_document():
    assert discovery.protected_resource(OAUTH) == {
        "resource": PUBLIC,
        "authorization_servers": ["https://app-mcp.example.com"],
        "scopes_supported": list(SCOPES),
        "bearer_methods_supported": ["header"],
    }


def test_the_authorization_server_document():
    assert discovery.authorization_server(OAUTH) == {
        "issuer": "https://app-mcp.example.com",
        "authorization_endpoint": "https://app.example.org/oauth/authorize",
        "token_endpoint": "https://app-mcp.example.com/oauth/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": list(SCOPES),
        "client_id_metadata_document_supported": True,
        "authorization_response_iss_parameter_supported": True,
    }


METADATA = (
    'resource_metadata="https://app-mcp.example.com/.well-known/oauth-protected-resource/mcp"'
)


@pytest.mark.parametrize(
    ("oauth", "refused", "header"),
    [
        (None, False, "Bearer"),
        (None, True, 'Bearer error="invalid_token"'),
        (OAUTH, False, f'Bearer {METADATA}, scope="app:read app:write"'),
        (OAUTH, True, f'Bearer {METADATA}, scope="app:read app:write", error="invalid_token"'),
    ],
)
def test_the_challenge(oauth, refused, header):
    assert discovery.challenge(oauth, refused=refused) == header
