"""MCP OAuth discovery: the switch that turns it on, and what a client finds (PD-0011, PD-0012).

The public MCP endpoint's URL (https://<public host>/mcp) is the switch. It is the resource
(RFC 8707, RFC 9728), and its origin is the issuer (RFC 8414). The site URL is the private
origin, where the authorization endpoint lives (consent is never on the public host, PD-0015).
Unset, OAuth is off: the documents are 404s and the 401 carries no pointer, so no client is sent
to a token endpoint the edge does not forward yet. A value that is wrong refuses the boot
(ConfigError naming its key) rather than failing a phone's connect.

Pure: the app reads its two settings and its allowed hosts from its own config, once, at boot,
and calls `load`. The host rules are Django's ALLOWED_HOSTS rules, so an app on any framework
validates the URLs as Django would its Host header.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit

from mcp_core.errors import ConfigError

# The public endpoint's path: the edge forwards exactly this (PD-0023), slashless.
MCP_PATH = "/mcp"
# On the private origin (authorization) and the public one (token).
AUTHORIZE_PATH = "/oauth/authorize"
TOKEN_PATH = "/oauth/token"

WELL_KNOWN_PREFIX = "/.well-known"
PROTECTED_RESOURCE_PATH = WELL_KNOWN_PREFIX + "/oauth-protected-resource"
AUTHORIZATION_SERVER_PATH = WELL_KNOWN_PREFIX + "/oauth-authorization-server"

# A site origin may be written with or without its root slash.
_ORIGIN_PATHS = ("", "/")
# Refused in the raw value too: urlsplit drops an empty query ("…/mcp?") and fragment.
_FORBIDDEN_CHARACTERS = ("?", "#", "@")
# Django's Host header grammar (django.http.request.host_validation_re): a lowercase name or a
# bracketed IPv6 literal, then an optional port.
_HOST = re.compile(r"([a-z0-9.-]+|\[[a-f0-9]*:[a-f0-9.:]+\])(?::([0-9]+))?")

# RFC 6749 3.3 scope-token: no space, quote or backslash, so it is safe in the challenge's quotes.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")


@dataclass(frozen=True)
class Setting:
    """A config value and the key the operator set it under: a refusal names the key, never the
    value (a URL's credentials would be in it)."""

    key: str
    value: str


@dataclass(frozen=True)
class OAuth:
    resource: str
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    # The app's scopes, in the order its documents and challenge list them.
    scopes: tuple[str, ...]

    @property
    def resource_metadata_url(self) -> str:
        # RFC 9728 3.1: the well-known segment goes between the host and the resource's path.
        return self.issuer + PROTECTED_RESOURCE_PATH + MCP_PATH

    @property
    def site_origin(self) -> str:
        """The site URL's origin, the only one the consent answers on (PD-0015) and the only
        Origin its POST accepts (PD-0016)."""
        return self.authorization_endpoint.removesuffix(AUTHORIZE_PATH)


def load(
    public: Setting, site: Setting, *, allowed_hosts: Sequence[str], scopes: Sequence[str]
) -> OAuth | None:
    """OAuth's endpoints, or None when `public` is empty (off). Raises ConfigError naming the
    key whose value is wrong."""
    if not public.value:
        return None
    if not scopes or not all(_SCOPE_TOKEN.fullmatch(scope) for scope in scopes):
        # The app's own constants, not an operator's value: a programming error.
        raise ValueError("OAuth needs one or more scope tokens (RFC 6749 3.3)")
    public_url = _https_url(public, allowed_hosts)
    _require(
        public.key,
        [(public_url.path == MCP_PATH, f"must have the path {MCP_PATH}, no trailing slash")],
    )
    _require(site.key, [(bool(site.value), f"must be set when {public.key} is")])
    site_url = _https_url(site, allowed_hosts)
    _require(site.key, [(site_url.path in _ORIGIN_PATHS, "must be an origin, with no path")])
    issuer = f"https://{public_url.netloc}"
    return OAuth(
        resource=public.value,
        issuer=issuer,
        authorization_endpoint=f"https://{site_url.netloc}{AUTHORIZE_PATH}",
        token_endpoint=issuer + TOKEN_PATH,
        scopes=tuple(scopes),
    )


def split_domain_port(host: str) -> tuple[str, str]:
    """`host` lowercased and split as Django splits a Host header: ("", "") when it is not one,
    a trailing dot dropped from the domain."""
    match = _HOST.fullmatch(host.lower())
    if match is None:
        return "", ""
    domain, port = match.groups(default="")
    return domain.removesuffix("."), port


def host_allowed(domain: str, allowed_hosts: Sequence[str]) -> bool:
    """Django's validate_host: `*` matches anything, `.example.com` matches example.com and every
    subdomain, anything else must match exactly. `domain` is split_domain_port's."""
    return any(pattern == "*" or _same_domain(domain, pattern) for pattern in allowed_hosts)


def _same_domain(domain: str, pattern: str) -> bool:
    pattern = pattern.lower()
    if pattern.startswith("."):
        return domain.endswith(pattern) or domain == pattern[1:]
    return bool(pattern) and domain == pattern


def _https_url(setting: Setting, allowed_hosts: Sequence[str]) -> SplitResult:
    """The setting's value split, once it is an https URL with no credentials, query or
    fragment, on a host `allowed_hosts` serves."""
    try:
        url = urlsplit(setting.value)
    except ValueError as err:  # an unclosed IPv6 bracket
        raise _refused(setting.key, "must be an https URL") from err
    domain, _port = split_domain_port(url.netloc)
    # In order: the first that fails is the one named.
    _require(
        setting.key,
        [
            (url.scheme == "https", "must be an https URL"),
            (
                not any(character in setting.value for character in _FORBIDDEN_CHARACTERS),
                "must have no credentials, query or fragment",
            ),
            (bool(domain), "must name a host"),
            (bool(domain) and host_allowed(domain, allowed_hosts), "must name an allowed host"),
        ],
    )
    return url


def _require(key: str, checks: Sequence[tuple[bool, str]]) -> None:
    """Refuse the boot with the first failed check's problem, naming `key`."""
    for passed, problem in checks:
        if not passed:
            raise _refused(key, problem)


def _refused(key: str, problem: str) -> ConfigError:
    return ConfigError(f"{key} {problem}")


def protected_resource(oauth: OAuth) -> dict[str, Any]:
    """RFC 9728 Protected Resource Metadata."""
    return {
        "resource": oauth.resource,
        "authorization_servers": [oauth.issuer],
        "scopes_supported": list(oauth.scopes),
        "bearer_methods_supported": ["header"],
    }


def authorization_server(oauth: OAuth) -> dict[str, Any]:
    """RFC 8414 Authorization Server Metadata. Clients are CIMD documents, never registered
    (PD-0013), so there is no registration_endpoint; public clients with PKCE S256 (PD-0014)."""
    return {
        "issuer": oauth.issuer,
        "authorization_endpoint": oauth.authorization_endpoint,
        "token_endpoint": oauth.token_endpoint,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": list(oauth.scopes),
        "client_id_metadata_document_supported": True,
        "authorization_response_iss_parameter_supported": True,
    }


def challenge(oauth: OAuth | None, *, refused: bool) -> str:
    """The MCP endpoint's WWW-Authenticate. A hosted client reads resource_metadata to start
    OAuth; `refused` (a token was presented and turned down) tells it to refresh (RFC 6750 3.1),
    whether OAuth is on or not."""
    params = []
    if oauth is not None:
        params += [
            f'resource_metadata="{oauth.resource_metadata_url}"',
            f'scope="{" ".join(oauth.scopes)}"',
        ]
    if refused:
        params.append('error="invalid_token"')
    return "Bearer " + ", ".join(params) if params else "Bearer"
