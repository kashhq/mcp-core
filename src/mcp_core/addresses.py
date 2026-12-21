"""The client address every per-address budget keys on (the discovery documents', the authorize
endpoint's and the token endpoint's; PD-0023).

A request's hops are X-Forwarded-For's entries, oldest first, then the peer that connected. A
client can prepend anything to X-Forwarded-For; only the proxies the app names may speak for it.
So the walk starts at the right and stops at the first hop that is not one of those proxies: that
is the last address an untrusted party could not have written. Behind proxies alone (a request
from inside the container) it is the leftmost hop.

The app reads its trusted proxy networks from its own config once, at boot
(`trusted_networks`), and builds each request's hops from its framework's request (`hops`).
"""

import ipaddress
from collections.abc import Sequence

from mcp_core.errors import ConfigError

# The container's own reverse proxy (loopback); a deployment adds its edge's and tunnel's.
DEFAULT_TRUSTED_PROXIES = "127.0.0.0/8,::1/128"

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def trusted_networks(raw: str, *, key: str) -> tuple[Network, ...]:
    """The proxy networks in `raw`, comma-separated CIDRs (DEFAULT_TRUSTED_PROXIES when empty).
    Raises ConfigError naming `key`, the setting the app read `raw` from, for a value that is
    not one: a host address with a prefix (10.0.0.1/8) included."""
    raw = raw or DEFAULT_TRUSTED_PROXIES
    try:
        return tuple(ipaddress.ip_network(cidr.strip()) for cidr in raw.split(",") if cidr.strip())
    except ValueError as err:
        raise ConfigError(f"{key} must be comma-separated CIDRs (10.0.0.0/8,::1/128)") from err


def hops(forwarded_for: str | None, peer: str | None) -> list[str]:
    """X-Forwarded-For's entries, oldest first, then the peer's address; empty ones dropped.
    GOTCHA: a server on a unix socket has no peer address (None or ""): that peer is the
    container's proxy, which has appended its own peer to X-Forwarded-For. An empty entry names
    nobody, so it is no hop."""
    entries = [*(forwarded_for or "").split(","), peer or ""]
    return [hop for hop in (entry.strip() for entry in entries) if hop]


def client_address(request_hops: Sequence[str], trusted: Sequence[Network]) -> str:
    """The rightmost hop no trusted proxy accounts for; "" when there are no hops."""
    for hop in reversed(request_hops):
        if not _trusted(hop, trusted):
            return hop
    return request_hops[0] if request_hops else ""


def _trusted(hop: str, trusted: Sequence[Network]) -> bool:
    """A malformed hop (a port, garbage) is no proxy of ours, so untrusted."""
    try:
        address = ipaddress.ip_address(hop)
    except ValueError:
        return False
    # ::ffff:127.0.0.1 is 127.0.0.1 to a dual-stack listener.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in trusted)
