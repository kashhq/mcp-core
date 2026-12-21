"""addresses.py: the client address every per-address budget keys on (PD-0023), and the trusted
proxy networks a deployment configures."""

import pytest

from mcp_core import addresses
from mcp_core.errors import ConfigError

KEY = "APP_TRUSTED_PROXIES"
LOOPBACK = addresses.trusted_networks("", key=KEY)


@pytest.mark.parametrize(
    ("peer", "forwarded", "address"),
    [
        # No proxy: the peer itself.
        ("203.0.113.9", None, "203.0.113.9"),
        # A client-written entry left of the one our proxy appended is ignored.
        ("127.0.0.1", "198.51.100.1, 203.0.113.9", "203.0.113.9"),
        # An untrusted peer wins over anything it forwarded.
        ("203.0.113.9", "198.51.100.1", "203.0.113.9"),
        # Proxies alone (a request from inside the container): the leftmost.
        ("127.0.0.1", "::1, 127.0.0.2", "::1"),
        ("::ffff:127.0.0.1", "203.0.113.9", "203.0.113.9"),
        # A malformed hop is no proxy of ours: it is the address, as written.
        ("127.0.0.1", "198.51.100.1, not-an-ip", "not-an-ip"),
        ("127.0.0.1", "203.0.113.9:4711", "203.0.113.9:4711"),
        # A unix socket has no peer address; empty entries name nobody.
        (None, "198.51.100.1, , 203.0.113.9", "203.0.113.9"),
        ("", None, ""),
    ],
)
def test_the_client_address(peer, forwarded, address):
    assert addresses.client_address(addresses.hops(forwarded, peer), LOOPBACK) == address


def test_a_configured_proxy_network_is_trusted():
    trusted = addresses.trusted_networks("127.0.0.0/8, 10.0.0.0/8", key=KEY)
    forged = addresses.hops("198.51.100.1, 203.0.113.9, 10.1.2.3", "127.0.0.1")
    assert addresses.client_address(forged, trusted) == "203.0.113.9"


@pytest.mark.parametrize("value", ["10.0.0.0/33", "not-a-cidr", "10.0.0.1/8"])
def test_bad_trusted_proxies_refuse_naming_the_key(value):
    with pytest.raises(ConfigError, match=KEY):
        addresses.trusted_networks(value, key=KEY)
