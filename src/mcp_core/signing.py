"""The signer seam: a timestamped, tamper-evident value an app hands out and reads back (the
consent page's hidden field, consent.py). An app supplies a `Signer`; `HmacSigner` is the one
this library ships, on the standard library alone.

A value is signed for an `audience` (a purpose: "the consent field"), so no other value the app
signs with the same secret reads as one, and is read back under a `max_age`. A consumer that
already has a signer (Django's `django.core.signing`) wraps it to this Protocol, mapping its
own expired and bad-signature errors onto these.
"""

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from typing import Any, Protocol

from mcp_core.errors import McpError

# HMAC-SHA256's own key size: a shorter secret is a weaker MAC than the algorithm offers.
MIN_KEY_BYTES = 32
# Separates the derived keys of this library from any other use of the app's secret.
_KEY_PURPOSE = b"mcp_core.signing:"
_PARTS = 3


class BadSignatureError(McpError):
    """Tampered, garbled, or signed for another audience or with another key."""


class SignatureExpiredError(BadSignatureError):
    """Signed by us, but older than the reader's max_age."""


class Signer(Protocol):
    def sign(self, claims: Any, *, audience: str) -> str:
        """`claims` (JSON-serializable) as one URL- and form-safe string, timestamped now."""
        ...

    def unsign(self, value: str, *, audience: str, max_age: int) -> Any:
        """The claims `value` carries. Raises SignatureExpiredError past `max_age` seconds,
        BadSignatureError for anything that is not a value this signer made for `audience`."""
        ...


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class HmacSigner:
    """`<payload>.<timestamp>.<mac>`: the claims as compact JSON in base64url, the signing time
    in whole seconds, and HMAC-SHA256 over both under a key derived from the secret and the
    audience. The MAC is checked (in constant time) before anything else is read, so an
    attacker's bytes are never parsed. `clock` is injectable for tests."""

    def __init__(self, key: bytes, *, clock: Callable[[], float] = time.time) -> None:
        if len(key) < MIN_KEY_BYTES:
            raise ValueError(f"the signing key must be at least {MIN_KEY_BYTES} bytes")
        self._key = key
        self._clock = clock

    def _mac(self, audience: str, signed: str) -> str:
        derived = hmac.new(self._key, _KEY_PURPOSE + audience.encode(), hashlib.sha256).digest()
        return _b64(hmac.new(derived, signed.encode("ascii"), hashlib.sha256).digest())

    def sign(self, claims: Any, *, audience: str) -> str:
        payload = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        signed = f"{payload}.{int(self._clock())}"
        return f"{signed}.{self._mac(audience, signed)}"

    def unsign(self, value: str, *, audience: str, max_age: int) -> Any:
        parts = value.split(".") if value.isascii() else []
        if len(parts) != _PARTS:
            raise BadSignatureError("not a signed value")
        payload, timestamp, mac = parts
        signed = f"{payload}.{timestamp}"
        if not hmac.compare_digest(self._mac(audience, signed), mac):
            raise BadSignatureError("signature mismatch")
        # Only a value we signed gets here, so the timestamp is our own digits.
        if self._clock() - int(timestamp) > max_age:
            raise SignatureExpiredError("signature expired")
        return json.loads(_unb64(payload))
