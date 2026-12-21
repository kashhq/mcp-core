"""signing.py: HmacSigner round-trips, binds its audience and key, refuses anything tampered or
garbled before reading it, and expires on an injected clock."""

import pytest

from mcp_core.signing import (
    MIN_KEY_BYTES,
    BadSignatureError,
    HmacSigner,
    SignatureExpiredError,
)

KEY = b"k" * MIN_KEY_BYTES
AUDIENCE = "the consent field"
CLAIMS = {"client_id": "https://agent.example.com/c.json", "scopes": ["app:read"], "state": None}


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_a_value_carries_its_claims():
    signer = HmacSigner(KEY)
    value = signer.sign(CLAIMS, audience=AUDIENCE)
    assert signer.unsign(value, audience=AUDIENCE, max_age=60) == CLAIMS
    # Safe in a form field and a URL as it is.
    assert all(c.isalnum() or c in "-_." for c in value)


def test_a_short_key_is_refused():
    with pytest.raises(ValueError, match="at least"):
        HmacSigner(b"k" * (MIN_KEY_BYTES - 1))


def test_another_audience_or_key_is_a_bad_signature():
    value = HmacSigner(KEY).sign(CLAIMS, audience=AUDIENCE)
    with pytest.raises(BadSignatureError):
        HmacSigner(KEY).unsign(value, audience="another purpose", max_age=60)
    with pytest.raises(BadSignatureError):
        HmacSigner(b"o" * MIN_KEY_BYTES).unsign(value, audience=AUDIENCE, max_age=60)


def tampered() -> list[str]:
    value = HmacSigner(KEY, clock=Clock()).sign(CLAIMS, audience=AUDIENCE)
    payload, timestamp, mac = value.split(".")
    return [
        "",
        "no dots",
        "a.b",
        value + ".extra",
        f"{payload}x.{timestamp}.{mac}",
        f"{payload}.{int(timestamp) + 1}.{mac}",  # pushing its time forward
        f"{payload}.{timestamp}.{mac[:-1]}",
        f"{payload}.{timestamp}.{mac}é",  # not ASCII
    ]


@pytest.mark.parametrize("value", tampered())
def test_a_tampered_or_garbled_value_is_a_bad_signature(value):
    with pytest.raises(BadSignatureError) as caught:
        HmacSigner(KEY, clock=Clock()).unsign(value, audience=AUDIENCE, max_age=60)
    assert not isinstance(caught.value, SignatureExpiredError)


def test_a_value_expires_after_max_age():
    clock = Clock()
    signer = HmacSigner(KEY, clock=clock)
    value = signer.sign(CLAIMS, audience=AUDIENCE)
    clock.now += 600
    assert signer.unsign(value, audience=AUDIENCE, max_age=600) == CLAIMS
    clock.now += 1
    with pytest.raises(SignatureExpiredError):
        signer.unsign(value, audience=AUDIENCE, max_age=600)
