"""grants.py's pure parts. Everything that reads a store is the conformance suite's, run against
the reference store on a real Postgres (tests/db)."""

import pytest

from mcp_core.errors import ConfigError
from mcp_core.grants import Grants, Issued, pkce_matches
from mcp_core.store import GrantRow

# RFC 7636 appendix B.
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


class _NoStore:
    def transaction(self):
        raise AssertionError("no store is read here")


def test_pkce_is_s256_of_a_well_formed_verifier():
    assert pkce_matches(VERIFIER, CHALLENGE)
    assert not pkce_matches(VERIFIER, VERIFIER)  # plain is never accepted
    assert not pkce_matches(VERIFIER[:-1] + "Y", CHALLENGE)


@pytest.mark.parametrize("verifier", ["a" * 42, "a" * 129, "a" * 42 + "+"])
def test_a_verifier_outside_rfc_7636s_shape_never_matches(verifier):
    assert not pkce_matches(verifier, CHALLENGE)


@pytest.mark.parametrize(
    ("access", "refresh"),
    [("", "r_"), ("A_", "r_"), ("a", "r_"), ("a-b_", "r_"), ("same_", "same_")],
)
def test_prefixes_are_lowercase_words_and_distinct(access, refresh):
    with pytest.raises(ConfigError):
        Grants(
            store=_NoStore(),
            audience="https://x.test/mcp",
            access_prefix=access,
            refresh_prefix=refresh,
        )


def test_the_answer_states_the_grants_scope_and_hides_the_secrets_from_repr():
    issued = Issued(GrantRow(id=7, scope="mcp:read", label="Agent"), "acc_x", "ref_y", 3600)
    assert issued.answer() == {
        "access_token": "acc_x",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "ref_y",
        "scope": "mcp:read",
    }
    assert "acc_x" not in repr(issued) and "ref_y" not in repr(issued)
