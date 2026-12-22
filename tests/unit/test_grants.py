"""grants.py's pure parts, and the exchange's order of statements over a fake store. What each
statement holds is the conformance suite's, run against the reference store on a real Postgres
(tests/db)."""

import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import pytest

from mcp_core.errors import ConfigError, OAuthRefusal
from mcp_core.grants import NOT_ALLOWED, Grants, Issued, pkce_matches
from mcp_core.store import Account, Code, GrantRow
from mcp_core.token_request import CodeExchange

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


AUDIENCE = "https://x.test/mcp"
CLIENT = "https://agent.test/client.json"
REDIRECT = "https://agent.test/callback"
NOW = datetime(2101, 1, 1, tzinfo=UTC)


class _RecordingStore:
    """Answers each Tx op from `answers` and records its name, with each transaction's bounds."""

    def __init__(self, **answers):
        self.calls = []
        self.answers = {
            "prune_retired": 0,
            "find_code": Code(1, CLIENT, REDIRECT, CHALLENGE, AUDIENCE, "stamp"),
            "lock_account": Account("stamp", active=True),
            "claim_code": True,
            "code_allowed": True,
            "count_toward_cap": 0,
            "replace_grant": GrantRow(7, "mcp:read", "Agent"),
            "record_grant": None,
            **answers,
        }

    @asynccontextmanager
    async def transaction(self):
        self.calls.append("begin")
        yield self
        self.calls.append("commit")

    def __getattr__(self, op):
        async def call(*args, **kwargs):
            self.calls.append(op)
            return self.answers[op]

        return call


def _exchange(store, verifier=VERIFIER):
    grants = Grants(store=store, audience=AUDIENCE, access_prefix="a_", refresh_prefix="r_")
    request = CodeExchange(
        code="c", client_id=CLIENT, redirect_uri=REDIRECT, code_verifier=verifier, resource=AUDIENCE
    )
    return asyncio.run(grants.exchange(request, NOW))


CLAIMED = ["begin", "prune_retired", "commit", "begin", "find_code", "lock_account", "claim_code"]


def test_the_exchange_locks_then_claims_then_checks_then_mints():
    """PD-0020's order: the prune in its own transaction; the account locked before the code is
    claimed; the app's bar after the checks that need no statement; the cap, then the mint."""
    store = _RecordingStore()
    assert isinstance(_exchange(store), Issued)
    assert store.calls == [
        *CLAIMED,
        "code_allowed",
        "count_toward_cap",
        "replace_grant",
        "record_grant",
        "commit",
    ]


@pytest.mark.parametrize(
    ("answers", "verifier", "reason", "after_claim"),
    [
        ({}, "x" * 43, "PKCE mismatch", []),
        ({"lock_account": Account("stamp", active=False)}, VERIFIER, "account inactive", []),
        ({"code_allowed": False}, VERIFIER, NOT_ALLOWED, ["code_allowed"]),
        ({"count_toward_cap": 20}, VERIFIER, "tokens full", ["code_allowed", "count_toward_cap"]),
    ],
)
def test_a_refusal_after_the_claim_stops_there_and_commits(answers, verifier, reason, after_claim):
    """The claim commits whatever refuses after it (one attempt), and nothing is read past it."""
    store = _RecordingStore(**answers)
    outcome = _exchange(store, verifier)
    assert isinstance(outcome, OAuthRefusal) and outcome.reason == reason, outcome
    assert store.calls == [*CLAIMED, *after_claim, "commit"]
