"""The store conformance suite: the rules an app's SQL must hold (store.py), proven against its
real Postgres through grants.Grants, the orchestration the app runs in production.

A consumer subclasses `StoreConformance` in its db tier and gives it a `harness` fixture
returning a `harness.HarnessFactory` (README "Adopting", the store):

    from mcp_core.testing.conformance import StoreConformance
    from mcp_core.testing.harness import HarnessFactory

    class TestAppStore(StoreConformance):
        @pytest.fixture
        def harness(self) -> HarnessFactory[UUID, UUID]:
            return lambda: app_harness(DATABASE_URL)

Each test is sync and runs its body in a fresh event loop (`harness.run`). Times come from a
fixed epoch far from the database's clock (`EPOCH`), so a store that reads `now()` fails; the
clock test runs a whole grant's life at a past and a future epoch to catch it either way.
"""

import base64
import hashlib
import inspect
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from mcp_core.consent import AuthorizeRequest
from mcp_core.errors import INVALID_GRANT, OAuthRefusal
from mcp_core.grants import (
    LABEL_IN_USE,
    NOT_ALLOWED,
    TOKENS_FULL,
    Consent,
    ConsentRefused,
    Grants,
    Issued,
    StaticToken,
)
from mcp_core.store import Lifetimes, Token
from mcp_core.testing.harness import (
    NEVER_WAITED,
    Harness,
    HarnessFactory,
    Pause,
    PausingStore,
    race,
    run,
)
from mcp_core.token_request import CodeExchange, RefreshRequest

AUDIENCE = "https://mcp.example.test/mcp"
REDIRECT = "https://agent.example.test/callback"
VERIFIER = "conformance-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
)
SCOPE = "mcp:read"
# Far from any database clock: a store comparing with now() misreads every time here.
EPOCH = datetime(2101, 1, 1, tzinfo=UTC)
PAST_EPOCH = datetime(2001, 1, 1, tzinfo=UTC)
# A small cap keeps the cap tests to a few grants; the rule is the same at 20.
LIFETIMES = Lifetimes(max_live=3)


def client(n: int = 1) -> str:
    return f"https://agent{n}.example.test/client.json"


@dataclass(frozen=True)
class World[A, G]:
    """One test's harness and grants, at a clock the test moves by hand."""

    harness: Harness[A, G]
    grants: Grants[A, G]
    epoch: datetime = EPOCH

    def at(self, **delta: float) -> datetime:
        return self.epoch + timedelta(**delta)

    def at_epoch(self, epoch: datetime) -> "World[A, G]":
        return replace(self, epoch=epoch)

    def pausing(self, op: str) -> tuple[Grants[A, G], Pause]:
        pause = Pause(op)
        return replace(self.grants, store=PausingStore(self.harness.store, pause)), pause

    async def consent(
        self, account: A, *, n: int = 1, label: str | None = None, at: datetime | None = None
    ) -> str | ConsentRefused:
        request = AuthorizeRequest(
            client_id=client(n),
            client_name="Agent",
            redirect_uri=REDIRECT,
            state=None,
            code_challenge=CHALLENGE,
            resource=AUDIENCE,
            scopes=(SCOPE,),
        )
        consent = Consent(
            account=account, request=request, label=label or f"Agent {n}", scope=SCOPE
        )
        return await self.grants.issue_code(consent, at or self.epoch)

    async def code(
        self, account: A, *, n: int = 1, label: str | None = None, at: datetime | None = None
    ) -> str:
        written = await self.consent(account, n=n, label=label, at=at)
        assert isinstance(written, str), written
        return written

    async def exchange(
        self,
        code: str,
        *,
        n: int = 1,
        at: datetime | None = None,
        grants: Grants[A, G] | None = None,
        wrong: Mapping[str, str] | None = None,
    ) -> Issued[G] | OAuthRefusal[G]:
        """The exchange as the code's client sends it, but for the `wrong` parameters."""
        wrong = wrong or {}
        request = CodeExchange(
            code=code,
            client_id=wrong.get("client_id", client(n)),
            redirect_uri=wrong.get("redirect_uri", REDIRECT),
            code_verifier=wrong.get("code_verifier", VERIFIER),
            resource=wrong.get("resource", AUDIENCE),
        )
        return await (grants or self.grants).exchange(request, at or self.epoch)

    async def connect(
        self, account: A, *, n: int = 1, label: str | None = None, at: datetime | None = None
    ) -> Issued[G]:
        """A consent and its exchange: one live grant from client `n`."""
        when = at or self.epoch
        return issued(
            await self.exchange(await self.code(account, n=n, label=label, at=when), n=n, at=when)
        )

    async def refresh(
        self,
        token: str,
        *,
        n: int = 1,
        at: datetime | None = None,
        grants: Grants[A, G] | None = None,
    ) -> Issued[G] | OAuthRefusal[G]:
        request = RefreshRequest(refresh_token=token, client_id=client(n), resource=None)
        return await (grants or self.grants).refresh(request, at or self.epoch)

    async def authenticate(
        self, token: Issued[G] | StaticToken[G], at: datetime
    ) -> Token[A, G] | None:
        secret = token.access_token if isinstance(token, Issued) else token.secret
        return await self.grants.authenticate(secret, at)

    async def mint_static(
        self,
        account: A,
        *,
        label: str = "Shell",
        at: datetime | None = None,
        expires_at: datetime | None = None,
        grants: Grants[A, G] | None = None,
    ) -> StaticToken[G] | ConsentRefused:
        return await (grants or self.grants).mint_static(
            account, at or self.epoch, label=label, scope=SCOPE, expires_at=expires_at
        )

    async def static(self, account: A, **kwargs: Any) -> StaticToken[G]:
        minted = await self.mint_static(account, **kwargs)
        assert isinstance(minted, StaticToken), f"expected a static token, got {minted!r}"
        return minted

    async def disallow(self, account: A) -> None:
        """The app's bar now refuses the account's rows; the test is skipped for an app with no
        such bar."""
        if not await self.harness.disallow(account):
            pytest.skip("the app has no bar on a code's or grant's row")

    async def live(self, account: A, at: datetime | None = None) -> int:
        """The account's tokens the cap counts at `at`."""
        async with self.harness.store.transaction() as tx:
            locked = await tx.lock_account(account)
            assert locked is not None
            return await tx.count_toward_cap(
                account,
                fingerprint=locked.fingerprint,
                now=at or self.epoch,
                idle_cutoff=(at or self.epoch) - LIFETIMES.idle,
                except_client=None,
            )


# A test's failure names what it expected, so a broken store's test (tests/db) can match it.
def issued[G](outcome: Issued[G] | OAuthRefusal[G]) -> Issued[G]:
    assert isinstance(outcome, Issued), f"expected a grant, got {outcome!r}"
    return outcome


def refused[G](outcome: Issued[G] | OAuthRefusal[G], reason: str) -> OAuthRefusal[G]:
    expected = f"expected refusal {reason!r}, got {outcome!r}"
    assert isinstance(outcome, OAuthRefusal), expected
    assert (outcome.error, outcome.reason) == (INVALID_GRANT, reason), expected
    return outcome


def _world[A, G](harness: Harness[A, G]) -> World[A, G]:
    grants = Grants(
        store=harness.store,
        audience=AUDIENCE,
        access_prefix="cta_",
        refresh_prefix="ctr_",
        lifetimes=LIFETIMES,
    )
    return World(harness=harness, grants=grants)


def conformance(body: Callable[..., Coroutine[Any, Any, None]]) -> Callable[..., None]:
    """A suite test from an async body taking a World and its parameters: sync, with the
    signature pytest reads (`self`, the consumer's `harness` fixture, then the parameters)."""
    params = list(inspect.signature(body).parameters.values())[1:]

    def test(self: object, harness: HarnessFactory[Any, Any], **kwargs: Any) -> None:
        run(harness, lambda opened: body(_world(opened), **kwargs))

    kind = inspect.Parameter.POSITIONAL_OR_KEYWORD
    leading = [inspect.Parameter("self", kind), inspect.Parameter("harness", kind)]
    setattr(test, "__signature__", inspect.Signature([*leading, *params]))
    test.__name__ = body.__name__
    test.__qualname__ = body.__qualname__
    test.__doc__ = body.__doc__
    return test


class StoreConformance:
    """The suite. Subclass it as `Test<App>Store` with a `harness` fixture."""

    # ---------------------------------------------------------------- codes (PD-0020)

    @conformance
    @staticmethod
    async def test_a_code_exchanges_once_for_a_grant(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = issued(await w.exchange(await w.code(account, label="Mine"), at=w.at(seconds=119)))
        assert (grant.grant.label, grant.grant.scope) == ("Mine", SCOPE)
        assert grant.expires_in == 3600
        token = await w.authenticate(grant, w.at(seconds=120))
        assert token is not None
        assert (token.account, token.id, token.label, token.client_id) == (
            account,
            grant.grant.id,
            "Mine",
            client(),
        )

    @conformance
    @staticmethod
    async def test_a_reused_code_revokes_the_grant_it_minted(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        code = await w.code(account)
        grant = issued(await w.exchange(code))
        reuse = refused(await w.exchange(code, at=w.at(seconds=1)), "code reuse")
        assert (reuse.known_grant, reuse.token_id) == (True, grant.grant.id)
        assert await w.authenticate(grant, w.at(seconds=2)) is None
        refused(await w.refresh(grant.refresh_token, at=w.at(seconds=2)), "revoked grant")

    @pytest.mark.parametrize(
        ("wrong", "reason"),
        [
            ({"client_id": client(2)}, "client_id is not the code's"),
            (
                {"redirect_uri": "https://agent.example.test/other"},
                "redirect_uri is not the code's",
            ),
            ({"resource": "https://mcp.example.test/other"}, "resource is not the MCP URL"),
            ({"code_verifier": "x" * 43}, "PKCE mismatch"),
        ],
    )
    @conformance
    @staticmethod
    async def test_a_code_bound_to_other_values_is_refused_and_spent(
        w: World[Any, Any], wrong: dict[str, str], reason: str
    ) -> None:
        """One attempt: the refusal spends the code, mints nothing, and a retry with the right
        values is reuse."""
        account = await w.harness.create_account()
        code = await w.code(account)
        outcome = await w.exchange(code, wrong=wrong)
        assert isinstance(outcome, OAuthRefusal) and outcome.reason == reason, outcome
        assert await w.live(account) == 0
        retry = refused(await w.exchange(code, at=w.at(seconds=1)), "code reuse")
        assert retry.token_id is None
        assert await w.live(account) == 0

    @pytest.mark.parametrize("cause", ["credential", "inactive", "disallowed", "cap", "label"])
    @conformance
    @staticmethod
    async def test_every_refusal_after_the_claim_spends_the_code(
        w: World[Any, Any], cause: str
    ) -> None:
        account = await w.harness.create_account()
        code = await w.code(account, label="Wanted")
        reason = await _break_exchange(w, account, cause)
        refused(await w.exchange(code, at=w.at(seconds=1)), reason)
        refused(await w.exchange(code, at=w.at(seconds=2)), "code reuse")

    @pytest.mark.parametrize(
        ("after", "reason"), [(120, "expired code"), (121, "expired code"), (None, "unknown code")]
    )
    @conformance
    @staticmethod
    async def test_an_expired_or_unknown_code_is_refused(
        w: World[Any, Any], after: int | None, reason: str
    ) -> None:
        account = await w.harness.create_account()
        code = await w.code(account) if after is not None else "an-unknown-code"
        refused(await w.exchange(code, at=w.at(seconds=after or 0)), reason)
        assert await w.live(account) == 0

    @conformance
    @staticmethod
    async def test_two_racing_exchanges_mint_one_grant_and_revoke_it(w: World[Any, Any]) -> None:
        """The second waits on the first's lock, then finds the code used and revokes the
        grant the first minted (RFC 6749 4.1.2)."""
        account = await w.harness.create_account()
        code = await w.code(account)
        held, pause = w.pausing("claim_code")
        raced = await race(
            w.harness,
            pause,
            w.exchange(code, grants=held),
            lambda: w.exchange(code, at=w.at(seconds=1)),
        )
        grant = issued(raced.first)
        assert refused(raced.second, "code reuse").token_id == grant.grant.id
        assert await w.authenticate(grant, w.at(seconds=2)) is None
        assert raced.waited, NEVER_WAITED

    @pytest.mark.parametrize("held_after", ["find_code", "lock_account"])
    @conformance
    @staticmethod
    async def test_an_exchange_racing_account_deletion_does_not_deadlock(
        w: World[Any, Any], held_after: str
    ) -> None:
        """PD-0020: the exchange locks the account, then the code, as the app's own deletion
        does. Held after its unlocked read, the deletion runs through and the exchange finds
        nothing; held under the account's lock, the deletion waits for the grant, then takes
        it with the account. A store that locks the code first deadlocks here."""
        account = await w.harness.create_account()
        code = await w.code(account)
        held, pause = w.pausing(held_after)
        raced = await race(
            w.harness,
            pause,
            w.exchange(code, grants=held),
            lambda: w.harness.delete_account(account),
        )
        if held_after == "find_code":
            refused(raced.first, "unknown code")
        else:
            assert await w.authenticate(issued(raced.first), w.at(seconds=1)) is None
            assert raced.waited, NEVER_WAITED

    @conformance
    @staticmethod
    async def test_codes_a_day_past_expiry_are_pruned(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        old = await w.code(account, n=1)
        recent = await w.code(account, n=2, at=w.at(hours=1))
        await w.code(account, n=3, at=w.at(days=1, seconds=121))  # prunes what expired a day ago
        refused(await w.exchange(old, n=1, at=w.at(days=1, seconds=122)), "unknown code")
        refused(await w.exchange(recent, n=2, at=w.at(days=1, seconds=122)), "expired code")

    @conformance
    @staticmethod
    async def test_a_prune_skips_a_code_another_transaction_holds(w: World[Any, Any]) -> None:
        """A prune never waits (store.py): a code another transaction holds (here an exchange's
        claim, in production an account deletion's cascade) is left for the next prune. A plain
        DELETE waits on it, and deadlocks with a deletion when each holds a row the other wants."""
        account, other = await w.harness.create_account(), await w.harness.create_account()
        code = await w.code(account)
        held, pause = w.pausing("claim_code")
        raced = await race(
            w.harness,
            pause,
            w.exchange(code, grants=held),
            lambda: w.consent(other, at=w.at(days=2)),  # its prune's cutoff passes the held code
        )
        issued(raced.first)
        assert isinstance(raced.second, str), raced.second
        assert not raced.waited, "a prune waited on a code another transaction holds"

    # ---------------------------------------------------------------- rotation (PD-0021)

    @conformance
    @staticmethod
    async def test_a_refresh_rotates_both_secrets_and_the_old_access_dies(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        first = await w.connect(account)
        second = issued(await w.refresh(first.refresh_token, at=w.at(minutes=5)))
        assert second.grant.id == first.grant.id
        assert {second.access_token, second.refresh_token}.isdisjoint(
            {first.access_token, first.refresh_token}
        )
        assert await w.authenticate(first, w.at(minutes=6)) is None
        assert await w.authenticate(second, w.at(minutes=6)) is not None
        assert (
            await w.authenticate(second, w.at(minutes=65)) is None
        )  # the new hour, from the refresh

    @pytest.mark.parametrize("back", [1, 2])
    @conformance
    @staticmethod
    async def test_any_retired_generation_revokes_the_grant(w: World[Any, Any], back: int) -> None:
        """No grace, and the whole family is kept: generation N-2 revokes as N-1 does
        (closet#1295)."""
        account = await w.harness.create_account()
        generations = [await w.connect(account)]
        for minute in (1, 2):
            generations.append(
                issued(await w.refresh(generations[-1].refresh_token, at=w.at(minutes=minute)))
            )
        reuse = refused(
            await w.refresh(generations[-1 - back].refresh_token, at=w.at(minutes=3)),
            "refresh reuse",
        )
        assert reuse.token_id == generations[0].grant.id
        newest = generations[-1]
        refused(await w.refresh(newest.refresh_token, at=w.at(minutes=4)), "revoked grant")
        assert await w.authenticate(newest, w.at(minutes=4)) is None

    @conformance
    @staticmethod
    async def test_two_racing_refreshes_refuse_the_loser_and_revoke_the_grant(
        w: World[Any, Any],
    ) -> None:
        """The loser's UPDATE waits on the winner's row, then matches nothing (Postgres
        rechecks the hash on the committed row) and finds the hash retired: reuse. A race
        cannot be told from a replay, so the grant is revoked."""
        account = await w.harness.create_account()
        grant = await w.connect(account)
        held, pause = w.pausing("rotate")
        raced = await race(
            w.harness,
            pause,
            w.refresh(grant.refresh_token, at=w.at(minutes=1), grants=held),
            lambda: w.refresh(grant.refresh_token, at=w.at(minutes=1)),
        )
        winner = issued(raced.first)
        assert refused(raced.second, "refresh reuse").token_id == grant.grant.id
        assert await w.authenticate(winner, w.at(minutes=2)) is None
        refused(await w.refresh(winner.refresh_token, at=w.at(minutes=2)), "revoked grant")
        assert raced.waited, NEVER_WAITED

    @conformance
    @staticmethod
    async def test_a_refresh_racing_account_deletion_does_not_deadlock(w: World[Any, Any]) -> None:
        """Held after its UPDATE, the refresh holds the grant's row; the deletion holds the
        account and waits on that row. What the refresh writes next (the retired hash) must not
        lock the account, foreign-key checks included, or the two deadlock (store.py)."""
        account = await w.harness.create_account()
        grant = await w.connect(account)
        held, pause = w.pausing("rotate")
        raced = await race(
            w.harness,
            pause,
            w.refresh(grant.refresh_token, at=w.at(minutes=1), grants=held),
            lambda: w.harness.delete_account(account),
        )
        assert await w.authenticate(issued(raced.first), w.at(minutes=2)) is None
        assert raced.waited, NEVER_WAITED

    @conformance
    @staticmethod
    async def test_another_clients_refresh_is_refused_and_the_grant_kept(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account, n=1)
        refused(
            await w.refresh(grant.refresh_token, n=2, at=w.at(minutes=1)), "another client's grant"
        )
        issued(await w.refresh(grant.refresh_token, n=1, at=w.at(minutes=2)))

    @pytest.mark.parametrize(
        ("state", "reason"),
        [
            ("revoked", "revoked grant"),
            ("idle", "idle grant"),
            ("unknown", "unknown refresh token"),
        ],
    )
    @conformance
    @staticmethod
    async def test_a_refresh_of_a_revoked_idle_or_unknown_grant_is_invalid_grant(
        w: World[Any, Any], state: str, reason: str
    ) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        token, at = grant.refresh_token, w.at(minutes=1)
        if state == "revoked":
            assert await w.grants.revoke(grant.grant.id, w.at(seconds=30), reason="by hand")
        elif state == "idle":
            at = w.at(days=90)
        else:
            token = w.grants.refresh_prefix + "unknown"
        refused(await w.refresh(token, at=at), reason)

    @conformance
    @staticmethod
    async def test_a_revoked_grants_retired_family_is_pruned_a_day_on(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account, n=1)
        issued(await w.refresh(grant.refresh_token, at=w.at(minutes=1)))
        assert await w.grants.revoke(grant.grant.id, w.at(minutes=2), reason="by hand")
        await w.connect(account, n=2, at=w.at(hours=23))  # an exchange prunes; too soon
        refused(await w.refresh(grant.refresh_token, at=w.at(hours=23)), "refresh reuse")
        await w.connect(account, n=3, at=w.at(days=1, minutes=3))
        refused(
            await w.refresh(grant.refresh_token, at=w.at(days=1, minutes=3)),
            "unknown refresh token",
        )

    # ---------------------------------------------------------------- the cap (PD-0019)

    @conformance
    @staticmethod
    async def test_the_cap_at_its_limit_and_a_reconnect_from_the_same_client(
        w: World[Any, Any],
    ) -> None:
        """Below the limit a new client connects; at it, a new client is refused at consent and
        at the exchange; a reconnect from a connected client replaces its grant, at the limit
        too (its own grant is not counted), leaving one live grant from it."""
        account = await w.harness.create_account()
        limit = LIFETIMES.max_live
        grants = [await w.connect(account, n=n) for n in range(1, limit)]
        replaced = await w.connect(account, n=1, at=w.at(minutes=1))
        assert await w.authenticate(grants[0], w.at(minutes=1)) is None
        assert await w.live(account) == limit - 1
        late = await w.code(account, n=limit + 1, at=w.at(minutes=1))  # written below the limit
        await w.connect(account, n=limit, at=w.at(minutes=2))
        assert await w.live(account) == limit
        full = await w.consent(account, n=limit + 2, at=w.at(minutes=2))
        assert full == ConsentRefused(TOKENS_FULL)
        refused(await w.exchange(late, n=limit + 1, at=w.at(minutes=2)), "tokens full")
        again = await w.connect(account, n=1, at=w.at(minutes=4))
        assert await w.authenticate(replaced, w.at(minutes=4)) is None
        assert await w.authenticate(again, w.at(minutes=4)) is not None
        assert await w.live(account) == limit

    @conformance
    @staticmethod
    async def test_a_label_another_token_holds_refuses_the_reconnect_and_keeps_the_old_grant(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        old = await w.connect(account, n=1, label="First")
        code = await w.code(account, n=1, label="Taken", at=w.at(minutes=1))
        await w.connect(account, n=2, label="Taken", at=w.at(minutes=1))
        assert await w.consent(account, n=1, label="Taken", at=w.at(minutes=2)) == ConsentRefused(
            LABEL_IN_USE
        )
        refused(await w.exchange(code, n=1, at=w.at(minutes=2)), "label taken")
        assert await w.authenticate(old, w.at(minutes=3)) is not None

    @conformance
    @staticmethod
    async def test_racing_mints_never_pass_the_cap(w: World[Any, Any]) -> None:
        """The account's lock holds the count true until the insert: the second exchange waits
        on it, then counts the first's grant."""
        account = await w.harness.create_account()
        limit = LIFETIMES.max_live
        for n in range(1, limit):
            await w.connect(account, n=n)
        first_code = await w.code(account, n=limit)
        second_code = await w.code(account, n=limit + 1)
        held, pause = w.pausing("count_toward_cap")
        raced = await race(
            w.harness,
            pause,
            w.exchange(first_code, n=limit, grants=held),
            lambda: w.exchange(second_code, n=limit + 1),
        )
        issued(raced.first)
        refused(raced.second, "tokens full")
        assert await w.live(account) == limit
        assert raced.waited, NEVER_WAITED

    # ---------------------------------------------------------------- idle (PD-0021)

    @conformance
    @staticmethod
    async def test_an_idle_grant_is_refused_and_not_counted(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        limit = LIFETIMES.max_live
        grants = [await w.connect(account, n=n) for n in range(1, limit + 1)]
        idle = w.at(days=90)
        assert await w.live(account, w.at(days=89)) == limit
        assert await w.live(account, idle) == 0
        refused(await w.refresh(grants[0].refresh_token, at=idle), "idle grant")
        await w.connect(account, n=limit + 1, at=idle)

    @conformance
    @staticmethod
    async def test_use_keeps_a_grant_from_idling(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        assert await w.authenticate(grant, w.at(minutes=30)) is not None
        issued(await w.refresh(grant.refresh_token, at=w.at(days=90, minutes=29)))

    # ---------------------------------------------------------------- the credential (PD-0019)

    @conformance
    @staticmethod
    async def test_a_credential_change_revokes_every_token_at_its_next_use(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        one = await w.connect(account, n=1)
        two = await w.connect(account, n=2)
        await w.harness.change_credential(account)
        assert await w.authenticate(one, w.at(minutes=1)) is None
        refused(await w.refresh(two.refresh_token, at=w.at(minutes=2)), "revoked grant")

    @conformance
    @staticmethod
    async def test_a_refresh_on_a_changed_credential_revokes_its_grant(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        await w.harness.change_credential(account)
        assert refused(
            await w.refresh(grant.refresh_token, at=w.at(minutes=1)), "credential changed"
        ).known_grant
        assert await w.authenticate(grant, w.at(minutes=1)) is None
        assert await w.live(account, w.at(minutes=1)) == 0

    @conformance
    @staticmethod
    async def test_tokens_of_an_old_credential_do_not_count(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        for n in range(1, LIFETIMES.max_live + 1):
            await w.connect(account, n=n)
        await w.harness.change_credential(account)
        assert await w.live(account) == 0
        await w.connect(account, n=LIFETIMES.max_live + 1, at=w.at(minutes=1))

    @conformance
    @staticmethod
    async def test_a_grant_the_app_no_longer_allows_is_revoked_at_its_refresh(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        await w.disallow(account)
        assert refused(
            await w.refresh(grant.refresh_token, at=w.at(minutes=1)), NOT_ALLOWED
        ).known_grant
        refused(await w.refresh(grant.refresh_token, at=w.at(minutes=2)), "refresh reuse")
        assert await w.live(account, w.at(minutes=2)) == 0

    @conformance
    @staticmethod
    async def test_a_bearer_token_the_app_no_longer_allows_is_refused(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        await w.disallow(account)
        assert await w.authenticate(grant, w.at(minutes=1)) is None, "a disallowed row's token"

    @conformance
    @staticmethod
    async def test_a_deactivated_accounts_refresh_revokes_the_grant(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        await w.harness.deactivate(account)
        assert await w.authenticate(grant, w.at(minutes=1)) is None
        refused(await w.refresh(grant.refresh_token, at=w.at(minutes=1)), "account inactive")
        refused(await w.refresh(grant.refresh_token, at=w.at(minutes=2)), "refresh reuse")

    @pytest.mark.parametrize("held_after", ["touch", "find_token"])
    @conformance
    @staticmethod
    async def test_a_bearer_check_racing_account_deletion_does_not_deadlock(
        w: World[Any, Any], held_after: str
    ) -> None:
        """Held after its touch, the check holds the token's row and the deletion waits on it.
        Held after its read with the credential changed, the check goes on to lock the account
        (the old credential's tokens are revoked under it): the read must have locked nothing,
        so the deletion runs through and the check finds the account gone."""
        account = await w.harness.create_account()
        grant = await w.connect(account)
        if held_after == "find_token":
            await w.harness.change_credential(account)
        held, pause = w.pausing(held_after)
        checked = World(w.harness, held, w.epoch)
        raced = await race(
            w.harness,
            pause,
            checked.authenticate(grant, w.at(minutes=1)),
            lambda: w.harness.delete_account(account),
        )
        assert (raced.first is not None) == (held_after == "touch"), raced.first
        assert await w.authenticate(grant, w.at(minutes=2)) is None
        if held_after == "touch":
            assert raced.waited, NEVER_WAITED

    # ---------------------------------------------------------------- static tokens (PD-0019)

    @conformance
    @staticmethod
    async def test_a_static_token_counts_toward_the_cap_until_it_expires(
        w: World[Any, Any],
    ) -> None:
        """A static token is counted, by a reconnect's count too (it has no client to be
        excepted); expired, it is neither counted nor accepted."""
        account = await w.harness.create_account()
        limit = LIFETIMES.max_live
        for n in range(1, limit):
            await w.connect(account, n=n)
        late = await w.code(account, n=limit)  # written below the limit
        static = await w.static(account, expires_at=w.at(hours=1))
        refused(await w.exchange(late, n=limit, at=w.at(minutes=1)), "tokens full")
        assert await w.consent(account, n=limit + 1, at=w.at(minutes=1)) == ConsentRefused(
            TOKENS_FULL
        )
        assert await w.authenticate(static, w.at(minutes=59)) is not None
        assert await w.authenticate(static, w.at(hours=1)) is None
        assert await w.live(account, w.at(hours=1)) == limit - 1
        await w.connect(account, n=limit + 1, at=w.at(hours=1))

    @conformance
    @staticmethod
    async def test_a_static_token_never_idles_and_ends_with_the_credential(
        w: World[Any, Any],
    ) -> None:
        """Its label is held until a use after the credential change revokes it."""
        account = await w.harness.create_account()
        static = await w.static(account, label="Shell")
        late = w.at(days=365)
        assert await w.authenticate(static, late) is not None
        assert await w.live(account, late) == 1
        assert await w.consent(account, label="Shell", at=late) == ConsentRefused(LABEL_IN_USE)
        assert await w.mint_static(account, label="Shell", at=late) == ConsentRefused(LABEL_IN_USE)
        await w.harness.change_credential(account)
        assert await w.live(account, late) == 0
        assert await w.authenticate(static, late) is None
        await w.static(account, label="Shell", at=late)

    @conformance
    @staticmethod
    async def test_a_static_mint_racing_an_exchange_stays_within_the_cap(
        w: World[Any, Any],
    ) -> None:
        account = await w.harness.create_account()
        limit = LIFETIMES.max_live
        for n in range(1, limit):
            await w.connect(account, n=n)
        code = await w.code(account, n=limit)
        held, pause = w.pausing("count_toward_cap")
        raced = await race(
            w.harness,
            pause,
            w.exchange(code, n=limit, grants=held),
            lambda: w.mint_static(account),
        )
        issued(raced.first)
        assert raced.second == ConsentRefused(TOKENS_FULL), raced.second
        assert await w.live(account) == limit
        assert raced.waited, NEVER_WAITED

    # ---------------------------------------------------------------- lifetimes and the clock

    @conformance
    @staticmethod
    async def test_an_access_token_lasts_an_hour(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        assert await w.authenticate(grant, w.at(seconds=3599)) is not None
        assert await w.authenticate(grant, w.at(seconds=3600)) is None

    @pytest.mark.parametrize("epoch", [PAST_EPOCH, EPOCH], ids=["2001", "2101"])
    @conformance
    @staticmethod
    async def test_the_store_takes_time_from_the_clock_not_the_database(
        w: World[Any, Any], epoch: datetime
    ) -> None:
        """A grant's whole life at a clock decades from the database's: the claim, the access
        hour, the touch, the idle cutoff and both prunes compare the times they are given. The
        past epoch catches a `> now()` that should pass; the future one a stamp of `now()`."""
        w = w.at_epoch(epoch)
        account = await w.harness.create_account()
        first = await w.code(account, n=1)
        grant = issued(await w.exchange(first, n=1, at=w.at(minutes=1)))  # the claim's expiry
        assert await w.authenticate(grant, w.at(minutes=60)) is not None  # access hour; touch
        assert await w.authenticate(grant, w.at(minutes=61)) is None
        await w.code(account, n=2, at=w.at(days=1, minutes=3))  # prunes the first code
        refused(await w.exchange(first, n=1, at=w.at(days=1, minutes=3)), "unknown code")
        # Idle from the touch at minute 60, not the exchange at minute 1.
        rotated = issued(await w.refresh(grant.refresh_token, at=w.at(days=90, minutes=59)))
        revoked_at = w.at(days=91)
        assert await w.grants.revoke(rotated.grant.id, revoked_at, reason="by hand")
        await w.connect(
            account, n=3, at=revoked_at + timedelta(days=1, seconds=1)
        )  # prunes the family
        refused(
            await w.refresh(grant.refresh_token, at=w.at(days=92, minutes=1)),
            "unknown refresh token",
        )

    @conformance
    @staticmethod
    async def test_revoking_a_grant_ends_access_and_refresh(w: World[Any, Any]) -> None:
        account = await w.harness.create_account()
        grant = await w.connect(account)
        assert await w.grants.revoke(grant.grant.id, w.at(minutes=1), reason="by hand")
        assert not await w.grants.revoke(grant.grant.id, w.at(minutes=1), reason="by hand")
        assert await w.authenticate(grant, w.at(minutes=1)) is None
        refused(await w.refresh(grant.refresh_token, at=w.at(minutes=1)), "revoked grant")


async def _break_exchange[A, G](w: World[A, G], account: A, cause: str) -> str:
    """Make the claimed code's exchange refuse for `cause`; the refusal's reason."""
    if cause == "credential":
        await w.harness.change_credential(account)
        return "credential changed since consent"
    if cause == "inactive":
        await w.harness.deactivate(account)
        return "account inactive"
    if cause == "disallowed":
        await w.disallow(account)
        return NOT_ALLOWED
    if cause == "cap":
        for n in range(2, LIFETIMES.max_live + 2):
            await w.connect(account, n=n)
        return "tokens full"
    await w.connect(account, n=2, label="Wanted")
    return "label taken"
