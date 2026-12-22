"""Each race, lock-order, bar, cap and clock test of the suite can fail, and fails for its own
reason: a store that breaks the rule it proves fails THAT test's assertion (`match`), not some
other one first. Each variant is the reference store with one statement (or one table) written
the wrong way, the way a reviewer has seen it written (kitchen's and closet's reviews)."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from functools import partial
from typing import Any

import pytest

from mcp_core.store import Account, Code, Rotated, Rotation, Token
from mcp_core.testing.conformance import EPOCH, PAST_EPOCH, StoreConformance

from reference_store import RETIRED, ReferenceTx, create_schema, opened

DEADLOCK = "deadlock detected"
WAITED_PRUNE = "a prune waited on a code another transaction holds"

# The retired family without its primary key: a rotation two refreshes both took would otherwise
# fail on the duplicate hash, not on the suite's "refresh reuse".
RETIRED_UNKEYED = """
CREATE TABLE oauth_retired_refresh (
    refresh_hash text NOT NULL,
    token_id bigint NOT NULL REFERENCES agent_token (id) ON DELETE CASCADE,
    retired_at timestamptz NOT NULL
);
"""
# The retired family keyed to the account as well: its foreign-key check locks the account row
# (FOR KEY SHARE) after the rotation locked the token row.
RETIRED_UNDER_THE_ACCOUNT = """
CREATE TABLE oauth_retired_refresh (
    refresh_hash text PRIMARY KEY,
    token_id bigint NOT NULL REFERENCES agent_token (id) ON DELETE CASCADE,
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    retired_at timestamptz NOT NULL
);
"""
_ROTATED = "UPDATE agent_token SET token_hash = %(token)s, refresh_hash = %(refresh)s,"
_ROTATED += " access_expires_at = %(access_expires)s, last_used_at = %(now)s"


class LocksTheCodeFirst(ReferenceTx):
    """Kitchen's order before its pre_delete lock: the code row locked before the account."""

    async def find_code(self, code_hash: str) -> Code[int] | None:
        row = await self._one(
            "SELECT account_id, client_id, redirect_uri, code_challenge, resource, fingerprint"
            " FROM oauth_code WHERE code_hash = %s FOR UPDATE",
            (code_hash,),
        )
        return None if row is None else Code(*row)


class ReadsThenUpdatesTheRotation(ReferenceTx):
    """Finds the row by its refresh hash, then updates it by id: the recheck sees only the id."""

    async def rotate(self, rotation: Rotation) -> Rotated[int] | None:
        found = await self._one(
            "SELECT id FROM agent_token WHERE refresh_hash = %s", (rotation.presented_hash,)
        )
        if found is None:
            return None
        row = await self._one(
            f"{_ROTATED} WHERE id = %(id)s AND client_id = %(client)s AND revoked_at IS NULL"
            " RETURNING id, scope, label, fingerprint",
            {**_params(rotation), "id": found[0]},
        )
        return None if row is None else await self._rotated(row)


class RotatesThroughASubquery(ReferenceTx):
    """`id IN (subquery)`, the shape an ORM writes for a filter over a join: Postgres's recheck
    after a racing rotation does not re-run the subquery (kitchen's GOTCHA)."""

    async def rotate(self, rotation: Rotation) -> Rotated[int] | None:
        row = await self._one(
            f"{_ROTATED} WHERE id IN (SELECT id FROM agent_token"
            " WHERE refresh_hash = %(presented)s AND client_id = %(client)s"
            " AND revoked_at IS NULL) RETURNING id, scope, label, fingerprint",
            _params(rotation),
        )
        return None if row is None else await self._rotated(row)


class LocksNoAccount(ReferenceTx):
    """Reads the account without `FOR UPDATE`, so nothing serialises one account's writers."""

    async def lock_account(self, account: int) -> Account | None:
        row = await self._one("SELECT fingerprint, active FROM account WHERE id = %s", (account,))
        return None if row is None else Account(*row)


class LocksNoAccountAndClaimsByReading(LocksNoAccount):
    """...and claims the code by reading used_at, then updating it unconditionally. Either fault
    alone is caught by the other's serialisation (store.py, claim_code)."""

    async def claim_code(self, code_hash: str, now: datetime) -> bool:
        row = await self._one(
            "SELECT 1 FROM oauth_code WHERE code_hash = %s AND used_at IS NULL AND expires_at > %s",
            (code_hash, now),
        )
        if row is None:
            return False
        await self.conn.execute(
            "UPDATE oauth_code SET used_at = %s WHERE code_hash = %s", (now, code_hash)
        )
        return True


class KeepsOnlyThePreviousHash(ReferenceTx):
    """One previous hash per grant, not the family (closet#1295)."""

    async def retire(self, presented_hash: str, grant: int, now: datetime) -> None:
        await self.conn.execute("DELETE FROM oauth_retired_refresh WHERE token_id = %s", (grant,))
        await super().retire(presented_hash, grant, now)


class ReadsTheDatabaseClock(ReferenceTx):
    """Compares and stamps with Postgres's now() instead of the times it is given."""

    async def claim_code(self, code_hash: str, now: datetime) -> bool:
        claimed = await self._count(
            "UPDATE oauth_code SET used_at = now()"
            " WHERE code_hash = %s AND used_at IS NULL AND expires_at > now()",
            (code_hash,),
        )
        return claimed == 1

    async def touch(self, token: int, now: datetime, stale_before: datetime) -> None:
        await self.conn.execute(
            "UPDATE agent_token SET last_used_at = now() WHERE id = %s"
            " AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')",
            (token,),
        )


class IgnoresTheBar(ReferenceTx):
    """Answers every row allowed: an app that forgot its bar (kitchen's membership)."""

    async def code_allowed(self, code_hash: str) -> bool:
        return True

    async def _rotated(self, row: tuple[Any, ...]) -> Rotated[int]:
        return replace(await super()._rotated(row), allowed=True)

    async def find_token(self, token_hash: str, now: datetime) -> Token[int, int] | None:
        token = await super().find_token(token_hash, now)
        return None if token is None else replace(token, allowed=True)


class CountsNoStaticToken(ReferenceTx):
    """Counts only OAuth grants toward the cap (Codex's finding on #7)."""

    async def count_toward_cap(
        self,
        account: int,
        *,
        fingerprint: str,
        now: datetime,
        idle_cutoff: datetime,
        except_client: str | None,
    ) -> int:
        row = await self._one(
            "SELECT count(*) FROM agent_token WHERE account_id = %(account)s"
            " AND fingerprint = %(fingerprint)s AND client_id IS NOT NULL"
            " AND revoked_at IS NULL AND COALESCE(last_used_at, created_at) > %(idle_cutoff)s"
            " AND (%(except)s::text IS NULL OR client_id <> %(except)s)",
            {
                "account": account,
                "fingerprint": fingerprint,
                "idle_cutoff": idle_cutoff,
                "except": except_client,
            },
        )
        assert row is not None
        return row[0]


class RetiresUnderTheAccount(ReferenceTx):
    """Writes the retired hash with its account (RETIRED_UNDER_THE_ACCOUNT): after the rotation
    holds the token row, the FK check locks the account, against deletion's order."""

    async def retire(self, presented_hash: str, grant: int, now: datetime) -> None:
        await self.conn.execute(
            "INSERT INTO oauth_retired_refresh (refresh_hash, token_id, account_id, retired_at)"
            " SELECT %s, id, account_id, %s FROM agent_token WHERE id = %s",
            (presented_hash, now, grant),
        )


class LocksTheTokenItFinds(ReferenceTx):
    """`select_for_update().get(...)` on the bearer's token: the old credential's path then locks
    the account after the token row."""

    async def find_token(self, token_hash: str, now: datetime) -> Token[int, int] | None:
        await self._one("SELECT 1 FROM agent_token WHERE token_hash = %s FOR UPDATE", (token_hash,))
        return await super().find_token(token_hash, now)


class PrunesByWaiting(ReferenceTx):
    """A plain DELETE: it waits on a code another transaction holds."""

    async def prune_codes(self, expired_before: datetime) -> int:
        return await self._count("DELETE FROM oauth_code WHERE expires_at < %s", (expired_before,))


def _params(rotation: Rotation) -> dict[str, Any]:
    return {
        "presented": rotation.presented_hash,
        "client": rotation.client_id,
        "token": rotation.token_hash,
        "refresh": rotation.refresh_hash,
        "access_expires": rotation.access_expires_at,
        "now": rotation.now,
    }


@dataclass(frozen=True)
class Broken:
    """A broken Tx, the suite test it must fail with its parameters, the failure's text, and the
    retired family's table the variant needs."""

    tx: type[ReferenceTx]
    test: Callable[..., None]
    params: dict[str, Any]
    fails: str
    retired: str = RETIRED


SUITE = StoreConformance()
REFRESH_RACE = SUITE.test_two_racing_refreshes_refuse_the_loser_and_revoke_the_grant
CLOCK = SUITE.test_the_store_takes_time_from_the_clock_not_the_database

CASES = {
    "code-locked-first": Broken(
        LocksTheCodeFirst,
        SUITE.test_an_exchange_racing_account_deletion_does_not_deadlock,
        {"held_after": "find_code"},
        DEADLOCK,
    ),
    "rotation-read-then-updated": Broken(
        ReadsThenUpdatesTheRotation,
        REFRESH_RACE,
        {},
        "expected refusal 'refresh reuse'",
        RETIRED_UNKEYED,
    ),
    "rotation-through-a-subquery": Broken(
        RotatesThroughASubquery,
        REFRESH_RACE,
        {},
        "expected refusal 'refresh reuse'",
        RETIRED_UNKEYED,
    ),
    "claim-unserialised": Broken(
        LocksNoAccountAndClaimsByReading,
        SUITE.test_two_racing_exchanges_mint_one_grant_and_revoke_it,
        {},
        "expected refusal 'code reuse'",
    ),
    "no-account-lock": Broken(
        LocksNoAccount,
        SUITE.test_racing_mints_never_pass_the_cap,
        {},
        "expected refusal 'tokens full'",
    ),
    "previous-hash-only": Broken(
        KeepsOnlyThePreviousHash,
        SUITE.test_any_retired_generation_revokes_the_grant,
        {"back": 2},
        "expected refusal 'refresh reuse'",
    ),
    # The past epoch catches the claim's comparison, the future one the touch's stamp.
    "database-clock-2001": Broken(
        ReadsTheDatabaseClock, CLOCK, {"epoch": PAST_EPOCH}, "expected a grant, got .*expired code"
    ),
    "database-clock-2101": Broken(
        ReadsTheDatabaseClock, CLOCK, {"epoch": EPOCH}, "expected a grant, got .*idle grant"
    ),
    "bar-ignored-at-exchange": Broken(
        IgnoresTheBar,
        SUITE.test_every_refusal_after_the_claim_spends_the_code,
        {"cause": "disallowed"},
        "expected refusal 'no longer allowed'",
    ),
    "bar-ignored-at-refresh": Broken(
        IgnoresTheBar,
        SUITE.test_a_grant_the_app_no_longer_allows_is_revoked_at_its_refresh,
        {},
        "expected refusal 'no longer allowed'",
    ),
    "bar-ignored-at-bearer": Broken(
        IgnoresTheBar,
        SUITE.test_a_bearer_token_the_app_no_longer_allows_is_refused,
        {},
        "a disallowed row's token",
    ),
    "static-not-counted": Broken(
        CountsNoStaticToken,
        SUITE.test_a_static_token_counts_toward_the_cap_until_it_expires,
        {},
        "expected refusal 'tokens full'",
    ),
    "retired-under-the-account": Broken(
        RetiresUnderTheAccount,
        SUITE.test_a_refresh_racing_account_deletion_does_not_deadlock,
        {},
        DEADLOCK,
        RETIRED_UNDER_THE_ACCOUNT,
    ),
    "bearer-token-locked": Broken(
        LocksTheTokenItFinds,
        SUITE.test_a_bearer_check_racing_account_deletion_does_not_deadlock,
        {"held_after": "find_token"},
        DEADLOCK,
    ),
    "prune-waits": Broken(
        PrunesByWaiting, SUITE.test_a_prune_skips_a_code_another_transaction_holds, {}, WAITED_PRUNE
    ),
}


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
def test_a_store_that_breaks_a_rule_fails_its_test(database_url: str, case: Broken) -> None:
    namespace = "broken"
    asyncio.run(create_schema(database_url, namespace, case.retired))
    with pytest.raises(AssertionError, match=case.fails):
        case.test(partial(opened, database_url, case.tx, namespace), **case.params)
