"""Each race, lock-order and clock test of the suite can fail: a store that breaks the rule it
proves fails it. Each variant is the reference store with one statement written the wrong way,
the way a reviewer has seen it written (kitchen's and closet's reviews)."""

from collections.abc import Callable
from datetime import datetime
from functools import partial
from typing import Any

import pytest

from mcp_core.store import Account, Code, Rotated, Rotation
from mcp_core.testing.conformance import EPOCH, PAST_EPOCH, StoreConformance

from reference_store import ReferenceTx, opened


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
            "UPDATE agent_token SET token_hash = %(token)s, refresh_hash = %(refresh)s,"
            " access_expires_at = %(access_expires)s, last_used_at = %(now)s"
            " WHERE id = %(id)s AND client_id = %(client)s AND revoked_at IS NULL"
            " RETURNING id, scope, label, fingerprint, account_id",
            {**_params(rotation), "id": found[0]},
        )
        return None if row is None else await self._rotated(row)


class RotatesThroughASubquery(ReferenceTx):
    """`id IN (subquery)`, the shape an ORM writes for a filter over a join: Postgres's recheck
    after a racing rotation does not re-run the subquery (kitchen's GOTCHA)."""

    async def rotate(self, rotation: Rotation) -> Rotated[int] | None:
        row = await self._one(
            "UPDATE agent_token SET token_hash = %(token)s, refresh_hash = %(refresh)s,"
            " access_expires_at = %(access_expires)s, last_used_at = %(now)s"
            " WHERE id IN (SELECT id FROM agent_token WHERE refresh_hash = %(presented)s"
            " AND client_id = %(client)s AND revoked_at IS NULL)"
            " RETURNING id, scope, label, fingerprint, account_id",
            _params(rotation),
        )
        return None if row is None else await self._rotated(row)


class LocksNoAccount(ReferenceTx):
    """Reads the account without `FOR UPDATE`, so nothing serialises one account's writers."""

    async def lock_account(self, account: int) -> Account | None:
        row = await self._one("SELECT fingerprint, active FROM account WHERE id = %s", (account,))
        return None if row is None else Account(*row)


class LocksNoAccountAndClaimsByReading(LocksNoAccount):
    """...and claims the code by reading used_at, then updating it unconditionally."""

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


def _params(rotation: Rotation) -> dict[str, Any]:
    return {
        "presented": rotation.presented_hash,
        "client": rotation.client_id,
        "token": rotation.token_hash,
        "refresh": rotation.refresh_hash,
        "access_expires": rotation.access_expires_at,
        "now": rotation.now,
    }


SUITE = StoreConformance()

# The broken Tx, the suite test it must fail, and that test's parameters.
CASES = [
    pytest.param(
        LocksTheCodeFirst,
        SUITE.test_an_exchange_racing_account_deletion_does_not_deadlock,
        {"held_after": "find_code"},
        id="code-locked-first",
    ),
    pytest.param(
        ReadsThenUpdatesTheRotation,
        SUITE.test_two_racing_refreshes_refuse_the_loser_and_revoke_the_grant,
        {},
        id="rotation-read-then-updated",
    ),
    pytest.param(
        RotatesThroughASubquery,
        SUITE.test_two_racing_refreshes_refuse_the_loser_and_revoke_the_grant,
        {},
        id="rotation-through-a-subquery",
    ),
    pytest.param(
        LocksNoAccountAndClaimsByReading,
        SUITE.test_two_racing_exchanges_mint_one_grant_and_revoke_it,
        {},
        id="claim-unserialised",
    ),
    pytest.param(
        LocksNoAccount, SUITE.test_racing_mints_never_pass_the_cap, {}, id="no-account-lock"
    ),
    pytest.param(
        KeepsOnlyThePreviousHash,
        SUITE.test_any_retired_generation_revokes_the_grant,
        {"back": 2},
        id="previous-hash-only",
    ),
    # The past epoch catches the claim's comparison, the future one the touch's stamp.
    pytest.param(
        ReadsTheDatabaseClock,
        SUITE.test_the_store_takes_time_from_the_clock_not_the_database,
        {"epoch": PAST_EPOCH},
        id="database-clock-2001",
    ),
    pytest.param(
        ReadsTheDatabaseClock,
        SUITE.test_the_store_takes_time_from_the_clock_not_the_database,
        {"epoch": EPOCH},
        id="database-clock-2101",
    ),
]


@pytest.mark.parametrize(("broken", "test", "params"), CASES)
def test_a_store_that_breaks_a_rule_fails_its_test(
    database_url: str, broken: type[ReferenceTx], test: Callable[..., None], params: dict[str, Any]
) -> None:
    with pytest.raises(AssertionError):
        test(partial(opened, database_url, broken), **params)
