"""What a consumer gives the conformance suite, and the barrier that races two transactions.

A consumer's `harness` fixture returns a `HarnessFactory`: an async context manager the suite
opens INSIDE its own event loop (each test is sync and runs `asyncio.run`), so a pool or engine
the harness opens belongs to that loop, and the suite needs no pytest-asyncio or anyio. Opening
it gives a clean database: no account, code or token from another test.

Races are real: two transactions on two connections. `Pause` holds the first open, its locks
taken, right after one store operation returns; the second starts; `race` polls the database's
lock waiters (`LOCK_WAITERS_SQL`, yielding with `asyncio.sleep(0)`, never a fixed sleep) until
the second is waiting on a lock or done, and only then releases the first. A race that must
contend asserts that the second waited, so it cannot pass with the two never meeting. A
deadlock surfaces as Postgres's 40P01 on one side within its deadlock_timeout; a hang is cut by
`GUARD_SECONDS` around the whole test.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from mcp_core.store import (
    Account,
    Code,
    GrantRow,
    NewCode,
    NewGrant,
    RefreshHolder,
    Rotated,
    Rotation,
    Spent,
    Store,
    Token,
    Tx,
)

# Each test's bound: a deadlock is detected in about a second, so only a hang reaches it.
GUARD_SECONDS = 15

# The sessions of this database waiting on a lock. Needs the role to see other sessions'
# wait_event_type: the same role as the store's connections, or pg_read_all_stats.
LOCK_WAITERS_SQL = (
    "SELECT count(*) FROM pg_stat_activity "
    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
)


class Harness[A, G](Protocol):
    """The store under test and the app's own account operations, each its own transaction."""

    @property
    def store(self) -> Store[A, G]: ...

    async def create_account(self) -> A:
        """A new active account with a credential (a fingerprint)."""
        ...

    async def change_credential(self, account: A) -> None:
        """A new password or SSO credential: the account's fingerprint changes."""
        ...

    async def deactivate(self, account: A) -> None: ...

    async def delete_account(self, account: A) -> None:
        """The app's REAL account deletion, the path production runs: the suite races it
        against an exchange to prove the two lock in one order."""
        ...

    async def lock_waiters(self) -> int:
        """`LOCK_WAITERS_SQL`'s count, on a connection of its own."""
        ...


type HarnessFactory[A, G] = Callable[[], AbstractAsyncContextManager[Harness[A, G]]]


def run[A, G](
    factory: HarnessFactory[A, G], body: Callable[[Harness[A, G]], Awaitable[None]]
) -> None:
    """One test: open the harness in a fresh event loop, run the body, all under the guard."""

    async def main() -> None:
        async with asyncio.timeout(GUARD_SECONDS), factory() as harness:
            await body(harness)

    asyncio.run(main())


@dataclass
class Pause:
    """Holds the transaction open after the first call of `op` returns, until released."""

    op: str
    reached: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)

    async def after[R](self, op: str, result: R) -> R:
        if op == self.op and not self.reached.is_set():
            self.reached.set()
            await self.release.wait()
        return result


async def race[R1, R2](
    harness: Harness[Any, Any],
    pause: Pause,
    first: Coroutine[Any, Any, R1],
    second: Callable[[], Coroutine[Any, Any, R2]],
    *,
    must_wait: bool = True,
) -> tuple[R1, R2]:
    """Run `first` until `pause` holds it, start `second`, wait until it waits on a lock (or
    finishes), release `first`, and return both outcomes. An exception on either side (a
    deadlock's 40P01 included) fails the test."""
    held = asyncio.create_task(first)
    await _until_reached(pause, held)
    other = asyncio.create_task(second())
    try:
        waited = await _waiting_or_done(harness, other)
    finally:
        pause.release.set()
        outcomes = await asyncio.gather(held, other, return_exceptions=True)
    if must_wait:
        assert waited, "the second transaction never waited on the first's lock"
    return _settled(outcomes[0], "first"), _settled(outcomes[1], "second")


async def _until_reached(pause: Pause, held: asyncio.Task[Any]) -> None:
    reached = asyncio.create_task(pause.reached.wait())
    await asyncio.wait({reached, held}, return_when=asyncio.FIRST_COMPLETED)
    if not pause.reached.is_set():
        reached.cancel()
        outcome = held.exception() or held.result()
        raise AssertionError(f"the first transaction ended before its {pause.op}: {outcome!r}")


async def _waiting_or_done(harness: Harness[Any, Any], task: asyncio.Task[Any]) -> bool:
    while not task.done():
        if await harness.lock_waiters() >= 1:
            return True
        await asyncio.sleep(0)
    return False


def _settled[R](outcome: R | BaseException, side: str) -> R:
    if isinstance(outcome, BaseException):
        raise AssertionError(f"the {side} transaction raised {outcome!r}") from outcome
    return outcome


@dataclass(frozen=True)
class PausingStore[A, G]:
    """`store` whose transactions stop after `pause.op`, once."""

    store: Store[A, G]
    pause: Pause

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Tx[A, G]]:
        async with self.store.transaction() as tx:
            yield PausingTx(tx, self.pause)


@dataclass(frozen=True)
class PausingTx[A, G]:
    """Every Tx op delegated; `pause.after` runs on each result."""

    tx: Tx[A, G]
    pause: Pause

    async def find_code(self, code_hash: str) -> Code[A] | None:
        return await self.pause.after("find_code", await self.tx.find_code(code_hash))

    async def lock_account(self, account: A) -> Account | None:
        return await self.pause.after("lock_account", await self.tx.lock_account(account))

    async def claim_code(self, code_hash: str, now: datetime) -> bool:
        return await self.pause.after("claim_code", await self.tx.claim_code(code_hash, now))

    async def spent_code(self, code_hash: str) -> Spent[G] | None:
        return await self.pause.after("spent_code", await self.tx.spent_code(code_hash))

    async def record_grant(self, code_hash: str, grant: G) -> None:
        await self.pause.after("record_grant", await self.tx.record_grant(code_hash, grant))

    async def insert_code(self, code: NewCode[A]) -> None:
        await self.pause.after("insert_code", await self.tx.insert_code(code))

    async def prune_codes(self, expired_before: datetime) -> int:
        return await self.pause.after("prune_codes", await self.tx.prune_codes(expired_before))

    async def count_toward_cap(
        self,
        account: A,
        *,
        fingerprint: str,
        now: datetime,
        idle_cutoff: datetime,
        except_client: str | None,
    ) -> int:
        counted = await self.tx.count_toward_cap(
            account,
            fingerprint=fingerprint,
            now=now,
            idle_cutoff=idle_cutoff,
            except_client=except_client,
        )
        return await self.pause.after("count_toward_cap", counted)

    async def label_held(self, account: A, label: str, *, except_client: str | None) -> bool:
        held = await self.tx.label_held(account, label, except_client=except_client)
        return await self.pause.after("label_held", held)

    async def replace_grant(self, grant: NewGrant[A]) -> GrantRow[G] | None:
        return await self.pause.after("replace_grant", await self.tx.replace_grant(grant))

    async def rotate(self, rotation: Rotation) -> Rotated[G] | None:
        return await self.pause.after("rotate", await self.tx.rotate(rotation))

    async def retire(self, presented_hash: str, grant: G, now: datetime) -> None:
        await self.pause.after("retire", await self.tx.retire(presented_hash, grant, now))

    async def retired_owner(self, presented_hash: str) -> G | None:
        return await self.pause.after("retired_owner", await self.tx.retired_owner(presented_hash))

    async def grant_by_refresh(self, presented_hash: str) -> RefreshHolder[G] | None:
        holder = await self.tx.grant_by_refresh(presented_hash)
        return await self.pause.after("grant_by_refresh", holder)

    async def revoke(self, grant: G, now: datetime) -> bool:
        return await self.pause.after("revoke", await self.tx.revoke(grant, now))

    async def revoke_other_fingerprints(self, account: A, fingerprint: str, now: datetime) -> int:
        revoked = await self.tx.revoke_other_fingerprints(account, fingerprint, now)
        return await self.pause.after("revoke_other_fingerprints", revoked)

    async def find_token(self, token_hash: str, now: datetime) -> Token[A, G] | None:
        return await self.pause.after("find_token", await self.tx.find_token(token_hash, now))

    async def touch(self, token: G, now: datetime, stale_before: datetime) -> None:
        await self.pause.after("touch", await self.tx.touch(token, now, stale_before))

    async def prune_retired(self, revoked_before: datetime) -> int:
        return await self.pause.after("prune_retired", await self.tx.prune_retired(revoked_before))
