"""The store an app gives the OAuth grants (grants.Grants): the rows and the statements, typed.

The rules split in two (decisions 2026-12-22, store Protocol). The ORDER of the statements, the
checks between them and what each refusal revokes are code, written once in grants.py. What one
statement must hold on its own is SQL, each app's, and the conformance suite proves it against
the app's real Postgres (mcp_core.testing.conformance):
- `lock_account` locks the account row (`FOR UPDATE`) until the transaction ends. Every
  exchange, consent and mint of one account serialises on it, so a cap counted under it holds
  at the insert. It is taken BEFORE any code or token row of the account, which is account
  deletion's order (PD-0020): an `ON DELETE CASCADE` locks the account row, then its children.
- `rotate`, `retire`, `revoke`, `touch` and `find_token` never lock the account row, foreign-key
  checks included (a retired hash's FK to the account takes `FOR KEY SHARE` on it): they hold a
  token row, and an account deletion holds the account while it waits on that row, a deadlock.
- `rotate` is ONE conditional UPDATE keyed by the hash, whose WHERE names only the row's own
  columns: Postgres rechecks those on the row a racing transaction committed, so the loser
  matches nothing (a join or `id IN (subquery)` is not rechecked).
- `claim_code` is one conditional UPDATE (unused and `expires_at > now`), so a used or expired
  code changes nothing. Two claims of one code are serialised by the account lock taken before
  it (and again by the UPDATE's recheck of `used_at`): the suite can fail only a store that
  loses both.
- `retire` keeps every generation a grant rotated away from, not only the last (closet#1295).
- `count_toward_cap` counts the account's live tokens (static ones too): not revoked, not
  expired, not idle (a grant whose last use is `idle_cutoff` or older; a static token never
  idles), of the account's current credential, and without `except_client`'s grant, which a
  reconnect replaces.
- `replace_grant` revokes the client's unrevoked grants of the account and inserts the new one
  in a savepoint: a label another token holds undoes both and answers None.
- `code_allowed`, `Rotated.allowed` and `Token.allowed` are the app's own bar on the ROW (kitchen:
  the account still a member of the space the code or grant was made in), read without a lock. An
  app with no such bar answers True.
- A prune never waits: it deletes only the rows it can lock now (`DELETE ... WHERE key IN
  (SELECT key ... FOR UPDATE SKIP LOCKED)`). A plain DELETE waits on a row an account deletion
  holds, and deadlocks with it when each holds a row the other wants.
- Time is a parameter, never the database's `now()`: the clock-shifted gate tiers move only the
  process clock, and a test's clock is not the database's.

Every op runs on the transaction's own connection, one after another (never gathered on one Tx).
Account (A) and grant (G) ids are the app's types, opaque here: compared only for equality.
"""

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol


@dataclass(frozen=True)
class Lifetimes:
    """PD-0019..0021's numbers; an app may shorten one, a test shrinks the cap."""

    access: timedelta = timedelta(hours=1)
    idle: timedelta = timedelta(days=90)
    # RFC 6749 4.1.2 recommends at most ten minutes; the client exchanges at once.
    code: timedelta = timedelta(seconds=120)
    # last_used_at is written at most this often per token: one UPDATE a minute for a busy agent.
    touch_every: timedelta = timedelta(seconds=60)
    # How long an expired code, or a revoked grant's retired refresh hashes, are kept.
    prune_after: timedelta = timedelta(days=1)
    # Live tokens per account (PD-0019): stops a loop of consents from piling up credentials.
    max_live: int = 20


@dataclass(frozen=True)
class Account:
    """The account row as `lock_account` read it, under its lock. `fingerprint` is the app's
    opaque stamp of the credential (a password hash's digest, an SSO credential's epoch): a new
    one ends every code and token stamped with the old. `active` is False for an account that
    may no longer hold a grant (deactivated, or past any bar of the app's own)."""

    fingerprint: str
    active: bool


@dataclass(frozen=True)
class Code[A]:
    """A code row, read without a lock to learn whose account to lock."""

    account: A
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    fingerprint: str


@dataclass(frozen=True)
class NewCode[A]:
    """An approved consent's code. The app's own columns a grant inherits (kitchen's space) are
    the store's to fill in `insert_code` and copy in `replace_grant`."""

    code_hash: str
    account: A
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    label: str
    scope: str  # the granted scope words, space-separated
    fingerprint: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class NewStatic[A]:
    """A static token (no client, no refresh, no access hour): it lives until `expires_at` (None:
    until revoked) and never idles. The app's own columns (kitchen's space) are the store's."""

    token_hash: str
    account: A
    label: str
    scope: str
    fingerprint: str
    created_at: datetime
    expires_at: datetime | None


@dataclass(frozen=True)
class Spent[G]:
    """A code a claim found already used, and the grant it minted (None: its exchange refused)."""

    grant: G | None


@dataclass(frozen=True)
class NewGrant[A]:
    """The grant a claimed code mints: label and scope are the code's (`code_hash`), copied by
    the store with its own columns."""

    code_hash: str
    account: A
    client_id: str
    token_hash: str
    refresh_hash: str
    fingerprint: str
    created_at: datetime
    access_expires_at: datetime


@dataclass(frozen=True)
class GrantRow[G]:
    id: G
    scope: str
    label: str


@dataclass(frozen=True)
class Rotation:
    """One refresh's UPDATE: for the grant whose live refresh hash is `presented_hash`, of
    `client_id`, not revoked and not idle at `now`, set the new hashes and access expiry and
    stamp `last_used_at = now`."""

    presented_hash: str
    client_id: str
    token_hash: str
    refresh_hash: str
    access_expires_at: datetime
    now: datetime
    idle_cutoff: datetime


@dataclass(frozen=True)
class Rotated[G]:
    """The rotated grant, with its stamp and its account as they are after the UPDATE, and
    whether the app's bar still allows its row (`allowed`, store.py)."""

    grant: GrantRow[G]
    fingerprint: str
    account: Account
    allowed: bool


@dataclass(frozen=True)
class RefreshHolder[G]:
    """The grant whose live refresh hash a rotation did not take, to say why."""

    id: G
    client_id: str
    revoked: bool
    last_seen: datetime  # last_used_at, else created_at


@dataclass(frozen=True)
class Token[A, G]:
    """A token in force, as `find_token` read it: not revoked, not expired, its access hour not
    past; with its account's current state and whether the app's bar still allows its row,
    which grants.authenticate judges."""

    id: G
    account: A
    label: str
    scope: str
    client_id: str | None  # None: a static token
    fingerprint: str
    last_seen: datetime
    holder: Account
    allowed: bool


class Tx[A, G](Protocol):
    """One transaction's statements; each is one round trip of the app's SQL."""

    async def find_code(self, code_hash: str) -> Code[A] | None: ...

    async def lock_account(self, account: A) -> Account | None:
        """`SELECT ... FOR UPDATE` of the account row; None when it is gone."""
        ...

    async def claim_code(self, code_hash: str, now: datetime) -> bool:
        """Set used_at where unused and `expires_at > now`; whether one row changed."""
        ...

    async def code_allowed(self, code_hash: str) -> bool:
        """Whether the app's own bar still allows the code's row (store.py); True for an app
        with none."""
        ...

    async def spent_code(self, code_hash: str) -> Spent[G] | None:
        """The code if used (with the grant it minted), else None."""
        ...

    async def record_grant(self, code_hash: str, grant: G) -> None: ...

    async def insert_code(self, code: NewCode[A]) -> None: ...

    async def prune_codes(self, expired_before: datetime) -> int:
        """Delete the codes that expired before `expired_before` and no transaction holds."""
        ...

    async def count_toward_cap(
        self,
        account: A,
        *,
        fingerprint: str,
        now: datetime,
        idle_cutoff: datetime,
        except_client: str | None,
    ) -> int: ...

    async def label_held(self, account: A, label: str, *, except_client: str | None) -> bool:
        """Whether an unrevoked token of the account (expired ones too) holds `label`, but
        `except_client`'s grant."""
        ...

    async def replace_grant(self, grant: NewGrant[A]) -> GrantRow[G] | None: ...

    async def insert_static(self, token: NewStatic[A]) -> GrantRow[G]: ...

    async def rotate(self, rotation: Rotation) -> Rotated[G] | None: ...

    async def retire(self, presented_hash: str, grant: G, now: datetime) -> None: ...

    async def retired_owner(self, presented_hash: str) -> G | None:
        """The grant a retired refresh hash belonged to, any generation."""
        ...

    async def grant_by_refresh(self, presented_hash: str) -> RefreshHolder[G] | None: ...

    async def revoke(self, grant: G, now: datetime) -> bool:
        """Set revoked_at where unrevoked; whether it was."""
        ...

    async def revoke_other_fingerprints(self, account: A, fingerprint: str, now: datetime) -> int:
        """Revoke the account's unrevoked tokens stamped with another fingerprint; how many."""
        ...

    async def find_token(self, token_hash: str, now: datetime) -> Token[A, G] | None: ...

    async def touch(self, token: G, now: datetime, stale_before: datetime) -> None:
        """Set last_used_at = now where it is null or older than `stale_before`."""
        ...

    async def prune_retired(self, revoked_before: datetime) -> int:
        """Delete the retired refresh hashes of grants revoked before `revoked_before` that no
        transaction holds."""
        ...


class Store[A, G](Protocol):
    def transaction(self) -> AbstractAsyncContextManager[Tx[A, G]]:
        """A connection of its own (a pool's) and one database transaction on it: committed on
        a clean exit, rolled back on an exception. Refusals are values, so a refused exchange
        commits its claim (PD-0020)."""
        ...
