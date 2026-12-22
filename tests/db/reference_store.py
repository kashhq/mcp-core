"""The reference store: plain SQL on psycopg 3 (async), the worked example of store.py's rules
and the conformance suite's proof here (test_reference_store.py). A consumer writes its own
against its own schema; this one is never shipped.

Its account deletion is one `DELETE FROM account`: the foreign keys cascade, so the account row
is locked first, then its codes and tokens, the order grants.py takes them in.

Its bar on a row (store.py) is a team, kitchen's space by another name: a code and a token carry
the team the account was in at consent, and are allowed while the account is still a member.
Each harness runs in a Postgres schema of its own (`namespace`), so a broken store may change a
table (test_broken_stores.py) without touching the reference's.
"""

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg
from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

from mcp_core.store import (
    Account,
    Code,
    GrantRow,
    NewCode,
    NewGrant,
    NewStatic,
    RefreshHolder,
    Rotated,
    Rotation,
    Spent,
    Token,
    Tx,
)
from mcp_core.testing.harness import LOCK_WAITERS_SQL

# The retired family: its own statement, so a broken store can swap it (test_broken_stores.py).
RETIRED = """
CREATE TABLE oauth_retired_refresh (
    refresh_hash text PRIMARY KEY,
    token_id bigint NOT NULL REFERENCES agent_token (id) ON DELETE CASCADE,
    retired_at timestamptz NOT NULL
);
"""
SCHEMA = """
CREATE TABLE account (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    team text NOT NULL
);
CREATE TABLE membership (
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    team text NOT NULL,
    PRIMARY KEY (account_id, team)
);
CREATE TABLE agent_token (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    team text NOT NULL,
    label text NOT NULL,
    scope text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    fingerprint text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    revoked_at timestamptz,
    last_used_at timestamptz,
    client_id text,
    access_expires_at timestamptz,
    refresh_hash text UNIQUE,
    -- A grant's three OAuth columns are all set or none (PD-0019).
    CHECK ((client_id IS NULL) = (access_expires_at IS NULL)
       AND (client_id IS NULL) = (refresh_hash IS NULL))
);
-- One live token per label per account; a revoked label may be taken again.
CREATE UNIQUE INDEX agent_token_label ON agent_token (account_id, label) WHERE revoked_at IS NULL;
CREATE TABLE oauth_code (
    code_hash text PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    resource text NOT NULL,
    team text NOT NULL,
    label text NOT NULL,
    scope text NOT NULL,
    fingerprint text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    token_id bigint REFERENCES agent_token (id) ON DELETE SET NULL
);
CREATE INDEX oauth_code_expires ON oauth_code (expires_at);
"""
TABLES = "account, membership, agent_token, oauth_code, oauth_retired_refresh"

# A token the cap counts, beside the account and fingerprint: live (not revoked, not expired),
# not idle (a static token never idles), and not `except`'s grant when one is named.
_COUNTED = """
    revoked_at IS NULL
    AND (expires_at IS NULL OR expires_at > %(now)s)
    AND (client_id IS NULL OR COALESCE(last_used_at, created_at) > %(idle_cutoff)s)
    AND (%(except)s::text IS NULL OR client_id IS DISTINCT FROM %(except)s)
"""


# Whether the bar allows a row (alias `row`, with account_id and team): its account is still a
# member of its team. A plain read: it never locks the account (store.py).
def _allowed(row: str) -> str:
    return (
        f"EXISTS (SELECT 1 FROM membership m WHERE m.account_id = {row}.account_id"
        f" AND m.team = {row}.team)"
    )


@dataclass(frozen=True)
class ReferenceTx:
    """Tx[int, int] on one connection inside its transaction."""

    conn: AsyncConnection[Any]

    async def _one(
        self, sql: str, params: dict[str, Any] | tuple[Any, ...]
    ) -> tuple[Any, ...] | None:
        cursor = await self.conn.execute(sql, params)
        return await cursor.fetchone()

    async def _count(self, sql: str, params: dict[str, Any] | tuple[Any, ...]) -> int:
        cursor = await self.conn.execute(sql, params)
        return cursor.rowcount

    async def find_code(self, code_hash: str) -> Code[int] | None:
        row = await self._one(
            "SELECT account_id, client_id, redirect_uri, code_challenge, resource, fingerprint"
            " FROM oauth_code WHERE code_hash = %s",
            (code_hash,),
        )
        return None if row is None else Code(*row)

    async def lock_account(self, account: int) -> Account | None:
        row = await self._one(
            "SELECT fingerprint, active FROM account WHERE id = %s FOR UPDATE", (account,)
        )
        return None if row is None else Account(*row)

    async def claim_code(self, code_hash: str, now: datetime) -> bool:
        claimed = await self._count(
            "UPDATE oauth_code SET used_at = %(now)s"
            " WHERE code_hash = %(hash)s AND used_at IS NULL AND expires_at > %(now)s",
            {"hash": code_hash, "now": now},
        )
        return claimed == 1

    async def code_allowed(self, code_hash: str) -> bool:
        row = await self._one(
            f"SELECT {_allowed('c')} FROM oauth_code c WHERE c.code_hash = %s", (code_hash,)
        )
        assert row is not None
        return row[0]

    async def spent_code(self, code_hash: str) -> Spent[int] | None:
        row = await self._one(
            "SELECT token_id FROM oauth_code WHERE code_hash = %s AND used_at IS NOT NULL",
            (code_hash,),
        )
        return None if row is None else Spent(row[0])

    async def record_grant(self, code_hash: str, grant: int) -> None:
        await self.conn.execute(
            "UPDATE oauth_code SET token_id = %s WHERE code_hash = %s", (grant, code_hash)
        )

    async def insert_code(self, code: NewCode[int]) -> None:
        # The team is the app's own column: the account's at consent.
        await self.conn.execute(
            "INSERT INTO oauth_code (code_hash, account_id, client_id, redirect_uri,"
            " code_challenge, resource, team, label, scope, fingerprint, created_at, expires_at)"
            " SELECT %s, id, %s, %s, %s, %s, team, %s, %s, %s, %s, %s FROM account WHERE id = %s",
            (
                code.code_hash,
                code.client_id,
                code.redirect_uri,
                code.code_challenge,
                code.resource,
                code.label,
                code.scope,
                code.fingerprint,
                code.created_at,
                code.expires_at,
                code.account,
            ),
        )

    async def prune_codes(self, expired_before: datetime) -> int:
        # SKIP LOCKED: a code an exchange or an account deletion holds waits for the next prune.
        return await self._count(
            "DELETE FROM oauth_code WHERE code_hash IN (SELECT code_hash FROM oauth_code"
            " WHERE expires_at < %s FOR UPDATE SKIP LOCKED)",
            (expired_before,),
        )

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
            f"SELECT count(*) FROM agent_token WHERE account_id = %(account)s"
            f" AND fingerprint = %(fingerprint)s AND {_COUNTED}",
            {
                "account": account,
                "fingerprint": fingerprint,
                "now": now,
                "idle_cutoff": idle_cutoff,
                "except": except_client,
            },
        )
        assert row is not None
        return row[0]

    async def label_held(self, account: int, label: str, *, except_client: str | None) -> bool:
        row = await self._one(
            "SELECT EXISTS (SELECT 1 FROM agent_token WHERE account_id = %(account)s"
            " AND label = %(label)s AND revoked_at IS NULL"
            " AND (%(except)s::text IS NULL OR client_id IS DISTINCT FROM %(except)s))",
            {"account": account, "label": label, "except": except_client},
        )
        assert row is not None
        return row[0]

    async def replace_grant(self, grant: NewGrant[int]) -> GrantRow[int] | None:
        try:
            async with self.conn.transaction():  # a savepoint: a taken label undoes both
                return await self._replaced(grant)
        except psycopg.errors.UniqueViolation:
            return None

    async def _replaced(self, grant: NewGrant[int]) -> GrantRow[int]:
        params = {
            "account": grant.account,
            "client": grant.client_id,
            "now": grant.created_at,
            "code": grant.code_hash,
            "token": grant.token_hash,
            "refresh": grant.refresh_hash,
            "fingerprint": grant.fingerprint,
            "access_expires": grant.access_expires_at,
        }
        await self.conn.execute(
            "UPDATE agent_token SET revoked_at = %(now)s"
            " WHERE account_id = %(account)s AND client_id = %(client)s AND revoked_at IS NULL",
            params,
        )
        row = await self._one(
            "INSERT INTO agent_token (account_id, team, label, scope, token_hash, fingerprint,"
            " created_at, client_id, access_expires_at, refresh_hash)"
            " SELECT account_id, team, label, scope, %(token)s, %(fingerprint)s, %(now)s,"
            " %(client)s, %(access_expires)s, %(refresh)s FROM oauth_code"
            " WHERE code_hash = %(code)s RETURNING id, scope, label",
            params,
        )
        assert row is not None
        return GrantRow(*row)

    async def insert_static(self, token: NewStatic[int]) -> GrantRow[int]:
        row = await self._one(
            "INSERT INTO agent_token (account_id, team, label, scope, token_hash, fingerprint,"
            " created_at, expires_at)"
            " SELECT id, team, %s, %s, %s, %s, %s, %s FROM account WHERE id = %s"
            " RETURNING id, scope, label",
            (
                token.label,
                token.scope,
                token.token_hash,
                token.fingerprint,
                token.created_at,
                token.expires_at,
                token.account,
            ),
        )
        assert row is not None
        return GrantRow(*row)

    async def rotate(self, rotation: Rotation) -> Rotated[int] | None:
        # Only the row's own columns in the WHERE: Postgres rechecks them on the row a racing
        # rotation committed, so the loser matches nothing (store.py).
        row = await self._one(
            "UPDATE agent_token SET token_hash = %(token)s, refresh_hash = %(refresh)s,"
            " access_expires_at = %(access_expires)s, last_used_at = %(now)s"
            " WHERE refresh_hash = %(presented)s AND client_id = %(client)s AND revoked_at IS NULL"
            " AND (expires_at IS NULL OR expires_at > %(now)s)"
            " AND COALESCE(last_used_at, created_at) > %(idle_cutoff)s"
            " RETURNING id, scope, label, fingerprint",
            _rotation_params(rotation),
        )
        return None if row is None else await self._rotated(row)

    async def _rotated(self, row: tuple[Any, ...]) -> Rotated[int]:
        """The rotated row's account and bar, read after the UPDATE and without a lock."""
        grant_id, scope, label, fingerprint = row
        holder = await self._one(
            f"SELECT a.fingerprint, a.active, {_allowed('t')}"
            " FROM agent_token t JOIN account a ON a.id = t.account_id WHERE t.id = %s",
            (grant_id,),
        )
        assert holder is not None
        *account, allowed = holder
        return Rotated(GrantRow(grant_id, scope, label), fingerprint, Account(*account), allowed)

    async def retire(self, presented_hash: str, grant: int, now: datetime) -> None:
        await self.conn.execute(
            "INSERT INTO oauth_retired_refresh (refresh_hash, token_id, retired_at)"
            " VALUES (%s, %s, %s)",
            (presented_hash, grant, now),
        )

    async def retired_owner(self, presented_hash: str) -> int | None:
        row = await self._one(
            "SELECT token_id FROM oauth_retired_refresh WHERE refresh_hash = %s", (presented_hash,)
        )
        return None if row is None else row[0]

    async def grant_by_refresh(self, presented_hash: str) -> RefreshHolder[int] | None:
        row = await self._one(
            "SELECT id, client_id, revoked_at IS NOT NULL, COALESCE(last_used_at, created_at)"
            " FROM agent_token WHERE refresh_hash = %s",
            (presented_hash,),
        )
        return None if row is None else RefreshHolder(*row)

    async def revoke(self, grant: int, now: datetime) -> bool:
        revoked = await self._count(
            "UPDATE agent_token SET revoked_at = %s WHERE id = %s AND revoked_at IS NULL",
            (now, grant),
        )
        return revoked == 1

    async def revoke_other_fingerprints(self, account: int, fingerprint: str, now: datetime) -> int:
        return await self._count(
            "UPDATE agent_token SET revoked_at = %s"
            " WHERE account_id = %s AND revoked_at IS NULL AND fingerprint <> %s",
            (now, account, fingerprint),
        )

    async def find_token(self, token_hash: str, now: datetime) -> Token[int, int] | None:
        row = await self._one(
            "SELECT t.id, t.account_id, t.label, t.scope, t.client_id, t.fingerprint,"
            f" COALESCE(t.last_used_at, t.created_at), a.fingerprint, a.active, {_allowed('t')}"
            " FROM agent_token t JOIN account a ON a.id = t.account_id"
            " WHERE t.token_hash = %(hash)s AND t.revoked_at IS NULL"
            " AND (t.expires_at IS NULL OR t.expires_at > %(now)s)"
            " AND (t.access_expires_at IS NULL OR t.access_expires_at > %(now)s)",
            {"hash": token_hash, "now": now},
        )
        if row is None:
            return None
        *token, holder_fingerprint, active, allowed = row
        return Token(*token, holder=Account(holder_fingerprint, active), allowed=allowed)

    async def touch(self, token: int, now: datetime, stale_before: datetime) -> None:
        await self.conn.execute(
            "UPDATE agent_token SET last_used_at = %(now)s"
            " WHERE id = %(id)s AND (last_used_at IS NULL OR last_used_at < %(stale)s)",
            {"id": token, "now": now, "stale": stale_before},
        )

    async def prune_retired(self, revoked_before: datetime) -> int:
        return await self._count(
            "DELETE FROM oauth_retired_refresh WHERE refresh_hash IN (SELECT r.refresh_hash"
            " FROM oauth_retired_refresh r JOIN agent_token t ON t.id = r.token_id"
            " WHERE t.revoked_at < %s FOR UPDATE OF r SKIP LOCKED)",
            (revoked_before,),
        )


def _rotation_params(rotation: Rotation) -> dict[str, Any]:
    return {
        "presented": rotation.presented_hash,
        "client": rotation.client_id,
        "token": rotation.token_hash,
        "refresh": rotation.refresh_hash,
        "access_expires": rotation.access_expires_at,
        "now": rotation.now,
        "idle_cutoff": rotation.idle_cutoff,
    }


@dataclass(frozen=True)
class ReferenceStore:
    """Store[int, int]: each transaction a pooled connection of its own. `tx` is the Tx class,
    which test_broken_stores.py swaps for a broken one."""

    pool: AsyncConnectionPool[AsyncConnection[Any]]
    tx: type[ReferenceTx] = ReferenceTx

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Tx[int, int]]:
        async with self.pool.connection() as conn, conn.transaction():
            yield self.tx(conn)


@dataclass(frozen=True)
class ReferenceHarness:
    """Harness[int, int]: the app's account operations, each its own transaction."""

    store: ReferenceStore

    async def _run(self, sql: str, params: tuple[Any, ...]) -> tuple[Any, ...] | None:
        async with self.store.pool.connection() as conn:
            cursor = await conn.execute(sql, params)
            return await cursor.fetchone() if cursor.description else None

    async def create_account(self) -> int:
        team = secrets.token_hex(4)
        row = await self._run(
            "WITH a AS (INSERT INTO account (fingerprint, team) VALUES (%s, %s) RETURNING id)"
            " INSERT INTO membership (account_id, team) SELECT id, %s FROM a RETURNING account_id",
            (_fingerprint(), team, team),
        )
        assert row is not None
        return row[0]

    async def change_credential(self, account: int) -> None:
        await self._run(
            "UPDATE account SET fingerprint = %s WHERE id = %s", (_fingerprint(), account)
        )

    async def deactivate(self, account: int) -> None:
        await self._run("UPDATE account SET active = false WHERE id = %s", (account,))

    async def disallow(self, account: int) -> bool:
        await self._run("DELETE FROM membership WHERE account_id = %s", (account,))
        return True

    async def delete_account(self, account: int) -> None:
        await self._run("DELETE FROM account WHERE id = %s", (account,))

    async def lock_waiters(self) -> int:
        row = await self._run(LOCK_WAITERS_SQL, ())
        assert row is not None
        return row[0]


def _fingerprint() -> str:
    return secrets.token_hex(8)


REFERENCE = "reference"


async def create_schema(url: str, namespace: str = REFERENCE, retired: str = RETIRED) -> None:
    """The tables, made afresh in `namespace` (a Postgres schema); `retired` is the retired
    family's table."""
    async with await AsyncConnection.connect(url, autocommit=True) as conn:
        await conn.execute(f"DROP SCHEMA IF EXISTS {namespace} CASCADE")
        await conn.execute(f"CREATE SCHEMA {namespace}")
        await conn.execute(f"SET search_path TO {namespace}")
        await conn.execute(SCHEMA + retired)


@asynccontextmanager
async def opened(
    url: str, tx: type[ReferenceTx] = ReferenceTx, namespace: str = REFERENCE
) -> AsyncIterator[ReferenceHarness]:
    """A harness on the emptied tables of `namespace`, its pool closed after."""
    options = {"options": f"-c search_path={namespace}"}
    async with AsyncConnectionPool(url, min_size=1, max_size=6, open=False, kwargs=options) as pool:
        async with pool.connection() as conn:
            await conn.execute(f"TRUNCATE {TABLES} RESTART IDENTITY")
        yield ReferenceHarness(ReferenceStore(pool, tx))
