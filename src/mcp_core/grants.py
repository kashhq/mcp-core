"""OAuth's grants over an app's store (store.Store): the consent's code, the code's exchange, the
refresh, a bearer token's check and a revoke, each in its fixed order (PD-0019..PD-0022). The
order and the checks are here, once; each statement is the store's SQL, which the conformance
suite holds to its rules (mcp_core.testing.conformance; decisions 2026-12-22, store Protocol).

Lock order, everywhere: the account row (`Tx.lock_account`), then its code and token rows.
Account deletion takes them so (an `ON DELETE CASCADE` locks the account row, then its
children), so an exchange racing a deletion waits, never deadlocks (PD-0020). Prunes run in
transactions of their own: a prune holding other accounts' code rows under this account's lock
would deadlock against their deletion.

Every refusal is a value (errors.OAuthRefusal), never an exception: the exchange's transaction
commits the code's claim whatever refuses after it (PD-0020: one attempt).

Secrets: an access or refresh token is the app's prefix + 32 random bytes (url-safe base64), a
code 32 random bytes; the store keeps only their sha256. With 256 random bits a plain hash is
enough: a slow hash defends guessable secrets.

Logged (`mcp_core`): `oauth code issued` or `refused`, `oauth grant issued`, `oauth grant
refreshed`, `static token minted` or `refused`, `token revoked` (with its reason) and each
prune's count at info; `oauth code reuse` and `oauth refresh reuse` at warning. Ids, hosts,
labels and scopes; never a code, a verifier or a token.
"""

import base64
import hashlib
import hmac
import logging
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime

from mcp_core import clients
from mcp_core.consent import AuthorizeRequest
from mcp_core.errors import INVALID_GRANT, INVALID_TARGET, ConfigError, OAuthRefusal
from mcp_core.store import (
    Account,
    Code,
    GrantRow,
    Lifetimes,
    NewCode,
    NewGrant,
    NewStatic,
    RefreshHolder,
    Rotated,
    Rotation,
    Store,
    Token,
    Tx,
)
from mcp_core.token_request import CodeExchange, RefreshRequest

log = logging.getLogger("mcp_core")

SECRET_BYTES = 32
TOKEN_TYPE = "Bearer"
# A secret's prefix tells an access token from a refresh token before any lookup.
_PREFIX = re.compile(r"[a-z][a-z0-9]{0,15}_")
# RFC 7636 4.1: 43 to 128 unreserved characters.
_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")

# Why issue_code wrote no code, or mint_static minted no token (the app keys its copy by them).
ACCOUNT_INACTIVE = "account_inactive"
LABEL_IN_USE = "label_in_use"
TOKENS_FULL = "tokens_full"

# The refusal when the app's bar on the row (Tx.code_allowed, Rotated.allowed) says no.
NOT_ALLOWED = "no longer allowed"


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def pkce_matches(verifier: str, challenge: str) -> bool:
    """RFC 7636 4.6, S256 only (PD-0014): BASE64URL(SHA256(verifier)), unpadded, is the
    challenge; compared in constant time. A verifier outside 4.1's shape never matches."""
    if _VERIFIER.fullmatch(verifier) is None:
        return False
    computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    return hmac.compare_digest(computed, challenge.encode())


@dataclass(frozen=True)
class Consent[A]:
    """An approved consent: the proven request, the account the person signed in as (and
    re-checked, password or SSO step-up: the app's), and their choices."""

    account: A
    request: AuthorizeRequest
    label: str
    scope: str  # the granted scope words, space-separated


@dataclass(frozen=True)
class ConsentRefused:
    reason: str  # ACCOUNT_INACTIVE, LABEL_IN_USE or TOKENS_FULL


@dataclass(frozen=True)
class StaticToken[G]:
    """A minted static token: its row, and its secret in the clear once (the app shows it)."""

    grant: GrantRow[G]
    secret: str = field(repr=False)


@dataclass(frozen=True)
class Issued[G]:
    """A grant's two secrets, in the clear once: the token endpoint's answer (`answer`)."""

    grant: GrantRow[G]
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int

    def answer(self) -> dict[str, str | int]:
        """RFC 6749 5.1's body, the only place either secret is written out. `scope` is the
        grant's, whatever the client asked (PD-0022)."""
        return {
            "access_token": self.access_token,
            "token_type": TOKEN_TYPE,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.grant.scope,
        }


def _first_refusal[G](checks: list[tuple[bool, OAuthRefusal[G]]]) -> OAuthRefusal[G] | None:
    return next((refusal for passed, refusal in checks if not passed), None)


@dataclass(frozen=True)
class Grants[A, G]:
    """The token endpoint's grants and the bearer check over one store. `audience` is the public
    MCP URL (the one resource); the prefixes are the app's (kitchen's `kmcp_`, `kmcr_`)."""

    store: Store[A, G]
    audience: str
    access_prefix: str
    refresh_prefix: str
    lifetimes: Lifetimes = Lifetimes()

    def __post_init__(self) -> None:
        for key, prefix in (
            ("access_prefix", self.access_prefix),
            ("refresh_prefix", self.refresh_prefix),
        ):
            if _PREFIX.fullmatch(prefix) is None:
                raise ConfigError(f"{key} must be a lowercase word ending in '_'")
        if self.access_prefix == self.refresh_prefix:
            raise ConfigError("access_prefix and refresh_prefix must differ")

    # Refusals that name no grant, built where they are returned: OAuthRefusal is invariant in its
    # grant id (a 3.13 dataclass's __replace__ takes it), so each is this store's G.
    def _refused(self, reason: str) -> OAuthRefusal[G]:
        return OAuthRefusal(INVALID_GRANT, reason)

    def _other_resource(self) -> OAuthRefusal[G]:
        return OAuthRefusal(INVALID_TARGET, "resource is not the MCP URL")

    # ---------------------------------------------------------------- the consent's code

    async def issue_code(self, consent: Consent[A], now: datetime) -> str | ConsentRefused:
        """The code for an approved consent, its secret shown to nobody but the redirect; or
        why none was written, judged under the account's lock: the account inactive, the label
        held by another unrevoked token, or the cap full. This client's earlier grant counts for
        neither, since the exchange replaces it (PD-0019). Both are checked again at the
        exchange: this only spares a code that could not mint."""
        await self._prune_codes(now)
        secret = secrets.token_urlsafe(SECRET_BYTES)
        async with self.store.transaction() as tx:
            refused = await self._write_code(tx, consent, digest(secret), now)
        request = consent.request
        if refused is not None:
            log.info(
                "oauth code refused",
                extra={"account_id": str(consent.account), "reason": refused.reason},
            )
            return refused
        log.info(
            "oauth code issued",
            extra={
                "account_id": str(consent.account),
                "client_host": clients.host_of(request.client_id),
                "redirect_host": clients.host_of(request.redirect_uri),
                "label": consent.label,
                "scope": consent.scope,
            },
        )
        return secret

    async def _write_code(
        self, tx: Tx[A, G], consent: Consent[A], code_hash: str, now: datetime
    ) -> ConsentRefused | None:
        request = consent.request
        client = request.client_id
        account = await self._admitted(tx, consent.account, consent.label, now, client)
        if isinstance(account, ConsentRefused):
            return account
        await tx.insert_code(
            NewCode(
                code_hash=code_hash,
                account=consent.account,
                client_id=client,
                redirect_uri=request.redirect_uri,
                code_challenge=request.code_challenge,
                resource=request.resource,
                label=consent.label,
                scope=consent.scope,
                fingerprint=account.fingerprint,
                created_at=now,
                expires_at=now + self.lifetimes.code,
            )
        )
        return None

    async def _admitted(
        self, tx: Tx[A, G], account_id: A, label: str, now: datetime, except_client: str | None
    ) -> Account | ConsentRefused:
        """The account, locked, if it may take one more token labelled `label`: active, the
        label free and the cap not full (`except_client`'s grant counting for neither)."""
        account = await tx.lock_account(account_id)
        if account is None or not account.active:
            return ConsentRefused(ACCOUNT_INACTIVE)
        if await tx.label_held(account_id, label, except_client=except_client):
            return ConsentRefused(LABEL_IN_USE)
        if not await self.has_room(
            tx, account_id, account.fingerprint, now, except_client=except_client
        ):
            return ConsentRefused(TOKENS_FULL)
        return account

    async def has_room(
        self,
        tx: Tx[A, G],
        account: A,
        fingerprint: str,
        now: datetime,
        *,
        except_client: str | None = None,
    ) -> bool:
        """Whether the account may hold one more live token of its current credential
        (`fingerprint`, as `lock_account` read it). Only under that lock is it still true at the
        insert."""
        counted = await tx.count_toward_cap(
            account,
            fingerprint=fingerprint,
            now=now,
            idle_cutoff=now - self.lifetimes.idle,
            except_client=except_client,
        )
        return counted < self.lifetimes.max_live

    # ---------------------------------------------------------------- static tokens

    async def mint_static(
        self, account: A, now: datetime, *, label: str, scope: str, expires_at: datetime | None
    ) -> StaticToken[G] | ConsentRefused:
        """A static token (an app's CLI or settings page mints it): no client, no refresh, no
        access hour; it lives until `expires_at` (None: until revoked) and never idles. Under
        the account's lock, as a consent: refused for an inactive account, a label another
        unrevoked token holds, or a full cap, which it counts toward."""
        secret = self.access_prefix + secrets.token_urlsafe(SECRET_BYTES)
        async with self.store.transaction() as tx:
            minted = await self._mint_static(tx, account, secret, now, label, scope, expires_at)
        if isinstance(minted, ConsentRefused):
            log.info(
                "static token refused",
                extra={"account_id": str(account), "reason": minted.reason},
            )
            return minted
        log.info(
            "static token minted",
            extra={
                "token_id": str(minted.id),
                "account_id": str(account),
                "label": label,
                "scope": scope,
            },
        )
        return StaticToken(grant=minted, secret=secret)

    async def _mint_static(
        self,
        tx: Tx[A, G],
        account_id: A,
        secret: str,
        now: datetime,
        label: str,
        scope: str,
        expires_at: datetime | None,
    ) -> GrantRow[G] | ConsentRefused:
        account = await self._admitted(tx, account_id, label, now, None)
        if isinstance(account, ConsentRefused):
            return account
        return await tx.insert_static(
            NewStatic(
                token_hash=digest(secret),
                account=account_id,
                label=label,
                scope=scope,
                fingerprint=account.fingerprint,
                created_at=now,
                expires_at=expires_at,
            )
        )

    # ---------------------------------------------------------------- the exchange

    async def exchange(self, request: CodeExchange, now: datetime) -> Issued[G] | OAuthRefusal[G]:
        """grant_type=authorization_code, in one transaction that commits on every path: the
        code found, its account locked, then the code claimed (PD-0020's order), then the checks
        (RFC 6749 4.1.3, RFC 7636 4.6), the app's bar on the code's row, the cap and the mint.
        **A code is one attempt**: a wrong client, redirect, resource or verifier, a credential
        changed since consent, an inactive account, a row the app no longer allows, a full cap
        or a label taken each spend it, and a retry is reuse, which revokes
        the grant the first use minted (RFC 6749 4.1.2). Accepted: a leaked code lets its
        holder end that grant, never use it."""
        await self._prune_retired(now)
        async with self.store.transaction() as tx:
            outcome = await self._exchange(tx, request, now)
        if isinstance(outcome, Issued):
            self._log_issued("oauth grant issued", outcome, request.client_id)
        return outcome

    async def _exchange(
        self, tx: Tx[A, G], request: CodeExchange, now: datetime
    ) -> Issued[G] | OAuthRefusal[G]:
        code_hash = digest(request.code)
        code = await tx.find_code(code_hash)
        if code is None:
            return self._refused("unknown code")
        account = await tx.lock_account(code.account)
        if account is None:  # deleted since the read: its codes went with it
            return self._refused("unknown code")
        if not await tx.claim_code(code_hash, now):
            return await self._unclaimed(tx, code_hash, code, now)
        refusal = _first_refusal(self._bound_checks(code, request, account))
        if refusal is not None:
            return refusal
        # A statement, so after the checks that need none: a refused code reads no more.
        if not await tx.code_allowed(code_hash):
            return self._refused(NOT_ALLOWED)
        return await self._mint(tx, code_hash, code, now)

    def _bound_checks(
        self, code: Code[A], request: CodeExchange, account: Account
    ) -> list[tuple[bool, OAuthRefusal[G]]]:
        same_resource = request.resource == code.resource == self.audience
        return [
            (request.client_id == code.client_id, self._refused("client_id is not the code's")),
            (
                request.redirect_uri == code.redirect_uri,
                self._refused("redirect_uri is not the code's"),
            ),
            (same_resource, self._other_resource()),
            (
                pkce_matches(request.code_verifier, code.code_challenge),
                self._refused("PKCE mismatch"),
            ),
            (
                code.fingerprint == account.fingerprint,
                self._refused("credential changed since consent"),
            ),
            (account.active, self._refused("account inactive")),
        ]

    async def _mint(
        self, tx: Tx[A, G], code_hash: str, code: Code[A], now: datetime
    ) -> Issued[G] | OAuthRefusal[G]:
        """The cap without this client's earlier grant; then that grant revoked and the new one
        inserted, together (one live grant per client per account, and a refused reconnect keeps
        the old one, PD-0019)."""
        # The code's fingerprint is the account's: _bound_checks compared them.
        if not await self.has_room(
            tx, code.account, code.fingerprint, now, except_client=code.client_id
        ):
            return self._refused("tokens full")
        access, refresh = self._new_pair()
        row = await tx.replace_grant(
            NewGrant(
                code_hash=code_hash,
                account=code.account,
                client_id=code.client_id,
                token_hash=digest(access),
                refresh_hash=digest(refresh),
                fingerprint=code.fingerprint,
                created_at=now,
                access_expires_at=now + self.lifetimes.access,
            )
        )
        if row is None:
            return self._refused("label taken")
        await tx.record_grant(code_hash, row.id)
        return self._issued(row, access, refresh)

    async def _unclaimed(
        self, tx: Tx[A, G], code_hash: str, code: Code[A], now: datetime
    ) -> OAuthRefusal[G]:
        """A code the claim did not take: used (reuse: its grant is revoked), or expired. Read
        under the account's lock, so a racing first use has committed what it minted."""
        spent = await tx.spent_code(code_hash)
        if spent is None:
            return self._refused("expired code")
        revoked = spent.grant is not None and await tx.revoke(spent.grant, now)
        log.warning(
            "oauth code reuse",
            extra={
                "token_id": str(spent.grant),
                "revoked": revoked,
                "account_id": str(code.account),
                "client_host": clients.host_of(code.client_id),
            },
        )
        return OAuthRefusal(INVALID_GRANT, "code reuse", known_grant=True, token_id=spent.grant)

    # ---------------------------------------------------------------- the refresh

    async def refresh(self, request: RefreshRequest, now: datetime) -> Issued[G] | OAuthRefusal[G]:
        """grant_type=refresh_token (PD-0021): a `resource`, when sent, must be the MCP URL;
        then one keyed UPDATE rotates both secrets, and the presented hash joins the grant's
        retired family in the same transaction. Nothing rotated is judged after: any retired
        generation is reuse and revokes the grant with no grace, so two refreshes racing on one
        token revoke too (the loser's UPDATE waits on the winner's row, then matches nothing).
        Revoked, idle, another client's or unknown is invalid_grant. `scope` is never read."""
        if request.resource not in (None, self.audience):
            return self._other_resource()
        if not request.refresh_token.startswith(self.refresh_prefix):
            return self._refused("unknown refresh token")
        access, refresh = self._new_pair()
        rotation = Rotation(
            presented_hash=digest(request.refresh_token),
            client_id=request.client_id,
            token_hash=digest(access),
            refresh_hash=digest(refresh),
            access_expires_at=now + self.lifetimes.access,
            now=now,
            idle_cutoff=now - self.lifetimes.idle,
        )
        async with self.store.transaction() as tx:
            outcome = await self._rotate(tx, rotation, access, refresh)
        if isinstance(outcome, Issued):
            self._log_issued("oauth grant refreshed", outcome, request.client_id)
        return outcome

    async def _rotate(
        self, tx: Tx[A, G], rotation: Rotation, access: str, refresh: str
    ) -> Issued[G] | OAuthRefusal[G]:
        rotated = await tx.rotate(rotation)
        if rotated is None:
            return await self._unrotated(tx, rotation)
        await tx.retire(rotation.presented_hash, rotated.grant.id, rotation.now)
        refusal = await self._refusal_after_rotation(tx, rotated, rotation.now)
        return refusal or self._issued(rotated.grant, access, refresh)

    async def _refusal_after_rotation(
        self, tx: Tx[A, G], rotated: Rotated[G], now: datetime
    ) -> OAuthRefusal[G] | None:
        """What a rotated grant may no longer hold (a changed credential, an inactive account, a
        row the app no longer allows), judged after the UPDATE (never joined into its WHERE:
        store.py). It revokes THIS grant alone: the rotation holds its row, and
        revoking the account's others here would wait on another refresh holding its own, a
        deadlock (kitchen #128). Each other token revokes itself at its own next use."""
        if rotated.fingerprint != rotated.account.fingerprint:
            reason = "credential changed"
        elif not rotated.account.active:
            reason = "account inactive"
        elif not rotated.allowed:
            reason = NOT_ALLOWED
        else:
            return None
        grant = rotated.grant.id
        await self._revoke_in(tx, grant, now, reason)
        return OAuthRefusal(INVALID_GRANT, reason, known_grant=True, token_id=grant)

    async def _unrotated(self, tx: Tx[A, G], rotation: Rotation) -> OAuthRefusal[G]:
        owner = await tx.retired_owner(rotation.presented_hash)
        if owner is not None:
            revoked = await tx.revoke(owner, rotation.now)
            log.warning("oauth refresh reuse", extra={"token_id": str(owner), "revoked": revoked})
            return OAuthRefusal(INVALID_GRANT, "refresh reuse", known_grant=True, token_id=owner)
        holder = await tx.grant_by_refresh(rotation.presented_hash)
        if holder is None:
            return self._refused("unknown refresh token")
        reason = self._unrotated_reason(holder, rotation)
        return OAuthRefusal(INVALID_GRANT, reason, known_grant=True, token_id=holder.id)

    @staticmethod
    def _unrotated_reason(holder: RefreshHolder[G], rotation: Rotation) -> str:
        reasons = [
            (holder.revoked, "revoked grant"),
            (holder.client_id != rotation.client_id, "another client's grant"),
            (holder.last_seen <= rotation.idle_cutoff, "idle grant"),
        ]
        return next((reason for hit, reason in reasons if hit), "grant not in force")

    # ---------------------------------------------------------------- bearer tokens

    async def authenticate(self, secret: str, now: datetime) -> Token[A, G] | None:
        """The token in force whose secret this is, its use recorded (at most once per
        `touch_every`); None for anything else: not ours, unknown, revoked, expired, an access
        token past its hour, an idle grant, an inactive account, a row the app no longer
        allows, or a credential changed since the mint. The MCP view answers all alike, a 401
        with error="invalid_token" (PD-0011)."""
        if not secret.startswith(self.access_prefix):
            return None
        async with self.store.transaction() as tx:
            return await self._authenticated(tx, digest(secret), now)

    async def _authenticated(
        self, tx: Tx[A, G], token_hash: str, now: datetime
    ) -> Token[A, G] | None:
        token = await tx.find_token(token_hash, now)
        if token is None or not token.holder.active or not token.allowed:
            return None
        if token.client_id is not None and token.last_seen <= now - self.lifetimes.idle:
            return None
        if token.fingerprint != token.holder.fingerprint:
            await self._revoke_old_credential(tx, token.account, now)
            return None
        await tx.touch(token.id, now, now - self.lifetimes.touch_every)
        return token

    async def _revoke_old_credential(self, tx: Tx[A, G], account: A, now: datetime) -> None:
        """A new credential ends every token of the old one (PD-0019), revoked in one statement
        under the account's lock: account then token rows, the order every writer takes."""
        locked = await tx.lock_account(account)
        if locked is None:
            return
        revoked = await tx.revoke_other_fingerprints(account, locked.fingerprint, now)
        if revoked:
            log.info(
                "token revoked",
                extra={
                    "account_id": str(account),
                    "count": revoked,
                    "reason": "credential changed",
                },
            )

    async def revoke(self, grant: G, now: datetime, *, reason: str) -> bool:
        """End a token, access and refresh at once (the app's revoke action); False when it was
        revoked already."""
        async with self.store.transaction() as tx:
            return await self._revoke_in(tx, grant, now, reason)

    @staticmethod
    async def _revoke_in(tx: Tx[A, G], grant: G, now: datetime, reason: str) -> bool:
        revoked = await tx.revoke(grant, now)
        if revoked:
            log.info("token revoked", extra={"token_id": str(grant), "reason": reason})
        return revoked

    # ---------------------------------------------------------------- shared

    def _new_pair(self) -> tuple[str, str]:
        return (
            self.access_prefix + secrets.token_urlsafe(SECRET_BYTES),
            self.refresh_prefix + secrets.token_urlsafe(SECRET_BYTES),
        )

    def _issued(self, row: GrantRow[G], access: str, refresh: str) -> Issued[G]:
        expires_in = int(self.lifetimes.access.total_seconds())
        return Issued(grant=row, access_token=access, refresh_token=refresh, expires_in=expires_in)

    @staticmethod
    def _log_issued(message: str, issued: Issued[G], client_id: str) -> None:
        row = issued.grant
        log.info(
            message,
            extra={
                "token_id": str(row.id),
                "label": row.label,
                "scope": row.scope,
                "client_host": clients.host_of(client_id),
            },
        )

    async def _prune_codes(self, now: datetime) -> None:
        """Lazy, at each consent: codes a day past expiry (PD-0020 asks a nightly job; an app
        with a scheduler may run this there instead)."""
        async with self.store.transaction() as tx:
            pruned = await tx.prune_codes(now - self.lifetimes.prune_after)
        log.info("oauth codes pruned", extra={"count": pruned})

    async def _prune_retired(self, now: datetime) -> None:
        """Lazy, at each exchange: the retired refresh hashes of grants revoked a day ago.
        Reuse past it reads as unknown, which refuses alike (a revoked grant has nothing left
        to revoke)."""
        async with self.store.transaction() as tx:
            pruned = await tx.prune_retired(now - self.lifetimes.prune_after)
        log.info("oauth retired refresh pruned", extra={"count": pruned})
