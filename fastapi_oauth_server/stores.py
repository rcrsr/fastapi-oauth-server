"""Store contracts for clients, grants, and ephemeral values, with in-memory implementations.

The in-memory stores keep every operation free of `await` between check and write, so each
is atomic within the event loop. They are for development and single-process use: they lose
everything on restart and are not shared between processes.
"""

import abc
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

from fastapi_oauth_server import models
from fastapi_oauth_server.constants import GrantType
from fastapi_oauth_server.crypto import constant_time_equals, generate_id, hash_token
from fastapi_oauth_server.models import ClientRecord, GrantRecord, RefreshTokenRecord, refresh_token_expiry

logger = logging.getLogger(__name__)

DEFAULT_UNCLAIMED_LIFETIME = timedelta(hours=24)
"""How long a registered client may stay without a grant by default."""

CLIENT_SWEEP_INTERVAL = timedelta(seconds=60)
"""Longest gap between sweeps of unclaimed clients."""

_EPHEMERAL_SWEEP_FLOOR = 1024

MIN_EPHEMERAL_TTL = timedelta(seconds=1)
"""Smallest lifetime an ephemeral store applies; a shorter or non-positive ttl is raised to it."""

_PENDING_KEY_PREFIX = "pending:"
_BINDING_KEY_PREFIX = "binding:"
_CODE_KEY_PREFIX = "code:"
_CODE_GRANT_KEY_PREFIX = "codegrant:"

_in_memory_warned = False


def warn_in_memory_stores() -> None:
    """Log one WARNING per process that in-memory stores lose clients and grants on restart."""
    global _in_memory_warned
    if _in_memory_warned:
        return
    _in_memory_warned = True
    logger.warning("Using in-memory stores: registered clients and grants are lost on restart")


class ClientStore(abc.ABC):
    """Persistence of clients and the hashes of their secrets."""

    @abc.abstractmethod
    async def get_client(self, client_id: str) -> ClientRecord | None:
        """Return the client, or None when absent."""

    @abc.abstractmethod
    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        """Store the client and a hash of its secret; never persist the plaintext secret.

        Raises:
            ValueError: If a client with the same `client_id` already exists.
        """

    @abc.abstractmethod
    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        """Return True when the secret matches the client's stored secret."""

    @abc.abstractmethod
    async def mark_client_claimed(self, client_id: str) -> None:
        """Set `claimed` on the client. Idempotent."""

    @abc.abstractmethod
    async def delete_client(self, client_id: str) -> None:
        """Remove the client. Idempotent."""

    async def grant_types_in_use(self) -> frozenset[GrantType]:
        """Return the grant types held by stored, enabled clients; drives metadata advertisement.

        The default returns an empty set, so an app store that does not override it never advertises
        `client_credentials`; the grant still works for clients that hold it.

        The server awaits this on every metadata request, so it must be cheap or cached by the app.
        An exception makes the metadata request fail with a 500 `server_error`.
        """
        return frozenset()


class GrantStore(abc.ABC):
    """Persistence of grants and their refresh tokens."""

    @abc.abstractmethod
    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        """Return the grant, or None when absent."""

    @abc.abstractmethod
    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None:
        """Return the grant for the (user, client, resource) tuple, or None."""

    @abc.abstractmethod
    async def upsert_grant(
        self,
        user_id: str | None,
        client_id: str,
        resource: str,
        scopes: list[str],
        extra_claims: dict[str, object],
    ) -> GrantRecord:
        """Create the grant for the tuple, or update its scopes and extra claims keeping its id.

        The upsert itself is atomic on the tuple, but the library computes the widened scope set from
        a prior `find_grant`, so two concurrent widenings of one tuple on a store without
        cross-call isolation are last-writer-wins on scopes. The library skips the call when an
        approval adds nothing to the held grant.
        """

    @abc.abstractmethod
    async def delete_grant(self, grant_id: str) -> None:
        """Delete the grant and every refresh token of it, atomically. Idempotent."""

    @abc.abstractmethod
    async def add_refresh_token(self, record: RefreshTokenRecord) -> None:
        """Insert a refresh token record, doing nothing when the grant it names does not exist.

        The check keeps a token from outliving a grant deleted while the token was being issued.
        """

    @abc.abstractmethod
    async def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        """Return the refresh token record, or None when absent."""

    @abc.abstractmethod
    async def mark_refresh_token_used(self, token_hash: str, used_at: datetime) -> bool:
        """Set `used_at` only if unset, as an atomic compare-and-set.

        Returns:
            True for exactly one caller; False when already used or absent.
        """


def pending_key(request_id: str) -> str:
    """Return the ephemeral-store key of a pending authorization request.

    Args:
        request_id: The request reference sent to the consent page.

    Returns:
        A namespaced key derived from the SHA-256 of the reference, so the reference itself is
        never a store key.
    """
    return f"{_PENDING_KEY_PREFIX}{hash_token(request_id)}"


def binding_key(request_id: str) -> str:
    """Return the ephemeral-store key of the user binding of a pending authorization request.

    Args:
        request_id: The request reference sent to the consent page.

    Returns:
        A namespaced key derived from the SHA-256 of the reference.
    """
    return f"{_BINDING_KEY_PREFIX}{hash_token(request_id)}"


def code_key(code: str) -> str:
    """Return the ephemeral-store key of an authorization code.

    Args:
        code: The authorization code as issued to the client.

    Returns:
        A namespaced key derived from the SHA-256 of the code, so the code itself is never stored.
    """
    return f"{_CODE_KEY_PREFIX}{hash_token(code)}"


def code_grant_key(code: str) -> str:
    """Return the ephemeral-store key of the tombstone left by a redeemed authorization code.

    Args:
        code: The authorization code as issued to the client.

    Returns:
        A namespaced key derived from the SHA-256 of the code; the value stored under it is the id of
        the grant the code produced.
    """
    return f"{_CODE_GRANT_KEY_PREFIX}{hash_token(code)}"


class EphemeralStore(abc.ABC):
    """Short-lived string values keyed by string, such as pending requests and codes.

    `ttl` must be positive; an implementation raises a shorter or non-positive ttl to one second.
    Values must not be evicted before their TTL: a pending request and its user binding live under
    separate keys, so a store that evicts keys independently (for Redis, any `maxmemory-policy`
    other than `noeviction`) can drop a binding while the request survives, and another signed-in
    holder of the request reference could then bind it.
    """

    @abc.abstractmethod
    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        """Store the value with an expiry, overwriting any existing value.

        Args:
            key: The store key.
            value: The value to store.
            ttl: Positive lifetime; a shorter or non-positive value is raised to one second.
        """

    @abc.abstractmethod
    async def get(self, key: str) -> str | None:
        """Return the value, or None when absent or expired."""

    @abc.abstractmethod
    async def get_and_delete(self, key: str) -> str | None:
        """Atomically return and remove the value; one concurrent caller receives it."""

    @abc.abstractmethod
    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        """Atomically store the value with an expiry only when the key is absent.

        An expired key counts as absent. `ttl` follows the same rule as `set`.

        Returns:
            True for exactly one concurrent caller; False when the key already holds a value, which
            is never overwritten.
        """


class InMemoryClientStore(ClientStore):
    """Process-local client store; secrets are kept only as SHA-256 hashes."""

    def __init__(self, unclaimed_lifetime: timedelta = DEFAULT_UNCLAIMED_LIFETIME) -> None:
        """Create an empty store.

        Args:
            unclaimed_lifetime: Age after which an unclaimed client is purged; the purge runs at
                most once per sweep interval, on a later create.

        Raises:
            ValueError: If `unclaimed_lifetime` is not positive.
        """
        if unclaimed_lifetime <= timedelta(0):
            raise ValueError("unclaimed_lifetime must be positive")
        self.unclaimed_lifetime = unclaimed_lifetime
        self._sweep_interval = min(CLIENT_SWEEP_INTERVAL, unclaimed_lifetime)
        self._next_sweep: datetime | None = None
        self._clients: dict[str, ClientRecord] = {}
        self._secret_hashes: dict[str, str] = {}
        self._enabled_grant_counts: Counter[GrantType] = Counter()

    def _remove_client(self, client_id: str) -> None:
        """Drop the client and its secret hash, and release its grant types from the running counts."""
        removed = self._clients.pop(client_id, None)
        self._secret_hashes.pop(client_id, None)
        if removed is not None and not removed.disabled:
            self._enabled_grant_counts.subtract(removed.grant_types)
            self._enabled_grant_counts += Counter()

    def add(self, client: ClientRecord, secret: str | None = None) -> None:
        """Store a client synchronously, replacing any client with the same id.

        This is an upsert meant for seeding; `create_client` refuses an existing id.
        """
        self._purge_expired_unclaimed()
        self._remove_client(client.client_id)
        self._clients[client.client_id] = client.model_copy(deep=True)
        if not client.disabled:
            self._enabled_grant_counts.update(client.grant_types)
        if secret is None:
            self._secret_hashes.pop(client.client_id, None)
        else:
            self._secret_hashes[client.client_id] = hash_token(secret)

    async def grant_types_in_use(self) -> frozenset[GrantType]:
        """Return the union of `grant_types` over clients that are not disabled, in constant time."""
        return frozenset(self._enabled_grant_counts)

    async def get_client(self, client_id: str) -> ClientRecord | None:
        """Return a copy of the client, or None when absent."""
        client = self._clients.get(client_id)
        return client.model_copy(deep=True) if client is not None else None

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        """Store the client and the hash of its secret.

        Raises:
            ValueError: If a client with the same `client_id` already exists.
        """
        if client.client_id in self._clients:
            raise ValueError("client already exists")
        self.add(client, secret)

    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        """Return True when the secret's hash matches the stored hash."""
        stored = self._secret_hashes.get(client_id)
        if stored is None:
            return False
        return constant_time_equals(hash_token(secret), stored)

    async def mark_client_claimed(self, client_id: str) -> None:
        """Set `claimed` on the client; a missing client is ignored."""
        client = self._clients.get(client_id)
        if client is not None:
            self._clients[client_id] = client.model_copy(update={"claimed": True})

    async def delete_client(self, client_id: str) -> None:
        """Remove the client and its secret hash."""
        self._remove_client(client_id)

    def _purge_expired_unclaimed(self) -> None:
        now = models.utc_now()
        if self._next_sweep is not None and now < self._next_sweep:
            return
        self._next_sweep = now + self._sweep_interval
        cutoff = now - self.unclaimed_lifetime
        expired = [cid for cid, c in self._clients.items() if not c.claimed and c.created_at < cutoff]
        for client_id in expired:
            self._remove_client(client_id)


class InMemoryGrantStore(GrantStore):
    """Process-local grant and refresh-token store.

    Refresh tokens are indexed by grant, and a grant's expired tokens are dropped whenever a token
    is added to it. A used token stays for reuse detection until a later `add_refresh_token` for its
    grant drops it after expiry, or `delete_grant` removes it.
    """

    def __init__(self) -> None:
        """Create an empty store."""
        self._grants: dict[str, GrantRecord] = {}
        self._by_tuple: dict[tuple[str | None, str, str], str] = {}
        self._refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self._token_hashes_by_grant: dict[str, set[str]] = {}

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        """Return a copy of the grant, or None when absent."""
        grant = self._grants.get(grant_id)
        return grant.model_copy(deep=True) if grant is not None else None

    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None:
        """Return a copy of the grant for the tuple, or None."""
        grant_id = self._by_tuple.get((user_id, client_id, resource))
        return await self.get_grant(grant_id) if grant_id is not None else None

    async def upsert_grant(
        self,
        user_id: str | None,
        client_id: str,
        resource: str,
        scopes: list[str],
        extra_claims: dict[str, object],
    ) -> GrantRecord:
        """Create or update the single grant for the tuple, keeping an existing grant id."""
        key = (user_id, client_id, resource)
        existing_id = self._by_tuple.get(key)
        if existing_id is None:
            grant = GrantRecord(
                grant_id=generate_id(),
                user_id=user_id,
                client_id=client_id,
                resource=resource,
                scopes=list(scopes),
                extra_claims=dict(extra_claims),
            )
            self._by_tuple[key] = grant.grant_id
        else:
            grant = self._grants[existing_id].model_copy(
                update={"scopes": list(scopes), "extra_claims": dict(extra_claims), "updated_at": models.utc_now()}
            )
        self._grants[grant.grant_id] = grant
        return grant.model_copy(deep=True)

    async def delete_grant(self, grant_id: str) -> None:
        """Delete the grant and all its refresh tokens."""
        grant = self._grants.pop(grant_id, None)
        if grant is not None:
            self._by_tuple.pop((grant.user_id, grant.client_id, grant.resource), None)
        for token_hash in self._token_hashes_by_grant.pop(grant_id, set()):
            self._refresh_tokens.pop(token_hash, None)

    async def add_refresh_token(self, record: RefreshTokenRecord) -> None:
        """Insert a copy of the refresh token record, dropping expired tokens of the same grant.

        Does nothing when the grant is absent.
        """
        if record.grant_id not in self._grants:
            return
        now = models.utc_now()
        hashes = self._token_hashes_by_grant.setdefault(record.grant_id, set())
        for token_hash in [h for h in hashes if refresh_token_expiry(self._refresh_tokens[h]) <= now]:
            hashes.discard(token_hash)
            del self._refresh_tokens[token_hash]
        self._refresh_tokens[record.token_hash] = record.model_copy(deep=True)
        hashes.add(record.token_hash)

    async def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        """Return a copy of the refresh token record, or None when absent."""
        record = self._refresh_tokens.get(token_hash)
        return record.model_copy(deep=True) if record is not None else None

    async def mark_refresh_token_used(self, token_hash: str, used_at: datetime) -> bool:
        """Set `used_at` if unset; True for the one caller that set it.

        Raises:
            ValueError: If `used_at` is a naive datetime.
        """
        if used_at.utcoffset() is None:
            raise ValueError("used_at must be timezone-aware")
        record = self._refresh_tokens.get(token_hash)
        if record is None or record.used_at is not None:
            return False
        self._refresh_tokens[token_hash] = record.model_copy(update={"used_at": used_at.astimezone(UTC)})
        return True


class InMemoryEphemeralStore(EphemeralStore):
    """Process-local ephemeral store; expiry uses the models UTC clock.

    Expired entries are swept only when the entry count crosses a threshold that doubles with the
    live count, so a write costs amortized constant time.
    """

    def __init__(self) -> None:
        """Create an empty store."""
        self._entries: dict[str, tuple[str, datetime]] = {}
        self._sweep_at = _EPHEMERAL_SWEEP_FLOOR

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        """Store the value until `ttl` from now; a ttl below one second is raised to one second."""
        self._put(key, value, ttl, models.utc_now())

    async def get(self, key: str) -> str | None:
        """Return the value, or None when absent or expired."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry[1] <= models.utc_now():
            self._entries.pop(key, None)
            return None
        return entry[0]

    async def get_and_delete(self, key: str) -> str | None:
        """Atomically return and remove the value, or None when absent or expired."""
        entry = self._entries.pop(key, None)
        if entry is None or entry[1] <= models.utc_now():
            return None
        return entry[0]

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        """Store the value only when the key is absent or expired; True when stored."""
        now = models.utc_now()
        entry = self._entries.get(key)
        if entry is not None and entry[1] > now:
            return False
        self._put(key, value, ttl, now)
        return True

    def _put(self, key: str, value: str, ttl: timedelta, now: datetime) -> None:
        if len(self._entries) >= self._sweep_at:
            self._entries = {k: e for k, e in self._entries.items() if e[1] > now}
            self._sweep_at = max(_EPHEMERAL_SWEEP_FLOOR, 2 * len(self._entries))
        self._entries[key] = (value, now + max(ttl, MIN_EPHEMERAL_TTL))
