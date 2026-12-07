"""Redis-backed stores for ephemeral values, clients, and grants; `redis` is imported only when bound.

Requirements for all three stores: Redis server 6.2 or later (`GETDEL`), and a
single-node or primary/replica deployment, because Redis Cluster is not supported (the multi-key
transactions span hash slots). Configure `maxmemory-policy noeviction` for all three stores: the client
and grant stores keep no TTL on client, grant, and refresh-token keys, so an evicted key silently drops a
client, grant, or token, and the ephemeral store must not lose a key before its TTL.

Every read-modify-write uses `WATCH`/`MULTI`/`EXEC`, never Lua scripts or key scans. Connection
errors and records that fail to parse propagate; the stores log nothing.
"""

import asyncio
import json
import math
import random
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, TypeVar, cast

from fastapi_oauth_server import models
from fastapi_oauth_server.constants import GrantType
from fastapi_oauth_server.crypto import constant_time_equals, generate_id, hash_token
from fastapi_oauth_server.models import (
    ClientRecord,
    GrantRecord,
    RefreshTokenRecord,
    refresh_token_expiry,
    serialize_record,
)
from fastapi_oauth_server.stores import (
    CLIENT_SWEEP_INTERVAL,
    DEFAULT_UNCLAIMED_LIFETIME,
    MIN_EPHEMERAL_TTL,
    ClientStore,
    EphemeralStore,
    GrantStore,
)

if TYPE_CHECKING:
    from redis.asyncio import Redis
    from redis.asyncio.client import Pipeline

_MIN_TTL_SECONDS = int(MIN_EPHEMERAL_TTL.total_seconds())
_DEFAULT_KEY_PREFIX = "fastapi-oauth-server:"
_T = TypeVar("_T")
_MAX_TRANSACTION_ATTEMPTS = 16
_BACKOFF_BASE_SECONDS = 0.001
_BACKOFF_CAP_SECONDS = 0.032
_SWEEP_BATCH_SIZE = 100


class RedisBoundStore:
    """Holds the Redis URL or client and the key prefix; binding creates the client lazily.

    Not exported; the public stores inherit it.
    """

    def __init__(self, redis: "str | Redis", *, key_prefix: str = _DEFAULT_KEY_PREFIX) -> None:
        """Remember the URL or client without importing `redis`.

        Args:
            redis: A Redis URL, or a `redis.asyncio.Redis` client instance.
            key_prefix: Prefix prepended to every key.
        """
        self._source = redis
        self._key_prefix = key_prefix
        self._client: Redis | None = None if isinstance(redis, str) else redis

    def bind(self) -> None:
        """Import `redis` and create the client when constructed from a URL. Idempotent.

        Raises:
            ImportError: If the `redis` package is not installed.
        """
        if self._client is not None:
            return
        from redis import asyncio as redis_asyncio  # deferred: optional dependency

        if not isinstance(self._source, str):
            raise TypeError(f"{type(self).__name__} has no URL to bind from")
        self._client = redis_asyncio.from_url(self._source, decode_responses=True)

    def _bound(self) -> "Redis":
        if self._client is None:
            raise RuntimeError(f"{type(self).__name__} is not bound; call bind() before use")
        return self._client

    def _key(self, name: str) -> str:
        return self._key_prefix + name

    async def _transaction(self, keys: list[str], build: "Callable[[Pipeline], Awaitable[_T]]") -> _T:
        """Run `build` once under `WATCH keys`; `build` reads, then calls `multi()` and queues writes.

        Raises:
            redis.exceptions.WatchError: If a watched key changed before `EXEC`.
        """
        async with self._bound().pipeline(transaction=True) as pipe:
            await pipe.watch(*keys)
            result = await build(pipe)
            if len(pipe):  # queued commands exist only on paths that called multi()
                await pipe.execute()
            return result

    async def _transaction_retrying(self, keys: list[str], build: "Callable[[Pipeline], Awaitable[_T]]") -> _T:
        """Like `_transaction`, but rerun `build` from its reads after every `WatchError`.

        Makes at most 16 attempts, sleeping a random time within an exponentially growing window
        (full jitter, 1 ms doubling to 32 ms) between attempts.

        Raises:
            RuntimeError: If every attempt hit a `WatchError`.
        """
        from redis.exceptions import WatchError  # deferred: optional dependency

        window = _BACKOFF_BASE_SECONDS
        for _ in range(_MAX_TRANSACTION_ATTEMPTS - 1):
            try:
                return await self._transaction(keys, build)
            except WatchError:
                await asyncio.sleep(random.uniform(0, window))
                window = min(window * 2, _BACKOFF_CAP_SECONDS)
        try:
            return await self._transaction(keys, build)
        except WatchError as e:
            raise RuntimeError(f"Redis transaction did not commit after {_MAX_TRANSACTION_ATTEMPTS} attempts") from e


class RedisEphemeralStore(EphemeralStore, RedisBoundStore):
    """Ephemeral store on Redis; `get_and_delete` uses `GETDEL` (Redis server 6.2 or later).

    `set_if_absent` uses `SET NX EX`.

    Redis TTLs only reclaim space; expiry is checked from record timestamps elsewhere. A ttl below
    one second is raised to one second. Keys must not be evicted before their TTL, so configure
    `maxmemory-policy noeviction` (or a volatile policy that never selects these keys): a pending
    request and its user binding live under separate keys, and an independently evicted binding lets
    another signed-in holder of the request reference bind it.
    """

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        """Store the value with an expiry of `ttl` (whole seconds, at least one), overwriting."""
        seconds = max(_MIN_TTL_SECONDS, math.ceil(ttl.total_seconds()))
        await self._bound().set(self._key_prefix + key, value, ex=seconds)

    async def get(self, key: str) -> str | None:
        """Return the value, or None when absent or expired."""
        return _as_text(await self._bound().get(self._key_prefix + key))

    async def get_and_delete(self, key: str) -> str | None:
        """Atomically return and remove the value, or None when absent or expired."""
        return _as_text(await self._bound().getdel(self._key_prefix + key))

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        """Store the value only when the key is absent or expired (`SET NX EX`); True when stored."""
        seconds = max(_MIN_TTL_SECONDS, math.ceil(ttl.total_seconds()))
        return bool(await self._bound().set(self._key_prefix + key, value, ex=seconds, nx=True))


def _as_text(value: object) -> str | None:
    if isinstance(value, bytes):
        return value.decode()
    return cast("str | None", value)


class RedisClientStore(ClientStore, RedisBoundStore):
    """Client store on Redis; secrets are kept only as SHA-256 hashes.

    Requires Redis server 6.2 or later and `maxmemory-policy noeviction`: client keys carry no TTL, so
    eviction would silently delete clients. Redis Cluster is not supported. `create_client` and
    `mark_client_claimed` raise `RuntimeError` after 16 conflicting attempts; `delete_client` never retries.

    Unclaimed clients older than `unclaimed_lifetime` are purged on a later `create_client`, at most
    once per sweep interval per instance and at most 100 per sweep, from an index sorted by creation time.

    Example:
        ```python
        from redis.asyncio import Redis

        from fastapi_oauth_server import RedisClientStore

        client_store = RedisClientStore(Redis.from_url("redis://localhost:6379/0"))
        ```
    """

    def __init__(
        self,
        redis: "str | Redis",
        *,
        key_prefix: str = _DEFAULT_KEY_PREFIX,
        unclaimed_lifetime: timedelta = DEFAULT_UNCLAIMED_LIFETIME,
    ) -> None:
        """Remember the URL or client without importing `redis`.

        Args:
            redis: A Redis URL, or a `redis.asyncio.Redis` client instance.
            key_prefix: Prefix prepended to every key.
            unclaimed_lifetime: Age after which an unclaimed client is purged.

        Raises:
            ValueError: If `unclaimed_lifetime` is not positive.
        """
        if unclaimed_lifetime <= timedelta(0):
            raise ValueError("unclaimed_lifetime must be positive")
        super().__init__(redis, key_prefix=key_prefix)
        self.unclaimed_lifetime = unclaimed_lifetime
        self._sweep_interval = min(CLIENT_SWEEP_INTERVAL, unclaimed_lifetime)
        self._next_sweep: datetime | None = None

    def _client_key(self, client_id: str) -> str:
        return self._key(f"client:{client_id}")

    def _secret_key(self, client_id: str) -> str:
        return self._key(f"client-secret:{client_id}")

    def _grant_type_key(self, grant_type: GrantType) -> str:
        return self._key(f"client-grant-type:{grant_type}")

    def _unclaimed_key(self) -> str:
        return self._key("client-unclaimed")

    async def get_client(self, client_id: str) -> ClientRecord | None:
        """Return the client, or None when absent."""
        text = _as_text(await self._bound().get(self._client_key(client_id)))
        return None if text is None else ClientRecord.model_validate_json(text)

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        """Store the client and the hash of its secret; exactly one concurrent create of an id wins.

        Raises:
            ValueError: If a client with the same `client_id` already exists.
            RuntimeError: If the write still conflicts with concurrent writes after 16 attempts.
        """
        await self._purge_expired_unclaimed()

        async def build(pipe: "Pipeline") -> None:
            if await pipe.exists(self._client_key(client.client_id)):
                raise ValueError("client already exists")
            pipe.multi()
            self._queue_client(pipe, client, secret)

        await self._transaction_retrying([self._client_key(client.client_id)], build)

    def _queue_client(self, pipe: "Pipeline", client: ClientRecord, secret: str | None) -> None:
        client_id = client.client_id
        pipe.set(self._client_key(client_id), serialize_record(client))
        if secret is None:
            pipe.delete(self._secret_key(client_id))
        else:
            pipe.set(self._secret_key(client_id), hash_token(secret))
        if not client.disabled:
            for grant_type in set(client.grant_types):
                pipe.sadd(self._grant_type_key(grant_type), client_id)
        if not client.claimed:
            pipe.zadd(self._unclaimed_key(), {client_id: client.created_at.timestamp()})

    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        """Return True when the secret's hash matches the stored hash."""
        stored = _as_text(await self._bound().get(self._secret_key(client_id)))
        if stored is None:
            return False
        return constant_time_equals(hash_token(secret), stored)

    async def mark_client_claimed(self, client_id: str) -> None:
        """Set `claimed` on the client; a missing or already claimed client is left as is.

        Raises:
            RuntimeError: If the write still conflicts with concurrent writes after 16 attempts.
        """

        async def build(pipe: "Pipeline") -> None:
            text = _as_text(await pipe.get(self._client_key(client_id)))
            if text is None:
                return
            client = ClientRecord.model_validate_json(text)
            if client.claimed:
                return
            pipe.multi()
            pipe.set(self._client_key(client_id), serialize_record(client.model_copy(update={"claimed": True})))
            pipe.zrem(self._unclaimed_key(), client_id)

        await self._transaction_retrying([self._client_key(client_id)], build)

    async def delete_client(self, client_id: str) -> None:
        """Remove the client, its secret hash, and its index entries in one transaction. Idempotent."""
        async with self._bound().pipeline(transaction=True) as pipe:
            self._queue_removal(pipe, client_id)
            await pipe.execute()

    def _queue_removal(self, pipe: "Pipeline", client_id: str) -> None:
        pipe.delete(self._client_key(client_id), self._secret_key(client_id))
        for grant_type in GrantType:
            pipe.srem(self._grant_type_key(grant_type), client_id)
        pipe.zrem(self._unclaimed_key(), client_id)

    async def grant_types_in_use(self) -> frozenset[GrantType]:
        """Return the grant types of stored, enabled clients with one `EXISTS` per grant type."""
        async with self._bound().pipeline(transaction=False) as pipe:
            for grant_type in GrantType:
                pipe.exists(self._grant_type_key(grant_type))
            counts = await pipe.execute()
        return frozenset(gt for gt, count in zip(GrantType, counts, strict=True) if count)

    async def _purge_expired_unclaimed(self) -> None:
        now = models.utc_now()
        if self._next_sweep is not None and now < self._next_sweep:
            return
        self._next_sweep = now + self._sweep_interval  # set before the first await so concurrent callers skip the scan
        cutoff = (now - self.unclaimed_lifetime).timestamp()
        expired = await self._bound().zrangebyscore(
            self._unclaimed_key(), "-inf", f"({cutoff}", start=0, num=_SWEEP_BATCH_SIZE
        )
        if not expired:
            return
        from redis.exceptions import WatchError  # deferred: optional dependency

        for member in expired:
            try:
                client_id = cast("str", _as_text(member))
                await self._transaction([self._client_key(client_id)], self._purge_if_unclaimed(client_id))
            except WatchError:
                continue

    def _purge_if_unclaimed(self, client_id: str) -> "Callable[[Pipeline], Awaitable[None]]":
        async def build(pipe: "Pipeline") -> None:
            text = _as_text(await pipe.get(self._client_key(client_id)))
            if text is not None and ClientRecord.model_validate_json(text).claimed:
                return
            pipe.multi()
            self._queue_removal(pipe, client_id)

        return build


class RedisGrantStore(GrantStore, RedisBoundStore):
    """Grant and refresh-token store on Redis.

    Requires Redis server 6.2 or later and `maxmemory-policy noeviction`: grant keys carry no TTL, so
    eviction would silently delete grants. Refresh-token keys carry no TTL either: a grant's expired
    tokens are dropped when a token is added to it or the grant is deleted, so a used token stays for
    reuse detection until then, as in `InMemoryGrantStore`. Redis Cluster is not supported.
    `upsert_grant` and `add_refresh_token` raise `RuntimeError` after 16 conflicting attempts;
    `delete_grant` never retries, and a conflicting `mark_refresh_token_used` returns False.

    Example:
        ```python
        from redis.asyncio import Redis

        from fastapi_oauth_server import RedisGrantStore

        grant_store = RedisGrantStore(Redis.from_url("redis://localhost:6379/0"))
        ```
    """

    def _grant_key(self, grant_id: str) -> str:
        return self._key(f"grant:{grant_id}")

    def _tuple_key(self, user_id: str | None, client_id: str, resource: str) -> str:
        return self._key(f"grant-tuple:{hash_token(json.dumps([user_id, client_id, resource]))}")

    def _grant_tokens_key(self, grant_id: str) -> str:
        return self._key(f"grant-refresh:{grant_id}")

    def _refresh_key(self, token_hash: str) -> str:
        return self._key(f"refresh:{token_hash}")

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        """Return the grant, or None when absent."""
        text = _as_text(await self._bound().get(self._grant_key(grant_id)))
        return None if text is None else GrantRecord.model_validate_json(text)

    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None:
        """Return the grant for the tuple, or None."""
        grant_id = _as_text(await self._bound().get(self._tuple_key(user_id, client_id, resource)))
        return None if grant_id is None else await self.get_grant(grant_id)

    async def upsert_grant(
        self,
        user_id: str | None,
        client_id: str,
        resource: str,
        scopes: list[str],
        extra_claims: dict[str, object],
    ) -> GrantRecord:
        """Create or update the single grant for the tuple, keeping an existing grant id.

        Raises:
            RuntimeError: If the write still conflicts with concurrent writes after 16 attempts.
        """
        tuple_key = self._tuple_key(user_id, client_id, resource)

        async def build(pipe: "Pipeline") -> GrantRecord:
            existing_id = _as_text(await pipe.get(tuple_key))
            existing = None
            if existing_id is not None:
                await pipe.watch(self._grant_key(existing_id))
                text = _as_text(await pipe.get(self._grant_key(existing_id)))
                existing = None if text is None else GrantRecord.model_validate_json(text)
            if existing is None:
                grant = GrantRecord(
                    grant_id=generate_id(),
                    user_id=user_id,
                    client_id=client_id,
                    resource=resource,
                    scopes=list(scopes),
                    extra_claims=dict(extra_claims),
                )
            else:
                grant = existing.model_copy(
                    update={"scopes": list(scopes), "extra_claims": dict(extra_claims), "updated_at": models.utc_now()}
                )
            pipe.multi()
            pipe.set(self._grant_key(grant.grant_id), serialize_record(grant))
            pipe.set(tuple_key, grant.grant_id)
            return grant

        return await self._transaction_retrying([tuple_key], build)

    async def delete_grant(self, grant_id: str) -> None:
        """Delete the grant, then the refresh tokens it saw, then its tuple pointer. Idempotent.

        The grant goes first, with one unconditional `GETDEL`, so revocation and reuse detection always
        remove it, and a concurrent `add_refresh_token` for the grant either lands before the token
        index is read or writes nothing. The call never retries: the tuple pointer is removed only while
        it names this grant.
        """
        text = _as_text(await self._bound().getdel(self._grant_key(grant_id)))
        await self._delete_indexed_refresh_tokens(grant_id)
        if text is None:
            return
        grant = GrantRecord.model_validate_json(text)
        await self._delete_tuple_pointer(self._tuple_key(grant.user_id, grant.client_id, grant.resource), grant_id)

    async def _delete_indexed_refresh_tokens(self, grant_id: str) -> None:
        """Delete exactly the refresh keys listed in the token index and remove only those members."""
        tokens_key = self._grant_tokens_key(grant_id)
        async with self._bound().pipeline(transaction=True) as pipe:
            await pipe.watch(tokens_key)  # switches the pipeline to immediate mode so the read returns data
            members = [cast("str", _as_text(m)) for m in await pipe.zrange(tokens_key, 0, -1)]
            await pipe.unwatch()  # drop the guard: deleting exactly the members read needs none, so no WatchError
            if not members:
                return
            pipe.multi()
            pipe.delete(*(self._refresh_key(h) for h in members))
            pipe.zrem(tokens_key, *members)
            await pipe.execute()

    async def _delete_tuple_pointer(self, tuple_key: str, grant_id: str) -> None:
        """Remove the tuple pointer if it still equals `grant_id`, in one watched attempt."""
        from redis.exceptions import WatchError  # deferred: optional dependency

        async def build(pipe: "Pipeline") -> None:
            if _as_text(await pipe.get(tuple_key)) != grant_id:
                return
            pipe.multi()
            pipe.delete(tuple_key)

        try:
            await self._transaction([tuple_key], build)
        except WatchError:
            # No retry: the grant key is already gone, so no writer can point the tuple back at
            # grant_id; a conflict means another grant took the tuple, which must stay.
            return

    async def add_refresh_token(self, record: RefreshTokenRecord) -> None:
        """Insert the record, dropping expired tokens of the same grant, in one transaction.

        Writes nothing when the grant is absent, so a token never outlives its grant's deletion.

        Raises:
            RuntimeError: If the write still conflicts with concurrent writes after 16 attempts.
        """
        tokens_key = self._grant_tokens_key(record.grant_id)
        grant_key = self._grant_key(record.grant_id)

        async def build(pipe: "Pipeline") -> None:
            if not await pipe.exists(grant_key):
                return
            now = models.utc_now()
            expired = [cast("str", _as_text(m)) for m in await pipe.zrangebyscore(tokens_key, "-inf", now.timestamp())]
            expiry = refresh_token_expiry(record)
            pipe.multi()
            if expired:
                pipe.zrem(tokens_key, *expired)
                pipe.delete(*(self._refresh_key(h) for h in expired))
            pipe.zadd(tokens_key, {record.token_hash: expiry.timestamp()})
            pipe.set(self._refresh_key(record.token_hash), serialize_record(record))

        await self._transaction_retrying([tokens_key, grant_key], build)

    async def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        """Return the refresh token record, or None when absent."""
        text = _as_text(await self._bound().get(self._refresh_key(token_hash)))
        return None if text is None else RefreshTokenRecord.model_validate_json(text)

    async def mark_refresh_token_used(self, token_hash: str, used_at: datetime) -> bool:
        """Set `used_at` if unset; True for the one caller that set it.

        A concurrent change to the key makes the call return False without retrying.

        Raises:
            ValueError: If `used_at` is a naive datetime.
        """
        if used_at.utcoffset() is None:
            raise ValueError("used_at must be timezone-aware")
        from redis.exceptions import WatchError  # deferred: optional dependency

        key = self._refresh_key(token_hash)

        async def build(pipe: "Pipeline") -> bool:
            text = _as_text(await pipe.get(key))
            if text is None:
                return False
            record = RefreshTokenRecord.model_validate_json(text)
            if record.used_at is not None:
                return False
            used = record.model_copy(update={"used_at": used_at.astimezone(UTC)})
            pipe.multi()
            pipe.set(key, serialize_record(used))
            return True

        try:
            return await self._transaction([key], build)
        except WatchError:
            return False
