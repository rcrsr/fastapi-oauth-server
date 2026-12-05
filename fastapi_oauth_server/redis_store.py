"""Redis-backed ephemeral store; the `redis` package is imported only when the store is bound."""

import math
from datetime import timedelta
from typing import TYPE_CHECKING

from fastapi_oauth_server.stores import MIN_EPHEMERAL_TTL, EphemeralStore

if TYPE_CHECKING:
    from redis.asyncio import Redis

_MIN_TTL_SECONDS = int(MIN_EPHEMERAL_TTL.total_seconds())


class RedisEphemeralStore(EphemeralStore):
    """Ephemeral store on Redis; `get_and_delete` uses `GETDEL` (Redis server 6.2 or later).

    `set_if_absent` uses `SET NX EX`.

    Redis TTLs only reclaim space; expiry is checked from record timestamps elsewhere. A ttl below
    one second is raised to one second. Keys must not be evicted before their TTL, so configure
    `maxmemory-policy noeviction` (or a volatile policy that never selects these keys): a pending
    request and its user binding live under separate keys, and an independently evicted binding lets
    another signed-in holder of the request reference bind it.
    """

    def __init__(self, redis: "str | Redis", *, key_prefix: str = "fastapi-oauth-server:") -> None:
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
            raise TypeError("RedisEphemeralStore has no URL to bind from")
        self._client = redis_asyncio.from_url(self._source, decode_responses=True)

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

    def _bound(self) -> "Redis":
        if self._client is None:
            raise RuntimeError("RedisEphemeralStore is not bound; call bind() before use")
        return self._client


def _as_text(value: bytes | str | None) -> str | None:
    if isinstance(value, bytes):
        return value.decode()
    return value
