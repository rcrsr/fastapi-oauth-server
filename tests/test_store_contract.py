"""Behavior every client store and grant store must share, run against the in-memory and Redis implementations.

The `redis` param uses fakeredis. Set `OAUTH_TEST_REDIS_URL` (for example `redis://localhost:6379/15`) to also run
every test against a real Redis server through the `real-redis` param; it is skipped otherwise. Each test uses its own
random key prefix and deletes only the keys under it.
"""

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

import httpx2
import pytest
import pytest_asyncio
from fakeredis import FakeAsyncRedis, FakeServer
from fakeredis.aioredis import FakeAsyncRedisConnection
from fastapi import FastAPI

from fastapi_oauth_server import (
    ClientRecord,
    ClientStore,
    GrantStore,
    GrantType,
    InMemoryClientStore,
    InMemoryGrantStore,
    RedisClientStore,
    RedisGrantStore,
    RefreshTokenRecord,
    models,
)
from tests.conftest import machine_client

if TYPE_CHECKING:
    from redis.asyncio import Redis

_MACHINE_SECRET = "machine-secret"


def _client(client_id: str = "c1", **overrides: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": ["https://app.test/cb"]}
    fields.update(overrides)
    return ClientRecord.model_validate(fields)


def _refresh(token_hash: str = "h1", grant_id: str = "g1", **overrides: object) -> RefreshTokenRecord:
    fields: dict[str, object] = {
        "token_hash": token_hash,
        "grant_id": grant_id,
        "family_id": "f1",
        "expires_at": models.utc_now() + timedelta(days=1),
    }
    fields.update(overrides)
    return RefreshTokenRecord.model_validate(fields)


async def _grant_id(store: GrantStore, user_id: str = "u") -> str:
    """Create a grant and return its id, so a refresh token can name an existing grant."""
    return (await store.upsert_grant(user_id, "c", "r", ["a"], {})).grant_id


_WARM_CONNECTIONS = 64  # above the widest gather in this file (50 callers)


class _InterleavingConnection(FakeAsyncRedisConnection):
    """Yields to the event loop once per command round trip so concurrent coroutines interleave."""

    async def read_response(self, **kwargs: object) -> object:
        await asyncio.sleep(0)
        return await super().read_response(**kwargs)


async def _interleaving_redis() -> FakeAsyncRedis:
    """Return a client whose pool already holds connected connections.

    Opening a connection takes a Python-version-dependent number of event-loop turns (1 on 3.15, 16 on 3.11), so a
    coroutine on a fresh connection would fall behind one on a pooled connection and the race would never happen.
    Pre-connecting the pool gives every concurrent caller a warm connection and the same number of turns per command.
    """
    redis = FakeAsyncRedis(server=FakeServer(), decode_responses=True, connection_class=_InterleavingConnection)
    pool = redis.connection_pool
    connections = [await pool.get_connection() for _ in range(_WARM_CONNECTIONS)]
    for connection in connections:
        await pool.release(connection)
    return redis


@pytest.mark.unit
@pytest.mark.asyncio
async def test_interleaving_redis_exposes_lost_update() -> None:
    redis = await _interleaving_redis()

    async def increment() -> None:
        current = int(await redis.get("counter") or 0)
        await redis.set("counter", current + 1)

    await asyncio.gather(increment(), increment())

    assert await redis.get("counter") == "1"


_REAL_REDIS_URL_VARIABLE = "OAUTH_TEST_REDIS_URL"


async def _real_redis_client() -> "Redis":
    """Connect to the Redis server named by `OAUTH_TEST_REDIS_URL`, or skip the test when it is unset."""
    url = os.environ.get(_REAL_REDIS_URL_VARIABLE)
    if not url:
        pytest.skip(f"set {_REAL_REDIS_URL_VARIABLE} to run the store contract against a real Redis server")
    from redis import asyncio as redis_asyncio

    return redis_asyncio.from_url(url, decode_responses=True)


async def _drop_prefixed_keys(redis: "Redis", key_prefix: str) -> None:
    """Delete only the keys under the test's own prefix, never the whole database."""
    keys = [key async for key in redis.scan_iter(match=f"{key_prefix}*")]
    if keys:
        await redis.delete(*keys)
    await redis.aclose()


@pytest_asyncio.fixture(name="client_store", params=["memory", "redis", "real-redis"])
async def client_store_fixture(request: pytest.FixtureRequest) -> AsyncGenerator[ClientStore]:
    if request.param == "memory":
        yield InMemoryClientStore()
    elif request.param == "redis":
        store = RedisClientStore(await _interleaving_redis())
        store.bind()
        yield store
    else:
        redis = await _real_redis_client()
        key_prefix = f"oauth-test-{uuid.uuid4().hex}:"
        store = RedisClientStore(redis, key_prefix=key_prefix)
        store.bind()
        yield store
        await _drop_prefixed_keys(redis, key_prefix)


@pytest_asyncio.fixture(name="grant_store", params=["memory", "redis", "real-redis"])
async def grant_store_fixture(request: pytest.FixtureRequest) -> AsyncGenerator[GrantStore]:
    if request.param == "memory":
        yield InMemoryGrantStore()
    elif request.param == "redis":
        store = RedisGrantStore(await _interleaving_redis())
        store.bind()
        yield store
    else:
        redis = await _real_redis_client()
        key_prefix = f"oauth-test-{uuid.uuid4().hex}:"
        store = RedisGrantStore(redis, key_prefix=key_prefix)
        store.bind()
        yield store
        await _drop_prefixed_keys(redis, key_prefix)


# ---------------------------------------------------------------- client stores


@pytest.mark.unit
@pytest.mark.asyncio
async def test_get_client_returns_none_when_absent(client_store: ClientStore) -> None:
    assert await client_store.get_client("missing") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_client_secret_false_for_client_without_secret(client_store: ClientStore) -> None:
    await client_store.create_client(_client(), None)

    assert await client_store.verify_client_secret("c1", "") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_stores_record_and_verifies_secret(client_store: ClientStore) -> None:
    await client_store.create_client(_client(), "s3cret")

    stored = await client_store.get_client("c1")
    assert stored is not None
    assert stored.client_id == "c1"
    assert stored.redirect_uris == ["https://app.test/cb"]
    assert await client_store.verify_client_secret("c1", "s3cret") is True
    assert await client_store.verify_client_secret("c1", "wrong") is False
    assert await client_store.verify_client_secret("missing", "s3cret") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_mark_client_claimed_is_idempotent(client_store: ClientStore) -> None:
    await client_store.create_client(_client(claimed=False), None)

    await client_store.mark_client_claimed("c1")
    await client_store.mark_client_claimed("c1")
    await client_store.mark_client_claimed("missing")

    stored = await client_store.get_client("c1")
    assert stored is not None
    assert stored.claimed is True


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_refuses_existing_client_id(client_store: ClientStore) -> None:
    await client_store.create_client(_client("c1", client_name="first"), "secret")

    with pytest.raises(ValueError, match="already exists"):
        await client_store.create_client(_client("c1", client_name="second"), "second")

    stored = await client_store.get_client("c1")
    assert stored is not None
    assert stored.client_name == "first"
    assert await client_store.verify_client_secret("c1", "secret") is True
    assert await client_store.verify_client_secret("c1", "second") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_concurrent_calls_with_one_id_yield_one_winner(client_store: ClientStore) -> None:
    outcomes = await asyncio.gather(
        *(client_store.create_client(_client("c1", client_name=f"n{i}"), f"secret-{i}") for i in range(10)),
        return_exceptions=True,
    )

    failures = [o for o in outcomes if isinstance(o, BaseException)]
    assert sum(o is None for o in outcomes) == 1
    assert len(failures) == 9
    assert all(isinstance(f, ValueError) for f in failures)
    winner = next(i for i, o in enumerate(outcomes) if o is None)
    stored = await client_store.get_client("c1")
    assert stored is not None
    assert stored.client_name == f"n{winner}"
    assert await client_store.verify_client_secret("c1", f"secret-{winner}") is True
    assert await client_store.verify_client_secret("c1", f"secret-{(winner + 1) % 10}") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_purges_unclaimed_client_but_keeps_claimed_client(
    client_store: ClientStore, frozen_clock: list[datetime]
) -> None:
    await client_store.create_client(_client("unclaimed", claimed=False), "s")
    await client_store.create_client(_client("claimed"), "s")
    frozen_clock[0] += timedelta(days=2)

    await client_store.create_client(_client("fresh", claimed=False), None)

    assert await client_store.get_client("unclaimed") is None
    assert await client_store.verify_client_secret("unclaimed", "s") is False
    assert await client_store.get_client("claimed") is not None
    assert await client_store.verify_client_secret("claimed", "s") is True
    assert await client_store.get_client("fresh") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_is_empty_for_empty_store(client_store: ClientStore) -> None:
    assert await client_store.grant_types_in_use() == frozenset()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_returns_union_over_clients(client_store: ClientStore) -> None:
    await client_store.create_client(_client("a"), None)
    await client_store.create_client(machine_client("m"), _MACHINE_SECRET)

    assert await client_store.grant_types_in_use() == frozenset(
        {GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN, GrantType.CLIENT_CREDENTIALS}
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_excludes_disabled_clients(client_store: ClientStore) -> None:
    await client_store.create_client(_client("a"), None)
    await client_store.create_client(machine_client("m", disabled=True), _MACHINE_SECRET)

    assert await client_store.grant_types_in_use() == frozenset({GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN})


@pytest.mark.integration
@pytest.mark.asyncio
async def test_grant_types_in_use_follows_clients_created_and_deleted(client_store: ClientStore) -> None:
    await client_store.create_client(machine_client("m"), _MACHINE_SECRET)
    assert GrantType.CLIENT_CREDENTIALS in await client_store.grant_types_in_use()

    await client_store.delete_client("m")

    assert await client_store.grant_types_in_use() == frozenset()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_drops_types_of_purged_unclaimed_client(
    client_store: ClientStore, frozen_clock: list[datetime]
) -> None:
    await client_store.create_client(machine_client("m", claimed=False), _MACHINE_SECRET)
    assert await client_store.grant_types_in_use() == frozenset({GrantType.CLIENT_CREDENTIALS})
    frozen_clock[0] += timedelta(days=2)

    await client_store.create_client(_client("a"), None)

    assert await client_store.grant_types_in_use() == frozenset({GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN})


# ---------------------------------------------------------------- grant stores


@pytest.mark.unit
@pytest.mark.asyncio
async def test_find_and_get_grant_return_stored_grant(grant_store: GrantStore) -> None:
    grant = await grant_store.upsert_grant(None, "c", "r", ["a"], {})

    assert await grant_store.get_grant(grant.grant_id) == grant
    assert await grant_store.find_grant(None, "c", "r") == grant
    assert await grant_store.find_grant("u", "c", "r") is None
    assert await grant_store.get_grant("missing") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_add_refresh_token_then_get_returns_record(grant_store: GrantStore) -> None:
    record = _refresh(grant_id=await _grant_id(grant_store))

    await grant_store.add_refresh_token(record)

    assert await grant_store.get_refresh_token("h1") == record
    assert await grant_store.get_refresh_token("missing") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_add_refresh_token_writes_nothing_when_grant_is_absent(grant_store: GrantStore) -> None:
    await grant_store.add_refresh_token(_refresh("h1", "missing-grant"))

    assert await grant_store.get_refresh_token("h1") is None
    grant_id = await _grant_id(grant_store)
    await grant_store.delete_grant(grant_id)
    await grant_store.add_refresh_token(_refresh("h2", grant_id))
    assert await grant_store.get_refresh_token("h2") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_creates_then_updates_keeping_grant_id(grant_store: GrantStore) -> None:
    first = await grant_store.upsert_grant("u", "c", "r", ["a"], {"k": 1})
    second = await grant_store.upsert_grant("u", "c", "r", ["a", "b"], {"k": 2})

    assert second.grant_id == first.grant_id
    assert second.scopes == ["a", "b"]
    assert second.extra_claims == {"k": 2}
    assert second.created_at == first.created_at
    assert second.updated_at >= first.updated_at
    other = await grant_store.upsert_grant(None, "c", "r", ["a"], {})
    assert other.grant_id != first.grant_id


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_concurrent_calls_yield_one_grant(grant_store: GrantStore) -> None:
    # Each conflict a caller hits comes from another caller's commit, and a caller's attempts do not overlap in
    # time, so N callers conflict at most N - 1 times each. The Redis store makes 16 attempts: 16 callers always finish.
    grants = await asyncio.gather(*(grant_store.upsert_grant("u", "c", "r", ["a"], {}) for _ in range(16)))

    assert len({g.grant_id for g in grants}) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_with_null_user_returns_same_grant_id_and_find_grant_finds_it(
    grant_store: GrantStore,
) -> None:
    first = await grant_store.upsert_grant(None, "c", "r", ["a"], {})
    second = await grant_store.upsert_grant(None, "c", "r", ["a", "b"], {})

    assert second.grant_id == first.grant_id
    found = await grant_store.find_grant(None, "c", "r")
    assert found is not None
    assert found.grant_id == first.grant_id
    assert found.user_id is None
    assert found.scopes == ["a", "b"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_find_grant_does_not_match_null_user_with_text_none(grant_store: GrantStore) -> None:
    await grant_store.upsert_grant(None, "c", "r", ["a"], {})

    assert await grant_store.find_grant("None", "c", "r") is None
    assert await grant_store.find_grant("u", "c", "r") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_gives_empty_user_a_different_grant_than_null_user(grant_store: GrantStore) -> None:
    null_user = await grant_store.upsert_grant(None, "c", "r", ["a"], {})
    empty_user = await grant_store.upsert_grant("", "c", "r", ["a"], {})

    assert empty_user.grant_id != null_user.grant_id
    found_empty = await grant_store.find_grant("", "c", "r")
    found_null = await grant_store.find_grant(None, "c", "r")
    assert found_empty is not None
    assert found_null is not None
    assert found_empty.grant_id == empty_user.grant_id
    assert found_null.grant_id == null_user.grant_id


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_concurrent_calls_with_null_user_yield_one_grant(grant_store: GrantStore) -> None:
    grants = await asyncio.gather(*(grant_store.upsert_grant(None, "c", "r", ["a"], {}) for _ in range(16)))

    assert len({g.grant_id for g in grants}) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_upsert_grant_round_trips_extra_claims_json(grant_store: GrantStore) -> None:
    claims: dict[str, object] = {"org": "acme", "n": 3, "ratio": 1.5, "ok": True, "none": None, "tags": ["a", {"b": 2}]}

    grant = await grant_store.upsert_grant("u", "c", "r", ["a"], claims)

    assert grant.extra_claims == claims
    fetched = await grant_store.get_grant(grant.grant_id)
    found = await grant_store.find_grant("u", "c", "r")
    assert fetched is not None
    assert found is not None
    assert fetched.extra_claims == claims
    assert found.extra_claims == claims


@pytest.mark.unit
@pytest.mark.asyncio
async def test_delete_grant_removes_grant_and_all_its_tokens(grant_store: GrantStore) -> None:
    grant = await grant_store.upsert_grant("u", "c", "r", ["a"], {})
    keep = await grant_store.upsert_grant("u2", "c", "r", ["a"], {})
    await grant_store.add_refresh_token(_refresh("h1", grant.grant_id))
    await grant_store.add_refresh_token(_refresh("h2", grant.grant_id))
    await grant_store.add_refresh_token(_refresh("h3", keep.grant_id))

    await grant_store.delete_grant(grant.grant_id)
    await grant_store.delete_grant(grant.grant_id)

    assert await grant_store.get_grant(grant.grant_id) is None
    assert await grant_store.find_grant("u", "c", "r") is None
    assert await grant_store.get_refresh_token("h1") is None
    assert await grant_store.get_refresh_token("h2") is None
    assert await grant_store.get_refresh_token("h3") is not None
    assert await grant_store.get_grant(keep.grant_id) is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_delete_grant_of_unknown_grant_leaves_tokens_of_other_grants(grant_store: GrantStore) -> None:
    kept = await _grant_id(grant_store)
    await grant_store.add_refresh_token(_refresh("h2", kept))

    await grant_store.delete_grant("missing-grant")

    assert await grant_store.get_refresh_token("h2") is not None
    assert await grant_store.get_grant(kept) is not None


async def _after_yields(count: int, operation: Awaitable[object]) -> None:
    for _ in range(count):
        await asyncio.sleep(0)
    await operation


@pytest.mark.unit
@pytest.mark.asyncio
async def test_delete_grant_concurrent_with_issuance_leaves_no_token_of_grant(grant_store: GrantStore) -> None:
    for delay in range(11):
        for delayed_side in ("delete", "issue"):
            grant = await grant_store.upsert_grant(f"u{delay}{delayed_side}", "c", "r", ["a"], {})
            seeded, issued = f"seed-{delay}-{delayed_side}", f"issued-{delay}-{delayed_side}"
            await grant_store.add_refresh_token(_refresh(seeded, grant.grant_id))

            await asyncio.gather(
                _after_yields(delay if delayed_side == "delete" else 0, grant_store.delete_grant(grant.grant_id)),
                _after_yields(
                    delay if delayed_side == "issue" else 0,
                    grant_store.add_refresh_token(_refresh(issued, grant.grant_id)),
                ),
            )

            assert await grant_store.get_grant(grant.grant_id) is None
            assert await grant_store.get_refresh_token(seeded) is None
            assert await grant_store.get_refresh_token(issued) is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_add_refresh_token_drops_expired_tokens_of_same_grant_only(
    grant_store: GrantStore, frozen_clock: list[datetime]
) -> None:
    soon = models.utc_now() + timedelta(minutes=1)
    g1, g2 = await _grant_id(grant_store, "u1"), await _grant_id(grant_store, "u2")
    await grant_store.add_refresh_token(_refresh("idle", g1, expires_at=soon))
    await grant_store.add_refresh_token(_refresh("capped", g1, absolute_expires_at=soon))
    await grant_store.add_refresh_token(_refresh("other", g2, expires_at=soon))
    frozen_clock[0] += timedelta(minutes=2)

    await grant_store.add_refresh_token(_refresh("new", g1, expires_at=models.utc_now() + timedelta(days=1)))

    assert await grant_store.get_refresh_token("idle") is None
    assert await grant_store.get_refresh_token("capped") is None
    assert await grant_store.get_refresh_token("new") is not None
    assert await grant_store.get_refresh_token("other") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_add_refresh_token_keeps_used_unexpired_token_for_reuse_detection(
    grant_store: GrantStore, frozen_clock: list[datetime]
) -> None:
    g1 = await _grant_id(grant_store)
    await grant_store.add_refresh_token(_refresh("used", g1))
    await grant_store.mark_refresh_token_used("used", models.utc_now())
    frozen_clock[0] += timedelta(minutes=2)

    await grant_store.add_refresh_token(_refresh("next", g1))

    kept = await grant_store.get_refresh_token("used")
    assert kept is not None
    assert kept.used_at is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_get_refresh_token_keeps_expired_used_token_until_next_add_for_grant(
    grant_store: GrantStore, frozen_clock: list[datetime]
) -> None:
    g1 = await _grant_id(grant_store)
    await grant_store.add_refresh_token(_refresh("used", g1, expires_at=models.utc_now() + timedelta(minutes=1)))
    await grant_store.mark_refresh_token_used("used", models.utc_now())
    frozen_clock[0] += timedelta(minutes=2)

    kept = await grant_store.get_refresh_token("used")
    assert kept is not None
    assert kept.used_at is not None

    await grant_store.add_refresh_token(_refresh("next", g1))

    assert await grant_store.get_refresh_token("used") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_mark_refresh_token_used_sets_once_and_returns_false_for_absent_token(grant_store: GrantStore) -> None:
    await grant_store.add_refresh_token(_refresh(grant_id=await _grant_id(grant_store)))
    used_at = models.utc_now()

    assert await grant_store.mark_refresh_token_used("h1", used_at) is True
    assert await grant_store.mark_refresh_token_used("h1", used_at + timedelta(seconds=5)) is False
    assert await grant_store.mark_refresh_token_used("missing", used_at) is False
    stored = await grant_store.get_refresh_token("h1")
    assert stored is not None
    assert stored.used_at == used_at


@pytest.mark.unit
@pytest.mark.asyncio
async def test_mark_refresh_token_used_concurrent_calls_yield_one_true(grant_store: GrantStore) -> None:
    await grant_store.add_refresh_token(_refresh(grant_id=await _grant_id(grant_store)))

    results = await asyncio.gather(*(grant_store.mark_refresh_token_used("h1", models.utc_now()) for _ in range(50)))

    assert results.count(True) == 1
    assert results.count(False) == 49


@pytest.mark.unit
@pytest.mark.asyncio
async def test_mark_refresh_token_used_rejects_naive_datetime(grant_store: GrantStore) -> None:
    await grant_store.add_refresh_token(_refresh("h1", await _grant_id(grant_store)))

    with pytest.raises(ValueError, match="timezone-aware"):
        await grant_store.mark_refresh_token_used("h1", datetime(2030, 1, 1))

    record = await grant_store.get_refresh_token("h1")
    assert record is not None
    assert record.used_at is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_mark_refresh_token_used_normalizes_to_utc(grant_store: GrantStore) -> None:
    await grant_store.add_refresh_token(_refresh("h1", await _grant_id(grant_store)))
    used_at = datetime(2030, 1, 1, 12, tzinfo=timezone(timedelta(hours=2)))

    await grant_store.mark_refresh_token_used("h1", used_at)

    record = await grant_store.get_refresh_token("h1")
    assert record is not None
    assert record.used_at == used_at
    assert record.used_at.utcoffset() == timedelta(0)


# ---------------------------------------------------------------- server with Redis stores built from a URL


@pytest.mark.integration
@pytest.mark.asyncio
async def test_oauth_server_with_url_built_redis_stores_issues_client_credentials_token(
    monkeypatch: pytest.MonkeyPatch,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    server = FakeServer()
    monkeypatch.setattr(
        "redis.asyncio.from_url",
        lambda _url, **_options: FakeAsyncRedis(server=server, decode_responses=True),
    )
    clients = RedisClientStore("redis://localhost:6379/0")
    grants = RedisGrantStore("redis://localhost:6379/1")
    http = make_client(make_app(client_store=clients, grant_store=grants))
    await clients.create_client(machine_client("m1"), _MACHINE_SECRET)

    metadata = await http.get("/.well-known/oauth-authorization-server")
    token = await http.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": "m1", "client_secret": _MACHINE_SECRET},
    )

    assert "client_credentials" in metadata.json()["grant_types_supported"]
    assert token.status_code == 200
    assert "access_token" in token.json()
