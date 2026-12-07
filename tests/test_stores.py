"""Unit tests for records, the clock, and the in-memory stores."""

import asyncio
import base64
import hashlib
import json
import logging
import re
import socket
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
import pytest_asyncio
from fakeredis import FakeAsyncRedis, FakeServer
from fastapi import FastAPI
from pydantic import BaseModel, ValidationError
from redis.exceptions import WatchError

from fastapi_oauth_server import ClientMetadataConfig, MetadataResponse, OAuthServer, cimd, redis_store, stores
from fastapi_oauth_server.cimd import fetch_client_document
from fastapi_oauth_server.constants import AuthMethod, GrantType
from fastapi_oauth_server.crypto import hash_token
from fastapi_oauth_server.models import (
    EPHEMERAL_LIFETIME,
    AccessTokenClaims,
    AuthorizationCode,
    CachedClientMetadata,
    ClientRecord,
    GrantRecord,
    PendingAuthorization,
    RefreshTokenRecord,
    parse_record,
    serialize_record,
    utc_now,
)
from fastapi_oauth_server.redis_store import RedisClientStore, RedisEphemeralStore, RedisGrantStore
from fastapi_oauth_server.stores import (
    ClientStore,
    EphemeralStore,
    GrantStore,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    InMemoryGrantStore,
    code_grant_key,
    code_key,
    pending_key,
    warn_in_memory_stores,
)
from tests.conftest import ServerKwargs, machine_client


def _client(client_id: str = "c1", **overrides: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": ["https://app.test/cb"]}
    fields.update(overrides)
    return ClientRecord.model_validate(fields)


def _refresh(token_hash: str = "h1", grant_id: str = "g1", **overrides: object) -> RefreshTokenRecord:
    fields: dict[str, object] = {
        "token_hash": token_hash,
        "grant_id": grant_id,
        "family_id": "f1",
        "expires_at": utc_now() + timedelta(days=1),
    }
    fields.update(overrides)
    return RefreshTokenRecord.model_validate(fields)


@pytest.fixture(name="client_store")
def client_store_fixture() -> InMemoryClientStore:
    return InMemoryClientStore()


@pytest.fixture(name="grant_store")
def grant_store_fixture() -> InMemoryGrantStore:
    return InMemoryGrantStore()


@pytest.fixture(name="ephemeral_store")
def ephemeral_store_fixture() -> InMemoryEphemeralStore:
    return InMemoryEphemeralStore()


@pytest.mark.unit
def test_code_grant_key_is_hashed_and_distinct_from_code_key() -> None:
    key = code_grant_key("abc")

    assert key == f"codegrant:{hashlib.sha256(b'abc').hexdigest()}"
    assert "abc" not in key
    assert key != code_key("abc")


@pytest.mark.unit
def test_hash_token_returns_lowercase_hex_sha256_of_utf8() -> None:
    token = "tökën"

    result = hash_token(token)

    assert result == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", result)


@pytest.mark.unit
def test_code_key_is_namespaced_lowercase_hex_sha256_of_code() -> None:
    key = code_key("abc")

    assert key == f"code:{hashlib.sha256(b'abc').hexdigest()}"
    assert "abc" not in key


@pytest.mark.unit
@pytest.mark.parametrize(
    "overrides",
    [{"application_type": "service"}, {"logo_uri": "http://app.test/logo.png"}, {"client_uri": "ftp://app.test"}],
)
def test_create_client_record_rejects_invalid_type_and_non_https_urls(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _client("c1", **overrides)


@pytest.mark.unit
def test_create_client_record_accepts_native_type_and_https_urls() -> None:
    record = _client(
        "c1", application_type="native", logo_uri="https://app.test/logo.png", client_uri="https://app.test"
    )

    assert record.application_type == "native"
    assert record.logo_uri == "https://app.test/logo.png"


@pytest.mark.unit
def test_create_client_record_applies_defaults() -> None:
    client = _client()

    assert client.token_endpoint_auth_method == AuthMethod.NONE
    assert client.grant_types == [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN]
    assert client.claimed is True
    assert client.disabled is False
    assert client.scope is None
    assert client.created_at.utcoffset() == timedelta(0)


@pytest.mark.unit
def test_create_client_record_rejects_invalid_fields() -> None:
    with pytest.raises(ValueError):
        _client(client_id="")
    with pytest.raises(ValueError):
        _client(client_id="x" * 256)
    with pytest.raises(ValueError):
        _client(redirect_uris=[])
    with pytest.raises(ValueError):
        _client(redirect_uris=[f"https://a.test/{i}" for i in range(11)])


@pytest.mark.unit
def test_normalize_datetime_converts_to_utc_and_rejects_naive() -> None:
    plus_two = timezone(timedelta(hours=2))

    client = _client(created_at=datetime(2030, 1, 1, 12, 0, tzinfo=plus_two))

    assert client.created_at == datetime(2030, 1, 1, 10, 0, tzinfo=UTC)
    assert client.created_at.utcoffset() == timedelta(0)
    with pytest.raises(ValueError):
        _client(created_at=datetime(2030, 1, 1, 12, 0))


@pytest.mark.unit
def test_utc_now_returns_aware_utc() -> None:
    assert utc_now().utcoffset() == timedelta(0)


@pytest.mark.unit
def test_create_grant_record_defaults() -> None:
    grant = GrantRecord(grant_id="g", client_id="c", resource="r", scopes=["a"])

    assert grant.user_id is None
    assert grant.extra_claims == {}
    assert grant.created_at.utcoffset() == timedelta(0)
    assert grant.updated_at.utcoffset() == timedelta(0)


@pytest.mark.unit
def test_create_refresh_record_defaults() -> None:
    record = _refresh()

    assert record.used_at is None
    assert record.absolute_expires_at is None


@pytest.mark.unit
def test_access_token_claims_is_plain_dict() -> None:
    claims = AccessTokenClaims(
        iss="i", sub="s", aud="a", client_id="c", scope="x y", jti="j", iat=1, exp=2, grant_id="g"
    )

    assert type(claims) is dict
    assert claims["scope"] == "x y"


@pytest.mark.unit
def test_ephemeral_lifetime_is_fixed_600_seconds() -> None:
    assert timedelta(seconds=600) == EPHEMERAL_LIFETIME


@pytest.mark.unit
def test_parse_record_round_trips_ephemeral_records() -> None:
    pending = PendingAuthorization(client_id="c", code_challenge="x" * 43, scopes=["a"], resource="r")
    code = AuthorizationCode(
        client_id="c", code_challenge="x" * 43, scopes=["a"], resource="r", hook_values={"k": [1, "v"]}
    )
    cached = CachedClientMetadata(document={"client_id": "u"}, expires_at=utc_now())

    assert parse_record(PendingAuthorization, serialize_record(pending)) == pending
    assert parse_record(AuthorizationCode, serialize_record(code)) == code
    assert parse_record(CachedClientMetadata, serialize_record(cached)) == cached
    assert pending.redirect_uri is None


@pytest.mark.unit
@pytest.mark.parametrize("value", [None, "", "not json", "[]", '{"client_id": 5}', '{"unrelated": true}'])
def test_parse_record_returns_none_for_unreadable_value(value: str | None) -> None:
    assert parse_record(PendingAuthorization, value) is None


@pytest.mark.unit
@pytest.mark.parametrize("store_type", [ClientStore, GrantStore, EphemeralStore])
def test_instantiate_abstract_store_raises_type_error(store_type: type) -> None:
    with pytest.raises(TypeError):
        store_type()


@pytest.mark.unit
def test_instantiate_store_missing_method_raises_type_error() -> None:
    class IncompleteEphemeralStore(EphemeralStore):
        async def set(self, key: str, value: str, ttl: timedelta) -> None:
            return None

        async def get(self, key: str) -> str | None:
            return None

    with pytest.raises(TypeError):
        IncompleteEphemeralStore()  # ty: ignore[abstract-method-in-instantiation]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_never_keeps_plaintext_secret(client_store: InMemoryClientStore) -> None:
    secret = "plaintext-secret-value"

    await client_store.create_client(_client(), secret)

    assert secret not in repr(vars(client_store))
    assert hash_token(secret) in client_store._secret_hashes.values()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_delete_client_is_idempotent_and_drops_secret(client_store: InMemoryClientStore) -> None:
    client_store.add(_client(), "s")

    await client_store.delete_client("c1")
    await client_store.delete_client("c1")

    assert await client_store.get_client("c1") is None
    assert await client_store.verify_client_secret("c1", "s") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_purges_expired_unclaimed_clients(frozen_clock: list[datetime]) -> None:
    store = InMemoryClientStore(unclaimed_lifetime=timedelta(hours=1))
    await store.create_client(_client("old-unclaimed", claimed=False), "s")
    await store.create_client(_client("old-claimed"), None)
    frozen_clock[0] += timedelta(hours=2)
    await store.create_client(_client("fresh", claimed=False), None)

    assert await store.get_client("old-unclaimed") is None
    assert await store.verify_client_secret("old-unclaimed", "s") is False
    assert await store.get_client("old-claimed") is not None
    assert await store.get_client("fresh") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_keeps_unclaimed_client_within_default_lifetime(frozen_clock: list[datetime]) -> None:
    store = InMemoryClientStore()
    await store.create_client(_client("a", claimed=False), None)
    frozen_clock[0] += timedelta(hours=23)

    await store.create_client(_client("b"), None)

    assert await store.get_client("a") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_create_client_sweeps_expired_unclaimed_clients_once_per_interval(
    frozen_clock: list[datetime],
) -> None:
    store = InMemoryClientStore(unclaimed_lifetime=timedelta(hours=1))
    store.add(_client("seed"))
    store.add(_client("stale", claimed=False, created_at=utc_now() - timedelta(hours=2)))

    assert await store.get_client("stale") is not None
    frozen_clock[0] += timedelta(seconds=61)
    store.add(_client("later"))

    assert await store.get_client("stale") is None


@pytest.mark.unit
@pytest.mark.parametrize("lifetime", [timedelta(0), timedelta(seconds=-1)])
def test_create_client_store_rejects_non_positive_unclaimed_lifetime(lifetime: timedelta) -> None:
    with pytest.raises(ValueError, match="unclaimed_lifetime"):
        InMemoryClientStore(unclaimed_lifetime=lifetime)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_add_replaces_existing_client_id(client_store: InMemoryClientStore) -> None:
    client_store.add(_client("c1", client_name="first"), "secret")

    client_store.add(_client("c1", client_name="second"))

    stored = await client_store.get_client("c1")
    assert stored is not None
    assert stored.client_name == "second"
    assert await client_store.verify_client_secret("c1", "secret") is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_delete_grant_leaves_no_index_entries_in_memory_store(grant_store: InMemoryGrantStore) -> None:
    g1 = (await grant_store.upsert_grant("u1", "c1", "r", ["a"], {})).grant_id
    g2 = (await grant_store.upsert_grant("u2", "c1", "r", ["a"], {})).grant_id
    await grant_store.add_refresh_token(_refresh("h1", g1))
    await grant_store.add_refresh_token(_refresh("h2", g2))
    assert set(grant_store._refresh_tokens) == {"h1", "h2"}
    assert set(grant_store._token_hashes_by_grant) == {g1, g2}

    await grant_store.delete_grant(g1)
    await grant_store.add_refresh_token(_refresh("h3", g2))
    assert set(grant_store._refresh_tokens) == {"h2", "h3"}
    await grant_store.delete_grant(g2)

    assert grant_store._refresh_tokens == {}
    assert grant_store._token_hashes_by_grant == {}


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_ephemeral_overwrites_and_get_reads(ephemeral_store: InMemoryEphemeralStore) -> None:
    await ephemeral_store.set("k", "v1", timedelta(seconds=10))
    await ephemeral_store.set("k", "v2", timedelta(seconds=10))

    assert await ephemeral_store.get("k") == "v2"
    assert await ephemeral_store.get("missing") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_get_ephemeral_returns_none_after_ttl(
    ephemeral_store: InMemoryEphemeralStore, frozen_clock: list[datetime]
) -> None:
    await ephemeral_store.set("k", "v", timedelta(seconds=10))
    await ephemeral_store.set("k2", "v", timedelta(seconds=10))
    frozen_clock[0] += timedelta(seconds=11)

    assert await ephemeral_store.get("k") is None
    assert await ephemeral_store.get_and_delete("k2") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_ephemeral_sweeps_expired_entries_when_threshold_is_crossed(
    monkeypatch: pytest.MonkeyPatch, frozen_clock: list[datetime]
) -> None:
    monkeypatch.setattr(stores, "_EPHEMERAL_SWEEP_FLOOR", 3)
    store = InMemoryEphemeralStore()
    for index in range(3):
        await store.set(f"old{index}", "v", timedelta(seconds=1))
    frozen_clock[0] += timedelta(seconds=5)

    await store.set("new", "v", timedelta(seconds=1))

    assert list(store._entries) == ["new"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_ephemeral_does_not_sweep_below_threshold(
    ephemeral_store: InMemoryEphemeralStore, frozen_clock: list[datetime]
) -> None:
    await ephemeral_store.set("old", "v", timedelta(seconds=1))
    frozen_clock[0] += timedelta(seconds=5)

    await ephemeral_store.set("new", "v", timedelta(seconds=1))

    assert await ephemeral_store.get("old") is None
    assert await ephemeral_store.get("new") == "v"
    assert set(ephemeral_store._entries) <= {"old", "new"}


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-30), timedelta(milliseconds=10)])
async def test_set_ephemeral_raises_short_ttl_to_one_second(
    ephemeral_store: InMemoryEphemeralStore, frozen_clock: list[datetime], ttl: timedelta
) -> None:
    await ephemeral_store.set("k", "v", ttl)
    assert await ephemeral_store.get("k") == "v"
    frozen_clock[0] += timedelta(seconds=1)

    assert await ephemeral_store.get("k") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_if_absent_raises_non_positive_ttl_to_one_second(
    ephemeral_store: InMemoryEphemeralStore, frozen_clock: list[datetime]
) -> None:
    stored = await ephemeral_store.set_if_absent("k", "v", timedelta(seconds=-5))

    assert stored is True
    assert await ephemeral_store.get("k") == "v"
    assert await ephemeral_store.set_if_absent("k", "other", timedelta(seconds=-5)) is False
    frozen_clock[0] += timedelta(seconds=1)
    assert await ephemeral_store.set_if_absent("k", "again", timedelta(seconds=1)) is True


@pytest.mark.unit
@pytest.mark.asyncio
async def test_get_and_delete_removes_value(ephemeral_store: InMemoryEphemeralStore) -> None:
    await ephemeral_store.set("k", "v", timedelta(seconds=10))

    assert await ephemeral_store.get_and_delete("k") == "v"
    assert await ephemeral_store.get_and_delete("k") is None
    assert await ephemeral_store.get("k") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_get_and_delete_concurrent_calls_yield_one_value(ephemeral_store: InMemoryEphemeralStore) -> None:
    await ephemeral_store.set("k", "v", timedelta(seconds=10))

    results = await asyncio.gather(*(ephemeral_store.get_and_delete("k") for _ in range(50)))

    assert [r for r in results if r is not None] == ["v"]


@pytest.fixture(name="reset_warning")
def reset_warning_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stores, "_in_memory_warned", False)


@pytest.mark.unit
@pytest.mark.usefixtures("reset_warning")
def test_warn_in_memory_stores_logs_once_across_calls(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="fastapi_oauth_server.stores"):
        warn_in_memory_stores()
        warn_in_memory_stores()

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "lost on restart" in warnings[0].getMessage()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_patching_models_clock_alone_moves_store_expiry_and_record_defaults(
    frozen_clock: list[datetime], ephemeral_store: InMemoryEphemeralStore
) -> None:
    start = frozen_clock[0]
    await ephemeral_store.set("k", "v", timedelta(seconds=10))
    first = _client("c-first")
    frozen_clock[0] += timedelta(seconds=11)
    second = _client("c-second")

    assert await ephemeral_store.get("k") is None
    assert first.created_at == start
    assert second.created_at == start + timedelta(seconds=11)


@pytest.fixture(name="fake_server")
def fake_server_fixture() -> FakeServer:
    return FakeServer()


@pytest.fixture(name="redis_client")
def redis_client_fixture(fake_server: FakeServer) -> FakeAsyncRedis:
    return FakeAsyncRedis(server=fake_server, decode_responses=True)


@pytest.fixture(name="redis_store")
def redis_store_fixture(redis_client: FakeAsyncRedis) -> RedisEphemeralStore:
    store = RedisEphemeralStore(redis_client)
    store.bind()
    return store


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_sets_gets_and_deletes_value(redis_store: RedisEphemeralStore) -> None:
    await redis_store.set("k", "v", timedelta(seconds=60))

    assert await redis_store.get("k") == "v"
    assert await redis_store.get_and_delete("k") == "v"
    assert await redis_store.get("k") is None
    assert await redis_store.get_and_delete("k") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_set_overwrites_existing_value(redis_store: RedisEphemeralStore) -> None:
    await redis_store.set("k", "one", timedelta(seconds=60))
    await redis_store.set("k", "two", timedelta(seconds=60))

    assert await redis_store.get("k") == "two"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_applies_ttl_and_key_prefix(
    redis_store: RedisEphemeralStore, redis_client: FakeAsyncRedis
) -> None:
    await redis_store.set("k", "v", timedelta(seconds=90))

    assert await redis_client.ttl("fastapi-oauth-server:k") in range(1, 91)
    assert await redis_client.get("k") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_rounds_subsecond_ttl_up_to_one_second(
    redis_store: RedisEphemeralStore, redis_client: FakeAsyncRedis
) -> None:
    await redis_store.set("k", "v", timedelta(milliseconds=10))

    assert await redis_client.ttl("fastapi-oauth-server:k") == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_uses_custom_key_prefix(redis_client: FakeAsyncRedis) -> None:
    store = RedisEphemeralStore(redis_client, key_prefix="custom:")
    store.bind()

    await store.set("k", "v", timedelta(seconds=60))

    assert await redis_client.get("custom:k") == "v"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_decodes_bytes_from_client(fake_server: FakeServer) -> None:
    store = RedisEphemeralStore(FakeAsyncRedis(server=fake_server))
    store.bind()
    await store.set("k", "v", timedelta(seconds=60))

    assert await store.get("k") == "v"
    assert await store.get_and_delete("k") == "v"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_concurrent_get_and_delete_yields_one_value(redis_store: RedisEphemeralStore) -> None:
    await redis_store.set("code", "secret", timedelta(seconds=60))

    results = await asyncio.gather(*(redis_store.get_and_delete("code") for _ in range(50)))

    assert [r for r in results if r is not None] == ["secret"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_get_and_delete_issues_single_getdel_command(
    redis_store: RedisEphemeralStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    original = redis_client.getdel

    async def spy(name: str) -> object:
        calls.append(name)
        return await original(name)

    monkeypatch.setattr(redis_client, "getdel", spy)
    await redis_store.set("code", "secret", timedelta(seconds=60))

    assert await redis_store.get_and_delete("code") == "secret"

    assert calls == ["fastapi-oauth-server:code"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_set_if_absent_issues_single_set_with_nx_and_expiry(
    redis_store: RedisEphemeralStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, str, dict[str, object]]] = []
    original = redis_client.set

    async def spy(name: str, value: str, **options: object) -> object:
        calls.append((name, value, options))
        return await original(name, value, **options)

    monkeypatch.setattr(redis_client, "set", spy)

    assert await redis_store.set_if_absent("jti", "1", timedelta(seconds=30))

    assert calls == [("fastapi-oauth-server:jti", "1", {"ex": 30, "nx": True})]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_value_survives_second_instance_on_same_server(
    redis_store: RedisEphemeralStore, fake_server: FakeServer
) -> None:
    await redis_store.set("k", "v", timedelta(seconds=60))
    second = RedisEphemeralStore(FakeAsyncRedis(server=fake_server, decode_responses=True))
    second.bind()

    assert await second.get("k") == "v"


@pytest.mark.unit
def test_redis_store_construction_does_not_import_redis() -> None:
    code = (
        "import sys; from fastapi_oauth_server.redis_store import "
        "RedisClientStore, RedisEphemeralStore, RedisGrantStore; "
        "RedisEphemeralStore('redis://localhost:6379/0'); "
        "RedisClientStore('redis://localhost:6379/0'); "
        "RedisGrantStore('redis://localhost:6379/0'); "
        "sys.exit(1 if 'redis' in sys.modules else 0)"
    )

    result = subprocess.run([sys.executable, "-c", code], check=False)

    assert result.returncode == 0


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_bind_creates_client_from_url(
    monkeypatch: pytest.MonkeyPatch, fake_server: FakeServer
) -> None:
    urls: list[str] = []

    def from_url(url: str, **_options: object) -> FakeAsyncRedis:
        urls.append(url)
        return FakeAsyncRedis(server=fake_server, decode_responses=True)

    monkeypatch.setattr("redis.asyncio.from_url", from_url)
    store = RedisEphemeralStore("redis://localhost:6379/0")

    store.bind()
    store.bind()
    await store.set("k", "v", timedelta(seconds=30))

    assert urls == ["redis://localhost:6379/0"]
    assert await store.get("k") == "v"


@pytest.mark.unit
def test_redis_store_bind_raises_type_error_without_url_source(redis_store: RedisEphemeralStore) -> None:
    redis_store._client = None

    with pytest.raises(TypeError, match="no URL"):
        redis_store.bind()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_use_before_bind_raises_runtime_error() -> None:
    store = RedisEphemeralStore("redis://localhost:6379/0")

    with pytest.raises(RuntimeError, match="not bound"):
        await store.get("k")


@pytest.fixture(name="redis_client_store")
def redis_client_store_fixture(redis_client: FakeAsyncRedis) -> RedisClientStore:
    store = RedisClientStore(redis_client)
    store.bind()
    return store


@pytest.fixture(name="redis_grant_store")
def redis_grant_store_fixture(redis_client: FakeAsyncRedis) -> RedisGrantStore:
    store = RedisGrantStore(redis_client)
    store.bind()
    return store


async def _all_keys(redis_client: FakeAsyncRedis) -> list[str]:
    return [key async for key in redis_client.scan_iter(match="*")]


def _refresh_record(grant_id: str, token_hash: str = "h1") -> RefreshTokenRecord:
    return RefreshTokenRecord(
        token_hash=token_hash,
        grant_id=grant_id,
        family_id="fam",
        expires_at=utc_now() + timedelta(hours=1),
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_and_grant_stores_prefix_every_key(redis_client: FakeAsyncRedis) -> None:
    clients = RedisClientStore(redis_client, key_prefix="custom:")
    grants = RedisGrantStore(redis_client, key_prefix="custom:")
    clients.bind()
    grants.bind()

    await clients.create_client(_client("c1", claimed=False), "s3cret")
    grant = await grants.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    await grants.add_refresh_token(_refresh_record(grant.grant_id))

    keys = await _all_keys(redis_client)
    assert keys
    assert all(key.startswith("custom:") for key in keys)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_refresh_key_has_no_ttl_before_and_after_marking_used(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id))
    key = "fastapi-oauth-server:refresh:h1"
    assert await redis_client.ttl(key) == -1

    assert await redis_grant_store.mark_refresh_token_used("h1", utc_now())

    assert await redis_client.ttl(key) == -1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_never_stores_plaintext_secret(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis
) -> None:
    await redis_client_store.create_client(_client("c1"), "plaintext-secret-value")

    for key in await _all_keys(redis_client):
        assert "plaintext-secret-value" not in key
        if await redis_client.type(key) == "string":
            assert "plaintext-secret-value" not in str(await redis_client.get(key))


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_and_grant_stores_work_with_bytes_client(fake_server: FakeServer) -> None:
    raw = FakeAsyncRedis(server=fake_server)
    clients = RedisClientStore(raw)
    grants = RedisGrantStore(raw)
    clients.bind()
    grants.bind()

    await clients.create_client(_client("c1"), "s")
    grant = await grants.upsert_grant(None, "c1", "https://r.test", ["a"], {"k": 1})
    await grants.add_refresh_token(_refresh_record(grant.grant_id))

    stored = await clients.get_client("c1")
    assert stored is not None
    assert stored.client_id == "c1"
    assert await clients.verify_client_secret("c1", "s")
    assert await grants.find_grant(None, "c1", "https://r.test") == grant
    assert await grants.mark_refresh_token_used("h1", utc_now())


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_grant_types_in_use_avoids_key_scans(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("key scan used")

    for name in ("scan", "scan_iter", "keys"):
        monkeypatch.setattr(redis_client, name, boom)
    await redis_client_store.create_client(
        _client(
            "c1", grant_types=[GrantType.CLIENT_CREDENTIALS], token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST
        ),
        "s",
    )
    await redis_client_store.create_client(_client("c2", grant_types=[GrantType.REFRESH_TOKEN], disabled=True), "s")

    assert await redis_client_store.grant_types_in_use() == frozenset({GrantType.CLIENT_CREDENTIALS})


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_delete_grant_leaves_no_key_for_grant(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id, "h1"))
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id, "h2"))

    await redis_grant_store.delete_grant(grant.grant_id)

    assert await _all_keys(redis_client) == []
    assert await redis_grant_store.find_grant("u1", "c1", "https://r.test") is None
    await redis_grant_store.delete_grant(grant.grant_id)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_and_grant_stores_bind_from_url(
    monkeypatch: pytest.MonkeyPatch, fake_server: FakeServer
) -> None:
    urls: list[str] = []

    def from_url(url: str, **_options: object) -> FakeAsyncRedis:
        urls.append(url)
        return FakeAsyncRedis(server=fake_server, decode_responses=True)

    monkeypatch.setattr("redis.asyncio.from_url", from_url)
    clients = RedisClientStore("redis://localhost:6379/0")
    grants = RedisGrantStore("redis://localhost:6379/1")

    clients.bind()
    clients.bind()
    grants.bind()

    assert urls == ["redis://localhost:6379/0", "redis://localhost:6379/1"]
    assert await clients.get_client("c1") is None
    assert await grants.get_grant("g1") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_and_grant_stores_use_before_bind_raise_named_runtime_error() -> None:
    with pytest.raises(RuntimeError, match="RedisClientStore is not bound"):
        await RedisClientStore("redis://localhost:6379/0").get_client("c1")
    with pytest.raises(RuntimeError, match="RedisGrantStore is not bound"):
        await RedisGrantStore("redis://localhost:6379/0").get_grant("g1")


@pytest.mark.unit
def test_redis_client_store_rejects_non_positive_unclaimed_lifetime() -> None:
    with pytest.raises(ValueError, match="unclaimed_lifetime must be positive"):
        RedisClientStore("redis://localhost:6379/0", unclaimed_lifetime=timedelta(0))


def _interfere_after_first_read(
    redis_client: FakeAsyncRedis,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
    command: str = "get",
    *,
    every_read: bool = False,
) -> list[bool]:
    """Rewrite `key` out of band after the first `command` inside a watched pipeline, forcing one WatchError.

    With `every_read`, rewrite after every such read instead, and fail after 64 interferences.
    """
    real_pipeline = redis_client.pipeline
    fired: list[bool] = []

    def pipeline(*args: object, **kwargs: object) -> object:
        pipe = real_pipeline(*args, **kwargs)  # type: ignore[arg-type]
        real_command = getattr(pipe, command)

        async def intercepted(*call_args: object) -> object:
            result = await real_command(*call_args)
            if every_read or not fired:
                fired.append(True)
                assert len(fired) <= 64, "interference loop did not terminate"
                current = await redis_client.get(key)
                await redis_client.set(key, "competitor" if current is None else current, keepttl=True)
            return result

        setattr(pipe, command, intercepted)
        return pipe

    monkeypatch.setattr(redis_client, "pipeline", pipeline)
    return fired


def _touch_watched_keys_after_every_read(
    redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> tuple[list[bool], list[WatchError]]:
    """After every read inside a watched pipeline, rewrite each watched string key to its current value.

    Absent keys are never created. Fails after 64 interferences. Returns the interference markers and
    the `WatchError`s that `execute` raised.
    """
    real_pipeline = redis_client.pipeline
    fired: list[bool] = []
    conflicts: list[WatchError] = []

    def pipeline(*args: object, **kwargs: object) -> object:
        pipe = real_pipeline(*args, **kwargs)  # type: ignore[arg-type]
        watched: list[str] = []
        real_watch = pipe.watch

        async def watch(*names: str) -> object:
            watched.extend(names)
            return await real_watch(*names)

        def intercept(command: str) -> None:
            real_command = getattr(pipe, command)

            async def intercepted(*call_args: object) -> object:
                result = await real_command(*call_args)
                fired.append(True)
                assert len(fired) <= 64, "interference loop did not terminate"
                for name in watched:
                    if await redis_client.type(name) == "string":
                        await redis_client.set(name, await redis_client.get(name), keepttl=True)
                return result

            setattr(pipe, command, intercepted)

        real_execute = pipe.execute

        async def execute(*call_args: object) -> object:
            try:
                return await real_execute(*call_args)  # type: ignore[arg-type]
            except WatchError as e:
                conflicts.append(e)
                raise

        pipe.watch = watch  # type: ignore[method-assign]
        pipe.execute = execute  # type: ignore[method-assign]
        intercept("get")
        intercept("zrange")
        return pipe

    monkeypatch.setattr(redis_client, "pipeline", pipeline)
    return fired, conflicts


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_create_client_rechecks_after_watch_conflict(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    fired = _interfere_after_first_read(redis_client, monkeypatch, "fastapi-oauth-server:client:c1", command="exists")

    with pytest.raises(ValueError, match="already exists"):
        await redis_client_store.create_client(_client("c1"), "s")

    assert fired == [True]
    assert await redis_client.get("fastapi-oauth-server:client-secret:c1") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_mark_client_claimed_removes_from_unclaimed_index(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis
) -> None:
    unclaimed_key = "fastapi-oauth-server:client-unclaimed"
    await redis_client_store.create_client(_client("c1", claimed=False), None)
    assert await redis_client.zscore(unclaimed_key, "c1") is not None

    await redis_client_store.mark_client_claimed("c1")

    assert await redis_client.zscore(unclaimed_key, "c1") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_transaction_raises_runtime_error_after_attempt_cap(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redis.exceptions import WatchError

    monkeypatch.setattr("fastapi_oauth_server.redis_store._BACKOFF_BASE_SECONDS", 0)
    await redis_client_store.create_client(_client("c1", claimed=False), None)
    fired = _interfere_after_first_read(redis_client, monkeypatch, "fastapi-oauth-server:client:c1", every_read=True)

    with pytest.raises(RuntimeError, match="did not commit after 16 attempts") as exc_info:
        await redis_client_store.mark_client_claimed("c1")

    assert isinstance(exc_info.value.__cause__, WatchError)
    assert len(fired) == 16
    stored = await redis_client_store.get_client("c1")
    assert stored is not None
    assert stored.claimed is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_mark_client_claimed_retries_after_watch_conflict(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    await redis_client_store.create_client(_client("c1", claimed=False), None)
    fired = _interfere_after_first_read(redis_client, monkeypatch, "fastapi-oauth-server:client:c1")

    await redis_client_store.mark_client_claimed("c1")

    assert fired == [True]
    stored = await redis_client_store.get_client("c1")
    assert stored is not None
    assert stored.claimed is True
    assert await redis_client.zscore("fastapi-oauth-server:client-unclaimed", "c1") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_delete_client_removes_every_key_and_is_idempotent(
    redis_client_store: RedisClientStore, redis_client: FakeAsyncRedis
) -> None:
    await redis_client_store.create_client(
        _client("c1", claimed=False, grant_types=[GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN]), "s"
    )

    await redis_client_store.delete_client("c1")
    await redis_client_store.delete_client("c1")

    assert await _all_keys(redis_client) == []
    assert await redis_client_store.get_client("c1") is None
    assert not await redis_client_store.verify_client_secret("c1", "s")
    assert await redis_client_store.grant_types_in_use() == frozenset()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_create_client_purges_expired_unclaimed_and_skips_claimed(
    redis_client: FakeAsyncRedis, frozen_clock: list[datetime]
) -> None:
    store = RedisClientStore(redis_client, unclaimed_lifetime=timedelta(hours=1))
    store.bind()
    old = frozen_clock[0] - timedelta(hours=2)
    await store.create_client(_client("stale", claimed=False, created_at=old), "s")
    await store.create_client(_client("claimed-old", created_at=old), None)
    await redis_client.zadd("fastapi-oauth-server:client-unclaimed", {"claimed-old": old.timestamp()})
    frozen_clock[0] += timedelta(seconds=61)

    await store.create_client(_client("fresh", claimed=False), None)

    assert await store.get_client("stale") is None
    assert not await store.verify_client_secret("stale", "s")
    assert await store.get_client("claimed-old") is not None
    assert await store.get_client("fresh") is not None
    assert await redis_client.zrange("fastapi-oauth-server:client-unclaimed", 0, -1) == ["claimed-old", "fresh"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_purge_skips_client_modified_during_removal(
    redis_client: FakeAsyncRedis, frozen_clock: list[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    store = RedisClientStore(redis_client, unclaimed_lifetime=timedelta(hours=1))
    store.bind()
    old = frozen_clock[0] - timedelta(hours=2)
    await store.create_client(_client("stale", claimed=False, created_at=old), "s")
    frozen_clock[0] += timedelta(seconds=61)
    fired = _interfere_after_first_read(redis_client, monkeypatch, "fastapi-oauth-server:client:stale")

    await store.create_client(_client("fresh", claimed=False), None)

    assert fired == [True]
    assert await store.get_client("stale") is not None
    assert await store.get_client("fresh") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_create_client_sweeps_at_most_once_per_interval(
    redis_client: FakeAsyncRedis, frozen_clock: list[datetime]
) -> None:
    store = RedisClientStore(redis_client, unclaimed_lifetime=timedelta(hours=1))
    store.bind()
    await store.create_client(_client("seed"), None)
    await store.create_client(_client("stale", claimed=False, created_at=frozen_clock[0] - timedelta(hours=2)), None)

    await store.create_client(_client("within-interval"), None)
    assert await store.get_client("stale") is not None

    frozen_clock[0] += timedelta(seconds=61)
    await store.create_client(_client("after-interval"), None)
    assert await store.get_client("stale") is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_purge_removes_at_most_one_batch_per_sweep(
    redis_client: FakeAsyncRedis, frozen_clock: list[datetime]
) -> None:
    store = RedisClientStore(redis_client, unclaimed_lifetime=timedelta(hours=1))
    store.bind()
    old = frozen_clock[0] - timedelta(hours=2)
    batch = redis_store._SWEEP_BATCH_SIZE
    for index in range(batch + 5):
        await store.create_client(_client(f"stale-{index}", claimed=False, created_at=old), None)
    frozen_clock[0] += timedelta(seconds=61)

    await store.create_client(_client("trigger"), None)

    remaining = await redis_client.zcard("fastapi-oauth-server:client-unclaimed")
    assert remaining == 5

    frozen_clock[0] += timedelta(seconds=61)
    await store.create_client(_client("trigger-two"), None)

    assert await redis_client.zcard("fastapi-oauth-server:client-unclaimed") == 0


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_concurrent_creates_during_due_sweep_scan_once(
    redis_client: FakeAsyncRedis, frozen_clock: list[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    store = RedisClientStore(redis_client, unclaimed_lifetime=timedelta(hours=1))
    store.bind()
    scans: list[bool] = []
    real_zrangebyscore = redis_client.zrangebyscore

    async def counting_zrangebyscore(*args: object, **kwargs: object) -> object:
        scans.append(True)
        await asyncio.sleep(0)
        return await real_zrangebyscore(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(redis_client, "zrangebyscore", counting_zrangebyscore)

    await asyncio.gather(*(store.create_client(_client(f"c{index}"), None) for index in range(5)))

    assert scans == [True]


@pytest.mark.unit
@pytest.mark.parametrize("record_type", [ClientRecord, GrantRecord, RefreshTokenRecord])
def test_record_validation_error_text_omits_the_corrupt_input(record_type: type[BaseModel]) -> None:
    corrupt = json.dumps({"user_id": "secret-user", "client_name": "secret-name", "extra_claims": "secret-claims"})

    with pytest.raises(ValidationError) as raised:
        record_type.model_validate_json(corrupt)

    text = str(raised.value)
    assert "secret-user" not in text
    assert "secret-name" not in text
    assert "secret-claims" not in text


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_add_refresh_token_conflicts_with_grant_deleted_during_call(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    grant_key = f"fastapi-oauth-server:grant:{grant.grant_id}"
    real_pipeline = redis_client.pipeline
    deleted: list[bool] = []

    def pipeline(*args: object, **kwargs: object) -> object:
        pipe = real_pipeline(*args, **kwargs)  # type: ignore[arg-type]
        real_zrangebyscore = pipe.zrangebyscore

        async def zrangebyscore(*call_args: object) -> object:
            result = await real_zrangebyscore(*call_args)  # type: ignore[arg-type]
            if not deleted:
                deleted.append(True)
                await redis_client.delete(grant_key)
            return result

        pipe.zrangebyscore = zrangebyscore  # type: ignore[method-assign]
        return pipe

    monkeypatch.setattr(redis_client, "pipeline", pipeline)

    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id))

    assert deleted == [True]
    assert await redis_grant_store.get_refresh_token("h1") is None
    assert not await redis_client.exists(f"fastapi-oauth-server:grant-refresh:{grant.grant_id}")


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_client_store_purge_keeps_client_within_lifetime(
    redis_client_store: RedisClientStore, frozen_clock: list[datetime]
) -> None:
    await redis_client_store.create_client(_client("a", claimed=False), None)
    frozen_clock[0] += timedelta(hours=23)

    await redis_client_store.create_client(_client("b"), None)

    assert await redis_client_store.get_client("a") is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_upsert_grant_rewrites_existing_grant_keeping_id(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis, frozen_clock: list[datetime]
) -> None:
    await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {"k": 1})
    frozen_clock[0] += timedelta(minutes=5)

    second = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a", "b"], {"k": 2})

    assert second.updated_at == frozen_clock[0]
    assert len(await _all_keys(redis_client)) == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_add_refresh_token_uses_absolute_expiry_when_sooner(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis, frozen_clock: list[datetime]
) -> None:
    absolute = frozen_clock[0] + timedelta(hours=1)
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    token = _refresh_record(grant.grant_id).model_copy(
        update={"expires_at": frozen_clock[0] + timedelta(hours=10), "absolute_expires_at": absolute}
    )

    await redis_grant_store.add_refresh_token(token)

    score = await redis_client.zscore(f"fastapi-oauth-server:grant-refresh:{grant.grant_id}", "h1")
    assert score == pytest.approx(absolute.timestamp())
    assert await redis_client.ttl("fastapi-oauth-server:refresh:h1") == -1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_mark_refresh_token_used_returns_false_on_watch_conflict_without_retry(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id))
    fired = _interfere_after_first_read(redis_client, monkeypatch, "fastapi-oauth-server:refresh:h1")

    assert not await redis_grant_store.mark_refresh_token_used("h1", utc_now())

    assert fired == [True]
    stored = await redis_grant_store.get_refresh_token("h1")
    assert stored is not None
    assert stored.used_at is None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_delete_grant_survives_perpetual_watch_conflicts(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis, monkeypatch: pytest.MonkeyPatch
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id, "h1"))
    await redis_grant_store.add_refresh_token(_refresh_record(grant.grant_id, "h2"))
    tuple_key = redis_grant_store._tuple_key("u1", "c1", "https://r.test")
    with monkeypatch.context() as interference:
        fired, conflicts = _touch_watched_keys_after_every_read(redis_client, interference)
        await redis_grant_store.delete_grant(grant.grant_id)

    assert len(fired) >= 1
    assert len(conflicts) == 1  # the tuple-pointer removal conflicted once and was not retried
    assert await redis_grant_store.get_grant(grant.grant_id) is None
    assert await redis_grant_store.find_grant("u1", "c1", "https://r.test") is None
    assert await redis_grant_store.get_refresh_token("h1") is None
    assert await redis_grant_store.get_refresh_token("h2") is None
    assert not await redis_client.exists(f"fastapi-oauth-server:grant-refresh:{grant.grant_id}")
    assert await redis_client.get(tuple_key) == grant.grant_id  # the conflicted pointer removal is not retried
    again = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    assert again.grant_id != grant.grant_id


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_delete_grant_of_missing_grant_removes_orphan_token_index(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis
) -> None:
    index_key = "fastapi-oauth-server:grant-refresh:gone"
    token_key = "fastapi-oauth-server:refresh:h1"
    await redis_client.zadd(index_key, {"h1": utc_now().timestamp() + 3600})
    await redis_client.set(token_key, "{}")

    await redis_grant_store.delete_grant("gone")

    assert not await redis_client.exists(index_key)
    assert not await redis_client.exists(token_key)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_grant_store_delete_grant_keeps_tuple_pointer_naming_another_grant(
    redis_grant_store: RedisGrantStore, redis_client: FakeAsyncRedis
) -> None:
    grant = await redis_grant_store.upsert_grant("u1", "c1", "https://r.test", ["a"], {})
    tuple_key = redis_grant_store._tuple_key("u1", "c1", "https://r.test")
    await redis_client.set(tuple_key, "other-grant")

    await redis_grant_store.delete_grant(grant.grant_id)

    assert await redis_grant_store.get_grant(grant.grant_id) is None
    assert await redis_client.get(tuple_key) == "other-grant"


@pytest.mark.integration
@pytest.mark.usefixtures("reset_warning")
def test_oauth_server_logs_one_in_memory_warning_for_two_default_servers(
    caplog: pytest.LogCaptureFixture, server_kwargs: ServerKwargs
) -> None:
    with caplog.at_level(logging.WARNING, logger="fastapi_oauth_server.stores"):
        OAuthServer(**server_kwargs)
        OAuthServer(**server_kwargs)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "clients and grants are lost on restart" in warnings[0].getMessage()


_AUTHORIZE = "/oauth/authorize"
_DETAILS = "/oauth/authorize/requests/"
_DECISION = "/oauth/authorize/decision"
_TOKEN = "/oauth/token"
_REVOKE = "/oauth/revoke"
_REDIRECT = "https://app.example.com/cb"
_RESOURCE = "https://api.example.com/mcp"
_VERIFIER = "v" * 43
_CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(_VERIFIER.encode()).digest()).rstrip(b"=").decode()
_DOCUMENT_URL = "https://client.example.com/metadata.json"
_PUBLIC_IP = "93.184.216.34"
_CONCURRENCY = 50


class _IgnoringTtlEphemeralStore(EphemeralStore):
    """An app store that never expires anything on its own."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        self.values[key] = value

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def get_and_delete(self, key: str) -> str | None:
        return self.values.pop(key, None)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        if key in self.values:
            return False
        self.values[key] = value
        return True


class _SpyGrantStore(InMemoryGrantStore):
    """A grant store that records the name of every write call."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    async def upsert_grant(
        self, user_id: str | None, client_id: str, resource: str, scopes: list[str], extra_claims: dict[str, object]
    ) -> GrantRecord:
        self.calls.append("upsert_grant")
        return await super().upsert_grant(user_id, client_id, resource, scopes, extra_claims)

    async def delete_grant(self, grant_id: str) -> None:
        self.calls.append("delete_grant")
        await super().delete_grant(grant_id)


class _YieldingGrantStore(InMemoryGrantStore):
    """A grant store that yields to the event loop before every method, like a networked store."""

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        await asyncio.sleep(0)
        return await super().get_grant(grant_id)

    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None:
        await asyncio.sleep(0)
        return await super().find_grant(user_id, client_id, resource)

    async def upsert_grant(
        self, user_id: str | None, client_id: str, resource: str, scopes: list[str], extra_claims: dict[str, object]
    ) -> GrantRecord:
        await asyncio.sleep(0)
        return await super().upsert_grant(user_id, client_id, resource, scopes, extra_claims)

    async def delete_grant(self, grant_id: str) -> None:
        await asyncio.sleep(0)
        await super().delete_grant(grant_id)

    async def add_refresh_token(self, record: RefreshTokenRecord) -> None:
        await asyncio.sleep(0)
        await super().add_refresh_token(record)

    async def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        await asyncio.sleep(0)
        return await super().get_refresh_token(token_hash)

    async def mark_refresh_token_used(self, token_hash: str, used_at: datetime) -> bool:
        await asyncio.sleep(0)
        return await super().mark_refresh_token_used(token_hash, used_at)


def _preregistered_clients() -> InMemoryClientStore:
    store = InMemoryClientStore()
    store.add(_client("c1", redirect_uris=[_REDIRECT]))
    return store


def _http(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    **stores_in_use: object,
) -> httpx2.AsyncClient:
    return make_client(make_app(scopes={"read": "Read"}, **stores_in_use))


async def _start_request(http: httpx2.AsyncClient) -> str:
    params = {
        "response_type": "code",
        "client_id": "c1",
        "redirect_uri": _REDIRECT,
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
    }
    started = await http.get(_AUTHORIZE, params=params)
    assert started.status_code == 302
    return parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]


async def _approve(http: httpx2.AsyncClient, request_id: str) -> str:
    assert (await http.get(f"{_DETAILS}{request_id}")).status_code == 200
    body = {"request_id": request_id, "approved": True, "scopes": None}
    decision = await http.post(_DECISION, json=body)
    assert decision.status_code == 200
    return parse_qs(urlsplit(decision.json()["redirect_url"]).query)["code"][0]


def _exchange_form(code: str) -> dict[str, str]:
    return {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": _VERIFIER,
        "redirect_uri": _REDIRECT,
        "client_id": "c1",
    }


def _refresh_form(token: object) -> dict[str, str]:
    return {"grant_type": "refresh_token", "refresh_token": str(token), "client_id": "c1"}


@pytest.fixture(name="variant_store", params=["memory", "redis"])
def variant_store_fixture(request: pytest.FixtureRequest, fake_server: FakeServer) -> EphemeralStore:
    if request.param == "memory":
        return InMemoryEphemeralStore()
    store = RedisEphemeralStore(FakeAsyncRedis(server=fake_server, decode_responses=True))
    store.bind()
    return store


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_concurrently_yields_exactly_one_success(
    variant_store: EphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    http = _http(make_app, make_client, client_store=_preregistered_clients(), ephemeral_store=variant_store)
    code = await _approve(http, await _start_request(http))

    responses = await asyncio.gather(*(http.post(_TOKEN, data=_exchange_form(code)) for _ in range(_CONCURRENCY)))

    assert [r.status_code for r in responses].count(200) == 1
    assert {r.json()["error"] for r in responses if r.status_code != 200} == {"invalid_grant"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_token_concurrently_yields_at_most_one_new_pair_and_deletes_grant(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    grants = _YieldingGrantStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), grant_store=grants)
    code = await _approve(http, await _start_request(http))
    first = (await http.post(_TOKEN, data=_exchange_form(code))).json()
    grant_id = next(iter(grants._grants))

    responses = await asyncio.gather(
        *(http.post(_TOKEN, data=_refresh_form(first["refresh_token"])) for _ in range(_CONCURRENCY))
    )

    successes = [r for r in responses if r.status_code == 200]
    # Reuse detection may delete the grant while the winner is still issuing, so zero successes is legitimate.
    assert len(successes) <= 1
    assert {r.json()["error"] for r in responses if r.status_code != 200} == {"invalid_grant"}
    assert await grants.get_grant(grant_id) is None
    assert grants._refresh_tokens == {}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_token_once_yields_exactly_one_new_pair(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    grants = _YieldingGrantStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), grant_store=grants)
    code = await _approve(http, await _start_request(http))
    first = (await http.post(_TOKEN, data=_exchange_form(code))).json()

    response = await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    assert response.status_code == 200
    assert response.json()["refresh_token"] != first["refresh_token"]
    assert len(grants._refresh_tokens) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_pending_request_written_by_one_server_is_usable_through_another(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    fake_server: FakeServer,
) -> None:
    clients, grants = _preregistered_clients(), InMemoryGrantStore()
    first = _http(make_app, make_client, client_store=clients, grant_store=grants, ephemeral_store=_redis(fake_server))
    second = _http(make_app, make_client, client_store=clients, grant_store=grants, ephemeral_store=_redis(fake_server))

    code = await _approve(second, await _start_request(first))

    assert (await second.post(_TOKEN, data=_exchange_form(code))).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorization_code_written_by_one_server_is_usable_through_another(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    fake_server: FakeServer,
) -> None:
    clients, grants = _preregistered_clients(), InMemoryGrantStore()
    first = _http(make_app, make_client, client_store=clients, grant_store=grants, ephemeral_store=_redis(fake_server))
    second = _http(make_app, make_client, client_store=clients, grant_store=grants, ephemeral_store=_redis(fake_server))
    code = await _approve(first, await _start_request(first))

    response = await second.post(_TOKEN, data=_exchange_form(code))
    replay = await first.post(_TOKEN, data=_exchange_form(code))

    assert response.status_code == 200
    assert replay.status_code == 400


def _redis(fake_server: FakeServer) -> RedisEphemeralStore:
    store = RedisEphemeralStore(FakeAsyncRedis(server=fake_server, decode_responses=True))
    store.bind()
    return store


@pytest.mark.integration
@pytest.mark.asyncio
async def test_grant_store_receives_upsert_at_exchange_and_delete_at_revocation(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spy = _SpyGrantStore()
    constructed: list[object] = []
    original_init = InMemoryGrantStore.__init__

    def counting_init(self: InMemoryGrantStore) -> None:
        constructed.append(self)
        original_init(self)

    monkeypatch.setattr(InMemoryGrantStore, "__init__", counting_init)
    http = _http(make_app, make_client, client_store=_preregistered_clients(), grant_store=spy)
    code = await _approve(http, await _start_request(http))

    tokens = (await http.post(_TOKEN, data=_exchange_form(code))).json()
    assert "upsert_grant" in spy.calls
    assert "delete_grant" not in spy.calls
    await http.post(_REVOKE, data={"token": tokens["refresh_token"], "client_id": "c1"})

    assert "delete_grant" in spy.calls
    assert constructed == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_stores_refresh_token_under_sha256_hex_of_token(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    grants = InMemoryGrantStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), grant_store=grants)
    code = await _approve(http, await _start_request(http))

    tokens = (await http.post(_TOKEN, data=_exchange_form(code))).json()

    expected = hashlib.sha256(tokens["refresh_token"].encode()).hexdigest()
    assert list(grants._refresh_tokens) == [expected]
    assert re.fullmatch(r"[0-9a-f]{64}", expected)
    assert tokens["refresh_token"] not in repr(grants._refresh_tokens)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_expired_pending_request_is_refused_by_store_that_ignores_ttl(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    store = _IgnoringTtlEphemeralStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), ephemeral_store=store)
    request_id = await _start_request(http)
    assert pending_key(request_id) in store.values

    frozen_clock[0] += timedelta(seconds=601)

    assert (await http.get(f"{_DETAILS}{request_id}")).status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_expired_code_is_refused_by_store_that_ignores_ttl(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    store = _IgnoringTtlEphemeralStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), ephemeral_store=store)
    code = await _approve(http, await _start_request(http))
    assert code_key(code) in store.values

    frozen_clock[0] += timedelta(seconds=601)
    response = await http.post(_TOKEN, data=_exchange_form(code))

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


@pytest_asyncio.fixture(name="public_dns")
async def public_dns_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    def getaddrinfo(host: str, port: int) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))]

    monkeypatch.setattr(cimd, "_lookup", getaddrinfo)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.usefixtures("public_dns")
async def test_expired_cache_entry_is_refetched_by_store_that_ignores_ttl(frozen_clock: list[datetime]) -> None:
    fetches: list[str] = []
    document = {
        "client_id": _DOCUMENT_URL,
        "client_name": "Example client",
        "redirect_uris": ["https://client.example.com/cb"],
    }

    async def fetch(url: str, address: str) -> MetadataResponse:
        fetches.append(url)
        return MetadataResponse(200, json.dumps(document).encode(), "max-age=300")

    config = ClientMetadataConfig(fetch=fetch)
    store = _IgnoringTtlEphemeralStore()
    await fetch_client_document(_DOCUMENT_URL, config, store)
    await fetch_client_document(_DOCUMENT_URL, config, store)
    assert len(fetches) == 1

    frozen_clock[0] += timedelta(seconds=301)
    await fetch_client_document(_DOCUMENT_URL, config, store)

    assert len(fetches) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_expired_unclaimed_client_is_refused_by_store_that_never_purges(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    clients = InMemoryClientStore()
    clients.add(_client("c1", redirect_uris=[_REDIRECT], claimed=False, created_at=utc_now() - timedelta(hours=25)))
    http = _http(make_app, make_client, client_store=clients)

    response = await http.get(
        _AUTHORIZE,
        params={"response_type": "code", "client_id": "c1", "redirect_uri": _REDIRECT, "code_challenge": _CHALLENGE},
    )

    assert response.status_code == 400
    assert "location" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_details_refuse_garbage_pending_value_with_unknown_request_response(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    store = InMemoryEphemeralStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), ephemeral_store=store)
    await store.set(pending_key("garbled"), "{not json", timedelta(seconds=60))

    response = await http.get(f"{_DETAILS}garbled")

    assert response.status_code == 404
    assert response.json()["error"] == "invalid_request"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_refuses_garbage_code_value_with_invalid_grant(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    store = InMemoryEphemeralStore()
    http = _http(make_app, make_client, client_store=_preregistered_clients(), ephemeral_store=store)
    await store.set(code_key("garbled"), "{not json", timedelta(seconds=60))

    response = await http.post(_TOKEN, data=_exchange_form("garbled"))

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_if_absent_stores_once_and_never_overwrites(ephemeral_store: InMemoryEphemeralStore) -> None:
    first = await ephemeral_store.set_if_absent("k", "one", timedelta(seconds=60))
    second = await ephemeral_store.set_if_absent("k", "two", timedelta(seconds=60))

    assert (first, second) == (True, False)
    assert await ephemeral_store.get("k") == "one"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_if_absent_succeeds_again_after_expiry(
    frozen_clock: list[datetime], ephemeral_store: InMemoryEphemeralStore
) -> None:
    await ephemeral_store.set_if_absent("k", "one", timedelta(seconds=10))
    frozen_clock[0] += timedelta(seconds=11)

    assert await ephemeral_store.set_if_absent("k", "two", timedelta(seconds=10)) is True
    assert await ephemeral_store.get("k") == "two"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_set_if_absent_concurrent_calls_yield_one_winner(ephemeral_store: InMemoryEphemeralStore) -> None:
    results = await asyncio.gather(
        *(ephemeral_store.set_if_absent("k", str(i), timedelta(seconds=60)) for i in range(50))
    )

    assert results.count(True) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_set_if_absent_stores_once_with_expiry(
    redis_store: RedisEphemeralStore, redis_client: FakeAsyncRedis
) -> None:
    first = await redis_store.set_if_absent("k", "one", timedelta(seconds=60))
    second = await redis_store.set_if_absent("k", "two", timedelta(seconds=60))

    assert (first, second) == (True, False)
    assert await redis_store.get("k") == "one"
    assert 0 < await redis_client.ttl("fastapi-oauth-server:k") <= 60


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_store_set_if_absent_concurrent_calls_yield_one_winner(redis_store: RedisEphemeralStore) -> None:
    results = await asyncio.gather(*(redis_store.set_if_absent("k", str(i), timedelta(seconds=60)) for i in range(50)))

    assert results.count(True) == 1


_MIXES: list[tuple[list[GrantType], AuthMethod]] = [
    ([GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN], AuthMethod.NONE),
    ([GrantType.REFRESH_TOKEN], AuthMethod.NONE),
    ([GrantType.CLIENT_CREDENTIALS], AuthMethod.CLIENT_SECRET_BASIC),
    ([GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS], AuthMethod.CLIENT_SECRET_POST),
    (
        [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN, GrantType.CLIENT_CREDENTIALS],
        AuthMethod.CLIENT_SECRET_BASIC,
    ),
]


@pytest.mark.unit
def test_create_client_record_accepts_machine_client_without_redirect_uris() -> None:
    record = ClientRecord(
        client_id="m",
        grant_types=[GrantType.CLIENT_CREDENTIALS],
        token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_BASIC,
    )

    assert record.redirect_uris == []


@pytest.mark.unit
def test_create_client_record_accepts_refresh_token_only_grant_with_one_uri() -> None:
    record = _client(grant_types=[GrantType.REFRESH_TOKEN])

    assert record.grant_types == [GrantType.REFRESH_TOKEN]
    assert record.redirect_uris == ["https://app.test/cb"]


@pytest.mark.unit
@pytest.mark.parametrize(
    "overrides",
    [
        {"grant_types": [GrantType.CLIENT_CREDENTIALS], "redirect_uris": []},
        {"grant_types": [GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS]},
    ],
)
def test_create_client_record_refuses_client_credentials_with_auth_method_none(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="needs a confidential token_endpoint_auth_method") as info:
        _client(token_endpoint_auth_method=AuthMethod.NONE, **overrides)

    assert isinstance(info.value, ValueError)


@pytest.mark.unit
@pytest.mark.parametrize(
    "grant_types",
    [
        [GrantType.AUTHORIZATION_CODE],
        [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN],
    ],
)
def test_create_client_record_refuses_authorization_code_without_redirect_uris(grant_types: list[GrantType]) -> None:
    with pytest.raises(ValidationError, match="redirect_uris must list 1 to 10 URIs"):
        _client(grant_types=grant_types, redirect_uris=[])


@pytest.mark.unit
def test_create_client_record_refuses_authorization_code_plus_client_credentials_without_uris() -> None:
    with pytest.raises(ValidationError, match="redirect_uris must list 1 to 10 URIs"):
        _client(
            grant_types=[GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS],
            token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_BASIC,
            redirect_uris=[],
        )


@pytest.mark.unit
@pytest.mark.parametrize(("grant_types", "method"), _MIXES)
def test_create_client_record_accepts_ten_redirect_uris_for_every_grant_mix(
    grant_types: list[GrantType], method: AuthMethod
) -> None:
    uris = [f"https://a.test/{i}" for i in range(10)]

    record = _client(grant_types=grant_types, token_endpoint_auth_method=method, redirect_uris=uris)

    assert record.redirect_uris == uris


@pytest.mark.unit
@pytest.mark.parametrize(("grant_types", "method"), _MIXES)
def test_create_client_record_refuses_eleven_redirect_uris_for_every_grant_mix(
    grant_types: list[GrantType], method: AuthMethod
) -> None:
    uris = [f"https://a.test/{i}" for i in range(11)]

    with pytest.raises(ValidationError):
        _client(grant_types=grant_types, token_endpoint_auth_method=method, redirect_uris=uris)


@pytest.mark.unit
def test_create_client_record_accepts_authorization_code_plus_client_credentials_with_uri_and_secret() -> None:
    record = _client(
        grant_types=[GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS],
        token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_BASIC,
    )

    assert GrantType.CLIENT_CREDENTIALS in record.grant_types
    assert record.redirect_uris == ["https://app.test/cb"]


@pytest.mark.unit
def test_parse_client_record_accepts_record_stored_by_previous_release() -> None:
    stored = (
        '{"client_id": "legacy", "client_name": "App", "redirect_uris": ["https://app.test/a", "https://app.test/b"],'
        ' "token_endpoint_auth_method": "client_secret_post", "grant_types": ["authorization_code", "refresh_token"],'
        ' "scope": "read", "application_type": "web", "logo_uri": null, "client_uri": null,'
        ' "created_at": "2025-01-02T03:04:05Z", "claimed": false, "disabled": false}'
    )

    parsed = ClientRecord.model_validate_json(stored)

    assert parsed.client_id == "legacy"
    assert parsed.redirect_uris == ["https://app.test/a", "https://app.test/b"]
    assert parsed.token_endpoint_auth_method == AuthMethod.CLIENT_SECRET_POST
    assert parsed.grant_types == [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN]
    assert parsed.scope == "read"
    assert parsed.claimed is False


class _MinimalClientStore(ClientStore):
    """A store implementing only the abstract methods."""

    async def get_client(self, client_id: str) -> ClientRecord | None:
        return None

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        return None

    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        return False

    async def mark_client_claimed(self, client_id: str) -> None:
        return None

    async def delete_client(self, client_id: str) -> None:
        return None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_defaults_to_empty_on_base_store() -> None:
    assert await _MinimalClientStore().grant_types_in_use() == frozenset()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_grant_types_in_use_follows_add_replacement_of_client() -> None:
    store = InMemoryClientStore()
    store.add(machine_client("m"), "secret")
    store.add(machine_client("m", disabled=True), "secret")
    assert await store.grant_types_in_use() == frozenset()

    store.add(machine_client("m", claimed=False), "secret")
    assert await store.grant_types_in_use() == frozenset({GrantType.CLIENT_CREDENTIALS})
