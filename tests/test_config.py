"""Unit tests for configuration objects and validate_config."""

import base64
import dataclasses
import hashlib
import sys
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Unpack, cast

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fakeredis import FakeAsyncRedis
from fastapi import FastAPI

from fastapi_oauth_server import ClientRecord, OAuthServer
from fastapi_oauth_server import server as server_module
from fastapi_oauth_server.config import (
    ClientMetadataConfig,
    LifetimeConfig,
    MetadataResponse,
    ServerSettings,
    validate_config,
    validate_scope_list,
)
from fastapi_oauth_server.crypto import decode_jwt, hash_token, load_signing_key
from fastapi_oauth_server.models import AuthorizationCode, serialize_record
from fastapi_oauth_server.redis_store import RedisBoundStore, RedisClientStore, RedisEphemeralStore, RedisGrantStore
from fastapi_oauth_server.stores import (
    ClientStore,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    InMemoryGrantStore,
    code_key,
)
from tests.conftest import ServerKwargs

SECRET = "s" * 32


async def _current_user() -> str | None:
    return "u1"


async def _async_hook(*args: object, **kwargs: object) -> bool:
    return True


def _sync_hook(*args: object) -> bool:
    return True


class _AsyncCallable:
    async def __call__(self, *args: object, **kwargs: object) -> bool:
        return True


class _SyncCallable:
    def __call__(self, *args: object) -> bool:
        return True


def _valid(**overrides: object) -> ServerKwargs:
    """Build constructor arguments; overrides are unchecked so negative tests can pass invalid values."""
    arguments: dict[str, object] = {
        "issuer": "https://auth.example.com",
        "resources": ["https://api.example.com/mcp"],
        "signing_key": SECRET,
        "consent_url": "https://app.example.com/consent",
        "current_user": _current_user,
    }
    return cast(ServerKwargs, {**arguments, **overrides})


_ARITY = {
    "normalize_scope": 2,
    "approve_registration": 1,
    "approve_grant": 5,
    "rate_limit": 2,
    "add_token_claims": 3,
    "error_page": 2,
    "on_error": 3,
    "on_replay": 2,
    "on_client_registered": 1,
    "on_revoke": 1,
}
_ALL_HOOKS = list(_ARITY)


def _build(**overrides: object) -> ServerSettings:
    return validate_config(**_valid(**overrides))


def _rsa_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _assert_rejected(argument: str, **overrides: object) -> pytest.ExceptionInfo[ValueError]:
    with pytest.raises(ValueError, match=argument) as exc_info:
        _build(**overrides)
    assert exc_info.traceback[-1].name == "validate_config"
    return exc_info


@pytest.mark.unit
@pytest.mark.parametrize(
    "issuer",
    [
        "http://auth.example.com",
        "https://auth.example.com/",
        "https://auth.example.com?x=1",
        "https://auth.example.com#frag",
        "auth.example.com",
        "https://auth.example.com/tenant/",
        "http://localhost.evil.com",
        "http://user@localhost",
        "https://user:pw@auth.example.com",
        "HTTP://localhost",
        "HTTPS://auth.example.com",
        "https://auth.example.com:abc",
        "https://auth.example.com\n",
        "https://auth.example.com/\tx",
        "https://auth. example.com",
        "https://auth.example.com\\@evil.example.com",
        "https://auth.example.com/t\\x",
    ],
)
def test_validate_config_rejects_invalid_issuer(issuer: str) -> None:
    _assert_rejected("issuer", issuer=issuer)


@pytest.mark.unit
@pytest.mark.parametrize("issuer", ["http://localhost:8000", "http://127.0.0.1", "http://[::1]:8000/t"])
def test_validate_config_accepts_loopback_http_issuer(issuer: str) -> None:
    assert _build(issuer=issuer).issuer == issuer


@pytest.mark.unit
@pytest.mark.parametrize(
    "resources",
    [
        [],
        "https://api.example.com",
        ["https://api.example.com", "https://api.example.com"],
        ["http://api.example.com"],
        ["https://api.example.com/x#f"],
        [5],
    ],
)
def test_validate_config_rejects_invalid_resources(resources: object) -> None:
    _assert_rejected("resources", resources=resources)


@pytest.mark.unit
def test_validate_config_rejects_malformed_bracket_issuer() -> None:
    exc_info = _assert_rejected("issuer", issuer="https://[bad")

    assert "not a valid URL" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_malformed_bracket_consent_url() -> None:
    exc_info = _assert_rejected("consent_url", consent_url="https://[bad")

    assert "not a valid URL" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_malformed_bracket_resource_entry() -> None:
    exc_info = _assert_rejected("resources", resources=["https://[bad"])

    assert "not a valid URL" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_non_ascii_resource() -> None:
    exc_info = _assert_rejected("resources", resources=["https://api.example.com/日本"])

    assert "ASCII" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_non_ascii_issuer() -> None:
    exc_info = _assert_rejected("issuer", issuer="https://auth.example.com/日本")

    assert "ASCII" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_accepts_non_ascii_consent_url() -> None:
    settings = _build(consent_url="https://app.example.com/同意")

    assert settings.authorization_code_flow is not None
    assert settings.authorization_code_flow.consent_url == "https://app.example.com/同意"


@pytest.mark.unit
def test_validate_config_freezes_resource_metadata_urls() -> None:
    settings = _build(protected_resource_metadata=True)

    with pytest.raises(TypeError):
        cast("dict[str, str]", settings.resource_metadata_urls)["x"] = "y"


@pytest.mark.unit
def test_validate_config_rejects_unhashable_resource_entries() -> None:
    _assert_rejected("resources", resources=[["x"], ["x"]])


@pytest.mark.unit
def test_validate_config_rejects_short_hs256_secret_without_echo() -> None:
    secret = "short-secret-value"

    exc_info = _assert_rejected("signing_key", signing_key=secret)

    assert secret not in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_short_secret_measured_in_bytes() -> None:
    _assert_rejected("signing_key", signing_key="é" * 15)
    assert _build(signing_key="é" * 16).algorithm == "HS256"


@pytest.mark.unit
def test_validate_config_rejects_small_rsa_key_object() -> None:
    _assert_rejected("signing_key", signing_key=_rsa_key(1024))


@pytest.mark.unit
def test_validate_config_rejects_small_pem_key_without_echo() -> None:
    pem = _pem(_rsa_key(1024))

    exc_info = _assert_rejected("signing_key", signing_key=pem)

    assert "PRIVATE KEY" not in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_malformed_pem_key() -> None:
    _assert_rejected("signing_key", signing_key="-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----")


@pytest.mark.unit
@pytest.mark.parametrize("label", ["EC PRIVATE KEY", "OPENSSH PRIVATE KEY"])
def test_validate_config_rejects_non_rsa_private_key_armor(label: str) -> None:
    _assert_rejected("signing_key", signing_key=f"-----BEGIN {label}-----\nAAAA\n-----END {label}-----")


@pytest.mark.unit
def test_validate_config_rejects_encrypted_pem_key() -> None:
    pem = _rsa_key().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    )

    _assert_rejected("signing_key", signing_key=pem)


@pytest.mark.unit
@pytest.mark.parametrize("signing_key", [_rsa_key, lambda: _pem(_rsa_key())])
def test_validate_config_selects_rs256_for_rsa_keys(signing_key: Callable[[], rsa.RSAPrivateKey | str]) -> None:
    settings = _build(signing_key=signing_key())

    assert settings.algorithm == "RS256"
    assert settings.jwks_url == "https://auth.example.com/oauth/jwks.json"


@pytest.mark.unit
@pytest.mark.parametrize("consent_url", ["http://app.example.com/c", "https://app/c#f", "nope", ""])
def test_validate_config_rejects_invalid_consent_url(consent_url: str) -> None:
    _assert_rejected("consent_url", consent_url=consent_url)


@pytest.mark.unit
def test_validate_config_accepts_consent_url_with_query() -> None:
    flow = _build(consent_url="https://app.example.com/consent?a=1").authorization_code_flow

    assert flow is not None
    assert flow.consent_url.endswith("?a=1")


@pytest.mark.unit
def test_validate_config_rejects_non_callable_current_user() -> None:
    _assert_rejected("current_user", current_user="user")


@pytest.mark.unit
def test_validate_config_accepts_sync_current_user() -> None:
    def sync_user() -> str | None:
        return None

    flow = _build(current_user=sync_user).authorization_code_flow

    assert flow is not None
    assert flow.current_user is sync_user


@pytest.mark.unit
@pytest.mark.parametrize("name", ["bad scope", 'a"b', "a\\b", ""])
def test_validate_config_rejects_invalid_scope_name(name: str) -> None:
    _assert_rejected("scopes", scopes={name: "description"})


@pytest.mark.unit
def test_validate_config_accepts_valid_scope_names() -> None:
    settings = _build(scopes={"read": "Read", "mcp:tools/call": "Call tools"})

    assert settings.scopes == {"read": "Read", "mcp:tools/call": "Call tools"}


@pytest.mark.unit
@pytest.mark.parametrize("store_argument", ["client_store", "grant_store", "ephemeral_store"])
def test_validate_config_rejects_store_of_wrong_type(store_argument: str) -> None:
    _assert_rejected(store_argument, **{store_argument: object()})


@pytest.mark.unit
@pytest.mark.parametrize(
    "lifetimes",
    [
        LifetimeConfig(access_token=timedelta(0)),
        LifetimeConfig(refresh_token=timedelta(seconds=-1)),
        LifetimeConfig(unclaimed_client=timedelta(0)),
        LifetimeConfig(refresh_token=timedelta(days=2), refresh_token_absolute=timedelta(days=1)),
    ],
)
def test_validate_config_rejects_invalid_lifetimes(lifetimes: LifetimeConfig) -> None:
    _assert_rejected("lifetimes", lifetimes=lifetimes)


@pytest.mark.unit
@pytest.mark.parametrize(
    "client_store",
    [
        InMemoryClientStore(unclaimed_lifetime=timedelta(hours=2)),
        RedisClientStore(FakeAsyncRedis(), unclaimed_lifetime=timedelta(hours=2)),
    ],
)
def test_validate_config_rejects_client_store_unclaimed_lifetime_differing_from_lifetimes(
    client_store: ClientStore,
) -> None:
    _assert_rejected("unclaimed_lifetime", client_store=client_store)


@pytest.mark.unit
def test_validate_config_accepts_client_store_unclaimed_lifetime_equal_to_lifetimes() -> None:
    lifetimes = LifetimeConfig(unclaimed_client=timedelta(hours=2))
    client_store = RedisClientStore(FakeAsyncRedis(), unclaimed_lifetime=timedelta(hours=2))

    assert _build(client_store=client_store, lifetimes=lifetimes).client_store is client_store


@pytest.mark.unit
def test_validate_config_accepts_absolute_refresh_equal_to_sliding() -> None:
    lifetimes = LifetimeConfig(refresh_token_absolute=timedelta(days=30))

    assert _build(lifetimes=lifetimes).lifetimes is lifetimes


@pytest.mark.unit
@pytest.mark.parametrize(
    "config",
    [
        ClientMetadataConfig(timeout=timedelta(0)),
        ClientMetadataConfig(timeout=timedelta(seconds=6)),
        ClientMetadataConfig(max_bytes=0),
        ClientMetadataConfig(max_bytes=5121),
    ],
)
def test_validate_config_rejects_invalid_client_metadata(config: ClientMetadataConfig) -> None:
    _assert_rejected("client_metadata", client_metadata=config)


@pytest.mark.unit
def test_validate_config_accepts_tightened_client_metadata() -> None:
    config = ClientMetadataConfig(timeout=timedelta(seconds=1), max_bytes=1024)

    assert _build(client_metadata=config).client_metadata is config


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
def test_validate_config_refuses_sync_hook(hook: str) -> None:
    _assert_rejected(hook, **{hook: _sync_hook})


_APPROVE_NEEDS = "approve_registration needs dynamic_registration or client_metadata"


@pytest.mark.unit
@pytest.mark.parametrize(
    "overrides",
    [
        {"dynamic_registration": False},
        {"dynamic_registration": False, "consent_url": None, "current_user": None},
    ],
    ids=["flow_on", "flow_off"],
)
def test_approve_registration_without_registration_path_is_rejected_at_construction(
    overrides: dict[str, object],
) -> None:
    exc_info = _assert_rejected("approve_registration", approve_registration=_async_hook, **overrides)

    assert str(exc_info.value) == _APPROVE_NEEDS


@pytest.mark.unit
def test_approve_registration_with_client_metadata_fetch_is_accepted() -> None:
    config = ClientMetadataConfig(fetch=_async_hook)

    settings = _build(dynamic_registration=False, client_metadata=config, approve_registration=_async_hook)

    assert settings.approve_registration is _async_hook


@pytest.mark.unit
def test_approve_registration_sync_hook_reports_type_problem_first() -> None:
    exc_info = _assert_rejected("approve_registration", approve_registration=_sync_hook, dynamic_registration=False)

    assert str(exc_info.value) == "approve_registration must be an async def callable"


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
@pytest.mark.parametrize("kind", ["function", "object"])
def test_validate_config_refuses_hook_with_wrong_arity(hook: str, kind: str) -> None:
    class _TooFew:
        async def __call__(self) -> None:
            return None

    async def too_few() -> None:
        return None

    exc_info = _assert_rejected(hook, **{hook: too_few if kind == "function" else _TooFew()})

    assert str(exc_info.value) == f"{hook} must accept {_ARITY[hook]} positional arguments"


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
def test_validate_config_refuses_hook_with_too_many_required_arguments(hook: str) -> None:
    async def too_many(*args: object, extra: object) -> None:
        return None

    assert str(_assert_rejected(hook, **{hook: too_many}).value) == (
        f"{hook} must accept {_ARITY[hook]} positional arguments"
    )


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
def test_validate_config_accepts_star_args_hook(hook: str) -> None:
    async def star(*args: object) -> None:
        return None

    assert getattr(_build(**{hook: star}), hook) is star


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
def test_validate_config_accepts_hook_with_uninspectable_signature(hook: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_value_error(*args: object, **kwargs: object) -> object:
        raise ValueError("no signature")

    monkeypatch.setattr("fastapi_oauth_server.config.inspect.signature", raise_value_error)

    assert getattr(_build(**{hook: _async_hook}), hook) is _async_hook


@pytest.mark.unit
def test_validate_config_refuses_sync_call_object() -> None:
    _assert_rejected("approve_grant", approve_grant=_SyncCallable())


@pytest.mark.unit
def test_oauth_server_refuses_removed_on_grant_argument() -> None:
    with pytest.raises(TypeError, match="on_grant"):
        OAuthServer(**_valid(), on_grant=_async_hook)  # type: ignore[call-arg]


@pytest.mark.unit
@pytest.mark.parametrize("hook", _ALL_HOOKS)
def test_validate_config_accepts_async_function_and_async_call_object(hook: str) -> None:
    async_object = _AsyncCallable()

    assert getattr(_build(**{hook: _async_hook}), hook) is _async_hook
    assert getattr(_build(**{hook: async_object}), hook) is async_object


@pytest.mark.unit
@pytest.mark.parametrize(
    "path",
    [
        "no-slash",
        "/a?x=1",
        "/a#f",
        "/.well-known/oauth-authorization-server",
        "/oauth/token",
        "/oauth/authorize/requests/abc",
        "/oauth/register",
    ],
)
def test_validate_config_rejects_invalid_extra_metadata_path(path: str) -> None:
    _assert_rejected("extra_metadata_paths", extra_metadata_paths=[path])


@pytest.mark.unit
def test_validate_config_rejects_duplicate_extra_metadata_paths() -> None:
    _assert_rejected("extra_metadata_paths", extra_metadata_paths=["/a", "/a"])


@pytest.mark.unit
def test_validate_config_rejects_extra_path_shadowing_tenant_endpoint() -> None:
    _assert_rejected(
        "extra_metadata_paths", issuer="https://auth.example.com/tenant1", extra_metadata_paths=["/tenant1/oauth/token"]
    )


@pytest.mark.unit
def test_validate_config_allows_registration_path_when_registration_is_off() -> None:
    settings = _build(dynamic_registration=False, extra_metadata_paths=["/oauth/register"])

    assert settings.register_url is None
    assert "/oauth/register" in settings.metadata_paths


@pytest.mark.unit
def test_validate_config_raises_missing_rs256_extra_for_rsa_object(monkeypatch: pytest.MonkeyPatch) -> None:
    key = _rsa_key()
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.rsa", None)

    exc_info = _assert_rejected("signing_key", signing_key=key)

    assert "fastapi-oauth-server[rs256]" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_raises_missing_rs256_extra_for_pem(monkeypatch: pytest.MonkeyPatch) -> None:
    pem = _pem(_rsa_key())
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.serialization", None)

    exc_info = _assert_rejected("signing_key", signing_key=pem)

    assert "fastapi-oauth-server[rs256]" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_raises_missing_cimd_extra_without_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "httpx", None)

    exc_info = _assert_rejected("client_metadata", client_metadata=ClientMetadataConfig())

    assert "fastapi-oauth-server[cimd]" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_accepts_missing_cimd_extra_with_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fetch(url: str, address: str) -> MetadataResponse:
        return MetadataResponse(status_code=200, body=b"{}", cache_control=None)

    monkeypatch.setitem(sys.modules, "httpx", None)
    config = ClientMetadataConfig(fetch=fetch)

    assert _build(client_metadata=config).client_metadata is config


@pytest.mark.unit
def test_validate_config_accepts_redis_store_with_client_instance() -> None:
    store = RedisEphemeralStore(FakeAsyncRedis())

    assert _build(ephemeral_store=store).ephemeral_store is store


_REDIS_STORE_CLASSES = {
    "client_store": RedisClientStore,
    "grant_store": RedisGrantStore,
    "ephemeral_store": RedisEphemeralStore,
}


@pytest.mark.unit
@pytest.mark.parametrize("argument", list(_REDIS_STORE_CLASSES))
def test_validate_config_names_argument_when_redis_extra_missing(
    argument: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "redis", None)
    store = _REDIS_STORE_CLASSES[argument]("redis://localhost")

    exc_info = _assert_rejected(argument, **{argument: store})

    assert "fastapi-oauth-server[redis]" in str(exc_info.value)


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("argument", list(_REDIS_STORE_CLASSES))
async def test_validate_config_binds_url_built_store(argument: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("redis.asyncio.from_url", lambda *_args, **_options: FakeAsyncRedis(decode_responses=True))
    store = _REDIS_STORE_CLASSES[argument]("redis://localhost:6379/0")

    settings = _build(**{argument: store})

    assert getattr(settings, argument) is store
    assert isinstance(cast(RedisBoundStore, store)._bound(), FakeAsyncRedis)
    if argument == "client_store":
        assert await settings.client_store.get_client("absent") is None
    elif argument == "grant_store":
        assert await settings.grant_store.get_grant("absent") is None
    else:
        await settings.ephemeral_store.set("k", "v", timedelta(seconds=30))
        assert await settings.ephemeral_store.get("k") == "v"


@pytest.mark.unit
@pytest.mark.parametrize("argument", list(_REDIS_STORE_CLASSES))
def test_validate_config_names_argument_when_redis_url_invalid(argument: str) -> None:
    store = _REDIS_STORE_CLASSES[argument]("nonsense")

    exc_info = _assert_rejected(argument, **{argument: store})

    assert "Redis URL is not valid" in str(exc_info.value)
    assert "nonsense" not in str(exc_info.value)


@pytest.mark.unit
def test_lifetime_config_defaults_and_overrides() -> None:
    defaults = LifetimeConfig()
    override = LifetimeConfig(access_token=timedelta(minutes=5), refresh_token_absolute=timedelta(days=90))

    assert defaults.access_token == timedelta(hours=1)
    assert defaults.refresh_token == timedelta(days=30)
    assert defaults.refresh_token_absolute is None
    assert defaults.unclaimed_client == timedelta(hours=24)
    assert override.access_token == timedelta(minutes=5)
    assert override.refresh_token_absolute == timedelta(days=90)


@pytest.mark.unit
def test_config_objects_construct_without_validation() -> None:
    lifetimes = LifetimeConfig(access_token=timedelta(0))
    metadata = ClientMetadataConfig(timeout=timedelta(minutes=5), max_bytes=-1)

    assert lifetimes.access_token == timedelta(0)
    assert metadata.max_bytes == -1


@pytest.mark.unit
def test_client_metadata_config_defaults() -> None:
    config = ClientMetadataConfig()

    assert config.timeout == timedelta(seconds=5)
    assert config.max_bytes == 5120
    assert config.fetch is None


@pytest.mark.unit
def test_validate_config_applies_defaults() -> None:
    settings = _build()

    assert isinstance(settings.client_store, InMemoryClientStore)
    assert isinstance(settings.grant_store, InMemoryGrantStore)
    assert isinstance(settings.ephemeral_store, InMemoryEphemeralStore)
    assert settings.used_in_memory_default is True
    assert settings.dynamic_registration is True
    assert settings.client_metadata is None
    assert settings.lifetimes == LifetimeConfig()
    assert settings.scopes is None
    assert settings.normalize_scope is None
    assert settings.resources == ("https://api.example.com/mcp",)


@pytest.mark.unit
def test_validate_config_binds_unclaimed_lifetime_into_default_client_store() -> None:
    settings = _build(lifetimes=LifetimeConfig(unclaimed_client=timedelta(hours=2)))

    assert isinstance(settings.client_store, InMemoryClientStore)
    assert settings.client_store.unclaimed_lifetime == timedelta(hours=2)


@pytest.mark.unit
def test_validate_config_reports_no_in_memory_default_when_all_stores_given() -> None:
    settings = _build(
        client_store=InMemoryClientStore(),
        grant_store=InMemoryGrantStore(),
        ephemeral_store=InMemoryEphemeralStore(),
    )

    assert settings.used_in_memory_default is False


@pytest.mark.unit
def test_validate_config_derives_urls_and_paths_for_issuer_without_path() -> None:
    settings = _build()

    assert settings.issuer_path == ""
    assert settings.authorization_code_flow is not None
    assert settings.authorization_code_flow.authorize_url == "https://auth.example.com/oauth/authorize"
    assert (
        settings.authorization_code_flow.consent_details_base_url
        == "https://auth.example.com/oauth/authorize/requests/"
    )
    assert settings.authorization_code_flow.decision_url == "https://auth.example.com/oauth/authorize/decision"
    assert settings.token_url == "https://auth.example.com/oauth/token"
    assert settings.register_url == "https://auth.example.com/oauth/register"
    assert settings.revoke_url == "https://auth.example.com/oauth/revoke"
    assert settings.jwks_url is None
    assert settings.metadata_paths == (
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    )


@pytest.mark.unit
def test_validate_config_derives_urls_and_paths_for_issuer_with_path() -> None:
    settings = _build(issuer="https://auth.example.com/tenant1", extra_metadata_paths=["/custom"])

    assert settings.issuer_path == "/tenant1"
    assert settings.authorization_code_flow is not None
    assert settings.authorization_code_flow.authorize_url == "https://auth.example.com/tenant1/oauth/authorize"
    assert settings.token_url == "https://auth.example.com/tenant1/oauth/token"
    assert settings.metadata_paths == (
        "/.well-known/oauth-authorization-server/tenant1",
        "/.well-known/openid-configuration/tenant1",
        "/tenant1/.well-known/openid-configuration",
        "/custom",
    )


def _assert_server_rejects(argument: str, **overrides: object) -> pytest.ExceptionInfo[ValueError]:
    with pytest.raises(ValueError, match=argument) as exc_info:
        OAuthServer(**_valid(**overrides))
    assert exc_info.traceback[-1].name == "validate_config"
    return exc_info


@pytest.mark.integration
@pytest.mark.parametrize(
    ("argument", "overrides"),
    [
        ("issuer", {"issuer": "http://auth.example.com"}),
        ("issuer", {"issuer": "https://auth.example.com/"}),
        ("issuer", {"issuer": "https://auth.example.com?x=1"}),
        ("issuer", {"issuer": "https://auth.example.com#f"}),
        ("signing_key", {"signing_key": "short"}),
        ("signing_key", {"signing_key": _rsa_key(1024)}),
        ("resources", {"resources": []}),
        ("resources", {"resources": ["https://a.example.com", "https://a.example.com"]}),
        ("resources", {"resources": ["not a url"]}),
        ("consent_url", {"consent_url": "ftp://x"}),
        ("current_user", {"current_user": "nope"}),
        ("scopes", {"scopes": {"bad scope": "x"}}),
        ("lifetimes", {"lifetimes": LifetimeConfig(access_token=timedelta(0))}),
        ("client_metadata", {"client_metadata": ClientMetadataConfig(max_bytes=0)}),
        ("extra_metadata_paths", {"extra_metadata_paths": ["no-slash"]}),
        ("extra_metadata_paths", {"extra_metadata_paths": ["/.well-known/openid-configuration"]}),
        ("normalize_scope", {"normalize_scope": _sync_hook}),
        ("approve_registration", {"approve_registration": _sync_hook}),
        ("approve_grant", {"approve_grant": _sync_hook}),
        ("rate_limit", {"rate_limit": _SyncCallable()}),
    ],
)
def test_oauth_server_raises_value_error_naming_argument_from_validate_config(
    argument: str, overrides: dict[str, object]
) -> None:
    _assert_server_rejects(argument, **overrides)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("extra", "module", "overrides"),
    [
        ("rs256", "cryptography.hazmat.primitives.serialization", {"signing_key": _pem(_rsa_key())}),
        ("cimd", "httpx", {"client_metadata": ClientMetadataConfig()}),
        ("redis", "redis", {"ephemeral_store": RedisEphemeralStore("redis://localhost")}),
    ],
)
def test_oauth_server_raises_value_error_naming_missing_extra_from_validate_config(
    monkeypatch: pytest.MonkeyPatch, extra: str, module: str, overrides: dict[str, object]
) -> None:
    monkeypatch.setitem(sys.modules, module, None)

    exc_info = _assert_server_rejects(next(iter(overrides)), **overrides)

    assert f"fastapi-oauth-server[{extra}]" in str(exc_info.value)


@pytest.mark.integration
def test_oauth_server_accepts_async_callable_object_hook() -> None:
    server = OAuthServer(**_valid(rate_limit=_AsyncCallable()))

    assert server.settings.rate_limit is not None


@pytest.mark.integration
def test_oauth_server_calls_validate_config_once_per_construction(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def spy(**kwargs: Unpack[ServerKwargs]) -> ServerSettings:
        calls.append(str(kwargs["issuer"]))
        return validate_config(**kwargs)

    monkeypatch.setattr(server_module, "validate_config", spy)

    OAuthServer(**_valid())

    assert calls == ["https://auth.example.com"]


async def _exchange_code(server: OAuthServer, http: httpx2.AsyncClient) -> dict[str, object]:
    verifier = "v" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    record = AuthorizationCode(
        client_id="c1",
        redirect_uri="https://app.example.com/cb",
        code_challenge=challenge,
        user_id="u1",
        scopes=[],
        resource="https://api.example.com/mcp",
    )
    await server.settings.ephemeral_store.set(code_key("code-1"), serialize_record(record), timedelta(seconds=600))
    response = await http.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": "code-1",
            "code_verifier": verifier,
            "redirect_uri": "https://app.example.com/cb",
            "client_id": "c1",
        },
    )
    assert response.status_code == 200
    return response.json()


def _lifetime_server(lifetimes: LifetimeConfig | None, clients: InMemoryClientStore) -> OAuthServer:
    clients.add(ClientRecord(client_id="c1", redirect_uris=["https://app.example.com/cb"]))
    return OAuthServer(**_valid(client_store=clients, lifetimes=lifetimes))


@pytest.mark.integration
@pytest.mark.asyncio
async def test_default_lifetimes_issue_one_hour_access_and_thirty_day_refresh_tokens(
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    clients = InMemoryClientStore()
    server = _lifetime_server(None, clients)
    app = FastAPI()
    app.include_router(server.router)

    body = await _exchange_code(server, make_client(app))

    claims = decode_jwt(str(body["access_token"]), load_signing_key(SECRET))
    assert claims is not None
    exp, iat = claims["exp"], claims["iat"]
    assert isinstance(exp, int)
    assert isinstance(iat, int)
    assert exp - iat == 3600
    stored = await server.settings.grant_store.get_refresh_token(hash_token(str(body["refresh_token"])))
    assert stored is not None
    assert stored.expires_at == frozen_clock[0] + timedelta(days=30)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_custom_access_lifetime_sets_expires_in(make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> None:
    server = _lifetime_server(LifetimeConfig(access_token=timedelta(minutes=10)), InMemoryClientStore())
    app = FastAPI()
    app.include_router(server.router)

    body = await _exchange_code(server, make_client(app))

    assert body["expires_in"] == 600


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.evil.com/x",
        "http://user@localhost/x",
        "HTTP://localhost/x",
        "https://host:abc/x",
        "https://host/x\ty",
        "https://host/\nx",
        "https://host/a b",
    ],
)
def test_validate_config_rejects_tricky_consent_url_and_resource(url: str) -> None:
    _assert_rejected("consent_url", consent_url=url)
    _assert_rejected("resources", resources=[url])


@pytest.mark.unit
def test_validate_config_accepts_resource_with_query() -> None:
    assert _build(resources=["https://api.example.com/mcp?tenant=a"]).resources == (
        "https://api.example.com/mcp?tenant=a",
    )


class _FalsyClientStore(InMemoryClientStore):
    def __len__(self) -> int:
        return 0


class _FalsyGrantStore(InMemoryGrantStore):
    def __len__(self) -> int:
        return 0


class _FalsyEphemeralStore(InMemoryEphemeralStore):
    def __len__(self) -> int:
        return 0


@pytest.mark.unit
def test_validate_config_keeps_falsy_custom_stores_without_in_memory_default() -> None:
    clients, grants, ephemeral = _FalsyClientStore(), _FalsyGrantStore(), _FalsyEphemeralStore()

    settings = _build(client_store=clients, grant_store=grants, ephemeral_store=ephemeral)

    assert settings.client_store is clients
    assert settings.grant_store is grants
    assert settings.ephemeral_store is ephemeral
    assert settings.used_in_memory_default is False


@pytest.mark.unit
def test_validate_config_refuses_sub_second_access_token_lifetime() -> None:
    exc_info = _assert_rejected(
        "lifetimes.access_token", lifetimes=LifetimeConfig(access_token=timedelta(milliseconds=400))
    )

    assert "at least 1 second" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_accepts_one_second_access_token_lifetime() -> None:
    lifetimes = LifetimeConfig(access_token=timedelta(seconds=1))

    assert _build(lifetimes=lifetimes).lifetimes is lifetimes


@pytest.mark.unit
@pytest.mark.parametrize(
    ("argument", "config"),
    [
        ("lifetimes.access_token", LifetimeConfig(access_token=3600)),  # type: ignore[arg-type]
        ("lifetimes.refresh_token_absolute", LifetimeConfig(refresh_token_absolute=5)),  # type: ignore[arg-type]
        ("client_metadata.max_bytes", ClientMetadataConfig(max_bytes="5")),  # type: ignore[arg-type]
        ("client_metadata.max_bytes", ClientMetadataConfig(max_bytes=True)),
        ("client_metadata.timeout", ClientMetadataConfig(timeout=3)),  # type: ignore[arg-type]
    ],
)
def test_validate_config_raises_value_error_naming_wrongly_typed_config_field(argument: str, config: object) -> None:
    key = "lifetimes" if argument.startswith("lifetimes") else "client_metadata"

    exc_info = _assert_rejected(argument, **{key: config})

    assert argument in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_refuses_sync_metadata_fetch() -> None:
    def fetch(url: str, address: str) -> MetadataResponse:
        return MetadataResponse(status_code=200, body=b"{}")

    _assert_rejected("client_metadata.fetch", client_metadata=ClientMetadataConfig(fetch=fetch))  # type: ignore[arg-type]


@pytest.mark.unit
def test_validate_config_accepts_metadata_fetch_object_with_async_call() -> None:
    class Fetcher:
        async def __call__(self, url: str, address: str) -> MetadataResponse:
            return MetadataResponse(status_code=200, body=b"{}")

    config = ClientMetadataConfig(fetch=Fetcher())

    assert _build(client_metadata=config).client_metadata is config


@pytest.mark.unit
@pytest.mark.parametrize("signing_key", [SECRET, _rsa_key])
def test_server_settings_carry_no_key_material_and_derive_algorithm(signing_key: object) -> None:
    key = signing_key() if callable(signing_key) else signing_key
    settings = _build(signing_key=key)

    field_names = {item.name for item in dataclasses.fields(settings)}

    assert "signing_key" not in field_names
    assert "algorithm" not in field_names
    assert settings.algorithm == settings.loaded_key.algorithm


@pytest.mark.unit
def test_validate_config_rejects_non_text_signing_key_naming_argument() -> None:
    _assert_rejected("signing_key", signing_key=12345)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("argument", "overrides"),
    [
        ("scopes", {"scopes": ["read"]}),
        ("lifetimes", {"lifetimes": timedelta(hours=1)}),
        ("client_metadata", {"client_metadata": {"timeout": 1}}),
    ],
)
def test_validate_config_rejects_wrong_container_types(argument: str, overrides: dict[str, object]) -> None:
    _assert_rejected(argument, **overrides)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("resource", "metadata_url"),
    [
        ("https://api.example.com/v1", "https://api.example.com/.well-known/oauth-protected-resource/v1"),
        ("https://api.example.com/v1/", "https://api.example.com/.well-known/oauth-protected-resource/v1/"),
        ("https://api.example.com", "https://api.example.com/.well-known/oauth-protected-resource"),
        ("https://api.example.com/", "https://api.example.com/.well-known/oauth-protected-resource"),
    ],
)
def test_validate_config_derives_resource_metadata_url(resource: str, metadata_url: str) -> None:
    settings = _build(resources=[resource], protected_resource_metadata=True)

    assert settings.resource_metadata_urls == {resource: metadata_url}


@pytest.mark.unit
def test_validate_config_leaves_resource_metadata_urls_empty_by_default() -> None:
    assert _build().resource_metadata_urls == {}
    assert _build(protected_resource_metadata=False).resource_metadata_urls == {}


@pytest.mark.unit
def test_validate_config_rejects_resource_with_query_naming_argument_and_entry() -> None:
    exc_info = _assert_rejected(
        "protected_resource_metadata", resources=["https://api.example.com/v1?x=1"], protected_resource_metadata=True
    )

    assert "https://api.example.com/v1?x=1" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_resources_sharing_metadata_path_naming_both() -> None:
    exc_info = _assert_rejected(
        "protected_resource_metadata",
        resources=["https://a.example/v1", "https://b.example/v1"],
        protected_resource_metadata=True,
    )

    assert "https://a.example/v1" in str(exc_info.value)
    assert "https://b.example/v1" in str(exc_info.value)


@pytest.mark.unit
def test_validate_config_rejects_extra_metadata_path_equal_to_derived_path() -> None:
    exc_info = _assert_rejected(
        "extra_metadata_paths",
        resources=["https://x.example/v1"],
        extra_metadata_paths=["/.well-known/oauth-protected-resource/v1"],
        protected_resource_metadata=True,
    )

    assert "/.well-known/oauth-protected-resource/v1" in str(exc_info.value)


@pytest.mark.unit
@pytest.mark.parametrize(
    "overrides",
    [
        {"resources": ["https://api.example.com/v1?x=1"]},
        {"resources": ["https://a.example/v1", "https://b.example/v1"]},
        {
            "resources": ["https://x.example/v1"],
            "extra_metadata_paths": ["/.well-known/oauth-protected-resource/v1"],
        },
    ],
)
def test_validate_config_accepts_metadata_conflicts_when_switch_is_off(overrides: dict[str, object]) -> None:
    settings = _build(**overrides)

    assert settings.resource_metadata_urls == {}


@pytest.mark.unit
def test_validate_scope_list_returns_tuple_of_valid_tokens() -> None:
    assert validate_scope_list(["read", "write"]) == ("read", "write")
    assert validate_scope_list(()) == ()


@pytest.mark.unit
@pytest.mark.parametrize("scopes", ["read write", "read", None, 5, ["ok", "has space"], ["ok", 3], [""]])
def test_validate_scope_list_rejects_invalid_value_naming_scopes(scopes: object) -> None:
    with pytest.raises(ValueError, match="scopes"):
        validate_scope_list(scopes)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"current_user": None}, "current_user is required when consent_url is set"),
        ({"consent_url": None}, "consent_url is required when current_user is set"),
        (
            {"consent_url": None, "current_user": None, "dynamic_registration": True},
            "dynamic_registration needs consent_url and current_user; "
            "pass dynamic_registration=False for a client_credentials-only server",
        ),
        (
            {
                "consent_url": None,
                "current_user": None,
                "dynamic_registration": False,
                "client_metadata": ClientMetadataConfig(fetch=_async_hook),
            },
            "client_metadata needs consent_url and current_user",
        ),
        (
            {"consent_url": None, "current_user": None, "dynamic_registration": False, "approve_grant": _async_hook},
            "approve_grant needs consent_url and current_user",
        ),
        (
            {"consent_url": None, "current_user": None, "dynamic_registration": False, "error_page": _async_hook},
            "error_page needs consent_url and current_user",
        ),
        (
            {"consent_url": None, "current_user": None, "dynamic_registration": False, "on_replay": _async_hook},
            "on_replay needs consent_url and current_user",
        ),
        (
            {"dynamic_registration": False, "on_client_registered": _async_hook},
            "on_client_registered needs dynamic_registration",
        ),
    ],
)
def test_validate_config_rejects_partial_or_dependent_flow_arguments(
    overrides: dict[str, object], message: str
) -> None:
    exc_info = _assert_rejected(message.split(" ")[0], **overrides)

    assert str(exc_info.value) == message


@pytest.mark.unit
def test_validate_config_accepts_client_credentials_only_configuration() -> None:
    settings = _build(consent_url=None, current_user=None, dynamic_registration=False)

    assert settings.authorization_code_flow is None


@pytest.mark.unit
def test_validate_config_derives_registration_off_when_flow_omitted() -> None:
    settings = _build(consent_url=None, current_user=None)

    assert settings.authorization_code_flow is None
    assert settings.dynamic_registration is False
    assert settings.register_url is None


@pytest.mark.unit
def test_validate_config_derives_registration_on_when_flow_configured() -> None:
    assert _build().dynamic_registration is True


@pytest.mark.unit
def test_validate_config_sets_all_authorization_fields_when_flow_on() -> None:
    settings = _build()

    flow = settings.authorization_code_flow
    assert flow is not None
    assert flow.consent_url == "https://app.example.com/consent"
    assert flow.current_user is _current_user
    assert flow.authorize_url == "https://auth.example.com/oauth/authorize"
    assert flow.consent_details_base_url == "https://auth.example.com/oauth/authorize/requests/"
    assert flow.decision_url == "https://auth.example.com/oauth/authorize/decision"
