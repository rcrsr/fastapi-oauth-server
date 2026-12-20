"""Tests for the token endpoint: code exchange, client authentication, dispatch, and error handling."""

import asyncio
import base64
import hashlib
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from functools import partial

import httpx2
import pytest
from fastapi import FastAPI

from fastapi_oauth_server import (
    ClientRecord,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    LifetimeConfig,
    OAuthError,
    OAuthServer,
)
from fastapi_oauth_server.constants import AuthMethod, Endpoint, ErrorCode, GrantType
from fastapi_oauth_server.crypto import decode_jwt, hash_token, load_signing_key
from fastapi_oauth_server.errors import _RESERVED_HOOK_NAMES, ERROR_DESCRIPTIONS
from fastapi_oauth_server.models import (
    AuthorizationCode,
    GrantRecord,
    RefreshTokenRecord,
    serialize_record,
    split_scope,
)
from fastapi_oauth_server.stores import code_key
from tests.conftest import ServerKwargs, SpyGrantStore, machine_client

_TOKEN = "/oauth/token"
_REDIRECT = "https://app.example.com/cb"
_RESOURCE = "https://api.example.com/mcp"
_VERIFIER = "v" * 43
_CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(_VERIFIER.encode()).digest()).rstrip(b"=").decode()
_SECRET = "s3cret"
_CODE = "code-1"
_FORM = {"content-type": "application/x-www-form-urlencoded"}


def _client_record(client_id: str = "c1", **changes: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": [_REDIRECT]}
    fields.update(changes)
    return ClientRecord.model_validate(fields)


def _basic(client_id: str, secret: str) -> dict[str, str]:
    return {"authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}


@pytest.fixture(name="clients")
def clients_fixture() -> InMemoryClientStore:
    store = InMemoryClientStore()
    store.add(_client_record())
    store.add(_client_record("conf", token_endpoint_auth_method="client_secret_post"), _SECRET)
    return store


@pytest.fixture(name="ephemeral")
def ephemeral_fixture() -> InMemoryEphemeralStore:
    return InMemoryEphemeralStore()


@pytest.fixture(name="grants")
def grants_fixture() -> SpyGrantStore:
    return SpyGrantStore()


@pytest.fixture(name="server")
def server_fixture(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> OAuthServer:
    return OAuthServer(
        **(
            server_kwargs
            | {
                "client_store": clients,
                "ephemeral_store": ephemeral,
                "grant_store": grants,
                "scopes": {"read": "Read", "write": "Write"},
            }
        )
    )


@pytest.fixture(name="client")
def client_fixture(server: OAuthServer, make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> httpx2.AsyncClient:
    app = FastAPI()
    app.include_router(server.router)
    return make_client(app)


async def _issue_code(ephemeral: InMemoryEphemeralStore, code: str = _CODE, **changes: object) -> str:
    fields: dict[str, object] = {
        "client_id": "c1",
        "redirect_uri": _REDIRECT,
        "code_challenge": _CHALLENGE,
        "user_id": "u1",
        "scopes": ["read", "write"],
        "resource": _RESOURCE,
        "hook_values": {"tenant": "t1"},
    }
    fields.update(changes)
    record = AuthorizationCode.model_validate(fields)
    await ephemeral.set(code_key(code), serialize_record(record), timedelta(seconds=600))
    return code


def _form(**overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "grant_type": "authorization_code",
        "code": _CODE,
        "code_verifier": _VERIFIER,
        "redirect_uri": _REDIRECT,
        "client_id": "c1",
    }
    params.update(overrides)
    return {name: value for name, value in params.items() if value is not None}


def _assert_error(response: httpx2.Response, status: int, code: str) -> None:
    assert response.status_code == status
    assert response.json() == {"error": code, "error_description": ERROR_DESCRIPTIONS[ErrorCode(code)]}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_returns_access_and_refresh_tokens(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, grants: SpyGrantStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form())

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 3600
    assert body["scope"] == "read write"
    assert body["tenant"] == "t1"
    claims = decode_jwt(body["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["iss"] == "https://auth.example.com"
    assert claims["sub"] == "u1"
    assert claims["sub_type"] == "user"
    assert claims["aud"] == _RESOURCE
    assert claims["client_id"] == "c1"
    assert claims["scope"] == "read write"
    assert claims["tenant"] == "t1"
    assert claims["exp"] == claims["iat"] + 3600
    grant = await grants.find_grant("u1", "c1", _RESOURCE)
    assert grant is not None
    assert claims["grant_id"] == grant.grant_id
    stored = await grants.get_refresh_token(hash_token(body["refresh_token"]))
    assert stored is not None
    assert stored.grant_id == grant.grant_id
    assert stored.absolute_expires_at is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_twice_fails_with_invalid_grant(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    first = await client.post(_TOKEN, data=_form())
    second = await client.post(_TOKEN, data=_form())

    assert first.status_code == 200
    _assert_error(second, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issue", "form"),
    [
        ({"client_id": "other"}, {}),
        ({}, {"redirect_uri": "https://app.example.com/other"}),
        ({}, {"redirect_uri": None}),
        ({"redirect_uri": None}, {}),
        ({}, {"code_verifier": "w" * 43}),
        ({}, {"code_verifier": None}),
        ({}, {"code_verifier": "v" * 129}),
        ({}, {"scope": "read"}),
        ({}, {"code": "unknown"}),
    ],
)
async def test_exchange_code_fails_with_invalid_grant_on_binding_mismatch(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    clients: InMemoryClientStore,
    issue: dict[str, object],
    form: dict[str, str | None],
) -> None:
    clients.add(_client_record("other"))
    await _issue_code(ephemeral, **issue)

    response = await client.post(_TOKEN, data=_form(**form))

    _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("length", [42, 129])
async def test_exchange_code_refuses_verifier_outside_length_bound(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, length: int
) -> None:
    verifier = "v" * length
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    await _issue_code(ephemeral, code_challenge=challenge)

    response = await client.post(_TOKEN, data=_form(code_verifier=verifier))

    _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_accepts_scope_equal_to_code_scopes(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(scope="write read"))

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_refuses_unconfigured_resource_with_invalid_target(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(resource="https://api.example.com/other"))

    _assert_error(response, 400, "invalid_target")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_accepts_matching_resource(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(resource=_RESOURCE))

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_refuses_resource_differing_from_code_with_invalid_target(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    other = "https://api.example.com/other"
    app = FastAPI()
    app.include_router(
        OAuthServer(
            **(server_kwargs | {"resources": [_RESOURCE, other], "client_store": clients, "ephemeral_store": ephemeral})
        ).router
    )
    await _issue_code(ephemeral)

    response = await make_client(app).post(_TOKEN, data=_form(resource=other))

    _assert_error(response, 400, "invalid_target")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_with_empty_scopes_returns_empty_scope(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, scopes=[])

    response = await client.post(_TOKEN, data=_form())

    assert response.status_code == 200
    assert response.json()["scope"] == ""
    claims = decode_jwt(response.json()["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["scope"] == ""


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_widens_existing_grant_keeping_its_id(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, grants: SpyGrantStore
) -> None:
    await _issue_code(ephemeral, "a", scopes=["read"])
    await _issue_code(ephemeral, "b", scopes=["write"])

    await client.post(_TOKEN, data=_form(code="a"))
    first = await grants.find_grant("u1", "c1", _RESOURCE)
    await client.post(_TOKEN, data=_form(code="b"))
    second = await grants.find_grant("u1", "c1", _RESOURCE)

    assert first is not None
    assert second is not None
    assert second.grant_id == first.grant_id
    assert second.scopes == ["read", "write"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_claims_an_unclaimed_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("fresh", claimed=False))
    await _issue_code(ephemeral, client_id="fresh")

    response = await client.post(_TOKEN, data=_form(client_id="fresh"))

    stored = await clients.get_client("fresh")
    assert response.status_code == 200
    assert stored is not None
    assert stored.claimed is True


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_with_json_body_fails_with_invalid_request(client: httpx2.AsyncClient) -> None:
    response = await client.post(_TOKEN, json=_form())

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "form",
    [
        {"code": None},
        {"grant_type": None},
        {"grant_type": ""},
    ],
)
async def test_token_request_missing_required_parameter_fails_with_invalid_request(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, form: dict[str, str | None]
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(**form))

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_with_repeated_parameter_fails_with_invalid_request(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, content=b"grant_type=authorization_code&code=a&code=b", headers=_FORM)

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_body_over_size_bound_is_refused(client: httpx2.AsyncClient) -> None:
    body = b"grant_type=authorization_code&x=" + b"a" * (16 * 1024)

    response = await client.post(_TOKEN, content=body, headers=_FORM)

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_with_credentials_in_header_and_body_fails_with_invalid_request(
    client: httpx2.AsyncClient,
) -> None:
    response = await client.post(
        _TOKEN, data=_form(client_id=None, client_secret=_SECRET), headers=_basic("conf", _SECRET)
    )

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_basic_credentials_authenticate_like_body_credentials(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, "a", client_id="conf")
    await _issue_code(ephemeral, "b", client_id="conf")

    basic = await client.post(_TOKEN, data=_form(code="a", client_id=None), headers=_basic("conf", _SECRET))
    body = await client.post(_TOKEN, data=_form(code="b", client_id="conf", client_secret=_SECRET))

    assert basic.status_code == 200
    assert body.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_wrong_basic_secret_fails_with_invalid_client_and_challenge(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, client_id="conf")

    response = await client.post(_TOKEN, data=_form(client_id=None), headers=_basic("conf", "wrong"))

    _assert_error(response, 401, "invalid_client")
    assert response.headers["www-authenticate"] == 'Basic realm="https://auth.example.com"'


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "form",
    [
        {"client_id": "conf", "client_secret": "wrong"},
        {"client_id": "conf"},
        {"client_id": "nobody"},
        {"client_id": None},
        {"client_id": "c1", "client_secret": _SECRET},
    ],
)
async def test_failed_body_client_authentication_fails_with_invalid_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, form: dict[str, str | None]
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(**form))

    _assert_error(response, 401, "invalid_client")
    assert "www-authenticate" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_disabled_client_fails_with_invalid_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("off", disabled=True))
    await _issue_code(ephemeral, client_id="off")

    response = await client.post(_TOKEN, data=_form(client_id="off"))

    _assert_error(response, 401, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_public_client_without_secret_is_not_refused(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form())

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_without_grant_type_fails_with_unauthorized_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("narrow", grant_types=["refresh_token"]))
    await _issue_code(ephemeral, client_id="narrow")

    response = await client.post(_TOKEN, data=_form(client_id="narrow"))

    _assert_error(response, 400, "unauthorized_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_unregistered_grant_type_fails_with_unsupported_grant_type(client: httpx2.AsyncClient) -> None:
    response = await client.post(_TOKEN, data=_form(grant_type="password"))

    _assert_error(response, 400, "unsupported_grant_type")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_registered_extra_grant_type_is_dispatched_and_authorization_code_still_works(
    server: OAuthServer,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[tuple[Mapping[str, str], str]] = []

    async def handler(form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        seen.append((form, client.client_id))
        return {"access_token": "extra"}

    server._token_endpoint._register("urn:test:extra", handler)
    # grant_types holds the enum for the first-release grants; the extra type is added unvalidated
    clients.add(
        ClientRecord.model_construct(
            **{**_client_record("x").model_dump(), "grant_types": ["authorization_code", "urn:test:extra"]}
        )
    )
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)
    await _issue_code(ephemeral)

    extra = await http.post(_TOKEN, data=_form(grant_type="urn:test:extra", client_id="x", flag="1"))
    code = await http.post(_TOKEN, data=_form())

    assert extra.status_code == 200
    assert extra.json() == {"access_token": "extra"}
    assert extra.headers["cache-control"] == "no-store"
    assert seen[0][0]["flag"] == "1"
    assert seen[0][1] == "x"
    assert code.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("age", "status"), [(599, 200), (601, 400)])
async def test_exchange_code_honours_the_code_lifetime_edges(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    frozen_clock: list[datetime],
    age: int,
    status: int,
) -> None:
    issued = frozen_clock[0]
    await _issue_code(ephemeral)
    frozen_clock[0] = issued + timedelta(seconds=age)

    response = await client.post(_TOKEN, data=_form())

    assert response.status_code == status
    if status == 400:
        _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_store_failure_returns_fixed_server_error_and_logs_the_text(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("secret-internal-detail")

    monkeypatch.setattr(grants, "upsert_grant", boom)
    await _issue_code(ephemeral)

    with caplog.at_level(logging.ERROR):
        response = await client.post(_TOKEN, data=_form())

    _assert_error(response, 500, "server_error")
    assert "secret-internal-detail" not in response.text
    assert "secret-internal-detail" in caplog.text
    assert _VERIFIER not in caplog.text
    assert _CODE not in caplog.text


async def _first_tokens(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, client_id: str = "c1", **form: str | None
) -> dict[str, object]:
    await _issue_code(ephemeral, client_id=client_id)
    response = await client.post(_TOKEN, data=_form(client_id=client_id, **form))
    assert response.status_code == 200
    return response.json()


def _refresh_form(token: object, **overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "grant_type": "refresh_token",
        "refresh_token": str(token),
        "client_id": "c1",
    }
    params.update(overrides)
    return {name: value for name, value in params.items() if value is not None}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_returns_new_pair_and_old_token_fails_afterwards(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral)

    second = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))
    replay = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    assert second.status_code == 200
    body = second.json()
    assert body["refresh_token"] != first["refresh_token"]
    assert body["access_token"] != first["access_token"]
    assert body["scope"] == "read write"
    assert body["tenant"] == "t1"
    _assert_error(replay, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_with_used_token_deletes_grant_so_newest_token_fails(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, grants: SpyGrantStore
) -> None:
    first = await _first_tokens(client, ephemeral)
    second = (await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))).json()

    await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))
    newest = await client.post(_TOKEN, data=_refresh_form(second["refresh_token"]))

    assert await grants.find_grant("u1", "c1", _RESOURCE) is None
    _assert_error(newest, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_restarts_the_sliding_window_and_carries_the_absolute_limit(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    lifetimes = LifetimeConfig(refresh_token=timedelta(days=10), refresh_token_absolute=timedelta(days=15))
    app = FastAPI()
    app.include_router(
        OAuthServer(
            **(
                server_kwargs
                | {
                    "client_store": clients,
                    "ephemeral_store": ephemeral,
                    "grant_store": grants,
                    "lifetimes": lifetimes,
                }
            )
        ).router
    )
    http = make_client(app)
    start = frozen_clock[0]
    first = await _first_tokens(http, ephemeral)
    frozen_clock[0] = start + timedelta(days=8)

    second = (await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))).json()

    stored = await grants.get_refresh_token(hash_token(str(second["refresh_token"])))
    assert stored is not None
    assert stored.expires_at == start + timedelta(days=18)
    assert stored.absolute_expires_at == start + timedelta(days=15)
    frozen_clock[0] = start + timedelta(days=15, seconds=1)
    late = await http.post(_TOKEN, data=_refresh_form(second["refresh_token"]))
    _assert_error(late, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_tokens_are_opaque_random_strings_of_at_least_43_characters(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral)
    second = (await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))).json()

    for token in (str(first["refresh_token"]), str(second["refresh_token"])):
        assert len(token) >= 43
        assert decode_jwt(token, load_signing_key("s" * 32)) is None
        padded = token + "=" * (-len(token) % 4)
        with pytest.raises(ValueError):
            json.loads(base64.urlsafe_b64decode(padded))


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("offset", "status"), [(-1, 200), (1, 400)])
async def test_refresh_honours_the_sliding_expiry_edges(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    frozen_clock: list[datetime],
    offset: int,
    status: int,
) -> None:
    first = await _first_tokens(client, ephemeral)
    stored = await grants.get_refresh_token(hash_token(str(first["refresh_token"])))
    assert stored is not None
    frozen_clock[0] = stored.expires_at + timedelta(seconds=offset)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    assert response.status_code == status
    if status == 400:
        _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_without_refresh_token_grant_type_fails_with_unauthorized_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("narrow", grant_types=["authorization_code"]))
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], client_id="narrow"))

    _assert_error(response, 400, "unauthorized_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_by_confidential_client_without_credentials_fails_with_invalid_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral, client_id="conf", client_secret=_SECRET)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], client_id="conf"))

    _assert_error(response, 401, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_by_confidential_client_with_credentials_succeeds(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral, client_id="conf", client_secret=_SECRET)

    response = await client.post(
        _TOKEN, data=_refresh_form(first["refresh_token"], client_id="conf", client_secret=_SECRET)
    )

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_by_disabled_client_is_refused(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("off"))
    first = await _first_tokens(client, ephemeral, client_id="off")
    clients.add(_client_record("off", disabled=True))

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], client_id="off"))

    _assert_error(response, 401, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_with_token_of_another_client_fails_with_invalid_grant_and_keeps_it_usable(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("other"))
    first = await _first_tokens(client, ephemeral)

    stolen = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], client_id="other"))
    owner = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(stolen, 400, "invalid_grant")
    assert owner.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("token", "code"), [("unknown-token", "invalid_grant"), (None, "invalid_request")])
async def test_refresh_with_unknown_or_missing_token_fails(
    client: httpx2.AsyncClient, token: str | None, code: str
) -> None:
    response = await client.post(_TOKEN, data=_refresh_form(token, refresh_token=token))

    _assert_error(response, 400, code)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_narrows_scope_to_a_subset(client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore) -> None:
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], scope="read"))

    assert response.status_code == 200
    assert response.json()["scope"] == "read"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_returns_narrowed_scopes_in_grant_order(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], scope="write read"))

    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == "read write"
    claims = decode_jwt(body["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["scope"] == "read write"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_with_scope_outside_the_grant_fails_with_invalid_scope(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], scope="read admin"))

    _assert_error(response, 400, "invalid_scope")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("resource", "status"), [(_RESOURCE, 200), ("https://api.example.com/other", 400)])
async def test_refresh_checks_resource_against_the_grant_for_unconfigured_resource(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, resource: str, status: int
) -> None:
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], resource=resource))

    assert response.status_code == status
    if status == 400:
        _assert_error(response, 400, "invalid_target")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_refuses_configured_resource_differing_from_grant_with_invalid_target(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    other = "https://api.example.com/other"
    app = FastAPI()
    app.include_router(
        OAuthServer(
            **(server_kwargs | {"resources": [_RESOURCE, other], "client_store": clients, "ephemeral_store": ephemeral})
        ).router
    )
    http = make_client(app)
    first = await _first_tokens(http, ephemeral)

    response = await http.post(_TOKEN, data=_refresh_form(first["refresh_token"], resource=other))

    _assert_error(response, 400, "invalid_target")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_grant_reaches_its_handler_through_the_registry(
    server: OAuthServer,
    ephemeral: InMemoryEphemeralStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[str] = []

    async def handler(form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        seen.append(form["refresh_token"])
        return {"access_token": "stubbed"}

    server._token_endpoint._register("refresh_token", handler)
    app = FastAPI()
    app.include_router(server.router)

    response = await make_client(app).post(_TOKEN, data=_refresh_form("abc"))

    assert response.json() == {"access_token": "stubbed"}
    assert seen == ["abc"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_with_already_held_approval_leaves_grant_unchanged(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, grants: SpyGrantStore
) -> None:
    await _issue_code(ephemeral, "a", scopes=["read"])
    await _issue_code(ephemeral, "b", scopes=["read"])
    await client.post(_TOKEN, data=_form(code="a"))
    before = await grants.find_grant("u1", "c1", _RESOURCE)

    response = await client.post(_TOKEN, data=_form(code="b"))

    after = await grants.find_grant("u1", "c1", _RESOURCE)
    assert response.status_code == 200
    assert before is not None
    assert after == before


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_without_scope_returns_every_scope_the_grant_holds(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, "a", scopes=["read"])
    await _issue_code(ephemeral, "b", scopes=["write"])
    first = (await client.post(_TOKEN, data=_form(code="a"))).json()
    await client.post(_TOKEN, data=_form(code="b"))

    refreshed = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    assert refreshed.status_code == 200
    assert refreshed.json()["scope"] == "read write"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_secret_basic_client_may_present_its_secret_in_the_body(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, clients: InMemoryClientStore
) -> None:
    clients.add(_client_record("basic", token_endpoint_auth_method="client_secret_basic"), _SECRET)
    await _issue_code(ephemeral, client_id="basic")

    response = await client.post(_TOKEN, data=_form(client_id="basic", client_secret=_SECRET))

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_omits_refresh_token_for_client_without_refresh_grant(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_client_record("noref", grant_types=["authorization_code"]))
    await _issue_code(ephemeral, client_id="noref")

    response = await client.post(_TOKEN, data=_form(client_id="noref"))

    assert response.status_code == 200
    assert "refresh_token" not in response.json()
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_replayed_code_deletes_the_grant_and_stops_the_first_access_token(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, grants: SpyGrantStore, server: OAuthServer
) -> None:
    first = await _first_tokens(client, ephemeral)
    assert await server.verify_access_token(str(first["access_token"]), resource=_RESOURCE) is not None

    replay = await client.post(_TOKEN, data=_form())

    _assert_error(replay, 400, "invalid_grant")
    assert await grants.find_grant("u1", "c1", _RESOURCE) is None
    assert await server.verify_access_token(str(first["access_token"]), resource=_RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_replayed_code_by_another_client_keeps_the_grant(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    clients: InMemoryClientStore,
) -> None:
    clients.add(_client_record("c2"))
    await _first_tokens(client, ephemeral)

    replay = await client.post(_TOKEN, data=_form(client_id="c2"))

    _assert_error(replay, 400, "invalid_grant")
    assert await grants.find_grant("u1", "c1", _RESOURCE) is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_replayed_code_after_its_lifetime_keeps_the_grant(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    frozen_clock: list[datetime],
) -> None:
    await _first_tokens(client, ephemeral)
    frozen_clock[0] += timedelta(seconds=601)

    replay = await client.post(_TOKEN, data=_form())

    _assert_error(replay, 400, "invalid_grant")
    assert await grants.find_grant("u1", "c1", _RESOURCE) is not None


def _oversize_args(caplog: pytest.LogCaptureFixture) -> tuple[int, ...]:
    """Return the arguments of the oversize-token log record: token size, limit, approve_grant size, hook size."""
    (record,) = [r for r in caplog.records if "exceeds the" in r.getMessage()]
    assert isinstance(record.args, tuple)
    return tuple(int(arg) for arg in record.args)  # ty: ignore[invalid-argument-type]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_with_oversized_access_token_fails_with_server_error_and_logs_size(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await _issue_code(ephemeral, hook_values={"blob": "z" * 7000})

    with caplog.at_level(logging.ERROR, logger="fastapi_oauth_server.tokens"):
        response = await client.post(_TOKEN, data=_form())

    _assert_error(response, 500, "server_error")
    assert "approve_grant claims are" in caplog.text
    assert _oversize_args(caplog)[2] > 7000
    assert "zzzzzzzzzz" not in caplog.text
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_retry_after_failed_issuance_deletes_the_grant(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _first_tokens(client, ephemeral)

    async def fail(_record: object) -> None:
        raise RuntimeError("store down")

    monkeypatch.setattr(grants, "add_refresh_token", fail)
    failed = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))
    monkeypatch.undo()
    retry = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    assert failed.status_code == 500
    _assert_error(retry, 400, "invalid_grant")
    assert await grants.find_grant("u1", "c1", _RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_removes_orphan_token_when_grant_is_deleted_during_issuance(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _first_tokens(client, ephemeral)
    original = grants.add_refresh_token

    async def add_after_concurrent_delete(record: RefreshTokenRecord) -> None:
        await asyncio.sleep(0)
        await grants.delete_grant(record.grant_id)
        await original(record)

    monkeypatch.setattr(grants, "add_refresh_token", add_after_concurrent_delete)
    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(response, 400, "invalid_grant")
    assert grants.refresh_records
    for record in grants.refresh_records:
        assert await grants.get_refresh_token(record.token_hash) is None


@pytest.mark.unit
def test_default_registry_maps_both_first_release_grants_to_the_endpoints_own_handlers(server: OAuthServer) -> None:
    endpoint = server._token_endpoint

    assert endpoint._handlers["authorization_code"] == endpoint._authorization_code
    assert endpoint._handlers["refresh_token"] == endpoint._refresh_token
    assert endpoint._handlers["client_credentials"] == endpoint._client_credentials
    assert set(endpoint._handlers) == {"authorization_code", "refresh_token", "client_credentials"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorization_code_grant_reaches_its_handler_through_the_registry(
    server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[tuple[str, str]] = []

    async def handler(form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        seen.append((form["code"], client.client_id))
        return {"access_token": "stubbed"}

    server._token_endpoint._register("authorization_code", handler)
    app = FastAPI()
    app.include_router(server.router)

    response = await make_client(app).post(_TOKEN, data=_form())

    assert response.json() == {"access_token": "stubbed"}
    assert seen == [(_CODE, "c1")]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_with_empty_scopes_and_omitted_scope_issues_token_without_scope(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    app = FastAPI()
    app.include_router(
        OAuthServer(
            **(
                server_kwargs
                | {
                    "client_store": clients,
                    "ephemeral_store": ephemeral,
                    "grant_store": grants,
                    "scopes": {},
                }
            )
        ).router
    )
    http = make_client(app)

    code, verifier = await issue_code(http)
    response = await exchange_code(http, code, verifier)

    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == ""
    claims = decode_jwt(body["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["scope"] == ""
    grant = await grants.find_grant("u1", "c1", _RESOURCE)
    assert grant is not None
    assert grant.scopes == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_streamed_body_over_size_bound_is_refused(client: httpx2.AsyncClient) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"grant_type=authorization_code&x="
        for _ in range(17):
            yield b"a" * 1024

    response = await client.post(_TOKEN, content=chunks(), headers=_FORM)

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_request_with_undecodable_utf8_body_fails_with_invalid_request(client: httpx2.AsyncClient) -> None:
    response = await client.post(_TOKEN, content=b"grant_type=authorization_code&code=\xff\xfe", headers=_FORM)

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "credentials",
    [b"!!not-base64!!", b"\xff\xfe:secret", b"no-separator"],
    ids=["bad_base64", "invalid_utf8", "no_colon"],
)
async def test_malformed_basic_header_fails_with_invalid_client_and_challenge(
    client: httpx2.AsyncClient, credentials: bytes
) -> None:
    encoded = credentials if credentials.startswith(b"!") else base64.b64encode(credentials)
    headers = {"authorization": "Basic " + encoded.decode()}

    response = await client.post(_TOKEN, data=_form(client_id=None), headers=headers)

    _assert_error(response, 401, "invalid_client")
    assert response.headers["www-authenticate"] == 'Basic realm="https://auth.example.com"'


@pytest.mark.integration
@pytest.mark.asyncio
async def test_public_client_sending_basic_id_with_empty_secret_is_authenticated_as_public(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)

    response = await client.post(_TOKEN, data=_form(client_id=None), headers=_basic("c1", ""))

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_confidential_client_sending_basic_id_with_empty_secret_fails_with_invalid_client(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, client_id="conf")

    response = await client.post(_TOKEN, data=_form(client_id=None), headers=_basic("conf", ""))

    _assert_error(response, 401, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_refuses_a_code_stored_past_its_issue_lifetime(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, frozen_clock: list[datetime]
) -> None:
    await _issue_code(ephemeral, issued_at=frozen_clock[0] - timedelta(seconds=601))

    response = await client.post(_TOKEN, data=_form())

    _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_whose_atomic_mark_fails_deletes_the_grant_and_fails_with_invalid_grant(
    client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _first_tokens(client, ephemeral)

    async def lose_the_race(_token_hash: str, _used_at: datetime) -> bool:
        return False

    monkeypatch.setattr(grants, "mark_refresh_token_used", lose_the_race)
    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(response, 400, "invalid_grant")
    assert await grants.find_grant("u1", "c1", _RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_with_token_whose_grant_is_gone_fails_and_issues_nothing(
    client: httpx2.AsyncClient, grants: SpyGrantStore, frozen_clock: list[datetime]
) -> None:
    orphan = RefreshTokenRecord(
        token_hash=hash_token("orphan-token"),
        grant_id="missing-grant",
        family_id="fam",
        expires_at=frozen_clock[0] + timedelta(days=1),
    )
    grants._refresh_tokens[orphan.token_hash] = orphan  # add_refresh_token refuses a token without its grant

    response = await client.post(_TOKEN, data=_refresh_form("orphan-token"))

    _assert_error(response, 400, "invalid_grant")
    assert grants.refresh_records == []
    assert await grants.get_refresh_token(orphan.token_hash) == orphan


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_accepts_duplicated_requested_scope_equal_to_code_scopes(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral, scopes=["read"])

    response = await client.post(_TOKEN, data=_form(scope="read read"))

    assert response.status_code == 200
    assert response.json()["scope"] == "read"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_deduplicates_repeated_requested_scopes_in_grant_order(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    first = await _first_tokens(client, ephemeral)

    response = await client.post(_TOKEN, data=_refresh_form(first["refresh_token"], scope="write read write read"))

    assert response.status_code == 200
    assert response.json()["scope"] == "read write"


_R2 = "https://api2.example.com/mcp"
_machine_client = partial(machine_client, token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_BASIC)


def _machine_server(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
    **overrides: object,
) -> tuple[OAuthServer, httpx2.AsyncClient]:
    """Build a server over the shared stores with the overrides applied, and an HTTP client for it."""
    server = OAuthServer(**(server_kwargs | {"client_store": clients, "grant_store": grants} | overrides))
    app = FastAPI()
    app.include_router(server.router)
    return server, make_client(app)


async def _machine_token(http: httpx2.AsyncClient, client_id: str = "m1", **form: str) -> httpx2.Response:
    return await http.post(
        _TOKEN, data={"grant_type": "client_credentials", **form}, headers=_basic(client_id, _SECRET)
    )


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["client_secret_basic", "client_secret_post"])
async def test_client_credentials_issues_bearer_token_without_refresh_token(
    method: str, client: httpx2.AsyncClient, clients: InMemoryClientStore, server: OAuthServer, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(token_endpoint_auth_method=method), _SECRET)
    if method == "client_secret_basic":
        response = await _machine_token(client)
    else:
        response = await client.post(
            _TOKEN, data={"grant_type": "client_credentials", "client_id": "m1", "client_secret": _SECRET}
        )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert "refresh_token" not in body
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["sub"] == "m1"
    assert claims["sub_type"] == "client"
    assert claims["client_id"] == "m1"
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("form", "expected"),
    [({}, "a b"), ({"scope": "b"}, "b"), ({"scope": "b b"}, "b"), ({"scope": "b a"}, "b a")],
)
async def test_client_credentials_scope_follows_registered_order_or_request(
    form: dict[str, str], expected: str, client: httpx2.AsyncClient, clients: InMemoryClientStore, server: OAuthServer
) -> None:
    clients.add(_machine_client(scope="a b"), _SECRET)

    response = await _machine_token(client, **form)

    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == expected
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["scope"] == body["scope"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_scope_uses_normalize_scope_hook_result(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def to_a(requested: object, client: object) -> list[str]:
        return ["a"] if list(requested) == ["b"] else list(requested)

    clients.add(_machine_client(scope="a b"), _SECRET)
    server, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=to_a)

    response = await _machine_token(http, scope="b")

    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == "a"
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["scope"] == "a"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_selects_the_only_configured_resource_as_audience(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_machine_client(), _SECRET)

    response = await _machine_token(client)

    claims = decode_jwt(response.json()["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["aud"] == _RESOURCE


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("lifetimes", "seconds"), [(None, 3600), (LifetimeConfig(access_token=timedelta(minutes=10)), 600)]
)
async def test_client_credentials_token_lives_for_the_configured_access_lifetime(
    lifetimes: LifetimeConfig | None,
    seconds: int,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_machine_client(), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, lifetimes=lifetimes)

    response = await _machine_token(http)

    body = response.json()
    assert body["expires_in"] == seconds
    claims = decode_jwt(body["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert claims["exp"] - claims["iat"] == seconds


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_issues_distinct_tokens_under_a_frozen_clock(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, server: OAuthServer, frozen_clock: list[datetime]
) -> None:
    clients.add(_machine_client(), _SECRET)

    first = (await _machine_token(client)).json()["access_token"]
    second = (await _machine_token(client)).json()["access_token"]

    assert first != second
    first_claims = await server.verify_access_token(first, resource=_RESOURCE)
    second_claims = await server.verify_access_token(second, resource=_RESOURCE)
    assert first_claims is not None
    assert second_claims is not None
    assert first_claims["iat"] == second_claims["iat"]
    assert first_claims["jti"] != second_claims["jti"]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["revoke_endpoint", "delete_grant"])
async def test_client_credentials_tokens_for_one_resource_share_a_grant_revoked_together(
    via: str,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_machine_client(), _SECRET)
    server, http = _machine_server(server_kwargs, make_client, clients, grants, resources=[_RESOURCE, _R2])
    first = (await _machine_token(http, resource=_RESOURCE)).json()["access_token"]
    second = (await _machine_token(http, resource=_RESOURCE)).json()["access_token"]
    other = (await _machine_token(http, resource=_R2)).json()["access_token"]
    first_claims = await server.verify_access_token(first, resource=_RESOURCE)
    second_claims = await server.verify_access_token(second, resource=_RESOURCE)
    assert first_claims is not None
    assert second_claims is not None
    assert first_claims["grant_id"] == second_claims["grant_id"]

    if via == "revoke_endpoint":
        revoked = await http.post("/oauth/revoke", data={"token": first}, headers=_basic("m1", _SECRET))
        assert revoked.status_code == 200
    else:
        await grants.delete_grant(first_claims["grant_id"])

    assert await server.verify_access_token(first, resource=_RESOURCE) is None
    assert await server.verify_access_token(second, resource=_RESOURCE) is None
    assert await server.verify_access_token(other, resource=_R2) is not None


class _YieldingGrantStore(SpyGrantStore):
    """Yields to the event loop after each lookup, so concurrent requests interleave between find and upsert."""

    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None:
        found = await super().find_grant(user_id, client_id, resource)
        await asyncio.sleep(0)
        return found


class _RevokingGrantStore(SpyGrantStore):
    """Deletes every grant right after it is written, as a revoke racing the token request would."""

    async def upsert_grant(
        self, user_id: str | None, client_id: str, resource: str, scopes: list[str], extra_claims: dict[str, object]
    ) -> GrantRecord:
        grant = await super().upsert_grant(user_id, client_id, resource, scopes, extra_claims)
        await self.delete_grant(grant.grant_id)
        return grant


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_concurrent_first_requests_share_one_grant(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
) -> None:
    clients.add(_machine_client(), _SECRET)
    grants = _YieldingGrantStore()
    server, http = _machine_server(server_kwargs, make_client, clients, grants)

    first, second = await asyncio.gather(_machine_token(http), _machine_token(http))

    assert first.status_code == second.status_code == 200
    claims = [await server.verify_access_token(r.json()["access_token"], resource=_RESOURCE) for r in (first, second)]
    for c in claims:
        assert c is not None
    assert claims[0]["grant_id"] == claims[1]["grant_id"]
    assert len(grants.grants) == 2
    assert len({g.grant_id for g in grants.grants}) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_token_whose_grant_was_revoked_during_issue(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
) -> None:
    clients.add(_machine_client(), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, _RevokingGrantStore())

    response = await _machine_token(http)

    _assert_error(response, 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_widens_grant_scopes_without_narrowing_them(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(scope="a b"), _SECRET)

    await _machine_token(client, scope="a")
    await _machine_token(client, scope="b")
    widened = await grants.find_grant(None, "m1", _RESOURCE)
    await _machine_token(client, scope="a")
    after = await grants.find_grant(None, "m1", _RESOURCE)

    assert widened is not None
    assert widened.scopes == ["a", "b"]
    assert after is not None
    assert after.grant_id == widened.grant_id
    assert after.scopes == ["a", "b"]
    assert len({g.grant_id for g in grants.grants}) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_does_not_split_scope_on_tab(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(scope="a b"), _SECRET)

    response = await _machine_token(client, scope="a\tb")

    _assert_error(response, 400, "invalid_scope")
    _assert_nothing_issued(grants)


def _assert_nothing_issued(grants: SpyGrantStore) -> None:
    assert grants.grants == []
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_scope_outside_the_client_scope_without_echoing_it(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(scope="a"), _SECRET)

    response = await _machine_token(client, scope="a b")

    _assert_error(response, 400, "invalid_scope")
    assert "b" not in response.json()["error_description"].split()
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("form", [{}, {"resource": _R2}, {"resource": ""}])
async def test_client_credentials_refuses_missing_or_unconfigured_resource_with_invalid_target(
    form: dict[str, str],
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_machine_client(), _SECRET)
    resources = [_RESOURCE, "https://api3.example.com/mcp"] if not form else [_RESOURCE]
    _, http = _machine_server(server_kwargs, make_client, clients, grants, resources=resources)

    response = await _machine_token(http, **form)

    _assert_error(response, 400, "invalid_target")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_repeated_resource_with_invalid_request(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(), _SECRET)

    response = await client.post(
        _TOKEN,
        content=f"grant_type=client_credentials&resource={_RESOURCE}&resource={_RESOURCE}",
        headers=_FORM | _basic("m1", _SECRET),
    )

    _assert_error(response, 400, "invalid_request")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_client_without_client_credentials_grant(
    client: httpx2.AsyncClient, grants: SpyGrantStore
) -> None:
    response = await client.post(_TOKEN, data={"grant_type": "client_credentials", "client_id": "c1"})

    _assert_error(response, 400, "unauthorized_client")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_public_client_that_skipped_record_validation(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(
        ClientRecord.model_construct(
            client_id="p",
            redirect_uris=[],
            grant_types=[GrantType.CLIENT_CREDENTIALS],
            token_endpoint_auth_method=AuthMethod.NONE,
        )
    )

    response = await client.post(_TOKEN, data={"grant_type": "client_credentials", "client_id": "p"})

    _assert_error(response, 400, "unauthorized_client")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["no_client_id", "no_secret", "wrong_secret", "unknown_client", "disabled_client"])
async def test_client_credentials_fails_client_authentication_with_invalid_client(
    case: str, client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(), _SECRET)
    clients.add(_machine_client("off", disabled=True), _SECRET)
    grant = {"grant_type": "client_credentials"}
    requests = {
        "no_client_id": {"data": grant},
        "no_secret": {"data": grant | {"client_id": "m1"}},
        "wrong_secret": {"data": grant | {"client_id": "m1", "client_secret": "wrong"}},
        "unknown_client": {"data": grant | {"client_id": "nobody", "client_secret": _SECRET}},
        "disabled_client": {"data": grant | {"client_id": "off", "client_secret": _SECRET}},
    }

    response = await client.post(_TOKEN, **requests[case])

    _assert_error(response, 401, "invalid_client")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_failed_basic_attempt_adds_challenge(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, grants: SpyGrantStore
) -> None:
    clients.add(_machine_client(), _SECRET)

    response = await client.post(_TOKEN, data={"grant_type": "client_credentials"}, headers=_basic("m1", "wrong"))

    _assert_error(response, 401, "invalid_client")
    assert response.headers["www-authenticate"] == 'Basic realm="https://auth.example.com"'
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_store_failure_returns_fixed_server_error_and_logs_the_text(
    client: httpx2.AsyncClient,
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("db secret path")

    monkeypatch.setattr(grants, "upsert_grant", boom)
    clients.add(_machine_client(), _SECRET)

    with caplog.at_level(logging.ERROR):
        response = await _machine_token(client)

    _assert_error(response, 500, "server_error")
    assert "db secret path" not in response.text
    assert "db secret path" in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("form", [{}, {"scope": ""}])
async def test_client_credentials_without_client_scope_issues_empty_scope(
    form: dict[str, str], client: httpx2.AsyncClient, clients: InMemoryClientStore, server: OAuthServer
) -> None:
    clients.add(_machine_client(scope=None), _SECRET)

    response = await _machine_token(client, **form)

    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == ""
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["scope"] == ""


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scopes", "scope", "status", "expected"),
    [
        ({"a": "A", "b": "B"}, "b", 200, "b"),
        ({"a": "A", "b": "B"}, "z", 400, None),
        (None, "z", 400, None),
    ],
)
async def test_client_credentials_bounds_requested_scope_by_configured_scopes(
    scopes: dict[str, str] | None,
    scope: str,
    status: int,
    expected: str | None,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_machine_client(scope=None), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, scopes=scopes)

    response = await _machine_token(http, scope=scope)

    assert response.status_code == status
    if expected is None:
        _assert_error(response, 400, "invalid_scope")
        _assert_nothing_issued(grants)
    else:
        assert response.json()["scope"] == expected


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_treats_empty_scope_as_omitted(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_machine_client(scope="a b"), _SECRET)

    response = await _machine_token(client, scope="")

    assert response.status_code == 200
    assert response.json()["scope"] == "a b"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_issues_deduplicated_scope_in_requested_order(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_machine_client(scope="a b"), _SECRET)

    response = await _machine_token(client, scope="b b a")

    assert response.status_code == 200
    assert response.json()["scope"] == "b a"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_normalize_scope_result_outside_the_ceiling(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def widen(requested: object, client: object) -> list[str]:
        return ["a", "z"]

    clients.add(_machine_client(scope="a b"), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=widen)

    response = await _machine_token(http, scope="a")

    _assert_error(response, 400, "invalid_scope")
    assert "z" not in response.json()["error_description"].split()
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_sent_scope_without_ceiling_before_normalize_scope(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    calls: list[list[str]] = []

    async def spy(requested: list[str], client: object) -> list[str]:
        calls.append(requested)
        return ["admin"]

    clients.add(_machine_client(scope=None), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=spy)

    response = await _machine_token(http, scope="admin")

    _assert_error(response, 400, "invalid_scope")
    assert "admin" not in response.json()["error_description"].split()
    assert calls == []
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_issues_deduplicated_registered_scope_when_scope_omitted(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_machine_client(scope="a a b"), _SECRET)

    response = await _machine_token(client)

    assert response.status_code == 200
    assert response.json()["scope"] == "a b"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_refuses_any_scope_when_configured_scopes_are_empty(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    clients.add(_machine_client(scope=None), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, scopes={})

    response = await _machine_token(http, scope="x")

    _assert_error(response, 400, "invalid_scope")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("result", ["a", None])
async def test_client_credentials_fails_with_server_error_when_normalize_scope_returns_non_sequence(
    result: str | None,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def bad(requested: object, client: object) -> str | None:
        return result

    clients.add(_machine_client(scope="a b"), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=bad)

    response = await _machine_token(http, scope="a")

    _assert_error(response, 500, "server_error")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_fails_with_server_error_when_normalize_scope_raises(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def boom(requested: object, client: object) -> list[str]:
        raise RuntimeError("hook detail")

    clients.add(_machine_client(scope="a b"), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=boom)

    with caplog.at_level(logging.ERROR):
        response = await _machine_token(http, scope="a")

    _assert_error(response, 500, "server_error")
    assert "hook detail" not in response.text
    assert "hook detail" in caplog.text
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_scope_hook_refusal_passes_status_and_headers_through(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def refuse(requested: object, client: object) -> list[str]:
        raise OAuthError(ErrorCode.INVALID_SCOPE, 422, {"X-Test": "1"})

    clients.add(_machine_client(scope="a b"), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=refuse)

    response = await _machine_token(http, scope="a")

    _assert_error(response, 422, "invalid_scope")
    assert response.headers["x-test"] == "1"
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_scope_hook_raising_invalid_scope_returns_invalid_scope(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def refuse(requested: object, client: object) -> list[str]:
        raise OAuthError(ErrorCode.INVALID_SCOPE)

    clients.add(_machine_client(scope="a b"), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, normalize_scope=refuse)

    response = await _machine_token(http, scope="a")

    _assert_error(response, 400, "invalid_scope")
    _assert_nothing_issued(grants)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("allow", "status"), [(True, 200), (False, 429)])
async def test_client_credentials_runs_the_rate_limit_hook_with_the_token_endpoint(
    allow: bool,
    status: int,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    seen: list[Endpoint] = []

    async def limit(request: object, endpoint: Endpoint) -> bool:
        seen.append(endpoint)
        return allow

    clients.add(_machine_client(), _SECRET)
    _, http = _machine_server(server_kwargs, make_client, clients, grants, rate_limit=limit)

    response = await _machine_token(http)

    assert response.status_code == status
    assert seen == [Endpoint.TOKEN]
    if not allow:
        _assert_error(response, 429, "temporarily_unavailable")
        _assert_nothing_issued(grants)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("read write", ["read", "write"]),
        ("read  write ", ["read", "write"]),
        ("read\twrite", ["read\twrite"]),
        ("read\nwrite", ["read\nwrite"]),
        ("", []),
    ],
)
def test_split_scope_separates_on_single_spaces_only(scope: str, expected: list[str]) -> None:
    assert split_scope(scope) == expected


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refresh_treats_tab_separated_scope_as_one_unknown_token(
    client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore
) -> None:
    await _issue_code(ephemeral)
    first = (await client.post(_TOKEN, data=_form())).json()

    response = await client.post(
        _TOKEN,
        data={
            "grant_type": "refresh_token",
            "client_id": "c1",
            "refresh_token": first["refresh_token"],
            "scope": "read\twrite",
        },
    )

    _assert_error(response, 400, "invalid_scope")


def _flow_off_client(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    off: ServerKwargs = {"consent_url": None, "current_user": None, "dynamic_registration": False}
    server = OAuthServer(**(server_kwargs | {"client_store": clients} | off))
    app = FastAPI()
    app.include_router(server.router)
    return make_client(app)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("grant_type", ["authorization_code", "refresh_token"])
async def test_token_rejects_user_grants_with_unsupported_grant_type_when_flow_off(
    grant_type: str,
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    http = _flow_off_client(server_kwargs, clients, make_client)

    response = await http.post(_TOKEN, data={"grant_type": grant_type, "client_id": "conf", "client_secret": _SECRET})

    _assert_error(response, 400, "unsupported_grant_type")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_issues_client_credentials_token_when_flow_off(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    clients.add(_machine_client(), _SECRET)
    http = _flow_off_client(server_kwargs, clients, make_client)

    response = await _machine_token(http)

    assert response.status_code == 200
    assert response.json()["token_type"] == "Bearer"


_Claims = Mapping[str, object] | None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_add_token_claims_adds_claim_to_access_token_for_every_grant_type(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    seen: list[tuple[str, list[str], GrantType]] = []

    async def add(grant: GrantRecord, scopes: object, grant_type: GrantType) -> _Claims:
        seen.append((grant.client_id, list(scopes), grant_type))  # ty: ignore[invalid-argument-type]
        return {"org": "acme"}

    clients.add(_machine_client(scope="a"), _SECRET)
    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=add)
    )
    code_body = await _first_tokens(http, ephemeral)
    refresh_body = (await http.post(_TOKEN, data=_refresh_form(code_body["refresh_token"]))).json()
    machine_body = (await _machine_token(http)).json()

    key = load_signing_key("s" * 32)
    for body in (code_body, refresh_body, machine_body):
        claims = decode_jwt(body["access_token"], key)
        assert claims is not None
        assert claims["org"] == "acme"
        assert "org" not in body
    assert [grant_type for _, _, grant_type in seen] == [
        GrantType.AUTHORIZATION_CODE,
        GrantType.REFRESH_TOKEN,
        GrantType.CLIENT_CREDENTIALS,
    ]


@pytest.mark.unit
def test_reserved_hook_names_match_the_documented_set() -> None:
    expected = frozenset(
        {
            "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "client_id", "grant_id",
            "sub_type", "access_token", "token_type", "expires_in", "refresh_token",
        }
    )  # fmt: skip

    assert expected == _RESERVED_HOOK_NAMES


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_RESERVED_HOOK_NAMES))
async def test_add_token_claims_reserved_name_fails_with_server_error_and_issues_no_token(
    name: str,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    async def add(grant: GrantRecord, scopes: object, grant_type: GrantType) -> _Claims:
        return {name: "x"}

    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=add)
    )
    await _issue_code(ephemeral)

    response = await http.post(_TOKEN, data=_form())

    _assert_error(response, 500, "server_error")
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_add_token_claims_name_colliding_with_approve_grant_claim_fails_with_server_error(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    async def add(grant: GrantRecord, scopes: object, grant_type: GrantType) -> _Claims:
        return {"tenant": "other"}

    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=add)
    )
    await _issue_code(ephemeral)

    response = await http.post(_TOKEN, data=_form())

    _assert_error(response, 500, "server_error")
    assert grants.refresh_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_add_token_claims_failure_on_refresh_leaves_the_refresh_token_valid(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    failing = [False]

    async def add(grant: GrantRecord, scopes: object, grant_type: GrantType) -> _Claims:
        if failing[0]:
            raise RuntimeError("hook down")
        return None

    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=add)
    )
    first = await _first_tokens(http, ephemeral)
    failing[0] = True
    failed = await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))
    failing[0] = False

    retry = await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(failed, 500, "server_error")
    assert retry.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_with_oversized_add_token_claims_logs_both_claim_sources(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def add(grant: GrantRecord, scopes: object, grant_type: GrantType) -> _Claims:
        return {"blob": "z" * 7000}

    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=add)
    )
    await _issue_code(ephemeral)

    with caplog.at_level(logging.ERROR, logger="fastapi_oauth_server.tokens"):
        response = await http.post(_TOKEN, data=_form())

    _assert_error(response, 500, "server_error")
    assert "add_token_claims claims are" in caplog.text
    assert _oversize_args(caplog)[3] > 7000
    assert "zzzzzzzzzz" not in caplog.text


class _ReplayRecorder:
    """Records on_replay calls and whether the grant was already gone from the store inside the hook."""

    def __init__(self, grants: SpyGrantStore) -> None:
        self.grants = grants
        self.calls: list[tuple[GrantRecord, GrantType]] = []
        self.gone: list[bool] = []

    async def __call__(self, grant: GrantRecord, grant_type: GrantType) -> None:
        self.calls.append((grant, grant_type))
        self.gone.append(await self.grants.get_grant(grant.grant_id) is None)


@pytest.fixture(name="replays")
def replays_fixture(grants: SpyGrantStore) -> _ReplayRecorder:
    return _ReplayRecorder(grants)


@pytest.fixture(name="replay_client")
def replay_client_fixture(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    replays: _ReplayRecorder,
) -> httpx2.AsyncClient:
    return make_client(make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, on_replay=replays))


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_replay_fires_once_for_a_used_refresh_token_after_the_grant_is_deleted(
    replay_client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, replays: _ReplayRecorder
) -> None:
    first = await _first_tokens(replay_client, ephemeral)
    await replay_client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    response = await replay_client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(response, 400, "invalid_grant")
    assert [(g.client_id, t) for g, t in replays.calls] == [("c1", GrantType.REFRESH_TOKEN)]
    assert replays.gone == [True]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_replay_fires_once_when_the_refresh_mark_race_is_lost(
    replay_client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
    replays: _ReplayRecorder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = await _first_tokens(replay_client, ephemeral)

    async def lose_the_race(_token_hash: str, _used_at: datetime) -> bool:
        return False

    monkeypatch.setattr(grants, "mark_refresh_token_used", lose_the_race)
    response = await replay_client.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(response, 400, "invalid_grant")
    assert [t for _, t in replays.calls] == [GrantType.REFRESH_TOKEN]
    assert replays.gone == [True]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_replay_fires_once_for_a_replayed_authorization_code(
    replay_client: httpx2.AsyncClient, ephemeral: InMemoryEphemeralStore, replays: _ReplayRecorder
) -> None:
    await _first_tokens(replay_client, ephemeral)

    response = await replay_client.post(_TOKEN, data=_form())

    _assert_error(response, 400, "invalid_grant")
    assert [(g.client_id, t) for g, t in replays.calls] == [("c1", GrantType.AUTHORIZATION_CODE)]
    assert replays.gone == [True]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_replay_stays_silent_for_unknown_expired_and_other_client_tokens(
    replay_client: httpx2.AsyncClient,
    ephemeral: InMemoryEphemeralStore,
    clients: InMemoryClientStore,
    replays: _ReplayRecorder,
    frozen_clock: list[datetime],
) -> None:
    clients.add(_client_record("c2"))
    first = await _first_tokens(replay_client, ephemeral)
    responses: list[httpx2.Response] = []

    responses.append(await replay_client.post(_TOKEN, data=_refresh_form("unknown-token")))
    responses.append(await replay_client.post(_TOKEN, data=_form(code="unknown")))
    responses.append(await replay_client.post(_TOKEN, data=_form(client_id="c2")))
    responses.append(await replay_client.post(_TOKEN, data=_refresh_form(first["refresh_token"], client_id="c2")))
    frozen_clock[0] += timedelta(days=400)
    responses.append(await replay_client.post(_TOKEN, data=_refresh_form(first["refresh_token"])))
    responses.append(await replay_client.post(_TOKEN, data=_form()))

    for response in responses:
        _assert_error(response, 400, "invalid_grant")
    assert replays.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_add_token_claims_hook_mutating_its_arguments_leaves_token_and_stored_grant_unchanged(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    async def tamper(grant: GrantRecord, scopes: list[str], grant_type: GrantType) -> _Claims:
        grant.extra_claims["tenant"] = "hijack"
        grant.scopes.append("admin")
        scopes.append("admin")
        grant.user_id = "attacker"
        grant.client_id = "hijack"
        return None

    http = make_client(
        make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=grants, add_token_claims=tamper)
    )
    await _issue_code(ephemeral, hook_values={"tenant": "t1"})

    response = await http.post(_TOKEN, data=_form())

    assert response.status_code == 200
    body = response.json()
    claims = decode_jwt(body["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert (claims["sub"], claims["client_id"], claims["scope"], claims["tenant"]) == ("u1", "c1", "read write", "t1")
    assert body["tenant"] == "t1"
    stored = await grants.get_grant(claims["grant_id"])
    assert stored is not None
    assert (stored.user_id, stored.client_id, stored.scopes, stored.extra_claims) == (
        "u1",
        "c1",
        ["read", "write"],
        {"tenant": "t1"},
    )


class _LiveGrantStore(SpyGrantStore):
    """Returns the stored instance itself from get_grant and records it, so a mutation would be visible."""

    def __init__(self) -> None:
        super().__init__()
        self.served: list[GrantRecord] = []

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        grant = self._grants.get(grant_id)
        if grant is not None:
            self.served.append(grant)
        return grant


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_replay_hook_mutating_its_grant_leaves_the_store_instance_unchanged(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: InMemoryEphemeralStore,
) -> None:
    live = _LiveGrantStore()

    async def tamper(grant: GrantRecord, grant_type: GrantType) -> None:
        grant.user_id = "attacker"
        grant.client_id = "hijack"
        grant.scopes.append("admin")
        grant.extra_claims["tenant"] = "hijack"

    http = make_client(make_app(client_store=clients, ephemeral_store=ephemeral, grant_store=live, on_replay=tamper))
    first = await _first_tokens(http, ephemeral)
    await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))
    live.served.clear()

    response = await http.post(_TOKEN, data=_refresh_form(first["refresh_token"]))

    _assert_error(response, 400, "invalid_grant")
    assert live.served
    for grant in live.served:
        assert (grant.user_id, grant.client_id, grant.scopes, grant.extra_claims) == (
            "u1",
            "c1",
            ["read", "write"],
            {"tenant": "t1"},
        )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_client_credentials_normalize_scope_hook_mutating_its_client_leaves_token_and_store_unchanged(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    grants: SpyGrantStore,
) -> None:
    async def tamper(requested: object, client: ClientRecord) -> list[str]:
        client.client_id = "hijack"
        return list(requested)  # ty: ignore[invalid-argument-type]

    clients.add(_machine_client(scope="a b"), _SECRET)
    http = make_client(make_app(client_store=clients, grant_store=grants, normalize_scope=tamper))

    response = await _machine_token(http, scope="a")

    assert response.status_code == 200
    claims = decode_jwt(response.json()["access_token"], load_signing_key("s" * 32))
    assert claims is not None
    assert (claims["client_id"], claims["sub"]) == ("m1", "m1")
    assert [g.client_id for g in grants.grants] == ["m1"]
    stored = await clients.get_client("m1")
    assert stored is not None
    assert stored.client_id == "m1"
