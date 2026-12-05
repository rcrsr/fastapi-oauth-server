"""Tests for the token endpoint: code exchange, client authentication, dispatch, and error handling."""

import asyncio
import base64
import hashlib
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from datetime import datetime, timedelta

import httpx2
import pytest
from fastapi import FastAPI

from fastapi_oauth_server import (
    ClientRecord,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    LifetimeConfig,
    OAuthServer,
)
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.crypto import decode_jwt, hash_token, load_signing_key
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS
from fastapi_oauth_server.models import AuthorizationCode, RefreshTokenRecord, serialize_record
from fastapi_oauth_server.stores import code_key
from tests.conftest import ServerKwargs, SpyGrantStore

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
    assert "on_grant claims are" in caplog.text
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
    assert set(endpoint._handlers) == {"authorization_code", "refresh_token"}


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
    await grants.add_refresh_token(orphan)

    response = await client.post(_TOKEN, data=_refresh_form("orphan-token"))

    _assert_error(response, 400, "invalid_grant")
    assert grants.refresh_records == [orphan]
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
