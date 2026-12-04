"""Tests for the revocation endpoint: success, no-op cases, client authentication, and rate limiting."""

import base64
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime, timedelta

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI

from fastapi_oauth_server import (
    ClientRecord,
    GrantRecord,
    InMemoryClientStore,
    InMemoryGrantStore,
    OAuthServer,
    models,
)
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.crypto import encode_jwt, generate_id, generate_token, hash_token
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS
from fastapi_oauth_server.models import RefreshTokenRecord
from tests.conftest import ServerKwargs

_REVOKE = "/oauth/revoke"
_TOKEN = "/oauth/token"
_REDIRECT = "https://app.example.com/cb"
_RESOURCE = "https://api.example.com/mcp"
_SECRET = "s3cret"
_FORM = {"content-type": "application/x-www-form-urlencoded"}


def _client_record(client_id: str, **changes: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": [_REDIRECT]}
    fields.update(changes)
    return ClientRecord.model_validate(fields)


def _basic(client_id: str, secret: str) -> dict[str, str]:
    return {"authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}


class _SpyGrantStore(InMemoryGrantStore):
    """A grant store that records the name of every method called on it."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        self.calls.append("get_grant")
        return await super().get_grant(grant_id)

    async def delete_grant(self, grant_id: str) -> None:
        self.calls.append("delete_grant")
        await super().delete_grant(grant_id)


@pytest.fixture(name="clients")
def clients_fixture() -> InMemoryClientStore:
    store = InMemoryClientStore()
    store.add(_client_record("c1"))
    store.add(_client_record("c2"))
    store.add(_client_record("conf", token_endpoint_auth_method="client_secret_post"), _SECRET)
    return store


@pytest.fixture(name="grants")
def grants_fixture() -> _SpyGrantStore:
    return _SpyGrantStore()


@pytest.fixture(name="server")
def server_fixture(server_kwargs: ServerKwargs, clients: InMemoryClientStore, grants: _SpyGrantStore) -> OAuthServer:
    return OAuthServer(**(server_kwargs | {"client_store": clients, "grant_store": grants}))


@pytest.fixture(name="client")
def client_fixture(server: OAuthServer, make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> httpx2.AsyncClient:
    app = FastAPI()
    app.include_router(server.router)
    return make_client(app)


async def _sign_tokens(
    server: OAuthServer,
    grants: InMemoryGrantStore,
    client_id: str = "c1",
    user_id: str = "u1",
    absolute_expires_at: datetime | None = None,
) -> dict[str, object]:
    """Store a grant and a refresh token through the public store API and sign a matching access token.

    Only for token shapes the authorization flow cannot produce for the fixed current user.
    """
    settings = server.settings
    grant = await grants.upsert_grant(user_id, client_id, _RESOURCE, ["read"], {})
    now = models.utc_now()
    issued_at = int(now.timestamp())
    access_token = encode_jwt(
        {
            "iss": settings.issuer,
            "sub": user_id,
            "aud": _RESOURCE,
            "client_id": client_id,
            "scope": "read",
            "jti": generate_id(),
            "iat": issued_at,
            "exp": issued_at + int(settings.lifetimes.access_token.total_seconds()),
            "grant_id": grant.grant_id,
        },
        settings.loaded_key,
    )
    refresh_token = generate_token()
    await grants.add_refresh_token(
        RefreshTokenRecord(
            token_hash=hash_token(refresh_token),
            grant_id=grant.grant_id,
            family_id="fam-1",
            expires_at=now + settings.lifetimes.refresh_token,
            absolute_expires_at=absolute_expires_at,
        )
    )
    return {"access_token": access_token, "refresh_token": refresh_token}


_Issue = Callable[..., Awaitable[dict[str, object]]]


@pytest.fixture(name="issue")
def issue_fixture(
    server: OAuthServer,
    grants: _SpyGrantStore,
    client: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> _Issue:
    """Mint tokens through the authorize and token endpoints, or sign directly for shapes the flow cannot make."""

    async def issue(
        client_id: str = "c1", user_id: str = "u1", absolute_expires_at: datetime | None = None
    ) -> dict[str, object]:
        if user_id != "u1" or absolute_expires_at is not None:
            return await _sign_tokens(server, grants, client_id, user_id, absolute_expires_at)
        code, verifier = await issue_code(client, client_id)
        secret = _SECRET if client_id == "conf" else None
        response = await exchange_code(client, code, verifier, client_id, client_secret=secret)
        assert response.status_code == 200, response.text
        return response.json()

    return issue


def _assert_empty_ok(response: httpx2.Response) -> None:
    assert response.status_code == 200
    assert response.content == b""


def _assert_error(response: httpx2.Response, status: int, code: str) -> None:
    assert response.status_code == status
    assert response.json() == {"error": code, "error_description": ERROR_DESCRIPTIONS[ErrorCode(code)]}


async def _refresh(client: httpx2.AsyncClient, token: object, client_id: str = "c1") -> httpx2.Response:
    form = {"grant_type": "refresh_token", "refresh_token": str(token), "client_id": client_id}
    return await client.post(_TOKEN, data=form)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_refresh_token_blocks_refresh_and_earlier_access_token(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    tokens = await issue()
    access = str(tokens["access_token"])
    assert await server.verify_access_token(access, resource=_RESOURCE) is not None

    response = await client.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert response.headers["cache-control"] == "no-store"
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 400
    assert await server.verify_access_token(access, resource=_RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("hint", [None, "refresh_token", "access_token"])
async def test_revoke_access_token_deletes_grant_regardless_of_hint(
    hint: str | None, client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    tokens = await issue()
    form = {"token": str(tokens["access_token"]), "client_id": "c1"}
    if hint is not None:
        form["token_type_hint"] = hint

    response = await client.post(_REVOKE, data=form)

    _assert_empty_ok(response)
    assert await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE) is None
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_refresh_token_with_wrong_hint_still_revokes(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    tokens = await issue()

    response = await client.post(
        _REVOKE, data={"token": str(tokens["refresh_token"]), "token_type_hint": "access_token", "client_id": "c1"}
    )

    _assert_empty_ok(response)
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_advertises_endpoint_and_accepts_form_data(
    client: httpx2.AsyncClient, server: OAuthServer
) -> None:
    metadata = (await client.get("/.well-known/oauth-authorization-server")).json()

    response = await client.post(_REVOKE, content=b"token=x&client_id=c1", headers=_FORM)

    assert metadata["revocation_endpoint"] == "https://auth.example.com/oauth/revoke"
    assert "none" in metadata["revocation_endpoint_auth_methods_supported"]
    _assert_empty_ok(response)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_one_grant_keeps_registration_and_other_grant(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, clients: InMemoryClientStore, issue: _Issue
) -> None:
    first = await issue(user_id="u1")
    second = await issue(user_id="u2")

    await client.post(_REVOKE, data={"token": str(first["refresh_token"]), "client_id": "c1"})

    assert await clients.get_client("c1") is not None
    assert (await _refresh(client, first["refresh_token"])).status_code == 400
    assert (await _refresh(client, second["refresh_token"])).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_unknown_malformed_and_revoked_tokens_return_empty_ok_and_change_nothing(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    live = await issue(user_id="u2")
    revoked = await issue()
    await client.post(_REVOKE, data={"token": str(revoked["refresh_token"]), "client_id": "c1"})
    grants.calls.clear()

    for token in ("unknown-token", "a.b.c", "x" * 9000, str(revoked["refresh_token"]), str(revoked["access_token"])):
        _assert_empty_ok(await client.post(_REVOKE, data={"token": token, "client_id": "c1"}))

    assert "delete_grant" not in grants.calls
    assert (await _refresh(client, live["refresh_token"])).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["refresh_token", "access_token"])
async def test_revoke_token_of_another_client_returns_empty_ok_and_changes_nothing(
    kind: str, client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    tokens = await issue(client_id="c1")

    response = await client.post(_REVOKE, data={"token": str(tokens[kind]), "client_id": "c2"})

    _assert_empty_ok(response)
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 200
    assert await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE) is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_expired_refresh_token_returns_empty_ok_and_keeps_grant(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, frozen_clock: list[datetime], issue: _Issue
) -> None:
    tokens = await issue()
    grant = await grants.find_grant("u1", "c1", _RESOURCE)
    frozen_clock[0] += timedelta(days=365)
    grants.calls.clear()

    response = await client.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert grant is not None
    assert "delete_grant" not in grants.calls
    assert await grants.get_refresh_token(hash_token(str(tokens["refresh_token"]))) is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_without_token_fails_with_invalid_request(client: httpx2.AsyncClient) -> None:
    _assert_error(await client.post(_REVOKE, data={"client_id": "c1"}), 400, "invalid_request")
    _assert_error(await client.post(_REVOKE, data={"client_id": "c1", "token": ""}), 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_with_json_body_fails_with_invalid_request(client: httpx2.AsyncClient) -> None:
    response = await client.post(_REVOKE, json={"token": "x", "client_id": "c1"})

    _assert_error(response, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "form",
    [
        {"token": "x", "client_id": "unknown"},
        {"token": "x", "client_id": "conf"},
        {"token": "x", "client_id": "conf", "client_secret": "wrong"},
        {"token": "x", "client_id": "c1", "client_secret": "anything"},
        {"token": "x"},
    ],
)
async def test_revoke_client_authentication_failure_returns_401(
    form: dict[str, str], client: httpx2.AsyncClient
) -> None:
    response = await client.post(_REVOKE, data=form)

    _assert_error(response, 401, "invalid_client")
    assert "www-authenticate" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_disabled_client_returns_401(client: httpx2.AsyncClient, clients: InMemoryClientStore) -> None:
    clients.add(_client_record("off", disabled=True))

    _assert_error(await client.post(_REVOKE, data={"token": "x", "client_id": "off"}), 401, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_wrong_basic_secret_returns_401_with_basic_challenge(client: httpx2.AsyncClient) -> None:
    response = await client.post(_REVOKE, data={"token": "x"}, headers=_basic("conf", "wrong"))

    _assert_error(response, 401, "invalid_client")
    assert response.headers["www-authenticate"] == 'Basic realm="https://auth.example.com"'


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_confidential_client_with_basic_credentials_revokes(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    tokens = await issue(client_id="conf")

    response = await client.post(_REVOKE, data={"token": str(tokens["refresh_token"])}, headers=_basic("conf", _SECRET))

    _assert_empty_ok(response)
    assert await grants.find_grant("u1", "conf", _RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_without_rate_limit_hook_limits_no_request(client: httpx2.AsyncClient) -> None:
    for _ in range(3):
        _assert_empty_ok(await client.post(_REVOKE, data={"token": "x", "client_id": "c1"}))


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_rate_limit_refusal_returns_429_before_any_grant_is_read(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    grants: _SpyGrantStore,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def refuse(request: object, endpoint: object) -> bool:
        return False

    server = OAuthServer(**(server_kwargs | {"client_store": clients, "grant_store": grants, "rate_limit": refuse}))
    tokens = await _sign_tokens(server, grants)
    grants.calls.clear()
    app = FastAPI()
    app.include_router(server.router)

    response = await make_client(app).post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_error(response, 429, "temporarily_unavailable")
    assert grants.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "page"),
    [
        ("GET", "/.well-known/oauth-authorization-server", False),
        ("GET", "/oauth/authorize", True),
        ("GET", "/oauth/authorize/requests/abc", False),
        ("POST", "/oauth/authorize/decision", False),
        ("POST", _TOKEN, False),
        ("POST", "/oauth/register", False),
        ("POST", _REVOKE, False),
        ("GET", "/oauth/jwks.json", False),
    ],
)
async def test_rate_limit_refusal_returns_429_on_every_endpoint(
    method: str,
    path: str,
    page: bool,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    async def refuse(request: object, endpoint: object) -> bool:
        return False

    http = make_client(make_app(rate_limit=refuse, signing_key=rsa_key))

    response = await http.request(method, path)

    assert response.status_code == 429
    if page:
        assert ErrorCode.TEMPORARILY_UNAVAILABLE.value in response.text
    else:
        _assert_error(response, 429, "temporarily_unavailable")


@pytest.fixture(name="rsa_key", scope="module")
def rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_deeply_nested_token_header_returns_empty_ok(client: httpx2.AsyncClient) -> None:
    header = base64.urlsafe_b64encode(b"[" * 3000).rstrip(b"=").decode()
    token = f"{header}.e30.c2ln"
    assert len(token) < 8 * 1024

    response = await client.post(_REVOKE, data={"token": token, "client_id": "c1"})

    _assert_empty_ok(response)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_body_bound_is_sixteen_kibibytes_inclusive(client: httpx2.AsyncClient) -> None:
    prefix = "client_id=c1&token="
    filler = 16 * 1024 - len(prefix)

    at_bound = await client.post(_REVOKE, content=prefix + "x" * filler, headers=_FORM)
    over_bound = await client.post(_REVOKE, content=prefix + "x" * (filler + 1), headers=_FORM)

    _assert_empty_ok(at_bound)
    _assert_error(over_bound, 400, "invalid_request")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_refuses_streamed_body_over_sixteen_kibibytes_without_content_length(
    client: httpx2.AsyncClient, grants: _SpyGrantStore
) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"client_id=c1&token="
        for _ in range(17):
            yield b"x" * 1024

    response = await client.post(_REVOKE, content=chunks(), headers=_FORM)

    _assert_error(response, 400, "invalid_request")
    assert grants.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_already_rotated_refresh_token_deletes_the_grant(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, issue: _Issue
) -> None:
    first = await issue()
    second = (await _refresh(client, first["refresh_token"])).json()

    response = await client.post(_REVOKE, data={"token": str(first["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert (await _refresh(client, second["refresh_token"])).status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_expired_access_token_returns_empty_ok_and_keeps_grant(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, frozen_clock: list[datetime], issue: _Issue
) -> None:
    tokens = await issue()
    frozen_clock[0] += timedelta(seconds=3601)
    grants.calls.clear()

    response = await client.post(_REVOKE, data={"token": str(tokens["access_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert "delete_grant" not in grants.calls
    assert (await _refresh(client, tokens["refresh_token"])).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_refresh_token_past_absolute_expiry_but_inside_sliding_window_keeps_grant(
    client: httpx2.AsyncClient, server: OAuthServer, grants: _SpyGrantStore, frozen_clock: list[datetime], issue: _Issue
) -> None:
    start = frozen_clock[0]
    tokens = await issue(absolute_expires_at=start + timedelta(days=1))
    frozen_clock[0] = start + timedelta(days=2)
    stored = await grants.get_refresh_token(hash_token(str(tokens["refresh_token"])))
    assert stored is not None
    assert stored.expires_at > frozen_clock[0]
    grants.calls.clear()

    response = await client.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert "delete_grant" not in grants.calls
    assert await grants.find_grant("u1", "c1", _RESOURCE) is not None
