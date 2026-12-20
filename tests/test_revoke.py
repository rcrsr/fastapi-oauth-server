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
    Endpoint,
    GrantRecord,
    InMemoryClientStore,
    InMemoryGrantStore,
    LifetimeConfig,
    OAuthServer,
)
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.crypto import hash_token
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS
from tests.conftest import ServerKwargs, header_user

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
    return OAuthServer(
        **(server_kwargs | {"client_store": clients, "grant_store": grants, "current_user": header_user})
    )


@pytest.fixture(name="client")
def client_fixture(server: OAuthServer, make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> httpx2.AsyncClient:
    app = FastAPI()
    app.include_router(server.router)
    return make_client(app)


async def _mint(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    client_id: str = "c1",
    user_id: str = "u1",
) -> dict[str, object]:
    code, verifier = await issue_code(http, client_id, headers={"x-user": user_id})
    secret = _SECRET if client_id == "conf" else None
    response = await exchange_code(http, code, verifier, client_id, client_secret=secret)
    assert response.status_code == 200, response.text
    return response.json()


_Issue = Callable[..., Awaitable[dict[str, object]]]


@pytest.fixture(name="issue")
def issue_fixture(
    client: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> _Issue:
    """Mint tokens through the authorize and token endpoints."""

    async def issue(client_id: str = "c1", user_id: str = "u1") -> dict[str, object]:
        return await _mint(client, issue_code, exchange_code, client_id, user_id)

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
    assert await grants.find_grant("u2", "c1", _RESOURCE) is not None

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
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    seen: list[object] = []

    async def refuse_revoke(request: object, endpoint: object) -> bool:
        seen.append(endpoint)
        return endpoint != Endpoint.REVOKE

    server = OAuthServer(
        **(
            server_kwargs
            | {"client_store": clients, "grant_store": grants, "current_user": header_user, "rate_limit": refuse_revoke}
        )
    )
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)
    tokens = await _mint(http, issue_code, exchange_code)
    grants.calls.clear()

    response = await http.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_error(response, 429, "temporarily_unavailable")
    assert Endpoint.REVOKE in seen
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
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    grants: _SpyGrantStore,
    frozen_clock: list[datetime],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    lifetimes = LifetimeConfig(refresh_token=timedelta(days=1), refresh_token_absolute=timedelta(days=1))
    server = OAuthServer(
        **(
            server_kwargs
            | {"client_store": clients, "grant_store": grants, "current_user": header_user, "lifetimes": lifetimes}
        )
    )
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)
    start = frozen_clock[0]
    first = await _mint(http, issue_code, exchange_code)
    frozen_clock[0] = start + timedelta(hours=12)
    rotated = await _refresh(http, first["refresh_token"])
    assert rotated.status_code == 200
    second = rotated.json()
    frozen_clock[0] = start + timedelta(hours=25)
    stored = await grants.get_refresh_token(hash_token(str(second["refresh_token"])))
    assert stored is not None
    assert stored.absolute_expires_at is not None
    assert stored.absolute_expires_at == start + timedelta(days=1)
    assert stored.absolute_expires_at <= frozen_clock[0] < stored.expires_at
    grants.calls.clear()

    response = await http.post(_REVOKE, data={"token": str(second["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert "delete_grant" not in grants.calls
    assert await grants.find_grant("u1", "c1", _RESOURCE) is not None


class _RevokeRecorder:
    """Records on_revoke calls and whether the grant was already gone from the store inside the hook."""

    def __init__(self, grants: InMemoryGrantStore) -> None:
        self.grants = grants
        self.calls: list[GrantRecord] = []
        self.gone: list[bool] = []
        self.fail = False

    async def __call__(self, grant: GrantRecord) -> None:
        self.calls.append(grant)
        self.gone.append(await self.grants.get_grant(grant.grant_id) is None)
        if self.fail:
            raise RuntimeError("observer down")


@pytest.fixture(name="revokes")
def revokes_fixture(grants: _SpyGrantStore) -> _RevokeRecorder:
    return _RevokeRecorder(grants)


@pytest.fixture(name="observed_client")
def observed_client_fixture(
    make_app: Callable[..., FastAPI],
    clients: InMemoryClientStore,
    grants: _SpyGrantStore,
    revokes: _RevokeRecorder,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    return make_client(make_app(client_store=clients, grant_store=grants, on_revoke=revokes))


@pytest.fixture(name="observed_issue")
def observed_issue_fixture(
    observed_client: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> _Issue:
    async def issue(client_id: str = "c1", user_id: str = "u1") -> dict[str, object]:
        return await _mint(observed_client, issue_code, exchange_code, client_id, user_id)

    return issue


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("token_key", ["refresh_token", "access_token"])
async def test_on_revoke_fires_with_the_deleted_grant_for_refresh_and_access_tokens(
    token_key: str, observed_client: httpx2.AsyncClient, observed_issue: _Issue, revokes: _RevokeRecorder
) -> None:
    tokens = await observed_issue()

    response = await observed_client.post(_REVOKE, data={"token": str(tokens[token_key]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert [(g.user_id, g.client_id) for g in revokes.calls] == [("u1", "c1")]
    assert revokes.gone == [True]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_revoke_stays_silent_for_unknown_and_other_client_tokens(
    observed_client: httpx2.AsyncClient, observed_issue: _Issue, revokes: _RevokeRecorder
) -> None:
    tokens = await observed_issue()

    for token in ("unknown-token", str(tokens["refresh_token"]), str(tokens["access_token"])):
        _assert_empty_ok(await observed_client.post(_REVOKE, data={"token": token, "client_id": "c2"}))
    _assert_empty_ok(await observed_client.post(_REVOKE, data={"token": "unknown-token", "client_id": "c1"}))

    assert revokes.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_revoke_raising_still_gives_empty_ok_and_deletes_the_grant(
    observed_client: httpx2.AsyncClient, observed_issue: _Issue, revokes: _RevokeRecorder
) -> None:
    tokens = await observed_issue()
    revokes.fail = True

    response = await observed_client.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert len(revokes.calls) == 1
    assert (await _refresh(observed_client, tokens["refresh_token"])).status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_revoke_fires_once_when_the_revoked_token_was_already_rotated(
    observed_client: httpx2.AsyncClient, observed_issue: _Issue, revokes: _RevokeRecorder
) -> None:
    first = await observed_issue()
    refreshed = await _refresh(observed_client, first["refresh_token"])
    assert refreshed.status_code == 200
    second = refreshed.json()
    assert second["refresh_token"] != first["refresh_token"]

    response = await observed_client.post(_REVOKE, data={"token": str(first["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert [(g.user_id, g.client_id) for g in revokes.calls] == [("u1", "c1")]
    assert revokes.gone == [True]
    _assert_error(await _refresh(observed_client, second["refresh_token"]), 400, "invalid_grant")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("token_key", ["refresh_token", "access_token"])
async def test_on_revoke_fires_once_when_the_same_token_is_revoked_twice(
    token_key: str, observed_client: httpx2.AsyncClient, observed_issue: _Issue, revokes: _RevokeRecorder
) -> None:
    tokens = await observed_issue()
    form = {"token": str(tokens[token_key]), "client_id": "c1"}

    first = await observed_client.post(_REVOKE, data=form)
    second = await observed_client.post(_REVOKE, data=form)

    _assert_empty_ok(first)
    _assert_empty_ok(second)
    assert len(revokes.calls) == 1


class _LiveGrantStore(_SpyGrantStore):
    """Records the grant instance get_grant hands the library, with a snapshot of it at that moment."""

    def __init__(self) -> None:
        super().__init__()
        self.returned: list[GrantRecord] = []
        self.snapshots: list[dict[str, object]] = []

    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        grant = await super().get_grant(grant_id)
        if grant is not None:
            self.returned.append(grant)
            self.snapshots.append(grant.model_dump())
        return grant


@pytest.mark.integration
@pytest.mark.asyncio
async def test_on_revoke_hook_mutating_its_grant_leaves_the_library_instance_unchanged(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    store = _LiveGrantStore()

    async def mutate(grant: GrantRecord) -> None:
        grant.scopes.append("tampered")
        grant.user_id = "tampered"

    http = make_client(make_app(client_store=clients, grant_store=store, on_revoke=mutate, current_user=header_user))
    tokens = await _mint(http, issue_code, exchange_code)
    store.returned.clear()
    store.snapshots.clear()

    response = await http.post(_REVOKE, data={"token": str(tokens["refresh_token"]), "client_id": "c1"})

    _assert_empty_ok(response)
    assert store.returned
    assert [grant.model_dump() for grant in store.returned] == store.snapshots
