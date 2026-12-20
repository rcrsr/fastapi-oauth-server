"""Integration tests for dynamic client registration."""

import base64
import hashlib
import json
import logging
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi import FastAPI, Request

from fastapi_oauth_server import InMemoryClientStore, OAuthServer, cimd
from fastapi_oauth_server.config import ClientMetadataConfig, MetadataResponse
from fastapi_oauth_server.constants import AuthMethod, ErrorCode, GrantType
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS, OAuthError, read_bounded_body
from fastapi_oauth_server.models import ClientRecord
from tests.conftest import ServerKwargs

_REGISTER = "/oauth/register"
_REDIRECT = "https://app.example.com/cb"


class _FailingClientStore(InMemoryClientStore):
    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        raise RuntimeError("store down with private detail")


class _SpyClientStore(InMemoryClientStore):
    def __init__(self) -> None:
        super().__init__()
        self.created: list[tuple[ClientRecord, str | None]] = []
        self.deleted: list[str] = []

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        self.created.append((client, secret))
        await super().create_client(client, secret)

    async def delete_client(self, client_id: str) -> None:
        self.deleted.append(client_id)
        await super().delete_client(client_id)


@pytest.fixture(name="store")
def store_fixture() -> _SpyClientStore:
    return _SpyClientStore()


@pytest.fixture(name="client")
def client_fixture(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    return make_client(make_app(client_store=store))


def _body(**overrides: object) -> dict[str, object]:
    return {"redirect_uris": [_REDIRECT], **overrides}


def _assert_refused(response: httpx2.Response, code: str, store: _SpyClientStore) -> None:
    assert response.status_code == 400
    assert set(response.json()) == {"error", "error_description"}
    assert response.json()["error"] == code
    assert response.json()["error_description"] == ERROR_DESCRIPTIONS[ErrorCode(code)]
    assert response.headers["cache-control"] == "no-store"
    assert store.created == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_none_method_returns_id_without_secret(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(_REGISTER, json=_body(client_name="App"))

    assert response.status_code == 201
    data = response.json()
    assert response.headers["cache-control"] == "no-store"
    assert data["client_id"]
    assert isinstance(data["client_id_issued_at"], int)
    assert "client_secret" not in data
    assert "client_secret_expires_at" not in data
    assert data["redirect_uris"] == [_REDIRECT]
    assert data["token_endpoint_auth_method"] == "none"
    assert data["response_types"] == ["code"]
    assert data["client_name"] == "App"
    stored = await store.get_client(data["client_id"])
    assert stored is not None
    assert stored.claimed is False
    assert stored.scope is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["client_secret_post", "client_secret_basic"])
async def test_register_client_secret_method_returns_secret_once_and_stores_hash(
    client: httpx2.AsyncClient, store: _SpyClientStore, method: str
) -> None:
    response = await client.post(_REGISTER, json=_body(token_endpoint_auth_method=method))

    assert response.status_code == 201
    data = response.json()
    secret = data["client_secret"]
    assert data["client_secret_expires_at"] == 0
    assert data["token_endpoint_auth_method"] == method
    assert [s for _, s in store.created] == [secret]
    stored = await store.get_client(data["client_id"])
    assert stored is not None
    assert secret not in stored.model_dump_json()
    assert await store.verify_client_secret(data["client_id"], secret)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_ignores_server_controlled_fields_in_request(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(
        _REGISTER,
        json=_body(
            token_endpoint_auth_method="client_secret_post",
            client_id="pre-registered",
            claimed=True,
            client_secret="x",
            client_id_issued_at=1,
        ),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["client_id"] != "pre-registered"
    assert data["client_secret"] != "x"
    assert data["client_id_issued_at"] != 1
    stored = await store.get_client(data["client_id"])
    assert stored is not None
    assert stored.claimed is False
    assert await store.get_client("pre-registered") is None
    assert [s for _, s in store.created] == [data["client_secret"]]
    assert not await store.verify_client_secret(data["client_id"], "x")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_stores_application_type_and_metadata_uris(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(
        _REGISTER,
        json=_body(
            application_type="native",
            logo_uri="https://app.example.com/logo.png",
            client_uri="https://app.example.com",
        ),
    )

    data = response.json()
    assert response.status_code == 201
    assert data["application_type"] == "native"
    stored = await store.get_client(data["client_id"])
    assert stored is not None
    assert stored.application_type == "native"
    assert stored.logo_uri == "https://app.example.com/logo.png"
    assert stored.client_uri == "https://app.example.com"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_without_application_type_stores_none(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(_REGISTER, json=_body())

    stored = await store.get_client(response.json()["client_id"])
    assert stored is not None
    assert stored.application_type is None
    assert "application_type" not in response.json()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_with_scope_stores_scope_none(client: httpx2.AsyncClient, store: _SpyClientStore) -> None:
    response = await client.post(_REGISTER, json=_body(scope="read write"))

    assert response.status_code == 201
    assert "scope" not in response.json()
    assert store.created[0][0].scope is None
    stored = await store.get_client(response.json()["client_id"])
    assert stored is not None
    assert stored.scope is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("uri", ["https://app.example.com/cb", "http://localhost:8080/cb", "http://127.0.0.1/cb"])
async def test_register_client_accepts_https_and_loopback_redirect_uris(client: httpx2.AsyncClient, uri: str) -> None:
    response = await client.post(_REGISTER, json={"redirect_uris": [uri]})

    assert response.status_code == 201
    assert response.json()["redirect_uris"] == [uri]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "redirect_uris",
    [
        ["javascript:alert(1)"],
        "https://app.example.com/cb",
        ["https://app.example.com/cb#frag"],
        ["http://app.example.com/cb"],
        ["https://app.example.com/c b"],
        ["https://app.example.com/cb\x00"],
        ["https://app.example.com/cb\t"],
        ["https://app.example.com/cb?%63ode=x"],
        [],
        None,
    ],
)
async def test_register_client_refuses_invalid_redirect_uris(
    client: httpx2.AsyncClient, store: _SpyClientStore, redirect_uris: object
) -> None:
    response = await client.post(_REGISTER, json={"redirect_uris": redirect_uris})

    _assert_refused(response, "invalid_redirect_uri", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_without_redirect_uris_is_refused(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(_REGISTER, json={"client_name": "App"})

    _assert_refused(response, "invalid_redirect_uri", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_accepts_ten_redirect_uris(client: httpx2.AsyncClient) -> None:
    uris = [f"https://app.example.com/cb{i}" for i in range(10)]

    response = await client.post(_REGISTER, json={"redirect_uris": uris})

    assert response.status_code == 201
    assert response.json()["redirect_uris"] == uris


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_refuses_eleven_redirect_uris(client: httpx2.AsyncClient, store: _SpyClientStore) -> None:
    uris = [f"https://app.example.com/cb{i}" for i in range(11)]

    response = await client.post(_REGISTER, json={"redirect_uris": uris})

    _assert_refused(response, "invalid_redirect_uri", store)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [
        {"grant_types": ["password"]},
        {"grant_types": ["implicit"]},
        {"grant_types": []},
        {"response_types": ["token"]},
        {"response_types": ["code", "token"]},
        {"response_types": []},
        {"grant_types": ["refresh_token"]},
        {"token_endpoint_auth_method": "private_key_jwt"},
        {"jwks": {"keys": []}},
        {"jwks_uri": "https://app.example.com/jwks.json"},
        {"application_type": "desktop"},
        {"logo_uri": "http://app.example.com/logo.png"},
        {"client_uri": "javascript:alert(1)"},
        {"client_name": 5},
    ],
)
async def test_register_client_refuses_invalid_metadata(
    client: httpx2.AsyncClient, store: _SpyClientStore, overrides: dict[str, object]
) -> None:
    response = await client.post(_REGISTER, json=_body(**overrides))

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_accepts_explicit_code_response_type(client: httpx2.AsyncClient) -> None:
    response = await client.post(_REGISTER, json=_body(response_types=["code"]))

    assert response.status_code == 201
    assert response.json()["response_types"] == ["code"]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("content", [b"not json", b"[]", b"\xff\xfe", b""])
async def test_register_client_refuses_non_object_json_body(
    client: httpx2.AsyncClient, store: _SpyClientStore, content: bytes
) -> None:
    response = await client.post(_REGISTER, content=content, headers={"Content-Type": "application/json"})

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_refuses_body_over_sixteen_kib(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    prefix = json.dumps({"redirect_uris": [_REDIRECT], "client_name": ""})
    padding = 16 * 1024 + 1 - len(prefix)
    content = json.dumps({"redirect_uris": [_REDIRECT], "client_name": "a" * padding}).encode()
    assert len(content) > 16 * 1024

    response = await client.post(_REGISTER, content=content, headers={"Content-Type": "application/json"})

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_accepts_body_of_exactly_sixteen_kib(client: httpx2.AsyncClient) -> None:
    base = len(json.dumps({"redirect_uris": [_REDIRECT], "client_name": ""}).encode())
    content = json.dumps({"redirect_uris": [_REDIRECT], "client_name": "a" * (16 * 1024 - base)}).encode()
    assert len(content) == 16 * 1024

    response = await client.post(_REGISTER, content=content, headers={"Content-Type": "application/json"})

    assert response.status_code == 201


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_hook_receives_unclaimed_record_and_accepts(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[ClientRecord] = []

    async def approve(record: ClientRecord) -> bool:
        seen.append(record)
        return True

    client = make_client(make_app(client_store=store, approve_registration=approve))

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 201
    assert len(seen) == 1
    assert seen[0].claimed is False
    assert seen[0].client_id == response.json()["client_id"]
    assert [c.client_id for c, _ in store.created] == [seen[0].client_id]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_refuses_when_hook_rejects(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> bool:
        return False

    client = make_client(make_app(client_store=store, approve_registration=approve))

    response = await client.post(_REGISTER, json=_body())

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_hook_raising_returns_server_error_and_logs_hook_name(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def approve(record: ClientRecord) -> bool:
        raise RuntimeError("boom internal detail")

    client = make_client(make_app(client_store=store, approve_registration=approve))

    with caplog.at_level(logging.ERROR):
        response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "boom internal detail" not in response.text
    assert "approve_registration" in caplog.text
    assert store.created == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_fires_observer_once_with_stored_record_and_no_secret(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    calls: list[ClientRecord] = []
    stored: list[ClientRecord | None] = []

    async def observe(client: ClientRecord) -> None:
        calls.append(client)
        stored.append(await store.get_client(client.client_id))

    http = make_client(make_app(client_store=store, on_client_registered=observe))

    response = await http.post(_REGISTER, json=_body(token_endpoint_auth_method="client_secret_post"))

    assert response.status_code == 201
    assert [c.client_id for c in calls] == [response.json()["client_id"]]
    assert stored[0] is not None
    assert response.json()["client_secret"] not in calls[0].model_dump_json()
    assert calls[0] is not store.created[0][0]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_observer_not_fired_when_approval_refuses(
    store: _SpyClientStore,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    calls: list[ClientRecord] = []

    async def observe(client: ClientRecord) -> None:
        calls.append(client)

    async def refuse(record: ClientRecord) -> bool:
        return False

    app = FastAPI()
    server = OAuthServer(**server_kwargs, client_store=store, approve_registration=refuse, on_client_registered=observe)
    app.include_router(server.router)
    http = make_client(app)

    response = await http.post(_REGISTER, json=_body())

    assert response.status_code == 400
    assert calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_observer_not_fired_when_store_create_raises(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    calls: list[ClientRecord] = []

    async def observe(client: ClientRecord) -> None:
        calls.append(client)

    app = FastAPI()
    app.include_router(
        OAuthServer(**server_kwargs, client_store=_FailingClientStore(), on_client_registered=observe).router
    )
    http = make_client(app)

    response = await http.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert calls == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["mutate", "raise"])
async def test_register_client_observer_cannot_change_response(
    failure: str,
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[str] = []

    async def observe(client: ClientRecord) -> None:
        calls.append(client.client_id)
        client.redirect_uris.append("https://evil.example.com/cb")
        client.client_name = "Mutated"
        if failure == "raise":
            raise RuntimeError("observer failed")

    http = make_client(make_app(client_store=store, on_client_registered=observe))

    with caplog.at_level(logging.ERROR):
        response = await http.post(_REGISTER, json=_body(client_name="App"))

    assert response.status_code == 201
    assert calls == [response.json()["client_id"]]
    assert response.json()["redirect_uris"] == [_REDIRECT]
    assert response.json()["client_name"] == "App"
    stored = await store.get_client(response.json()["client_id"])
    assert stored is not None
    assert stored.redirect_uris == [_REDIRECT]
    assert stored.client_name == "App"
    live = store.created[0][0]
    assert live.redirect_uris == [_REDIRECT]
    assert live.client_name == "App"
    if failure == "raise":
        assert "Hook on_client_registered raised" in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_metadata_document_client_does_not_fire_registration_observer(
    store: _SpyClientStore,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[ClientRecord] = []
    url = "https://docs.example.com/client.json"

    async def observe(client: ClientRecord) -> None:
        calls.append(client)

    async def vetted(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    async def fetch(url: str, address: str) -> MetadataResponse:
        document = {"client_id": url, "client_name": "Doc", "redirect_uris": ["https://docs.example.com/cb"]}
        return MetadataResponse(200, json.dumps(document).encode())

    monkeypatch.setattr(cimd, "_vetted_address", vetted)
    app = FastAPI()
    app.include_router(
        OAuthServer(
            **server_kwargs,
            client_store=store,
            client_metadata=ClientMetadataConfig(fetch=fetch),
            on_client_registered=observe,
        ).router
    )
    http = make_client(app)

    response = await http.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": url,
            "redirect_uri": "https://docs.example.com/cb",
            "state": "s",
            "code_challenge": "a" * 43,
            "code_challenge_method": "S256",
        },
    )

    assert response.status_code == 302
    assert calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_route_with_dynamic_registration_off_is_not_found(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    client = make_client(make_app(dynamic_registration=False))

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_metadata_advertises_registration_endpoint_only_when_dynamic_registration_on(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    path = "/.well-known/oauth-authorization-server"
    on = await make_client(make_app()).get(path)
    off = await make_client(make_app(dynamic_registration=False)).get(path)

    assert on.json()["registration_endpoint"] == f"https://auth.example.com{_REGISTER}"
    assert "registration_endpoint" not in off.json()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_route_under_issuer_path_is_served_at_prefixed_path(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    client = make_client(make_app(issuer="https://auth.example.com/tenant"))

    response = await client.post(f"/tenant{_REGISTER}", json=_body())

    assert response.status_code == 201


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_route_runs_rate_limit_hook_with_register_endpoint(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[str] = []

    async def rate_limit(request: object, endpoint: object) -> bool:
        seen.append(str(endpoint))
        return True

    client = make_client(make_app(rate_limit=rate_limit))

    await client.post(_REGISTER, json=_body())

    assert seen == ["register"]


def _authorize_query(client_id: str) -> dict[str, str]:
    return {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": _REDIRECT,
        "state": "st-1",
        "code_challenge": "a" * 43,
        "code_challenge_method": "S256",
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_claimed_by_default_client_never_expires_and_is_not_deleted(
    client: httpx2.AsyncClient, store: _SpyClientStore, frozen_clock: list[datetime]
) -> None:
    store.add(ClientRecord(client_id="pre-registered", redirect_uris=[_REDIRECT]))
    frozen_clock[0] += timedelta(days=400)

    response = await client.get("/oauth/authorize", params=_authorize_query("pre-registered"))

    assert response.status_code == 302
    assert response.headers["location"].startswith("https://app.example.com/consent?request_id=")
    assert store.deleted == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_unclaimed_client_one_second_before_expiry_still_authorizes(
    client: httpx2.AsyncClient, store: _SpyClientStore, frozen_clock: list[datetime]
) -> None:
    registered = await client.post(_REGISTER, json=_body())
    frozen_clock[0] += timedelta(hours=24) - timedelta(seconds=1)

    response = await client.get("/oauth/authorize", params=_authorize_query(registered.json()["client_id"]))

    assert response.status_code == 302
    assert store.deleted == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_unclaimed_client_one_second_after_expiry_gets_error_page(
    client: httpx2.AsyncClient, store: _SpyClientStore, frozen_clock: list[datetime]
) -> None:
    registered = await client.post(_REGISTER, json=_body())
    client_id = registered.json()["client_id"]
    frozen_clock[0] += timedelta(hours=24) + timedelta(seconds=1)

    response = await client.get("/oauth/authorize", params=_authorize_query(client_id))

    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert "<code>invalid_client</code>" in response.text
    assert "location" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_unclaimed_client_past_expiry_is_deleted_from_store(
    client: httpx2.AsyncClient, store: _SpyClientStore, frozen_clock: list[datetime]
) -> None:
    client_id = (await client.post(_REGISTER, json=_body())).json()["client_id"]
    frozen_clock[0] += timedelta(hours=25)

    response = await client.get("/oauth/authorize", params=_authorize_query(client_id))

    assert response.status_code == 400
    assert "<code>invalid_client</code>" in response.text
    assert store.deleted == [client_id]
    assert await store.get_client(client_id) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_client_claimed_by_code_exchange_still_authorizes_past_expiry(
    client: httpx2.AsyncClient, store: _SpyClientStore, frozen_clock: list[datetime]
) -> None:
    verifier = "v" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    registered = await client.post(_REGISTER, json=_body(token_endpoint_auth_method="none"))
    client_id = registered.json()["client_id"]
    query = {**_authorize_query(client_id), "code_challenge": challenge}
    started = await client.get("/oauth/authorize", params=query)
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    await client.get(f"/oauth/authorize/requests/{request_id}")
    decision = await client.post("/oauth/authorize/decision", json={"request_id": request_id, "approved": True})
    code = parse_qs(urlsplit(decision.json()["redirect_url"]).query)["code"][0]
    exchanged = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": _REDIRECT,
            "client_id": client_id,
        },
    )
    assert exchanged.status_code == 200
    frozen_clock[0] += timedelta(hours=25)

    response = await client.get("/oauth/authorize", params=query)

    assert response.status_code == 302
    assert response.headers["location"].startswith("https://app.example.com/consent?request_id=")
    assert store.deleted == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_refuses_deeply_nested_json_body(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    content = b"[" * 3000 + b"]" * 3000

    response = await client.post(_REGISTER, content=content, headers={"Content-Type": "application/json"})

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_hook_returning_none_returns_server_error(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def forgetful(record: ClientRecord) -> None:
        return None

    caplog.set_level(logging.ERROR, logger="fastapi_oauth_server.errors")
    client = make_client(make_app(client_store=store, approve_registration=forgetful))

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []
    assert any("approve_registration" in r.getMessage() for r in caplog.records)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_read_bounded_body_non_ascii_digit_content_length_is_not_parsed_as_a_number() -> None:
    scope = {"type": "http", "method": "POST", "headers": [(b"content-length", "\u00b2".encode("latin-1"))]}

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"{}", "more_body": False}

    body = await read_bounded_body(Request(scope, receive), ErrorCode.INVALID_CLIENT_METADATA)

    assert body == b"{}"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_read_bounded_body_refuses_content_length_with_thousands_of_digits() -> None:
    scope = {"type": "http", "method": "POST", "headers": [(b"content-length", b"9" * 5000)]}

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"{}", "more_body": False}

    with pytest.raises(OAuthError) as raised:
        await read_bounded_body(Request(scope, receive), ErrorCode.INVALID_CLIENT_METADATA)

    assert raised.value.code == ErrorCode.INVALID_CLIENT_METADATA


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_refuses_streamed_body_over_sixteen_kib_without_content_length(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    async def chunks() -> AsyncGenerator[bytes]:
        yield b'{"redirect_uris": ["https://app.example.com/cb"], "client_name": "'
        for _ in range(17):
            yield b"a" * 1024
        yield b'"}'

    request = client.build_request("POST", _REGISTER, content=chunks(), headers={"Content-Type": "application/json"})
    assert "content-length" not in request.headers

    response = await client.send(request)

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_without_grant_types_defaults_to_code_and_refresh(
    client: httpx2.AsyncClient, store: _SpyClientStore
) -> None:
    response = await client.post(_REGISTER, json=_body())

    assert response.json()["grant_types"] == ["authorization_code", "refresh_token"]
    stored = await store.get_client(response.json()["client_id"])
    assert stored is not None
    assert [grant.value for grant in stored.grant_types] == ["authorization_code", "refresh_token"]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("member", ["logo_uri", "client_uri"])
async def test_register_client_refuses_unparseable_metadata_url(
    client: httpx2.AsyncClient, store: _SpyClientStore, member: str
) -> None:
    response = await client.post(_REGISTER, json=_body(**{member: "https://[bad"}))

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_store_failure_returns_server_error_without_internal_text_and_logs_traceback(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    http = make_client(make_app(client_store=_FailingClientStore()))
    caplog.set_level(logging.ERROR)

    response = await http.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "private detail" not in response.text
    assert any(r.exc_info is not None for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "content", "headers"),
    [
        ({"redirect_uris": _REDIRECT}, None, None),
        (None, json.dumps({"redirect_uris": [_REDIRECT]}), {"Content-Type": "text/plain"}),
        (None, json.dumps({"redirect_uris": [_REDIRECT]}), None),
    ],
    ids=["form", "text_plain", "no_content_type"],
)
async def test_register_client_refuses_non_json_content_type_and_stores_no_client(
    client: httpx2.AsyncClient,
    store: _SpyClientStore,
    data: dict[str, str] | None,
    content: str | None,
    headers: dict[str, str] | None,
) -> None:
    response = await client.post(_REGISTER, data=data, content=content, headers=headers)

    _assert_refused(response, "invalid_client_metadata", store)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_client_with_one_redirect_uri_and_default_grants_returns_created(
    client: httpx2.AsyncClient,
) -> None:
    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 201
    assert response.json()["grant_types"] == ["authorization_code", "refresh_token"]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "grant_types",
    [["authorization_code", "client_credentials"], ["client_credentials"]],
)
async def test_register_client_refuses_client_credentials_without_calling_hook_or_store(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    grant_types: list[str],
) -> None:
    approved: list[ClientRecord] = []

    async def approve(record: ClientRecord) -> bool:
        approved.append(record)
        return True

    client = make_client(make_app(client_store=store, approve_registration=approve))

    response = await client.post(_REGISTER, json=_body(grant_types=grant_types))

    _assert_refused(response, "invalid_client_metadata", store)
    assert approved == []


def _hooked_client(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    approve: Callable[[ClientRecord], Awaitable[ClientRecord | bool]],
) -> httpx2.AsyncClient:
    return make_client(
        make_app(client_store=store, approve_registration=approve, scopes={"read": "Read", "write": "Write"})
    )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_returning_amended_record_stores_and_returns_it(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return record.model_copy(update={"client_name": "Normalized"})

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body(client_name="  raw  "))

    assert response.status_code == 201
    assert response.json()["client_name"] == "Normalized"
    stored = await store.get_client(response.json()["client_id"])
    assert stored is not None
    assert stored.client_name == "Normalized"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_forcing_secret_method_issues_client_secret(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return record.model_copy(update={"token_endpoint_auth_method": AuthMethod.CLIENT_SECRET_BASIC})

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body(token_endpoint_auth_method="none"))

    data = response.json()
    assert response.status_code == 201
    assert data["token_endpoint_auth_method"] == "client_secret_basic"
    assert data["client_secret_expires_at"] == 0
    assert await store.verify_client_secret(data["client_id"], data["client_secret"]) is True


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_setting_scope_ceiling_stores_echoes_and_authorize_enforces_it(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return record.model_copy(update={"scope": "read"})

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 201
    assert response.json()["scope"] == "read"
    client_id = response.json()["client_id"]
    stored = await store.get_client(client_id)
    assert stored is not None
    assert stored.scope == "read"
    refused = await client.get("/oauth/authorize", params=_authorize_query(client_id) | {"scope": "write"})
    assert refused.status_code == 302
    assert parse_qs(urlsplit(refused.headers["location"]).query)["error"] == ["invalid_scope"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_requested_scope_never_stored_with_accepting_hook(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[str | None] = []

    async def approve(record: ClientRecord) -> bool:
        seen.append(record.scope)
        return True

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body(scope="read write"))

    assert response.status_code == 201
    assert seen == [None]
    assert "scope" not in response.json()
    assert store.created[0][0].scope is None


def _change_redirect_uris(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"redirect_uris": ["https://evil.example.com/cb"]})


def _change_client_id(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"client_id": "other"})


def _change_grant_types(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"grant_types": [GrantType.AUTHORIZATION_CODE]})


def _add_client_credentials(record: ClientRecord) -> ClientRecord:
    return record.model_copy(
        update={
            "grant_types": [GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS],
            "token_endpoint_auth_method": AuthMethod.CLIENT_SECRET_BASIC,
        }
    )


def _change_created_at(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"created_at": record.created_at - timedelta(days=1)})


def _change_claimed(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"claimed": True})


def _change_disabled(record: ClientRecord) -> ClientRecord:
    return record.model_copy(update={"disabled": True})


@pytest.mark.parametrize(
    ("change", "field"),
    [
        (_change_client_id, "client_id"),
        (_change_redirect_uris, "redirect_uris"),
        (_change_grant_types, "grant_types"),
        (_add_client_credentials, "grant_types"),
        (_change_created_at, "created_at"),
        (_change_claimed, "claimed"),
        (_change_disabled, "disabled"),
    ],
)
@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_changing_protected_field_returns_server_error(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
    change: Callable[[ClientRecord], ClientRecord],
    field: str,
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return change(record)

    caplog.set_level(logging.ERROR)
    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []
    assert any("approve_registration" in r.getMessage() and field in r.getMessage() for r in caplog.records)
    assert "evil.example.com" not in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_mutating_record_in_place_is_revalidated(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> bool:
        record.logo_uri = "http://insecure.example.com/logo.png"
        return True

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []


@pytest.mark.parametrize(
    "update",
    [{"logo_uri": "http://insecure.example.com/logo.png"}, {"scope": ""}, {"scope": 'read"'}],
)
@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_returning_invalid_record_returns_server_error(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    update: dict[str, object],
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return record.model_copy(update=update)

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_refusal_passes_status_and_headers_through(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> bool:
        raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA, 422, {"X-Test": "1"})

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 422
    assert response.json()["error"] == "invalid_client_metadata"
    assert response.headers["x-test"] == "1"
    assert store.created == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_appending_redirect_uri_in_place_returns_server_error(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def approve(record: ClientRecord) -> bool:
        record.redirect_uris.append("https://evil.example.com/cb")
        return True

    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_setting_scope_outside_configured_scopes_returns_server_error(
    store: _SpyClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def approve(record: ClientRecord) -> ClientRecord:
        return record.model_copy(update={"scope": "read admin"})

    caplog.set_level(logging.ERROR)
    client = _hooked_client(store, make_app, make_client, approve)

    response = await client.post(_REGISTER, json=_body())

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert store.created == []
    assert any("scope" in r.getMessage() for r in caplog.records)
    assert "admin" not in caplog.text
