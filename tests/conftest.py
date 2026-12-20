"""Shared fixtures for integration tests."""

import base64
import hashlib
import secrets
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping, Sequence
from datetime import datetime
from typing import TypedDict, Unpack
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import FastAPI, Header

from fastapi_oauth_server import (
    AddTokenClaimsHook,
    ApproveGrantHook,
    ApproveRegistrationHook,
    AuthMethod,
    ClientMetadataConfig,
    ClientRecord,
    ClientStore,
    EphemeralStore,
    ErrorPageHook,
    GrantRecord,
    GrantStore,
    GrantType,
    InMemoryGrantStore,
    LifetimeConfig,
    NormalizeScopeHook,
    OAuthServer,
    OnClientRegisteredHook,
    OnErrorHook,
    OnReplayHook,
    OnRevokeHook,
    RateLimitHook,
    RefreshTokenRecord,
    models,
)

HS256_SECRET = "s" * 32
REDIRECT_URI = "https://app.example.com/cb"


def machine_client(client_id: str = "m1", **overrides: object) -> ClientRecord:
    """Build a client_credentials client with a secret-post auth method; overrides replace any field."""
    fields: dict[str, object] = {
        "client_id": client_id,
        "redirect_uris": [],
        "grant_types": [GrantType.CLIENT_CREDENTIALS],
        "token_endpoint_auth_method": AuthMethod.CLIENT_SECRET_POST,
    }
    fields.update(overrides)
    return ClientRecord.model_validate(fields)


async def _current_user() -> str | None:
    return "u1"


async def header_user(x_user: str | None = Header(default="u1")) -> str | None:
    """Return the user named by the x-user header, u1 when absent."""
    return x_user


class SpyGrantStore(InMemoryGrantStore):
    """Records every grant and refresh-token record the library writes through the public methods."""

    def __init__(self) -> None:
        super().__init__()
        self.grants: list[GrantRecord] = []
        self.refresh_records: list[RefreshTokenRecord] = []

    async def upsert_grant(
        self, user_id: str | None, client_id: str, resource: str, scopes: list[str], extra_claims: dict[str, object]
    ) -> GrantRecord:
        grant = await super().upsert_grant(user_id, client_id, resource, scopes, extra_claims)
        self.grants.append(grant)
        return grant

    async def add_refresh_token(self, record: RefreshTokenRecord) -> None:
        self.refresh_records.append(record)
        await super().add_refresh_token(record)


class ServerKwargs(TypedDict, total=False):
    """The keyword arguments of ``OAuthServer``, so a keyword splat type-checks."""

    issuer: str
    resources: Sequence[str]
    signing_key: str | bytes | RSAPrivateKey
    consent_url: str | None
    current_user: Callable[..., str | None] | Callable[..., Awaitable[str | None]] | None
    scopes: Mapping[str, str] | None
    client_store: ClientStore | None
    grant_store: GrantStore | None
    ephemeral_store: EphemeralStore | None
    dynamic_registration: bool
    client_metadata: ClientMetadataConfig | None
    lifetimes: LifetimeConfig | None
    normalize_scope: NormalizeScopeHook | None
    approve_registration: ApproveRegistrationHook | None
    approve_grant: ApproveGrantHook | None
    rate_limit: RateLimitHook | None
    error_page: ErrorPageHook | None
    on_error: OnErrorHook | None
    add_token_claims: AddTokenClaimsHook | None
    on_replay: OnReplayHook | None
    on_client_registered: OnClientRegisteredHook | None
    on_revoke: OnRevokeHook | None
    extra_metadata_paths: Sequence[str]
    protected_resource_metadata: bool


@pytest.fixture(name="hs256_key")
def hs256_key_fixture() -> str:
    return HS256_SECRET


@pytest.fixture(name="server_kwargs")
def server_kwargs_fixture(hs256_key: str) -> ServerKwargs:
    return {
        "issuer": "https://auth.example.com",
        "resources": ["https://api.example.com/mcp"],
        "signing_key": hs256_key,
        "consent_url": "https://app.example.com/consent",
        "current_user": _current_user,
    }


@pytest.fixture(name="make_app")
def make_app_fixture(server_kwargs: ServerKwargs) -> Callable[..., FastAPI]:
    def make(**overrides: Unpack[ServerKwargs]) -> FastAPI:
        app = FastAPI()
        app.include_router(OAuthServer(**(server_kwargs | overrides)).router)
        return app

    return make


@pytest_asyncio.fixture(name="make_client")
async def make_client_fixture() -> AsyncGenerator[Callable[[FastAPI], httpx2.AsyncClient]]:
    clients: list[httpx2.AsyncClient] = []

    def make(app: FastAPI) -> httpx2.AsyncClient:
        client = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://auth.example.com")
        clients.append(client)
        return client

    yield make
    for client in clients:
        await client.aclose()


@pytest.fixture(name="frozen_clock")
def frozen_clock_fixture(monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    now = [models.utc_now()]
    monkeypatch.setattr(models, "utc_now", lambda: now[0])
    return now


@pytest.fixture(name="issue_code")
def issue_code_fixture() -> Callable[..., Awaitable[tuple[str, str]]]:
    """Return a coroutine function that runs authorize, details, and decision and returns (code, verifier)."""

    async def issue(
        http: httpx2.AsyncClient,
        client_id: str = "c1",
        *,
        redirect_uri: str = REDIRECT_URI,
        scope: str | None = None,
        resource: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "st",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if scope is not None:
            params["scope"] = scope
        if resource is not None:
            params["resource"] = resource
        started = await http.get("/oauth/authorize", params=params)
        assert started.status_code == 302, started.text
        request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
        details = await http.get(f"/oauth/authorize/requests/{request_id}", headers=headers)
        assert details.status_code == 200, details.text
        decision = await http.post(
            "/oauth/authorize/decision", json={"request_id": request_id, "approved": True}, headers=headers
        )
        assert decision.status_code == 200, decision.text
        code = parse_qs(urlsplit(decision.json()["redirect_url"]).query)["code"][0]
        return code, verifier

    return issue


@pytest.fixture(name="exchange_code")
def exchange_code_fixture() -> Callable[..., Awaitable[httpx2.Response]]:
    """Return a coroutine function that posts an authorization_code token request."""

    async def exchange(
        http: httpx2.AsyncClient,
        code: str,
        verifier: str,
        client_id: str = "c1",
        *,
        redirect_uri: str = REDIRECT_URI,
        client_secret: str | None = None,
    ) -> httpx2.Response:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
        }
        if client_secret is not None:
            form["client_secret"] = client_secret
        return await http.post("/oauth/token", data=form)

    return exchange
