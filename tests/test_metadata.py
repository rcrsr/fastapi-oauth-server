"""Unit tests for the authorization server metadata document and its path list."""

import inspect
import json
import logging
from collections.abc import Callable
from typing import Unpack, cast
from urllib.parse import urlsplit

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Depends, FastAPI, Request

from fastapi_oauth_server import (
    ClientMetadataConfig,
    ClientRecord,
    ClientStore,
    GrantType,
    InMemoryClientStore,
    MetadataResponse,
    OAuthError,
    OAuthServer,
    RateLimitHook,
    cimd,
)
from fastapi_oauth_server.config import ServerSettings, validate_config
from fastapi_oauth_server.constants import Endpoint, ErrorCode
from fastapi_oauth_server.metadata import ProtectedResourceMetadata, build_metadata, build_resource_metadata
from tests.conftest import ServerKwargs, machine_client

SECRET = "s" * 32


async def _current_user() -> str | None:
    return "u1"


def _settings(**overrides: object) -> ServerSettings:
    arguments: dict[str, object] = {
        "issuer": "https://auth.example.com",
        "resources": ["https://api.example.com/mcp"],
        "signing_key": SECRET,
        "consent_url": "https://app.example.com/consent",
        "current_user": _current_user,
    }
    return validate_config(**cast(ServerKwargs, {**arguments, **overrides}))


async def _fetch(url: str, address: str) -> object:
    raise NotImplementedError


@pytest.fixture(name="rsa_pem", scope="module")
def _rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


@pytest.mark.unit
def test_build_metadata_returns_fixed_fields_and_endpoints() -> None:
    document = build_metadata(_settings())

    assert document == {
        "issuer": "https://auth.example.com",
        "authorization_endpoint": "https://auth.example.com/oauth/authorize",
        "token_endpoint": "https://auth.example.com/oauth/token",
        "revocation_endpoint": "https://auth.example.com/oauth/revoke",
        "registration_endpoint": "https://auth.example.com/oauth/register",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
    }


@pytest.mark.unit
def test_build_metadata_omits_registration_endpoint_when_dynamic_registration_off() -> None:
    document = build_metadata(_settings(dynamic_registration=False))

    assert "registration_endpoint" not in document
    assert "revocation_endpoint" in document


@pytest.mark.unit
def test_build_metadata_includes_jwks_uri_only_for_rs256(rsa_pem: str) -> None:
    assert "jwks_uri" not in build_metadata(_settings())

    document = build_metadata(_settings(signing_key=rsa_pem))

    assert document["jwks_uri"] == "https://auth.example.com/oauth/jwks.json"


@pytest.mark.unit
def test_build_metadata_marks_client_metadata_documents_only_when_enabled() -> None:
    assert "client_id_metadata_document_supported" not in build_metadata(_settings())

    document = build_metadata(_settings(client_metadata=ClientMetadataConfig(fetch=_fetch)))

    assert document["client_id_metadata_document_supported"] is True


@pytest.mark.unit
def test_build_metadata_lists_configured_scope_names_and_omits_when_none() -> None:
    assert "scopes_supported" not in build_metadata(_settings())
    assert "scopes_supported" not in build_metadata(_settings(scopes={}))

    document = build_metadata(_settings(scopes={"read": "Read", "write": "Write"}))

    assert document["scopes_supported"] == ["read", "write"]


@pytest.mark.unit
def test_build_metadata_derives_urls_from_issuer_path() -> None:
    document = build_metadata(_settings(issuer="https://h/tenant1"))

    assert document["issuer"] == "https://h/tenant1"
    assert document["authorization_endpoint"] == "https://h/tenant1/oauth/authorize"
    assert document["token_endpoint"] == "https://h/tenant1/oauth/token"


@pytest.mark.unit
def test_metadata_paths_for_issuer_without_path_are_the_two_standard_locations() -> None:
    settings = _settings()

    assert settings.metadata_paths == (
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    )


@pytest.mark.unit
def test_metadata_paths_for_issuer_with_path_add_the_path_prefixed_location() -> None:
    settings = _settings(issuer="https://h/tenant1")

    assert settings.metadata_paths == (
        "/.well-known/oauth-authorization-server/tenant1",
        "/.well-known/openid-configuration/tenant1",
        "/tenant1/.well-known/openid-configuration",
    )


@pytest.mark.unit
def test_metadata_paths_append_extra_paths_after_standard_ones() -> None:
    settings = _settings(extra_metadata_paths=["/custom/meta"])

    assert settings.metadata_paths[-1] == "/custom/meta"
    assert len(settings.metadata_paths) == 3


@pytest.mark.unit
def test_validate_config_rejects_extra_path_shadowing_endpoint_route() -> None:
    with pytest.raises(ValueError, match="shadows"):
        _settings(extra_metadata_paths=["/oauth/token"])


_AppFactory = Callable[..., FastAPI]
_ClientFactory = Callable[[FastAPI], httpx2.AsyncClient]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issuer", "paths"),
    [
        (
            "https://auth.example.com",
            ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"],
        ),
        (
            "https://auth.example.com/tenant1",
            [
                "/.well-known/oauth-authorization-server/tenant1",
                "/.well-known/openid-configuration/tenant1",
                "/tenant1/.well-known/openid-configuration",
            ],
        ),
    ],
)
async def test_get_metadata_serves_document_at_every_location(
    make_app: _AppFactory, make_client: _ClientFactory, issuer: str, paths: list[str]
) -> None:
    client = make_client(make_app(issuer=issuer))

    for path in paths:
        response = await client.get(path)

        assert response.status_code == 200
        assert response.json()["issuer"] == issuer
        assert response.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_returns_404_for_unlisted_locations(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    client = make_client(make_app())

    assert (await client.get("/auth/.well-known/openid-configuration")).status_code == 404
    assert (await client.get("/.well-known/oauth-authorization-server/mcp")).status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_serves_configured_extra_path(make_app: _AppFactory, make_client: _ClientFactory) -> None:
    client = make_client(make_app(extra_metadata_paths=["/.well-known/oauth-authorization-server/mcp"]))

    response = await client.get("/.well-known/oauth-authorization-server/mcp")

    assert response.status_code == 200
    assert response.json()["issuer"] == "https://auth.example.com"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_is_identical_under_different_host_headers(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    client = make_client(make_app())
    path = "/.well-known/oauth-authorization-server"

    plain = await client.get(path)
    spoofed = await client.get(
        path,
        headers={"Host": "evil.example.org", "X-Forwarded-Host": "evil.example.org", "X-Forwarded-Proto": "http"},
    )

    assert plain.content == spoofed.content
    assert b"evil.example.org" not in spoofed.content


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_excludes_routes_from_openapi(make_app: _AppFactory, make_client: _ClientFactory) -> None:
    client = make_client(make_app())

    response = await client.get("/openapi.json")

    assert response.json()["paths"] == {}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_returns_429_when_rate_limit_refuses(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    seen: list[Endpoint] = []

    async def refuse(request: Request, endpoint: Endpoint) -> bool:
        seen.append(endpoint)
        return False

    client = make_client(make_app(rate_limit=refuse))

    response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 429
    assert response.json() == {
        "error": "temporarily_unavailable",
        "error_description": "The server is temporarily unable to handle the request.",
    }
    assert response.headers["cache-control"] == "no-store"
    assert seen == [Endpoint.METADATA]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_rate_limit_hook_raising_temporarily_unavailable_keeps_status_and_retry_after(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    async def throttle(request: Request, endpoint: Endpoint) -> bool:
        raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "7", "Cache-Control": "public"})

    client = make_client(make_app(rate_limit=throttle))

    metadata = await client.get("/.well-known/oauth-authorization-server")
    page = await client.get("/oauth/authorize", params={"client_id": "c1"})

    assert metadata.status_code == 503
    assert metadata.json()["error"] == "temporarily_unavailable"
    assert metadata.headers["retry-after"] == "7"
    assert metadata.headers["cache-control"] == "no-store"
    assert page.status_code == 503
    assert page.headers["content-type"].startswith("text/html")
    assert "<code>temporarily_unavailable</code>" in page.text
    assert page.headers["retry-after"] == "7"
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["content-security-policy"] == "default-src 'none'"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_returns_500_and_logs_hook_name_when_rate_limit_raises(
    make_app: _AppFactory, make_client: _ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    async def explode(request: Request, endpoint: Endpoint) -> bool:
        raise RuntimeError("secret internal detail")

    client = make_client(make_app(rate_limit=explode))

    with caplog.at_level(logging.ERROR):
        response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "secret internal detail" not in response.text
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert any("rate_limit" in r.getMessage() and r.exc_info is not None for r in errors)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_returns_500_and_logs_hook_name_when_rate_limit_raises_on_call(
    make_app: _AppFactory, make_client: _ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    class _MisdeclaredHook:
        __signature__ = inspect.Signature(
            [
                inspect.Parameter("request", inspect.Parameter.POSITIONAL_OR_KEYWORD),
                inspect.Parameter("endpoint", inspect.Parameter.POSITIONAL_OR_KEYWORD),
            ]
        )

        async def __call__(self) -> bool:
            return True

    client = make_client(make_app(rate_limit=cast(RateLimitHook, _MisdeclaredHook())))

    with caplog.at_level(logging.ERROR):
        response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    hook_errors = [r for r in errors if "Hook rate_limit" in r.getMessage() and r.exc_info is not None]
    assert hook_errors
    assert all(isinstance(r.exc_info, tuple) and isinstance(r.exc_info[1], TypeError) for r in hook_errors)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_allows_request_when_rate_limit_accepts(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    async def allow(request: Request, endpoint: Endpoint) -> bool:
        return True

    client = make_client(make_app(rate_limit=allow))

    assert (await client.get("/.well-known/openid-configuration")).status_code == 200


@pytest.mark.unit
def test_build_metadata_gives_token_and_revocation_auth_methods_separate_lists() -> None:
    document = build_metadata(_settings())

    token_methods = document["token_endpoint_auth_methods_supported"]
    revocation_methods = document["revocation_endpoint_auth_methods_supported"]

    assert token_methods == revocation_methods
    assert token_methods is not revocation_methods


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hook_returning_none_on_json_endpoint_returns_server_error(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def forgetful(request: Request, endpoint: Endpoint) -> None:
        return None

    caplog.set_level(logging.ERROR, logger="fastapi_oauth_server.errors")
    http = make_client(make_app(rate_limit=forgetful))

    response = await http.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert any("rate_limit" in r.getMessage() for r in caplog.records)


_METADATA = "/.well-known/oauth-authorization-server"
_TOKEN = "/oauth/token"
_REGISTER = "/oauth/register"
_BASELINE_GRANTS = ["authorization_code", "refresh_token"]
_ADVERTISED_GRANTS = [*_BASELINE_GRANTS, "client_credentials"]
_MACHINE_SECRET = "machine-secret"
_DOCUMENT_URL = "https://docs.example.com/client.json"


async def _grants_supported(http: httpx2.AsyncClient) -> list[str]:
    response = await http.get(_METADATA)
    assert response.status_code == 200
    return response.json()["grant_types_supported"]


class _DelegatingClientStore(ClientStore):
    """An app store that wraps another store and does not override `grant_types_in_use`."""

    def __init__(self, inner: InMemoryClientStore) -> None:
        self._inner = inner

    async def get_client(self, client_id: str) -> ClientRecord | None:
        return await self._inner.get_client(client_id)

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        await self._inner.create_client(client, secret)

    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        return await self._inner.verify_client_secret(client_id, secret)

    async def mark_client_claimed(self, client_id: str) -> None:
        await self._inner.mark_client_claimed(client_id)

    async def delete_client(self, client_id: str) -> None:
        await self._inner.delete_client(client_id)


class _FailingClientStore(InMemoryClientStore):
    async def grant_types_in_use(self) -> frozenset[GrantType]:
        raise RuntimeError("secret store detail")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_lists_default_grants_when_no_client_holds_client_credentials(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    store = InMemoryClientStore()
    store.add(ClientRecord(client_id="pub", redirect_uris=["https://app.example.com/cb"]))
    http = make_client(make_app(client_store=store))

    assert await _grants_supported(http) == _BASELINE_GRANTS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_lists_client_credentials_last_after_client_added_post_construction(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    store = InMemoryClientStore()
    http = make_client(make_app(client_store=store))
    assert await _grants_supported(http) == _BASELINE_GRANTS

    store.add(machine_client(), _MACHINE_SECRET)

    assert await _grants_supported(http) == _ADVERTISED_GRANTS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_stops_listing_client_credentials_after_holder_is_disabled(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    store = InMemoryClientStore()
    store.add(machine_client(), _MACHINE_SECRET)
    http = make_client(make_app(client_store=store))
    assert await _grants_supported(http) == _ADVERTISED_GRANTS

    store.add(machine_client(disabled=True), _MACHINE_SECRET)

    assert await _grants_supported(http) == _BASELINE_GRANTS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_does_not_list_client_credentials_for_disabled_holder(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    store = InMemoryClientStore()
    store.add(machine_client(disabled=True), _MACHINE_SECRET)
    http = make_client(make_app(client_store=store))

    assert await _grants_supported(http) == _BASELINE_GRANTS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_does_not_advertise_for_store_without_override_while_tokens_are_issued(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    inner = InMemoryClientStore()
    inner.add(machine_client(), _MACHINE_SECRET)
    http = make_client(make_app(client_store=_DelegatingClientStore(inner)))

    token = await http.post(
        _TOKEN,
        data={
            "grant_type": "client_credentials",
            "client_id": "m1",
            "client_secret": _MACHINE_SECRET,
        },
    )

    assert token.status_code == 200
    assert "access_token" in token.json()
    assert await _grants_supported(http) == _BASELINE_GRANTS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_while_advertising_differs_from_default_only_in_grant_types_supported(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    store = InMemoryClientStore()
    http = make_client(make_app(client_store=store))
    default = (await http.get(_METADATA)).json()
    store.add(machine_client(), _MACHINE_SECRET)

    advertised = (await http.get(_METADATA)).json()

    assert advertised["grant_types_supported"] == _ADVERTISED_GRANTS
    assert default["grant_types_supported"] == _BASELINE_GRANTS
    assert {k: v for k, v in advertised.items() if k != "grant_types_supported"} == {
        k: v for k, v in default.items() if k != "grant_types_supported"
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_returns_500_and_logs_when_grant_types_in_use_raises(
    make_app: _AppFactory, make_client: _ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    http = make_client(make_app(client_store=_FailingClientStore()))

    with caplog.at_level(logging.ERROR):
        response = await http.get(_METADATA)

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "secret store detail" not in response.text
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert any(r.exc_info is not None and "secret store detail" in str(r.exc_info[1]) for r in errors)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_lists_no_client_credentials_after_public_dcr_and_document_attempts(
    make_app: _AppFactory, make_client: _ClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def vetted(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    async def fetch(url: str, address: str) -> MetadataResponse:
        document = {
            "client_id": _DOCUMENT_URL,
            "client_name": "Document App",
            "redirect_uris": ["https://docs.example.com/cb"],
        }
        return MetadataResponse(200, json.dumps(document).encode())

    monkeypatch.setattr(cimd, "_vetted_address", vetted)
    store = InMemoryClientStore()
    store.add(ClientRecord(client_id="pub", redirect_uris=["https://app.example.com/cb"]))
    http = make_client(make_app(client_store=store, client_metadata=ClientMetadataConfig(fetch=fetch)))

    public = await http.post(_TOKEN, data={"grant_type": "client_credentials", "client_id": "pub"})
    registration = await http.post(
        _REGISTER,
        json={
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code", "client_credentials"],
        },
    )
    document = await http.post(_TOKEN, data={"grant_type": "client_credentials", "client_id": _DOCUMENT_URL})

    assert (public.status_code, public.json()["error"]) == (400, "unauthorized_client")
    assert (registration.status_code, registration.json()["error"]) == (400, "invalid_client_metadata")
    assert (document.status_code, document.json()["error"]) == (400, "unauthorized_client")
    assert "client_credentials" not in await _grants_supported(http)


_PRM_ROOT = "/.well-known/oauth-protected-resource"
_ISSUER = "https://auth.example.com"
_R1 = "https://api.example.com/v1"
_R2 = "https://api.example.com/v2"


def _prm_server(server_kwargs: ServerKwargs, **overrides: Unpack[ServerKwargs]) -> OAuthServer:
    return OAuthServer(**(server_kwargs | overrides))


def _prm_path(server: OAuthServer, resource: str) -> str:
    return urlsplit(server.settings.resource_metadata_urls[resource]).path


@pytest.mark.unit
def test_build_resource_metadata_returns_members_without_scopes_when_none_configured() -> None:
    document = build_resource_metadata(_settings(protected_resource_metadata=True), "https://api.example.com/mcp")

    assert isinstance(document, ProtectedResourceMetadata)
    assert document.model_dump(mode="json", exclude_none=True) == {
        "resource": "https://api.example.com/mcp",
        "authorization_servers": [_ISSUER],
        "bearer_methods_supported": ["header"],
    }


@pytest.mark.unit
def test_build_resource_metadata_lists_scopes_in_declaration_order_when_configured() -> None:
    settings = _settings(protected_resource_metadata=True, scopes={"items:write": "Write", "items:read": "Read"})

    document = build_resource_metadata(settings, "https://api.example.com/mcp")

    assert document.scopes_supported == ["items:write", "items:read"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_serves_document_for_each_resource(
    server_kwargs: ServerKwargs, make_client: _ClientFactory
) -> None:
    server = _prm_server(server_kwargs, resources=[_R1, _R2], protected_resource_metadata=True)
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)

    responses = {resource: await http.get(_prm_path(server, resource)) for resource in (_R1, _R2)}

    for resource, response in responses.items():
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/json")
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "resource": resource,
            "authorization_servers": [_ISSUER],
            "bearer_methods_supported": ["header"],
        }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_lists_scopes_when_configured(
    server_kwargs: ServerKwargs, make_client: _ClientFactory
) -> None:
    server = _prm_server(
        server_kwargs, protected_resource_metadata=True, scopes={"items:write": "Write", "items:read": "Read"}
    )
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)

    response = await http.get(_prm_path(server, "https://api.example.com/mcp"))

    assert response.json() == {
        "resource": "https://api.example.com/mcp",
        "authorization_servers": [_ISSUER],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["items:write", "items:read"],
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_omits_scopes_when_mapping_is_empty(
    server_kwargs: ServerKwargs, make_client: _ClientFactory
) -> None:
    server = _prm_server(server_kwargs, protected_resource_metadata=True, scopes={})
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)

    response = await http.get(_prm_path(server, "https://api.example.com/mcp"))

    assert response.status_code == 200
    assert "scopes_supported" not in response.json()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_guard_challenge_names_metadata_url_that_serves_the_document(
    server_kwargs: ServerKwargs, make_client: _ClientFactory
) -> None:
    server = _prm_server(server_kwargs, resources=[_R1, _R2], protected_resource_metadata=True)
    app = FastAPI()
    app.include_router(server.router)
    for resource in (_R1, _R2):
        guard = server.require_token(resource=resource)
        app.add_api_route(f"/guarded{urlsplit(resource).path}", lambda: None, dependencies=[Depends(guard)])
    http = make_client(app)

    for resource in (_R1, _R2):
        url = server.settings.resource_metadata_urls[resource]
        denied = await http.get(f"/guarded{urlsplit(resource).path}")
        document = await http.get(urlsplit(url).path)

        assert denied.status_code == 401
        challenge = denied.headers["www-authenticate"]
        assert challenge == f'Bearer realm="{resource}", resource_metadata="{url}"'
        assert document.json()["resource"] == resource


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("root_first", [True, False])
async def test_get_resource_metadata_leaves_stand_in_root_document_unchanged(
    server_kwargs: ServerKwargs, make_client: _ClientFactory, root_first: bool
) -> None:
    server = _prm_server(
        server_kwargs,
        resources=["https://api.example.com/mcp", "https://api.example.com/api"],
        protected_resource_metadata=True,
    )
    stand_in = APIRouter()

    @stand_in.get(_PRM_ROOT)
    async def root_document() -> dict[str, str]:
        return {"stand_in": "root"}

    app = FastAPI()
    for router in (stand_in, server.router) if root_first else (server.router, stand_in):
        app.include_router(router)
    http = make_client(app)

    root = await http.get(_PRM_ROOT)
    mcp = await http.get(f"{_PRM_ROOT}/mcp")
    api = await http.get(f"{_PRM_ROOT}/api")

    assert root.json() == {"stand_in": "root"}
    for response, resource in ((mcp, "https://api.example.com/mcp"), (api, "https://api.example.com/api")):
        assert response.json() == {
            "resource": resource,
            "authorization_servers": [_ISSUER],
            "bearer_methods_supported": ["header"],
        }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_returns_404_when_switch_off(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    resources = [_R1, _R2]
    http = make_client(make_app(resources=resources))

    responses = [await http.get(f"{_PRM_ROOT}{urlsplit(resource).path}") for resource in resources]

    assert [response.status_code for response in responses] == [404, 404]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("resource", "path"),
    [
        ("https://api.example.com", _PRM_ROOT),
        ("https://x/v1/", f"{_PRM_ROOT}/v1/"),
    ],
)
async def test_get_resource_metadata_serves_resource_at_derived_path(
    make_app: _AppFactory, make_client: _ClientFactory, resource: str, path: str
) -> None:
    http = make_client(make_app(resources=[resource], protected_resource_metadata=True))

    response = await http.get(path)

    assert response.status_code == 200
    assert response.json()["resource"] == resource


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_served_when_only_switch_added(
    make_app: _AppFactory, make_client: _ClientFactory
) -> None:
    http = make_client(make_app(protected_resource_metadata=True))

    response = await http.get(f"{_PRM_ROOT}/mcp")

    assert response.status_code == 200
    assert response.json()["authorization_servers"] == [_ISSUER]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("overrides", "argument"),
    [
        ({"resources": ["https://api.example.com/v1?tenant=a"]}, "protected_resource_metadata"),
        (
            {"resources": ["https://api.example.com/v1", "https://other.example.com/v1"]},
            "protected_resource_metadata",
        ),
        ({"extra_metadata_paths": [f"{_PRM_ROOT}/mcp"]}, "extra_metadata_paths"),
    ],
)
def test_oauth_server_rejects_conflicting_resource_metadata_configuration(
    server_kwargs: ServerKwargs, overrides: dict[str, object], argument: str
) -> None:
    arguments = cast(ServerKwargs, server_kwargs | {"protected_resource_metadata": True} | overrides)

    with pytest.raises(ValueError, match=argument):
        OAuthServer(**arguments)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_resource_metadata_runs_rate_limit_hook_with_metadata_endpoint(
    server_kwargs: ServerKwargs, make_client: _ClientFactory
) -> None:
    seen: list[Endpoint] = []

    async def refuse(request: Request, endpoint: Endpoint) -> bool:
        seen.append(endpoint)
        return False

    server = _prm_server(server_kwargs, resources=[_R1, _R2], protected_resource_metadata=True, rate_limit=refuse)
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)

    responses = [await http.get(_prm_path(server, resource)) for resource in (_R1, _R2)]

    assert [response.status_code for response in responses] == [429, 429]
    assert all(response.json()["error"] == "temporarily_unavailable" for response in responses)
    assert seen == [Endpoint.METADATA, Endpoint.METADATA]


@pytest.mark.unit
@pytest.mark.parametrize("resource", ["https://api.example.com/{t}", "https://api.example.com/caf%C3%A9"])
def test_validate_config_rejects_template_or_percent_resource_path_when_metadata_on(resource: str) -> None:
    with pytest.raises(ValueError, match="protected_resource_metadata") as exc_info:
        _settings(resources=[resource], protected_resource_metadata=True)

    assert resource in str(exc_info.value)


@pytest.mark.unit
@pytest.mark.parametrize("resource", ["https://api.example.com/{t}", "https://api.example.com/caf%C3%A9"])
def test_validate_config_accepts_template_or_percent_resource_path_when_metadata_off(resource: str) -> None:
    settings = _settings(resources=[resource])

    assert settings.resources == (resource,)


_FLOW_OFF_DOCUMENT: dict[str, object] = {
    "issuer": "https://auth.example.com",
    "token_endpoint": "https://auth.example.com/oauth/token",
    "revocation_endpoint": "https://auth.example.com/oauth/revoke",
    "response_types_supported": [],
    "grant_types_supported": [],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
    "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
}


@pytest.mark.unit
def test_build_metadata_omits_authorization_fields_when_flow_off() -> None:
    document = build_metadata(_settings(consent_url=None, current_user=None, dynamic_registration=False))

    assert document == _FLOW_OFF_DOCUMENT


@pytest.mark.unit
def test_build_metadata_lists_only_client_credentials_when_flow_off_and_in_use() -> None:
    settings = _settings(consent_url=None, current_user=None, dynamic_registration=False)

    document = build_metadata(settings, advertise_client_credentials=True)

    assert document == {**_FLOW_OFF_DOCUMENT, "grant_types_supported": ["client_credentials"]}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_get_metadata_serves_client_credentials_only_document_when_flow_off(
    server_kwargs: ServerKwargs, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    store = InMemoryClientStore()
    store.add(machine_client(), "secret")
    off: ServerKwargs = {"consent_url": None, "current_user": None, "dynamic_registration": False}
    app = FastAPI()
    app.include_router(OAuthServer(**(server_kwargs | {"client_store": store} | off)).router)

    response = await make_client(app).get("/.well-known/oauth-authorization-server")

    assert response.json() == {**_FLOW_OFF_DOCUMENT, "grant_types_supported": ["client_credentials"]}
