"""Unit tests for the authorization server metadata document and its path list."""

import logging
from collections.abc import Callable
from typing import cast

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request

from fastapi_oauth_server import RateLimitHook
from fastapi_oauth_server.config import ClientMetadataConfig, ServerSettings, validate_config
from fastapi_oauth_server.constants import Endpoint
from fastapi_oauth_server.metadata import build_metadata
from tests.conftest import ServerKwargs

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
    async def wrong_signature() -> bool:
        return True

    client = make_client(make_app(rate_limit=cast(RateLimitHook, wrong_signature)))

    with caplog.at_level(logging.ERROR):
        response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert any("Hook rate_limit" in r.getMessage() and r.exc_info is not None for r in errors)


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
