"""Adopter-shaped flows: apps built like two real services, using only the public API."""

import ast
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx2
import pytest
from fastapi import FastAPI

import fastapi_oauth_server
from fastapi_oauth_server import AuthMethod, ClientRecord, GrantType, InMemoryClientStore
from tests.adopter_apps import (
    CELSCALE_API,
    CELSCALE_ISSUER,
    CELSCALE_MCP,
    DEADDROP_API,
    DEADDROP_MCP,
    VALID_API_KEY,
    VALID_JWT,
    make_celscale_app,
    make_deaddrop_app,
)

CHROME_REDIRECT = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/"
SECRET = "adopter-client-secret-value"
ADOPTER_APPS = Path(__file__).resolve().parent / "adopter_apps.py"

IssueCode = Callable[..., Awaitable[tuple[str, str]]]
ExchangeCode = Callable[..., Awaitable[httpx2.Response]]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _client_credentials_token(http: httpx2.AsyncClient, resource: str) -> str:
    response = await http.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "machine",
            "client_secret": SECRET,
            "resource": resource,
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.fixture(name="clients")
def clients_fixture() -> InMemoryClientStore:
    store = InMemoryClientStore()
    store.add(
        ClientRecord(
            client_id="chrome-ext",
            redirect_uris=[CHROME_REDIRECT],
            token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST,
        ),
        secret=SECRET,
    )
    store.add(ClientRecord(client_id="cli", redirect_uris=["http://127.0.0.1:8765/callback"]))
    store.add(
        ClientRecord(
            client_id="machine",
            token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST,
            grant_types=[GrantType.CLIENT_CREDENTIALS],
        ),
        secret=SECRET,
    )
    return store


@pytest.fixture(name="deaddrop")
def deaddrop_fixture(
    clients: InMemoryClientStore, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> httpx2.AsyncClient:
    return make_client(make_deaddrop_app(clients))


@pytest.fixture(name="celscale")
def celscale_fixture(
    clients: InMemoryClientStore, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> httpx2.AsyncClient:
    return make_client(make_celscale_app(clients))


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_rest_route_for_token_issued_for_mcp_resource(deaddrop: httpx2.AsyncClient) -> None:
    token = await _client_credentials_token(deaddrop, DEADDROP_MCP)

    response = await deaddrop.get("/api/items", headers=_bearer(token))

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_complete_code_flow_for_secret_post_client_with_extension_redirect(
    deaddrop: httpx2.AsyncClient, issue_code: IssueCode, exchange_code: ExchangeCode
) -> None:
    code, verifier = await issue_code(deaddrop, "chrome-ext", redirect_uri=CHROME_REDIRECT, resource=DEADDROP_API)

    exchanged = await exchange_code(
        deaddrop, code, verifier, "chrome-ext", redirect_uri=CHROME_REDIRECT, client_secret=SECRET
    )
    response = await deaddrop.get("/api/items", headers=_bearer(exchanged.json()["access_token"]))

    assert exchanged.status_code == 200
    assert response.status_code == 200
    assert response.json() == {"client_id": "chrome-ext"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_complete_code_flow_for_public_loopback_client_on_another_port(
    deaddrop: httpx2.AsyncClient, issue_code: IssueCode, exchange_code: ExchangeCode
) -> None:
    redirect = "http://127.0.0.1:9123/callback"
    code, verifier = await issue_code(deaddrop, "cli", redirect_uri=redirect, resource=DEADDROP_API)

    exchanged = await exchange_code(deaddrop, code, verifier, "cli", redirect_uri=redirect)
    response = await deaddrop.get("/api/items", headers=_bearer(exchanged.json()["access_token"]))

    assert exchanged.status_code == 200
    assert response.status_code == 200
    assert response.json() == {"client_id": "cli"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_run_rest_route_with_client_credentials_token(deaddrop: httpx2.AsyncClient) -> None:
    token = await _client_credentials_token(deaddrop, DEADDROP_API)

    response = await deaddrop.get("/api/items", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json() == {"client_id": "machine"}


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "resource"),
    [
        ("/.well-known/oauth-protected-resource/mcp", CELSCALE_MCP),
        ("/.well-known/oauth-protected-resource/api/v1", CELSCALE_API),
    ],
)
async def test_serve_path_inserted_metadata_naming_issuer(
    celscale: httpx2.AsyncClient, path: str, resource: str
) -> None:
    response = await celscale.get(path)

    assert response.status_code == 200
    assert response.json()["resource"] == resource
    assert response.json()["authorization_servers"] == [CELSCALE_ISSUER]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("credential", [VALID_API_KEY, VALID_JWT])
async def test_authenticate_stub_scheme_before_library_guard(celscale: httpx2.AsyncClient, credential: str) -> None:
    response = await celscale.get("/api/v1/items", headers=_bearer(credential))

    assert response.status_code == 200
    assert response.json() == {"scheme": "api-key" if credential == VALID_API_KEY else "jwt"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authenticate_library_token_through_guard_in_chain(celscale: httpx2.AsyncClient) -> None:
    token = await _client_credentials_token(celscale, CELSCALE_API)

    response = await celscale.get("/api/v1/items", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json() == {"scheme": "library"}


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("credential", ["csk_unknown", "not-a-token"])
async def test_refuse_chain_when_no_scheme_accepts_credential(celscale: httpx2.AsyncClient, credential: str) -> None:
    response = await celscale.get("/api/v1/items", headers=_bearer(credential))

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.unit
def test_import_only_exported_names_in_adopter_apps() -> None:
    tree = ast.parse(ADOPTER_APPS.read_text())
    from_modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    plain_imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "fastapi_oauth_server"
        for alias in node.names
    }

    assert not {m for m in from_modules if m and m.startswith("fastapi_oauth_server.")}
    assert not {m for m in plain_imports if m.split(".")[0] == "fastapi_oauth_server"}
    assert imported
    assert imported <= set(fastapi_oauth_server.__all__)
