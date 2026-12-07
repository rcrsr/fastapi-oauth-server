"""Tests for the runnable example applications."""

import ast
import importlib.util
import re
import sys
from collections.abc import AsyncGenerator
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
import pytest
import pytest_asyncio
from fastapi import FastAPI

import fastapi_oauth_server

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "rest_api.py"
CLIENT_SECRET = "reporting-client-secret-value"


@pytest.fixture(name="example_app")
def example_app_fixture(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv("REST_API_CLIENT_SECRET", CLIENT_SECRET)
    monkeypatch.setenv("REST_API_SIGNING_KEY", "k" * 48)
    monkeypatch.setitem(sys.modules, "fastapi_mcp_router", None)
    spec = importlib.util.spec_from_file_location("rest_api_example", EXAMPLE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert isinstance(module.app, FastAPI)
    return module.app


@pytest_asyncio.fixture(name="http")
async def http_fixture(example_app: FastAPI) -> AsyncGenerator[httpx2.AsyncClient]:
    transport = httpx2.ASGITransport(app=example_app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://auth.example.com") as client:
        yield client


async def _token(http: httpx2.AsyncClient, scope: str | None = None) -> str:
    form = {"grant_type": "client_credentials", "client_id": "reporting-service", "client_secret": CLIENT_SECRET}
    if scope is not None:
        form["scope"] = scope
    response = await http.post("/oauth/token", data=form)
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.mark.integration
@pytest.mark.asyncio
async def test_run_guarded_route_with_client_credentials_token(http: httpx2.AsyncClient) -> None:
    token = await _token(http)

    response = await http.post("/items", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {"created_by": "reporting-service"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_public_route_without_token(http: httpx2.AsyncClient) -> None:
    response = await http.get("/health")

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_guarded_route_without_token(http: httpx2.AsyncClient) -> None:
    response = await http.post("/items")

    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer")
    assert 'error="invalid_token"' not in challenge


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_guarded_route_with_rejected_token(http: httpx2.AsyncClient) -> None:
    response = await http.post("/items", headers={"Authorization": "Bearer not-a-token"})

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_follow_challenge_metadata_url_to_resource_document(http: httpx2.AsyncClient) -> None:
    denied = await http.post("/items")
    match = re.search(r'resource_metadata="([^"]+)"', denied.headers["www-authenticate"])
    assert match is not None

    document = await http.get(urlsplit(match.group(1)).path)

    assert document.status_code == 200
    assert document.json()["authorization_servers"] == ["https://auth.example.com"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_guarded_route_for_token_lacking_scope(http: httpx2.AsyncClient) -> None:
    token = await _token(http, scope="read")

    response = await http.post("/items", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]


@pytest.mark.unit
def test_import_only_exported_names_in_example() -> None:
    tree = ast.parse(EXAMPLE.read_text())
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


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_metadata_without_authorization_endpoint(http: httpx2.AsyncClient) -> None:
    metadata = await http.get("/.well-known/oauth-authorization-server")
    authorize = await http.get("/oauth/authorize")

    assert metadata.status_code == 200
    assert "authorization_endpoint" not in metadata.json()
    assert authorize.status_code == 404
