"""Tests for the runnable example applications."""

import ast
import base64
import hashlib
import importlib.util
import re
import secrets
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable
from pathlib import Path
from types import ModuleType
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
import pytest_asyncio
from fastapi import FastAPI

import fastapi_oauth_server

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
REST_API_EXAMPLE = EXAMPLES_DIR / "rest_api.py"
CONSENT_PAGE_EXAMPLE = EXAMPLES_DIR / "consent_page.py"
CLIENT_SECRET = "reporting-client-secret-value"
ISSUER = "http://localhost:8000"
RESOURCE = f"{ISSUER}/mcp"
CALLBACK = "http://127.0.0.1:9999/callback"


def _load_example(path: Path, module_name: str, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setitem(sys.modules, "fastapi_mcp_router", None)
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(name="example_app")
def example_app_fixture(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv("REST_API_CLIENT_SECRET", CLIENT_SECRET)
    monkeypatch.setenv("REST_API_SIGNING_KEY", "k" * 48)
    module = _load_example(REST_API_EXAMPLE, "rest_api_example", monkeypatch)
    assert isinstance(module.app, FastAPI)
    return module.app


@pytest.fixture(name="consent_page")
def consent_page_fixture(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setenv("CONSENT_PAGE_SIGNING_KEY", "c" * 48)
    return _load_example(CONSENT_PAGE_EXAMPLE, "consent_page_example", monkeypatch)


@pytest_asyncio.fixture(name="consent_http")
async def consent_http_fixture(consent_page: ModuleType) -> AsyncGenerator[httpx2.AsyncClient]:
    transport = httpx2.ASGITransport(app=consent_page.app)
    async with httpx2.AsyncClient(transport=transport, base_url=ISSUER) as client:
        yield client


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
@pytest.mark.parametrize("example", [REST_API_EXAMPLE, CONSENT_PAGE_EXAMPLE], ids=lambda path: path.stem)
def test_import_only_exported_names_in_example(example: Path) -> None:
    tree = ast.parse(example.read_text())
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


async def _register_and_authorize(http: httpx2.AsyncClient) -> tuple[str, str, str]:
    """Register a public client and start an S256 authorization; return (client_id, request_id, verifier)."""
    registered = await http.post(
        "/oauth/register",
        json={"redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none", "client_name": "Demo App"},
    )
    assert registered.status_code == 201, registered.text
    client_id = str(registered.json()["client_id"])
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    started = await http.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CALLBACK,
            "state": "st",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": RESOURCE,
            "scope": "read",
        },
    )
    assert started.status_code == 302, started.text
    location = started.headers["location"]
    assert location.startswith(f"{ISSUER}/consent?request_id=")
    return client_id, parse_qs(urlsplit(location).query)["request_id"][0], verifier


@pytest.mark.integration
@pytest.mark.asyncio
async def test_complete_code_flow_through_consent_page(
    consent_http: httpx2.AsyncClient,
    consent_page: ModuleType,
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    client_id, request_id, verifier = await _register_and_authorize(consent_http)

    page = await consent_http.get(f"/consent?request_id={request_id}")
    anonymous = await consent_http.get(f"/oauth/authorize/requests/{request_id}")
    login = await consent_http.post("/login", json={"user": "alice"})
    details = await consent_http.get(f"/oauth/authorize/requests/{request_id}")
    decision = await consent_http.post(
        "/oauth/authorize/decision", json={"request_id": request_id, "approved": True, "scopes": ["read"]}
    )

    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert f"{ISSUER}/oauth/authorize/requests/" in page.text
    assert f"{ISSUER}/oauth/authorize/decision" in page.text
    assert anonymous.status_code == 401
    assert anonymous.json()["error"] == "login_required"
    assert login.status_code == 204
    assert details.status_code == 200
    assert details.json()["client_name"] == "Demo App"
    assert decision.status_code == 200, decision.text
    redirect_url = decision.json()["redirect_url"]
    assert redirect_url.startswith(CALLBACK)
    query = parse_qs(urlsplit(redirect_url).query)
    assert query["state"] == ["st"]
    assert query["iss"] == [ISSUER]
    exchanged = await exchange_code(
        consent_http, query["code"][0], verifier, client_id=client_id, redirect_uri=CALLBACK
    )
    assert exchanged.status_code == 200, exchanged.text
    claims = await consent_page.oauth.verify_access_token(exchanged.json()["access_token"], resource=RESOURCE)
    assert claims is not None
    assert claims["sub"] == "alice"
    assert claims["sub_type"] == "user"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_set_session_cookie_httponly_samesite_lax(consent_http: httpx2.AsyncClient) -> None:
    response = await consent_http.post("/login", json={"user": "alice"})

    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=lax" in cookie
    assert "secure" not in cookie


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_consent_page_from_configured_issuer_without_reflection(
    consent_http: httpx2.AsyncClient,
) -> None:
    response = await consent_http.get("/consent?request_id=%3Cscript%3Ex", headers={"Host": "evil.example"})
    other = await consent_http.get("/consent?request_id=other", headers={"Host": "other.example"})

    assert response.status_code == 200
    assert ISSUER in response.text
    assert response.content == other.content


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_consent_page_with_framing_and_cache_protection(consent_http: httpx2.AsyncClient) -> None:
    response = await consent_http.get("/consent")

    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_login_without_user(consent_http: httpx2.AsyncClient) -> None:
    empty = await consent_http.post("/login", json={"user": ""})
    form = await consent_http.post("/login", data={"user": "alice"})

    assert empty.status_code == 422
    assert form.status_code == 422


@pytest.mark.integration
@pytest.mark.asyncio
async def test_return_access_denied_redirect_on_denial(consent_http: httpx2.AsyncClient) -> None:
    _, request_id, _ = await _register_and_authorize(consent_http)
    await consent_http.post("/login", json={"user": "alice"})
    details = await consent_http.get(f"/oauth/authorize/requests/{request_id}")
    assert details.status_code == 200, details.text

    decision = await consent_http.post("/oauth/authorize/decision", json={"request_id": request_id, "approved": False})

    assert decision.status_code == 200, decision.text
    query = parse_qs(urlsplit(decision.json()["redirect_url"]).query)
    assert query["error"] == ["access_denied"]
    assert "code" not in query
