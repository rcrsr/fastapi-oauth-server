"""Tests for the bearer-token guard returned by ``OAuthServer.require_token``."""

import ast
import inspect
import logging
import re
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Annotated

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials

from fastapi_oauth_server import (
    AccessTokenClaims,
    ClientMetadataConfig,
    ClientRecord,
    ClientStore,
    Endpoint,
    GrantRecord,
    InMemoryClientStore,
    InMemoryGrantStore,
    MetadataResponse,
    OAuthServer,
    crypto,
    stores,
)
from fastapi_oauth_server.bearer import BearerGuard
from fastapi_oauth_server.crypto import encode_jwt, generate_id
from fastapi_oauth_server.models import utc_now

_ISSUER = "https://auth.example.com"
_RESOURCE_A = "https://api.example.com/v1"
_RESOURCE_B = "https://api.example.com/other"
_QUOTED_RESOURCE = 'https://api.example.com/q"uote'
_HS_KEY = "s" * 32
_REDIRECT_URI = "https://app.example.com/cb"
_INVALID_TOKEN_TEXT = "The access token is invalid, expired, or revoked."
_INSUFFICIENT_SCOPE_TEXT = "The access token lacks a required scope."
_SERVER_ERROR_TEXT = "The server encountered an unexpected error."
_MAX_TOKEN_BYTES = 8192
_DOCUMENT_CLIENT_ID = "https://client.example.com/metadata.json"

_CLIENT_METHODS = (
    "get_client",
    "create_client",
    "verify_client_secret",
    "mark_client_claimed",
    "delete_client",
    "grant_types_in_use",
)
_GRANT_METHODS = (
    "get_grant",
    "find_grant",
    "upsert_grant",
    "delete_grant",
    "add_refresh_token",
    "get_refresh_token",
    "mark_refresh_token_used",
)


async def _user() -> str | None:
    return "u1"


class _RecordingServer(OAuthServer):
    """An ``OAuthServer`` that records every ``verify_access_token`` call as (token, resource)."""

    verified: list[tuple[str, str]]

    async def verify_access_token(self, token: str, *, resource: str) -> AccessTokenClaims | None:
        self.verified.append((token, resource))
        return await super().verify_access_token(token, resource=resource)


class _FailingGrantStore(InMemoryGrantStore):
    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        raise RuntimeError("db secret path")


def _spy(store: object, methods: Sequence[str], calls: list[str]) -> None:
    """Record the name of each listed async method of ``store`` in ``calls`` when it is awaited."""
    for name in methods:
        original: Callable[..., Awaitable[object]] = getattr(store, name)

        def make(name: str, original: Callable[..., Awaitable[object]]) -> Callable[..., Awaitable[object]]:
            async def wrapper(*args: object) -> object:
                calls.append(name)
                return await original(*args)

            return wrapper

        setattr(store, name, make(name, original))


class _Env:
    """A server over in-memory stores, an app of guarded routes, and token signing helpers."""

    def __init__(
        self,
        signing_key: "str | rsa.RSAPrivateKey" = _HS_KEY,
        *,
        resources: Sequence[str] = (_RESOURCE_A, _RESOURCE_B),
        protected_resource_metadata: bool = False,
        grants: InMemoryGrantStore | None = None,
        clients: InMemoryClientStore | None = None,
        record_verification: bool = False,
        rate_limit: Callable[[Request, Endpoint], Awaitable[bool]] | None = None,
        client_metadata: ClientMetadataConfig | None = None,
    ) -> None:
        self.clients = clients or InMemoryClientStore()
        self.clients.add(ClientRecord(client_id="c1", redirect_uris=[_REDIRECT_URI]))
        self.grants = grants or InMemoryGrantStore()
        server_cls = _RecordingServer if record_verification else OAuthServer
        self.server = server_cls(
            issuer=_ISSUER,
            resources=resources,
            signing_key=signing_key,
            consent_url="https://app.example.com/consent",
            current_user=_user,
            scopes={"read": "Read", "write": "Write"},
            client_store=self.clients,
            grant_store=self.grants,
            protected_resource_metadata=protected_resource_metadata,
            rate_limit=rate_limit,
            client_metadata=client_metadata,
        )
        if isinstance(self.server, _RecordingServer):
            self.server.verified = []
        self.app = FastAPI()
        self.app.include_router(self.server.router)

    @property
    def verified(self) -> list[tuple[str, str]]:
        assert isinstance(self.server, _RecordingServer)
        return self.server.verified

    def route(
        self,
        path: str,
        *,
        resource: str | None = None,
        scopes: Sequence[str] = (),
        auto_error: bool = True,
    ) -> None:
        """Add a GET route guarded by ``require_token`` that echoes the claims, or null."""
        guard = self.server.require_token(resource=resource, scopes=scopes, auto_error=auto_error)

        async def handler(claims: Annotated[AccessTokenClaims | None, Depends(guard)]) -> dict[str, object]:
            return {"claims": claims}

        self.app.add_api_route(path, handler, methods=["GET"])

    async def sign(
        self,
        *,
        resource: str = _RESOURCE_A,
        scopes: Sequence[str] = ("read", "write"),
        expires_in: int = 3600,
        client_id: str = "c1",
        user_id: str = "u1",
    ) -> str:
        """Create a grant and sign an access token for it with the server's key."""
        grant = await self.grants.upsert_grant(user_id, client_id, resource, list(scopes), {})
        issued_at = int(utc_now().timestamp())
        claims: dict[str, object] = {
            "iss": _ISSUER,
            "sub": user_id,
            "aud": resource,
            "client_id": client_id,
            "scope": " ".join(scopes),
            "jti": generate_id(),
            "iat": issued_at,
            "exp": issued_at + expires_in,
            "grant_id": grant.grant_id,
            "sub_type": "user",
        }
        return encode_jwt(claims, self.server.settings.loaded_key)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _parse_challenge(value: str) -> list[tuple[str, str]]:
    """Parse a single Bearer challenge into (name, unescaped value) pairs, failing on any other grammar."""
    assert value.startswith("Bearer ")
    rest = value[len("Bearer ") :]
    pattern = re.compile(r'([a-z_]+)="((?:[^"\\]|\\.)*)"(?:, |$)')
    params: list[tuple[str, str]] = []
    position = 0
    while position < len(rest):
        match = pattern.match(rest, position)
        assert match is not None, f"not an auth-param list at: {rest[position:]!r}"
        params.append((match[1], re.sub(r"\\(.)", r"\1", match[2])))
        position = match.end()
    return params


def _challenge_of(response: httpx2.Response) -> str:
    values = response.headers.get_list("www-authenticate")
    assert len(values) == 1
    return values[0]


async def _flow_token(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    resource: str = _RESOURCE_A,
) -> str:
    """Mint an access token through the authorize and token endpoints."""
    code, verifier = await issue_code(http, "c1", resource=resource)
    response = await exchange_code(http, code, verifier, "c1")
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.fixture(name="rsa_key", scope="module")
def rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(name="env")
def env_fixture() -> _Env:
    env = _Env()
    env.route("/items", resource=_RESOURCE_A)
    return env


# --- guard success, provenance, and signature ---


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_runs_route_with_audience_claim_for_flow_issued_token(
    env: _Env,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    http = make_client(env.app)
    token = await _flow_token(http, issue_code, exchange_code)

    response = await http.get("/items", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json()["claims"]["aud"] == _RESOURCE_A


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_runs_route_when_token_holds_every_route_scope(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    env.route("/rw", resource=_RESOURCE_A, scopes=["read", "write"])
    token = await env.sign(scopes=("write", "extra", "read"))

    response = await make_client(env.app).get("/rw", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json()["claims"]["scope"] == "write extra read"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_runs_route_without_scopes_for_token_with_empty_scope(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    token = await env.sign(scopes=())

    response = await make_client(env.app).get("/items", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json()["claims"]["scope"] == ""


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_verifies_rs256_token_through_bound_verify_only(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    env = _Env(rsa_key, record_verification=True)
    http = make_client(env.app)
    token = await _flow_token(http, issue_code, exchange_code)
    constructed: list[str] = []
    for owner, name in (
        (crypto, "load_signing_key"),
        (stores.InMemoryClientStore, "__init__"),
        (stores.InMemoryGrantStore, "__init__"),
        (stores.InMemoryEphemeralStore, "__init__"),
    ):
        original = getattr(owner, name)

        def make(label: str, original: Callable[..., object]) -> Callable[..., object]:
            def counting(*args: object, **kwargs: object) -> object:
                constructed.append(label)
                return original(*args, **kwargs)

            return counting

        monkeypatch.setattr(owner, name, make(name, original))
    env.route("/items", resource=_RESOURCE_A)

    response = await http.get("/items", headers=_bearer(token))

    assert response.status_code == 200
    assert env.verified == [(token, _RESOURCE_A)]
    assert constructed == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic dTpw"}, {"Authorization": "Bearer garbage"}],
    ids=["no-header", "non-bearer-scheme", "failing-token"],
)
async def test_require_token_without_auto_error_yields_none_and_no_401(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient], headers: dict[str, str]
) -> None:
    env.route("/soft", resource=_RESOURCE_A, auto_error=False)

    response = await make_client(env.app).get("/soft", headers=headers)

    assert response.status_code == 200
    assert response.json() == {"claims": None}


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "detail"),
    [
        ({}, "Not authenticated"),
        ({"Authorization": "Basic dTpw"}, "Not authenticated"),
        ({"Authorization": "Bearer garbage"}, _INVALID_TOKEN_TEXT),
    ],
    ids=["no-header", "non-bearer-scheme", "failing-token"],
)
async def test_require_token_with_auto_error_answers_401_for_the_same_requests(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient], headers: dict[str, str], detail: str
) -> None:
    response = await make_client(env.app).get("/items", headers=headers)

    assert response.status_code == 401
    assert response.json() == {"detail": detail}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_after_api_key_scheme_authenticates_library_token(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    soft = env.server.require_token(resource=_RESOURCE_A, auto_error=False)

    async def identity(request: Request, claims: Annotated[AccessTokenClaims | None, Depends(soft)]) -> str:
        if request.headers.get("x-api-key") == "key-1":
            return "api-key"
        if claims is not None:
            return f"library:{claims['sub']}"
        raise HTTPException(401, detail="Not authenticated")

    async def handler(who: Annotated[str, Depends(identity)]) -> dict[str, str]:
        return {"who": who}

    env.app.add_api_route("/either", handler, methods=["GET"])
    http = make_client(env.app)
    token = await env.sign()

    by_key = await http.get("/either", headers={"x-api-key": "key-1"})
    by_token = await http.get("/either", headers=_bearer(token))
    by_nothing = await http.get("/either")

    assert by_key.json() == {"who": "api-key"}
    assert by_token.json() == {"who": "library:u1"}
    assert by_nothing.status_code == 401


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_makes_at_most_one_grant_and_client_read_and_no_fetch_per_request(
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    fetched: list[str] = []

    async def fetch(url: str, address: str) -> MetadataResponse:
        fetched.append(url)
        return MetadataResponse(status_code=404, body=b"")

    env = _Env(client_metadata=ClientMetadataConfig(fetch=fetch))
    env.route("/rw", resource=_RESOURCE_A, scopes=["read", "write"])
    valid = await env.sign(user_id="valid")
    revoked = await env.sign(user_id="revoked")
    revoked_grant = await env.grants.find_grant("revoked", "c1", _RESOURCE_A)
    assert revoked_grant is not None
    await env.grants.delete_grant(revoked_grant.grant_id)
    insufficient = await env.sign(scopes=("read",), user_id="insufficient")
    unstored_document_client = await env.sign(client_id=_DOCUMENT_CLIENT_ID, user_id="document")
    http = make_client(env.app)
    client_calls: list[str] = []
    grant_calls: list[str] = []
    _spy(env.clients, _CLIENT_METHODS, client_calls)
    _spy(env.grants, _GRANT_METHODS, grant_calls)

    statuses = []
    for token in (valid, revoked, insufficient, unstored_document_client):
        client_calls.clear()
        grant_calls.clear()
        response = await http.get("/rw", headers=_bearer(token))
        statuses.append(response.status_code)
        assert len(grant_calls) <= 1
        assert set(grant_calls) <= {"get_grant"}
        assert len(client_calls) <= 1
        assert set(client_calls) <= {"get_client"}
    assert fetched == []
    assert statuses == [200, 401, 403, 200]


# --- provenance of verification ---


@pytest.mark.unit
def test_bearer_module_imports_only_constants_errors_and_models_from_the_package() -> None:
    source = Path(inspect.getfile(BearerGuard)).read_text()
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)

    package_imports = {name for name in imported if name.split(".")[0] == "fastapi_oauth_server"}

    assert package_imports <= {
        "fastapi_oauth_server.constants",
        "fastapi_oauth_server.errors",
        "fastapi_oauth_server.models",
    }
    assert package_imports


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scheme_header", "scopes", "calls", "status"),
    [
        ("valid", ["read"], 1, 200),
        ("garbage", ["read"], 1, 401),
        ("lacking", ["admin"], 1, 403),
        ("none", ["read"], 0, 401),
        ("basic", [], 0, 401),
    ],
)
async def test_require_token_calls_bound_verify_once_per_presented_bearer_token(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], scheme_header: str, scopes: list[str], calls: int, status: int
) -> None:
    env = _Env(record_verification=True)
    env.route("/guarded", resource=_RESOURCE_A, scopes=scopes)
    token = await env.sign(scopes=("read",))
    headers = {
        "valid": _bearer(token),
        "garbage": _bearer("garbage"),
        "lacking": _bearer(token),
        "none": {},
        "basic": {"Authorization": "Basic dTpw"},
    }[scheme_header]

    response = await make_client(env.app).get("/guarded", headers=headers)

    assert response.status_code == status
    assert len(env.verified) == calls
    assert all(resource == _RESOURCE_A for _, resource in env.verified)
    if calls:
        assert env.verified[0][0] == headers["Authorization"].removeprefix("Bearer ")


@pytest.mark.unit
def test_require_token_signature_has_keyword_only_defaulted_parameters() -> None:
    parameters = inspect.signature(OAuthServer.require_token).parameters
    init_parameters = inspect.signature(OAuthServer.__init__).parameters

    for name in ("resource", "scopes", "auto_error"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
        assert parameters[name].default is not inspect.Parameter.empty
    assert init_parameters["protected_resource_metadata"].kind is inspect.Parameter.KEYWORD_ONLY
    assert init_parameters["protected_resource_metadata"].default is False
    assert list(inspect.signature(ClientStore.grant_types_in_use).parameters) == ["self"]


# --- challenge, errors, and header edges ---


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("switch", [False, True])
async def test_require_token_challenge_for_missing_credentials_names_realm_and_optionally_metadata(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], switch: bool
) -> None:
    env = _Env(protected_resource_metadata=switch)
    env.route("/items", resource=_RESOURCE_A)

    response = await make_client(env.app).get("/items")

    expected = f'Bearer realm="{_RESOURCE_A}"'
    if switch:
        url = env.server.settings.resource_metadata_urls[_RESOURCE_A]
        expected += f', resource_metadata="{url}"'
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == expected
    assert "error" not in response.headers["www-authenticate"].replace("error_description", "")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_challenge_carries_metadata_url_of_the_guarded_resource(
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    env = _Env(protected_resource_metadata=True)
    env.route("/other", resource=_RESOURCE_B)
    env.route("/items", resource=_RESOURCE_A)

    response = await make_client(env.app).get("/items")

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 401
    assert params["resource_metadata"] == env.server.settings.resource_metadata_urls[_RESOURCE_A]
    assert params["resource_metadata"] != env.server.settings.resource_metadata_urls[_RESOURCE_B]


async def _tampered(env: _Env) -> str:
    token = await env.sign()
    head, payload, signature = token.split(".")
    return f"{head}.{payload}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "use_rsa"),
    [
        ("tampered", False),
        ("other_resource", False),
        ("other_resource", True),
        ("revoked", False),
        ("expired", False),
        ("disabled_client", False),
    ],
    ids=["tampered", "other-resource-hs256", "other-resource-rs256", "revoked", "expired", "disabled-client"],
)
async def test_require_token_answers_invalid_token_401_for_unacceptable_tokens(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], rsa_key: rsa.RSAPrivateKey, case: str, use_rsa: bool
) -> None:
    env = _Env(rsa_key if use_rsa else _HS_KEY)
    env.route("/items", resource=_RESOURCE_A)
    if case == "tampered":
        token = await _tampered(env)
    elif case == "other_resource":
        token = await env.sign(resource=_RESOURCE_B)
    elif case == "expired":
        token = await env.sign(expires_in=-10)
    else:
        token = await env.sign()
        if case == "revoked":
            grant = await env.grants.find_grant("u1", "c1", _RESOURCE_A)
            assert grant is not None
            await env.grants.delete_grant(grant.grant_id)
        else:
            env.clients.add(ClientRecord(client_id="c1", redirect_uris=[_REDIRECT_URI], disabled=True))

    response = await make_client(env.app).get("/items", headers=_bearer(token))

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 401
    assert response.json() == {"detail": _INVALID_TOKEN_TEXT}
    assert params["error"] == "invalid_token"
    assert params["error_description"] == _INVALID_TOKEN_TEXT


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("auto_error", [True, False])
async def test_require_token_answers_403_insufficient_scope_listing_route_scopes(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], auto_error: bool
) -> None:
    env = _Env()
    env.route("/rw", resource=_RESOURCE_A, scopes=["read", "write"], auto_error=auto_error)
    token = await env.sign(scopes=("read",))

    response = await make_client(env.app).get("/rw", headers=_bearer(token))

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 403
    assert response.json() == {"detail": _INSUFFICIENT_SCOPE_TEXT}
    assert params["error"] == "insufficient_scope"
    assert params["error_description"] == _INSUFFICIENT_SCOPE_TEXT
    assert params["scope"] == "read write"


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("auto_error", [True, False])
async def test_require_token_answers_fixed_500_without_challenge_and_logs_store_error(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], caplog: pytest.LogCaptureFixture, auto_error: bool
) -> None:
    env = _Env(grants=_FailingGrantStore())
    env.route("/items", resource=_RESOURCE_A, auto_error=auto_error)
    token = await env.sign()

    with caplog.at_level(logging.ERROR):
        response = await make_client(env.app).get("/items", headers=_bearer(token))

    assert response.status_code == 500
    assert response.json() == {"detail": _SERVER_ERROR_TEXT}
    assert "db secret path" not in response.text
    assert "www-authenticate" not in response.headers
    assert "db secret path" in caplog.text


@pytest.mark.unit
@pytest.mark.parametrize(
    ("declare", "argument"),
    [
        (lambda server: server.require_token(resource=None), "resource"),
        (lambda server: server.require_token(resource="https://unknown.example.com"), "resource"),
        (lambda server: server.require_token(resource=_RESOURCE_A, scopes="read"), "scopes"),
        (lambda server: server.require_token(resource=_RESOURCE_A, scopes=["bad scope"]), "scopes"),
    ],
    ids=["resource-required", "resource-unconfigured", "scopes-string", "scope-invalid-token"],
)
def test_require_token_raises_value_error_naming_the_argument(
    declare: Callable[[OAuthServer], object], argument: str
) -> None:
    server = _Env().server

    with pytest.raises(ValueError, match=argument):
        declare(server)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_accepts_lowercase_bearer_scheme(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    token = await env.sign()

    response = await make_client(env.app).get("/items", headers={"Authorization": f"bearer {token}"})

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["Bearer", "Basic dTpw"], ids=["empty-credentials", "basic-scheme"])
async def test_require_token_treats_empty_or_non_bearer_credentials_as_missing(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient], header: str
) -> None:
    response = await make_client(env.app).get("/items", headers={"Authorization": header})

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}
    assert "error" not in params


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_refuses_oversized_token_without_store_read(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    calls: list[str] = []
    _spy(env.clients, _CLIENT_METHODS, calls)
    _spy(env.grants, _GRANT_METHODS, calls)

    response = await make_client(env.app).get("/items", headers=_bearer("a" * (_MAX_TOKEN_BYTES + 1)))

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 401
    assert params["error"] == "invalid_token"
    assert calls == []


@pytest.mark.unit
@pytest.mark.asyncio
async def test_require_token_refuses_non_ascii_token_without_store_read() -> None:
    env = _Env()
    calls: list[str] = []
    _spy(env.clients, _CLIENT_METHODS, calls)
    _spy(env.grants, _GRANT_METHODS, calls)
    guard = env.server.require_token(resource=_RESOURCE_A)

    with pytest.raises(HTTPException) as raised:
        await guard(HTTPAuthorizationCredentials(scheme="Bearer", credentials="tökén"))

    assert raised.value.status_code == 401
    assert raised.value.headers is not None
    assert 'error="invalid_token"' in raised.value.headers["WWW-Authenticate"]
    assert calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_refuses_non_ascii_bearer_header_bytes_without_store_read(
    env: _Env, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    calls: list[str] = []
    _spy(env.clients, _CLIENT_METHODS, calls)
    _spy(env.grants, _GRANT_METHODS, calls)

    response = await make_client(env.app).get(
        "/items", headers={"Authorization": "Bearer t\xc3\xb6k\xc3\xa9n".encode("latin-1")}
    )

    params = dict(_parse_challenge(_challenge_of(response)))
    assert response.status_code == 401
    assert params["error"] == "invalid_token"
    assert calls == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("switch", [False, True])
@pytest.mark.parametrize("case", ["no-header", "empty-bearer", "basic", "failed-verification", "missing-scope"])
async def test_require_token_challenge_is_one_well_formed_bearer_challenge(
    make_client: Callable[[FastAPI], httpx2.AsyncClient], case: str, switch: bool
) -> None:
    env = _Env(resources=(_RESOURCE_A, _QUOTED_RESOURCE), protected_resource_metadata=switch)
    env.route("/quoted", resource=_QUOTED_RESOURCE, scopes=["read", "write"])
    headers = {
        "no-header": {},
        "empty-bearer": {"Authorization": "Bearer"},
        "basic": {"Authorization": "Basic dTpw"},
        "failed-verification": _bearer("garbage"),
        "missing-scope": _bearer(await env.sign(resource=_QUOTED_RESOURCE, scopes=("read",))),
    }[case]

    response = await make_client(env.app).get("/quoted", headers=headers)

    raw = _challenge_of(response)
    params = _parse_challenge(raw)
    names = [name for name, _ in params]
    assert response.status_code == (403 if case == "missing-scope" else 401)
    assert names[0] == "realm"
    assert len(names) == len(set(names))
    assert dict(params)["realm"] == _QUOTED_RESOURCE
    assert 'q\\"uote' in raw
    assert ("resource_metadata" in names) is switch
    assert ("error" in names) is (case in ("failed-verification", "missing-scope"))
    if switch:
        assert dict(params)["resource_metadata"] == env.server.settings.resource_metadata_urls[_QUOTED_RESOURCE]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_bearer_guard_escapes_quote_and_backslash_in_challenge_values() -> None:
    async def verify(token: str) -> AccessTokenClaims | None:
        return None

    guard = BearerGuard(
        verify=verify,
        resource='https://x.example/a"b\\c',
        scopes=(),
        auto_error=True,
        resource_metadata_url=None,
    )

    with pytest.raises(HTTPException) as raised:
        await guard(None)

    assert raised.value.headers == {"WWW-Authenticate": 'Bearer realm="https://x.example/a\\"b\\\\c"'}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_require_token_never_runs_the_rate_limit_hook(
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[Endpoint] = []

    async def rate_limit(request: Request, endpoint: Endpoint) -> bool:
        seen.append(endpoint)
        return True

    env = _Env(rate_limit=rate_limit)
    env.route("/items", resource=_RESOURCE_A)
    http = make_client(env.app)
    token = await env.sign()

    ok = await http.get("/items", headers=_bearer(token))
    denied = await http.get("/items")
    assert seen == []
    metadata = await http.get(env.server.settings.metadata_paths[0])

    assert ok.status_code == 200
    assert denied.status_code == 401
    assert metadata.status_code == 200
    assert seen == [Endpoint.METADATA]
