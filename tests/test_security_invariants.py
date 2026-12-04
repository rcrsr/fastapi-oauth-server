"""Security invariants: wire constants, error formats, log and store contents, provenance, and structure."""

import ast
import base64
import dataclasses
import hashlib
import html
import inspect
import json
import logging
import re
import sys
from collections.abc import Awaitable, Callable, MutableMapping
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Unpack, cast
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import FastAPI

import fastapi_oauth_server
from fastapi_oauth_server import (
    AuthMethod,
    ClientMetadataConfig,
    ClientRecord,
    Endpoint,
    ErrorCode,
    GrantType,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    LifetimeConfig,
    MetadataResponse,
    OAuthServer,
    config,
    crypto,
    stores,
)
from fastapi_oauth_server.crypto import hash_token
from fastapi_oauth_server.errors import (
    ERROR_DESCRIPTIONS,
    OAuthError,
    error_body,
    error_page,
    error_response,
)
from fastapi_oauth_server.stores import code_key
from tests.conftest import ServerKwargs, SpyGrantStore, header_user


@pytest.mark.unit
def test_grant_type_values_match_wire_strings() -> None:
    assert [m.value for m in GrantType] == ["authorization_code", "refresh_token"]


@pytest.mark.unit
def test_auth_method_values_match_wire_strings() -> None:
    assert [m.value for m in AuthMethod] == ["none", "client_secret_post", "client_secret_basic"]


@pytest.mark.unit
def test_error_code_values_match_wire_strings() -> None:
    assert [m.value for m in ErrorCode] == [
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "access_denied",
        "unsupported_response_type",
        "server_error",
        "temporarily_unavailable",
        "invalid_target",
        "invalid_redirect_uri",
        "invalid_client_metadata",
        "login_required",
    ]


@pytest.mark.unit
def test_endpoint_values_match_wire_strings() -> None:
    assert [m.value for m in Endpoint] == [
        "metadata",
        "authorize",
        "consent",
        "token",
        "register",
        "revoke",
        "jwks",
    ]


@pytest.mark.unit
@pytest.mark.parametrize("enum_class", [GrantType, AuthMethod, ErrorCode, Endpoint])
def test_constant_enums_are_str_enums_whose_members_equal_their_wire_strings(enum_class: type[StrEnum]) -> None:
    assert issubclass(enum_class, StrEnum)
    assert all(member == member.value and isinstance(member, str) for member in enum_class)


@pytest.mark.unit
def test_enum_members_equal_plain_strings() -> None:
    assert ErrorCode.INVALID_GRANT == "invalid_grant"
    assert GrantType.REFRESH_TOKEN == "refresh_token"


@pytest.mark.unit
@pytest.mark.parametrize("code", list(ErrorCode))
def test_build_error_body_has_exact_keys_for_every_code(code: ErrorCode) -> None:
    body = error_body(code)

    assert set(body) == {"error", "error_description"}
    assert body["error"] == code.value
    assert body["error_description"] == ERROR_DESCRIPTIONS[code]
    assert body["error_description"]


@pytest.mark.unit
def test_define_description_for_every_error_code() -> None:
    assert set(ERROR_DESCRIPTIONS) == set(ErrorCode)


@pytest.mark.unit
def test_build_server_error_body_uses_fixed_text() -> None:
    body = error_body(ErrorCode.SERVER_ERROR)

    assert body == {
        "error": "server_error",
        "error_description": "The server encountered an unexpected error.",
    }


@pytest.mark.unit
def test_build_error_response_sets_status_and_no_store() -> None:
    error = OAuthError(ErrorCode.INVALID_CLIENT, 401, {"WWW-Authenticate": "Basic"})

    response = error_response(error)

    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["www-authenticate"] == "Basic"
    assert json.loads(bytes(response.body)) == error_body(ErrorCode.INVALID_CLIENT)


@pytest.mark.unit
def test_build_error_response_replaces_lowercase_cache_control_without_duplicating() -> None:
    error = OAuthError(ErrorCode.INVALID_CLIENT, 401, {"cache-control": "public"})

    response = error_response(error)

    assert response.headers.getlist("cache-control") == ["no-store"]


@pytest.mark.unit
def test_error_descriptions_are_read_only() -> None:
    mutable = cast(MutableMapping[ErrorCode, str], ERROR_DESCRIPTIONS)

    with pytest.raises(TypeError):
        mutable[ErrorCode.INVALID_REQUEST] = "changed"


@pytest.mark.unit
def test_create_oauth_error_defaults_to_400_without_headers() -> None:
    error = OAuthError(ErrorCode.INVALID_REQUEST)

    assert error.status_code == 400
    assert error.headers == {}
    assert error.code is ErrorCode.INVALID_REQUEST


@pytest.mark.unit
def test_build_error_page_has_required_headers() -> None:
    response = error_page(ErrorCode.INVALID_REDIRECT_URI)

    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == "default-src 'none'"


@pytest.mark.unit
def test_build_error_page_accepts_other_status_and_code() -> None:
    response = error_page(ErrorCode.TEMPORARILY_UNAVAILABLE, 429)

    assert response.status_code == 429
    assert b"temporarily_unavailable" in bytes(response.body)


@pytest.mark.unit
@pytest.mark.parametrize("code", list(ErrorCode))
def test_build_error_page_contains_only_fixed_text(code: ErrorCode) -> None:
    body = bytes(error_page(code).body).decode()

    assert code.value in body
    assert html.escape(ERROR_DESCRIPTIONS[code]) in body
    assert "<script" not in body


# --- Shared scenario: a server with spies, and a run through every flow and failure path ---

_ISSUER = "https://auth.example.com"
_RESOURCE = "https://api.example.com/mcp"
_REDIRECT = "https://app.example.com/cb"
_TOKEN = "/oauth/token"
_REGISTER = "/oauth/register"
_REVOKE = "/oauth/revoke"
_METADATA = "/.well-known/oauth-authorization-server"
_SIGNING_KEY = "signing-key-material-" + "k" * 16
_CLIENT_SECRET = "preregistered-client-secret-value"
_WRONG_SECRET = "wrong-client-secret-value"
_WRONG_VERIFIER = "w" * 43
_INTERNAL_TEXT = "internal-failure-text-that-must-stay-server-side"
_FORM = {"content-type": "application/x-www-form-urlencoded"}
_PACKAGE_DIR = Path(fastapi_oauth_server.__file__).parent


class _SpyClientStore(InMemoryClientStore):
    """Records every secret check and every client record that reaches the store."""

    def __init__(self) -> None:
        super().__init__()
        self.secret_checks: list[tuple[str, str, bool]] = []
        self.created: list[ClientRecord] = []
        self.secrets_passed: dict[str, str] = {}

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        self.created.append(client)
        if secret is not None:
            self.secrets_passed[client.client_id] = secret
        await super().create_client(client, secret)

    async def verify_client_secret(self, client_id: str, secret: str) -> bool:
        result = await super().verify_client_secret(client_id, secret)
        self.secret_checks.append((client_id, secret, result))
        return result


class _SpyEphemeralStore(InMemoryEphemeralStore):
    """Records every key and value the library writes."""

    def __init__(self) -> None:
        super().__init__()
        self.written: list[tuple[str, str]] = []

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        self.written.append((key, value))
        await super().set(key, value, ttl)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        self.written.append((key, value))
        return await super().set_if_absent(key, value, ttl)


class _RateLimit:
    """Records the endpoint of every call; can be told to raise or to refuse."""

    def __init__(self) -> None:
        self.seen: list[Endpoint] = []
        self.fail = False
        self.refuse = False

    async def __call__(self, request: object, endpoint: Endpoint) -> bool:
        self.seen.append(endpoint)
        if self.fail:
            raise RuntimeError(_INTERNAL_TEXT)
        return not self.refuse


class _GrantHook:
    """Returns one extra claim and records its arguments."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ClientRecord, list[str], str]] = []

    async def __call__(
        self, user_id: str, client: ClientRecord, scopes: list[str], resource: str
    ) -> dict[str, object] | None:
        self.calls.append((user_id, client, list(scopes), resource))
        return {"tenant": "t1"}


class _Env:
    """A running server with the spy stores and rate-limit hook it was built with, and an HTTP client.

    The spies are the defaults ``build_env`` installs; a store or hook passed as an override replaces
    the installed one but not the spy kept here.
    """

    def __init__(
        self,
        server: OAuthServer,
        http: httpx2.AsyncClient,
        signing_key: str | bytes | RSAPrivateKey,
        clients: _SpyClientStore,
        grants: SpyGrantStore,
        ephemeral: _SpyEphemeralStore,
        rate_limit: _RateLimit,
    ) -> None:
        self.server = server
        self.http = http
        self.signing_key = signing_key
        self.clients = clients
        self.grants = grants
        self.ephemeral = ephemeral
        self.rate_limit = rate_limit


@pytest.fixture(name="build_env")
def build_env_fixture(make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> Callable[..., _Env]:
    def build(signing_key: str | bytes | RSAPrivateKey = _SIGNING_KEY, **overrides: Unpack[ServerKwargs]) -> _Env:
        clients = _SpyClientStore()
        clients.add(ClientRecord(client_id="c1", redirect_uris=[_REDIRECT]))
        clients.add(
            ClientRecord(
                client_id="conf", redirect_uris=[_REDIRECT], token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST
            ),
            _CLIENT_SECRET,
        )
        clients.add(
            ClientRecord(client_id="noref", redirect_uris=[_REDIRECT], grant_types=[GrantType.AUTHORIZATION_CODE])
        )
        grants = SpyGrantStore()
        ephemeral = _SpyEphemeralStore()
        rate_limit = _RateLimit()
        arguments: ServerKwargs = {
            "issuer": _ISSUER,
            "resources": [_RESOURCE],
            "signing_key": signing_key,
            "consent_url": "https://app.example.com/consent",
            "current_user": header_user,
            "scopes": {"read": "Read", "write": "Write"},
            "client_store": clients,
            "grant_store": grants,
            "ephemeral_store": ephemeral,
            "rate_limit": rate_limit,
            "on_grant": _GrantHook(),
            **overrides,
        }
        server = OAuthServer(**arguments)
        app = FastAPI()
        app.include_router(server.router)
        return _Env(server, make_client(app), signing_key, clients, grants, ephemeral, rate_limit)

    return build


@pytest.fixture(name="env")
def env_fixture(build_env: Callable[..., _Env]) -> _Env:
    return build_env()


def _basic(client_id: str, secret: str) -> dict[str, str]:
    return {"authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}


async def _register(env: _Env, found: dict[str, str], label: str, body: dict[str, object]) -> httpx2.Response:
    raw = json.dumps(body)
    found[f"{label} registration body"] = raw
    return await env.http.post(_REGISTER, content=raw, headers={"content-type": "application/json"})


def _note_tokens(found: dict[str, str], label: str, tokens: dict[str, object]) -> None:
    found[f"{label} access token"] = str(tokens["access_token"])
    found[f"{label} refresh token"] = str(tokens["refresh_token"])


async def _confidential_dynamic_flow(
    env: _Env, found: dict[str, str], issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> None:
    """Register a confidential client, then code exchange, refresh, verify, and revoke with Basic credentials."""
    registered = (
        await _register(
            env,
            found,
            "dynamic",
            {
                "redirect_uris": [_REDIRECT],
                "client_name": "Registration-Body-Marker-Name",
                "token_endpoint_auth_method": "client_secret_basic",
            },
        )
    ).json()
    client_id, secret = registered["client_id"], registered["client_secret"]
    found["dynamic client secret"] = secret
    found["registration marker"] = "Registration-Body-Marker-Name"
    code, verifier = await issue_code(env.http, client_id)
    found["dynamic code"], found["dynamic verifier"] = code, verifier
    auth = _basic(client_id, secret)
    found["dynamic basic credential"] = auth["authorization"].removeprefix("Basic ")
    form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier, "redirect_uri": _REDIRECT}
    tokens = (await env.http.post(_TOKEN, data=form, headers=auth)).json()
    _note_tokens(found, "dynamic", tokens)
    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
    refreshed = (await env.http.post(_TOKEN, data=refresh, headers=auth)).json()
    _note_tokens(found, "refreshed", refreshed)
    assert await env.server.verify_access_token(str(refreshed["access_token"]), resource=_RESOURCE) is not None
    revoked = await env.http.post(_REVOKE, data={"token": refreshed["access_token"]}, headers=auth)
    assert revoked.status_code == 200


async def _public_flow(
    env: _Env,
    found: dict[str, str],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> dict[str, object]:
    """Complete a public-client flow and a confidential pre-registered flow; return the public tokens."""
    code, verifier = await issue_code(env.http, "c1")
    found["public code"], found["public verifier"] = code, verifier
    tokens = (await exchange_code(env.http, code, verifier)).json()
    _note_tokens(found, "public", tokens)
    code, verifier = await issue_code(env.http, "conf")
    found["confidential code"], found["confidential verifier"] = code, verifier
    confidential = await exchange_code(env.http, code, verifier, "conf", client_secret=_CLIENT_SECRET)
    _note_tokens(found, "confidential", confidential.json())
    assert await env.server.verify_access_token(str(confidential.json()["access_token"]), resource=_RESOURCE)
    found["pre-registered client secret"] = _CLIENT_SECRET
    return tokens


async def _failed_exchanges(
    env: _Env,
    found: dict[str, str],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    old_refresh_token: str,
) -> None:
    code, _ = await issue_code(env.http, "c1")
    found["failed-exchange code"] = code
    assert (await exchange_code(env.http, code, _WRONG_VERIFIER)).status_code == 400
    found["wrong verifier"] = _WRONG_VERIFIER
    code, verifier = await issue_code(env.http, "conf")
    found["wrong-secret code"], found["wrong-secret verifier"] = code, verifier
    assert (await exchange_code(env.http, code, verifier, "conf", client_secret=_WRONG_SECRET)).status_code == 401
    found["wrong client secret"] = _WRONG_SECRET
    refresh = {"grant_type": "refresh_token", "refresh_token": old_refresh_token, "client_id": "c1"}
    assert (await env.http.post(_TOKEN, data=refresh)).status_code == 400


async def _failed_registrations(env: _Env, found: dict[str, str]) -> None:
    bad_uri = {"redirect_uris": ["javascript:alert('registration-uri-marker')"], "client_name": "Failed-Marker-Name"}
    assert (await _register(env, found, "bad uri", bad_uri)).status_code == 400
    with_jwks = {"redirect_uris": [_REDIRECT], "jwks": {"keys": [{"kid": "jwks-marker-kid"}]}}
    assert (await _register(env, found, "jwks", with_jwks)).status_code == 400
    found["failed marker"] = "Failed-Marker-Name"
    found["uri marker"] = "registration-uri-marker"


async def _run_every_flow(
    env: _Env,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> dict[str, str]:
    """Run flows, failed exchanges, failed registrations, and one server error; return every secret used."""
    found: dict[str, str] = {}
    await _confidential_dynamic_flow(env, found, issue_code)
    public_tokens = await _public_flow(env, found, issue_code, exchange_code)
    refresh = {"grant_type": "refresh_token", "refresh_token": public_tokens["refresh_token"], "client_id": "c1"}
    rotated = (await env.http.post(_TOKEN, data=refresh)).json()
    _note_tokens(found, "rotated", rotated)
    await _failed_exchanges(env, found, issue_code, exchange_code, str(public_tokens["refresh_token"]))
    await _failed_registrations(env, found)
    env.rate_limit.fail = True
    assert (await env.http.get(_METADATA)).status_code == 500
    env.rate_limit.fail = False
    return found


# --- Log and store scan ---


def _rendered(record: logging.LogRecord) -> str:
    parts = [record.getMessage(), repr(record.msg), repr(record.args)]
    if record.exc_info is not None:
        parts.append(logging.Formatter().formatException(record.exc_info))
    return "\n".join(parts)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_log_records_at_debug_never_carry_secrets_or_request_bodies(
    env: _Env,
    caplog: pytest.LogCaptureFixture,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    caplog.set_level(logging.DEBUG)

    found = await _run_every_flow(env, issue_code, exchange_code)

    found["signing key"] = _SIGNING_KEY
    records = [r for r in caplog.records if r.name.startswith("fastapi_oauth_server")]
    assert any(r.levelno == logging.ERROR for r in records)
    text = "\n".join(_rendered(r) for r in records)
    leaked = [name for name, value in found.items() if value in text]
    assert leaked == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_store_values_never_hold_tokens_secrets_codes_or_the_signing_key(
    env: _Env,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    found = await _run_every_flow(env, issue_code, exchange_code)
    outstanding, verifier = await issue_code(env.http, "c1")
    found["outstanding code"], found["outstanding verifier"] = outstanding, verifier
    found["signing key"] = _SIGNING_KEY
    credentials = {name: value for name, value in found.items() if "marker" not in name and "registration" not in name}

    secret_hashes = env.clients._secret_hashes
    stored = repr(
        [env.clients.created, secret_hashes, env.grants.grants, env.grants.refresh_records, env.ephemeral.written]
    )

    assert any(key.startswith("code:") for key, _ in env.ephemeral.written)
    assert env.clients.created
    assert env.grants.refresh_records
    assert credentials["dynamic client secret"] in env.clients.secrets_passed.values()
    assert secret_hashes["conf"] == hash_token(_CLIENT_SECRET)
    for client_id, secret in env.clients.secrets_passed.items():
        assert secret_hashes[client_id] == hash_token(secret)
    assert [name for name, value in credentials.items() if value in stored] == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_check_client_secret_always_goes_through_client_store(
    env: _Env,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    await _run_every_flow(env, issue_code, exchange_code)

    checks = env.clients.secret_checks
    assert ("conf", _CLIENT_SECRET, True) in checks
    assert ("conf", _WRONG_SECRET, False) in checks
    assert {client_id for client_id, _, _ in checks} >= {"conf"}
    assert all(client_id != "c1" for client_id, _, _ in checks)


# --- Error body format across endpoints ---


def _error_code(response: httpx2.Response) -> str | None:
    """Return the error code a response carries as a JSON body, a redirect query, or an error page."""
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        body = response.json()
        if "error" in body:
            return str(body["error"])
        if "redirect_url" in body:
            return (parse_qs(urlsplit(body["redirect_url"]).query).get("error") or [None])[0]
        return None
    if "location" in response.headers:
        return (parse_qs(urlsplit(response.headers["location"]).query).get("error") or [None])[0]
    match = re.search(r"<code>([a-z_]+)</code>", response.text)
    return match.group(1) if match else None


async def _provoke_every_error(
    env: _Env, issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> list[httpx2.Response]:
    """Provoke each ErrorCode through the endpoint that can emit it and return every response."""
    http, rate_limit = env.http, env.rate_limit
    responses: list[httpx2.Response] = []
    form = {"grant_type": "authorization_code", "client_id": "c1"}
    responses.append(await http.post(_TOKEN, json={}))
    responses.append(await http.post(_TOKEN, data={**form, "client_id": "nobody", "code": "x"}))
    responses.append(
        await http.post(_TOKEN, data={**form, "code": "x", "code_verifier": "v" * 43, "redirect_uri": _REDIRECT})
    )
    responses.append(
        await http.post(_TOKEN, data={"grant_type": "refresh_token", "client_id": "noref", "refresh_token": "x"})
    )
    responses.append(await http.post(_TOKEN, data={**form, "grant_type": "password"}))
    responses.append(await http.post(_REVOKE, data={}))
    challenge = "a" * 43
    base = {"response_type": "code", "client_id": "c1", "redirect_uri": _REDIRECT, "state": "s"}
    base |= {"code_challenge": challenge, "code_challenge_method": "S256"}
    for change in ({"scope": "bogus"}, {"response_type": "token"}, {"resource": "https://nope.example.com/x"}):
        responses.append(await http.get("/oauth/authorize", params={**base, **change}))
    responses.append(await http.get("/oauth/authorize", params={**base, "client_id": "nobody"}))
    started = await http.get("/oauth/authorize", params=base)
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    await http.get(f"/oauth/authorize/requests/{request_id}")
    responses.append(await http.get(f"/oauth/authorize/requests/{request_id}", headers={"x-user": ""}))
    responses.append(await http.get("/oauth/authorize/requests/unknown"))
    responses.append(await http.post("/oauth/authorize/decision", json={"request_id": request_id}))
    responses.append(await http.post("/oauth/authorize/decision", json={"request_id": request_id, "approved": False}))
    responses.append(await http.post(_REGISTER, json={"redirect_uris": ["http://example.com/cb"]}))
    responses.append(await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT], "jwks": {}}))
    rate_limit.fail = True
    responses.append(await http.get(_METADATA))
    rate_limit.fail, rate_limit.refuse = False, True
    responses.append(await http.post(_TOKEN, data=form))
    rate_limit.refuse = False
    return responses


@pytest.mark.integration
@pytest.mark.asyncio
async def test_error_bodies_have_exactly_error_and_the_fixed_description_on_every_endpoint(
    env: _Env, issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> None:
    responses = await _provoke_every_error(env, issue_code)

    bodies = [
        r.json()
        for r in responses
        if r.headers.get("content-type", "").startswith("application/json") and "error" in r.json()
    ]
    assert len(bodies) >= 10
    for body in bodies:
        assert set(body) == {"error", "error_description"}
        assert body["error_description"] == ERROR_DESCRIPTIONS[ErrorCode(body["error"])]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", _METADATA),
        ("POST", _TOKEN),
        ("POST", _REVOKE),
        ("POST", _REGISTER),
        ("GET", "/oauth/authorize/requests/some-id"),
        ("POST", "/oauth/authorize/decision"),
    ],
)
async def test_hook_failure_on_any_json_endpoint_returns_fixed_server_error_and_logs_it(
    env: _Env, caplog: pytest.LogCaptureFixture, method: str, path: str
) -> None:
    env.rate_limit.fail = True

    response = await env.http.request(method, path, data={} if method == "POST" else None)

    assert response.status_code == 500
    assert response.json() == error_body(ErrorCode.SERVER_ERROR)
    assert _INTERNAL_TEXT not in response.text
    logged = [r for r in caplog.records if r.levelno == logging.ERROR and r.exc_info is not None]
    assert any(_INTERNAL_TEXT in str(r.exc_info[1]) for r in logged if r.exc_info)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hook_failure_on_jwks_returns_fixed_server_error_and_logs_it(
    build_env: Callable[..., _Env], caplog: pytest.LogCaptureFixture
) -> None:
    env = build_env(signing_key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    env.rate_limit.fail = True

    response = await env.http.get("/oauth/jwks.json")

    assert response.status_code == 500
    assert response.json() == error_body(ErrorCode.SERVER_ERROR)
    assert _INTERNAL_TEXT not in response.text
    assert any(
        _INTERNAL_TEXT in str(r.exc_info[1]) for r in caplog.records if r.levelno == logging.ERROR and r.exc_info
    )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hook_failure_on_authorize_renders_fixed_error_page_without_internal_text(
    env: _Env, caplog: pytest.LogCaptureFixture
) -> None:
    env.rate_limit.fail = True

    response = await env.http.get("/oauth/authorize")

    assert response.status_code == 500
    assert "<code>server_error</code>" in response.text
    assert _INTERNAL_TEXT not in response.text
    assert any(_INTERNAL_TEXT in str(r.exc_info[1]) for r in caplog.records if r.exc_info)


class _FailingEphemeralStore(InMemoryEphemeralStore):
    async def get_and_delete(self, key: str) -> str | None:
        raise RuntimeError(_INTERNAL_TEXT)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_store_failure_during_exchange_returns_fixed_server_error_and_logs_it(
    build_env: Callable[..., _Env], caplog: pytest.LogCaptureFixture
) -> None:
    env = build_env(ephemeral_store=_FailingEphemeralStore())
    form = {"grant_type": "authorization_code", "client_id": "c1", "code": "x", "code_verifier": "v" * 43}

    response = await env.http.post(_TOKEN, data={**form, "redirect_uri": _REDIRECT})

    assert response.status_code == 500
    assert response.json() == error_body(ErrorCode.SERVER_ERROR)
    assert _INTERNAL_TEXT not in response.text
    assert any(
        _INTERNAL_TEXT in str(r.exc_info[1]) for r in caplog.records if r.levelno == logging.ERROR and r.exc_info
    )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_unserializable_grant_hook_result_returns_fixed_server_error(
    build_env: Callable[..., _Env], issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> None:
    class _BadHook:
        async def __call__(
            self, user_id: str, client: ClientRecord, scopes: list[str], resource: str
        ) -> dict[str, object]:
            return {"value": object()}

    env = build_env(on_grant=_BadHook())
    params = {"response_type": "code", "client_id": "c1", "state": "s", "code_challenge": "a" * 43}
    started = await env.http.get("/oauth/authorize", params={**params, "code_challenge_method": "S256"})
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    await env.http.get(f"/oauth/authorize/requests/{request_id}")

    response = await env.http.post("/oauth/authorize/decision", json={"request_id": request_id, "approved": True})

    assert response.status_code == 500
    assert response.json() == error_body(ErrorCode.SERVER_ERROR)


# --- Comparison and signing provenance ---


@pytest.fixture(name="comparisons")
def comparisons_fixture(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    callers: list[str] = []
    real = crypto.constant_time_equals

    def spy(a: str | bytes, b: str | bytes) -> bool:
        callers.append(sys._getframe(1).f_code.co_name)
        return real(a, b)

    monkeypatch.setattr(crypto, "constant_time_equals", spy)
    monkeypatch.setattr(stores, "constant_time_equals", spy)
    return callers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_full_flow_compares_only_pkce_signature_and_secret_in_constant_time(
    env: _Env,
    comparisons: list[str],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    await _run_every_flow(env, issue_code, exchange_code)

    assert set(comparisons) == {"verify_pkce_s256", "_signature_valid", "verify_client_secret"}


def _references(name: str) -> set[tuple[str, str]]:
    """Return (file, enclosing function) for every use of ``name`` as a name or attribute, imports excluded."""
    found: set[tuple[str, str]] = set()

    class Visitor(ast.NodeVisitor):
        def __init__(self, filename: str) -> None:
            self.filename = filename
            self.stack: list[str] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

        def _record(self) -> None:
            found.add((self.filename, self.stack[-1] if self.stack else "<module>"))

        def visit_Name(self, node: ast.Name) -> None:
            if node.id == name:
                self._record()

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if node.attr == name:
                self._record()
            self.generic_visit(node)

    for path in sorted(_PACKAGE_DIR.glob("*.py")):
        Visitor(path.name).visit(ast.parse(path.read_text()))
    return found


@pytest.mark.unit
def test_compare_digest_appears_only_in_crypto_module() -> None:
    assert {filename for filename, _ in _references("compare_digest")} == {"crypto.py"}
    assert {filename for filename, _ in _references("constant_time_equals")} <= {"crypto.py", "stores.py"}


class _SpyKey(str):
    """An HS256 secret that records which function encodes it into bytes."""

    readers: list[tuple[str, str]]

    def __new__(cls, value: str) -> "_SpyKey":
        instance = super().__new__(cls, value)
        instance.readers = []
        return instance

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
        frame = sys._getframe(1)
        self.readers.append((frame.f_code.co_name, frame.f_back.f_code.co_name if frame.f_back else ""))
        return super().encode(encoding, errors)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_signing_key_is_read_only_when_loaded_at_configuration(
    build_env: Callable[..., _Env],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    key = _SpyKey(_SIGNING_KEY)
    env = build_env(signing_key=key)
    readers_at_load = set(key.readers)

    await _run_every_flow(env, issue_code, exchange_code)

    assert set(key.readers) == readers_at_load
    assert readers_at_load == {("_secret_bytes", "load_signing_key")}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_token_and_secret_hashes_equal_unkeyed_sha256(
    build_env: Callable[..., _Env],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    first, second = build_env(signing_key="a" * 40), build_env(signing_key="b" * 40)
    for env in (first, second):
        code, verifier = await issue_code(env.http, "conf")
        tokens = (await exchange_code(env.http, code, verifier, "conf", client_secret=_CLIENT_SECRET)).json()

        refresh_hash = hashlib.sha256(str(tokens["refresh_token"]).encode()).hexdigest()
        assert await env.clients.verify_client_secret("conf", _CLIENT_SECRET)
        assert env.clients._secret_hashes["conf"] == hashlib.sha256(_CLIENT_SECRET.encode()).hexdigest()
        assert code_key(code) in [key for key, _ in env.ephemeral.written]
        assert refresh_hash in [record.token_hash for record in env.grants.refresh_records]
        assert hash_token(code) == hashlib.sha256(code.encode()).hexdigest()
        assert code_key(code) == f"code:{hashlib.sha256(code.encode()).hexdigest()}"


# --- Verification call sites and client-name branches ---


@pytest.mark.unit
def test_jwt_verify_is_called_only_by_the_access_token_decode_path() -> None:
    assert _references("decode_jwt") == {("tokens.py", "_checked_claims")}
    assert _references("_checked_claims") == {("tokens.py", "decode_access_token")}
    assert _references("decode_access_token") == {
        ("server.py", "verify_access_token"),
        ("tokens.py", "_access_grant_id"),
    }
    assert _references("_access_grant_id") == {("tokens.py", "handle_revoke")}


@pytest.mark.unit
def test_no_module_reads_grant_state_to_authenticate_a_bearer_token_outside_the_decode_path() -> None:
    readers = _references("get_grant")

    assert {filename for filename, _ in readers} <= {"tokens.py", "stores.py"}
    assert {function for filename, function in readers if filename == "tokens.py"} == {
        "decode_access_token",
        "_refresh_grant_id",
        "_refresh_token",
        "_issue_tokens",
        "_revoke_replayed_code",
    }


_CLIENT_NAMES = ("chatgpt", "openai", "claude", "anthropic")


@pytest.mark.unit
def test_package_has_no_client_specific_branch_or_name() -> None:
    for path in sorted(_PACKAGE_DIR.glob("*.py")):
        source = path.read_text()
        assert [name for name in _CLIENT_NAMES if name in source.lower()] == [], path.name
        constants = [
            n.value for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
        assert [c for c in constants if any(name in c.lower() for name in _CLIENT_NAMES)] == [], path.name


@pytest.mark.integration
@pytest.mark.asyncio
async def test_omitted_scope_without_hook_grants_the_configured_default(
    build_env: Callable[..., _Env],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    env = build_env(on_grant=None)
    code, verifier = await issue_code(env.http, "c1")

    response = await exchange_code(env.http, code, verifier)

    assert response.json()["scope"] == "read write"


# --- No switch for mandated checks ---

_FORBIDDEN_NAME_PARTS = (
    "pkce",
    "challenge",
    "verifier",
    "s256",
    "redirect",
    "match",
    "rotat",
    "reuse",
    "ssrf",
    "private",
    "loopback",
    "vetted",
    "protect",
    "code_lifetime",
    "code_ttl",
    "pending",
    "ephemeral_ttl",
    "ephemeral_lifetime",
)


def _configuration_names() -> list[str]:
    names = [name for name in inspect.signature(OAuthServer.__init__).parameters if name != "self"]
    for cls in (config.LifetimeConfig, config.ClientMetadataConfig, config.ServerSettings):
        names += [field.name for field in dataclasses.fields(cls)]
    return names


@pytest.mark.unit
def test_no_constructor_argument_or_config_field_names_a_mandated_check() -> None:
    names = _configuration_names()

    assert len(names) > 20
    assert [n for n in names if any(part in n.lower() for part in _FORBIDDEN_NAME_PARTS)] == []


@pytest.mark.unit
def test_only_dynamic_registration_is_a_boolean_constructor_switch() -> None:
    parameters = inspect.signature(OAuthServer.__init__).parameters

    assert [name for name, p in parameters.items() if p.annotation is bool] == ["dynamic_registration"]
    assert {f.name for f in dataclasses.fields(LifetimeConfig)} == {
        "access_token",
        "refresh_token",
        "refresh_token_absolute",
        "unclaimed_client",
    }
    assert {f.name for f in dataclasses.fields(ClientMetadataConfig)} == {"timeout", "max_bytes", "fetch"}


async def _fetch(url: str, address: str) -> MetadataResponse:
    return MetadataResponse(status_code=404, body=b"")


@pytest.mark.unit
@pytest.mark.parametrize(
    "metadata",
    [
        ClientMetadataConfig(fetch=_fetch, timeout=timedelta(seconds=5, milliseconds=1)),
        ClientMetadataConfig(fetch=_fetch, max_bytes=5121),
        ClientMetadataConfig(fetch=_fetch, timeout=timedelta(0)),
        ClientMetadataConfig(fetch=_fetch, max_bytes=0),
    ],
)
def test_client_metadata_limits_above_the_built_in_caps_are_rejected(
    server_kwargs: ServerKwargs, metadata: ClientMetadataConfig
) -> None:
    with pytest.raises(ValueError, match="client_metadata"):
        OAuthServer(**(server_kwargs | {"client_metadata": metadata}))


@pytest.mark.unit
def test_client_metadata_limits_at_the_built_in_caps_are_accepted(server_kwargs: ServerKwargs) -> None:
    metadata = ClientMetadataConfig(timeout=timedelta(seconds=5), max_bytes=5120, fetch=_fetch)

    server = OAuthServer(**(server_kwargs | {"client_metadata": metadata}))

    assert server.settings.client_metadata is metadata


@pytest.mark.integration
@pytest.mark.asyncio
async def test_code_and_pending_request_lifetime_is_fixed_whatever_the_lifetimes(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    frozen_clock: list[datetime],
) -> None:
    long = timedelta(days=365)
    clients = InMemoryClientStore()
    clients.add(ClientRecord(client_id="c1", redirect_uris=[_REDIRECT]))
    lifetimes = LifetimeConfig(access_token=long, refresh_token=long, unclaimed_client=long)
    http = make_client(make_app(client_store=clients, lifetimes=lifetimes))
    issued_at = frozen_clock[0]

    inside, inside_verifier = await issue_code(http)
    frozen_clock[0] = issued_at + timedelta(seconds=599)
    accepted = await exchange_code(http, inside, inside_verifier)
    frozen_clock[0] = issued_at
    outside, outside_verifier = await issue_code(http)
    frozen_clock[0] = issued_at + timedelta(seconds=600)
    refused = await exchange_code(http, outside, outside_verifier)
    frozen_clock[0] = issued_at
    params = {"response_type": "code", "client_id": "c1", "code_challenge": "a" * 43, "code_challenge_method": "S256"}
    started = await http.get("/oauth/authorize", params=params)
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    frozen_clock[0] = issued_at + timedelta(seconds=599)
    pending_inside = await http.get(f"/oauth/authorize/requests/{request_id}")
    frozen_clock[0] = issued_at + timedelta(seconds=600)
    pending_outside = await http.get(f"/oauth/authorize/requests/{request_id}")

    assert accepted.status_code == 200
    assert refused.status_code == 400
    assert refused.json() == error_body(ErrorCode.INVALID_GRANT)
    assert pending_inside.status_code == 200
    assert pending_outside.status_code == 404


# --- Constants match the wire ---


def _observed_wire_values(responses: list[httpx2.Response]) -> set[str]:
    return {code for code in (_error_code(response) for response in responses) if code is not None}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_every_error_code_member_is_observed_on_the_wire(
    env: _Env, issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> None:
    responses = await _provoke_every_error(env, issue_code)

    assert _observed_wire_values(responses) == {member.value for member in ErrorCode}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_grant_type_and_auth_method_members_are_observed_in_metadata_and_registration(env: _Env) -> None:
    document = (await env.http.get(_METADATA)).json()
    registered = [
        (
            await env.http.post(_REGISTER, json={"redirect_uris": [_REDIRECT], "token_endpoint_auth_method": method})
        ).json()
        for method in ("none", "client_secret_post", "client_secret_basic")
    ]

    assert set(document["grant_types_supported"]) == {member.value for member in GrantType}
    assert {g for body in registered for g in body["grant_types"]} == {member.value for member in GrantType}
    assert set(document["token_endpoint_auth_methods_supported"]) == {member.value for member in AuthMethod}
    assert {body["token_endpoint_auth_method"] for body in registered} == {member.value for member in AuthMethod}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_every_endpoint_member_is_observed_in_rate_limit_hook_arguments(
    env: _Env,
    build_env: Callable[..., _Env],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    await _run_every_flow(env, issue_code, exchange_code)
    rsa_env = build_env(signing_key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    assert (await rsa_env.http.get("/oauth/jwks.json")).status_code == 200

    observed = {str(endpoint) for endpoint in env.rate_limit.seen + rsa_env.rate_limit.seen}

    assert observed == {member.value for member in Endpoint}


@pytest.mark.unit
def test_constant_classes_are_all_exported() -> None:
    for name in ("GrantType", "ErrorCode", "AuthMethod", "Endpoint"):
        assert name in fastapi_oauth_server.__all__
        assert getattr(fastapi_oauth_server, name) is getattr(sys.modules["fastapi_oauth_server.constants"], name)


def _key_material_fragments(signing_key: str | bytes | rsa.RSAPrivateKey) -> list[str]:
    if isinstance(signing_key, rsa.RSAPrivateKey):
        numbers = signing_key.private_numbers()
        pem = signing_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        body_lines = [line for line in pem.splitlines() if line and not line.startswith("-----")]
        return [pem, *body_lines, str(numbers.d), str(numbers.p), str(numbers.q), str(numbers.public_numbers.n)]
    text = signing_key.decode() if isinstance(signing_key, bytes) else signing_key
    return [text, repr(text.encode()), repr(text)]


@pytest.mark.unit
@pytest.mark.parametrize("mode", ["hs256_str", "hs256_bytes", "rs256_object", "rs256_pem"])
def test_repr_and_str_of_settings_and_loaded_key_carry_no_key_material(server_kwargs: ServerKwargs, mode: str) -> None:
    hs_secret = str(server_kwargs["signing_key"])
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    signing_key: str | bytes | RSAPrivateKey = {
        "hs256_str": hs_secret,
        "hs256_bytes": hs_secret.encode(),
        "rs256_object": rsa_key,
        "rs256_pem": pem,
    }[mode]
    server = OAuthServer(**(server_kwargs | {"signing_key": signing_key}))

    rendered = [
        repr(server.settings),
        str(server.settings),
        repr(server.settings.loaded_key),
        str(server.settings.loaded_key),
    ]

    assert all("RSAPrivateKey" not in text and "private_key" not in text for text in rendered)
    flattened = dataclasses.asdict(server.settings)
    assert "signing_key" not in flattened
    for fragment in _key_material_fragments(signing_key):
        assert all(fragment not in text for text in rendered)
        assert fragment not in str(flattened)
    assert all(server.settings.algorithm in text for text in rendered[:2])
