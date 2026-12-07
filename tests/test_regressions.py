"""One regression test per row of the defect table, each asserting the corrected behavior."""

import asyncio
import base64
import binascii
import hashlib
import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Unpack
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute

from fastapi_oauth_server import (
    ClientRecord,
    Endpoint,
    ErrorCode,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    LifetimeConfig,
    OAuthError,
    OAuthServer,
)
from fastapi_oauth_server.crypto import encode_jwt, load_signing_key
from fastapi_oauth_server.errors import error_body
from fastapi_oauth_server.stores import code_key, pending_key
from tests.conftest import ServerKwargs, SpyGrantStore, header_user

_ISSUER = "https://auth.example.com"
_REDIRECT = "https://app.example.com/cb"
_RESOURCE = "https://api.example.com/mcp"
_OTHER_RESOURCE = "https://api.example.com/other"
_TOKEN = "/oauth/token"
_REGISTER = "/oauth/register"
_REVOKE = "/oauth/revoke"
_AUTHORIZE = "/oauth/authorize"
_DETAILS = "/oauth/authorize/requests/"
_DECISION = "/oauth/authorize/decision"
_METADATA = "/.well-known/oauth-authorization-server"
_CHALLENGE = "a" * 43
_SIGNING_KEY = "s" * 32
_THIRTY_DAYS = timedelta(days=30)


class _SpyClientStore(InMemoryClientStore):
    """Records every client created and deleted."""

    def __init__(self) -> None:
        super().__init__()
        self.created: list[ClientRecord] = []
        self.deleted: list[str] = []

    async def create_client(self, client: ClientRecord, secret: str | None) -> None:
        self.created.append(client)
        await super().create_client(client, secret)

    async def delete_client(self, client_id: str) -> None:
        self.deleted.append(client_id)
        await super().delete_client(client_id)


class _SpyEphemeralStore(InMemoryEphemeralStore):
    """Records every key the library writes."""

    def __init__(self) -> None:
        super().__init__()
        self.written_keys: list[str] = []

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        self.written_keys.append(key)
        await super().set(key, value, ttl)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        self.written_keys.append(key)
        return await super().set_if_absent(key, value, ttl)


class _RateLimit:
    """Records the endpoint of every call and refuses when told to."""

    def __init__(self) -> None:
        self.seen: list[Endpoint] = []
        self.refuse = False

    async def __call__(self, request: object, endpoint: Endpoint) -> bool:
        self.seen.append(endpoint)
        return not self.refuse


@pytest.fixture(name="clients")
def clients_fixture() -> _SpyClientStore:
    store = _SpyClientStore()
    store.add(ClientRecord(client_id="c1", redirect_uris=[_REDIRECT]))
    return store


@pytest.fixture(name="grants")
def grants_fixture() -> SpyGrantStore:
    return SpyGrantStore()


@pytest.fixture(name="ephemeral")
def ephemeral_fixture() -> _SpyEphemeralStore:
    return _SpyEphemeralStore()


@pytest.fixture(name="rate_limit")
def rate_limit_fixture() -> _RateLimit:
    return _RateLimit()


@pytest.fixture(name="build")
def build_fixture(
    server_kwargs: ServerKwargs,
    clients: _SpyClientStore,
    grants: SpyGrantStore,
    ephemeral: _SpyEphemeralStore,
    rate_limit: _RateLimit,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> Callable[..., tuple[OAuthServer, httpx2.AsyncClient]]:
    def build(**overrides: Unpack[ServerKwargs]) -> tuple[OAuthServer, httpx2.AsyncClient]:
        arguments: ServerKwargs = {
            **server_kwargs,
            "current_user": header_user,
            "scopes": {"read": "Read", "write": "Write"},
            "client_store": clients,
            "grant_store": grants,
            "ephemeral_store": ephemeral,
            "rate_limit": rate_limit,
            **overrides,
        }
        server = OAuthServer(**arguments)
        app = FastAPI()
        app.include_router(server.router)
        return server, make_client(app)

    return build


@pytest.fixture(name="default_pair")
def default_pair_fixture(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
) -> tuple[OAuthServer, httpx2.AsyncClient]:
    return build()


@pytest.fixture(name="server")
def server_fixture(default_pair: tuple[OAuthServer, httpx2.AsyncClient]) -> OAuthServer:
    return default_pair[0]


@pytest.fixture(name="http")
def http_fixture(default_pair: tuple[OAuthServer, httpx2.AsyncClient]) -> httpx2.AsyncClient:
    return default_pair[1]


def _authorize_params(**overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "response_type": "code",
        "client_id": "c1",
        "redirect_uri": _REDIRECT,
        "state": "st",
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return {name: value for name, value in params.items() if value is not None}


def _query(response: httpx2.Response) -> dict[str, list[str]]:
    return parse_qs(urlsplit(response.headers["location"]).query)


async def _decision_url(http: httpx2.AsyncClient, *, approved: bool = True, **overrides: str | None) -> str:
    """Run authorize, details, and decision for the default user and return the redirect URL."""
    started = await http.get(_AUTHORIZE, params=_authorize_params(**overrides))
    assert started.status_code == 302
    request_id = _query(started)["request_id"][0]
    assert (await http.get(f"{_DETAILS}{request_id}")).status_code == 200
    decision = await http.post(_DECISION, json={"request_id": request_id, "approved": approved})
    assert decision.status_code == 200
    return decision.json()["redirect_url"]


def _assert_error(response: httpx2.Response, status: int, code: ErrorCode) -> None:
    assert response.status_code == status
    assert response.json() == error_body(code)


def _assert_error_page(response: httpx2.Response, code: ErrorCode) -> None:
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert f"<code>{code.value}</code>" in response.text
    assert "location" not in response.headers


async def _refresh(http: httpx2.AsyncClient, token: object, client_id: str = "c1") -> httpx2.Response:
    return await http.post(
        _TOKEN, data={"grant_type": "refresh_token", "refresh_token": str(token), "client_id": client_id}
    )


async def _tokens(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    client_id: str = "c1",
    *,
    user: str = "u1",
    resource: str | None = None,
) -> dict[str, object]:
    code, verifier = await issue_code(http, client_id, resource=resource, headers={"x-user": user})
    response = await exchange_code(http, code, verifier, client_id)
    assert response.status_code == 200
    return response.json()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_expire_unclaimed_client_after_lifetime_and_keep_claimed_client(
    http: httpx2.AsyncClient,
    clients: _SpyClientStore,
    frozen_clock: list[datetime],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    unclaimed = (await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT]})).json()["client_id"]
    claimed = (await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT]})).json()["client_id"]
    await _tokens(http, issue_code, exchange_code, claimed)
    frozen_clock[0] += timedelta(hours=24, seconds=1)

    expired = await http.get(_AUTHORIZE, params=_authorize_params(client_id=unclaimed))
    kept = await http.get(_AUTHORIZE, params=_authorize_params(client_id=claimed))

    _assert_error_page(expired, ErrorCode.INVALID_CLIENT)
    assert clients.deleted == [unclaimed]
    assert kept.status_code == 302


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_public_client_without_secret_and_authenticate_without_one(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    default = (await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT]})).json()
    public = (
        await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT], "token_endpoint_auth_method": "none"})
    ).json()
    confidential = (
        await http.post(
            _REGISTER, json={"redirect_uris": [_REDIRECT], "token_endpoint_auth_method": "client_secret_post"}
        )
    ).json()

    code, verifier = await issue_code(http, public["client_id"])
    exchanged = await exchange_code(http, code, verifier, public["client_id"])

    assert "client_secret" not in default
    assert "client_secret" not in public
    assert confidential["client_secret"]
    assert exchanged.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "redirect_uris",
    [
        ["javascript:alert(1)"],
        _REDIRECT,
        ["app"],
        ["http://app.example.com/cb"],
        ["https://app.example.com/cb#fragment"],
    ],
)
async def test_refuse_registration_redirect_uri_that_is_not_https_url(
    http: httpx2.AsyncClient, clients: _SpyClientStore, redirect_uris: object
) -> None:
    created_before = len(clients.created)

    response = await http.post(_REGISTER, json={"redirect_uris": redirect_uris})

    _assert_error(response, 400, ErrorCode.INVALID_REDIRECT_URI)
    assert len(clients.created) == created_before


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_missing_or_weak_pkce_at_authorize_and_exchange(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    missing = await http.get(_AUTHORIZE, params=_authorize_params(code_challenge=None, code_challenge_method=None))
    plain = await http.get(_AUTHORIZE, params=_authorize_params(code_challenge_method="plain"))
    code, _ = await issue_code(http)
    without_verifier = await http.post(
        _TOKEN,
        data={"grant_type": "authorization_code", "code": code, "redirect_uri": _REDIRECT, "client_id": "c1"},
    )
    code, _ = await issue_code(http)
    wrong_verifier = await exchange_code(http, code, "w" * 43)

    assert _query(missing)["error"] == ["invalid_request"]
    assert _query(plain)["error"] == ["invalid_request"]
    _assert_error(without_verifier, 400, ErrorCode.INVALID_GRANT)
    _assert_error(wrong_verifier, 400, ErrorCode.INVALID_GRANT)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_code_exchange_with_other_or_missing_redirect_uri(
    http: httpx2.AsyncClient, issue_code: Callable[..., Awaitable[tuple[str, str]]]
) -> None:
    results = []
    for redirect_uri in ("https://app.example.com/other", None):
        code, verifier = await issue_code(http)
        form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier, "client_id": "c1"}
        if redirect_uri is not None:
            form["redirect_uri"] = redirect_uri
        results.append(await http.post(_TOKEN, data=form))

    for response in results:
        _assert_error(response, 400, ErrorCode.INVALID_GRANT)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_json_token_request_and_accept_form_request(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    code, verifier = await issue_code(http)
    body = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": verifier,
        "redirect_uri": _REDIRECT,
        "client_id": "c1",
    }

    as_json = await http.post(_TOKEN, json=body)
    as_form = await http.post(_TOKEN, data=body)

    _assert_error(as_json, 400, ErrorCode.INVALID_REQUEST)
    assert as_form.status_code == 200
    assert as_form.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_issue_one_hour_access_token_by_default_and_honor_configured_lifetime(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    tokens = await _tokens(http, issue_code, exchange_code)
    claims = await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE)
    short_server, short_http = build(lifetimes=LifetimeConfig(access_token=timedelta(minutes=10)))
    short = await _tokens(short_http, issue_code, exchange_code)

    assert claims is not None
    assert tokens["expires_in"] == 3600
    assert claims["exp"] - claims["iat"] == 3600
    assert short["expires_in"] == 600
    assert short_server.settings.lifetimes.access_token == timedelta(minutes=10)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_return_issuer_audience_subject_and_scope_in_verified_claims(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    tokens = await _tokens(http, issue_code, exchange_code)

    claims = await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE)

    assert claims is not None
    assert set(claims) == {"iss", "sub", "aud", "client_id", "scope", "jti", "iat", "exp", "grant_id", "sub_type"}
    assert claims["iss"] == _ISSUER
    assert claims["aud"] == _RESOURCE
    assert claims["sub"] == "u1"
    assert claims["sub"] != claims["client_id"]
    assert claims["scope"] == "read write"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_issue_opaque_refresh_token_with_thirty_day_window(
    http: httpx2.AsyncClient,
    grants: SpyGrantStore,
    frozen_clock: list[datetime],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    first = str((await _tokens(http, issue_code, exchange_code))["refresh_token"])
    second = str((await _tokens(http, issue_code, exchange_code))["refresh_token"])

    assert first != second
    assert len(first) >= 43
    assert re.fullmatch(r"[A-Za-z0-9_-]+", first)
    with pytest.raises((binascii.Error, ValueError)):
        base64.urlsafe_b64decode(first + "=" * (-len(first) % 4)).decode("utf-8")
    record = await grants.get_refresh_token(hashlib.sha256(first.encode()).hexdigest())
    assert record is not None
    assert record.expires_at == frozen_clock[0] + _THIRTY_DAYS


@pytest.mark.integration
@pytest.mark.asyncio
async def test_keep_first_authorization_working_after_second_authorization(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    first = await _tokens(http, issue_code, exchange_code)
    second = await _tokens(http, issue_code, exchange_code)

    assert await server.verify_access_token(str(first["access_token"]), resource=_RESOURCE) is not None
    assert await server.verify_access_token(str(second["access_token"]), resource=_RESOURCE) is not None
    assert (await _refresh(http, first["refresh_token"])).status_code == 200
    assert (await _refresh(http, second["refresh_token"])).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_one_grant_for_repeated_authorizations_in_any_order(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    grants: SpyGrantStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    first = await _tokens(http, issue_code, exchange_code)
    second = await _tokens(http, issue_code, exchange_code)

    later_first = await server.verify_access_token(str(second["access_token"]), resource=_RESOURCE)
    earlier = await server.verify_access_token(str(first["access_token"]), resource=_RESOURCE)

    assert later_first is not None
    assert earlier is not None
    assert earlier["grant_id"] == later_first["grant_id"]
    assert {grant.grant_id for grant in grants.grants} == {earlier["grant_id"]}
    held = await grants.find_grant("u1", "c1", _RESOURCE)
    assert held is not None
    assert held.grant_id == earlier["grant_id"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_grant_on_refresh_reuse_and_allow_one_concurrent_refresh(
    http: httpx2.AsyncClient,
    grants: SpyGrantStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    tokens = await _tokens(http, issue_code, exchange_code)
    rotated = await _refresh(http, tokens["refresh_token"])

    reused = await _refresh(http, tokens["refresh_token"])
    newest = await _refresh(http, rotated.json()["refresh_token"])
    racing = await _tokens(http, issue_code, exchange_code, user="u2")
    outcomes = await asyncio.gather(_refresh(http, racing["refresh_token"]), _refresh(http, racing["refresh_token"]))

    assert rotated.status_code == 200
    _assert_error(reused, 400, ErrorCode.INVALID_GRANT)
    _assert_error(newest, 400, ErrorCode.INVALID_GRANT)
    assert await grants.find_grant("u1", "c1", _RESOURCE) is None
    assert sorted(response.status_code for response in outcomes) == [200, 400]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_form_request_ends_grant_and_consults_rate_limit(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    grants: SpyGrantStore,
    rate_limit: _RateLimit,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    tokens = await _tokens(http, issue_code, exchange_code)
    advertised = (await http.get(_METADATA)).json()["revocation_endpoint"]
    rate_limit.seen.clear()

    as_json = await http.post(_REVOKE, json={"token": tokens["refresh_token"], "client_id": "c1"})
    rate_limit.refuse = True
    limited = await http.post(_REVOKE, data={"token": tokens["refresh_token"], "client_id": "c1"})
    rate_limit.refuse = False
    held_after_limit = await grants.find_grant("u1", "c1", _RESOURCE)
    revoked = await http.post(_REVOKE, data={"token": tokens["refresh_token"], "client_id": "c1"})

    assert advertised == f"{_ISSUER}{_REVOKE}"
    _assert_error(as_json, 400, ErrorCode.INVALID_REQUEST)
    _assert_error(limited, 429, ErrorCode.TEMPORARILY_UNAVAILABLE)
    assert held_after_limit is not None
    assert revoked.status_code == 200
    assert set(rate_limit.seen) == {Endpoint.REVOKE}
    _assert_error(await _refresh(http, tokens["refresh_token"]), 400, ErrorCode.INVALID_GRANT)
    assert await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_follow_resource_parameter_for_audience_and_refuse_mismatch(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    server, http = build(resources=[_RESOURCE, _OTHER_RESOURCE])
    tokens = await _tokens(http, issue_code, exchange_code, resource=_OTHER_RESOURCE)
    code, verifier = await issue_code(http, resource=_OTHER_RESOURCE)
    form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier, "client_id": "c1"}
    mismatched = await http.post(_TOKEN, data={**form, "redirect_uri": _REDIRECT, "resource": _RESOURCE})
    code, verifier = await issue_code(http, resource=_OTHER_RESOURCE)
    unconfigured = await http.post(
        _TOKEN,
        data={
            **form,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": _REDIRECT,
            "resource": "https://x.example",
        },
    )

    claims = await server.verify_access_token(str(tokens["access_token"]), resource=_OTHER_RESOURCE)
    assert claims is not None
    assert claims["aud"] == _OTHER_RESOURCE
    assert await server.verify_access_token(str(tokens["access_token"]), resource=_RESOURCE) is None
    _assert_error(mismatched, 400, ErrorCode.INVALID_TARGET)
    _assert_error(unconfigured, 400, ErrorCode.INVALID_TARGET)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_return_issuer_on_success_denial_and_error_redirects(http: httpx2.AsyncClient) -> None:
    approved = parse_qs(urlsplit(await _decision_url(http)).query)
    denied = parse_qs(urlsplit(await _decision_url(http, approved=False)).query)
    failed = await http.get(_AUTHORIZE, params=_authorize_params(response_type="token"))

    assert approved["iss"] == [_ISSUER]
    assert approved["state"] == ["st"]
    assert denied["error"] == ["access_denied"]
    assert denied["iss"] == [_ISSUER]
    assert _query(failed)["error"] == ["unsupported_response_type"]
    assert _query(failed)["iss"] == [_ISSUER]
    assert _query(failed)["state"] == ["st"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_keep_stored_hashes_unkeyed_so_signing_key_serves_only_tokens(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
    clients: _SpyClientStore,
    grants: SpyGrantStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    secret = "a-confidential-client-secret"
    clients.add(
        ClientRecord(client_id="conf", redirect_uris=[_REDIRECT], token_endpoint_auth_method="client_secret_post"),
        secret,
    )
    _, http = build(signing_key="different-signing-key-" + "z" * 20)
    code, verifier = await issue_code(http, "conf")
    tokens = (await exchange_code(http, code, verifier, "conf", client_secret=secret)).json()

    def digest(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()

    assert await clients.verify_client_secret("conf", secret)
    assert digest(str(tokens["refresh_token"])) in [record.token_hash for record in grants.refresh_records]
    assert code_key(code) == f"code:{digest(code)}"
    assert pending_key("request") == f"pending:{digest('request')}"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_ignore_forwarded_headers_for_published_urls(http: httpx2.AsyncClient) -> None:
    spoofed = {"host": "evil.example.net", "x-forwarded-host": "evil.example.net", "x-forwarded-proto": "http"}

    plain_document = (await http.get(_METADATA)).json()
    spoofed_document = (await http.get(_METADATA, headers=spoofed)).json()
    started = await http.get(_AUTHORIZE, params=_authorize_params(), headers=spoofed)

    assert spoofed_document == plain_document
    assert plain_document["issuer"] == _ISSUER
    assert all(value.startswith(_ISSUER) for key, value in plain_document.items() if key.endswith("_endpoint"))
    assert started.headers["location"].startswith("https://app.example.com/consent?request_id=")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_refuse_unknown_scope_next_to_known_scope_and_default_to_configured_scopes(
    http: httpx2.AsyncClient, ephemeral: _SpyEphemeralStore
) -> None:
    mixed = await http.get(_AUTHORIZE, params=_authorize_params(scope="read bogus"))
    only_unknown = await http.get(_AUTHORIZE, params=_authorize_params(scope="bogus"))
    started = await http.get(_AUTHORIZE, params=_authorize_params())
    details = await http.get(f"{_DETAILS}{_query(started)['request_id'][0]}")

    assert _query(mixed)["error"] == ["invalid_scope"]
    assert _query(only_unknown)["error"] == ["invalid_scope"]
    assert [scope["name"] for scope in details.json()["scopes"]] == ["read", "write"]
    assert len([key for key in ephemeral.written_keys if key.startswith("pending:")]) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_report_authorization_errors_by_stage_without_redirecting_untrusted_uris(
    http: httpx2.AsyncClient,
) -> None:
    unknown_client = await http.get(_AUTHORIZE, params=_authorize_params(client_id="nobody"))
    unregistered = await http.get(_AUTHORIZE, params=_authorize_params(redirect_uri="https://evil.example.net/cb"))
    javascript = await http.get(_AUTHORIZE, params=_authorize_params(redirect_uri="javascript:alert(1)"))
    wrong_type = await http.get(_AUTHORIZE, params=_authorize_params(response_type="token"))
    denied = await _decision_url(http, approved=False)

    _assert_error_page(unknown_client, ErrorCode.INVALID_CLIENT)
    _assert_error_page(unregistered, ErrorCode.INVALID_REDIRECT_URI)
    _assert_error_page(javascript, ErrorCode.INVALID_REDIRECT_URI)
    assert wrong_type.status_code == 302
    assert wrong_type.headers["location"].startswith(f"{_REDIRECT}?error=unsupported_response_type")
    assert denied.startswith(f"{_REDIRECT}?error=access_denied")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_return_claims_only_for_stored_audience_matched_grants(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
    grants: SpyGrantStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    server, http = build(resources=[_RESOURCE, _OTHER_RESOURCE])
    token = str((await _tokens(http, issue_code, exchange_code, resource=_RESOURCE))["access_token"])
    claims = await server.verify_access_token(token, resource=_RESOURCE)
    assert claims is not None
    forged = encode_jwt({**claims, "grant_id": "no-such-grant"}, load_signing_key(_SIGNING_KEY))
    unsigned_by_us = encode_jwt(dict(claims), load_signing_key("another-key-" + "x" * 24))

    assert await server.verify_access_token(token, resource=_OTHER_RESOURCE) is None
    assert await server.verify_access_token(forged, resource=_RESOURCE) is None
    assert await server.verify_access_token(unsigned_by_us, resource=_RESOURCE) is None
    with pytest.raises(ValueError, match="resource"):
        await server.verify_access_token(token, resource="https://unconfigured.example.com")
    await grants.delete_grant(claims["grant_id"])
    assert await server.verify_access_token(token, resource=_RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_keep_registered_redirect_query_and_append_parameters_once(
    http: httpx2.AsyncClient, clients: _SpyClientStore
) -> None:
    registered = f"{_REDIRECT}?tenant=a&mode=x"
    clients.add(ClientRecord(client_id="queried", redirect_uris=[registered]))

    url = await _decision_url(http, client_id="queried", redirect_uri=registered, state="a b&c=d")

    parts = urlsplit(url)
    query = parse_qs(parts.query)
    assert url.count("?") == 1
    assert parts.path == "/cb"
    assert query["tenant"] == ["a"]
    assert query["mode"] == ["x"]
    assert query["state"] == ["a b&c=d"]
    assert query["iss"] == [_ISSUER]
    assert query["code"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_accept_loopback_redirect_on_any_port_and_refuse_other_port_changes(
    http: httpx2.AsyncClient,
    clients: _SpyClientStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    clients.add(ClientRecord(client_id="loop", redirect_uris=["http://127.0.0.1:8080/cb"]))
    requested = "http://127.0.0.1:9090/cb"

    url = await _decision_url(http, client_id="loop", redirect_uri=requested)
    code, verifier = await issue_code(http, "loop", redirect_uri=requested)
    exchanged = await exchange_code(http, code, verifier, "loop", redirect_uri=requested)

    assert url.startswith(f"{requested}?")
    assert exchanged.status_code == 200
    for refused in ("http://127.0.0.1:9090/other", "http://localhost:9090/cb", "https://127.0.0.1:9090/cb"):
        response = await http.get(_AUTHORIZE, params=_authorize_params(client_id="loop", redirect_uri=refused))
        _assert_error_page(response, ErrorCode.INVALID_REDIRECT_URI)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_one_grant_and_keep_client_and_other_grant(
    http: httpx2.AsyncClient,
    clients: _SpyClientStore,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    first = await _tokens(http, issue_code, exchange_code, user="u1")
    second = await _tokens(http, issue_code, exchange_code, user="u2")

    revoked = await http.post(_REVOKE, data={"token": first["refresh_token"], "client_id": "c1"})

    assert revoked.status_code == 200
    assert await clients.get_client("c1") is not None
    assert clients.deleted == []
    _assert_error(await _refresh(http, first["refresh_token"]), 400, ErrorCode.INVALID_GRANT)
    assert (await _refresh(http, second["refresh_token"])).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_hook_raising_oauth_error_returns_its_code(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]], clients: _SpyClientStore
) -> None:
    async def refuse(record: ClientRecord) -> bool:
        raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA)

    _, http = build(approve_registration=refuse)

    response = await http.post(_REGISTER, json={"redirect_uris": [_REDIRECT]})

    _assert_error(response, 400, ErrorCode.INVALID_CLIENT_METADATA)
    assert clients.created == []


_SPOOFED_HEADERS = {
    "host": "evil.example",
    "x-forwarded-host": "evil.example",
    "x-forwarded-proto": "http",
    "x-forwarded-port": "6666",
}


def _slash_twin(path: str) -> str:
    return path[:-1] if path.endswith("/") else f"{path}/"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_trailing_slash_twins_answer_plain_404_without_redirect(
    build: Callable[..., tuple[OAuthServer, httpx2.AsyncClient]],
) -> None:
    server, http = build(
        issuer="https://auth.example.com/tenant",
        extra_metadata_paths=("/meta/",),
        protected_resource_metadata=True,
    )
    routes = [route for route in server.router.routes if isinstance(route, APIRoute)]
    served = {route.path for route in routes if route.endpoint.__name__ != "not_found"}
    real = {path.replace("{request_id}", "rid") for path in served}
    own = {path for path in served if path != "/meta/"}
    twins = {_slash_twin(path).replace("{request_id}", "rid") for path in own if path != "/"} - real

    twin_responses = [
        (path, method, await http.request(method, path, headers=_SPOOFED_HEADERS))
        for path in sorted(twins)
        for method in ("GET", "POST")
    ]
    real_responses = {path: await http.get(path, headers=_SPOOFED_HEADERS) for path in sorted(real)}

    assert len(twins) >= 8
    assert [(p, m, r.status_code) for p, m, r in twin_responses if r.status_code != 404] == []
    assert [(p, m) for p, m, r in twin_responses if "location" in r.headers] == []
    assert all(r.json() == {"detail": "Not Found"} for _, _, r in twin_responses)
    assert [p for p, r in real_responses.items() if r.status_code == 404 and r.json() == {"detail": "Not Found"}] == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_extra_metadata_path_slash_twin_does_not_shadow_host_route(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    app = FastAPI()
    app.include_router(OAuthServer(**(server_kwargs | {"extra_metadata_paths": ("/meta/",)})).router)

    @app.post("/meta")
    async def host_route() -> dict[str, str]:
        return {"host": "ok"}

    response = await make_client(app).post("/meta")

    assert response.json() == {"host": "ok"}


@pytest.mark.unit
def test_regression_file_has_no_skipped_or_expected_failing_tests() -> None:
    source = Path(__file__).read_text()

    assert "pytest.mark." + "skip" not in source
    assert "pytest.mark." + "xfail" not in source
